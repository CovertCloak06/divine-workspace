// Frostline — POST /submit-art  (PUBLIC — owner-token capability, no account)
//
// DIRECT-PUBLISH user submissions with server-enforced ownership. Every visitor
// device holds a secret random token (generated client-side); the server stores
// only sha256(token) per piece. A created piece goes STRAIGHT into the public
// library (no approval queue). Update/delete require presenting the matching
// token — so users can manage ONLY their own art. The admin password (Bearer)
// overrides ownership.
//
// wos135 — 18+ only where it's needed. Each piece has an `adult` marker:
//   adult: false  → All ages (only a curator/admin can set this)
//   adult: true   → 18+ (a curator, or the submitter for their own art)
//   no `adult`    → not sorted yet, which COUNTS AS 18+ (the app hides it from
//                   visitors who have not confirmed their age)
// Submissions are not reviewed, so they never start All ages: a submitter who
// sends adult:false is refused (403). An owner's update NEVER writes adult:false:
// any owner edit — changed or not — takes a curator's "All ages" away again (back
// to not sorted, until the curator looks), and 18+ stays 18+. (Deciding from the
// stored copy was unsafe: Blobs reads are eventually consistent, so a stale read
// of an older All-ages copy could have brought All ages back.)
//
// Body shapes:
//   { action:'create', ownerToken, piece:{id,title,tags,art,width,height,adult?} }
//   { action:'update', ownerToken, piece:{...} }     // owner or admin
//   { action:'delete', ownerToken, id }              // owner or admin
//
// Storage (store 'frostline'):
//   piece/<id> — the live, public piece (same shape as admin-authored pieces)
//   owner/<id> — sha256 hex of the owner token (who may edit/delete it)
//
// NOTE: default (eventual) Blobs reads — strong consistency is unavailable in
// this Lambda-compat runtime (no uncachedEdgeURL, verified on deploy preview).
// Lag is SAFE for authorization: a not-yet-visible owner read yields null,
// which can only DENY, never grant. The client optimistically shows its own
// just-published art while list() catches up.

import crypto from 'node:crypto';
import { connectLambda, getStore } from '@netlify/blobs';
import { verifyRequest, hasBearer } from './_auth.js';

const ID_RE = /^[A-Za-z0-9_.-]{1,200}$/;
const MAX_TITLE = 80;
const MAX_ART = 20000;       // chars — generous for text art, blocks abuse blobs
const MAX_TAGS = 8;
const MAX_TAG_LEN = 24;
const MAX_PIECES_PER_OWNER = 100;  // simple anti-spam cap on live pieces

// Narrow PROHIBITED-content screen — hard legal red lines only (terms that
// suggest minors alongside 18+ art). With no review queue, a match is
// REJECTED outright at submit time. This is NOT a maturity filter (that is the
// per-piece `adult` marker); only clearly-prohibited terms match.
const BLOCK_TERMS = [
  'child', 'children', 'kid', 'kids', 'minor', 'minors', 'underage',
  'preteen', 'pre-teen', 'loli', 'lolita', 'shota', 'jailbait', 'toddler',
  'infant', 'baby girl', 'baby boy', 'schoolgirl', 'schoolboy', 'cp',
];
function isProhibited(text) {
  const t = String(text || '').toLowerCase();
  return BLOCK_TERMS.some((w) =>
    new RegExp('(^|[^a-z0-9])' + w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '($|[^a-z0-9])').test(t));
}

/* wos112: the WoS-safety gate is REMOVED — its character whitelist was
 * heuristic and blocked a real user's art that works fine in game.
 * Publishing is ungated; curation + bug reports govern the gallery.
 * Only the invisible normalization below remains. */
/* Mirror of the client save path: NFC + spaces→NBSP + drop trailing blank
 * rows. Applied server-side so a direct API call can't skip normalization. */
function normalizeArt(a) {
  const art = String(a).normalize('NFC').replace(/ /g, '\u00A0');
  const lines = art.split('\n');
  const blank = (row) => [...row].every((c) => c === '\u00A0' || c === '\t' || c === ' ');
  while (lines.length && blank(lines[lines.length - 1])) lines.pop();
  return lines.join('\n');
}

const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');

function json(status, body) {
  return { statusCode: status, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
}

function validatePiece(p) {
  if (!p || typeof p !== 'object') return 'Missing piece';
  if (!ID_RE.test(p.id || '')) return 'Invalid id';
  if (typeof p.title !== 'string' || !p.title.trim() || p.title.length > MAX_TITLE) return 'Invalid title';
  if (typeof p.art !== 'string' || !p.art.trim() || p.art.length > MAX_ART) return 'Invalid art';
  if (p.tags != null) {
    if (!Array.isArray(p.tags) || p.tags.length > MAX_TAGS) return 'Invalid tags';
    for (const t of p.tags) {
      if (typeof t !== 'string' || !t.trim() || t.length > MAX_TAG_LEN) return 'Invalid tags';
    }
  }
  if (p.adult != null && typeof p.adult !== 'boolean') return 'Invalid adult';
  return null;
}

// wos135: who may say what about `adult`. Only the admin (curator) may mark art
// All ages; anyone may mark their own art 18+.
const ALL_AGES_REFUSED = 'Only a curator can mark art All ages';
/* The marker an update stores. `sent` is what the request said (true / false /
 * undefined), `prev` the stored record (or null — possibly STALE: an eventually
 * consistent read). A non-admin update never stores adult:false: 18+ when the
 * request or the stored copy says 18+, otherwise not sorted (undefined). */
function adultAfterUpdate(sent, prev, isAdmin) {
  if (isAdmin) {
    if (typeof sent === 'boolean') return sent;
    return prev && typeof prev.adult === 'boolean' ? prev.adult : undefined;
  }
  return sent === true || (prev && prev.adult === true) ? true : undefined;
}

// The exact public piece shape — identical to admin-authored pieces. Nothing
// else a submitter sends (draft, wosVerified, etc.) is honored.
function sanitizePiece(p) {
  return {
    id: p.id,
    title: p.title.trim(),
    tags: Array.isArray(p.tags) ? p.tags.map((t) => String(t).trim().toLowerCase()).filter(Boolean).slice(0, MAX_TAGS) : [],
    width: Number.isFinite(+p.width) ? Math.max(0, Math.min(500, Math.round(+p.width))) : 0,
    height: Number.isFinite(+p.height) ? Math.max(0, Math.min(500, Math.round(+p.height))) : 0,
    art: normalizeArt(p.art), // wos106: server-side normalization (NFC, NBSP, trim)
    wosVerified: false,
  };
}

export const handler = async (event) => {
  connectLambda(event);
  if (event.httpMethod !== 'POST') return json(405, { error: 'Method not allowed' });

  let body;
  try { body = JSON.parse(event.body || '{}'); }
  catch { return json(400, { error: 'Bad JSON' }); }

  const action = body.action;
  const token = typeof body.ownerToken === 'string' ? body.ownerToken : '';
  // The editor password (PBKDF2) is checked only when one was sent: an ordinary
  // submission carries no Authorization header and costs no password work.
  const isAdmin = hasBearer(event) ? await verifyRequest(event) : false;
  if (!isAdmin && (token.length < 16 || token.length > 128)) {
    return json(400, { error: 'Missing owner token' });
  }
  const ownerHash = token ? sha256(token) : null;

  try {
    const store = getStore('frostline');

    if (action === 'create') {
      const err = validatePiece(body.piece);
      if (err) return json(400, { error: err });
      const p = sanitizePiece(body.piece);

      // Public submissions live in the 'user-' id namespace (what the client's
      // newId() generates). Without this, a fresh/cleared Blob store would let
      // a direct request claim a curated bundled id (e.g. 'heart-small') that
      // exists only in art.js, shadowing the original. Admin is exempt.
      if (!isAdmin && !/^user-/.test(p.id)) {
        return json(400, { error: "Submission ids must start with 'user-'" });
      }
      // wos135: new art is never All ages on a visitor's word (not reviewed).
      const sentAdult = body.piece.adult;
      if (sentAdult === false && !isAdmin) return json(403, { error: ALL_AGES_REFUSED });
      const rec = typeof sentAdult === 'boolean' ? { ...p, adult: sentAdult } : p;

      if (isProhibited(p.title + '\n' + p.art + '\n' + p.tags.join(' '))) {
        return json(400, { error: 'This submission contains prohibited content and cannot be published' });
      }

      // id must be fresh — no hijacking a live id, and no reusing a TOMBSTONED
      // id (that would resurrect admin-deleted art under its old id).
      const [livePiece, tombstone] = await Promise.all([
        store.get(`piece/${p.id}`), store.get(`deleted/${p.id}`),
      ]);
      if (livePiece !== null || tombstone !== null) {
        return json(409, { error: 'That id already exists' });
      }

      // Anti-spam: cap how many live pieces one owner can publish.
      if (!isAdmin) {
        const { blobs } = await store.list({ prefix: 'owner/' });
        let mine = 0;
        await Promise.all((blobs || []).map(async ({ key }) => {
          const h = await store.get(key);
          if (h === ownerHash && (await store.get(`piece/${key.slice('owner/'.length)}`)) !== null) mine++;
        }));
        if (mine >= MAX_PIECES_PER_OWNER) {
          return json(429, { error: `Limit of ${MAX_PIECES_PER_OWNER} published pieces reached` });
        }
      }

      // DIRECT PUBLISH: the piece goes straight into the public library
      // (wos135: as 18+ — not sorted, or marked 18+ by its submitter).
      await Promise.all([
        store.set(`piece/${p.id}`, JSON.stringify(rec)),
        store.set(`owner/${p.id}`, ownerHash || 'admin'),
        store.delete(`deleted/${p.id}`),
      ]);
      return json(200, { ok: true, live: true });
    }

    if (action === 'update') {
      const err = validatePiece(body.piece);
      if (err) return json(400, { error: err });
      const p = sanitizePiece(body.piece);

      if (isProhibited(p.title + '\n' + p.art + '\n' + p.tags.join(' '))) {
        return json(400, { error: 'This update contains prohibited content and cannot be published' });
      }
      // wos135: an owner can never mark art All ages (only a curator can).
      const sentAdult = body.piece.adult;
      if (sentAdult === false && !isAdmin) return json(403, { error: ALL_AGES_REFUSED });

      // OWNERSHIP GATE: only the owner of this id (or the admin) may touch it.
      // The owner record is the authority — if it doesn't exist, nothing was
      // ever published under this id via submissions (404).
      const storedOwner = await store.get(`owner/${p.id}`);
      if (!isAdmin) {
        if (!storedOwner) return json(404, { error: 'Not found' });
        if (storedOwner !== ownerHash) return json(403, { error: 'Not your art' });
        // TOMBSTONE VETO: an admin delete removes piece/<id> and writes
        // deleted/<id> but leaves owner/<id> behind — owner auth alone must not
        // let the submitter update (resurrect) an id the admin removed.
        if ((await store.get(`deleted/${p.id}`)) !== null) {
          return json(410, { error: 'This art was removed' });
        }
      }
      // Preserve what the EDITOR decided across owner edits: the admin-granted
      // wosVerified badge and (wos121) the tabs the editor put this art in — an
      // owner fixing their art must not take it out of its categories, and a
      // submitter can never choose categories (sanitizePiece has no tabs).
      let prevVerified = false;
      let prevTabs = [];
      let prev = null;
      try {
        const prevRaw = await store.get(`piece/${p.id}`);
        if (prevRaw !== null) {
          prev = JSON.parse(prevRaw);
          prevVerified = !!prev.wosVerified;
          if (Array.isArray(prev.tabs)) prevTabs = prev.tabs.filter((t) => typeof t === 'string' && t).slice(0, 40);
        }
      } catch { prev = null; /* corrupt/missing previous record — treat as unverified, no tabs, not sorted */ }
      // wos135: the 18+ marker (see adultAfterUpdate — never All ages on an owner's word)
      const adult = adultAfterUpdate(sentAdult, prev && typeof prev === 'object' ? prev : null, isAdmin);
      const record = {
        ...p, wosVerified: prevVerified, ...(prevTabs.length ? { tabs: prevTabs } : {}),
        ...(typeof adult === 'boolean' ? { adult } : {}),
      };
      // NOTE: no tombstone clear here — only admin actions may undelete an id.
      await store.set(`piece/${p.id}`, JSON.stringify(record));
      return json(200, { ok: true, live: true });
    }

    if (action === 'delete') {
      const id = body.id;
      if (!ID_RE.test(id || '')) return json(400, { error: 'Invalid id' });
      const storedOwner = await store.get(`owner/${id}`);
      if (!isAdmin) {
        if (!storedOwner) return json(404, { error: 'Not found' });
        if (storedOwner !== ownerHash) return json(403, { error: 'Not your art' });
      }
      await Promise.all([
        store.delete(`piece/${id}`),
        store.delete(`owner/${id}`),
        store.set(`deleted/${id}`, String(Date.now())),  // tombstone
      ]);
      return json(200, { ok: true });
    }

    return json(400, { error: "action must be 'create', 'update' or 'delete'" });
  } catch (err) {
    return json(500, { error: 'Blob op failed', detail: String(err) });
  }
};
