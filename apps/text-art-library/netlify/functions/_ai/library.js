// Frostline AI Studio — actions of POST /ai-library.
//
// The AI library is independent of the main Frostline library: its own Blob
// store, its own records, its own backup. Nothing is ever copied into the main
// library from here; publishing is a deliberate act the editor performs in the
// browser through the normal editor (the server only records that it happened).
//
// Every action receives (body, ctx) where ctx = { store, now, cfg } and returns a
// plain object that is merged into { ok: true, ... }.

import { readConfig, publicConfig } from './config.js';
import { AiError, CODES } from './errors.js';
import { createProvider } from './provider.js';
import { readUsage } from './usage.js';
import { clip } from '../../../ai/sanitize.js';
import { pollJob } from './jobs.js';
import {
  KEY, PREFIX, STORE_NAME, getJSON, putJSON, listKeys, mapLimit, newId, isValidId, pause,
} from './store.js';
import {
  MAX_REVISIONS, MAX_REVISION_NUMBER, TITLE_LIMIT, MAX_TURNS, IMPORT_NOTE, cleanText, sanitizeArtworkInput, buildArtwork, summarizeArtwork,
  buildRevision, sanitizeRevisionInput, contentChanged, sanitizeTurns, sanitizeConversationImport,
  sanitizeProfileInput, sanitizeSettings,
} from './records.js';

const bad = (message) => new AiError(CODES.BAD_REQUEST, message);
const notFound = (what) => new AiError(CODES.NOT_FOUND, `${what} was not found.`);

function needId(body, field = 'id') {
  if (!isValidId(body[field])) throw bad(`${field} is missing or invalid.`);
  return body[field];
}

/* The version the browser says it was looking at: null when it did not say. */
function expectedVersionOf(body) {
  if (body.expectedVersion == null) return null;
  const n = Number(body.expectedVersion);
  if (!Number.isInteger(n)) throw bad('expectedVersion must be a whole number.');
  return n;
}

/* Optimistic concurrency: when the browser says which version it was looking at and the
 * record has moved on, refuse instead of silently overwriting someone else's change. */
function checkVersion(record, expected) {
  if (expected != null && record.version !== expected) {
    throw new AiError(CODES.CONFLICT, 'This artwork was changed somewhere else. Reload it to see the latest version.', { details: { current: record } });
  }
}

/* Revision keys sorted by their number, oldest first. */
const revisionNumber = (key) => Number(key.slice(key.lastIndexOf('/') + 1));
const byRevision = (keys) => keys.slice().sort((a, b) => revisionNumber(a) - revisionNumber(b));

/* ------------------------------------------------------------------ status */

async function status(body, { store, now, cfg }) {
  const pub = publicConfig(cfg);
  let probe = null;
  if (body.probe === true && cfg.configured) {
    probe = await createProvider(cfg).checkModel({ timeoutMs: 12_000 });
  }
  return { status: { ...pub, store: STORE_NAME, serverTime: now, usageNow: await readUsage(store, cfg.usage, now), probe } };
}

async function job(body, { store, now }) {
  const found = await pollJob(store, needId(body), { now });
  if (!found) throw notFound('That job');
  return { job: found };
}

/* ------------------------------------------------------------------ artwork */

async function loadArtwork(store, id) {
  const a = await getJSON(store, KEY.artwork(id));
  if (!a) throw notFound('That artwork');
  return a;
}

/* Reads an artwork the caller last saw at `minVersion` (null: any). Blobs reads are eventually
 * consistent, so right after a save an OLDER copy can still come back, and building on it would
 * overwrite the newer text or reuse a revision number. Versions only ever go up, so a copy older
 * than the caller's is certainly stale: wait for the newer one, and if it does not arrive, ask the
 * caller to try again rather than risk their data. */
async function loadFresh(store, id, minVersion, sleep = pause) {
  let a = await getJSON(store, KEY.artwork(id));
  for (let i = 0; a && minVersion != null && a.version < minVersion && i < 4; i++) {
    await sleep(500 * (i + 1));
    a = await getJSON(store, KEY.artwork(id));
  }
  if (a && minVersion != null && a.version < minVersion) {
    throw new AiError(CODES.STALE, 'The library is still catching up with your last save. Wait a few seconds and try again.', { retryable: true });
  }
  return a;
}

/* Housekeeping after a save. The save has already happened, so a failure here must not make it
 * look as though it did not (the editor would save again and get a second copy). */
async function pruneRevisions(store, id) {
  try {
    const keys = byRevision(await listKeys(store, KEY.revisionPrefix(id)));
    for (const old of keys.slice(0, Math.max(0, keys.length - MAX_REVISIONS))) await store.delete(old);
  } catch { /* the next save tidies up */ }
}

/* Create or update. Writes the revision before the artwork, so a failure in
 * between can only leave a harmless extra revision, never a missing one. */
async function writeArtwork(store, { id, input, expectedVersion, note, restoredFrom = null, now, sleep }) {
  const existing = await loadFresh(store, id, expectedVersion, sleep);
  if (expectedVersion != null) {
    if (!existing) throw notFound('That artwork');
    checkVersion(existing, expectedVersion);
  }
  let revision = existing ? existing.revision : 0;
  const draft = buildArtwork({ id, input, existing, now, revision });
  const changed = !existing || contentChanged(existing, draft);
  if (changed) {
    revision += 1;
    if (revision > MAX_REVISION_NUMBER) {
      throw new AiError(CODES.CONFLICT, 'This artwork has used up its history numbers. Duplicate it to carry on from here.');
    }
    draft.revision = revision;
    await putJSON(store, KEY.revision(id, revision), buildRevision(draft, { n: revision, now, note: note || (existing ? 'Edited' : 'Created'), restoredFrom }));
  }
  await putJSON(store, KEY.artwork(id), draft);
  if (changed) await pruneRevisions(store, id);
  return draft;
}

async function save(body, { store, now, cfg, sleep }) {
  const raw = body.artwork;
  if (!raw || typeof raw !== 'object') throw bad('artwork is required.');
  const input = sanitizeArtworkInput(raw, cfg.limits);
  let id = raw.id;
  if (id != null && !isValidId(id)) throw bad('artwork id is invalid.');
  if (id == null) id = newId('ai', now);
  const artwork = await writeArtwork(store, { id, input, expectedVersion: expectedVersionOf(body), note: body.note, now, sleep });
  return { artwork };
}

async function get(body, { store }) {
  const id = needId(body);
  const [artwork, fav] = await Promise.all([loadArtwork(store, id), store.get(KEY.favorite(id))]);
  return { artwork, favorite: fav != null };
}

async function list(body, { store }) {
  const keys = await listKeys(store, PREFIX.artwork);
  const favs = new Set((await listKeys(store, PREFIX.favorite)).map((k) => k.slice(PREFIX.favorite.length)));
  const all = (await mapLimit(keys, 10, (k) => getJSON(store, k))).filter(Boolean);
  const q = cleanText(body.q, 80).toLowerCase();
  let items = all.filter((a) => {
    if (body.category && a.category !== body.category) return false;
    if (body.favorite === true && !favs.has(a.id)) return false;
    const verified = a.verification && a.verification.state === 'verified' && a.verification.artHash === a.artHash;
    if (body.verified === true && !verified) return false;
    if (body.verified === false && verified) return false;
    if (body.published === true && !a.publishedPieceId) return false;
    if (body.published === false && a.publishedPieceId) return false;
    if (q && !`${a.title} ${a.description} ${a.tags.join(' ')}`.toLowerCase().includes(q)) return false;
    return true;
  });
  items.sort((x, y) => y.updatedAt - x.updatedAt || x.id.localeCompare(y.id));
  const total = items.length;
  const offset = Math.max(0, Number(body.offset) || 0);
  const limit = Math.max(1, Math.min(200, Number(body.limit) || 60));
  items = items.slice(offset, offset + limit);
  return { items: items.map((a) => summarizeArtwork(a, favs.has(a.id))), total, offset, limit };
}

async function remove(body, { store }) {
  const id = needId(body);
  await loadArtwork(store, id);
  const revs = await listKeys(store, KEY.revisionPrefix(id));
  await Promise.all([store.delete(KEY.artwork(id)), store.delete(KEY.favorite(id)), ...revs.map((k) => store.delete(k))]);
  return { deleted: id, revisionsRemoved: revs.length };
}

async function duplicate(body, { store, now, cfg, sleep }) {
  const src = await loadArtwork(store, needId(body));
  const input = sanitizeArtworkInput({
    ...src,
    title: `${clip(src.title, TITLE_LIMIT - ' (copy)'.length).trimEnd()} (copy)`,       // room for the suffix, so it is never cut off
    source: { ...src.source, kind: 'duplicate', duplicatedFrom: src.id },
  }, cfg.limits);
  const artwork = await writeArtwork(store, { id: newId('ai', now), input, note: `Duplicated from "${src.title}"`, now, sleep });
  return { artwork };
}

async function favorite(body, { store, now }) {
  const id = needId(body);
  await loadArtwork(store, id);
  if (body.value === false) await store.delete(KEY.favorite(id));
  else await putJSON(store, KEY.favorite(id), { at: now });
  return { id, favorite: body.value !== false };
}

/* "I pasted this into Whiteout Survival and it looked right." Bound to the exact
 * text: any later edit withdraws it (see buildArtwork). */
async function verify(body, { store, now, sleep }) {
  const expected = expectedVersionOf(body);
  const a = await loadFresh(store, needId(body), expected, sleep);
  if (!a) throw notFound('That artwork');
  checkVersion(a, expected);
  const verified = body.state === 'verified';
  a.verification = verified
    ? { state: 'verified', at: now, note: cleanText(body.note, 200), artHash: a.artHash }
    : { state: 'unverified', at: null, note: '', artHash: null };
  a.version += 1;
  a.updatedAt = now;
  await putJSON(store, KEY.artwork(a.id), a);
  return { artwork: a };
}

async function markPublished(body, { store, now, sleep }) {
  const expected = expectedVersionOf(body);
  const a = await loadFresh(store, needId(body), expected, sleep);
  if (!a) throw notFound('That artwork');
  checkVersion(a, expected);
  const pieceId = needId(body, 'pieceId');
  a.publishedPieceId = pieceId;
  a.publishedAt = now;
  a.publishedArtHash = a.artHash;
  a.version += 1;
  a.updatedAt = now;
  await putJSON(store, KEY.artwork(a.id), a);
  return { artwork: a };
}

/* ---------------------------------------------------------------- revisions */

async function revisions(body, { store }) {
  const id = needId(body);
  const keys = byRevision(await listKeys(store, KEY.revisionPrefix(id))).reverse();
  const items = (await mapLimit(keys, 10, (k) => getJSON(store, k))).filter(Boolean).map((r) => ({
    n: r.n, at: r.at, title: r.title, note: r.note, restoredFrom: r.restoredFrom,
    preview: r.art.split('\n').slice(0, 4).join('\n').slice(0, 300),
  }));
  return { items };
}

async function revision(body, { store }) {
  const r = await getJSON(store, KEY.revision(needId(body), Number(body.n)));
  if (!r) throw notFound('That revision');
  return { revision: r };
}

async function restore(body, { store, now, cfg, sleep }) {
  const id = needId(body);
  const n = Number(body.n);
  const [current, rev] = await Promise.all([loadArtwork(store, id), getJSON(store, KEY.revision(id, n))]);
  if (!rev) throw notFound('That revision');
  const input = sanitizeArtworkInput({ ...rev, source: current.source }, cfg.limits);
  const artwork = await writeArtwork(store, { id, input, expectedVersion: expectedVersionOf(body), note: `Restored revision ${n}`, restoredFrom: n, now, sleep });
  return { artwork };
}

/* ------------------------------------------------------------ conversations */

async function conversationList(_body, { store }) {
  const keys = await listKeys(store, PREFIX.conversation);
  const all = (await mapLimit(keys, 10, (k) => getJSON(store, k))).filter(Boolean);
  all.sort((a, b) => b.updatedAt - a.updatedAt);
  return {
    items: all.slice(0, 100).map((c) => ({
      id: c.id, title: c.title, artworkId: c.artworkId, updatedAt: c.updatedAt, turns: c.turns.length,
    })),
  };
}

async function conversationGet(body, { store }) {
  const c = await getJSON(store, KEY.conversation(needId(body)));
  if (!c) throw notFound('That conversation');
  return { conversation: c };
}

/* Creates the conversation on first use and appends afterwards, so the browser
 * only ever sends the NEW turns. */
async function conversationAppend(body, { store, now }) {
  const turns = sanitizeTurns(body.turns || []);
  if (!turns.length) throw bad('There were no turns to add.');
  let c = null;
  if (body.id != null) {
    const id = needId(body);
    c = await getJSON(store, KEY.conversation(id));
    if (!c) c = { id, title: '', artworkId: null, createdAt: now, updatedAt: now, turns: [] };
  } else {
    c = { id: newId('chat', now), title: '', artworkId: null, createdAt: now, updatedAt: now, turns: [] };
  }
  c.turns = c.turns.concat(turns).slice(-MAX_TURNS);
  if (!c.title) c.title = cleanText(body.title, 80) || cleanText((turns.find((t) => t.role === 'user') || turns[0]).content, 60);
  if (isValidId(body.artworkId)) c.artworkId = body.artworkId;
  c.updatedAt = now;
  await putJSON(store, KEY.conversation(c.id), c);
  return { conversation: { id: c.id, title: c.title, artworkId: c.artworkId, updatedAt: c.updatedAt, turns: c.turns.length } };
}

async function conversationDelete(body, { store }) {
  const id = needId(body);
  if ((await store.get(KEY.conversation(id))) == null) throw notFound('That conversation');
  await store.delete(KEY.conversation(id));
  return { deleted: id };
}

/* ----------------------------------------------------------- style profiles */

async function profileList(_body, { store }) {
  const keys = await listKeys(store, PREFIX.profile);
  const all = (await mapLimit(keys, 10, (k) => getJSON(store, k))).filter(Boolean);
  all.sort((a, b) => a.name.localeCompare(b.name));
  return { items: all };
}

async function profileSave(body, { store, now }) {
  const input = sanitizeProfileInput(body.profile);
  const id = body.profile.id == null ? newId('style', now) : (isValidId(body.profile.id) ? body.profile.id : (() => { throw bad('profile id is invalid.'); })());
  const existing = await getJSON(store, KEY.profile(id));
  if (body.expectedVersion != null && (!existing || existing.version !== Number(body.expectedVersion))) {
    throw new AiError(CODES.CONFLICT, 'This style was changed somewhere else.', { details: { current: existing } });
  }
  const profile = { id, version: existing ? existing.version + 1 : 1, ...input, createdAt: existing ? existing.createdAt : now, updatedAt: now };
  await putJSON(store, KEY.profile(id), profile);
  return { profile };
}

async function profileDelete(body, { store }) {
  const id = needId(body);
  if ((await store.get(KEY.profile(id))) == null) throw notFound('That style');
  await store.delete(KEY.profile(id));
  return { deleted: id };
}

/* ----------------------------------------------------------------- settings */

async function settingsGet(_body, { store }) {
  return { settings: (await getJSON(store, KEY.settings('prefs'))) || {} };
}

async function settingsSet(body, { store }) {
  const patch = sanitizeSettings(body.settings);
  const merged = { ...((await getJSON(store, KEY.settings('prefs'))) || {}), ...patch };
  await putJSON(store, KEY.settings('prefs'), merged);
  return { settings: merged };
}

/* ----------------------------------------------------------- export / import */

const PAGE = 25;
const SECTIONS = ['artwork', 'conversations', 'profiles', 'favorites', 'settings'];

/* The browser assembles a backup file from these pages (and one `revisions`
 * call per artwork), so no single response grows without bound. */
async function exportPart(body, { store }) {
  const section = body.section;
  if (section === 'revisions') {
    const id = needId(body);
    const keys = byRevision(await listKeys(store, KEY.revisionPrefix(id)));
    return { section, id, items: (await mapLimit(keys, 10, (k) => getJSON(store, k))).filter(Boolean) };
  }
  if (!SECTIONS.includes(section)) throw bad(`section must be one of: ${[...SECTIONS, 'revisions'].join(', ')}.`);
  if (section === 'settings') return { section, items: [(await getJSON(store, KEY.settings('prefs'))) || {}], total: 1, nextOffset: null };
  const prefix = { artwork: PREFIX.artwork, conversations: PREFIX.conversation, profiles: PREFIX.profile, favorites: PREFIX.favorite }[section];
  const keys = (await listKeys(store, prefix)).sort();
  const offset = Math.max(0, Number(body.offset) || 0);
  const slice = keys.slice(offset, offset + PAGE);
  const items = section === 'favorites'
    ? slice.map((k) => k.slice(prefix.length))
    : (await mapLimit(slice, 10, (k) => getJSON(store, k))).filter(Boolean);
  return { section, items, total: keys.length, nextOffset: offset + PAGE < keys.length ? offset + PAGE : null };
}

/* Everything is re-sanitised on the way in, exactly as for a normal save, so a
 * damaged or hand-edited backup cannot put a malformed record in the store. */
async function importPart(body, { store, now, cfg }) {
  const section = body.section;
  if (!Array.isArray(body.items)) throw bad('items must be a list.');
  if (body.items.length > PAGE * 2) throw bad(`Too many items in one import call (${body.items.length}; the most is ${PAGE * 2}). Send them in smaller pages.`);
  const items = body.items;
  const overwrite = body.overwrite === true;
  let imported = 0;
  const skipped = [];
  const rejected = [];

  if (section === 'artwork') {
    for (const raw of items) {
      try {
        if (!raw || !isValidId(raw.id)) throw bad('id is invalid.');
        const existing = await getJSON(store, KEY.artwork(raw.id));
        if (existing && !overwrite) { skipped.push(raw.id); continue; }
        const input = sanitizeArtworkInput({ ...raw, source: { ...(raw.source || {}), kind: 'import' } }, cfg.limits);
        // Keep the revision counter the backup recorded (never lower than what is
        // already here), so a later save cannot overwrite an imported revision.
        const claimed = Number.isInteger(raw.revision) && raw.revision >= 1 && raw.revision < MAX_REVISION_NUMBER ? raw.revision : 1;
        const rec = buildArtwork({ id: raw.id, input, existing: null, now, revision: Math.max(claimed, existing ? existing.revision : 1) });
        rec.version = existing ? existing.version + 1 : 1;
        // Replacing an artwork with different content gives that content a revision of its own;
        // otherwise the newest entry in its history would still show the text it replaced.
        if (existing && contentChanged(existing, rec) && rec.revision < MAX_REVISION_NUMBER) rec.revision += 1;
        rec.createdAt = Number(raw.createdAt) > 0 ? Number(raw.createdAt) : now;
        const v = raw.verification;
        if (v && v.state === 'verified' && v.artHash === rec.artHash) {
          rec.verification = { state: 'verified', at: Number(v.at) || now, note: cleanText(v.note, 200), artHash: rec.artHash };
        }
        if (isValidId(raw.publishedPieceId)) {
          rec.publishedPieceId = raw.publishedPieceId;
          rec.publishedAt = Number(raw.publishedAt) || now;
          rec.publishedArtHash = /^[0-9a-f]{16}$/.test(String(raw.publishedArtHash)) ? raw.publishedArtHash : rec.artHash;
        }
        await putJSON(store, KEY.artwork(rec.id), rec);
        // The current content always has a revision, so history is never empty.
        if ((await store.get(KEY.revision(rec.id, rec.revision))) == null) {
          await putJSON(store, KEY.revision(rec.id, rec.revision), buildRevision(rec, { n: rec.revision, now, note: IMPORT_NOTE }));
        }
        imported += 1;
      } catch (err) { rejected.push({ id: raw && raw.id, reason: err instanceof AiError ? err.message : 'invalid record' }); }
    }
  } else if (section === 'revisions') {
    const id = needId(body, 'artworkId');
    const art = await getJSON(store, KEY.artwork(id));
    if (!art) {
      // Its artwork was skipped or rejected earlier in this restore: report it, and let the rest carry on.
      return { section, imported: 0, skipped: [], rejected: [{ id, reason: 'its artwork is not in the library, so its history was not restored' }] };
    }
    let highest = art.revision;
    for (const raw of items) {
      try {
        const rev = sanitizeRevisionInput(raw, cfg.limits);
        const there = await getJSON(store, KEY.revision(id, rev.n));
        if (there && !overwrite && there.note !== IMPORT_NOTE) { skipped.push(rev.n); continue; }
        await putJSON(store, KEY.revision(id, rev.n), rev);
        highest = Math.max(highest, rev.n);
        imported += 1;
      } catch (err) { rejected.push({ n: raw && raw.n, reason: err instanceof AiError ? err.message : 'invalid record' }); }
    }
    if (highest > art.revision) await putJSON(store, KEY.artwork(id), { ...art, revision: highest });
    if (imported) await pruneRevisions(store, id);
  } else if (section === 'conversations') {
    for (const raw of items) {
      try {
        const c = sanitizeConversationImport(raw);
        if (!overwrite && (await store.get(KEY.conversation(c.id))) != null) { skipped.push(c.id); continue; }
        await putJSON(store, KEY.conversation(c.id), c);
        imported += 1;
      } catch (err) { rejected.push({ id: raw && raw.id, reason: err instanceof AiError ? err.message : 'invalid record' }); }
    }
  } else if (section === 'profiles') {
    for (const raw of items) {
      try {
        if (!raw || !isValidId(raw.id)) throw bad('id is invalid.');
        if (!overwrite && (await store.get(KEY.profile(raw.id))) != null) { skipped.push(raw.id); continue; }
        await putJSON(store, KEY.profile(raw.id), { id: raw.id, version: 1, ...sanitizeProfileInput(raw), createdAt: Number(raw.createdAt) || now, updatedAt: now });
        imported += 1;
      } catch (err) { rejected.push({ id: raw && raw.id, reason: err instanceof AiError ? err.message : 'invalid record' }); }
    }
  } else if (section === 'favorites') {
    for (const id of items) {
      if (isValidId(id) && (await store.get(KEY.artwork(id))) != null) { await putJSON(store, KEY.favorite(id), { at: now }); imported += 1; }
      else rejected.push({ id, reason: 'no such artwork' });
    }
  } else if (section === 'settings') {
    const patch = sanitizeSettings(items[0] || {});
    await putJSON(store, KEY.settings('prefs'), { ...((await getJSON(store, KEY.settings('prefs'))) || {}), ...patch });
    imported = 1;
  } else {
    throw bad(`section must be one of: ${[...SECTIONS, 'revisions'].join(', ')}.`);
  }
  return { section, imported, skipped, rejected };
}

/* ----------------------------------------------------------------- dispatch */

const ACTIONS = {
  status,
  job,
  list,
  get,
  save,
  delete: remove,
  duplicate,
  favorite,
  verify,
  'mark-published': markPublished,
  revisions,
  revision,
  restore,
  'conversation-list': conversationList,
  'conversation-get': conversationGet,
  'conversation-append': conversationAppend,
  'conversation-delete': conversationDelete,
  'profile-list': profileList,
  'profile-save': profileSave,
  'profile-delete': profileDelete,
  'settings-get': settingsGet,
  'settings-set': settingsSet,
  export: exportPart,
  import: importPart,
};

export const ACTION_NAMES = Object.keys(ACTIONS);

export async function dispatch(body, store, now = Date.now(), deps = {}) {
  const fn = typeof body.action === 'string' && Object.prototype.hasOwnProperty.call(ACTIONS, body.action) ? ACTIONS[body.action] : null;
  if (!fn) throw bad(`Unknown action. Use one of: ${ACTION_NAMES.join(', ')}.`);
  return fn(body, { store, now, cfg: readConfig(process.env), sleep: deps.sleep || pause });
}
