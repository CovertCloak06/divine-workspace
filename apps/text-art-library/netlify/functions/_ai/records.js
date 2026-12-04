// Frostline AI Studio — shapes of the records in the `frostline-ai` store, and
// the sanitizers that every write goes through. Nothing from a request is stored
// without passing through one of these, so a record is always well formed no
// matter what a client (or an imported backup file) sent.

import crypto from 'node:crypto';
import { CATEGORIES, MODES, SYMMETRY } from '../../../ai/schema.js';
import { normalizeNewlines, segmentGraphemes, isBlankGrapheme, CONTROL_CHARS_RE } from '../../../ai/graphemes.js';
import { wosClassifyWidth } from '../../../ai/width-model.js';
import { AiError, CODES } from './errors.js';
import { isValidId } from './store.js';

export const MAX_REVISIONS = 50;
/* Written when a backup brings an artwork back without its history. A real
 * revision from the same backup is allowed to replace it. */
export const IMPORT_NOTE = 'Imported from backup';
export const MAX_TURNS = 200;
export const MAX_PROFILE_REFS = 12;

const LIMIT = { title: 80, description: 400, note: 200, tag: 24, tags: 8, turn: 2000, profileName: 60, profileNotes: 600 };

export function cleanText(v, max) {
  return String(v == null ? '' : v).replace(CONTROL_CHARS_RE, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
}

const bad = (message) => new AiError(CODES.BAD_REQUEST, message);

function cleanTags(tags) {
  const raw = Array.isArray(tags) ? tags : typeof tags === 'string' ? tags.split(',') : [];
  return [...new Set(raw.filter((t) => typeof t === 'string').map((t) => cleanText(t, LIMIT.tag).toLowerCase()).filter(Boolean))].slice(0, LIMIT.tags);
}

function rowIsBlank(row) {
  return segmentGraphemes(row).every(isBlankGrapheme);
}

/* Art is stored as the editor wrote it: line breaks unified and invisible
 * control characters removed (they only ever show up as stray boxes), and
 * trailing blank rows dropped. Spaces and indentation are left alone. */
export function cleanArt(value, maxChars) {
  if (typeof value !== 'string') throw bad('art is required.');
  let rows = normalizeNewlines(value).replace(CONTROL_CHARS_RE, '').split('\n');
  while (rows.length && rowIsBlank(rows[rows.length - 1])) rows.pop();
  const art = rows.join('\n');
  if (!rows.some((r) => !rowIsBlank(r))) throw bad('The artwork is empty.');
  if (art.length > maxChars) throw bad(`The artwork is ${art.length} characters; the limit is ${maxChars}.`);
  return art;
}

export function artHash(art) {
  return crypto.createHash('sha256').update(String(art)).digest('hex').slice(0, 16);
}

/* Size as Frostline measures it: widest row in graphemes, row count; plus the
 * (heuristic) chat-width classification from the shared width model. */
export function measureArt(art) {
  const rows = art.split('\n');
  let width = 0;
  for (const r of rows) width = Math.max(width, segmentGraphemes(r).length);
  const w = wosClassifyWidth(art);
  return { width, height: rows.length, wos: { level: w.level, width: w.width, basis: 'heuristic' } };
}

/* ------------------------------------------------------------------ artwork */

function cleanSource(src) {
  const s = src && typeof src === 'object' ? src : {};
  const kinds = ['generate', 'refine', 'image', 'manual', 'import', 'duplicate'];
  const id = (v) => (isValidId(v) ? v : null);
  return {
    kind: kinds.includes(s.kind) ? s.kind : 'manual',
    prompt: cleanText(s.prompt, 400),
    jobId: id(s.jobId),
    variation: Number.isInteger(s.variation) && s.variation >= 0 && s.variation < 20 ? s.variation : null,
    conversationId: id(s.conversationId),
    styleProfileId: id(s.styleProfileId),
    referenceIds: (Array.isArray(s.referenceIds) ? s.referenceIds : []).filter(isValidId).slice(0, 8),
    duplicatedFrom: id(s.duplicatedFrom),
    model: cleanText(s.model, 80),
  };
}

/* The user-editable part of an artwork. */
export function sanitizeArtworkInput(input, { maxChars }) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw bad('artwork must be an object.');
  const title = cleanText(input.title, LIMIT.title);
  if (!title) throw bad('A title is required.');
  const category = cleanText(input.category, 24).toLowerCase();
  return {
    title,
    description: cleanText(input.description, LIMIT.description),
    category: CATEGORIES.includes(category) ? category : 'other',
    tags: cleanTags(input.tags),
    art: cleanArt(input.art, maxChars),
    mode: MODES.includes(input.mode) ? input.mode : 'mixed',
    source: cleanSource(input.source),
  };
}

/* What changed between two versions decides whether a new revision is written. */
export function contentChanged(a, b) {
  return ['title', 'description', 'category', 'mode', 'art'].some((k) => a[k] !== b[k])
    || JSON.stringify(a.tags) !== JSON.stringify(b.tags);
}

export function buildArtwork({ id, input, existing, now, revision }) {
  const m = measureArt(input.art);
  const hash = artHash(input.art);
  const prevVerified = existing && existing.verification && existing.verification.state === 'verified'
    && existing.verification.artHash === hash;
  return {
    id,
    version: existing ? existing.version + 1 : 1,
    revision,
    title: input.title,
    description: input.description,
    category: input.category,
    tags: input.tags,
    art: input.art,
    mode: input.mode,
    width: m.width,
    height: m.height,
    wos: m.wos,
    artHash: hash,
    // A verification vouches for ONE exact text. Change the art and it lapses.
    verification: prevVerified ? existing.verification : { state: 'unverified', at: null, note: '', artHash: null },
    // A plain manual edit keeps where the piece came from; a refine/generate save records its own origin.
    source: existing && input.source.kind === 'manual' ? existing.source : input.source,
    publishedPieceId: existing ? existing.publishedPieceId : null,
    publishedAt: existing ? existing.publishedAt : null,
    publishedArtHash: existing ? existing.publishedArtHash : null,
    createdAt: existing ? existing.createdAt : now,
    updatedAt: now,
  };
}

/* Small form for lists: no full art, just enough to draw a thumbnail. */
export function summarizeArtwork(a, favorite) {
  const preview = a.art.split('\n').slice(0, 8).join('\n').slice(0, 600);
  return {
    id: a.id,
    title: a.title,
    description: a.description,
    category: a.category,
    tags: a.tags,
    mode: a.mode,
    width: a.width,
    height: a.height,
    wos: a.wos,
    verification: { state: a.verification && a.verification.state === 'verified' && a.verification.artHash === a.artHash ? 'verified' : 'unverified' },
    published: a.publishedPieceId ? { pieceId: a.publishedPieceId, current: a.publishedArtHash === a.artHash } : null,
    favorite: Boolean(favorite),
    version: a.version,
    revision: a.revision,
    createdAt: a.createdAt,
    updatedAt: a.updatedAt,
    preview,
  };
}

export function buildRevision(artwork, { n, now, note, restoredFrom = null }) {
  return {
    n,
    at: now,
    title: artwork.title,
    description: artwork.description,
    category: artwork.category,
    tags: artwork.tags,
    mode: artwork.mode,
    art: artwork.art,
    note: cleanText(note, LIMIT.note),
    restoredFrom,
  };
}

export function sanitizeRevisionInput(r, { maxChars }) {
  if (!r || typeof r !== 'object') throw bad('revision must be an object.');
  const n = Number(r.n);
  if (!Number.isInteger(n) || n < 1 || n > 1_000_000) throw bad('revision number is invalid.');
  const base = sanitizeArtworkInput(r, { maxChars });
  return {
    n,
    at: Number.isFinite(Number(r.at)) ? Number(r.at) : 0,
    title: base.title,
    description: base.description,
    category: base.category,
    tags: base.tags,
    mode: base.mode,
    art: base.art,
    note: cleanText(r.note, LIMIT.note),
    restoredFrom: Number.isInteger(r.restoredFrom) ? r.restoredFrom : null,
  };
}

/* ------------------------------------------------------------ conversations */

export function sanitizeTurns(turns) {
  if (!Array.isArray(turns)) throw bad('turns must be a list.');
  const out = [];
  for (const t of turns.slice(0, MAX_TURNS)) {
    if (!t || (t.role !== 'user' && t.role !== 'assistant') || typeof t.content !== 'string') continue;
    const content = cleanText(t.content, LIMIT.turn);
    if (!content) continue;
    out.push({
      role: t.role,
      content,
      at: Number.isFinite(Number(t.at)) ? Number(t.at) : 0,
      artworkId: isValidId(t.artworkId) ? t.artworkId : null,
      jobId: isValidId(t.jobId) ? t.jobId : null,
      variation: Number.isInteger(t.variation) && t.variation >= 0 && t.variation < 20 ? t.variation : null,
    });
  }
  return out;
}

export function sanitizeConversationImport(c) {
  if (!c || typeof c !== 'object') throw bad('conversation must be an object.');
  if (!isValidId(c.id)) throw bad('conversation id is invalid.');
  return {
    id: c.id,
    title: cleanText(c.title, LIMIT.title) || 'Conversation',
    artworkId: isValidId(c.artworkId) ? c.artworkId : null,
    createdAt: Number.isFinite(Number(c.createdAt)) ? Number(c.createdAt) : 0,
    updatedAt: Number.isFinite(Number(c.updatedAt)) ? Number(c.updatedAt) : 0,
    turns: sanitizeTurns(c.turns || []),
  };
}

/* ----------------------------------------------------------- style profiles */

function cleanPalette(p) {
  const seen = new Set();
  const out = [];
  for (const tok of Array.isArray(p) ? p : []) {
    if (typeof tok !== 'string' || !tok || segmentGraphemes(tok).length > 12 || seen.has(tok)) continue;
    seen.add(tok);
    out.push(tok);
    if (out.length >= 400) break;
  }
  return out;
}

function cleanDefaults(d) {
  const src = d && typeof d === 'object' ? d : {};
  const int = (v, min, max) => (Number.isFinite(Number(v)) ? Math.max(min, Math.min(max, Math.round(Number(v)))) : undefined);
  const out = {};
  if (MODES.includes(src.mode)) out.mode = src.mode;
  if (SYMMETRY.includes(src.symmetry)) out.symmetry = src.symmetry;
  for (const [k, lo, hi] of [['width', 8, 60], ['height', 3, 40], ['complexity', 1, 5], ['detail', 1, 5], ['variations', 1, 5]]) {
    const v = int(src[k], lo, hi);
    if (v !== undefined) out[k] = v;
  }
  return out;
}

function cleanFingerprint(fp) {
  if (!fp || typeof fp !== 'object' || Array.isArray(fp)) return null;
  const num = (v, min, max) => (Number.isFinite(Number(v)) ? Math.max(min, Math.min(max, Number(v))) : 0);
  const composition = {};
  if (fp.composition && typeof fp.composition === 'object') {
    for (const k of Object.keys(fp.composition).slice(0, 12)) composition[cleanText(k, 12)] = num(fp.composition[k], 0, 1);
  }
  return {
    count: Math.round(num(fp.count, 0, 500)),
    avgInk: num(fp.avgInk, 0, 1),
    avgSymmetry: num(fp.avgSymmetry, 0, 1),
    avgCols: Math.round(num(fp.avgCols, 0, 200)),
    avgRows: Math.round(num(fp.avgRows, 0, 200)),
    complexity: Math.round(num(fp.complexity, 1, 5)),
    composition,
    topChars: (Array.isArray(fp.topChars) ? fp.topChars : []).slice(0, 14)
      .map((c) => ({ ch: segmentGraphemes(String((c && c.ch) || ''))[0] || '', share: num(c && c.share, 0, 1) }))
      .filter((c) => c.ch),
  };
}

export function sanitizeProfileInput(p) {
  if (!p || typeof p !== 'object' || Array.isArray(p)) throw bad('profile must be an object.');
  const name = cleanText(p.name, LIMIT.profileName);
  if (!name) throw bad('A profile needs a name.');
  return {
    name,
    notes: cleanText(p.notes, LIMIT.profileNotes),
    referenceIds: [...new Set((Array.isArray(p.referenceIds) ? p.referenceIds : []).filter(isValidId))].slice(0, MAX_PROFILE_REFS),
    palette: cleanPalette(p.palette),
    defaults: cleanDefaults(p.defaults),
    fingerprint: cleanFingerprint(p.fingerprint),
  };
}

/* ----------------------------------------------------------------- settings */

export function sanitizeSettings(s) {
  if (!s || typeof s !== 'object' || Array.isArray(s)) throw bad('settings must be an object.');
  const out = {};
  if ('defaults' in s) out.defaults = cleanDefaults(s.defaults);
  if ('palette' in s) out.palette = cleanPalette(s.palette);
  if ('paletteStrict' in s) out.paletteStrict = s.paletteStrict === true;
  if ('autoReferences' in s) out.autoReferences = s.autoReferences !== false;
  if ('referenceCount' in s) {
    const n = Number(s.referenceCount);
    if (Number.isFinite(n)) out.referenceCount = Math.max(0, Math.min(5, Math.round(n)));
  }
  for (const k of ['lastProfileId', 'lastConversationId']) {
    if (k in s) out[k] = isValidId(s[k]) ? s[k] : null;
  }
  return out;
}
