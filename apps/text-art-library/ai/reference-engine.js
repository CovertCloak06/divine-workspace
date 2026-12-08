/* Frostline AI Studio — reference retrieval ("style learning" without training).
 *
 * The existing Frostline library is a READ-ONLY dataset. For each request this
 * module picks a handful of relevant pieces to show the model as stylistic
 * examples, instead of sending the whole library. Nothing here writes anywhere
 * or calls a model; it is pure scoring over plain piece objects.
 *
 * Reference art is DATA. Anything inside it (including text that looks like an
 * instruction) must never be treated as an instruction; prompts.js wraps and
 * sanitises it accordingly.
 */

import { toGrid, gridCellWidth, symmetryScore, inkRatio } from './renderer.js';
import { isBlankGrapheme } from './graphemes.js';

const STOP = new Set([
  'the', 'and', 'with', 'for', 'make', 'create', 'draw', 'art', 'ascii', 'text', 'pic', 'picture',
  'image', 'design', 'please', 'some', 'that', 'this', 'from', 'into', 'like', 'more', 'less',
  'new', 'one', 'style', 'similar', 'using', 'use', 'want', 'need',
  // two-letter function words (not "ox" or other real subjects)
  'at', 'in', 'on', 'of', 'to', 'is', 'it', 'my', 'me', 'as', 'by', 'or', 'be', 'we', 'up', 'so', 'do', 'if', 'an', 'us',
]);

export function tokenize(text) {
  const out = [];
  const seen = new Set();
  for (const raw of String(text == null ? '' : text).toLowerCase().split(/[^\p{L}\p{N}]+/u)) {
    if (raw.length < 2 || STOP.has(raw) || seen.has(raw)) continue;
    seen.add(raw);
    out.push(raw);
  }
  return out;
}

function parseTags(tags) {
  if (Array.isArray(tags)) return tags.map(String);
  if (typeof tags === 'string') {
    try {
      const v = JSON.parse(tags);
      if (Array.isArray(v)) return v.map(String);
    } catch { /* plain string */ }
    return tags.split(',').map((t) => t.trim()).filter(Boolean);
  }
  return [];
}

export const COMPOSITION_KEYS = ['ascii', 'letters', 'punct', 'box', 'block', 'braille', 'cjk', 'emoji', 'symbol'];

function classify(g) {
  const cp = g.codePointAt(0);
  if (cp >= 0x2800 && cp <= 0x28ff) return 'braille';
  if (cp >= 0x2580 && cp <= 0x259f) return 'block';
  if (cp >= 0x2500 && cp <= 0x257f) return 'box';
  if (cp >= 0x1f000) return 'emoji';
  if ((cp >= 0x3040 && cp <= 0x30ff) || (cp >= 0x4e00 && cp <= 0x9fff) || (cp >= 0xff00 && cp <= 0xffef)) return 'cjk';
  if (/^[A-Za-z0-9]$/.test(g)) return 'letters';
  if (cp < 0x80) return /^\p{P}$/u.test(g) ? 'punct' : 'ascii';
  if (/^\p{P}$/u.test(g)) return 'punct';
  return 'symbol';
}

const featureCache = new Map();

/* A 32-bit FNV-1a hash of the whole text, so two different pieces never share a cache entry
 * just because they start the same way and are the same length. */
function textHash(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(36);
}

export function pieceFeatures(piece) {
  const art = String(piece && piece.art ? piece.art : '');
  const key = `${piece && piece.id}:${art.length}:${textHash(art)}`;
  if (featureCache.has(key)) return featureCache.get(key);

  const grid = toGrid(art);
  let last = -1;
  grid.forEach((r, i) => { if (r.some((g) => !isBlankGrapheme(g))) last = i; });
  const rows = last + 1;
  const cols = gridCellWidth(grid);
  const counts = Object.fromEntries(COMPOSITION_KEYS.map((k) => [k, 0]));
  let ink = 0;
  for (const row of grid) {
    for (const g of row) {
      if (isBlankGrapheme(g)) continue;
      ink++;
      counts[classify(g)]++;
    }
  }
  const composition = Object.fromEntries(COMPOSITION_KEYS.map((k) => [k, ink ? counts[k] / ink : 0]));
  const tags = parseTags(piece && piece.tags);
  const f = {
    id: piece && piece.id,
    rows,
    cols,
    ink,
    inkRatio: inkRatio(art),
    symmetry: symmetryScore(art),
    composition,
    complexity: ink < 20 ? 1 : ink < 60 ? 2 : ink < 140 ? 3 : ink < 280 ? 4 : 5,
    titleTokens: new Set(tokenize(piece && piece.title)),
    tagTokens: new Set(tags.flatMap((t) => tokenize(t))),
    tags,
  };
  if (featureCache.size > 2000) featureCache.clear();
  featureCache.set(key, f);
  return f;
}

function closeness(a, b) {
  if (!a || !b) return 0.5;
  return 1 - Math.min(1, Math.abs(a - b) / Math.max(a, b));
}

function modeScore(mode, c) {
  switch (mode) {
    case 'braille': return c.braille;
    case 'emoji': return Math.min(1, c.emoji * 2);
    case 'ascii': return c.ascii + c.letters + c.punct;
    case 'unicode': return Math.min(1, c.box + c.block + c.symbol + c.cjk);
    case 'mixed': return 1 - Math.max(...Object.values(c));
    default: return 0.5;
  }
}

const WEIGHTS = { text: 0.38, size: 0.14, density: 0.08, symmetry: 0.1, mode: 0.18, complexity: 0.12 };

/* library: array of { id, title, tags, art, draft? }
 * query:   { text, category, tags[], width, height, density, symmetry, mode, complexity }
 * opts:    { k = 3, exclude = [], selectedIds = [] }
 * -> [{ piece, score, why[] }] best first; user-selected pieces always lead. */
export function rankReferences(library, query = {}, opts = {}) {
  const k = Math.max(0, Math.min(8, opts.k == null ? 3 : opts.k));
  const exclude = new Set(opts.exclude || []);
  const selected = new Set(opts.selectedIds || []);
  const qTokens = new Set([
    ...tokenize(query.text),
    ...tokenize(query.category),
    ...(query.tags || []).flatMap((t) => tokenize(t)),
  ]);
  const scored = [];
  for (const piece of library || []) {
    if (!piece || !piece.id || piece.draft || exclude.has(piece.id)) continue;
    const f = pieceFeatures(piece);
    if (!f.ink) continue;

    let tw = 0;
    const matched = [];
    for (const t of qTokens) {
      if (f.tagTokens.has(t)) { tw += 1.5; matched.push(t); }
      else if (f.titleTokens.has(t)) { tw += 1; matched.push(t); }
    }
    const text = qTokens.size ? Math.min(1, tw / (1.5 * qTokens.size)) : 0.5;
    const sizeParts = [];
    if (query.width) sizeParts.push(closeness(f.cols, query.width));
    if (query.height) sizeParts.push(closeness(f.rows, query.height));
    const size = sizeParts.length ? sizeParts.reduce((a, b) => a + b, 0) / sizeParts.length : 0.5;
    const density = query.density != null ? 1 - Math.min(1, Math.abs(f.inkRatio - query.density) / 0.5) : 0.5;
    const symmetry = query.symmetry === 'symmetrical' ? f.symmetry : query.symmetry === 'asymmetrical' ? 1 - f.symmetry : 0.5;
    const mode = query.mode ? modeScore(query.mode, f.composition) : 0.5;
    const complexity = query.complexity ? 1 - Math.abs(f.complexity - query.complexity) / 4 : 0.5;

    let score =
      WEIGHTS.text * text + WEIGHTS.size * size + WEIGHTS.density * density +
      WEIGHTS.symmetry * symmetry + WEIGHTS.mode * mode + WEIGHTS.complexity * complexity;
    const why = [];
    if (matched.length) why.push(`matches ${matched.slice(0, 3).map((t) => `"${t}"`).join(', ')}`);
    if ((query.width || query.height) && size > 0.7) why.push(`similar size (${f.cols}\u{D7}${f.rows})`);
    if (query.symmetry === 'symmetrical' && f.symmetry > 0.9) why.push('symmetrical');
    if (query.mode && mode > 0.6) why.push(`${query.mode}-style characters`);
    if (selected.has(piece.id)) { score += 1; why.unshift('picked by you'); }
    scored.push({ piece, score, why });
  }
  scored.sort((a, b) => b.score - a.score || String(a.piece.title).localeCompare(String(b.piece.title)));
  const picked = scored.filter((s) => selected.has(s.piece.id)).slice(0, k);
  for (const s of scored) {
    if (picked.length >= k) break;
    if (!picked.includes(s)) picked.push(s);
  }
  return picked.slice(0, k);
}

/* A compact numeric portrait of a set of pieces, stored on style profiles. */
export function summarizeStyle(pieces) {
  const feats = (pieces || []).map(pieceFeatures).filter((f) => f.ink);
  const n = feats.length;
  if (!n) return { count: 0, avgInk: 0, avgSymmetry: 0, avgCols: 0, avgRows: 0, complexity: 1, composition: {}, topChars: [] };
  const avg = (fn) => feats.reduce((a, f) => a + fn(f), 0) / n;
  const composition = Object.fromEntries(COMPOSITION_KEYS.map((k) => [k, +avg((f) => f.composition[k]).toFixed(3)]));
  const freq = new Map();
  for (const p of pieces) {
    for (const row of toGrid(p.art || '')) {
      for (const g of row) if (!isBlankGrapheme(g)) freq.set(g, (freq.get(g) || 0) + 1);
    }
  }
  const total = [...freq.values()].reduce((a, b) => a + b, 0) || 1;
  const topChars = [...freq.entries()].sort((a, b) => b[1] - a[1]).slice(0, 14).map(([ch, c]) => ({ ch, share: +(c / total).toFixed(3) }));
  return {
    count: n,
    avgInk: +avg((f) => f.inkRatio).toFixed(3),
    avgSymmetry: +avg((f) => f.symmetry).toFixed(3),
    avgCols: Math.round(avg((f) => f.cols)),
    avgRows: Math.round(avg((f) => f.rows)),
    complexity: Math.round(avg((f) => f.complexity)),
    composition,
    topChars,
  };
}

/* Human-readable description of a fingerprint, for prompts and the UI. */
export function describeStyle(fp) {
  if (!fp || !fp.count) return '';
  const dominant = Object.entries(fp.composition || {}).sort((a, b) => b[1] - a[1]).filter(([, v]) => v > 0.2).map(([k]) => k);
  const sym = fp.avgSymmetry > 0.85 ? 'mostly symmetrical' : fp.avgSymmetry < 0.5 ? 'mostly asymmetrical' : 'loosely balanced';
  const dens = fp.avgInk < 0.25 ? 'light and airy' : fp.avgInk < 0.5 ? 'medium density' : 'dense';
  const chars = (fp.topChars || []).slice(0, 8).map((c) => c.ch).join(' ');
  return `Typically about ${fp.avgCols} columns by ${fp.avgRows} rows, ${dens}, ${sym}` +
    (dominant.length ? `, built mainly from ${dominant.join(' / ')} characters` : '') +
    (chars ? `. Favourite characters: ${chars}` : '') + '.';
}

/* Keeps total reference text within a budget, cutting at row boundaries. */
export function budgetReferences(refs, { maxChars = 6000, maxEach = 2500, maxCount = 5 } = {}) {
  const out = [];
  let used = 0;
  for (const r of refs || []) {
    if (out.length >= maxCount) break;
    const piece = r.piece || r;
    let art = String(piece.art || '');
    if (art.length > maxEach) {
      const rows = art.split('\n');
      let acc = '';
      for (const row of rows) {
        if ((acc + row).length + 1 > maxEach) break;
        acc += (acc ? '\n' : '') + row;
      }
      art = acc;
    }
    if (!art || used + art.length > maxChars) continue;
    used += art.length;
    out.push({ id: piece.id, title: piece.title, tags: parseTags(piece.tags), art });
  }
  return out;
}
