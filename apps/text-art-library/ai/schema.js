/* Frostline AI Studio — request validation and structured-response parsing.
 *
 * Models are unreliable narrators: they wrap JSON in prose or code fences, drop
 * keys, double-escape newlines, truncate, or invent fields. Everything a model
 * returns passes through here before the rest of the system sees it, and every
 * client request is normalised here before it reaches a model.
 */

import { OPERATION_NAMES } from './renderer.js';
import { normalizeNewlines, segmentGraphemes } from './graphemes.js';
import { WOS_SAFE_WIDTH } from './width-model.js';

export const CATEGORIES = Object.freeze([
  'animal', 'character', 'object', 'scene', 'banner', 'border',
  'text', 'symbol', 'emoji', 'announcement', 'pattern', 'other',
]);
export const MODES = Object.freeze(['ascii', 'unicode', 'braille', 'emoji', 'mixed']);
export const SYMMETRY = Object.freeze(['any', 'symmetrical', 'asymmetrical']);

export const DEFAULT_LIMITS = Object.freeze({
  maxChars: 12000,
  maxWidth: 60,
  maxHeight: 40,
  maxVariations: 5,
  maxPromptChars: 2000,
  maxPalette: 400,
  maxRefs: 5,
  maxImageBytes: 1_500_000,
  maxRefChars: 3000,
  maxStyleNotes: 600,
  maxHistory: 6,
});

const ID_RE = /^[A-Za-z0-9_.-]{1,200}$/;
// eslint-disable-next-line no-control-regex
const CTRL = /[\x00-\x08\x0B-\x1F\x7F-\x9F]/g;

function clampInt(v, min, max, dflt) {
  const n = Number(v);
  return Number.isFinite(n) ? Math.max(min, Math.min(max, Math.round(n))) : dflt;
}

function cleanText(v, max) {
  return String(v == null ? '' : v).replace(CTRL, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
}

/* A style fingerprint comes from the browser; only plain bounded numbers and
 * single characters survive, so it can safely be described to a model. */
function cleanFingerprint(fp) {
  if (!fp || typeof fp !== 'object' || Array.isArray(fp)) return null;
  const num = (v, min, max) => (Number.isFinite(Number(v)) ? Math.max(min, Math.min(max, Number(v))) : 0);
  const composition = {};
  if (fp.composition && typeof fp.composition === 'object') {
    for (const k of Object.keys(fp.composition).slice(0, 12)) composition[cleanText(k, 12)] = num(fp.composition[k], 0, 1);
  }
  const topChars = (Array.isArray(fp.topChars) ? fp.topChars : []).slice(0, 14)
    .map((c) => ({ ch: segmentGraphemes(String((c && c.ch) || ''))[0] || '', share: num(c && c.share, 0, 1) }))
    .filter((c) => c.ch);
  const out = {
    count: Math.round(num(fp.count, 0, 500)),
    avgInk: num(fp.avgInk, 0, 1),
    avgSymmetry: num(fp.avgSymmetry, 0, 1),
    avgCols: Math.round(num(fp.avgCols, 0, 200)),
    avgRows: Math.round(num(fp.avgRows, 0, 200)),
    complexity: Math.round(num(fp.complexity, 1, 5)),
    composition,
    topChars,
  };
  return out.count > 0 ? out : null;
}

/* --------------------------------------------------- request normalisation */

/* kind: 'generate' | 'refine'. Returns { ok, value, errors[] }. */
export function normalizeRequest(kind, input, limitsIn = {}) {
  const limits = { ...DEFAULT_LIMITS, ...limitsIn };
  const errors = [];
  const src = input && typeof input === 'object' ? input : {};
  const textKey = kind === 'refine' ? 'instruction' : 'prompt';
  const text = String(src[textKey] == null ? '' : src[textKey]).replace(CTRL, ' ').trim();

  if (!text) errors.push(`${textKey} is required`);
  if (text.length > limits.maxPromptChars) errors.push(`${textKey} is longer than ${limits.maxPromptChars} characters`);

  const value = {
    kind,
    text: text.slice(0, limits.maxPromptChars),
    mode: MODES.includes(src.mode) ? src.mode : 'mixed',
    width: clampInt(src.width, 8, limits.maxWidth, WOS_SAFE_WIDTH),
    height: clampInt(src.height, 3, limits.maxHeight, 12),
    complexity: clampInt(src.complexity, 1, 5, 3),
    detail: clampInt(src.detail, 1, 5, 3),
    symmetry: SYMMETRY.includes(src.symmetry) ? src.symmetry : 'any',
    variations: clampInt(src.variations, 1, limits.maxVariations, 1),
    category: CATEGORIES.includes(src.category) ? src.category : null,
    paletteStrict: src.paletteStrict === true,
    palette: [],
    references: [],
    referenceIds: [],
    styleNotes: '',
    fingerprint: null,
    history: [],
    styleProfileId: null,
    conversationId: null,
    image: null,
    currentArt: null,
  };

  if (Array.isArray(src.palette)) {
    const seen = new Set();
    for (const p of src.palette.slice(0, limits.maxPalette * 2)) {
      if (typeof p !== 'string' || !p || segmentGraphemes(p).length > 12) continue;
      if (!seen.has(p)) { seen.add(p); value.palette.push(p); }
      if (value.palette.length >= limits.maxPalette) break;
    }
  }
  // References arrive WITH their art: the browser already holds the library the
  // editor is looking at, ranks it, and sends the few pieces it picked. The
  // server therefore never has to read the production library. The art is DATA;
  // prompts.js fences it, so only size and character hygiene happen here.
  if (Array.isArray(src.references)) {
    // The cap counts USABLE references, so junk entries cannot use up the quota.
    for (const r of src.references.slice(0, limits.maxRefs * 4)) {
      if (value.references.length >= limits.maxRefs) break;
      if (!r || typeof r !== 'object' || typeof r.art !== 'string') continue;
      const art = normalizeNewlines(r.art).replace(CTRL, '').slice(0, limits.maxRefChars);
      if (!art.trim()) continue;
      value.references.push({
        id: typeof r.id === 'string' && ID_RE.test(r.id) ? r.id : null,
        title: cleanText(r.title, 80),
        tags: (Array.isArray(r.tags) ? r.tags : []).filter((t) => typeof t === 'string').map((t) => cleanText(t, 24).toLowerCase()).filter(Boolean).slice(0, 8),
        art,
      });
    }
    value.referenceIds = [...new Set(value.references.map((r) => r.id).filter(Boolean))];
  }
  value.styleNotes = cleanText(src.styleNotes, limits.maxStyleNotes);
  value.fingerprint = cleanFingerprint(src.fingerprint);
  if (Array.isArray(src.history)) {
    value.history = src.history
      .filter((h) => h && (h.role === 'user' || h.role === 'assistant') && typeof h.content === 'string')
      .map((h) => ({ role: h.role, content: cleanText(h.content, 500) }))
      .filter((h) => h.content)
      .slice(-limits.maxHistory);
  }
  if (typeof src.styleProfileId === 'string' && ID_RE.test(src.styleProfileId)) value.styleProfileId = src.styleProfileId;
  if (typeof src.conversationId === 'string' && ID_RE.test(src.conversationId)) value.conversationId = src.conversationId;

  if (src.image != null) {
    const url = src.image && typeof src.image === 'object' ? src.image.dataUrl : null;
    const m = typeof url === 'string' && url.match(/^data:image\/(png|jpeg|webp|gif);base64,([A-Za-z0-9+/=]+)$/);
    if (!m) {
      errors.push('image must be a base64 data URL (png, jpeg, webp or gif)');
    } else if (Math.floor((m[2].length * 3) / 4) > limits.maxImageBytes) {
      errors.push(`image is larger than ${Math.round(limits.maxImageBytes / 1000)} KB`);
    } else {
      value.image = { dataUrl: url };
    }
  }

  if (kind === 'refine') {
    const art = normalizeNewlines(src.currentArt == null ? '' : src.currentArt);
    if (!art.trim()) errors.push('currentArt is required to refine');
    else if (art.length > limits.maxChars) errors.push(`currentArt is longer than ${limits.maxChars} characters`);
    value.currentArt = art;
  }
  return { ok: errors.length === 0, value, errors };
}

/* ------------------------------------------------------ JSON extraction */

/* Returns the substring of the first balanced top-level {...} (string- and
 * escape-aware), after stripping a markdown fence. null if none or unbalanced. */
export function extractJsonText(text) {
  let t = String(text == null ? '' : text).trim();
  if (t.charCodeAt(0) === 0xfeff) t = t.slice(1).trim();
  const fence = t.match(/^```[a-zA-Z0-9_-]*\s*\n?([\s\S]*?)\n?```\s*$/);
  if (fence) t = fence[1].trim();
  const start = t.indexOf('{');
  if (start < 0) return null;
  let depth = 0;
  let inStr = false;
  let esc = false;
  for (let i = start; i < t.length; i++) {
    const c = t[i];
    if (inStr) {
      if (esc) esc = false;
      else if (c === '\\') esc = true;
      else if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') inStr = true;
    else if (c === '{') depth++;
    else if (c === '}') {
      depth--;
      if (depth === 0) return t.slice(start, i + 1);
    }
  }
  return null;
}

function tryParse(s) {
  try { return JSON.parse(s); } catch { /* try repairs */ }
  try { return JSON.parse(s.replace(/,\s*([}\]])/g, '$1')); } catch { return undefined; }
}

/* -> { ok:true, value, degraded } | { ok:false, error, truncated } */
export function parseModelJson(text) {
  const raw = String(text == null ? '' : text);
  if (!raw.trim()) return { ok: false, error: 'The model returned an empty response.' };
  const candidate = extractJsonText(raw);
  if (candidate) {
    const v = tryParse(candidate);
    if (v && typeof v === 'object' && !Array.isArray(v)) return { ok: true, value: v, degraded: false };
  }
  // A response that opens a JSON object but never closes it was cut off.
  if (!candidate && /^\s*(```[a-z]*\s*)?\{/.test(raw)) {
    return { ok: false, error: 'The model response was cut off before it finished.', truncated: true };
  }
  // Last resort: the model ignored the format and just drew inside a code fence.
  const block = raw.match(/```[a-zA-Z0-9_-]*\n([\s\S]*?)```/);
  if (block && block[1].trim()) {
    return { ok: true, value: { art: block[1].replace(/\n$/, ''), title: 'Untitled' }, degraded: true };
  }
  return { ok: false, error: 'The model did not return the requested JSON format.' };
}

/* ---------------------------------------------------------- operations */

const OP_ARGS = {
  mirror: ['axis', 'mode'], symmetrize: ['prefer'], align: ['align', 'width'],
  center_block: ['width'], resize: ['width', 'height', 'anchor'], substitute: ['map'],
  remap_palette: ['palette'], density: ['direction', 'steps'], caption: ['text', 'align', 'gap'],
  trim: ['leftIndent', 'rows'], normalize: [], shift: ['dx', 'dy'], to_braille: [],
  insert_row: ['index', 'text'], delete_row: ['index'], duplicate_row: ['index'],
  insert_column: ['index', 'char'], delete_column: ['index'],
};

export function sanitizeOperations(ops) {
  const out = [];
  const warnings = [];
  if (ops == null) return { ops: out, warnings };
  if (!Array.isArray(ops)) return { ops: out, warnings: ['operations was not a list and was ignored'] };
  for (const raw of ops.slice(0, 12)) {
    if (!raw || typeof raw !== 'object' || !OPERATION_NAMES.includes(raw.op)) {
      warnings.push(`ignored unknown operation ${JSON.stringify(raw && raw.op)}`);
      continue;
    }
    const clean = { op: raw.op };
    for (const key of OP_ARGS[raw.op]) {
      const v = raw[key];
      if (v == null) continue;
      if (typeof v === 'string') clean[key] = v.slice(0, 200);
      else if (typeof v === 'number' && Number.isFinite(v)) clean[key] = v;
      else if (typeof v === 'boolean') clean[key] = v;
      else if (key === 'palette' && Array.isArray(v)) clean[key] = v.filter((x) => typeof x === 'string').slice(0, 400).map((x) => x.slice(0, 16));
      else if (key === 'map' && typeof v === 'object' && !Array.isArray(v)) {
        clean[key] = Object.fromEntries(Object.entries(v).slice(0, 64).filter(([, val]) => typeof val === 'string').map(([k, val]) => [k.slice(0, 8), val.slice(0, 16)]));
      }
    }
    out.push(clean);
  }
  if (Array.isArray(ops) && ops.length > 12) warnings.push('only the first 12 operations were kept');
  return { ops: out, warnings };
}

/* --------------------------------------------- generation validation */

function cleanTag(t) {
  return String(t == null ? '' : t).toLowerCase().replace(/[^\p{L}\p{N} &_-]/gu, '').trim().slice(0, 24);
}

/* A model that double-escapes newlines hands back one long line with literal
 * backslash-n sequences. Recover the rows rather than ship a one-line mess. */
function recoverEscapedNewlines(art) {
  if (!art.includes('\n') && /\\n/.test(art) && art.length > 6) {
    return { art: art.replace(/\\r\\n|\\n/g, '\n'), recovered: true };
  }
  return { art, recovered: false };
}

/* -> { ok, value, errors[], warnings[] }
 * value: { assistantMessage, title, description, category, tags[], art|null,
 *          operations[], notes } */
export function validateGeneration(obj, limitsIn = {}) {
  const limits = { ...DEFAULT_LIMITS, requireArt: true, ...limitsIn };
  const errors = [];
  const warnings = [];
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    return { ok: false, value: null, errors: ['The response was not a JSON object.'], warnings };
  }

  let art = null;
  if (typeof obj.art === 'string') art = obj.art;
  else if (Array.isArray(obj.art) && obj.art.every((r) => typeof r === 'string')) art = obj.art.join('\n');
  else if (Array.isArray(obj.rows) && obj.rows.every((r) => typeof r === 'string')) art = obj.rows.join('\n');
  if (art != null) {
    art = normalizeNewlines(art);
    const rec = recoverEscapedNewlines(art);
    art = rec.art;
    if (rec.recovered) warnings.push('recovered line breaks the model had double-escaped');
    if (!art.trim()) art = null;
  }

  const { ops, warnings: opWarnings } = sanitizeOperations(obj.operations);
  warnings.push(...opWarnings);

  if (art == null && (limits.requireArt || ops.length === 0)) {
    errors.push('The response did not include any artwork.');
  }
  if (art != null && art.length > limits.maxChars) {
    errors.push(`The artwork is ${art.length} characters, over the ${limits.maxChars} limit.`);
  }

  let category = cleanText(obj.category, 24).toLowerCase();
  if (category && !CATEGORIES.includes(category)) {
    warnings.push(`unknown category "${category}" became "other"`);
    category = 'other';
  }

  const rawTags = Array.isArray(obj.tags) ? obj.tags : typeof obj.tags === 'string' ? obj.tags.split(',') : [];
  const tags = [...new Set(rawTags.map(cleanTag).filter(Boolean))].slice(0, 6);

  const value = {
    assistantMessage: cleanText(obj.assistant_message ?? obj.assistantMessage ?? obj.message, 1000),
    title: cleanText(obj.title, 80) || 'Untitled',
    description: cleanText(obj.description, 400),
    category: category || 'other',
    tags,
    art,
    operations: ops,
    notes: cleanText(obj.notes, 400),
  };
  return { ok: errors.length === 0, value, errors, warnings };
}
