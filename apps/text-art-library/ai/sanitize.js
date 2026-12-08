/* Frostline AI Studio — text hygiene shared by every trust boundary.
 *
 * Request validation (schema.js), the records written to the store (records.js)
 * and the prompts sent to a model (prompts.js) all need the same few rules. They
 * live here once so the three cannot drift apart. Pure functions: no DOM, no Node
 * APIs, safe in the browser and on the server.
 */

import { segmentGraphemes, isBlankGrapheme, CONTROL_CHARS_RE } from './graphemes.js';

/* Letters, digits, dot, dash and underscore, but never ONLY dots: ids become Blob keys
 * and keys travel in a URL path, where "." and ".." are collapsed away. */
export const ID_RE = /^(?!\.+$)[A-Za-z0-9_.-]{1,200}$/;
export const isValidId = (id) => typeof id === 'string' && ID_RE.test(id);

/* Cuts to at most `max` UTF-16 units without leaving half of a surrogate pair behind
 * (half a pair is not a character; it shows up as a replacement box and breaks width
 * counting). */
export function clip(value, max) {
  const s = String(value == null ? '' : value);
  if (!(max >= 0) || s.length <= max) return s;
  let end = Math.floor(max);
  const last = s.charCodeAt(end - 1);
  if (last >= 0xd800 && last <= 0xdbff) end -= 1;
  return s.slice(0, Math.max(0, end));
}

/* One-line text field: control characters and any run of whitespace become a single
 * space, then trimmed and clipped. */
export function cleanText(value, max) {
  return clip(String(value == null ? '' : value).replace(CONTROL_CHARS_RE, ' ').replace(/\s+/g, ' ').trim(), max).trimEnd();
}

/* ------------------------------------------------------------------ palette */

export const MAX_PALETTE_TOKEN_UNITS = 24;       // UTF-16 units: the cheap, hard bound
export const MAX_PALETTE_TOKEN_GRAPHEMES = 12;   // and what a person would call "characters"
export const MAX_PALETTE_TOTAL_UNITS = 4000;     // all tokens together, whatever each one weighs

// Every control character, line break and line separator. A token sits INSIDE a sentence of
// the prompt, so it must never be able to start a new line.
// eslint-disable-next-line no-control-regex
const TOKEN_FORBIDDEN = /[\x00-\x1F\x7F-\x9F\u{2028}\u{2029}]/u;

/* A palette token, or null when it cannot be one. A grapheme can be any length (a base
 * letter with thousands of combining marks is ONE grapheme), so the unit cap is checked
 * first and the grapheme count only runs on a short string. */
export function cleanPaletteToken(token) {
  if (typeof token !== 'string' || !token || token.length > MAX_PALETTE_TOKEN_UNITS) return null;
  if (TOKEN_FORBIDDEN.test(token) || !token.trim()) return null;
  if (segmentGraphemes(token).length > MAX_PALETTE_TOKEN_GRAPHEMES) return null;
  return token;
}

/* Distinct, valid tokens in order. `max` bounds the count and `scan` how many raw
 * entries are even looked at, so a huge array of junk costs almost nothing. */
export function cleanPalette(list, { max = 400, scan = max * 2, totalUnits = MAX_PALETTE_TOTAL_UNITS } = {}) {
  const out = [];
  if (!Array.isArray(list)) return out;
  const seen = new Set();
  let units = 0;
  for (let i = 0; i < list.length && i < scan && out.length < max; i++) {
    const tok = cleanPaletteToken(list[i]);
    if (tok === null || seen.has(tok)) continue;
    if (units + tok.length > totalUnits) break;
    seen.add(tok);
    units += tok.length;
    out.push(tok);
  }
  return out;
}

/* -------------------------------------------------------------- fingerprint */

/* The kinds of character a fingerprint reports. ai/reference-engine.js produces them;
 * the parity test keeps this list equal to its COMPOSITION_KEYS. */
export const COMPOSITION_KEYS = Object.freeze(['ascii', 'letters', 'punct', 'box', 'block', 'braille', 'cjk', 'emoji', 'symbol']);
const MAX_FINGERPRINT_CHAR_UNITS = 16;

function bounded(value, min, max) {
  const n = Number(value);
  return Number.isFinite(n) ? Math.max(min, Math.min(max, n)) : min;
}
const third = (n) => Math.round(n * 1000) / 1000;

/* A style fingerprint comes from the browser (or an imported backup). Only bounded
 * numbers, the known composition keys and single short characters survive, so it can
 * safely be described to a model and stored. null when it describes no pieces. */
export function cleanFingerprint(fp) {
  if (!fp || typeof fp !== 'object' || Array.isArray(fp)) return null;
  const composition = {};
  if (fp.composition && typeof fp.composition === 'object' && !Array.isArray(fp.composition)) {
    for (const key of COMPOSITION_KEYS) {
      if (Object.prototype.hasOwnProperty.call(fp.composition, key)) composition[key] = third(bounded(fp.composition[key], 0, 1));
    }
  }
  const topChars = [];
  for (const c of (Array.isArray(fp.topChars) ? fp.topChars : []).slice(0, 14)) {
    const raw = c && typeof c.ch === 'string' ? c.ch : '';
    if (!raw || raw.length > 4 * MAX_FINGERPRINT_CHAR_UNITS) continue;      // never segment something huge
    const ch = segmentGraphemes(raw)[0] || '';
    if (!ch || ch.length > MAX_FINGERPRINT_CHAR_UNITS || isBlankGrapheme(ch) || TOKEN_FORBIDDEN.test(ch)) continue;
    topChars.push({ ch, share: third(bounded(c.share, 0, 1)) });
  }
  const out = {
    count: Math.round(bounded(fp.count, 0, 500)),
    avgInk: third(bounded(fp.avgInk, 0, 1)),
    avgSymmetry: third(bounded(fp.avgSymmetry, 0, 1)),
    avgCols: Math.round(bounded(fp.avgCols, 0, 200)),
    avgRows: Math.round(bounded(fp.avgRows, 0, 200)),
    complexity: Math.round(bounded(fp.complexity, 1, 5)),
    composition,
    topChars,
  };
  return out.count > 0 ? out : null;
}
