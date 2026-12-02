/* Frostline AI Studio — deterministic character rendering engine.
 *
 * The language model decides WHAT to draw; this module does the precise,
 * repeatable work: mirroring, centering, resizing, palette remapping, density,
 * captions, composition. Nothing here calls a network or a model, so every
 * operation is testable and gives the same answer every time.
 *
 * Rules every function follows:
 *  - Works on graphemes (ai/graphemes.js), never UTF-16 units: combining marks,
 *    emoji ZWJ sequences, flags and modifiers are never split.
 *  - Preserves whitespace and indentation unless the operation is explicitly
 *    about them. Regular spaces, NBSP (U+00A0) and ideographic spaces (U+3000)
 *    are all kept as authored.
 *  - Width-aware operations use the existing Frostline model (width-model.js).
 *  - Pure: takes strings/arrays, returns new strings/arrays.
 */

import {
  segmentGraphemes,
  isBlankGrapheme,
  normalizeNewlines,
  CONTROL_CHARS_RE,
} from './graphemes.js';
import { graphemeVisualWidth } from './width-model.js';

export { normalizeNewlines };

/* ------------------------------------------------------------------ grids */

export function toGrid(art) {
  return normalizeNewlines(art).split('\n').map(segmentGraphemes);
}

export function fromGrid(grid, { trimEnd = false } = {}) {
  return grid
    .map((row) => {
      let r = row;
      if (trimEnd) {
        let end = r.length;
        while (end > 0 && (r[end - 1] === ' ' || r[end - 1] === '\t')) end--;
        r = r.slice(0, end);
      }
      return r.join('');
    })
    .join('\n');
}

export function gridCellWidth(grid) {
  let w = 0;
  for (const row of grid) if (row.length > w) w = row.length;
  return w;
}

export function rowVisualWidth(row) {
  let w = 0;
  for (const g of row) w += graphemeVisualWidth(g);
  return w;
}

/* The blank Braille pattern is empty on screen (players use it as a spacer that does not
 * collapse), so geometry ignores it exactly like a space. It is still kept in the art: it
 * is structure, not noise. */
const BRAILLE_BLANK = '\u{2800}';

export function isInk(g) {
  return !isBlankGrapheme(g) && g !== BRAILLE_BLANK;
}

const isEmptyCell = (g) => !isInk(g);

/* What to pad short rows with: a Braille drawing keeps its dot grid aligned with the blank
 * Braille pattern, whereas a space is a different width in a proportional font. */
function padFill(grid) {
  let braille = 0;
  let other = 0;
  for (const row of grid) {
    for (const g of row) {
      if (!isInk(g)) continue;
      if (isBrailleGrapheme(g)) braille++;
      else other++;
    }
  }
  return braille > other ? BRAILLE_BLANK : ' ';
}

function padRow(row, width, fill = ' ') {
  if (row.length >= width) return row.slice();
  return row.concat(Array(width - row.length).fill(fill));
}

export function padGrid(grid, width, fill = ' ') {
  return grid.map((r) => padRow(r, width, fill));
}

function countInk(grid) {
  let n = 0;
  for (const row of grid) for (const g of row) if (isInk(g)) n++;
  return n;
}

function lastInkRow(grid) {
  for (let i = grid.length - 1; i >= 0; i--) if (grid[i].some(isInk)) return i;
  return -1;
}

/* ------------------------------------------------------------ glyph mirror */

const H_PAIRS = [
  ['(', ')'], ['[', ']'], ['{', '}'], ['<', '>'], ['/', '\\'],
  ['«', '»'], ['‹', '›'], ['⟨', '⟩'], ['〈', '〉'], ['《', '》'], ['「', '」'],
  ['『', '』'], ['（', '）'], ['［', '］'], ['｛', '｝'], ['〔', '〕'], ['【', '】'],
  ['〖', '〗'], ['❨', '❩'], ['❬', '❭'], ['❮', '❯'], ['❰', '❱'], ['❲', '❳'], ['❴', '❵'],
  ['◀', '▶'], ['◁', '▷'], ['◂', '▸'], ['◃', '▹'], ['⊲', '⊳'], ['⊂', '⊃'],
  ['⊆', '⊇'], ['⊏', '⊐'], ['∈', '∋'], ['≤', '≥'], ['≪', '≫'], ['←', '→'],
  ['↖', '↗'], ['↙', '↘'], ['⇐', '⇒'], ['⟵', '⟶'], ['↩', '↪'], ['↰', '↱'], ['↲', '↳'],
  ['▌', '▐'], ['▏', '▕'], ['▘', '▝'], ['▖', '▗'], ['▛', '▜'], ['▙', '▟'],
  ['◢', '◣'], ['◤', '◥'], ['◜', '◝'], ['◟', '◞'], ['⌜', '⌝'], ['⌞', '⌟'],
  ['◐', '◑'], ['◧', '◨'],
  ['┌', '┐'], ['└', '┘'], ['├', '┤'], ['┍', '┑'], ['┕', '┙'], ['┝', '┥'],
  ['┎', '┒'], ['┖', '┚'], ['┏', '┓'], ['┗', '┛'], ['┣', '┫'], ['╒', '╕'],
  ['╘', '╛'], ['╞', '╡'], ['╓', '╖'], ['╙', '╜'], ['╟', '╢'], ['╔', '╗'],
  ['╚', '╝'], ['╠', '╣'], ['╭', '╮'], ['╰', '╯'], ['╱', '╲'],
  ['b', 'd'], ['p', 'q'],
];

const V_PAIRS = [
  ['/', '\\'], ['^', 'v'], ['‾', '_'], ['▀', '▄'], ['▔', '▁'],
  ['▘', '▖'], ['▝', '▗'], ['▛', '▙'], ['▜', '▟'], ['◢', '◥'], ['◣', '◤'],
  ['◜', '◟'], ['◝', '◞'], ['⌜', '⌞'], ['⌝', '⌟'], ['↑', '↓'], ['↖', '↙'],
  ['↗', '↘'], ['⇑', '⇓'], ['▲', '▼'], ['△', '▽'], ['▴', '▾'], ['⊤', '⊥'],
  ['┌', '└'], ['┐', '┘'], ['┬', '┴'], ['╔', '╚'], ['╗', '╝'], ['╦', '╩'],
  ['╭', '╰'], ['╮', '╯'], ['┏', '┗'], ['┓', '┛'], ['┳', '┻'], ['╤', '╧'],
  ['╥', '╨'], ['┍', '┕'], ['┑', '┙'], ['┎', '┖'], ['┒', '┚'], ['∩', '∪'],
  ['⌃', '⌄'], ['︵', '︶'], ['⏜', '⏝'], ['⌒', '⌣'], ['◠', '◡'],
  ['p', 'b'], ['q', 'd'], ['n', 'u'], ['m', 'w'], ['M', 'W'],
];

function pairsToMap(pairs) {
  const map = new Map();
  for (const [a, b] of pairs) {
    map.set(a, b);
    map.set(b, a);
  }
  return map;
}

export const MIRROR_H = pairsToMap(H_PAIRS);
export const MIRROR_V = pairsToMap(V_PAIRS);
export const MIRROR_PAIRS = { h: H_PAIRS, v: V_PAIRS };

/* Braille dots: bit values 1,2,4,64 are the left column (rows 0-3), 8,16,32,128
 * the right column. A horizontal mirror swaps the columns; a vertical mirror
 * swaps the rows. */
function mirrorBrailleBits(bits, axis) {
  let out = 0;
  const map = axis === 'h'
    ? [[0x01, 0x08], [0x02, 0x10], [0x04, 0x20], [0x40, 0x80]]
    : [[0x01, 0x40], [0x08, 0x80], [0x02, 0x04], [0x10, 0x20]];
  for (const [a, b] of map) {
    if (bits & a) out |= b;
    if (bits & b) out |= a;
  }
  return out;
}

function isBrailleGrapheme(g) {
  if (g.length === 0 || g.length > 2) return false;
  const cp = g.codePointAt(0);
  return cp >= 0x2800 && cp <= 0x28ff && String.fromCodePoint(cp) === g;
}

/* axis: 'h' (left<->right) or 'v' (top<->bottom). Glyphs with no mirror twin are
 * returned unchanged. */
export function mirrorGlyph(g, axis) {
  if (isBrailleGrapheme(g)) {
    const bits = g.codePointAt(0) - 0x2800;
    return String.fromCodePoint(0x2800 + mirrorBrailleBits(bits, axis));
  }
  const map = axis === 'h' ? MIRROR_H : MIRROR_V;
  return map.has(g) ? map.get(g) : g;
}

/* --------------------------------------------------------------- symmetry */

/* Symmetry is a property of the DRAWING, not of its margins. Frostline stores
 * centred pieces indented and right-trimmed, so measuring against the padded
 * canvas would call a perfectly symmetrical wolf lopsided, and mirroring the
 * canvas would slide the figure sideways or mangle it. Every horizontal symmetry
 * operation therefore works on the ink span (leftmost to rightmost column that
 * holds ink, over all rows) and leaves the margins where they are. The vertical
 * operations do the same for rows. */

function cell(row, i) {
  return i < row.length ? row[i] : ' ';
}

/* { left, right } column indexes holding ink, or null when there is none. */
function inkSpan(grid) {
  let left = Infinity;
  let right = -1;
  for (const row of grid) {
    for (let i = 0; i < row.length; i++) {
      if (isInk(row[i])) {
        if (i < left) left = i;
        break;
      }
    }
    for (let i = row.length - 1; i >= 0; i--) {
      if (isInk(row[i])) {
        if (i > right) right = i;
        break;
      }
    }
  }
  return right < 0 ? null : { left, right };
}

/* { top, bottom } row indexes holding ink, or null. */
function inkRows(grid) {
  let top = -1;
  let bottom = -1;
  for (let i = 0; i < grid.length; i++) {
    if (grid[i].some(isInk)) {
      if (top < 0) top = i;
      bottom = i;
    }
  }
  return top < 0 ? null : { top, bottom };
}

export function mirrorHorizontal(art, { mode = 'flip', swap = true } = {}) {
  if (!['flip', 'left-to-right', 'right-to-left'].includes(mode)) {
    throw new RangeError(`mirrorHorizontal: unknown mode "${mode}"`);
  }
  const grid = toGrid(art);
  const span = inkSpan(grid);
  if (!span) return fromGrid(grid);
  const { left: L, right: R } = span;
  const W = R - L + 1;
  const sw = (g) => (swap ? mirrorGlyph(g, 'h') : g);
  const half = Math.ceil(W / 2);
  const fill = padFill(grid);
  const out = grid.map((raw) => {
    if (!raw.some(isInk)) return raw;            // blank rows have nothing to mirror
    const row = padRow(raw, R + 1, fill);
    const mid = row.slice(L, R + 1);
    let next;
    if (mode === 'flip') {
      next = mid.slice().reverse().map(sw);
    } else if (mode === 'left-to-right') {
      const keep = mid.slice(0, half);
      const mir = keep.slice().reverse().map(sw);
      next = W % 2 ? keep.concat(mir.slice(1)) : keep.concat(mir);
    } else {
      const keep = mid.slice(W - half);
      const mir = keep.slice().reverse().map(sw);
      next = W % 2 ? mir.slice(0, -1).concat(keep) : mir.concat(keep);
    }
    return row.slice(0, L).concat(next, row.slice(R + 1));
  });
  // Trailing blanks past the ink carry no meaning once geometry is judged on the
  // ink span, and padding them in would inflate the row when it is later saved.
  return fromGrid(out, { trimEnd: true });
}

export function mirrorVertical(art, { mode = 'flip', swap = true } = {}) {
  if (!['flip', 'top-to-bottom', 'bottom-to-top'].includes(mode)) {
    throw new RangeError(`mirrorVertical: unknown mode "${mode}"`);
  }
  const grid = toGrid(art);
  const span = inkRows(grid);
  if (!span) return fromGrid(grid);
  const { top, bottom } = span;
  const H = bottom - top + 1;
  const sw = (g) => (swap ? mirrorGlyph(g, 'v') : g);
  const flipRow = (row) => row.map(sw);
  const mid = grid.slice(top, bottom + 1);
  let next;
  if (mode === 'flip') {
    next = mid.slice().reverse().map(flipRow);
  } else {
    const half = Math.ceil(H / 2);
    if (mode === 'top-to-bottom') {
      const keep = mid.slice(0, half);
      const mir = keep.slice().reverse().map(flipRow);
      next = H % 2 ? keep.concat(mir.slice(1)) : keep.concat(mir);
    } else {
      const keep = mid.slice(H - half);
      const mir = keep.slice().reverse().map(flipRow);
      next = H % 2 ? mir.slice(0, -1).concat(keep) : mir.concat(keep);
    }
  }
  return fromGrid(grid.slice(0, top).concat(next, grid.slice(bottom + 1)));
}

/* 0..1. Compares each cell of the ink span with its mirror partner across the
 * drawing's own vertical axis (swapping glyph twins). Only cells where at least
 * one side has ink count, and the centre column of an odd-width span is skipped.
 * Margins are ignored: the same figure scores the same however it is indented. */
export function symmetryScore(art, { swap = true } = {}) {
  const grid = toGrid(art);
  const span = inkSpan(grid);
  if (!span) return 1;
  const W = span.right - span.left + 1;
  if (W < 2) return 1;
  const sw = (g) => (swap ? mirrorGlyph(g, 'h') : g);
  let matched = 0;
  let considered = 0;
  for (const row of grid) {
    for (let i = 0; i < Math.floor(W / 2); i++) {
      const a = cell(row, span.left + i);
      const b = cell(row, span.right - i);
      if (!isInk(a) && !isInk(b)) continue;
      considered++;
      if (a === sw(b)) matched++;
    }
  }
  return considered === 0 ? 1 : matched / considered;
}

/* Makes the drawing left/right symmetric by mirroring the chosen half onto the
 * other, about the drawing's own axis, so the figure keeps its position. 'auto'
 * keeps whichever half carries more ink, so the composition's richer side
 * survives. */
export function symmetrize(art, { prefer = 'auto', swap = true } = {}) {
  const grid = toGrid(art);
  const span = inkSpan(grid);
  if (!span || span.right === span.left) return fromGrid(grid);
  const W = span.right - span.left + 1;
  let side = prefer;
  if (side !== 'left' && side !== 'right') {
    let l = 0;
    let r = 0;
    for (const row of grid) {
      for (let i = 0; i < Math.floor(W / 2); i++) {
        if (isInk(cell(row, span.left + i))) l++;
        if (isInk(cell(row, span.right - i))) r++;
      }
    }
    side = r > l ? 'right' : 'left';
  }
  return mirrorHorizontal(art, { mode: side === 'left' ? 'left-to-right' : 'right-to-left', swap });
}

/* ------------------------------------------------------------- alignment */

/* n whole spaces, never more than n: a fractional deficit (narrow characters count half) must
 * not round UP and push the row past the width it was meant to fit. */
function spaces(n) {
  return n >= 1 ? Array(Math.floor(n)).fill(' ') : [];
}

function trimRowBlanks(row, { regularOnly = true } = {}) {
  let s = 0;
  let e = row.length;
  const blank = regularOnly ? (g) => g === ' ' || g === '\t' : isBlankGrapheme;
  while (s < e && blank(row[s])) s++;
  while (e > s && blank(row[e - 1])) e--;
  return row.slice(s, e);
}

/* Re-aligns every row inside a target visual width (default: the widest row).
 * Existing leading/trailing REGULAR spaces are replaced; NBSP and ideographic
 * spaces are kept. Padding is added on the left only, because trailing padding
 * can push a chat line over its wrap limit. */
export function alignRows(art, { align = 'center', width } = {}) {
  if (!['left', 'center', 'right'].includes(align)) {
    throw new RangeError(`alignRows: unknown align "${align}"`);
  }
  const grid = toGrid(art).map((r) => trimRowBlanks(r));
  const widest = Math.max(0, ...grid.map(rowVisualWidth));
  const target = Number.isFinite(width) && width > 0 ? width : widest;
  const out = grid.map((row) => {
    if (row.length === 0) return row;
    const deficit = Math.max(0, target - rowVisualWidth(row));
    const pad = align === 'left' ? 0 : align === 'center' ? Math.floor(deficit / 2) : deficit;
    return spaces(pad).concat(row);
  });
  return fromGrid(out);
}

/* Centres the whole block (relative shape untouched) inside a visual width. */
export function centerBlock(art, { width } = {}) {
  const grid = toGrid(art);
  const blockW = Math.max(0, ...grid.map(rowVisualWidth));
  if (!Number.isFinite(width) || width <= blockW) return fromGrid(grid);
  const pad = Math.floor((width - blockW) / 2);
  return fromGrid(grid.map((row) => (row.length ? spaces(pad).concat(row) : row)));
}

/* -------------------------------------------------------------- resizing */

const ANCHORS = {
  'top-left': [0, 0], top: [0.5, 0], 'top-right': [1, 0],
  left: [0, 0.5], center: [0.5, 0.5], right: [1, 0.5],
  'bottom-left': [0, 1], bottom: [0.5, 1], 'bottom-right': [1, 1],
};

/* Pads or crops to an exact grapheme grid. Returns { art, cropped } where
 * cropped reports how many columns/rows/ink cells were cut, so callers can warn
 * instead of silently destroying a drawing. */
export function resizeCanvas(art, { width, height, anchor = 'top-left', fill = ' ' } = {}) {
  const a = ANCHORS[anchor];
  if (!a) throw new RangeError(`resizeCanvas: unknown anchor "${anchor}"`);
  let grid = toGrid(art);
  const curW = gridCellWidth(grid);
  const curH = grid.length;
  const W = Number.isInteger(width) && width > 0 ? width : curW;
  const H = Number.isInteger(height) && height > 0 ? height : curH;
  const cropped = { columns: 0, rows: 0, ink: 0 };
  const before = countInk(grid);

  grid = padGrid(grid, curW);
  // columns
  if (W > curW) {
    const left = Math.floor((W - curW) * a[0]);
    grid = grid.map((r) => Array(left).fill(fill).concat(r, Array(W - curW - left).fill(fill)));
  } else if (W < curW) {
    const cutLeft = Math.floor((curW - W) * a[0]);
    cropped.columns = curW - W;
    grid = grid.map((r) => r.slice(cutLeft, cutLeft + W));
  }
  // rows
  const blankRow = () => Array(W).fill(fill);
  if (H > curH) {
    const top = Math.floor((H - curH) * a[1]);
    const rows = [];
    for (let i = 0; i < top; i++) rows.push(blankRow());
    grid = rows.concat(grid);
    while (grid.length < H) grid.push(blankRow());
  } else if (H < curH) {
    const cutTop = Math.floor((curH - H) * a[1]);
    cropped.rows = curH - H;
    grid = grid.slice(cutTop, cutTop + H);
  }
  cropped.ink = Math.max(0, before - countInk(grid));
  return { art: fromGrid(grid), cropped };
}

/* -------------------------------------------------------- row / column ops */

export function shiftArt(art, { dx = 0, dy = 0, fill = ' ' } = {}) {
  let grid = toGrid(art);
  if (dy > 0) grid = Array.from({ length: dy }, () => []).concat(grid);
  if (dy < 0) grid = grid.slice(Math.min(-dy, grid.length));
  if (dx > 0) grid = grid.map((r) => (r.length ? Array(dx).fill(fill).concat(r) : r));
  if (dx < 0) grid = grid.map((r) => r.slice(Math.min(-dx, r.length)));
  return fromGrid(grid);
}

export function insertRow(art, index, text = '') {
  const grid = toGrid(art);
  const i = Math.max(0, Math.min(grid.length, index));
  grid.splice(i, 0, segmentGraphemes(text));
  return fromGrid(grid);
}

export function deleteRow(art, index) {
  const grid = toGrid(art);
  if (index < 0 || index >= grid.length) return fromGrid(grid);
  grid.splice(index, 1);
  return fromGrid(grid);
}

export function duplicateRow(art, index) {
  const grid = toGrid(art);
  if (index < 0 || index >= grid.length) return fromGrid(grid);
  grid.splice(index + 1, 0, grid[index].slice());
  return fromGrid(grid);
}

export function insertColumn(art, index, ch = ' ') {
  const grid = toGrid(art);
  const W = gridCellWidth(grid);
  const i = Math.max(0, Math.min(W, index));
  const fill = segmentGraphemes(ch)[0] || ' ';
  return fromGrid(padGrid(grid, W).map((r) => r.slice(0, i).concat([fill], r.slice(i))));
}

export function deleteColumn(art, index) {
  const grid = toGrid(art);
  const W = gridCellWidth(grid);
  if (index < 0 || index >= W) return fromGrid(grid);
  return fromGrid(padGrid(grid, W).map((r) => r.slice(0, index).concat(r.slice(index + 1))));
}

/* ----------------------------------------------------------- substitution */

export function substituteChars(art, map) {
  const lookup = new Map();
  for (const [from, to] of Object.entries(map || {})) {
    const key = segmentGraphemes(from);
    if (key.length === 1 && typeof to === 'string') lookup.set(key[0], to);
  }
  if (!lookup.size) return normalizeNewlines(art);
  return fromGrid(toGrid(art).map((row) => row.map((g) => (lookup.has(g) ? lookup.get(g) : g))));
}

/* ---------------------------------------------------------------- density */

export const ASCII_RAMP = " .'`^\",:;Il!i><~+_-?][}{1)(|\\/tfjrxnuvczXYUJCLQ0OZmwqpdbkhao*#MW&8%B@$";
export const BLOCK_RAMP = [' ', '░', '▒', '▓', '█'];
const BRAILLE_FILL_ORDER = [0x01, 0x08, 0x02, 0x10, 0x04, 0x20, 0x40, 0x80];

const SHADE_DENSITY = {
  '░': 0.25, '▒': 0.5, '▓': 0.75, '█': 1, '▀': 0.5, '▄': 0.5, '▌': 0.5, '▐': 0.5,
  '▘': 0.25, '▝': 0.25, '▖': 0.25, '▗': 0.25, '▚': 0.5, '▞': 0.5, '▛': 0.75, '▜': 0.75,
  '▙': 0.75, '▟': 0.75,
};

function popcount(n) {
  let c = 0;
  for (let x = n; x; x &= x - 1) c++;
  return c;
}

const RAMP_INDEX = new Map(Array.from(ASCII_RAMP).map((c, i) => [c, i]));

/* Approximate "ink weight" of a grapheme, 0 (blank) .. 1 (solid). Used for
 * density adjustment, palette remapping and metrics. */
export function charDensity(g) {
  if (isBlankGrapheme(g)) return 0;
  if (RAMP_INDEX.has(g)) return RAMP_INDEX.get(g) / (ASCII_RAMP.length - 1);
  if (g in SHADE_DENSITY) return SHADE_DENSITY[g];
  if (isBrailleGrapheme(g)) return popcount(g.codePointAt(0) - 0x2800) / 8;
  const cp = g.codePointAt(0);
  if (cp >= 0x2500 && cp <= 0x257f) return 0.4;
  if (cp >= 0x1f000) return 0.8;
  if ((cp >= 0x3040 && cp <= 0x30ff) || (cp >= 0x4e00 && cp <= 0x9fff) || (cp >= 0xff00 && cp <= 0xffef)) return 0.7;
  if (/^\p{L}$/u.test(g)) return 0.5;
  if (/^\p{P}$/u.test(g)) return 0.2;
  if (/^\p{M}/u.test(g)) return 0.1;
  return 0.45;
}

export function inkRatio(art) {
  const grid = toGrid(art);
  const last = lastInkRow(grid);
  if (last < 0) return 0;
  const rows = grid.slice(0, last + 1);
  const W = gridCellWidth(rows);
  if (W === 0) return 0;
  return countInk(rows) / (W * rows.length);
}

function shiftGrapheme(g, steps) {
  if (isEmptyCell(g)) return g;
  if (RAMP_INDEX.has(g)) {
    const i = RAMP_INDEX.get(g);
    const next = Math.max(1, Math.min(ASCII_RAMP.length - 1, i + steps * 6));
    return ASCII_RAMP[next];
  }
  const bi = BLOCK_RAMP.indexOf(g);
  if (bi > 0) return BLOCK_RAMP[Math.max(1, Math.min(BLOCK_RAMP.length - 1, bi + steps))];
  if (isBrailleGrapheme(g)) {
    let bits = g.codePointAt(0) - 0x2800;
    if (bits === 0) return g;
    if (steps > 0) {
      for (let s = 0; s < steps; s++) {
        const nextBit = BRAILLE_FILL_ORDER.find((b) => !(bits & b));
        if (nextBit) bits |= nextBit;
      }
    } else {
      for (let s = 0; s < -steps; s++) {
        if (popcount(bits) <= 1) break;
        const drop = [...BRAILLE_FILL_ORDER].reverse().find((b) => bits & b);
        bits &= ~drop;
      }
    }
    return String.fromCodePoint(0x2800 + bits);
  }
  return g;
}

/* Lightens or darkens characters along their own density family (ASCII ramp,
 * shade blocks, Braille dots). Characters outside those families are untouched,
 * and ink is never deleted outright, so the shape survives. */
export function adjustDensity(art, { direction = 'denser', steps = 1 } = {}) {
  if (direction !== 'denser' && direction !== 'lighter') {
    throw new RangeError(`adjustDensity: unknown direction "${direction}"`);
  }
  const n = Math.max(1, Math.min(5, Math.round(steps)));
  const signed = direction === 'denser' ? n : -n;
  return fromGrid(toGrid(art).map((row) => row.map((g) => shiftGrapheme(g, signed))));
}

/* Maps every ink grapheme that is NOT in the palette to the palette member with
 * the closest density (same writing-system family preferred), keeping the
 * drawing's shape. Returns { art, changed }. */
export function remapToPalette(art, palette) {
  const members = [];
  const seen = new Set();
  for (const p of palette || []) {
    for (const g of segmentGraphemes(p)) {
      if (!seen.has(g) && isInk(g)) {
        seen.add(g);
        members.push(g);
      }
    }
  }
  if (!members.length) return { art: normalizeNewlines(art), changed: 0 };
  const info = members.map((g) => ({ g, d: charDensity(g), fam: family(g) }));
  const cache = new Map();
  let changed = 0;
  const grid = toGrid(art).map((row) => row.map((g) => {
    if (isEmptyCell(g) || seen.has(g)) return g;
    if (!cache.has(g)) {
      const d = charDensity(g);
      const fam = family(g);
      let best = info[0];
      let bestCost = Infinity;
      for (const m of info) {
        const cost = Math.abs(m.d - d) + (m.fam === fam ? 0 : 0.15) + (m.g.codePointAt(0) % 7) * 1e-6;
        if (cost < bestCost) { bestCost = cost; best = m; }
      }
      cache.set(g, best.g);
    }
    changed++;
    return cache.get(g);
  }));
  return { art: fromGrid(grid), changed };
}

function family(g) {
  const cp = g.codePointAt(0);
  if (cp >= 0x2800 && cp <= 0x28ff) return 'braille';
  if (cp >= 0x2580 && cp <= 0x259f) return 'block';
  if (cp >= 0x2500 && cp <= 0x257f) return 'box';
  if (cp >= 0x1f000) return 'emoji';
  if ((cp >= 0x3040 && cp <= 0x30ff) || (cp >= 0x4e00 && cp <= 0x9fff)) return 'cjk';
  if (/^[A-Za-z0-9]$/.test(g)) return 'alnum';
  if (/^\p{P}$/u.test(g) || cp < 0x80) return 'punct';
  return 'symbol';
}

/* ---------------------------------------------------------- normalization */

export function normalizeWhitespace(art, {
  tabWidth = 4,
  trimTrailing = true,
  dropTrailingBlankRows = true,
  dropLeadingBlankRows = false,
  stripControl = true,
} = {}) {
  let s = normalizeNewlines(art);
  if (stripControl) s = s.replace(CONTROL_CHARS_RE, '');
  s = s.replace(/\t/g, ' '.repeat(Math.max(1, tabWidth)));
  let grid = toGrid(s);
  if (trimTrailing) grid = grid.map((r) => trimEndRegular(r));
  if (dropTrailingBlankRows) {
    while (grid.length && grid[grid.length - 1].every(isEmptyCell)) grid.pop();
  }
  if (dropLeadingBlankRows) {
    while (grid.length && grid[0].every(isEmptyCell)) grid.shift();
  }
  return fromGrid(grid);
}

function trimEndRegular(row) {
  let e = row.length;
  while (e > 0 && row[e - 1] === ' ') e--;
  return row.slice(0, e);
}

/* Removes fully blank edge rows and, optionally, the left indent shared by every
 * row. Relative placement is untouched, so the composition is preserved. */
export function trimMargins(art, { leftIndent = true, rows = true } = {}) {
  let grid = toGrid(art);
  if (rows) {
    while (grid.length && grid[grid.length - 1].every(isEmptyCell)) grid.pop();
    while (grid.length && grid[0].every(isEmptyCell)) grid.shift();
  }
  if (leftIndent) {
    let common = Infinity;
    for (const row of grid) {
      if (row.every(isEmptyCell)) continue;
      let lead = 0;
      while (lead < row.length && row[lead] === ' ') lead++;
      common = Math.min(common, lead);
    }
    if (Number.isFinite(common) && common > 0) {
      grid = grid.map((r) => (r.every(isEmptyCell) ? r : r.slice(common)));
    }
  }
  return fromGrid(grid, { trimEnd: true });
}

/* ------------------------------------------------------------ composition */

export function addCaption(art, text, { align = 'center', gap = 1 } = {}) {
  const cleaned = String(text == null ? '' : text).replace(CONTROL_CHARS_RE, '').replace(/\s*\n\s*/g, ' ').trim();
  const cap = segmentGraphemes(cleaned).slice(0, 60);
  if (!cap.length) return normalizeNewlines(art);
  const grid = toGrid(art);
  const blockW = Math.max(0, ...grid.map(rowVisualWidth));
  const capW = rowVisualWidth(cap);
  const room = Math.max(0, blockW - capW);
  const pad = align === 'left' ? 0 : align === 'right' ? room : Math.floor(room / 2);
  const g = Math.max(0, Math.min(3, Math.round(gap)));
  const rows = grid.concat(Array.from({ length: g }, () => []), [spaces(pad).concat(cap)]);
  return fromGrid(rows);
}

export function composeHorizontal(blocks, { gap = 2, valign = 'top' } = {}) {
  const grids = blocks.map(toGrid).filter((g) => g.length);
  if (!grids.length) return '';
  const H = Math.max(...grids.map((g) => g.length));
  const widths = grids.map((g) => Math.max(0, ...g.map(rowVisualWidth)));
  const placed = grids.map((g) => {
    const diff = H - g.length;
    const top = valign === 'bottom' ? diff : valign === 'middle' ? Math.floor(diff / 2) : 0;
    const rows = Array.from({ length: top }, () => []).concat(g);
    while (rows.length < H) rows.push([]);
    return rows;
  });
  const out = [];
  for (let r = 0; r < H; r++) {
    let line = [];
    placed.forEach((rows, bi) => {
      const row = rows[r];
      line = line.concat(row);
      const deficit = widths[bi] - rowVisualWidth(row);
      if (bi < placed.length - 1) line = line.concat(spaces(deficit + gap));
    });
    out.push(line);
  }
  return fromGrid(out, { trimEnd: true });
}

export function composeVertical(blocks, { align = 'left', gap = 0 } = {}) {
  const grids = blocks.map(toGrid).filter((g) => g.length);
  if (!grids.length) return '';
  const widest = Math.max(...grids.map((g) => Math.max(0, ...g.map(rowVisualWidth))));
  const out = [];
  grids.forEach((g, i) => {
    if (i > 0) for (let k = 0; k < gap; k++) out.push([]);
    const bw = Math.max(0, ...g.map(rowVisualWidth));
    const pad = align === 'center' ? Math.floor((widest - bw) / 2) : align === 'right' ? widest - bw : 0;
    for (const row of g) out.push(row.length ? spaces(pad).concat(row) : row);
  });
  return fromGrid(out);
}

/* Shape-preserving conversion of existing text art into Braille: every source
 * cell becomes one Braille cell whose dot count follows the source density. An
 * approximation of the silhouette, not a re-draw. */
export function toBraille(art) {
  const grid = toGrid(art);
  const out = grid.map((row) => row.map((g) => {
    // Anything visible keeps at least one dot: a full stop or an apostrophe is faint but it is
    // part of the picture, and rounding it down to an empty cell would erase it.
    const n = isInk(g) ? Math.max(1, Math.round(charDensity(g) * 8)) : 0;
    let bits = 0;
    for (let i = 0; i < n; i++) bits |= BRAILLE_FILL_ORDER[i];
    return String.fromCodePoint(0x2800 + bits);
  }));
  return fromGrid(out.map((row) => {
    let e = row.length;
    while (e > 0 && row[e - 1] === BRAILLE_BLANK) e--;
    return row.slice(0, e);
  }));
}

/* ------------------------------------------------------- operation router */

export const OPERATION_NAMES = [
  'mirror', 'symmetrize', 'align', 'center_block', 'resize', 'substitute',
  'remap_palette', 'density', 'caption', 'trim', 'normalize', 'shift', 'to_braille',
  'insert_row', 'delete_row', 'duplicate_row', 'insert_column', 'delete_column',
];

function oneOf(v, allowed, dflt) {
  return allowed.includes(v) ? v : dflt;
}
function intIn(v, min, max, dflt) {
  const n = Number(v);
  return Number.isFinite(n) ? Math.max(min, Math.min(max, Math.round(n))) : dflt;
}

/* Applies a list of operation descriptors ({ op, ...args }) in order. Unknown or
 * malformed operations are skipped and reported — never thrown — so one bad
 * instruction from a model can't discard the rest of its answer.
 * ctx: { palette?: string[], maxWidth?: number, maxHeight?: number, maxChars?: number }
 *
 * `maxChars` bounds what a step may grow the art to (twice the final limit, so a step may
 * overshoot a little on its way to something the later steps shrink). A step that would go
 * beyond that is skipped and reported, and the art stays as it was: without this, twelve
 * "replace every a with sixteen a" steps would build a string with 16^12 characters. */
export function applyOperations(art, ops, ctx = {}) {
  let cur = normalizeNewlines(art);
  const applied = [];
  const maxW = ctx.maxWidth || 120;
  const maxH = ctx.maxHeight || 80;
  const growthCap = Math.max(1, ctx.maxChars || 12000) * 2;
  for (const raw of Array.isArray(ops) ? ops.slice(0, 12) : []) {
    const op = raw && typeof raw === 'object' ? raw.op : undefined;
    const before = cur;
    try {
      switch (op) {
        case 'mirror': {
          const axis = oneOf(raw.axis, ['horizontal', 'vertical'], 'horizontal');
          cur = axis === 'horizontal'
            ? mirrorHorizontal(cur, { mode: oneOf(raw.mode, ['flip', 'left-to-right', 'right-to-left'], 'flip') })
            : mirrorVertical(cur, { mode: oneOf(raw.mode, ['flip', 'top-to-bottom', 'bottom-to-top'], 'flip') });
          break;
        }
        case 'symmetrize':
          cur = symmetrize(cur, { prefer: oneOf(raw.prefer, ['auto', 'left', 'right'], 'auto') });
          break;
        case 'align':
          cur = alignRows(cur, { align: oneOf(raw.align, ['left', 'center', 'right'], 'center'), width: raw.width ? intIn(raw.width, 1, maxW, undefined) : undefined });
          break;
        case 'center_block':
          cur = centerBlock(cur, { width: intIn(raw.width, 1, maxW, undefined) });
          break;
        case 'resize':
          cur = resizeCanvas(cur, {
            width: raw.width ? intIn(raw.width, 1, maxW, undefined) : undefined,
            height: raw.height ? intIn(raw.height, 1, maxH, undefined) : undefined,
            anchor: oneOf(raw.anchor, Object.keys(ANCHORS), 'top-left'),
          }).art;
          break;
        case 'substitute': {
          const map = {};
          let n = 0;
          for (const [k, v] of Object.entries(raw.map || {})) {
            if (n++ >= 64) break;
            if (typeof v === 'string' && v.length <= 16 && !/[\r\n]/.test(v) && v.replace(CONTROL_CHARS_RE, '') === v) map[k] = v;
          }
          cur = substituteChars(cur, map);
          break;
        }
        case 'remap_palette': {
          const pal = Array.isArray(raw.palette) && raw.palette.length ? raw.palette : ctx.palette;
          if (!pal || !pal.length) throw new Error('no palette available');
          cur = remapToPalette(cur, pal.slice(0, 400)).art;
          break;
        }
        case 'density':
          cur = adjustDensity(cur, { direction: oneOf(raw.direction, ['denser', 'lighter'], 'denser'), steps: intIn(raw.steps, 1, 5, 1) });
          break;
        case 'caption':
          cur = addCaption(cur, raw.text, { align: oneOf(raw.align, ['left', 'center', 'right'], 'center'), gap: intIn(raw.gap, 0, 3, 1) });
          break;
        case 'trim':
          cur = trimMargins(cur, { leftIndent: raw.leftIndent !== false, rows: raw.rows !== false });
          break;
        case 'normalize':
          cur = normalizeWhitespace(cur);
          break;
        case 'shift':
          cur = shiftArt(cur, { dx: intIn(raw.dx, -40, 40, 0), dy: intIn(raw.dy, -40, 40, 0) });
          break;
        case 'to_braille':
          cur = toBraille(cur);
          break;
        case 'insert_row':
          cur = insertRow(cur, intIn(raw.index, 0, maxH, 0), String(raw.text || '').slice(0, 200));
          break;
        case 'delete_row':
          cur = deleteRow(cur, intIn(raw.index, 0, maxH, -1));
          break;
        case 'duplicate_row':
          cur = duplicateRow(cur, intIn(raw.index, 0, maxH, -1));
          break;
        case 'insert_column':
          cur = insertColumn(cur, intIn(raw.index, 0, maxW, 0), String(raw.char || ' '));
          break;
        case 'delete_column':
          cur = deleteColumn(cur, intIn(raw.index, 0, maxW, -1));
          break;
        default:
          applied.push({ op: String(op), ok: false, message: 'unknown operation — skipped' });
          continue;
      }
      if (cur.length > growthCap && cur.length > before.length) {
        cur = before;
        applied.push({ op, ok: false, message: 'result would be too large — skipped' });
        continue;
      }
      applied.push({ op, ok: true });
    } catch (err) {
      applied.push({ op: String(op), ok: false, message: String(err && err.message ? err.message : err).slice(0, 160) });
    }
  }
  return { art: cur, applied };
}
