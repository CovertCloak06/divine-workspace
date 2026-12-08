/* Frostline AI Studio renderer: tone.
 *
 * Substitution, density, palette remapping and the Braille conversion.
 * Part of ai/renderer.js, which re-exports the public names; see its header for the rules
 * every function here follows. Pure: strings and arrays in, new strings and arrays out. */

import { isBlankGrapheme, normalizeNewlines, segmentGraphemes } from '../graphemes.js';
import { BRAILLE_BLANK, countInk, fromGrid, gridCellWidth, isBrailleGrapheme, isEmptyCell, isInk, lastInkRow, toGrid } from './grid.js';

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
