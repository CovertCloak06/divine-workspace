/* Frostline AI Studio renderer: glyph.
 *
 * Mirror twins of single characters, including Braille dots.
 * Part of ai/renderer.js, which re-exports the public names; see its header for the rules
 * every function here follows. Pure: strings and arrays in, new strings and arrays out. */

import { isBrailleGrapheme } from './grid.js';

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
