/* Frostline AI Studio renderer: grid.
 *
 * Grids of graphemes and the idea of "ink" (what is visible).
 * Part of ai/renderer.js, which re-exports the public names; see its header for the rules
 * every function here follows. Pure: strings and arrays in, new strings and arrays out. */

import { isBlankGrapheme, normalizeNewlines, segmentGraphemes } from '../graphemes.js';
import { graphemeVisualWidth } from '../width-model.js';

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
export const BRAILLE_BLANK = '\u{2800}';

export function isInk(g) {
  return !isBlankGrapheme(g) && g !== BRAILLE_BLANK;
}

export const isEmptyCell = (g) => !isInk(g);

/* What to pad short rows with: a Braille drawing keeps its dot grid aligned with the blank
 * Braille pattern, whereas a space is a different width in a proportional font. */
export function padFill(grid) {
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

export function padRow(row, width, fill = ' ') {
  if (row.length >= width) return row.slice();
  return row.concat(Array(width - row.length).fill(fill));
}

export function padGrid(grid, width, fill = ' ') {
  return grid.map((r) => padRow(r, width, fill));
}

export function countInk(grid) {
  let n = 0;
  for (const row of grid) for (const g of row) if (isInk(g)) n++;
  return n;
}

export function lastInkRow(grid) {
  for (let i = grid.length - 1; i >= 0; i--) if (grid[i].some(isInk)) return i;
  return -1;
}

export function isBrailleGrapheme(g) {
  if (g.length === 0 || g.length > 2) return false;
  const cp = g.codePointAt(0);
  return cp >= 0x2800 && cp <= 0x28ff && String.fromCodePoint(cp) === g;
}
