/* Frostline AI Studio renderer: symmetry.
 *
 * Mirroring, flipping and symmetry scoring, on the drawing's ink span.
 * Part of ai/renderer.js, which re-exports the public names; see its header for the rules
 * every function here follows. Pure: strings and arrays in, new strings and arrays out. */

import { mirrorGlyph } from './glyph.js';
import { fromGrid, isInk, padFill, padRow, toGrid } from './grid.js';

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
