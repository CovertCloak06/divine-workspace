/* Frostline AI Studio renderer: layout.
 *
 * Alignment, resizing and row / column edits.
 * Part of ai/renderer.js, which re-exports the public names; see its header for the rules
 * every function here follows. Pure: strings and arrays in, new strings and arrays out. */

import { isBlankGrapheme, segmentGraphemes } from '../graphemes.js';
import { countInk, fromGrid, gridCellWidth, padGrid, rowVisualWidth, toGrid } from './grid.js';

/* ------------------------------------------------------------- alignment */

/* n whole spaces, never more than n: a fractional deficit (narrow characters count half) must
 * not round UP and push the row past the width it was meant to fit. */
export function spaces(n) {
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

export const ANCHORS = {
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
