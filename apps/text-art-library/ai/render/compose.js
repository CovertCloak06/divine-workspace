/* Frostline AI Studio renderer: compose.
 *
 * Whitespace normalisation, margins, captions and composing blocks.
 * Part of ai/renderer.js, which re-exports the public names; see its header for the rules
 * every function here follows. Pure: strings and arrays in, new strings and arrays out. */

import { CONTROL_CHARS_RE, normalizeNewlines, segmentGraphemes } from '../graphemes.js';
import { fromGrid, isEmptyCell, rowVisualWidth, toGrid } from './grid.js';
import { spaces } from './layout.js';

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
