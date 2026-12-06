/* Frostline AI Studio renderer: ops.
 *
 * The operation router a model's (or the toolbar's) operations go through.
 * Part of ai/renderer.js, which re-exports the public names; see its header for the rules
 * every function here follows. Pure: strings and arrays in, new strings and arrays out. */

import { CONTROL_CHARS_RE, normalizeNewlines } from '../graphemes.js';
import { addCaption, normalizeWhitespace, trimMargins } from './compose.js';
import { ANCHORS, alignRows, centerBlock, deleteColumn, deleteRow, duplicateRow, insertColumn, insertRow, resizeCanvas, shiftArt } from './layout.js';
import { mirrorHorizontal, mirrorVertical, symmetrize } from './symmetry.js';
import { adjustDensity, remapToPalette, substituteChars, toBraille } from './tone.js';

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
