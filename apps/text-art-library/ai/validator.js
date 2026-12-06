/* Frostline AI Studio — artwork validation and conservative auto-repair.
 *
 * Reuses Frostline's existing compatibility rules instead of inventing new ones:
 *  - the weighted visual-width model and its 30 (safe) / 34 (hard) thresholds
 *    (ai/width-model.js, a parity-tested mirror of app.js), and
 *  - the policy from wos112 that character whitelists must NOT block artwork.
 *    This validator therefore never rejects a character because it is unusual.
 *    The only character-level finding is invisible C0/C1 control characters,
 *    which are never real art (the preview draws them as a hex box).
 *
 * Every compatibility verdict carries basis:'heuristic' and verified:false.
 * Whiteout Survival cannot be inspected, so only a human pasting the art into
 * the game can verify it; the Studio records that as an explicit attestation.
 */

import {
  segmentGraphemes,
  normalizeNewlines,
  CONTROL_CHARS_RE,
} from './graphemes.js';
import {
  WOS_SAFE_WIDTH,
  WOS_HARD_LIMIT,
  wosClassifyWidth,
  wosVisualWidth,
} from './width-model.js';
import {
  toGrid,
  gridCellWidth,
  symmetryScore,
  inkRatio,
  remapToPalette,
  normalizeWhitespace,
  trimMargins,
  symmetrize,
  isInk,
} from './renderer.js';

export const ISSUE = Object.freeze({
  EMPTY: 'EMPTY',
  TOO_LARGE: 'TOO_LARGE',
  TOO_TALL: 'TOO_TALL',
  TOO_WIDE: 'TOO_WIDE',
  CAUTION_WIDTH: 'CAUTION_WIDTH',
  SIZE_MISMATCH: 'SIZE_MISMATCH',
  CONTROL_CHARS: 'CONTROL_CHARS',
  BROKEN_SURROGATE: 'BROKEN_SURROGATE',
  MIXED_NEWLINES: 'MIXED_NEWLINES',
  TAB_CHARS: 'TAB_CHARS',
  TRAILING_SPACES: 'TRAILING_SPACES',
  PALETTE_VIOLATION: 'PALETTE_VIOLATION',
  ASYMMETRIC: 'ASYMMETRIC',
});

const CONTROL_TEST = new RegExp(CONTROL_CHARS_RE.source);
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const LONE_SURROGATE_G = new RegExp(LONE_SURROGATE.source, 'g');

export const SYMMETRY_THRESHOLD = 0.97;

function hex(ch) {
  return 'U+' + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0');
}

export function validateArt(art, opts = {}) {
  const o = {
    maxChars: 12000,
    maxRows: 60,
    palette: null,
    paletteStrict: false,
    symmetry: 'any',
    requestedWidth: null,
    requestedHeight: null,
    ...opts,
  };
  const src = typeof art === 'string' ? art : '';
  const issues = [];
  const add = (code, severity, message, extra = {}) =>
    issues.push({ code, severity, message, fixable: false, ...extra });

  const normalized = normalizeNewlines(src);
  const grid = toGrid(normalized);
  const hasInk = grid.some((r) => r.some(isInk));

  if (!hasInk) {
    add(ISSUE.EMPTY, 'error', 'The artwork is empty.');
  }
  if (src.length > o.maxChars) {
    add(ISSUE.TOO_LARGE, 'error', `The artwork is ${src.length.toLocaleString('en-US')} characters; the limit is ${o.maxChars.toLocaleString('en-US')}.`);
  }
  if (/\r/.test(src)) {
    add(ISSUE.MIXED_NEWLINES, 'info', 'Windows/old-Mac line endings were found.', { fixable: 'auto' });
  }
  if (CONTROL_TEST.test(src)) {
    const found = [...new Set((src.match(CONTROL_CHARS_RE) || []).map(hex))].slice(0, 5);
    add(ISSUE.CONTROL_CHARS, 'warn',
      `Invisible control characters (${found.join(', ')}) are in the artwork. They show up as stray boxes in the preview.`,
      { fixable: 'auto', codes: found });
  }
  if (LONE_SURROGATE.test(src)) {
    add(ISSUE.BROKEN_SURROGATE, 'error', 'A broken emoji/symbol (half of a surrogate pair) was found.', { fixable: 'auto' });
  }
  if (/\t/.test(src)) {
    add(ISSUE.TAB_CHARS, 'info', 'Tab characters were found; tabs are expanded to spaces.', { fixable: 'auto' });
  }
  if (grid.some((r) => r.length && r[r.length - 1] === ' ')) {
    add(ISSUE.TRAILING_SPACES, 'info', 'Some rows end in spaces. They are invisible but can push a chat line past its wrap limit.', { fixable: 'auto' });
  }

  const rowCount = lastContentRow(grid) + 1;
  if (rowCount > o.maxRows) {
    add(ISSUE.TOO_TALL, 'warn', `The artwork is ${rowCount} rows tall; ${o.maxRows} is the working limit.`, { fixable: 'ai' });
  }

  // ---- width (existing Frostline model + thresholds) ---------------------
  const widthCheck = wosClassifyWidth(normalized);
  const rowWidths = grid.map((r) => wosVisualWidth(r.join('')));
  if (widthCheck.level === 'fail') {
    const rows = rowWidths.map((w, i) => (w > WOS_HARD_LIMIT ? i : -1)).filter((i) => i >= 0);
    add(ISSUE.TOO_WIDE, 'error',
      `Predicted to exceed the chat width (${fmt(widthCheck.width)} of max ${WOS_HARD_LIMIT} visual columns). It is likely to wrap or misalign.`,
      { fixable: 'ai', rows: rows.slice(0, 12), width: widthCheck.width });
  } else if (widthCheck.level === 'warn') {
    const rows = rowWidths.map((w, i) => (w > WOS_SAFE_WIDTH ? i : -1)).filter((i) => i >= 0);
    add(ISSUE.CAUTION_WIDTH, 'warn',
      `Approaching the chat wrap limit (${fmt(widthCheck.width)} of safe ${WOS_SAFE_WIDTH} visual columns; hard cap ${WOS_HARD_LIMIT}).`,
      { fixable: 'ai', rows: rows.slice(0, 12), width: widthCheck.width });
  }

  const cells = gridCellWidth(grid);
  if (o.requestedWidth && cells > o.requestedWidth * 1.2 && widthCheck.level === 'safe') {
    add(ISSUE.SIZE_MISMATCH, 'info', `About ${o.requestedWidth} columns were requested but the artwork is ${cells} wide.`, { fixable: 'ai' });
  }
  if (o.requestedHeight && rowCount > o.requestedHeight * 1.3) {
    add(ISSUE.SIZE_MISMATCH, 'info', `About ${o.requestedHeight} rows were requested but the artwork is ${rowCount} tall.`, { fixable: 'ai' });
  }

  // ---- palette (only when the user chose one) -----------------------------
  if (o.palette && o.palette.length) {
    const allowed = new Set();
    for (const p of o.palette) for (const g of segmentGraphemes(p)) allowed.add(g);
    const stray = new Map();
    for (const row of grid) {
      for (const g of row) {
        if (isInk(g) && !allowed.has(g)) stray.set(g, (stray.get(g) || 0) + 1);
      }
    }
    if (stray.size) {
      const sample = [...stray.keys()].slice(0, 6).join(' ');
      add(ISSUE.PALETTE_VIOLATION, o.paletteStrict ? 'error' : 'warn',
        `${stray.size} character${stray.size === 1 ? '' : 's'} outside the chosen palette (${sample}).`,
        { fixable: 'auto', characters: [...stray.keys()].slice(0, 20) });
    }
  }

  // ---- symmetry (only when requested) -------------------------------------
  const sym = symmetryScore(normalized);
  if (o.symmetry === 'symmetrical' && hasInk && sym < SYMMETRY_THRESHOLD) {
    add(ISSUE.ASYMMETRIC, 'warn', `A symmetrical design was requested but only ${Math.round(sym * 100)}% of the artwork mirrors cleanly.`, { fixable: 'auto', score: sym });
  }

  const report = {
    ok: !issues.some((i) => i.severity === 'error'),
    issues,
    metrics: {
      rows: rowCount,
      cells,
      graphemes: grid.reduce((n, r) => n + r.length, 0),
      visualWidth: widthCheck.width,
      level: widthCheck.level,
      inkRatio: inkRatio(normalized),
      symmetry: sym,
    },
    wos: {
      basis: 'heuristic',
      level: widthCheck.level,
      width: widthCheck.width,
      safe: WOS_SAFE_WIDTH,
      hard: WOS_HARD_LIMIT,
      verified: false,
      note: 'Predicted from Frostline\'s width model. Not verified in Whiteout Survival.',
    },
  };
  return report;
}

function lastContentRow(grid) {
  for (let i = grid.length - 1; i >= 0; i--) if (grid[i].some(isInk)) return i;
  return -1;
}

function fmt(n) {
  return Number.isInteger(n) ? String(n) : n.toFixed(1);
}

export function issueScore(report) {
  let s = 0;
  for (const i of report.issues) s += i.severity === 'error' ? 10 : i.severity === 'warn' ? 3 : 0.2;
  return s;
}

/* Deterministic, conservative repairs. Never rewrites the drawing: whitespace
 * hygiene, palette substitution by density, symmetry mirroring, and trimming
 * shared margins. Anything that needs real redesign (e.g. an over-wide
 * composition) is left to an AI correction round, which the engine accepts only
 * if it keeps the original shape.
 * opts: { palette?: string[], paletteStrict?: boolean } */
export function autoFix(art, report, opts = {}) {
  let cur = normalizeNewlines(art);
  const applied = [];
  const codes = new Set(report.issues.map((i) => i.code));

  if (codes.has(ISSUE.BROKEN_SURROGATE)) {
    cur = cur.replace(LONE_SURROGATE_G, '');
    applied.push('removed broken surrogate halves');
  }
  if (codes.has(ISSUE.CONTROL_CHARS) || codes.has(ISSUE.TAB_CHARS) || codes.has(ISSUE.TRAILING_SPACES) || codes.has(ISSUE.MIXED_NEWLINES)) {
    const next = normalizeWhitespace(cur);
    if (next !== cur) {
      cur = next;
      applied.push('normalized whitespace');
    }
  }
  // A palette the editor only PREFERS is not enforced behind their back: the model's
  // character choices stand and the report says so. Strict palettes, and an explicit "Fix"
  // from the editor (which passes paletteStrict), are remapped.
  if (codes.has(ISSUE.PALETTE_VIOLATION) && opts.paletteStrict && opts.palette && opts.palette.length) {
    const { art: next, changed } = remapToPalette(cur, opts.palette);
    if (changed) {
      cur = next;
      applied.push(`remapped ${changed} character${changed === 1 ? '' : 's'} into the chosen palette`);
    }
  }
  if (codes.has(ISSUE.ASYMMETRIC)) {
    cur = symmetrize(cur);
    applied.push('mirrored the stronger half to make it symmetrical');
  }
  if (codes.has(ISSUE.TOO_WIDE) || codes.has(ISSUE.CAUTION_WIDTH)) {
    const before = wosClassifyWidth(cur).width;
    const trimmed = trimMargins(cur);
    if (wosClassifyWidth(trimmed).width < before) {
      cur = trimmed;
      applied.push('trimmed shared left margin');
    }
  }
  return { art: cur, applied, changed: cur !== normalizeNewlines(art) };
}
