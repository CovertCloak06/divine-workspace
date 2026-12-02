// Renderer edge cases found in review: runaway growth across operations, the blank
// Braille pattern, faint characters in to_braille, and rounding in alignment.

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  applyOperations, mirrorHorizontal, mirrorGlyph, trimMargins, normalizeWhitespace, adjustDensity, remapToPalette,
  toBraille, alignRows, isInk, toGrid, rowVisualWidth, symmetryScore,
} from '../../ai/renderer.js';
import { sanitizeOperations } from '../../ai/schema.js';

const BLANK = '\u{2800}';
const FULL = '\u{28FF}';

/* ------------------------------------------------------- growth between steps */

test('twelve "replace each a with sixteen a" steps stop growing at the cap instead of building 16^12 characters', () => {
  const op = { op: 'substitute', map: { a: 'a'.repeat(16) } };
  const t = Date.now();
  const r = applyOperations('aaaa', Array.from({ length: 12 }, () => op), { maxWidth: 60, maxHeight: 40, maxChars: 12000 });
  assert.ok(Date.now() - t < 1000);
  assert.ok(r.art.length <= 24000 * 16, `ended at ${r.art.length} characters`);
  assert.ok(r.art.length <= 24000, 'and never beyond the cap, because a step that would cross it is skipped');
  const failed = r.applied.filter((a) => !a.ok);
  assert.ok(failed.length >= 1);
  assert.match(failed[0].message, /too large/);
  assert.equal(r.applied.length, 12, 'every step is reported');
  // the art after a refused step is what it was before that step, so later steps still make sense
  const ok = r.applied.filter((a) => a.ok).length;
  assert.equal(r.art.length, 4 * 16 ** ok);
});

test('the cap follows the configured limit, and a step that does not grow the art is never refused for its size', () => {
  const r = applyOperations('a'.repeat(30), [{ op: 'substitute', map: { a: 'b'.repeat(8) } }], { maxChars: 100 });
  assert.equal(r.applied[0].ok, false, '30 -> 240 characters is over twice the limit of 100');
  assert.equal(applyOperations('a'.repeat(30), [{ op: 'substitute', map: { a: 'bbb' } }], { maxChars: 100 }).applied[0].ok, true, '30 -> 90 is fine');
  assert.equal(r.art, 'a'.repeat(30), 'and the art is untouched');
  const huge = 'x'.repeat(50000);
  const same = applyOperations(huge, [{ op: 'normalize' }, { op: 'trim' }], { maxChars: 12000 });
  assert.ok(same.applied.every((a) => a.ok), 'art that is already over the cap is not blamed on a step that shrinks or keeps it');
});

test('a replacement may not contain line breaks or control characters', () => {
  const lines = applyOperations('abc', [{ op: 'substitute', map: { a: 'x\ny' } }]);
  assert.equal(lines.art, 'abc', 'the row structure cannot be rewritten through a substitution');
  const ctrl = applyOperations('abc', [{ op: 'substitute', map: { a: 'x\u{16}' } }]);
  assert.equal(ctrl.art, 'abc');
  const fine = applyOperations('abc', [{ op: 'substitute', map: { a: '**', b: '\u{2588}' } }]);
  assert.equal(fine.art, '**\u{2588}c');
  // and sanitizeOperations still lets ordinary replacements through
  assert.deepEqual(sanitizeOperations([{ op: 'substitute', map: { a: 'b' } }]).ops, [{ op: 'substitute', map: { a: 'b' } }]);
});

/* ------------------------------------------------- the blank Braille pattern */

test('the blank Braille pattern is empty for geometry, like a space', () => {
  assert.equal(isInk(BLANK), false);
  assert.equal(isInk(' '), false);
  assert.equal(isInk('\u{A0}'), false);
  assert.equal(isInk(FULL), true);
  assert.equal(isInk('\u{2801}'), true);
  assert.equal(isInk('.'), true);
});

test('mirroring keeps a Braille figure where it is, whatever blank-pattern padding surrounds it', () => {
  const art = `${BLANK}${BLANK}\u{2847}${FULL}${BLANK}`;
  const out = mirrorHorizontal(art);
  const cells = toGrid(out)[0];
  assert.deepEqual(cells.slice(0, 2), [BLANK, BLANK], 'the padding on the left did not move');
  assert.equal(cells[2], FULL);
  assert.equal(cells[3], mirrorGlyph('\u{2847}', 'h'));
});

test('short Braille rows are padded with the blank pattern, not with a space of a different width', () => {
  const art = [FULL, `${FULL}${BLANK}${BLANK}${FULL}${FULL}${FULL}${BLANK}${BLANK}${FULL}`].join('\n');
  const out = mirrorHorizontal(art, { mode: 'flip' });
  const first = out.split('\n')[0];
  assert.ok(!first.includes(' '), 'no regular space was introduced into a Braille drawing');
  assert.ok(first.includes(BLANK));
  // ordinary art is still padded with spaces
  const plain = mirrorHorizontal(['#', '#..##..#'].join('\n'), { mode: 'flip' });
  assert.ok(plain.split('\n')[0].includes(' ') || plain.split('\n')[0].startsWith('#'), 'text art keeps its spaces');
  assert.ok(!plain.includes(BLANK));
});

test('empty Braille rows at the edges are trimmed like blank rows', () => {
  const art = [BLANK.repeat(6), `${BLANK}${FULL}${FULL}`, `${FULL}${BLANK}${FULL}`, BLANK.repeat(6)].join('\n');
  assert.equal(trimMargins(art, { leftIndent: false }), [`${BLANK}${FULL}${FULL}`, `${FULL}${BLANK}${FULL}`].join('\n'));
  assert.equal(normalizeWhitespace(art), [BLANK.repeat(6), `${BLANK}${FULL}${FULL}`, `${FULL}${BLANK}${FULL}`].join('\n'));
});

test('density changes and palette remapping leave blank Braille cells alone, as they do spaces', () => {
  assert.equal(adjustDensity(`${BLANK}${FULL}`, { direction: 'lighter', steps: 1 })[0], BLANK);
  assert.equal(adjustDensity(`${BLANK}\u{2801}`, { direction: 'denser', steps: 1 })[0], BLANK, 'a blank cell does not grow dots');
  const mapped = remapToPalette(`${BLANK}${FULL}`, ['#', '.']);
  assert.equal(mapped.art[0], BLANK, 'the background is not filled with palette characters');
  assert.equal(mapped.changed, 1);
});

test('symmetry is judged on visible ink only, so a space and a blank Braille cell are the same emptiness', () => {
  const a = symmetryScore(`\u{2840}${BLANK}\u{2880}`);
  const b = symmetryScore(`\u{2840} \u{2880}`);
  assert.equal(a, b);
});

/* ---------------------------------------------------------------- to_braille */

test('to_braille keeps at least one dot for anything visible, so faint characters do not vanish', () => {
  const out = toBraille(".',`:;\n.-.");
  for (const cell of toGrid(out).flat()) assert.notEqual(cell, BLANK, 'a visible character became an empty cell');
  // blanks stay blank, and trailing blanks are still trimmed
  const gap = toBraille('a b  ');
  assert.equal(toGrid(gap)[0].length, 3);
  assert.equal(toGrid(gap)[0][1], BLANK);
  assert.ok(isInk(toGrid(gap)[0][0]) && isInk(toGrid(gap)[0][2]));
});

test('heavier characters still get more dots than lighter ones', () => {
  const dots = (g) => g.codePointAt(0) - 0x2800;
  const pop = (n) => n.toString(2).replace(/0/g, '').length;
  const [light, heavy] = toGrid(toBraille('.#'))[0];
  assert.ok(pop(dots(heavy)) > pop(dots(light)));
});

/* ----------------------------------------------------------------- alignment */

test('aligning never pads a row past the width it was asked to fit', () => {
  // narrow characters count half, so the deficit is often fractional
  const rows = ['iii', 'i.l', 'abcd', 'W', '|||||', 'Mi', ''];
  for (const align of ['left', 'center', 'right']) {
    for (const width of [8, 9, 10, 11, 30]) {
      const out = alignRows(rows.join('\n'), { align, width });
      for (const [i, row] of out.split('\n').entries()) {
        const w = rowVisualWidth(toGrid(row)[0] || []);
        const own = rowVisualWidth(toGrid(rows[i])[0] || []);
        assert.ok(w <= Math.max(width, own) + 1e-9, `${align}/${width}: ${JSON.stringify(rows[i])} became ${w} wide`);
      }
    }
  }
  // the case rounding used to get wrong: 6.5 columns of deficit became 7
  const right = alignRows('iii\nabcdefgh', { align: 'right', width: 8 }).split('\n')[0];
  assert.equal(right.length - 3, 6);
  assert.ok(rowVisualWidth(toGrid(right)[0]) <= 8);
});
