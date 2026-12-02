import test from 'node:test';
import assert from 'node:assert/strict';
import * as R from '../../ai/renderer.js';
import { segmentGraphemes } from '../../ai/graphemes.js';

const NBSP = '\u{A0}';
const IDEO = '\u{3000}';
const COMBO = 'e\u{301}';
const rtrim = (str) => str.split('\n').map((l) => l.replace(/ +$/, '')).join('\n');
const FAMILY = '\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}';

/* ---------------------------------------------------------- mirror tables */

test('mirror tables are involutions and each glyph appears in at most one pair', () => {
  for (const axis of ['h', 'v']) {
    const seen = new Set();
    for (const [a, b] of R.MIRROR_PAIRS[axis]) {
      assert.notEqual(a, b);
      assert.ok(!seen.has(a) && !seen.has(b), `${a}${b} duplicated on axis ${axis}`);
      seen.add(a); seen.add(b);
      assert.equal(R.mirrorGlyph(R.mirrorGlyph(a, axis), axis), a);
      assert.equal(R.mirrorGlyph(R.mirrorGlyph(b, axis), axis), b);
    }
  }
});

test('braille mirroring swaps dot columns/rows and is an involution for all 256 cells', () => {
  assert.equal(R.mirrorGlyph('\u{2801}', 'h'), '\u{2808}'); // dot1 -> dot4
  assert.equal(R.mirrorGlyph('\u{2801}', 'v'), '\u{2840}'); // dot1 -> dot7
  for (let b = 0; b < 256; b++) {
    const g = String.fromCodePoint(0x2800 + b);
    for (const axis of ['h', 'v']) assert.equal(R.mirrorGlyph(R.mirrorGlyph(g, axis), axis), g);
  }
});

test('glyphs with no twin are left alone', () => {
  for (const g of ['a', 'x', '*', '\u{1F338}', COMBO]) assert.equal(R.mirrorGlyph(g, 'h'), g);
});

/* ------------------------------------------------------------- mirroring */

test('horizontal flip reverses rows and swaps twins', () => {
  assert.equal(R.mirrorHorizontal('ab'), 'da'); // reversed 'ba', then b->d
  assert.equal(R.mirrorHorizontal('a/b'), 'd\\a');
  assert.equal(R.mirrorHorizontal('(o_o)'), '(o_o)');
  assert.equal(R.mirrorHorizontal('/\\'), '/\\');
});

test('horizontal flip keeps the margins, so flipping twice restores the art', () => {
  const art = '  /\\_/\\\n ( o.o )\n  > ^ <';
  assert.equal(rtrim(R.mirrorHorizontal(R.mirrorHorizontal(art))), art);
  // the left margin is part of the art's position and must survive the flip
  assert.equal(R.mirrorHorizontal('  ab').length, 4);
});

test('left-to-right / right-to-left build a symmetrical canvas', () => {
  assert.equal(R.mirrorHorizontal('ab\nc', { mode: 'left-to-right' }), 'aa\ncc');
  assert.equal(R.mirrorHorizontal('abc', { mode: 'left-to-right' }), 'aba');   // odd width keeps one centre
  assert.equal(R.mirrorHorizontal('abc', { mode: 'right-to-left' }), 'cbc');
  assert.throws(() => R.mirrorHorizontal('a', { mode: 'sideways' }), RangeError);
});

test('mirroring never splits combining marks or emoji sequences', () => {
  assert.equal(R.mirrorHorizontal(`${COMBO}x`), `x${COMBO}`);
  assert.equal(R.mirrorHorizontal(`${FAMILY}x`), `x${FAMILY}`);
  const sym = R.mirrorHorizontal(`${COMBO}${FAMILY}`, { mode: 'left-to-right' });
  assert.deepEqual(segmentGraphemes(sym), [COMBO, COMBO]);
});

test('vertical flip reverses rows and swaps twins', () => {
  assert.equal(R.mirrorVertical('12\n34'), '34\n12');
  assert.equal(R.mirrorVertical('/\\\n^v'), 'v^\n\\/');
  assert.equal(R.mirrorVertical('a\nb\nc', { mode: 'top-to-bottom' }), 'a\nb\na');
  assert.equal(R.mirrorVertical('a\nb\nc', { mode: 'bottom-to-top' }), 'c\nb\nc');
});

test('symmetry score and symmetrize', () => {
  assert.equal(R.symmetryScore('(o)'), 1);
  assert.equal(R.symmetryScore('\u{2588}\u{2588}'), 1);
  assert.ok(R.symmetryScore('ab') < 1);
  assert.equal(R.symmetryScore(''), 1);
  const lopsided = '/\\_\n|  ';
  const fixed = R.symmetrize(lopsided);
  assert.equal(R.symmetryScore(fixed), 1);
  // 'right' keeps the right half untouched
  const right = R.symmetrize('ab\ncd', { prefer: 'right' });
  assert.equal(R.symmetryScore(right), 1);
  assert.ok(right.split('\n')[0].endsWith('b'));
});

test('symmetry is judged on the drawing, not its margins (indented, right-trimmed art)', () => {
  const wolf = '  /\\_/\\\n ( o.o )\n  > ^ <';          // centred the way Frostline stores art
  assert.equal(R.symmetryScore(wolf), 1);
  const moved = wolf.split('\n').map((l) => `      ${l}`).join('\n');
  assert.equal(R.symmetryScore(moved), 1);                // same figure, different indent, same score
  const cat = '/\\_/\\\n( -.- )\n > ~ <';                // top row is off-centre by one cell
  assert.equal(R.symmetryScore(cat), 0.5);                // 3 of the 6 comparable pairs match: row 0 is off-centre
  assert.equal(R.symmetryScore('    x'), 1);              // a single ink column is trivially symmetrical
});

test('mirroring keeps the figure where it is: margins stay, only the drawing flips', () => {
  const tri = '    ##\n   ###\n  ####';                   // right-aligned triangle, ink spans columns 2..5
  assert.equal(rtrim(R.mirrorHorizontal(tri)), '  ##\n  ###\n  ####');
  assert.ok(R.mirrorHorizontal(tri).split('\n').every((l) => l.startsWith('  ')));
  const wolf = '  /\\_/\\\n ( o.o )\n  > ^ <';
  assert.equal(rtrim(R.mirrorHorizontal(wolf)), wolf);    // already symmetrical: flips onto itself, same place
  assert.equal(R.symmetrize(wolf), wolf);                 // and symmetrize leaves it alone
  assert.equal(R.mirrorHorizontal('   \n   '), '   \n   '); // nothing to mirror
});

test('vertical mirroring leaves blank rows above and below in place', () => {
  assert.equal(R.mirrorVertical('\n\n12\n34\n\n'), '\n\n34\n12\n\n');
  assert.equal(R.mirrorVertical('\n  \n'), '\n  \n');
});

test('symmetrize on indented, lopsided art repairs it without moving or shrinking the figure', () => {
  const lopsided = '   /\\_\n   |  ';
  const fixed = R.symmetrize(lopsided);
  assert.equal(R.symmetryScore(fixed), 1);
  assert.ok(fixed.split('\n').every((l) => l.startsWith('   ')), 'left margin kept');
  assert.equal(fixed.split('\n')[0].indexOf('/'), 3, 'the left half of the drawing is where it was');
  // wider drawing, richer RIGHT half: auto keeps the right half and indentation
  const heavyRight = '  a#\n  ###'.replace('a', ' ');
  const out = R.symmetrize(heavyRight);
  assert.equal(R.symmetryScore(out), 1);
  assert.ok(out.split('\n').every((l) => l.startsWith('  ')));
});

/* ----------------------------------------------- whitespace preservation */

test('leading spaces, NBSP and ideographic spaces survive a double flip', () => {
  const art = `  ${NBSP}${IDEO}a\n${IDEO}${IDEO}b`;
  assert.equal(rtrim(R.mirrorHorizontal(R.mirrorHorizontal(art))), art);
  assert.equal(rtrim(R.mirrorVertical(R.mirrorVertical(art))), art);
});

test('normalizeWhitespace keeps indentation and intentional blanks, strips junk', () => {
  const art = `  x \t\n${NBSP}${NBSP}y${NBSP}\n\n${IDEO}z\n  \n\n`;
  const out = R.normalizeWhitespace(art);
  assert.equal(out, `  x\n${NBSP}${NBSP}y${NBSP}\n\n${IDEO}z`);
  assert.equal(R.normalizeWhitespace('a\u{16}b'), 'ab');
  assert.equal(R.normalizeWhitespace('a\r\nb'), 'a\nb');
  assert.equal(R.normalizeWhitespace('\t\tq'), '        q');
  assert.equal(R.normalizeWhitespace('\n\nx', { dropLeadingBlankRows: true }), 'x');
  assert.equal(R.normalizeWhitespace('\n\nx'), '\n\nx');
});

/* -------------------------------------------------------------- alignment */

test('alignRows centres each row by visual width (left padding only)', () => {
  assert.equal(R.alignRows('a\nbbbb'), ' a\nbbbb');
  assert.equal(R.alignRows('i\nbbbb'), ' i\nbbbb');        // narrow char is 0.5 wide
  assert.equal(R.alignRows('a\nbbbb', { align: 'right' }), '   a\nbbbb');
  assert.equal(R.alignRows('  a\nbbbb', { align: 'left' }), 'a\nbbbb');
  assert.equal(R.alignRows('a', { align: 'center', width: 7 }), '   a');
  assert.throws(() => R.alignRows('a', { align: 'diagonal' }), RangeError);
});

test('centerBlock shifts the whole block without changing its shape', () => {
  assert.equal(R.centerBlock('ab\nc', { width: 6 }), '  ab\n  c');
  assert.equal(R.centerBlock('ab\nc', { width: 1 }), 'ab\nc');
});

/* ---------------------------------------------------------------- resizing */

test('resizeCanvas pads, crops, and reports what a crop destroyed', () => {
  assert.equal(R.resizeCanvas('ab', { width: 4, height: 2 }).art, 'ab  \n    ');
  assert.equal(R.resizeCanvas('ab', { width: 4, anchor: 'center' }).art, ' ab ');
  const crop = R.resizeCanvas('abcd', { width: 2 });
  assert.equal(crop.art, 'ab');
  assert.deepEqual(crop.cropped, { columns: 2, rows: 0, ink: 2 });
  assert.equal(R.resizeCanvas('abcd', { width: 2, anchor: 'center' }).art, 'bc');
  assert.equal(R.resizeCanvas('a\nb\nc', { height: 2 }).art, 'a\nb');
  assert.equal(R.resizeCanvas('a\nb\nc', { height: 2, anchor: 'bottom' }).art, 'b\nc');
  assert.throws(() => R.resizeCanvas('a', { anchor: 'nowhere' }), RangeError);
});

test('resizeCanvas crops by grapheme, never inside a combining sequence', () => {
  const out = R.resizeCanvas(`${COMBO}${COMBO}${COMBO}`, { width: 2 }).art;
  assert.deepEqual(segmentGraphemes(out), [COMBO, COMBO]);
});

test('shift and row/column manipulation', () => {
  assert.equal(R.shiftArt('a\nb', { dx: 2 }), '  a\n  b');
  assert.equal(R.shiftArt('abc', { dx: -1 }), 'bc');
  assert.equal(R.shiftArt('a', { dy: 2 }), '\n\na');
  assert.equal(R.insertRow('a\nc', 1, 'b'), 'a\nb\nc');
  assert.equal(R.deleteRow('a\nb\nc', 1), 'a\nc');
  assert.equal(R.duplicateRow('a\nb', 0), 'a\na\nb');
  assert.equal(R.insertColumn('ac\nbd', 1, '-'), 'a-c\nb-d');
  assert.equal(R.deleteColumn('abc\ndef', 1), 'ac\ndf');
  assert.equal(R.deleteRow('a', 9), 'a');
});

/* ------------------------------------------------------------ substitution */

test('substituteChars swaps by grapheme and ignores malformed keys', () => {
  assert.equal(R.substituteChars('a*a', { '*': '\u{2605}' }), 'a\u{2605}a');
  assert.equal(R.substituteChars('a*a', { '**': 'X' }), 'a*a');
  assert.equal(R.substituteChars(`${COMBO}*`, { '*': '#' }), `${COMBO}#`);
  assert.equal(R.substituteChars(`${COMBO}`, { e: 'X' }), COMBO); // e+accent is ONE grapheme, not 'e'
});

test('remapToPalette moves strays to the nearest-density palette member and counts changes', () => {
  const { art, changed } = R.remapToPalette('@ .\n#%', ['#', '.']);
  assert.equal(changed, 2); // '@' and '%' are outside the palette
  for (const g of segmentGraphemes(art.replace(/[\s\n]/g, ''))) assert.ok(['#', '.'].includes(g));
  assert.equal(R.remapToPalette('abc', []).changed, 0);
  // in-palette ink and blanks are untouched
  assert.equal(R.remapToPalette('# #', ['#']).art, '# #');
});

/* ---------------------------------------------------------------- density */

test('adjustDensity moves along the ramp, never deleting ink', () => {
  const dense = R.adjustDensity('.', { direction: 'denser' });
  assert.ok(R.charDensity(dense) > R.charDensity('.'));
  const light = R.adjustDensity('$', { direction: 'lighter' });
  assert.ok(R.charDensity(light) < R.charDensity('$'));
  assert.equal(R.adjustDensity('\u{2588}', { direction: 'lighter' }), '\u{2593}');
  assert.equal(R.adjustDensity('\u{2591}', { direction: 'lighter' }), '\u{2591}'); // lightest shade stays
  assert.equal(R.adjustDensity('\u{28FF}', { direction: 'lighter' }), '\u{287F}'); // drops exactly one dot
  assert.equal(R.adjustDensity(' x ', { direction: 'lighter', steps: 99 }).trim().length, 1);
  assert.equal(R.adjustDensity('\u{1F338}', { direction: 'denser' }), '\u{1F338}');
  assert.throws(() => R.adjustDensity('a', { direction: 'sideways' }), RangeError);
});

test('charDensity ordering and inkRatio', () => {
  assert.equal(R.charDensity(' '), 0);
  assert.ok(R.charDensity('.') < R.charDensity('o'));
  assert.ok(R.charDensity('o') < R.charDensity('@'));
  assert.equal(R.charDensity('\u{2588}'), 1);
  assert.equal(R.charDensity('\u{2800}'), 0);
  assert.equal(R.charDensity('\u{28FF}'), 1);
  assert.equal(R.inkRatio(''), 0);
  assert.equal(R.inkRatio('ab\n  '), 1); // trailing blank rows are not counted
  assert.equal(R.inkRatio('a '), 0.5);
});

/* ------------------------------------------------------------ composition */

test('trimMargins drops blank edge rows and the shared left indent only', () => {
  assert.equal(R.trimMargins('\n   a\n    b\n\n'), 'a\n b');
  assert.equal(R.trimMargins('  a', { leftIndent: false }), '  a');
  assert.equal(R.trimMargins('x\n   y'), 'x\n   y'); // x has no indent -> nothing shared
});

test('addCaption centres under the art, cleans the text, and bounds its length', () => {
  assert.equal(R.addCaption('ab\ncd', 'X'), 'ab\ncd\n\nX');
  assert.equal(R.addCaption('abcd', 'XY', { gap: 0 }), 'abcd\n XY');
  assert.equal(R.addCaption('ab', 'LONGER CAPTION'), 'ab\n\nLONGER CAPTION');
  assert.equal(R.addCaption('ab', 'a\nb\u{16}c', { gap: 0 }), 'ab\na bc');
  assert.equal(R.addCaption('ab', '   '), 'ab');
  assert.equal(segmentGraphemes(R.addCaption('a', 'x'.repeat(200), { gap: 0 }).split('\n')[1]).length, 60);
});

test('composeHorizontal / composeVertical align by visual width', () => {
  assert.equal(R.composeHorizontal(['ab\ncd', 'X'], { gap: 1 }), 'ab X\ncd');
  assert.equal(R.composeHorizontal(['a', 'b\nc'], { gap: 1, valign: 'bottom' }), '  b\na c');
  assert.equal(R.composeVertical(['abcd', 'c'], { align: 'center', gap: 1 }), 'abcd\n\n c');
  assert.equal(R.composeHorizontal([], {}), '');
});

test('toBraille is a density-faithful, blank-trimmed conversion', () => {
  assert.equal(R.toBraille('\u{2588}'), '\u{28FF}');
  assert.equal(R.toBraille('x  '), R.toBraille('x'));
  const out = R.toBraille('# \n  ');
  assert.equal(segmentGraphemes(out.split('\n')[0]).length, 1);
  assert.notEqual(R.toBraille('@'), '\u{2800}');
});

/* ------------------------------------------------------ operation router */

test('applyOperations runs ordered ops and reports each', () => {
  const { art, applied } = R.applyOperations('ab', [
    { op: 'mirror', axis: 'horizontal', mode: 'left-to-right' },
    { op: 'caption', text: 'Hi', gap: 0 },
  ]);
  assert.equal(art, 'aa\nHi');
  assert.deepEqual(applied.map((a) => [a.op, a.ok]), [['mirror', true], ['caption', true]]);
});

test('applyOperations skips unknown/malformed ops without discarding the rest', () => {
  const { art, applied } = R.applyOperations('abc', [
    { op: 'teleport' },
    null,
    { op: 'remap_palette' },                       // no palette anywhere
    { op: 'resize', width: 2 },
  ]);
  assert.equal(art, 'ab');
  assert.equal(applied[0].ok, false);
  assert.equal(applied[1].ok, false);
  assert.equal(applied[2].ok, false);
  assert.equal(applied[3].ok, true);
});

test('applyOperations clamps hostile arguments and caps the op count', () => {
  const { art } = R.applyOperations('a', [{ op: 'resize', width: 99999, height: 99999 }], { maxWidth: 20, maxHeight: 10 });
  assert.ok(art.split('\n').length <= 10);
  const many = Array.from({ length: 50 }, () => ({ op: 'shift', dx: 1 }));
  const res = R.applyOperations('a', many);
  assert.equal(res.applied.length, 12);
});

test('applyOperations uses the context palette for remap_palette', () => {
  const { art, applied } = R.applyOperations('@@', [{ op: 'remap_palette' }], { palette: ['#'] });
  assert.equal(art, '##');
  assert.ok(applied[0].ok);
});

test('applyOperations supports symmetrize, density, braille, trim, substitute', () => {
  const sym = R.applyOperations('/\\_\n|  ', [{ op: 'symmetrize' }]).art;
  assert.equal(R.symmetryScore(sym), 1);
  assert.ok(R.applyOperations('.', [{ op: 'density', direction: 'denser', steps: 2 }]).art !== '.');
  assert.equal(R.applyOperations('\u{2588}', [{ op: 'to_braille' }]).art, '\u{28FF}');
  assert.equal(R.applyOperations('\n  a', [{ op: 'trim' }]).art, 'a');
  assert.equal(R.applyOperations('a-a', [{ op: 'substitute', map: { '-': '=' } }]).art, 'a=a');
});
