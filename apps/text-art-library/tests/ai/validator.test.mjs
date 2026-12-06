import test from 'node:test';
import assert from 'node:assert/strict';
import { validateArt, autoFix, issueScore, ISSUE } from '../../ai/validator.js';
import { wosClassifyWidth } from '../../ai/width-model.js';
import { symmetryScore } from '../../ai/renderer.js';

const codes = (r) => r.issues.map((i) => i.code);
const find = (r, code) => r.issues.find((i) => i.code === code);

test('width verdicts are exactly the existing Frostline thresholds', () => {
  assert.equal(validateArt('a'.repeat(30)).wos.level, 'safe');
  assert.deepEqual(codes(validateArt('a'.repeat(30))), []);
  const caution = validateArt('a'.repeat(31));
  assert.equal(caution.wos.level, 'warn');
  assert.equal(find(caution, ISSUE.CAUTION_WIDTH).severity, 'warn');
  assert.equal(caution.ok, true);                 // a warning never blocks
  const wide = validateArt('a'.repeat(35));
  assert.equal(wide.wos.level, 'fail');
  assert.equal(find(wide, ISSUE.TOO_WIDE).severity, 'error');
  assert.equal(wide.ok, false);
  // and it agrees with the shared model for arbitrary art
  for (const art of ['..........', 'MMMMMMMMMMMMMMMMMMMMMM', 'iii|||...', '\u{1F338}'.repeat(40)]) {
    assert.equal(validateArt(art).wos.level, wosClassifyWidth(art).level);
  }
});

test('narrow characters count half: 60 dots is 30.0 columns and still safe', () => {
  const r = validateArt('.'.repeat(60));
  assert.equal(r.metrics.visualWidth, 30);
  assert.equal(r.wos.level, 'safe');
});

test('every compatibility verdict is labelled heuristic and unverified', () => {
  const r = validateArt('hello');
  assert.equal(r.wos.basis, 'heuristic');
  assert.equal(r.wos.verified, false);
  assert.match(r.wos.note, /not verified/i);
});

test('offending rows are listed so a repair prompt can point at them', () => {
  const art = ['short', 'x'.repeat(40), 'ok', 'y'.repeat(36)].join('\n');
  const issue = find(validateArt(art), ISSUE.TOO_WIDE);
  assert.deepEqual(issue.rows, [1, 3]);
});

test('POLICY: unusual characters are never rejected (no whitelist, per wos112)', () => {
  const exotic = [
    '\u{0E01}\u{0E07}\u{0E27}',           // Thai
    '\u{28FF}\u{2801}',                    // braille
    '\u{1F338}\u{1F525}\u{2728}',          // emoji
    '\u{E010}\u{E012}',                    // private-use (game glyphs)
    '\u{2060}\u{200D}\u{2063}',            // invisible joiners the library uses on purpose
    'a\u{333}\u{35C}b',                    // stacked combining marks
    '\u{3000}\u{A0}\u{FF08}\u{30CE}',      // fullwidth + NBSP
  ].join('\n');
  const r = validateArt(exotic);
  assert.equal(r.ok, true);
  assert.deepEqual(codes(r), []);
});

test('control characters (the stray "SYN" box) are flagged and auto-fixable', () => {
  const r = validateArt('a\u{16}b');
  const issue = find(r, ISSUE.CONTROL_CHARS);
  assert.ok(issue);
  assert.equal(issue.fixable, 'auto');
  assert.deepEqual(issue.codes, ['U+0016']);
  const fixed = autoFix('a\u{16}b', r);
  assert.equal(fixed.art, 'ab');
  assert.equal(validateArt(fixed.art).issues.length, 0);
});

test('whitespace hygiene findings are info-level and fixable', () => {
  const r = validateArt('a  \r\nb\t');
  for (const c of [ISSUE.TRAILING_SPACES, ISSUE.MIXED_NEWLINES, ISSUE.TAB_CHARS]) {
    assert.equal(find(r, c).severity, 'info', c);
    assert.equal(find(r, c).fixable, 'auto', c);
  }
  assert.equal(r.ok, true);
  const fixed = autoFix('a  \r\nb\t', r).art;
  assert.equal(validateArt(fixed).issues.length, 0);
});

test('broken surrogate halves are an error and are removed', () => {
  const bad = 'a' + String.fromCharCode(0xd800) + 'b';
  const r = validateArt(bad);
  assert.equal(find(r, ISSUE.BROKEN_SURROGATE).severity, 'error');
  assert.equal(autoFix(bad, r).art, 'ab');
  // a valid pair is untouched
  assert.equal(validateArt('\u{1F338}').ok, true);
});

test('empty, oversized and over-tall artwork', () => {
  assert.equal(find(validateArt(''), ISSUE.EMPTY).severity, 'error');
  assert.equal(find(validateArt('  \n \n'), ISSUE.EMPTY).severity, 'error');
  assert.equal(validateArt(null).ok, false);
  assert.ok(find(validateArt('a'.repeat(50), { maxChars: 40 }), ISSUE.TOO_LARGE));
  assert.ok(find(validateArt(Array(10).fill('a').join('\n'), { maxRows: 5 }), ISSUE.TOO_TALL));
});

test('requested-size drift is only advisory', () => {
  const r = validateArt('a'.repeat(28), { requestedWidth: 12 });
  assert.equal(find(r, ISSUE.SIZE_MISMATCH).severity, 'info');
  assert.equal(r.ok, true);
  assert.ok(!find(validateArt('a'.repeat(14), { requestedWidth: 12 }), ISSUE.SIZE_MISMATCH));
});

test('palette: soft mode warns, strict mode errors, auto-fix remaps by density', () => {
  const art = '@#\n#@';
  const soft = validateArt(art, { palette: ['#', '.'] });
  assert.equal(find(soft, ISSUE.PALETTE_VIOLATION).severity, 'warn');
  assert.deepEqual(find(soft, ISSUE.PALETTE_VIOLATION).characters, ['@']);
  const strict = validateArt(art, { palette: ['#', '.'], paletteStrict: true });
  assert.equal(find(strict, ISSUE.PALETTE_VIOLATION).severity, 'error');
  assert.equal(strict.ok, false);
  const fixed = autoFix(art, strict, { palette: ['#', '.'], paletteStrict: true });
  assert.equal(validateArt(fixed.art, { palette: ['#', '.'], paletteStrict: true }).ok, true);
  assert.match(fixed.applied.join(' '), /palette/);
  // a palette that is only PREFERRED is reported, not enforced behind the editor's back
  const kept = autoFix(art, soft, { palette: ['#', '.'] });
  assert.equal(kept.art, art);
  assert.equal(kept.changed, false);
  assert.ok(find(validateArt(kept.art, { palette: ['#', '.'] }), ISSUE.PALETTE_VIOLATION), 'and the warning stays');
  // multi-character palette tokens (kaomoji parts) contribute their graphemes
  assert.ok(!find(validateArt('(\u{25D5}\u{25D5})', { palette: ['(\u{25D5}\u{25D5})'] }), ISSUE.PALETTE_VIOLATION));
});

test('symmetry is checked only when requested, and auto-fixed by mirroring', () => {
  const lopsided = '/\\_\n|  ';
  assert.ok(!find(validateArt(lopsided), ISSUE.ASYMMETRIC));
  assert.ok(!find(validateArt(lopsided, { symmetry: 'asymmetrical' }), ISSUE.ASYMMETRIC));
  const r = validateArt(lopsided, { symmetry: 'symmetrical' });
  assert.equal(find(r, ISSUE.ASYMMETRIC).fixable, 'auto');
  const fixed = autoFix(lopsided, r);
  assert.equal(symmetryScore(fixed.art), 1);
  assert.ok(!find(validateArt(fixed.art, { symmetry: 'symmetrical' }), ISSUE.ASYMMETRIC));
});

test('indented symmetrical art is not reported as asymmetrical, and auto-fix keeps its place', () => {
  const wolf = '  /\\_/\\\n ( o.o )\n  > ^ <';
  assert.ok(!find(validateArt(wolf, { symmetry: 'symmetrical' }), ISSUE.ASYMMETRIC));
  const lopsided = '    /\\_\n    |  ';
  const r = validateArt(lopsided, { symmetry: 'symmetrical' });
  assert.ok(find(r, ISSUE.ASYMMETRIC));
  const fixed = autoFix(lopsided, r);
  assert.equal(symmetryScore(fixed.art), 1);
  assert.ok(fixed.art.split('\n').every((l) => l.startsWith('    ')), 'indent survives the repair');
});

test('auto-fix trims a shared left margin when that brings the width down', () => {
  const art = `${' '.repeat(8)}${'x'.repeat(30)}\n${' '.repeat(8)}yy`;
  const r = validateArt(art);
  assert.equal(r.wos.level, 'fail');
  const fixed = autoFix(art, r);
  assert.equal(validateArt(fixed.art).wos.level, 'safe');
  assert.match(fixed.applied.join(' '), /margin/);
  // genuinely over-wide art is NOT mangled: it is left for an AI correction round
  const wide = 'x'.repeat(40);
  const untouched = autoFix(wide, validateArt(wide));
  assert.equal(untouched.art, wide);
  assert.equal(untouched.changed, false);
});

test('auto-fix is idempotent and leaves clean art byte-for-byte alone', () => {
  const clean = '  /\\_/\\\n ( o.o )\n  > ^ <';
  const r = validateArt(clean);
  assert.deepEqual(codes(r), []);
  const fixed = autoFix(clean, r);
  assert.equal(fixed.art, clean);
  assert.equal(fixed.changed, false);
  assert.deepEqual(fixed.applied, []);
});

test('issueScore ranks errors above warnings above info', () => {
  const none = issueScore(validateArt('ok'));
  const info = issueScore(validateArt('ok  '));
  const warn = issueScore(validateArt('a'.repeat(31)));
  const err = issueScore(validateArt('a'.repeat(40)));
  assert.ok(none < info && info < warn && warn < err);
});

test('metrics describe the artwork', () => {
  const r = validateArt('ab\ncd\n\n');
  assert.equal(r.metrics.rows, 2);
  assert.equal(r.metrics.cells, 2);
  assert.equal(r.metrics.graphemes, 4 + 0 + 0);
  assert.equal(r.metrics.inkRatio, 1);
  assert.ok(r.metrics.symmetry >= 0 && r.metrics.symmetry <= 1);
});
