import test from 'node:test';
import assert from 'node:assert/strict';
import {
  segmentGraphemes,
  segmentGraphemesFallback,
  graphemeCount,
  isBlankGrapheme,
  normalizeNewlines,
  CONTROL_CHARS_RE,
} from '../../ai/graphemes.js';

const CORPUS = [
  'plain',
  'e\u{301}x',                       // combining acute
  'a\u{333}\u{35c}b',                // stacked combining marks (kaomoji style)
  '\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}z', // ZWJ family
  '\u{1F1EF}\u{1F1F5}\u{1F1FA}\u{1F1F8}', // two flags
  '\u{1F44D}\u{1F3FD}!',             // thumbs up + skin tone
  '\u{2764}\u{FE0F}x',               // heart + VS16
  '\u{2800}\u{28FF}',                // braille
  '\u{3000}\u{A0} ',                 // ideographic space, NBSP, space
];

test('segmentation keeps clusters whole', () => {
  assert.equal(graphemeCount('e\u{301}'), 1);
  assert.equal(graphemeCount('a\u{333}\u{35c}b'), 2);
  assert.equal(graphemeCount('\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}'), 1);
  assert.equal(graphemeCount('\u{1F1EF}\u{1F1F5}\u{1F1FA}\u{1F1F8}'), 2);
  assert.equal(graphemeCount('\u{1F44D}\u{1F3FD}'), 1);
  assert.equal(graphemeCount('\u{2764}\u{FE0F}'), 1);
  assert.equal(graphemeCount('\u{2800}\u{28FF}'), 2);
});

test('segmenting then joining returns the exact original string', () => {
  for (const s of CORPUS) assert.equal(segmentGraphemes(s).join(''), s);
});

test('fallback segmenter agrees with Intl.Segmenter on the corpus', () => {
  for (const s of CORPUS) {
    assert.deepEqual(segmentGraphemesFallback(s), segmentGraphemes(s), JSON.stringify(s));
  }
});

test('null / undefined / empty input is safe', () => {
  assert.deepEqual(segmentGraphemes(null), []);
  assert.deepEqual(segmentGraphemes(undefined), []);
  assert.deepEqual(segmentGraphemes(''), []);
});

test('blank detection covers the spaces Frostline art uses, not joiners', () => {
  for (const g of [' ', '\u{A0}', '\u{3000}', '\t', '\u{2003}', '\u{202F}']) assert.ok(isBlankGrapheme(g), JSON.stringify(g));
  for (const g of ['a', '.', '\u{200D}', '\u{2060}', '\u{2800}', '\u{1F338}']) assert.ok(!isBlankGrapheme(g), JSON.stringify(g));
});

test('control characters: SYN is matched, newline/tab/printables are not', () => {
  const re = new RegExp(CONTROL_CHARS_RE.source);
  assert.ok(re.test('a\u{16}b'));
  assert.ok(re.test('\u{0}'));
  assert.ok(re.test('\u{7F}'));
  assert.ok(!re.test('a\nb\tc d'));
  assert.ok(!re.test('\u{A0}\u{3000}\u{1F338}'));
});

test('newline normalization strips BOM and unifies endings', () => {
  assert.equal(normalizeNewlines('\u{FEFF}a\r\nb\rc\nd'), 'a\nb\nc\nd');
  assert.equal(normalizeNewlines(null), '');
});
