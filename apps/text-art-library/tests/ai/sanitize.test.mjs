// The shared text hygiene (ai/sanitize.js) and the linear, forgiving JSON extraction in
// ai/schema.js. Each rule here closes a way for oversized or hostile input to cost time,
// money or a broken record.

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ID_RE, isValidId, clip, cleanText, cleanPaletteToken, cleanPalette, cleanFingerprint, COMPOSITION_KEYS,
  MAX_PALETTE_TOTAL_UNITS,
} from '../../ai/sanitize.js';
import { COMPOSITION_KEYS as ENGINE_KEYS } from '../../ai/reference-engine.js';
import {
  normalizeRequest, extractJsonText, extractJsonCandidates, parseModelJson, sanitizeOperations, validateGeneration,
} from '../../ai/schema.js';

const GRIN = '\u{1F600}';                       // one character, two UTF-16 units
const FAMILY = '\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}\u{200D}\u{1F466}';   // one grapheme, 11 units
const ZALGO = (n) => 'a' + '\u{301}'.repeat(n);   // one grapheme of n + 1 units

function elapsed(fn) {
  const t = process.hrtime.bigint();
  const out = fn();
  return { out, ms: Number(process.hrtime.bigint() - t) / 1e6 };
}

/* ---------------------------------------------------------------- basics */

test('clip never leaves half of a surrogate pair behind', () => {
  assert.equal(clip('abc', 2), 'ab');
  assert.equal(clip('a' + GRIN, 2), 'a', 'cutting inside the pair drops the whole character');
  assert.equal(clip('a' + GRIN, 3), 'a' + GRIN);
  assert.equal(clip(GRIN, 1), '');
  assert.equal(clip(GRIN + GRIN, 3), GRIN);
  assert.equal(clip(null, 5), '');
  assert.equal(clip(12345, 3), '123');
  assert.equal(clip('abc', 0), '');
  assert.equal(clip('abc', undefined), 'abc', 'no usable limit leaves it alone');
  for (let n = 0; n < 8; n++) {
    const out = clip('x' + GRIN + 'y' + GRIN, n);
    assert.ok(![...out].some((c) => c.length === 1 && c >= '\u{D800}' && c <= '\u{DFFF}'), `no lone surrogate at ${n}`);
  }
});

test('cleanText makes one tidy line: control characters and runs of space collapse, then it is clipped', () => {
  assert.equal(cleanText('  a \u{16}  b\n\n c\t', 50), 'a b c');
  assert.equal(cleanText(null, 5), '');
  assert.equal(cleanText({ toString: () => 'obj' }, 10), 'obj');
  assert.equal(cleanText('abc def', 4), 'abc', 'no trailing space is left where the cut fell');
  assert.equal(cleanText('ab' + GRIN, 3), 'ab', 'no half character either');
});

test('ids: letters, digits, dot, dash, underscore, 1-200 long, never only dots', () => {
  for (const ok of ['a', 'job-1', 'a.b', 'a..b', '.hidden', 'v1.2.3', 'x'.repeat(200)]) assert.equal(isValidId(ok), true, ok);
  for (const bad of ['', '.', '..', '...', 'x'.repeat(201), 'a/b', 'a b', 'a\n', '%2e%2e', null, undefined, 5, {}]) assert.equal(isValidId(bad), false, String(bad));
  assert.equal(ID_RE.test('..'), false);
});

/* --------------------------------------------------------------- palettes */

test('palette tokens: short, one line, and not made of an arbitrarily long grapheme', () => {
  for (const ok of ['\u{2588}', '\u{2591}\u{2592}\u{2593}', FAMILY, '>>>', '@', 'ab', '\u{2800}']) assert.equal(cleanPaletteToken(ok), ok);
  for (const bad of ['', ' ', '   ', '\u{3000}', 'a\nb', 'a\rb', 'a\tb', 'a\u{2028}b', 'a\u{2029}b', 'a\u{85}b', 'a\u{0}b', 'abcdefghijklm', 'x'.repeat(25), ZALGO(30), null, 5, ['a']]) {
    assert.equal(cleanPaletteToken(bad), null, JSON.stringify(String(bad).slice(0, 20)));
  }
  // exactly 12 characters passes, 13 does not
  assert.equal(cleanPaletteToken('abcdefghijkl'), 'abcdefghijkl');
});

test('a token cannot be made expensive: thousands of combining marks are refused before anything counts them', () => {
  const big = ZALGO(200_000);
  const { ms } = elapsed(() => { for (let i = 0; i < 400; i++) cleanPaletteToken(big); });
  assert.ok(ms < 100, `400 huge tokens took ${ms}ms`);
});

test('cleanPalette: distinct, bounded in count and in total size, and cheap to refuse junk', () => {
  assert.deepEqual(cleanPalette(['a', 'b', 'a', '', 7, 'c']), ['a', 'b', 'c']);
  assert.deepEqual(cleanPalette('abc'), []);
  assert.deepEqual(cleanPalette(null), []);
  const many = Array.from({ length: 5000 }, (_, i) => String.fromCodePoint(0x4e00 + i));
  assert.equal(cleanPalette(many, { max: 400 }).length, 400);
  assert.equal(cleanPalette(many, { max: 10 }).length, 10);
  // only the first `scan` entries are looked at, so a giant array of junk costs almost nothing
  const junk = new Array(2_000_000).fill(7);
  const { out, ms } = elapsed(() => cleanPalette(junk, { max: 400 }));
  assert.deepEqual(out, []);
  assert.ok(ms < 50, `scanned 2M junk entries in ${ms}ms`);
  // 24-unit tokens: the total allowance stops the list long before 400
  const fat = Array.from({ length: 400 }, (_, i) => `${String(i).padStart(3, '0')}${'x'.repeat(20)}`);
  const kept = cleanPalette(fat);
  assert.ok(kept.length < 400);
  assert.ok(kept.join('').length <= MAX_PALETTE_TOTAL_UNITS);
});

test('a hostile palette cannot inflate the request: the worst case is a few thousand characters', () => {
  const evil = Array.from({ length: 800 }, (_, i) => ZALGO(8000 + i));
  const r = normalizeRequest('generate', { prompt: 'x', palette: evil });
  assert.deepEqual(r.value.palette, []);
  const wide = Array.from({ length: 800 }, (_, i) => `${i.toString(36).padStart(4, '0')}${FAMILY}`.slice(0, 24));
  const r2 = normalizeRequest('generate', { prompt: 'x', palette: wide });
  assert.ok(r2.value.palette.join(' ').length <= MAX_PALETTE_TOTAL_UNITS + r2.value.palette.length);
});

/* ------------------------------------------------------------ fingerprints */

test('fingerprints keep only the known composition keys, bounded numbers and short single characters', () => {
  const fp = cleanFingerprint({
    count: 3.4, avgInk: 7, avgSymmetry: -1, avgCols: 20.4, avgRows: 'x', complexity: 9,
    composition: { ascii: 0.12345, braille: 5, evil: 1, __proto__: { polluted: 1 }, constructor: 1 },
    topChars: [{ ch: '*', share: 0.2 }, { ch: '', share: 1 }, null, { ch: 'ab', share: 0.1 }, { ch: ' ', share: 0.3 },
      { ch: ZALGO(40), share: 0.4 }, { ch: FAMILY, share: 0.05 }, { ch: 'x'.repeat(1_000_000), share: 0.1 }, { ch: '\n', share: 1 }, { ch: 5, share: 1 }],
  });
  assert.deepEqual(fp.composition, { ascii: 0.123, braille: 1 });
  assert.equal(Object.getPrototypeOf(fp.composition), Object.prototype);
  assert.equal({}.polluted, undefined);
  assert.deepEqual(fp.topChars, [{ ch: '*', share: 0.2 }, { ch: 'a', share: 0.1 }, { ch: FAMILY, share: 0.05 }]);
  assert.equal(fp.count, 3);
  assert.equal(fp.avgInk, 1);
  assert.equal(fp.avgSymmetry, 0);
  assert.equal(fp.avgCols, 20);
  assert.equal(fp.avgRows, 0);
  assert.equal(fp.complexity, 5);
  assert.equal(cleanFingerprint({ count: 0 }), null);
  assert.equal(cleanFingerprint({ count: -4 }), null);
  assert.equal(cleanFingerprint([1]), null);
  assert.equal(cleanFingerprint('x'), null);
  assert.equal(cleanFingerprint(null), null);
  assert.equal(cleanFingerprint({ count: 2 }).complexity, 1, 'a missing complexity is the lowest one');
});

test('the composition keys the sanitizer allows are exactly the ones the reference engine produces', () => {
  assert.deepEqual([...COMPOSITION_KEYS], [...ENGINE_KEYS]);
});

test('records and requests clean a fingerprint the same way (one implementation)', async () => {
  const { sanitizeProfileInput } = await import('../../netlify/functions/_ai/records.js');
  const raw = { count: 2, composition: { ascii: 0.5, evil: 1 }, topChars: [{ ch: ZALGO(40), share: 1 }, { ch: '#', share: 0.5 }] };
  const viaRequest = normalizeRequest('generate', { prompt: 'x', fingerprint: raw }).value.fingerprint;
  const viaRecord = sanitizeProfileInput({ name: 'n', fingerprint: raw }).fingerprint;
  assert.deepEqual(viaRecord, viaRequest);
  assert.deepEqual(viaRecord.composition, { ascii: 0.5 });
});

/* --------------------------------------------------- JSON extraction */

test('extractJsonText finds the first balanced object, ignoring braces inside strings', () => {
  assert.equal(extractJsonText('noise {"a": "}{", "b": {"c": 1}} tail'), '{"a": "}{", "b": {"c": 1}}');
  assert.equal(extractJsonText('no braces here'), null);
  assert.equal(extractJsonText('{"a": "never closed'), null);
  assert.equal(extractJsonText('\u{FEFF}{"a":1}'), '{"a":1}');
  assert.equal(extractJsonText(null), null);
});

test('a brace in the model\'s chatter does not hide the real answer', () => {
  const answer = '{"art": "o", "title": "Dot"}';
  const cands = extractJsonCandidates(`Sure! Use {braces} like so. Here it is: ${answer} Hope that helps {again}`);
  assert.deepEqual(cands, ['{braces}', answer, '{again}']);
  const parsed = parseModelJson(`Sure! Use {braces} like so. Here it is: ${answer}`);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.value.art, 'o', 'the candidate that looks like an answer wins');
  // an opening brace that is never closed does not hide it either
  const parsed2 = parseModelJson(`Here { is the art:\n${answer}`);
  assert.equal(parsed2.ok, true);
  assert.equal(parsed2.value.title, 'Dot');
  // with no answer-shaped object the first object is still returned
  assert.deepEqual(parseModelJson('{"x": 1} {"y": 2}').value, { x: 1 });
});

test('a response that opens JSON but never closes it is reported as cut off', () => {
  const r = parseModelJson('```json\n{"art": "abc", "title": "T');
  assert.equal(r.ok, false);
  assert.equal(r.truncated, true);
  assert.equal(parseModelJson('').ok, false);
  assert.equal(parseModelJson('   ').ok, false);
  assert.equal(parseModelJson('just words').ok, false);
});

test('a trailing comma is repaired, but a comma inside the art is left alone', () => {
  const r = parseModelJson('{"art": "(,  }\\n[ , ]", "title": "T",}');
  assert.equal(r.ok, true);
  assert.equal(r.value.art, '(,  }\n[ , ]');
  assert.equal(parseModelJson('{"list": [1, 2, 3,], "art": "x",}').value.list.length, 3);
  // already-valid JSON is parsed as is
  assert.equal(parseModelJson('{"art": ", }"}').value.art, ', }');
});

test('a drawing inside a code fence is the last resort', () => {
  const r = parseModelJson('Here you go:\n```text\n /\\_/\\\n( o.o )\n```\nenjoy');
  assert.equal(r.ok, true);
  assert.equal(r.degraded, true);
  assert.equal(r.value.art, ' /\\_/\\\n( o.o )');
  assert.equal(parseModelJson('```\n\n```').ok, false);
});

test('parsing hostile text is linear: no regex that retries from every backtick, brace or space', () => {
  const size = 200_000;
  const samples = {
    'backticks': '`'.repeat(size),
    'fence openers': '```a\n'.repeat(size / 5),
    'fence line, no end': '```' + ' '.repeat(size),
    // the inputs that took the previous regex 1.5 s per 64 KB (and grew with the square of the length)
    'fence, newlines, text': '```' + '\n'.repeat(size / 2) + 'x'.repeat(size / 2),
    'fence, spaces, text': '```' + ' '.repeat(size / 2) + 'x'.repeat(size / 2),
    'braces': '{'.repeat(size),
    'open brace spam in prose': 'x {'.repeat(size / 3),
    'quotes': '{"'.repeat(size / 2),
    'commas and spaces': '{"a": [' + ', '.repeat(size / 2),
    'newlines': '\n'.repeat(size),
    'spaces': ' '.repeat(size) + '{',
  };
  for (const [name, text] of Object.entries(samples)) {
    const { ms } = elapsed(() => parseModelJson(text));
    assert.ok(ms < 750, `${name}: ${Math.round(ms)}ms for ${size} characters`);
  }
});

/* ------------------------------------------------ places that cut text */

test('operations arguments are cut without splitting characters', () => {
  const { ops } = sanitizeOperations([
    { op: 'caption', text: 'x'.repeat(199) + GRIN, align: 'center' },
    { op: 'remap_palette', palette: ['a' + GRIN.repeat(8), GRIN.repeat(9)] },
    { op: 'substitute', map: { ['k' + GRIN.repeat(4)]: 'v'.repeat(15) + GRIN } },
  ]);
  const lone = (s) => [...s].some((c) => c.length === 1 && c >= '\u{D800}' && c <= '\u{DFFF}');
  assert.equal(lone(ops[0].text), false);
  assert.equal(ops[0].text.length, 199);
  for (const t of ops[1].palette) assert.equal(lone(t), false);
  for (const [k, v] of Object.entries(ops[2].map)) { assert.equal(lone(k), false); assert.equal(lone(v), false); }
});

test('the prompt text and reference art are cut without splitting characters', () => {
  const r = normalizeRequest('generate', { prompt: 'x'.repeat(1999) + GRIN, references: [{ art: 'y'.repeat(2999) + GRIN, title: 'T' }] }, { maxPromptChars: 2000 });
  assert.equal(r.ok, false, 'over the limit is still reported');
  assert.equal(r.value.text.length, 1999);
  assert.equal(r.value.references[0].art.length, 2999);
});

test('titles, tags and notes from a model are cleaned with the same rules', () => {
  const v = validateGeneration({ art: 'x', title: 'T'.repeat(79) + GRIN, tags: ['A B', 'a\u{16}b', 'x'.repeat(30)], notes: 'n' }).value;
  assert.equal(v.title.length, 79);
  assert.ok(v.tags.every((t) => t.length <= 24));
});
