// The AI Studio must not invent compatibility rules that disagree with Frostline.
// ai/width-model.js is a module-form mirror of the width model in app.js; this
// test evaluates the REAL code out of app.js and compares the two exhaustively,
// so any future edit to either side fails loudly instead of drifting silently.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import * as mirror from '../../ai/width-model.js';

const here = dirname(fileURLToPath(import.meta.url));
const appSrc = readFileSync(join(here, '../../app.js'), 'utf8');

function loadAppModel() {
  const num = (name) => {
    const m = appSrc.match(new RegExp(`const\\s+${name}\\s*=\\s*(\\d+)`));
    assert.ok(m, `app.js no longer defines ${name} — update ai/width-model.js and this test`);
    return Number(m[1]);
  };
  const start = appSrc.indexOf('const WOS_NARROW_CHARS');
  const end = appSrc.indexOf('function spacesToNbsp');
  assert.ok(start > 0 && end > start, 'could not locate the width model block in app.js');
  const block = appSrc.slice(start, end);
  const code = `
    const WOS_SAFE_WIDTH = ${num('WOS_SAFE_WIDTH')};
    const WOS_HARD_LIMIT = ${num('WOS_HARD_LIMIT')};
    const WOS_DEFAULT_COLS = ${num('WOS_DEFAULT_COLS')};
    const WOS_DEFAULT_ROWS = ${num('WOS_DEFAULT_ROWS')};
    ${block}
    ({ WOS_SAFE_WIDTH, WOS_HARD_LIMIT, WOS_DEFAULT_COLS, WOS_DEFAULT_ROWS,
       WOS_NARROW_CHARS, WOS_WIDE_CHARS, wosCharWidth, wosVisualWidth,
       wosWidestVisualLine, wosClassifyWidth });
  `;
  return vm.runInNewContext(code, {});
}

const app = loadAppModel();
const plain = (o) => JSON.parse(JSON.stringify(o)); // vm results come from another realm

test('thresholds and canvas defaults match app.js', () => {
  assert.equal(mirror.WOS_SAFE_WIDTH, app.WOS_SAFE_WIDTH);
  assert.equal(mirror.WOS_HARD_LIMIT, app.WOS_HARD_LIMIT);
  assert.equal(mirror.WOS_DEFAULT_COLS, app.WOS_DEFAULT_COLS);
  assert.equal(mirror.WOS_DEFAULT_ROWS, app.WOS_DEFAULT_ROWS);
});

test('narrow and wide character sets match app.js', () => {
  assert.deepEqual([...mirror.WOS_NARROW_CHARS].sort(), [...app.WOS_NARROW_CHARS].sort());
  assert.deepEqual([...mirror.WOS_WIDE_CHARS].sort(), [...app.WOS_WIDE_CHARS].sort());
});

test('per-character width agrees for every BMP code unit', () => {
  for (let i = 0; i < 0x10000; i++) {
    const ch = String.fromCharCode(i);
    assert.equal(mirror.wosCharWidth(ch), app.wosCharWidth(ch), `U+${i.toString(16)}`);
  }
});

test('astral characters agree (emoji, math alphanumerics, CJK extension)', () => {
  for (const cp of [0x1f338, 0x1f525, 0x1f9f8, 0x1d400, 0x20000, 0x1065a, 0x1f1e6]) {
    const ch = String.fromCodePoint(cp);
    assert.equal(mirror.wosCharWidth(ch), app.wosCharWidth(ch));
    assert.equal(mirror.wosVisualWidth(ch), app.wosVisualWidth(ch));
  }
});

test('whole-art width and classification agree on a seeded random corpus', () => {
  let seed = 12345;
  const rnd = () => ((seed = (seed * 1664525 + 1013904223) >>> 0) / 0x100000000);
  const alphabet = [...'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ .,:;\'`|!il@#%&MW0123456789'] // narrow, wide, plain
    .concat([...'▀▄█░▒▓╔═╗║╚╝⠿⣿・（）ノ⊂ω🌸🔥✨'], ['\u{A0}', '\u{3000}']);
  for (let n = 0; n < 400; n++) {
    const rows = 1 + Math.floor(rnd() * 8);
    const lines = [];
    for (let r = 0; r < rows; r++) {
      const len = Math.floor(rnd() * 48);
      let line = '';
      for (let c = 0; c < len; c++) line += alphabet[Math.floor(rnd() * alphabet.length)];
      lines.push(line);
    }
    const art = lines.join('\n');
    assert.equal(mirror.wosWidestVisualLine(art), app.wosWidestVisualLine(art));
    assert.deepEqual(plain(mirror.wosClassifyWidth(art)), plain(app.wosClassifyWidth(art)));
  }
});

test('boundary classification: 30 safe, 30.5 warn, 34 warn, 34.5 fail', () => {
  const at = (w) => 'a'.repeat(Math.floor(w)) + (w % 1 ? '.' : '');
  for (const w of [0, 29.5, 30, 30.5, 34, 34.5, 40]) {
    assert.deepEqual(plain(mirror.wosClassifyWidth(at(w))), plain(app.wosClassifyWidth(at(w))), `width ${w}`);
  }
  assert.equal(mirror.wosClassifyWidth(at(30)).level, 'safe');
  assert.equal(mirror.wosClassifyWidth(at(30.5)).level, 'warn');
  assert.equal(mirror.wosClassifyWidth(at(34)).level, 'warn');
  assert.equal(mirror.wosClassifyWidth(at(34.5)).level, 'fail');
});
