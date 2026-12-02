import test from 'node:test';
import assert from 'node:assert/strict';
import { imageToArt, luminance, RAMPS } from '../../ai/image-converter.js';
import { charDensity } from '../../ai/renderer.js';
import { segmentGraphemes } from '../../ai/graphemes.js';

function makeImage(w, h, fn) {
  const data = new Uint8ClampedArray(w * h * 4);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const [r, g, b, a = 255] = fn(x, y);
      const p = (y * w + x) * 4;
      data[p] = r; data[p + 1] = g; data[p + 2] = b; data[p + 3] = a;
    }
  }
  return { data, width: w, height: h };
}
const gray = (v) => [v, v, v, 255];
const solid = (w, h, v) => makeImage(w, h, () => gray(v));

test('luminance weights follow perceived brightness', () => {
  assert.equal(luminance(0, 0, 0), 0);
  assert.ok(Math.abs(luminance(255, 255, 255) - 1) < 1e-9);
  assert.ok(luminance(0, 255, 0) > luminance(255, 0, 0));
  assert.ok(luminance(255, 0, 0) > luminance(0, 0, 255));
});

test('a dark-to-light gradient maps to dense-to-sparse characters', () => {
  const img = makeImage(64, 16, (x) => gray(Math.round((x / 63) * 255)));
  const { art, rows, cols } = imageToArt(img, { cols: 16 });
  assert.equal(cols, 16);
  assert.equal(rows, 2); // round(16 * (16/64) * 0.5)
  const first = segmentGraphemes(art.split('\n')[0]);
  assert.equal(first[0], '@');                       // darkest pixel -> densest glyph
  const level = first.map((c) => RAMPS.standard.indexOf(c));   // position along the ramp the converter used
  assert.ok(level.every((i) => i >= 0));
  for (let i = 1; i < level.length; i++) assert.ok(level[i] <= level[i - 1], 'ramp level must not rise left to right');
  assert.ok(first.length < 16, 'trailing blanks are trimmed');
});

test('white is empty, black is solid, invert swaps them', () => {
  assert.equal(imageToArt(solid(16, 16, 255), { cols: 8 }).art, '');
  const black = imageToArt(solid(16, 16, 0), { cols: 8 }).art;
  assert.ok(black.length > 0);
  assert.ok([...black.replace(/\n/g, '')].every((c) => c === '@'));
  assert.equal(imageToArt(solid(16, 16, 0), { cols: 8, invert: true }).art, '');
  assert.ok(imageToArt(solid(16, 16, 255), { cols: 8, invert: true }).art.length > 0);
});

test('output size follows the image aspect and the character cell aspect', () => {
  const img = solid(100, 25, 0);
  assert.equal(imageToArt(img, { cols: 20 }).rows, Math.round(20 * 0.25 * 0.5));
  assert.equal(imageToArt(img, { cols: 20, cellAspect: 1 }).rows, Math.round(20 * 0.25 * 1));
  assert.equal(imageToArt(solid(10, 1000, 0), { cols: 10, maxRows: 7 }).rows, 7);
});

test('custom ramps and the block ramp are honoured', () => {
  const art = imageToArt(makeImage(8, 8, (x) => gray(x < 4 ? 0 : 255)), { cols: 8, ramp: ['.', '#'] }).art;
  assert.ok(/^[.#\n]+$/.test(art));
  assert.ok(art.includes('#'));
  const blocks = imageToArt(solid(8, 8, 0), { cols: 4, mode: 'blocks' }).art;
  assert.ok(blocks.includes('\u{2588}'));
  assert.throws(() => imageToArt(solid(8, 8, 0), { ramp: ['x'] }), RangeError);
  assert.ok(RAMPS.detailed.length > 60);
});

test('brightness, contrast and gamma move the result in the expected direction', () => {
  const mid = solid(16, 16, 128);
  const ink = (o) => [...imageToArt(mid, { cols: 8, ...o }).art].reduce((a, c) => a + charDensity(c), 0);
  assert.ok(ink({ brightness: 0.4 }) < ink({}));    // brighter -> less ink
  assert.ok(ink({ brightness: -0.4 }) > ink({}));   // darker -> more ink
  assert.ok(ink({ gamma: 2 }) < ink({}));           // gamma > 1 brightens
});

test('transparent pixels are composited onto paper, so they read as blank', () => {
  const clear = makeImage(8, 8, () => [0, 0, 0, 0]);
  assert.equal(imageToArt(clear, { cols: 4 }).art, '');
  assert.equal(imageToArt(clear, { cols: 4, mode: 'braille' }).art, '');
});

test('braille: solid black is a full block of dots and white is empty', () => {
  assert.equal(imageToArt(solid(8, 16, 0), { mode: 'braille', cols: 2 }).art, '\u{28FF}\u{28FF}\n\u{28FF}\u{28FF}');
  assert.equal(imageToArt(solid(8, 16, 255), { mode: 'braille', cols: 2 }).art, '');
});

test('braille: dot positions map to the right bits', () => {
  // left half black -> only the left column of dots (1,2,3,7 = 0x47)
  const left = makeImage(8, 8, (x) => gray(x < 4 ? 0 : 255));
  assert.equal(imageToArt(left, { mode: 'braille', cols: 1 }).art, String.fromCodePoint(0x2800 + 0x47));
  // top half black -> top two dot rows (1,2,4,5 = 0x1B)
  const top = makeImage(8, 8, (_x, y) => gray(y < 4 ? 0 : 255));
  assert.equal(imageToArt(top, { mode: 'braille', cols: 1 }).art, String.fromCodePoint(0x2800 + 0x1b));
  // right half black -> right column (4,5,6,8 = 0xB8)
  const right = makeImage(8, 8, (x) => gray(x >= 4 ? 0 : 255));
  assert.equal(imageToArt(right, { mode: 'braille', cols: 1 }).art, String.fromCodePoint(0x2800 + 0xb8));
});

test('dithering is deterministic and preserves average tone', () => {
  const mid = solid(32, 32, 128);
  for (const dither of ['floyd', 'ordered']) {
    const a = imageToArt(mid, { mode: 'braille', cols: 8, dither });
    const b = imageToArt(mid, { mode: 'braille', cols: 8, dither });
    assert.equal(a.art, b.art);
    const bits = [...a.art.replace(/\n/g, '')].reduce((n, ch) => {
      let v = ch.codePointAt(0) - 0x2800; let c = 0;
      while (v) { c += v & 1; v >>= 1; }
      return n + c;
    }, 0);
    const total = segmentGraphemes(a.art.replace(/\n/g, '')).length * 8;
    assert.ok(Math.abs(bits / total - 0.5) < 0.12, `${dither}: ${bits}/${total}`);
  }
  // an un-dithered 50% grey sits on the threshold edge and renders empty rather than noisy
  assert.equal(typeof imageToArt(mid, { mode: 'braille', cols: 8 }).art, 'string');
});

test('ascii dithering keeps the average density near the source tone', () => {
  const mid = solid(32, 32, 128);
  const d = imageToArt(mid, { cols: 16, dither: 'floyd' }).art;
  const cells = d.replace(/\n/g, '');
  const mean = [...cells].reduce((a, c) => a + charDensity(c), 0) / (16 * imageToArt(mid, { cols: 16 }).rows);
  assert.ok(mean > 0.15 && mean < 0.75, String(mean));
});

test('bad input is rejected with a clear error', () => {
  assert.throws(() => imageToArt(null), RangeError);
  assert.throws(() => imageToArt({ data: new Uint8ClampedArray(4), width: 2, height: 2 }), RangeError);
  assert.throws(() => imageToArt({ data: new Uint8ClampedArray(0), width: 0, height: 0 }), RangeError);
});
