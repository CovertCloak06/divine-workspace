/* Frostline AI Studio — image to text-art conversion.
 *
 * Deterministic: luminance mapping to a character ramp, or Braille rasterization
 * (a 2x4 dot grid per character). No network, no model. The conversion core
 * takes plain { data, width, height } RGBA pixels, so it runs identically in the
 * browser, in the unit tests and anywhere else; only fileToImageData() and
 * fileToDataUrl() touch the DOM, and only when called.
 */

import { ASCII_RAMP, BLOCK_RAMP } from './renderer.js';
import { segmentGraphemes } from './graphemes.js';

/* Ramps run from LIGHTEST (index 0, usually a space) to DENSEST. */
export const RAMPS = Object.freeze({
  standard: ' .:-=+*#%@',
  detailed: ASCII_RAMP,
  blocks: BLOCK_RAMP.join(''),
  minimal: ' .oO0',
});

const BAYER4 = [
  [0, 8, 2, 10],
  [12, 4, 14, 6],
  [3, 11, 1, 9],
  [15, 7, 13, 5],
];

/* Braille dot -> bit, indexed [column][row] inside one 2x4 cell. */
const DOT_BIT = [
  [0x01, 0x02, 0x04, 0x40],
  [0x08, 0x10, 0x20, 0x80],
];

export function luminance(r, g, b) {
  return (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255;
}

function clamp01(x) {
  return x < 0 ? 0 : x > 1 ? 1 : x;
}

function assertImage(image) {
  if (!image || !Number.isInteger(image.width) || !Number.isInteger(image.height) || image.width < 1 || image.height < 1) {
    throw new RangeError('imageToArt: image must have positive integer width and height');
  }
  if (!image.data || image.data.length !== image.width * image.height * 4) {
    throw new RangeError('imageToArt: image.data must be RGBA with length width*height*4');
  }
}

/* Perceived brightness 0..1 per pixel, alpha composited over a paper colour,
 * then brightness / contrast / gamma applied. */
function brightnessField(image, { background, contrast, brightness, gamma }) {
  const { data, width, height } = image;
  const bg = background === 'dark' ? 0 : 255;
  const out = new Float32Array(width * height);
  const inv = 1 / Math.max(0.05, gamma);
  for (let i = 0, p = 0; i < out.length; i++, p += 4) {
    const a = data[p + 3] / 255;
    const r = data[p] * a + bg * (1 - a);
    const g = data[p + 1] * a + bg * (1 - a);
    const b = data[p + 2] * a + bg * (1 - a);
    let l = luminance(r, g, b);
    l = clamp01((l - 0.5) * contrast + 0.5 + brightness);
    out[i] = Math.pow(l, inv);
  }
  return out;
}

/* Box-filter (area average) resample of a scalar field. */
function resample(field, sw, sh, tw, th) {
  const out = new Float32Array(tw * th);
  for (let ty = 0; ty < th; ty++) {
    const y0 = (ty * sh) / th;
    const y1 = ((ty + 1) * sh) / th;
    for (let tx = 0; tx < tw; tx++) {
      const x0 = (tx * sw) / tw;
      const x1 = ((tx + 1) * sw) / tw;
      let sum = 0;
      let wsum = 0;
      for (let y = Math.floor(y0); y < Math.min(sh, Math.ceil(y1)); y++) {
        const wy = Math.min(y + 1, y1) - Math.max(y, y0);
        for (let x = Math.floor(x0); x < Math.min(sw, Math.ceil(x1)); x++) {
          const wx = Math.min(x + 1, x1) - Math.max(x, x0);
          const w = wx * wy;
          sum += field[y * sw + x] * w;
          wsum += w;
        }
      }
      out[ty * tw + tx] = wsum > 0 ? sum / wsum : field[Math.min(sh - 1, Math.floor(y0)) * sw + Math.min(sw - 1, Math.floor(x0))];
    }
  }
  return out;
}

/* Floyd-Steinberg error diffusion on an ink field, quantizing to `levels`. */
function floydSteinberg(ink, w, h, levels) {
  const f = Float32Array.from(ink);
  const q = new Int16Array(w * h);
  const step = levels - 1;
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const i = y * w + x;
      const old = clamp01(f[i]);
      const idx = Math.round(old * step);
      q[i] = idx;
      const err = old - idx / step;
      if (x + 1 < w) f[i + 1] += err * (7 / 16);
      if (y + 1 < h) {
        if (x > 0) f[i + w - 1] += err * (3 / 16);
        f[i + w] += err * (5 / 16);
        if (x + 1 < w) f[i + w + 1] += err * (1 / 16);
      }
    }
  }
  return q;
}

function resolveRamp(ramp) {
  if (Array.isArray(ramp)) return ramp.flatMap((s) => segmentGraphemes(s));
  if (typeof ramp === 'string' && RAMPS[ramp]) return segmentGraphemes(RAMPS[ramp]);
  if (typeof ramp === 'string' && ramp.length) return segmentGraphemes(ramp);
  return segmentGraphemes(RAMPS.standard);
}

function dropBlankEdges(rows, isBlank) {
  let s = 0;
  let e = rows.length;
  while (s < e && rows[s].every(isBlank)) s++;
  while (e > s && rows[e - 1].every(isBlank)) e--;
  return rows.slice(s, e);
}

/* image: { data: Uint8ClampedArray (RGBA), width, height }
 * opts:  mode      'ascii' | 'blocks' | 'braille'          (default 'ascii')
 *        cols      output characters per row, 4..120       (default 30)
 *        ramp      name in RAMPS, a string, or a lightest->densest array
 *        invert    swap light/dark mapping                  (default false)
 *        contrast  0.2..4     brightness  -0.5..0.5   gamma 0.3..3
 *        dither    'none' | 'floyd' | 'ordered'
 *        background 'light' | 'dark'   how transparent pixels are composited
 *        cellAspect character width / height               (default 0.5)
 *        threshold braille dot threshold 0..1              (default 0.5)
 *        maxRows   safety cap                              (default 80)
 * Returns { art, cols, rows, mode }. */
export function imageToArt(image, opts = {}) {
  assertImage(image);
  const o = {
    mode: 'ascii',
    cols: 30,
    ramp: 'standard',
    invert: false,
    contrast: 1,
    brightness: 0,
    gamma: 1,
    dither: 'none',
    background: 'light',
    cellAspect: 0.5,
    threshold: 0.5,
    maxRows: 80,
    ...opts,
  };
  const mode = ['ascii', 'blocks', 'braille'].includes(o.mode) ? o.mode : 'ascii';
  const cols = Math.max(1, Math.min(120, Math.round(o.cols)));
  const bright = brightnessField(image, {
    background: o.background,
    contrast: Math.max(0.2, Math.min(4, o.contrast)),
    brightness: Math.max(-0.5, Math.min(0.5, o.brightness)),
    gamma: Math.max(0.3, Math.min(3, o.gamma)),
  });
  const aspect = image.height / image.width;

  if (mode === 'braille') {
    const dw = cols * 2;
    const cellRows = Math.max(1, Math.min(o.maxRows, Math.ceil((dw * aspect) / 4)));
    const dh = cellRows * 4;
    const field = resample(bright, image.width, image.height, dw, dh);
    const ink = field.map((l) => (o.invert ? l : 1 - l));
    let on;
    if (o.dither === 'floyd') {
      const q = floydSteinberg(ink, dw, dh, 2);
      on = (x, y) => q[y * dw + x] === 1;
    } else if (o.dither === 'ordered') {
      on = (x, y) => ink[y * dw + x] > (BAYER4[y % 4][x % 4] + 0.5) / 16;
    } else {
      const t = clamp01(o.threshold);
      on = (x, y) => ink[y * dw + x] > t;
    }
    const grid = [];
    for (let cy = 0; cy < cellRows; cy++) {
      const row = [];
      for (let cx = 0; cx < cols; cx++) {
        let bits = 0;
        for (let dx = 0; dx < 2; dx++) for (let dy = 0; dy < 4; dy++) if (on(cx * 2 + dx, cy * 4 + dy)) bits |= DOT_BIT[dx][dy];
        row.push(String.fromCodePoint(0x2800 + bits));
      }
      let end = row.length;
      while (end > 0 && row[end - 1] === '\u{2800}') end--;
      grid.push(row.slice(0, end));
    }
    const rows = dropBlankEdges(grid, (g) => g === '\u{2800}');
    return { art: rows.map((r) => r.join('')).join('\n'), cols, rows: rows.length, mode };
  }

  const ramp = mode === 'blocks' ? segmentGraphemes(RAMPS.blocks) : resolveRamp(o.ramp);
  if (ramp.length < 2) throw new RangeError('imageToArt: a ramp needs at least two characters');
  const rowsN = Math.max(1, Math.min(o.maxRows, Math.round(cols * aspect * o.cellAspect)));
  const field = resample(bright, image.width, image.height, cols, rowsN);
  const ink = field.map((l) => (o.invert ? l : 1 - l));
  const levels = ramp.length;
  let idx;
  if (o.dither === 'floyd') {
    const q = floydSteinberg(ink, cols, rowsN, levels);
    idx = (x, y) => q[y * cols + x];
  } else if (o.dither === 'ordered') {
    idx = (x, y) => {
      const t = (BAYER4[y % 4][x % 4] + 0.5) / 16 - 0.5;
      return Math.round(clamp01(ink[y * cols + x] + t / levels) * (levels - 1));
    };
  } else {
    idx = (x, y) => Math.round(clamp01(ink[y * cols + x]) * (levels - 1));
  }
  const grid = [];
  for (let y = 0; y < rowsN; y++) {
    const row = [];
    for (let x = 0; x < cols; x++) row.push(ramp[idx(x, y)]);
    let end = row.length;
    while (end > 0 && row[end - 1] === ramp[0]) end--;
    grid.push(row.slice(0, end));
  }
  const rows = dropBlankEdges(grid, (g) => g === ramp[0]);
  return { art: rows.map((r) => r.join('')).join('\n'), cols, rows: rows.length, mode };
}

/* ------------------------------------------------------- browser helpers */

function makeCanvas(w, h) {
  if (typeof OffscreenCanvas !== 'undefined') return new OffscreenCanvas(w, h);
  if (typeof document !== 'undefined') {
    const c = document.createElement('canvas');
    c.width = w;
    c.height = h;
    return c;
  }
  throw new Error('No canvas available in this environment');
}

export async function fileToImageData(file, { maxDim = 640 } = {}) {
  const bitmap = await createImageBitmap(file);
  const k = Math.min(1, maxDim / Math.max(bitmap.width, bitmap.height));
  const w = Math.max(1, Math.round(bitmap.width * k));
  const h = Math.max(1, Math.round(bitmap.height * k));
  const canvas = makeCanvas(w, h);
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  ctx.drawImage(bitmap, 0, 0, w, h);
  if (bitmap.close) bitmap.close();
  return ctx.getImageData(0, 0, w, h);
}

/* A downscaled JPEG data URL for the AI "interpret this picture" option. The
 * server enforces its own size limit; this just keeps uploads small. */
export async function fileToDataUrl(file, { maxDim = 768, type = 'image/jpeg', quality = 0.85 } = {}) {
  const bitmap = await createImageBitmap(file);
  const k = Math.min(1, maxDim / Math.max(bitmap.width, bitmap.height));
  const w = Math.max(1, Math.round(bitmap.width * k));
  const h = Math.max(1, Math.round(bitmap.height * k));
  const canvas = makeCanvas(w, h);
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, w, h);
  ctx.drawImage(bitmap, 0, 0, w, h);
  if (bitmap.close) bitmap.close();
  if (canvas.convertToBlob) {
    const blob = await canvas.convertToBlob({ type, quality });
    return await new Promise((resolve, reject) => {
      const fr = new FileReader();
      fr.onload = () => resolve(String(fr.result));
      fr.onerror = () => reject(fr.error);
      fr.readAsDataURL(blob);
    });
  }
  return canvas.toDataURL(type, quality);
}
