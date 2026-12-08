/* Frostline AI Studio — Whiteout Survival width model.
 *
 * This is a faithful mirror of the model that already lives in app.js
 * (WOS_NARROW_CHARS / WOS_WIDE_CHARS / wosCharWidth / wosVisualWidth /
 * wosWidestVisualLine / wosClassifyWidth and the 30/34 thresholds). It exists
 * as a module only so the Netlify functions and tests can use the SAME rules
 * without loading the whole browser app.
 *
 * It is NOT a second opinion: tests/ai/width-parity.test.mjs evaluates the real
 * code out of app.js and fails if this file ever drifts from it.
 *
 * Everything this model produces is a HEURISTIC PREDICTION. Whiteout Survival
 * renders chat text with a proportional font we cannot inspect, so only a human
 * pasting the art into the game can verify it. Callers must label results
 * accordingly (see validator.js: wos.basis === 'heuristic').
 */

export const WOS_SAFE_WIDTH = 30; // <= 30 visual columns -> safe
export const WOS_HARD_LIMIT = 34; // 31..34 -> warn, > 34 -> fail
export const WOS_DEFAULT_COLS = 30;
export const WOS_DEFAULT_ROWS = 12;

export const WOS_NARROW_CHARS = new Set(['.', ',', ':', ';', "'", '`', '|', '!', 'i', 'l']);
export const WOS_WIDE_CHARS = new Set(['M', 'W', '@', '#', '%', '&']);

export function wosCharWidth(ch) {
  if (WOS_NARROW_CHARS.has(ch)) return 0.5;
  if (WOS_WIDE_CHARS.has(ch)) return 1.5;
  return 1.0;
}

/* Counts per CODE POINT, exactly like the app's wosVisualWidth. */
export function wosVisualWidth(line) {
  let w = 0;
  for (const ch of line) w += wosCharWidth(ch);
  return w;
}

export function wosWidestVisualLine(art) {
  if (!art) return 0;
  let max = 0;
  for (const line of art.split('\n')) {
    const w = wosVisualWidth(line);
    if (w > max) max = w;
  }
  return max;
}

/* -> { level: 'safe' | 'warn' | 'fail', width } */
export function wosClassifyWidth(art) {
  const w = wosWidestVisualLine(art);
  if (w > WOS_HARD_LIMIT) return { level: 'fail', width: w };
  if (w > WOS_SAFE_WIDTH) return { level: 'warn', width: w };
  return { level: 'safe', width: w };
}

/* One grapheme's contribution under the same model (sum of its code points). */
export function graphemeVisualWidth(g) {
  return wosVisualWidth(g);
}
