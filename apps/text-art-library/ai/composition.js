/* Frostline AI Studio — "is it still the same drawing?"
 *
 * The correction loop asks a model to repair a problem (usually "too wide") and
 * must not accept a repair that redraws the picture. This module scores how well
 * two pieces of art agree in silhouette, character choices, size and ink amount.
 * It is deliberately scale-tolerant: narrowing a wolf by a few columns keeps the
 * silhouette profile, while swapping the wolf for a banner does not.
 *
 * Pure and deterministic. Margins and indentation are ignored.
 */

import { toGrid } from './renderer.js';
import { isBlankGrapheme } from './graphemes.js';

const PROFILE_X = 24;
const PROFILE_Y = 12;

function analyse(art) {
  const grid = toGrid(art);
  let top = -1;
  let bottom = -1;
  let left = Infinity;
  let right = -1;
  let ink = 0;
  const chars = new Map();
  grid.forEach((row, y) => {
    row.forEach((g, x) => {
      if (isBlankGrapheme(g)) return;
      ink++;
      chars.set(g, (chars.get(g) || 0) + 1);
      if (top < 0) top = y;
      bottom = y;
      if (x < left) left = x;
      if (x > right) right = x;
    });
  });
  if (!ink) return { ink: 0, rows: 0, chars, colProfile: [], rowProfile: [] };
  const colProfile = Array(right - left + 1).fill(0);
  const rowProfile = Array(bottom - top + 1).fill(0);
  grid.forEach((row, y) => {
    row.forEach((g, x) => {
      if (isBlankGrapheme(g)) return;
      colProfile[x - left]++;
      rowProfile[y - top]++;
    });
  });
  return { ink, rows: bottom - top + 1, chars, colProfile, rowProfile };
}

/* Box-filter resample of a 1-D profile to `n` points, normalised to sum 1. */
function resampleProfile(profile, n) {
  const len = profile.length;
  const out = Array(n).fill(0);
  for (let t = 0; t < n; t++) {
    const a = (t * len) / n;
    const b = ((t + 1) * len) / n;
    let sum = 0;
    let weight = 0;
    for (let i = Math.floor(a); i < Math.min(len, Math.ceil(b)); i++) {
      const w = Math.min(i + 1, b) - Math.max(i, a);
      sum += profile[i] * w;
      weight += w;
    }
    out[t] = weight > 0 ? sum / weight : 0;
  }
  const total = out.reduce((s, v) => s + v, 0);
  return total > 0 ? out.map((v) => v / total) : out;
}

function intersection(p, q) {
  let s = 0;
  for (let i = 0; i < p.length; i++) s += Math.min(p[i], q[i]);
  return s;
}

function charIntersection(a, b) {
  const ta = [...a.values()].reduce((s, v) => s + v, 0) || 1;
  const tb = [...b.values()].reduce((s, v) => s + v, 0) || 1;
  let s = 0;
  for (const [g, n] of a) if (b.has(g)) s += Math.min(n / ta, b.get(g) / tb);
  return s;
}

const r6 = (x) => Math.round(x * 1e6) / 1e6;   // no float dust: identical art scores exactly 1
const ratio = (x, y) => (x === 0 && y === 0 ? 1 : Math.min(x, y) / Math.max(x, y));

/* -> { score 0..1, rows, ink, chars, shapeX, shapeY }
 * 1 means the same drawing. Measured on real art: the same picture redrawn a
 * little narrower scores about 0.95, while an unrelated picture of similar size
 * lands around 0.55, so the engine's acceptance threshold (0.7) sits in the gap. */
export function compareCompositions(a, b) {
  const A = analyse(a);
  const B = analyse(b);
  if (!A.ink && !B.ink) return { score: 1, rows: 1, ink: 1, chars: 1, shapeX: 1, shapeY: 1 };
  if (!A.ink || !B.ink) return { score: 0, rows: 0, ink: 0, chars: 0, shapeX: 0, shapeY: 0 };
  const shapeX = intersection(resampleProfile(A.colProfile, PROFILE_X), resampleProfile(B.colProfile, PROFILE_X));
  const shapeY = intersection(resampleProfile(A.rowProfile, PROFILE_Y), resampleProfile(B.rowProfile, PROFILE_Y));
  const chars = charIntersection(A.chars, B.chars);
  const inkSim = ratio(A.ink, B.ink);
  const rowSim = ratio(A.rows, B.rows);
  const score = 0.3 * ((shapeX + shapeY) / 2) + 0.3 * chars + 0.2 * inkSim + 0.2 * rowSim;
  return {
    score: r6(Math.min(1, score)),
    rows: r6(rowSim),
    ink: r6(inkSim),
    chars: r6(Math.min(1, chars)),
    shapeX: r6(Math.min(1, shapeX)),
    shapeY: r6(Math.min(1, shapeY)),
  };
}

/* The rule the engine applies to an AI repair: the drawing must survive. */
export function keepsComposition(before, after, { minScore = 0.7, minRows = 0.6, minInk = 0.5 } = {}) {
  const c = compareCompositions(before, after);
  return { ok: c.score >= minScore && c.rows >= minRows && c.ink >= minInk, ...c };
}
