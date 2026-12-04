/* Frostline AI Studio — grapheme helpers.
 *
 * Pure ES module: no DOM, no Node-only APIs, so the browser Studio, the Netlify
 * functions and the unit tests all share it. Every deterministic operation in
 * ai/renderer.js works on GRAPHEMES (what a reader perceives as one character),
 * never on UTF-16 units, so combining marks, emoji ZWJ sequences, flags and
 * skin-tone modifiers are never split or reordered.
 */

const SEGMENTER =
  typeof Intl !== 'undefined' && typeof Intl.Segmenter === 'function'
    ? new Intl.Segmenter(undefined, { granularity: 'grapheme' })
    : null;

const EXTEND_RE = /^(?:\p{M}|[\u{200D}\u{FE0E}\u{FE0F}]|[\u{1F3FB}-\u{1F3FF}]|[\u{E0020}-\u{E007F}])$/u;
const REGIONAL_INDICATOR_RE = /^[\u{1F1E6}-\u{1F1FF}]$/u;

/* Fallback for runtimes without Intl.Segmenter (old WebViews): attach combining
 * marks / variation selectors / modifiers / ZWJ continuations to the previous
 * cluster and pair regional indicators into flags. */
export function segmentGraphemesFallback(str) {
  const out = [];
  const cps = Array.from(str);
  for (let i = 0; i < cps.length; i++) {
    const cp = cps[i];
    if (out.length && (EXTEND_RE.test(cp) || out[out.length - 1].endsWith('\u{200D}'))) {
      out[out.length - 1] += cp;
      continue;
    }
    if (REGIONAL_INDICATOR_RE.test(cp) && i + 1 < cps.length && REGIONAL_INDICATOR_RE.test(cps[i + 1])) {
      out.push(cp + cps[i + 1]);
      i++;
      continue;
    }
    out.push(cp);
  }
  return out;
}

export function segmentGraphemes(input) {
  const s = input == null ? '' : String(input);
  if (!s) return [];
  if (SEGMENTER) return Array.from(SEGMENTER.segment(s), (x) => x.segment);
  return segmentGraphemesFallback(s);
}

export function graphemeCount(input) {
  return segmentGraphemes(input).length;
}

/* "Blank" graphemes carry no ink: regular/no-break/ideographic/typographic spaces
 * and tabs. Zero-width joiners and similar are deliberately NOT blank — Frostline
 * art uses a few of them on purpose. */
const BLANK_RE = /^[ \t\u{A0}\u{3000}\u{2000}-\u{200A}\u{202F}\u{205F}]+$/u;
export function isBlankGrapheme(g) {
  return BLANK_RE.test(g);
}

/* C0/C1 control characters other than newline and tab. They are never visible
 * text; in the Frostline preview they render as a small hex box (e.g. "SYN"). */
// eslint-disable-next-line no-control-regex
export const CONTROL_CHARS_RE = /[\x00-\x08\x0B-\x1F\x7F-\x9F]/g;

export function normalizeNewlines(s) {
  const t = String(s == null ? '' : s);
  return (t.charCodeAt(0) === 0xfeff ? t.slice(1) : t).replace(/\r\n?/g, '\n');
}

/* Codepoint (not grapheme) iteration, matching how the existing Frostline width
 * model counts. */
export function codePoints(s) {
  return Array.from(String(s == null ? '' : s));
}
