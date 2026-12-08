/* Frostline AI Studio — turning what the editor typed into work.
 *
 * Pure functions (no DOM), so they are unit tested:
 *   interpretCommand  decide whether a chat line is something the deterministic
 *                     renderer can do instantly ("make it symmetrical"), needs
 *                     one more detail from the editor, or really needs the AI
 *   buildRequest      assemble the body for /ai-generate or /ai-refine, including
 *                     the handful of library pieces picked as style references
 *   pollJob           wait for a background job, tolerating blips
 *   friendlyError     one plain sentence, with the next step, for every failure
 *   summarizeResult   what to tell the editor about a finished variation
 */

import { rankReferences } from './reference-engine.js';
import { ApiError } from './library.js';

/* ------------------------------------------------------------ local commands */

const NUMBER_WORDS = { one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8 };
const IT = '(?:it|this|that|the (?:art|artwork|design|piece|drawing|picture)|this (?:art|artwork|design|piece|drawing))';
const PLEASE = '(?:please )?';
const re = (body) => new RegExp(`^${PLEASE}${body}$`, 'i');

/* Deliberately conservative: a line must match one of these ENTIRELY to skip the
 * AI. Anything with extra nuance ("make the wolf more realistic") goes to the
 * model, which is better at nuance. */
const LOCAL_RULES = [
  { re: re(`make ${IT} (?:left[- ]right |perfectly |fully )?symmetri(?:c|cal)`), ops: () => [{ op: 'symmetrize' }], label: 'Made it symmetrical by mirroring the stronger half.' },
  { re: re(`(?:mirror|flip) ${IT} (?:vertically|upside down|top to bottom)`), ops: () => [{ op: 'mirror', axis: 'vertical', mode: 'flip' }], label: 'Flipped it top to bottom.' },
  { re: re(`(?:mirror|flip) ${IT}(?: (?:horizontally|left to right|left-right|sideways))?`), ops: () => [{ op: 'mirror', axis: 'horizontal', mode: 'flip' }], label: 'Flipped it left to right.' },
  { re: re(`(?:convert|turn|change|make|render) ${IT}(?: in)?to braille(?: art(?:work)?)?`), ops: () => [{ op: 'to_braille' }], label: 'Converted it to Braille. Every 2 by 4 block of the picture became one character.' },
  { re: re(`cent(?:er|re) ${IT}`), ops: () => [{ op: 'align', align: 'center' }], label: 'Centered every row.' },
  { re: re(`(?:trim|remove|clean up) (?:the )?(?:extra |empty |blank )?(?:margins?|whitespace|spaces|blank rows|empty rows)(?: from ${IT})?`), ops: () => [{ op: 'trim' }], label: 'Trimmed the empty margins.' },
  { re: re(`make ${IT} (lighter|denser|darker)`), ops: (m) => [{ op: 'density', direction: m[1].toLowerCase() === 'lighter' ? 'lighter' : 'denser', steps: 1 }], label: 'Adjusted the density by one step.' },
  { re: re(`add (?:the )?(?:text |name |words )?["“'](.{1,60}?)["”'] (?:underneath|below|under|beneath|at the bottom)(?: ${IT})?`), ops: (m) => [{ op: 'caption', text: m[1], align: 'center', gap: 1 }], label: 'Added the caption underneath.' },
];

const NEEDS_NAME = re('add (?:an? |the )?(?:alliance |clan |team |guild |group )?(?:name|title|tag)(?: text)? (?:underneath|below|under|beneath)');
const PALETTE_SWAP = re('(?:preserve|keep) (?:the )?(?:original )?shape(?:,? but| and)? (?:change|swap|switch|use|apply) (?:the |my )?(?:character )?palette');
const VARIATIONS = /\b(one|two|three|four|five|six|\d)\s+(?:different\s+|new\s+|more\s+)?(?:variations?|versions?|options|alternatives)\b/i;

/* Tidies a chat line for matching: no trailing punctuation or space, single spaces. The trailing
 * strip is a plain loop: a regex for it retries from every space of a long run of spaces. */
function clean(s) {
  const t = String(s || '').trim();
  let end = t.length;
  while (end > 0 && /[.!?\s]/.test(t[end - 1])) end--;
  return t.slice(0, end).replace(/\s+/g, ' ');
}

/* -> { kind: 'local', ops, label } | { kind: 'ask', message } | { kind: 'ai', variations? } */
export function interpretCommand(text, { hasArt = false, palette = [] } = {}) {
  const line = clean(text);
  if (!line) return { kind: 'ai' };
  if (hasArt) {
    for (const rule of LOCAL_RULES) {
      const m = line.match(rule.re);
      if (m) return { kind: 'local', ops: rule.ops(m), label: rule.label };
    }
    if (NEEDS_NAME.test(line)) {
      return { kind: 'ask', message: 'What should the name say? Tell me like this: add "Frost Wolves" underneath' };
    }
    if (PALETTE_SWAP.test(line)) {
      return palette.length
        ? { kind: 'local', ops: [{ op: 'remap_palette' }], label: 'Kept the shape and re-drew it with your chosen characters.' }
        : { kind: 'ask', message: 'Pick a character palette first (Settings, then Characters). Then I can swap the characters without touching the shape.' };
    }
  }
  const v = line.match(VARIATIONS);
  if (v) {
    const n = NUMBER_WORDS[v[1].toLowerCase()] || Number(v[1]);
    if (n >= 2) return { kind: 'ai', variations: Math.min(5, n) };
  }
  return { kind: 'ai' };
}

/* ------------------------------------------------------------ the request body */

/* kind: 'generate' | 'refine'. Everything comes in as plain data.
 * Returns the JSON body for /ai-generate or /ai-refine. */
export function buildRequest({ kind, text, controls, work, library = [], refs, profile = null, history = [], image = null, conversationId = null, variations }) {
  const c = controls;
  const profileIds = profile && Array.isArray(profile.referenceIds) ? profile.referenceIds : [];
  const selectedIds = [...new Set([...(refs.selectedIds || []), ...profileIds])].slice(0, 5);
  const wantAuto = refs.auto !== false ? Math.max(0, Math.min(5, refs.count == null ? 3 : refs.count)) : 0;
  const k = Math.min(5, Math.max(wantAuto, selectedIds.length));
  const picked = k > 0
    ? rankReferences(library, { text, category: c.category, width: c.width, height: c.height, mode: c.mode, symmetry: c.symmetry, complexity: c.complexity }, { k, selectedIds })
    : [];
  const body = {
    mode: c.mode,
    width: c.width,
    height: c.height,
    complexity: c.complexity,
    detail: c.detail,
    symmetry: c.symmetry,
    variations: variations || c.variations,
    category: c.category || undefined,
    palette: c.palette,
    paletteStrict: Boolean(c.paletteStrict),
    references: picked.map(({ piece }) => ({ id: piece.id, title: piece.title, tags: Array.isArray(piece.tags) ? piece.tags : [], art: piece.art })),
    styleNotes: profile ? profile.notes : '',
    fingerprint: profile ? profile.fingerprint : undefined,
    styleProfileId: profile ? profile.id : undefined,
    conversationId: conversationId || undefined,
    history: history.filter((m) => !m.error).slice(-6).map((m) => ({ role: m.role, content: m.content })),
    image: image ? { dataUrl: image.dataUrl } : undefined,
  };
  if (kind === 'refine') {
    body.instruction = text;
    body.currentArt = work.art;
  } else {
    body.prompt = text;
  }
  return body;
}

/* ------------------------------------------------------------------- polling */

const TERMINAL = new Set(['done', 'error']);

const cancelled = () => new ApiError('CANCELLED', 'Stopped waiting for the AI.', 0);

/* A sleep that ends the moment the signal aborts, so Stop (or switching away) is not held up by
 * the wait between two polls. */
function abortableSleep(ms, signal, sleep) {
  if (!signal) return sleep(ms);
  if (signal.aborted) return Promise.resolve();
  return new Promise((resolve) => {
    const done = () => { signal.removeEventListener('abort', done); resolve(); };
    signal.addEventListener('abort', done, { once: true });
    Promise.resolve(sleep(ms)).then(done, done);
  });
}

/* How long after submitting a "no such job" answer is put down to storage not having caught up. */
const NOT_FOUND_GRACE_MS = 20_000;

/* Waits for a job to finish. onUpdate(job) fires on every poll. Tolerates up to
 * 3 failed polls in a row (a phone changing network is not a failed job), and a job
 * that is briefly "not found" right after it was created (storage can be a moment
 * behind the request that made it). */
export async function pollJob(api, jobId, { onUpdate, signal, intervalMs = 1500, maxMs = 9 * 60_000, sleep = (ms) => new Promise((r) => setTimeout(r, ms)), now = Date.now } = {}) {
  const started = now();
  let blips = 0;
  let delay = intervalMs;
  for (;;) {
    if (signal && signal.aborted) throw cancelled();
    await abortableSleep(delay, signal, sleep);
    if (signal && signal.aborted) throw cancelled();
    let job;
    try {
      job = await api.job(jobId, { signal });
      blips = 0;
    } catch (err) {
      if (signal && signal.aborted) throw cancelled();
      if (err instanceof ApiError && err.code === 'AI_NOT_FOUND' && now() - started < NOT_FOUND_GRACE_MS) {
        delay = Math.min(delay * 1.3, 4000);
        continue;
      }
      if (err instanceof ApiError && ['UNAUTHORIZED', 'AI_NOT_FOUND'].includes(err.code)) throw err;
      if (++blips >= 3) throw err;
      delay = Math.min(delay * 1.5, 5000);
      continue;
    }
    if (signal && signal.aborted) throw cancelled();
    if (onUpdate) onUpdate(job);
    if (TERMINAL.has(job.status)) return job;
    if (now() - started > maxMs) throw new ApiError('AI_TIMEOUT', 'The AI is taking too long. Try a simpler request or fewer variations.', 0);
    delay = Math.min(intervalMs + (now() - started) / 20, 4000);
  }
}

/* ---------------------------------------------------------------- messaging */

const HINTS = {
  AI_NOT_CONFIGURED: 'AI generation is not set up on the server yet. The site owner needs to add AI_API_KEY under Netlify, Site settings, Environment variables, then redeploy. The drawing tools and picture converter below still work.',
  AI_AUTH: 'The AI provider refused the API key. The site owner should check AI_API_KEY in Netlify.',
  AI_MODEL_NOT_FOUND: 'The AI provider does not offer the configured model. The site owner should check AI_MODEL (and AI_BASE_URL) in Netlify.',
  AI_RATE_LIMIT: 'The AI provider is busy. Wait a minute and try again.',
  AI_TIMEOUT: 'The AI took too long. Try a simpler request or fewer variations.',
  AI_BLOCKED: 'The AI declined this request. Try describing it differently.',
  AI_BAD_RESPONSE: 'The AI answered in a way that could not be used. Try again, or rephrase.',
  AI_TRUNCATED: 'The AI ran out of room before finishing. Ask for something simpler.',
  AI_STALE: 'The library is still catching up with your last save. Wait a few seconds and try again.',
  UNAUTHORIZED: 'Your editor session is no longer valid. Lock and unlock the editor, then try again.',
  NETWORK: 'Could not reach the server. Check your connection and try again.',
  NOT_DEPLOYED: 'The AI Studio functions are not deployed on this site yet.',
  CANCELLED: 'Stopped. The server may still finish that request in the background.',
};

export function friendlyError(err) {
  const code = err && err.code;
  if (code && HINTS[code]) return HINTS[code];
  if (err && err.message) return String(err.message);
  return 'Something went wrong. Try again.';
}

/* The honest one-liner under a finished variation. */
export function summarizeResult(r) {
  if (!r.ok) return { text: friendlyError(r.error), notes: [] };
  const notes = [];
  const w = r.report && r.report.wos;
  if (w) {
    const label = { safe: 'predicted to fit the chat', warn: 'close to the chat limit', fail: 'predicted to be too wide' }[w.level] || w.level;
    notes.push(`Width ${Number(w.width).toFixed(1)} of ${w.safe} safe / ${w.hard} max: ${label} (a prediction, not tested in the game).`);
  }
  if (r.autoFixes && r.autoFixes.length) notes.push(`Fixed automatically: ${r.autoFixes.join('; ')}.`);
  if (r.corrections) notes.push(`${r.corrections} repair ${r.corrections === 1 ? 'round' : 'rounds'} with the AI.`);
  const failed = (r.operationsApplied || []).filter((o) => !o.ok);
  if (failed.length) notes.push(`Could not apply: ${failed.map((o) => o.op).join(', ')}.`);
  for (const wn of r.warnings || []) notes.push(wn);
  return { text: r.assistantMessage || 'Here is your artwork.', notes };
}
