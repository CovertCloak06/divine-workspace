// Frostline AI Studio — the generation engine.
//
// A model only ever DRAFTS. Everything after the draft is deterministic code the
// project already trusts, and the model is asked to repair only what code cannot:
//
//   draft (model, JSON)
//     -> parse / validate the structured reply (re-ask on unusable output)
//     -> apply precise operations the model requested (mirror, centre, caption...)
//     -> normalise whitespace
//     -> validate against Frostline's own width model and the editor's settings
//     -> conservative automatic repairs (whitespace, palette, symmetry, margins)
//     -> if a problem remains that needs redrawing (e.g. too wide): ask the model
//        for the SMALLEST repair, and accept it only if the drawing survives
//
// Every loop is bounded: model calls per job, repair rounds per variation,
// re-asks per reply, and a wall-clock deadline for the whole job.

import {
  buildGenerationMessages,
  buildRefineMessages,
  buildCorrectionMessages,
} from '../../../ai/prompts.js';
import { parseModelJson, validateGeneration } from '../../../ai/schema.js';
import { applyOperations, normalizeWhitespace } from '../../../ai/renderer.js';
import { validateArt, autoFix, issueScore, ISSUE } from '../../../ai/validator.js';
import { keepsComposition } from '../../../ai/composition.js';
import { budgetReferences } from '../../../ai/reference-engine.js';
import { segmentGraphemes, isBlankGrapheme } from '../../../ai/graphemes.js';
import { AiError, CODES, publicError } from './errors.js';

const FATAL = new Set([CODES.AUTH, CODES.MODEL_NOT_FOUND, CODES.NOT_CONFIGURED]);
const REPAIR_MARGIN_MS = 15_000;         // no repair round this close to the deadline
const MIN_CALL_MS = 3_000;               // no model call with less time than this left

/* The most text one model call may carry: room for the instructions, references, palette and
 * history, plus three times the longest artwork allowed. Every field is capped on its own as
 * well; this is the backstop that keeps the sum from ever being a surprise (cost, latency, and
 * providers that reject an oversized request). Pictures are not counted. */
export function promptBudget(cfg) {
  return 30_000 + 3 * cfg.limits.maxChars;
}

export function promptChars(messages) {
  let n = 0;
  for (const m of messages || []) {
    if (typeof m.content === 'string') n += m.content.length;
    else if (Array.isArray(m.content)) for (const p of m.content) if (p && p.type === 'text') n += String(p.text || '').length;
  }
  return n;
}

/* Notes for choices a model made that do not match the requested mode. These
 * are advisory only: a mixed-character drawing is never rejected. */
export function modeNotes(art, mode) {
  const cells = segmentGraphemes(art).filter((g) => !isBlankGrapheme(g) && g !== '\n');
  if (!cells.length) return [];
  if (mode === 'ascii') {
    const wide = cells.filter((g) => g.codePointAt(0) > 126).length;
    if (wide) return [`${wide} character${wide === 1 ? '' : 's'} are not plain ASCII although ASCII mode was chosen.`];
  } else if (mode === 'braille') {
    const braille = cells.filter((g) => { const c = g.codePointAt(0); return c >= 0x2800 && c <= 0x28ff; }).length;
    if (braille / cells.length < 0.5) return ['Less than half of the artwork is Braille although Braille mode was chosen.'];
  }
  return [];
}

async function runPool(tasks, concurrency) {
  const out = new Array(tasks.length);
  let next = 0;
  async function lane() {
    while (next < tasks.length) {
      const i = next++;
      out[i] = await tasks[i]();
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, tasks.length) }, lane));
  return out;
}

/* request: normalised request (see ai/schema.js normalizeRequest)
 * provider: { chat() } from _ai/provider.js
 * cfg: readConfig() result
 * deadlineAt: absolute ms. onProgress({ done, total, results, usage }) is awaited
 * after each variation finishes. */
export async function runJob({
  request, provider, cfg, deadlineAt, onProgress, now = Date.now,
  minCallMs = MIN_CALL_MS, repairMarginMs = REPAIR_MARGIN_MS,
}) {
  const kind = request.kind;
  const total = request.variations;
  const results = new Array(total).fill(null);
  const usage = { calls: 0, promptTokens: 0, completionTokens: 0 };
  // One variation can make a draft and up to maxCorrections repairs, each of which may be re-asked
  // maxFormatRetries times. Each variation gets exactly that many calls, so a variation in
  // trouble cannot use up the calls the others need; the job total is the sum.
  const perVariationCalls = (1 + cfg.maxFormatRetries) * (1 + cfg.maxCorrections);
  const callBudget = total * perVariationCalls;
  const maxPrompt = promptBudget(cfg);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), Math.max(0, deadlineAt - now()));
  let fatal = null;
  let done = 0;

  const refs = budgetReferences(
    (request.references || []).map((r) => ({ piece: r })),
    { maxChars: 6000, maxEach: 2500, maxCount: cfg.limits.maxRefs },
  );
  const params = { ...request, targetWidth: request.width };
  const build = kind === 'refine' ? buildRefineMessages : buildGenerationMessages;
  const vopts = {
    palette: request.palette,
    paletteStrict: request.paletteStrict,
    symmetry: request.symmetry,
    requestedWidth: kind === 'generate' ? request.width : null,
    requestedHeight: kind === 'generate' ? request.height : null,
    maxChars: cfg.limits.maxChars,
  };

  const timeLeft = () => deadlineAt - now();

  async function ask(messages, tally) {
    if (tally.calls >= perVariationCalls || usage.calls >= callBudget) {
      throw new AiError(CODES.LIMIT, 'This job used up its allowance of model calls.');
    }
    const size = promptChars(messages);
    if (size > maxPrompt) {
      throw new AiError(CODES.BAD_REQUEST,
        `This request is too large for one model call (${size.toLocaleString('en-US')} characters of text; the limit is ${maxPrompt.toLocaleString('en-US')}). Use fewer references, a shorter palette or smaller artwork.`);
    }
    if (timeLeft() < minCallMs) throw new AiError(CODES.TIMEOUT, 'The job ran out of time before the AI finished.');
    tally.calls += 1;
    usage.calls += 1;
    const out = await provider.chat(messages, {
      signal: ctrl.signal,
      deadlineAt,
      timeoutMs: Math.max(minCallMs, Math.min(cfg.requestTimeoutMs, timeLeft())),
      maxRetries: cfg.maxRetries,
      maxTokens: cfg.maxOutputTokens,
    });
    usage.promptTokens += out.usage.promptTokens;
    usage.completionTokens += out.usage.completionTokens;
    return out;
  }

  /* One model exchange that must yield a usable structured reply; re-asks (with
   * the reason) a bounded number of times when it does not. */
  async function askForArt(messages, { requireArt, tally }) {
    let msgs = messages;
    let problem = '';
    for (let attempt = 0; attempt <= cfg.maxFormatRetries; attempt++) {
      const out = await ask(msgs, tally);
      const parsed = parseModelJson(out.text);
      if (parsed.ok) {
        const v = validateGeneration(parsed.value, { ...cfg.limits, requireArt });
        if (v.ok) {
          const warnings = [...v.warnings];
          if (parsed.degraded) warnings.push('The model ignored the JSON format; its drawing was recovered from a code block.');
          return { value: v.value, warnings };
        }
        problem = v.errors.join(' ');
      } else {
        problem = parsed.error;
      }
      msgs = [
        ...messages,
        { role: 'assistant', content: String(out.text).slice(0, 1500) },
        { role: 'user', content: `Your last reply could not be used: ${problem} Reply again with ONE JSON object in the requested format and nothing else.` },
      ];
    }
    throw new AiError(CODES.BAD_RESPONSE, `The model did not return usable artwork. ${problem}`.trim());
  }

  /* Model output -> final-form art: apply requested operations, tidy whitespace. */
  function assemble(value, baseArt) {
    let art = value.art != null ? value.art : baseArt;
    let applied = [];
    if (value.operations.length) {
      const r = applyOperations(art, value.operations, {
        palette: request.palette,
        maxWidth: Math.max(cfg.limits.maxWidth, 34),
        maxHeight: cfg.limits.maxHeight,
        maxChars: cfg.limits.maxChars,
      });
      art = r.art;
      applied = r.applied;
    }
    art = normalizeWhitespace(art, { dropLeadingBlankRows: kind === 'generate' });
    return { art, applied };
  }

  function validateAndFix(art, fixes) {
    let report = validateArt(art, vopts);
    const fx = autoFix(art, report, { palette: request.palette, paletteStrict: request.paletteStrict });
    if (fx.changed) {
      art = fx.art;
      fixes.push(...fx.applied);
      report = validateArt(art, vopts);
    }
    return { art, report };
  }

  async function produceVariation(index) {
    if (fatal) return { index, ok: false, error: publicError(fatal, [cfg.apiKey]) };
    const tally = { calls: 0 };
    try {
      const variation = total > 1 ? { index, total } : undefined;
      const messages = build({
        params, references: refs, styleNotes: request.styleNotes,
        fingerprint: request.fingerprint, variation, history: request.history,
      });
      const draft = await askForArt(messages, { requireArt: kind === 'generate', tally });
      const warnings = [...draft.warnings];
      const fixes = [];

      const base = kind === 'refine' ? request.currentArt : '';
      const first = assemble(draft.value, base);
      let { art, report } = validateAndFix(first.art, fixes);
      const operationsApplied = first.applied;
      if (report.issues.some((i) => i.code === ISSUE.EMPTY)) {
        throw new AiError(CODES.BAD_RESPONSE, kind === 'refine' && draft.value.art == null
          ? 'Those operations would have removed all of the artwork, so nothing was changed.'
          : 'The model returned artwork with nothing visible in it.');
      }
      if (kind === 'refine' && draft.value.art == null && operationsApplied.every((o) => !o.ok)) {
        warnings.push('None of the requested operations could be applied, so the artwork is unchanged.');
      }

      // Repair rounds: only for problems that need a redraw, and only while the
      // drawing survives. A repair that changes the picture is thrown away.
      let corrections = 0;
      let rejected = 0;
      while (corrections < cfg.maxCorrections && !fatal && timeLeft() > repairMarginMs && tally.calls < perVariationCalls) {
        const fixable = report.issues.filter((i) => i.fixable === 'ai' && i.severity !== 'info');
        if (!fixable.length) break;
        corrections += 1;
        let candidate;
        try {
          candidate = await askForArt(buildCorrectionMessages({ params, art, issues: fixable }), { requireArt: true, tally });
        } catch (err) {
          if (err instanceof AiError && FATAL.has(err.code)) throw err;
          warnings.push('A repair attempt failed and was skipped.');
          break;
        }
        const next = assemble(candidate.value, art);
        const nextFixes = [];
        const fixed = validateAndFix(next.art, nextFixes);
        const keeps = keepsComposition(art, fixed.art);
        // Better means fewer or lighter problems. A drawing that is still too wide but clearly
        // narrower than before is progress too (models often take two or three rounds to get
        // under a width), so it is accepted when the width was the problem being repaired.
        const widthIssue = fixable.some((i) => i.code === ISSUE.TOO_WIDE || i.code === ISSUE.CAUTION_WIDTH);
        const before = issueScore(report);
        const after = issueScore(fixed.report);
        const narrower = fixed.report.metrics.visualWidth <= report.metrics.visualWidth - 0.5;
        if (keeps.ok && !fixed.report.issues.some((i) => i.code === ISSUE.EMPTY)
            && (after < before || (after === before && widthIssue && narrower))) {
          art = fixed.art;
          report = fixed.report;
          fixes.push('asked the model for a smaller repair', ...nextFixes);
        } else {
          rejected += 1;
          warnings.push(keeps.ok
            ? 'A repair attempt did not improve the artwork and was discarded.'
            : 'A repair attempt changed the drawing too much and was discarded.');
          if (rejected >= 2) break;
        }
      }

      warnings.push(...modeNotes(art, request.mode));
      const v = draft.value;
      return {
        index,
        ok: true,
        assistantMessage: v.assistantMessage,
        title: v.title,
        description: v.description,
        category: request.category || v.category,
        tags: v.tags,
        art,
        operations: v.operations,
        operationsApplied,
        report,
        autoFixes: fixes,
        corrections,
        notes: v.notes,
        warnings,
      };
    } catch (err) {
      if (err instanceof AiError && FATAL.has(err.code)) fatal = err;
      return {
        index,
        ok: false,
        error: publicError(err, [cfg.apiKey]),
      };
    }
  }

  try {
    const tasks = Array.from({ length: total }, (_, i) => async () => {
      const r = await produceVariation(i);
      results[i] = r;
      done += 1;
      if (onProgress) await onProgress({ done, total, results: results.filter(Boolean), usage: { ...usage } });
      return r;
    });
    await runPool(tasks, cfg.concurrency);
  } finally {
    clearTimeout(timer);
  }

  const finished = results.filter(Boolean).sort((a, b) => a.index - b.index);
  const anyOk = finished.some((r) => r.ok);
  const firstError = finished.find((r) => !r.ok);
  return {
    ok: anyOk,
    results: finished,
    usage,
    error: anyOk ? null : (firstError ? firstError.error : { code: CODES.BAD_RESPONSE, message: 'No artwork was produced.' }),
  };
}
