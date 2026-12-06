// Frostline — POST /ai-worker-background  (AI Studio, Netlify background function)
//
// Runs a generation job for up to 15 minutes. Callers get an empty 202 at once;
// the result is written into the job record that the browser polls.
//
// This URL is public, so it does nothing unless it is handed the single-use token
// created together with the job (see _ai/jobs.js). It is the only place that
// holds the provider key, and it never returns the key or any job content.

import { connectLambda } from '@netlify/blobs';
import { readConfig } from './_ai/config.js';
import { AiError, CODES, logEvent } from './_ai/errors.js';
import { createProvider } from './_ai/provider.js';
import { runJob } from './_ai/engine.js';
import { aiStore, KEY, isValidId, putJSON } from './_ai/store.js';
import { claimJob, applyFailure } from './_ai/jobs.js';
import { releaseUnits } from './_ai/usage.js';

const ACCEPTED = { statusCode: 202 };

export const handler = async (event) => {
  connectLambda(event);
  const cfg = readConfig(process.env);
  let store;
  let jobId = '';
  try {
    const headers = event.headers || {};
    const token = headers['x-ai-job-token'] || headers['X-Ai-Job-Token'] || '';
    try { jobId = String(JSON.parse(event.body || '{}').jobId || ''); } catch { jobId = ''; }
    // This URL is public: turn away anything that cannot be a real call before reading storage.
    if (!/^[0-9a-f]{48}$/.test(token) || !isValidId(jobId)) return ACCEPTED;
    store = aiStore();

    // A job the endpoint has only just written may not be visible to this invocation yet.
    const job = await claimJob(store, jobId, token, { now: Date.now(), deadlineMs: cfg.jobDeadlineMs, retryMissing: 15, retryMs: 1000 });
    if (!job) return ACCEPTED;                      // unknown job, wrong token or already claimed

    // From here this invocation is the only writer of the job, so it keeps the record in memory and
    // writes it whole. Reading it back from storage first would risk building on an older copy
    // (storage reads can lag) and writing the claimed job back as unclaimed.
    const save = () => putJSON(store, KEY.job(job.id), job);

    // Units are reserved when the job is created. If the model was never called, nothing was
    // spent, so they go back (best effort: the guard is a guard rail, not a meter).
    const refundIfUnspent = async () => {
      try { await releaseUnits(store, (job.request && job.request.variations) || 1, job.createdAt); } catch { /* best effort */ }
    };
    let modelReached = false;
    try {
      if (!cfg.configured) {
        throw new AiError(CODES.NOT_CONFIGURED, `AI generation is not set up on the server. ${cfg.problems.join(' ')}`.trim());
      }
      let request = job.request;
      if (request.hasImage) {
        const dataUrl = await store.get(KEY.jobImage(job.id));
        request = { ...request, image: dataUrl ? { dataUrl } : null };
      }
      const provider = createProvider(cfg);

      // Progress writes are queued so two finishing variations cannot interleave.
      let chain = Promise.resolve();
      const onProgress = (p) => {
        chain = chain.then(() => {
          job.results = p.results;
          job.progress = { total: p.total, done: p.done };
          job.usage = p.usage;
          job.heartbeatAt = Date.now();
          return save();
        }).catch(() => {});
        return chain;
      };

      const out = await runJob({ request, provider, cfg, deadlineAt: job.deadlineAt, onProgress });
      modelReached = true;
      await chain;
      job.status = out.ok ? 'done' : 'error';
      job.results = out.results;
      job.usage = out.usage;
      job.error = out.ok ? null : out.error;
      job.progress = { total: job.progress.total, done: out.results.length };
      job.finishedAt = Date.now();
      await save();
      if (!out.ok && out.usage.calls === 0) await refundIfUnspent();
      logEvent('job.finished', { ok: out.ok, calls: out.usage.calls, variations: out.results.length });
    } catch (err) {
      applyFailure(job, err, { secrets: [cfg.apiKey] });
      try { await save(); } catch { /* the poll settles it */ }
      if (!modelReached && err instanceof AiError && err.code === CODES.NOT_CONFIGURED) await refundIfUnspent();
      logEvent('job.failed', { code: err && err.code ? err.code : 'UNKNOWN' });
    } finally {
      try { await store.delete(KEY.jobImage(job.id)); } catch { /* best effort */ }
    }
  } catch (err) {
    // Never throw out of a background function: Netlify would retry it.
    logEvent('worker.error', { code: err && err.code ? err.code : 'UNKNOWN' });
  }
  return ACCEPTED;
};
