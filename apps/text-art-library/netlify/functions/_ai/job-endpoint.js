// Frostline AI Studio — shared implementation of POST /ai-generate and /ai-refine.
//
// Validates, enforces the spend guard, creates a job, starts the background
// worker and answers 202 immediately. The model is never called from here, so
// this function stays far inside the synchronous time limit.

import { connectLambda } from '@netlify/blobs';
import { normalizeRequest } from '../../../ai/schema.js';
import { readConfig } from './config.js';
import { AiError, CODES, logEvent } from './errors.js';
import { gate, json, errorResponse, requestOrigin } from './http.js';
import { aiStore } from './store.js';
import { reserveUnits, releaseUnits } from './usage.js';
import { createJob, triggerWorker, failJob, pruneJobs } from './jobs.js';

function waitText(sec) {
  if (sec >= 3600) return `${Math.ceil(sec / 3600)} hour${sec >= 7200 ? 's' : ''}`;
  return `${Math.max(1, Math.ceil(sec / 60))} minute${sec > 90 ? 's' : ''}`;
}

export function makeJobEndpoint(kind) {
  return async function handler(event) {
    connectLambda(event);
    const g = await gate(event);
    if (g.response) return g.response;

    const cfg = readConfig(process.env);
    try {
      if (!cfg.configured) {
        throw new AiError(CODES.NOT_CONFIGURED,
          `AI generation is not set up on the server yet. ${cfg.problems.join(' ')}`.trim(), { details: cfg.problems });
      }
      const norm = normalizeRequest(kind, g.body, cfg.limits);
      if (!norm.ok) throw new AiError(CODES.BAD_REQUEST, norm.errors.join(' '), { details: norm.errors });
      const request = norm.value;

      const store = aiStore();
      const now = Date.now();
      const reserve = await reserveUnits(store, cfg.usage, request.variations, now);
      if (!reserve.ok) {
        throw new AiError(CODES.LIMIT,
          `The ${reserve.scope === 'hour' ? 'hourly' : 'daily'} AI allowance (${reserve.limit}) is used up. Try again in about ${waitText(reserve.retryAfterSec)}.`,
          { retryAfterMs: reserve.retryAfterSec * 1000 });
      }

      let created;
      try {
        await pruneJobs(store, { now });
        created = await createJob(store, { kind, request, cfg, now });
      } catch (err) {
        await releaseUnits(store, request.variations, now).catch(() => {});   // no job, so nothing was spent
        throw err;
      }
      const { job, token } = created;
      try {
        await triggerWorker({ origin: requestOrigin(event), jobId: job.id, token });
      } catch (err) {
        // A timeout is ambiguous (the worker may have started and just been slow to answer), so
        // leave the job queued: if it never starts, polling settles it and gives the units back.
        if (!(err && err.details && err.details.ambiguous)) {
          await failJob(store, job.id, err);                 // the job will never run
          await releaseUnits(store, request.variations, now); // so nothing was spent
          throw err;
        }
      }
      logEvent('job.queued', { kind, variations: request.variations, model: cfg.model });
      return json(202, { ok: true, jobId: job.id, status: 'queued', pollAfterMs: 1500, usage: reserve.usage });
    } catch (err) {
      return errorResponse(err, [cfg.apiKey]);
    }
  };
}
