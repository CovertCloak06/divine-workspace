// Frostline AI Studio — generation jobs.
//
// Why jobs: a model call can take longer than a synchronous Netlify function is
// allowed to run (about 10 seconds). So the flow is:
//
//   browser --POST--> ai-generate / ai-refine   validates, checks limits, writes a
//                                               `queued` job, fires the worker, and
//                                               answers 202 { jobId } straight away
//   ai-worker-background (up to 15 min)         claims the job, calls the model, and
//                                               writes progress and results into it
//   browser --poll--> ai-library {action:job}   reads the job record
//
// The worker is a public URL by necessity, so it only runs a job whose
// single-use token it can present. The token is created with the job, handed to
// the worker over the server-to-server request, and stored only as a hash.

import crypto from 'node:crypto';
import { AiError, CODES, publicError } from './errors.js';
import { KEY, PREFIX, getJSON, putJSON, newId, listKeys, isValidId } from './store.js';
import { releaseUnits } from './usage.js';

export const WORKER_PATH = '/.netlify/functions/ai-worker-background';
/* How long a queued job may wait for its worker. It is also how long the job's token
 * stays valid: a claim after this is refused. Generous on purpose, because Blob reads
 * from another invocation can briefly lag and a started worker must not be written off. */
export const QUEUED_STALE_MS = 120_000;
const defaultSleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
export const RUNNING_GRACE_MS = 30_000;     // past its own deadline with no result
export const JOB_TTL_MS = 12 * 3600_000;

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

export async function createJob(store, { kind, request, cfg, now = Date.now() }) {
  const id = newId('job', now);
  const token = crypto.randomBytes(24).toString('hex');
  const { image, ...rest } = request;
  const job = {
    id,
    kind,
    status: 'queued',
    createdAt: now,
    startedAt: null,
    finishedAt: null,
    heartbeatAt: null,
    deadlineAt: null,
    tokenHash: sha256(token),
    request: { ...rest, hasImage: Boolean(image) },
    model: cfg.model,
    provider: cfg.provider,
    progress: { total: request.variations, done: 0 },
    results: [],
    error: null,
    usage: { calls: 0, promptTokens: 0, completionTokens: 0 },
  };
  if (image) await store.set(KEY.jobImage(id), image.dataUrl);
  await putJSON(store, KEY.job(id), job);
  return { job, token };
}

/* Fires the background worker. It answers 202 immediately; anything else means
 * it is not deployed or not reachable. */
export async function triggerWorker({ origin, jobId, token, fetchImpl, timeoutMs = 8000 }) {
  if (!origin) throw new AiError(CODES.WORKER, 'Could not work out this site\'s address to start the background worker.');
  const f = fetchImpl || ((...a) => globalThis.fetch(...a));
  let res;
  try {
    res = await f(`${origin}${WORKER_PATH}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-ai-job-token': token },
      body: JSON.stringify({ jobId }),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    // A timeout is ambiguous: the platform may well have started the worker and just been slow to
    // answer. Anything else (refused, unresolvable) means it certainly did not.
    const ambiguous = Boolean(err && (err.name === 'TimeoutError' || err.name === 'AbortError'));
    throw new AiError(CODES.WORKER, `Could not reach the background worker (${String(err && err.message ? err.message : err).slice(0, 100)}).`, { retryable: true, details: ambiguous ? { ambiguous: true } : null });
  }
  if (res.status !== 202 && !(res.status >= 200 && res.status < 300)) {
    throw new AiError(CODES.WORKER, `The background worker could not be started (HTTP ${res.status}). Check that the ai-worker-background function is deployed.`);
  }
}

/* The worker proves it holds the token; the job must still be queued and young.
 *
 * Single use is enforced in two steps because Blob storage has no compare-and-set here:
 * write a claim marker (runId), then read the record back and carry on only if the
 * marker is ours. Two invocations racing for the same job both write, but only the last
 * writer sees its own marker. `retryMissing` covers a brand-new job that this invocation
 * cannot see yet. */
export async function claimJob(store, jobId, token, { now = Date.now(), deadlineMs, retryMissing = 0, sleep = defaultSleep, runId = crypto.randomBytes(8).toString('hex') } = {}) {
  if (!isValidId(jobId)) return null;
  let job = await getJSON(store, KEY.job(jobId));
  for (let i = 0; !job && i < retryMissing; i++) {
    await sleep(400);
    job = await getJSON(store, KEY.job(jobId));
  }
  if (!job || job.status !== 'queued' || !job.tokenHash) return null;
  if (now - job.createdAt > QUEUED_STALE_MS) return null;          // the token has expired
  const given = Buffer.from(sha256(String(token || '')), 'hex');
  const want = Buffer.from(job.tokenHash, 'hex');
  if (given.length !== want.length || !crypto.timingSafeEqual(given, want)) return null;
  job.status = 'running';
  job.startedAt = now;
  job.heartbeatAt = now;
  job.deadlineAt = now + deadlineMs;
  job.tokenHash = null;                          // single use
  job.runId = runId;
  await putJSON(store, KEY.job(jobId), job);
  const check = await getJSON(store, KEY.job(jobId));
  return check && check.runId === runId ? check : null;
}

/* Read-modify-write on a job record. Returns the updated job, or null. */
export async function updateJob(store, jobId, mutate) {
  const job = await getJSON(store, KEY.job(jobId));
  if (!job) return null;
  mutate(job);
  await putJSON(store, KEY.job(jobId), job);
  return job;
}

export async function failJob(store, jobId, err, { now = Date.now(), secrets = [], only = null } = {}) {
  return updateJob(store, jobId, (job) => {
    if (job.status === 'done' || job.status === 'error') return;
    if (only && !only.includes(job.status)) return;         // it moved on since the caller looked
    job.status = 'error';
    job.finishedAt = now;
    job.tokenHash = null;
    job.error = publicError(err, secrets);
  });
}

/* What the browser may see: no token hash, none of the (large) request data. */
export function publicJob(job) {
  return {
    id: job.id,
    kind: job.kind,
    status: job.status,
    createdAt: job.createdAt,
    startedAt: job.startedAt,
    finishedAt: job.finishedAt,
    progress: job.progress,
    results: job.results,
    error: job.error,
    usage: job.usage,
    model: job.model,
  };
}

/* Loads a job for polling and settles jobs whose worker vanished, so a client
 * never polls forever. */
export async function pollJob(store, jobId, { now = Date.now() } = {}) {
  if (!isValidId(jobId)) return null;
  let job = await getJSON(store, KEY.job(jobId));
  if (!job) return null;
  if (job.status === 'queued' && now - job.createdAt > QUEUED_STALE_MS) {
    // Look again right before writing: a worker that started a moment ago must not be overwritten.
    const fresh = await getJSON(store, KEY.job(jobId));
    if (fresh && fresh.status === 'queued') {
      const failed = await failJob(store, jobId, new AiError(CODES.WORKER,
        'The background worker did not start. Check that the ai-worker-background function is deployed and that functions are running on this site.'), { now, only: ['queued'] });
      if (failed && failed.status === 'error') {
        // Nothing ran, so nothing was spent: give the reserved units back.
        try { await releaseUnits(store, (job.request && job.request.variations) || 1, job.createdAt); } catch { /* best effort */ }
        job = failed;
      } else if (failed) job = failed;
    } else if (fresh) job = fresh;
  } else if (job.status === 'running' && job.deadlineAt && now > job.deadlineAt + RUNNING_GRACE_MS) {
    const partial = (job.results || []).some((r) => r && r.ok);
    job = await updateJob(store, jobId, (j) => {
      if (j.status !== 'running') return;
      j.status = partial ? 'done' : 'error';
      j.finishedAt = now;
      if (!partial) j.error = { code: CODES.TIMEOUT, message: 'The job ran out of time before the AI finished.' };
    }) || job;
  }
  return publicJob(job);
}

/* Deletes old job records (and their image blobs). The age is read from the id
 * itself (job-<time base36>-<random>), so no record has to be fetched. */
export async function pruneJobs(store, { now = Date.now(), ttlMs = JOB_TTL_MS, max = 20 } = {}) {
  try {
    let removed = 0;
    for (const key of await listKeys(store, PREFIX.job)) {
      if (removed >= max) break;
      const m = key.match(/^jobs\/job-([0-9a-z]+)-/);
      if (!m) continue;
      const created = parseInt(m[1], 36);
      if (Number.isFinite(created) && now - created > ttlMs) {
        await store.delete(key);
        removed++;
      }
    }
    return removed;
  } catch {
    return 0;                                    // tidying is best effort
  }
}
