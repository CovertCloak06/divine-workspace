// Security hardening of the job pipeline: single-use claims, token lifetime, where the
// worker is called, what the public worker URL does with junk, ids that cannot escape
// the store, and giving reserved units back when nothing ran.
//
// Run with:  node --import ./tests/ai/_helpers/register.mjs --test "tests/ai/*.test.mjs"

import test, { beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { handler as generate } from '../../netlify/functions/ai-generate.js';
import { handler as library } from '../../netlify/functions/ai-library.js';
import { handler as worker } from '../../netlify/functions/ai-worker-background.js';
import { claimJob, createJob, failJob, pollJob, QUEUED_STALE_MS } from '../../netlify/functions/_ai/jobs.js';
import { requestOrigin } from '../../netlify/functions/_ai/http.js';
import { readUsage, reserveUnits } from '../../netlify/functions/_ai/usage.js';
import { normalizeRequest } from '../../ai/schema.js';
import { readConfig } from '../../netlify/functions/_ai/config.js';
import { aiStore, KEY as K, isValidId } from '../../netlify/functions/_ai/store.js';
import { __keys, __dump, __failNext, __serveStale, access, opened } from './_helpers/blobs-stand-in.mjs';
import { call, setEnv, resetAll, installWorkerRouter, event } from './_helpers/functions.mjs';
import { startMockProvider, okReply, artJson } from './_helpers/mock-provider.mjs';

let mock;
let router;

beforeEach(async () => {
  resetAll();
  mock = await startMockProvider(() => okReply(artJson()));
  setEnv({ AI_BASE_URL: mock.url });
  router = installWorkerRouter(worker);
});
afterEach(async () => {
  router.restore();
  if (mock) { await mock.close(); mock = null; }
});

const limits = () => readConfig(process.env).usage;
const usedNow = async (now = Date.now()) => (await readUsage(aiStore(), limits(), now)).hour.used;

/* A queued job straight from createJob, plus its token. */
async function queued(now = Date.now()) {
  const cfg = readConfig(process.env);
  const request = { prompt: 'wolf', variations: 2, mode: 'create' };
  return { ...(await createJob(aiStore(), { kind: 'generate', request, cfg, now })), now, cfg };
}

/* ------------------------------------------------------------ single-use claim */

test('twenty-five racing invocations holding the right token start the job exactly once', async () => {
  const { job, token, now } = await queued();
  const claims = await Promise.all(Array.from({ length: 25 }, () => claimJob(aiStore(), job.id, token, { now, deadlineMs: 60_000 })));
  assert.equal(claims.filter(Boolean).length, 1, 'only one invocation wins the claim');
  const rec = JSON.parse(await aiStore().get(K.job(job.id)));
  assert.equal(rec.status, 'running');
  assert.equal(rec.tokenHash, null, 'the token cannot be used again');
  assert.equal(await claimJob(aiStore(), job.id, token, { now, deadlineMs: 60_000 }), null);
});

test('a token stops working once the job has waited past its lifetime', async () => {
  const { job, token, now } = await queued();
  assert.equal(await claimJob(aiStore(), job.id, token, { now: now + QUEUED_STALE_MS + 1, deadlineMs: 60_000 }), null);
  const rec = JSON.parse(await aiStore().get(K.job(job.id)));
  assert.equal(rec.status, 'queued', 'a refused claim changes nothing');
  assert.ok(rec.tokenHash, 'and does not burn the token');
  assert.ok(await claimJob(aiStore(), job.id, token, { now: now + QUEUED_STALE_MS - 1, deadlineMs: 60_000 }), 'still good inside the lifetime');
});

test('a wrong or empty token claims nothing and changes nothing', async () => {
  const { job, token, now } = await queued();
  for (const t of ['', 'x', token.replace(/./, (c) => (c === 'a' ? 'b' : 'a')), undefined]) {
    assert.equal(await claimJob(aiStore(), job.id, t, { now, deadlineMs: 60_000 }), null);
  }
  const rec = JSON.parse(await aiStore().get(K.job(job.id)));
  assert.equal(rec.status, 'queued');
});

test('a brand-new job that is not visible yet is waited for, a missing one is not waited for forever', async () => {
  const cfg = readConfig(process.env);
  const pending = await queued();
  const key = K.job(pending.job.id);
  const text = await aiStore().get(key);
  await aiStore().delete(key);
  let sleeps = 0;
  const sleep = async () => {
    sleeps += 1;
    if (sleeps === 2) await aiStore().set(key, text);          // becomes visible on the second wait
  };
  const got = await claimJob(aiStore(), pending.job.id, pending.token, { now: pending.now, deadlineMs: cfg.jobDeadlineMs, retryMissing: 5, sleep });
  assert.ok(got, 'claimed once it appeared');
  assert.equal(sleeps, 2);

  let waits = 0;
  assert.equal(await claimJob(aiStore(), 'job-never-existed', 'a'.repeat(48), { deadlineMs: 1, retryMissing: 3, sleep: async () => { waits += 1; } }), null);
  assert.equal(waits, 3, 'gave up after the allowed number of waits');
});

test('failJob with `only` leaves a job that has moved on alone', async () => {
  const { job, token, now } = await queued();
  await claimJob(aiStore(), job.id, token, { now, deadlineMs: 60_000 });
  const after = await failJob(aiStore(), job.id, new Error('late'), { only: ['queued'] });
  assert.equal(after.status, 'running');
  assert.equal(JSON.parse(await aiStore().get(K.job(job.id))).status, 'running');
});

/* ------------------------------------------------------------ the public worker URL */

test('the worker turns junk away before it reads any storage', async () => {
  const { job, token } = await queued();
  const opens = access.opens;
  const reads = access.reads;
  const bad = [
    { headers: {}, body: JSON.stringify({ jobId: job.id }) },
    { headers: { 'x-ai-job-token': 'guess' }, body: JSON.stringify({ jobId: job.id }) },
    { headers: { 'x-ai-job-token': token.toUpperCase() }, body: JSON.stringify({ jobId: job.id }) },
    { headers: { 'x-ai-job-token': token }, body: JSON.stringify({ jobId: '../escape' }) },
    { headers: { 'x-ai-job-token': token }, body: JSON.stringify({ jobId: '..' }) },
    { headers: { 'x-ai-job-token': token }, body: '{not json' },
    { headers: { 'x-ai-job-token': token + 'ff' }, body: JSON.stringify({ jobId: job.id }) },
  ];
  for (const b of bad) {
    const out = await worker({ httpMethod: 'POST', ...b });
    assert.equal(out.statusCode, 202);
  }
  assert.equal(access.opens, opens, 'no store was opened');
  assert.equal(access.reads, reads, 'nothing was read');
  assert.equal(JSON.parse(await aiStore().get(K.job(job.id))).status, 'queued', 'and the job is untouched');
  assert.equal(mock.requests.length, 0);
});

/* ------------------------------------------------------------ where the worker is called */

test('the worker is started on the host the request arrived on and never on a header-chosen one', async () => {
  const hostile = {
    'x-forwarded-host': 'evil.example',
    'x-forwarded-proto': 'http',
    'x-original-host': 'evil.example',
    forwarded: 'host=evil.example;proto=http',
  };
  const res = await call(generate, { body: { prompt: 'wolf' }, headers: hostile });
  assert.equal(res.status, 202);
  assert.equal(router.calls.length, 1);
  assert.equal(router.calls[0].url, 'https://frostline.test/.netlify/functions/ai-worker-background');
  await router.settle();
});

test('requestOrigin accepts a plain host and rejects anything that could redirect the token', () => {
  const o = (host, headers = {}, env = {}) => requestOrigin({ headers: { host, ...headers } }, env);
  assert.equal(o('frostline-art.netlify.app'), 'https://frostline-art.netlify.app');
  assert.equal(o('deploy-preview-57--frostline-art.netlify.app'), 'https://deploy-preview-57--frostline-art.netlify.app');
  assert.equal(o('Frostline.Test'), 'https://Frostline.Test');
  // forwarded headers are not consulted at all
  assert.equal(o('frostline.test', { 'x-forwarded-host': 'evil.example' }), 'https://frostline.test');
  // a non-loopback host is https whatever a client says about the protocol
  assert.equal(o('frostline.test', { 'x-forwarded-proto': 'http' }), 'https://frostline.test');
  // loopback speaks plain http unless told otherwise
  assert.equal(o('localhost:8888'), 'http://localhost:8888');
  assert.equal(o('127.0.0.1:5173'), 'http://127.0.0.1:5173');
  assert.equal(o('localhost:8888', { 'x-forwarded-proto': 'https' }), 'https://localhost:8888');
  const env = { DEPLOY_PRIME_URL: 'https://preview.example/ignored/path?x=1' };
  for (const bad of ['evil.example/path', 'evil.example?x=1', 'evil.example#frag', 'user@evil.example', 'evil example', 'evil.example:99999999', '', '..', '-evil', 'evil.example\r\nX: y', 'a'.repeat(300)]) {
    assert.equal(o(bad, {}, env), 'https://preview.example', `rejected ${JSON.stringify(bad.slice(0, 30))} and fell back to the platform's own URL`);
    assert.equal(o(bad, {}, {}), '', `and with no fallback there is no origin at all for ${JSON.stringify(bad.slice(0, 30))}`);
  }
  assert.equal(requestOrigin({}, {}), '');
  assert.equal(requestOrigin({ headers: { Host: 'frostline.test' } }, {}), 'https://frostline.test', 'header names are matched either way');
});

/* ------------------------------------------------------------ ids that cannot escape the store */

test('an id made only of dots can never address the store root', async () => {
  for (const bad of ['.', '..', '...', '....']) assert.equal(isValidId(bad), false, bad);
  for (const good of ['job-1', 'a.b', 'a..b', '.hidden', 'v1.2.3', 'x'.repeat(200)]) assert.equal(isValidId(good), true, good);
  assert.equal(isValidId('x'.repeat(201)), false);
  for (const action of ['get', 'delete', 'duplicate', 'revisions', 'job']) {
    const res = await call(library, { body: { action, id: '..' } });
    assert.equal(res.status, 400, `${action} with id ".." is a clean 400`);
  }
  assert.equal((await call(library, { body: { action: 'save', artwork: { id: '..', title: 'x', art: 'x' } } })).status, 400);
});

/* ------------------------------------------------------------ giving units back */

test('a job whose worker never started gives its reserved units back when it is settled', async () => {
  router.restore();
  router = installWorkerRouter(() => new Promise(() => {}));          // accepted, then never runs
  const res = await call(generate, { body: { prompt: 'wolf', variations: 3 } });
  assert.equal(res.status, 202);
  const t0 = Date.now();
  assert.equal(await usedNow(t0), 3, 'reserved while the job is queued');
  const settled = await pollJob(aiStore(), res.json.jobId, { now: t0 + QUEUED_STALE_MS + 1000 });
  assert.equal(settled.status, 'error');
  assert.equal(await usedNow(t0), 0, 'nothing ran, so nothing was spent');
  await pollJob(aiStore(), res.json.jobId, { now: t0 + QUEUED_STALE_MS + 2000 });
  assert.equal(await usedNow(t0), 0, 'and polling again does not refund twice');
});

test('a job that already started is never failed or refunded by a late poll', async () => {
  router.restore();
  router = installWorkerRouter(() => new Promise(() => {}));
  const res = await call(generate, { body: { prompt: 'wolf', variations: 2 } });
  const t0 = Date.now();
  const sent = router.calls[0].init;
  const headers = Object.fromEntries(Object.entries(sent.headers).map(([k, v]) => [k.toLowerCase(), v]));
  router.restore();
  router = installWorkerRouter(worker);
  await worker({ httpMethod: 'POST', headers, body: sent.body });           // the "slow" worker finally arrives
  const after = await pollJob(aiStore(), res.json.jobId, { now: t0 + 5000 });
  assert.notEqual(after.status, 'queued');
  assert.notEqual(after.error && after.error.code, 'AI_WORKER');
  const used = await usedNow(t0);
  await pollJob(aiStore(), res.json.jobId, { now: t0 + QUEUED_STALE_MS + 5000 });
  assert.equal(await usedNow(t0), used, 'the units of a job that ran stay spent');
});

test('if the job cannot even be written, the reserved units come straight back', async () => {
  __failNext({ op: 'set', prefix: 'jobs/', times: 1 });
  const res = await call(generate, { body: { prompt: 'wolf', variations: 2 } });
  assert.equal(res.status, 500);
  assert.equal(res.json.error, 'AI_UPSTREAM');
  assert.equal(await usedNow(), 0);
  assert.equal(__keys('frostline-ai', 'jobs/').length, 0);
  assert.equal(router.calls.length, 0, 'no worker was started for a job that does not exist');
});

test('a worker that certainly was not started refunds at once; one that merely timed out stays queued', async () => {
  // refused outright: nothing ran
  router.restore();
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    if (String(url).includes('ai-worker-background')) throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } });
    return realFetch(url, init);
  };
  let res = await call(generate, { body: { prompt: 'wolf', variations: 2 } });
  assert.equal(res.status, 502);
  assert.equal(res.json.error, 'AI_WORKER');
  assert.equal(await usedNow(), 0, 'refunded');

  // timed out: the platform may have started it, so do not claim otherwise
  globalThis.fetch = async (url, init) => {
    if (String(url).includes('ai-worker-background')) throw Object.assign(new Error('The operation was aborted due to timeout'), { name: 'TimeoutError' });
    return realFetch(url, init);
  };
  res = await call(generate, { body: { prompt: 'wolf', variations: 2 } });
  assert.equal(res.status, 202, 'the job is still accepted');
  assert.equal(await usedNow(), 2, 'its units stay reserved while it might be running');
  const rec = JSON.parse(await aiStore().get(K.job(res.json.jobId)));
  assert.equal(rec.status, 'queued');
  globalThis.fetch = realFetch;
  // and if it really never starts, the poll settles and refunds it
  const t0 = Date.now();
  const settled = await pollJob(aiStore(), res.json.jobId, { now: t0 + QUEUED_STALE_MS + 1000 });
  assert.equal(settled.status, 'error');
  assert.equal(await usedNow(t0), 0);
});

test('an unexpected exception is logged by class and message, never with request content', async () => {
  const lines = [];
  const realLog = console.log;
  const realErr = console.error;
  process.env.AI_LOG = 'on';
  console.log = (...a) => lines.push(a.join(' '));
  console.error = (...a) => lines.push(a.join(' '));
  try {
    __failNext({ op: 'set', prefix: 'jobs/', times: 1, error: new Error('disk exploded while handling a secret wolf prompt') });
    await call(generate, { body: { prompt: 'wolf' } });
  } finally {
    console.log = realLog;
    console.error = realErr;
    process.env.AI_LOG = 'off';
  }
  const logged = lines.join('\n');
  assert.match(logged, /unexpected_error/);
  assert.doesNotMatch(logged, /AIza|Bearer/);
});

test('hostile event shapes do not crash the endpoints', async () => {
  for (const ev of [event({ body: '{}' }), { ...event({ body: '{}' }), headers: undefined }, { httpMethod: 'POST' }]) {
    const out = await generate(ev);
    assert.ok([400, 401].includes(out.statusCode), `status ${out.statusCode}`);
  }
});

/* ------------------------------------------------ units for work that never happened */

/* Reserves units and writes a queued job for them, as the endpoint does, and returns what the
 * worker would be handed. */
async function reservedJob(requestPatch = {}, variations = 2) {
  const cfg = readConfig(process.env);
  const now = Date.now();
  const request = { ...normalizeRequest('generate', { prompt: 'wolf', variations }, cfg.limits).value, ...requestPatch };
  assert.equal((await reserveUnits(aiStore(), cfg.usage, request.variations, now)).ok, true);
  const created = await createJob(aiStore(), { kind: 'generate', request, cfg, now });
  const headers = { 'x-ai-job-token': created.token };
  return { ...created, now, run: () => worker({ httpMethod: 'POST', headers, body: JSON.stringify({ jobId: created.job.id }) }) };
}

test('a job refused before the model was called gives its units back', async () => {
  const j = await reservedJob({ text: 'x'.repeat(200_000) });           // far beyond what one model call may carry
  assert.equal(await usedNow(j.now), 2);
  await j.run();
  const rec = JSON.parse(await aiStore().get(K.job(j.job.id)));
  assert.equal(rec.status, 'error');
  assert.equal(rec.error.code, 'AI_BAD_REQUEST');
  assert.equal(mock.requests.length, 0, 'the provider was never called');
  assert.equal(await usedNow(j.now), 0, 'so nothing was spent');
});

test('a job that did reach the model keeps its units spent, whether it succeeded or not', async () => {
  const ok = await reservedJob({}, 1);
  await ok.run();
  assert.equal(JSON.parse(await aiStore().get(K.job(ok.job.id))).status, 'done');
  assert.equal(await usedNow(ok.now), 1);

  mock.close && await mock.close();
  mock = await startMockProvider(() => ({ status: 500, body: { error: { message: 'down' } } }));
  setEnv({ AI_BASE_URL: mock.url });
  const bad = await reservedJob({}, 1);
  await bad.run();
  assert.ok(mock.requests.length >= 1, 'the provider was called');
  assert.equal(JSON.parse(await aiStore().get(K.job(bad.job.id))).status, 'error');
  assert.equal(await usedNow(bad.now), 2, 'a failed call may still have cost something, so it stays counted');
});

/* ------------------------------------------------------------- how the store is opened */

test('the AI store is opened by name only, because strong consistency is not available to Lambda-style functions', async () => {
  aiStore();
  // `consistency: 'strong'` makes every read and write throw BlobsConsistencyError under connectLambda():
  // that SDK call sets no uncached edge URL (see the comment on aiStore()). Do not "fix" this by asking for it.
  assert.equal(opened.at(-1), 'frostline-ai');

  // run the whole path: endpoint, worker, poll, library
  const res = await call(generate, { body: { prompt: 'wolf' } });
  await router.settle();
  await call(library, { body: { action: 'job', id: res.json.jobId } });
  await call(library, { body: { action: 'status' } });
  for (const o of opened) {
    const name = typeof o === 'string' ? o : o.name;
    assert.ok(name === 'frostline-ai' || name === 'frostline', `unexpected store ${name}`);   // _auth.js reads the production password record
    assert.equal(typeof o, 'string', 'opened by name, with no options that could fail on a read');
  }
});

/* ------------------------------------- storage that answers with an older copy (eventual consistency) */

test('a claim whose own write has not reached the reader yet still goes ahead, after looking again', async () => {
  const { job, token, now } = await queued();
  const key = K.job(job.id);
  const unclaimed = await aiStore().get(key);
  __serveStale(key, unclaimed, 1 + 2);                    // the read before the write, then two after it, are all the old copy
  let waits = 0;
  const got = await claimJob(aiStore(), job.id, token, { now, deadlineMs: 60_000, sleep: async () => { waits += 1; } });
  assert.ok(got, 'carried on: nothing says anyone else holds it');
  assert.equal(got.status, 'running');
  assert.equal(waits, 2, 'it looked again twice before the real copy turned up');

  // the old copy never goes away: it waits its few turns, then carries on
  const second = await queued();
  __serveStale(K.job(second.job.id), await aiStore().get(K.job(second.job.id)), 1000);
  waits = 0;
  assert.ok(await claimJob(aiStore(), second.job.id, second.token, { now: second.now, deadlineMs: 60_000, sleep: async () => { waits += 1; } }));
  assert.equal(waits, 3, 'a bounded number of looks');
});

test('seeing another invocation\'s claim marker is the one thing that makes a claim stand down', async () => {
  const { job, token, now } = await queued();
  const key = K.job(job.id);
  const other = { ...JSON.parse(await aiStore().get(key)), status: 'running', tokenHash: null, runId: 'someone-elses-run' };
  __serveStale(key, other, 1000, { after: 1 });          // our first read is the real record, every read after our write shows theirs
  let waits = 0;
  const got = await claimJob(aiStore(), job.id, token, { now, deadlineMs: 60_000, sleep: async () => { waits += 1; } });
  assert.equal(got, null);
  assert.equal(waits, 0, 'no waiting once there is positive evidence');
});

test('the worker writes its own record: a stale copy of the job never turns a claimed job back into an unclaimed one', async () => {
  const j = await reservedJob({}, 1);
  const key = K.job(j.job.id);
  const unclaimed = await aiStore().get(key);
  __serveStale(key, unclaimed, 10_000);                  // every read of the job shows the pre-claim record
  await j.run();
  const rec = JSON.parse(__dump('frostline-ai')[key]);          // what is really stored, not what the stale layer shows
  assert.equal(rec.status, 'done');
  assert.equal(rec.tokenHash, null, 'the single-use token stays used');
  assert.ok(rec.runId, 'and the claim marker is kept');
  assert.equal(rec.results.length, 1);
  assert.equal(rec.results[0].ok, true);
  assert.equal(rec.progress.done, 1);
});

test('a worker that cannot see its job at first keeps looking for a while', async () => {
  const cfg = readConfig(process.env);
  const j = await reservedJob({}, 1);
  const key = K.job(j.job.id);
  const text = await aiStore().get(key);
  await aiStore().delete(key);
  let sleeps = 0;
  const sleep = async (ms) => { sleeps += 1; if (sleeps === 6) await aiStore().set(key, text); assert.equal(ms, 1000); };
  const got = await claimJob(aiStore(), j.job.id, j.token, { now: j.now, deadlineMs: cfg.jobDeadlineMs, retryMissing: 15, retryMs: 1000, sleep });
  assert.ok(got, 'found it on the sixth look');
  assert.equal(sleeps, 6 + 0, 'and did not keep waiting after that');
});

test('the worker itself waits for a job it cannot see yet, instead of giving up on the first look', async () => {
  const j = await reservedJob({}, 1);
  const key = K.job(j.job.id);
  __serveStale(key, null, 3);                              // "not there" for the first three reads
  await j.run();                                           // (real one-second waits between looks)
  assert.equal(JSON.parse(__dump('frostline-ai')[key]).status, 'done');
  assert.equal(mock.requests.length >= 1, true);
});
