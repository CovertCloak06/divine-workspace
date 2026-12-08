// The engine on its own, with a fake provider (no HTTP): time, call and
// concurrency budgets, partial results and fatal-error behaviour.

import test from 'node:test';
import assert from 'node:assert/strict';
import { runJob, modeNotes } from '../../netlify/functions/_ai/engine.js';
import { readConfig } from '../../netlify/functions/_ai/config.js';
import { AiError, CODES } from '../../netlify/functions/_ai/errors.js';
import { normalizeRequest } from '../../ai/schema.js';

const cfg = (extra = {}) => readConfig({ AI_API_KEY: 'k'.repeat(16), AI_MODEL: 'm', AI_CONCURRENCY: '2', ...extra });
const request = (kind, input, c = cfg()) => normalizeRequest(kind, input, c.limits).value;
const reply = (art) => ({
  text: JSON.stringify({ assistant_message: 'ok', title: 'T', art }),
  finishReason: 'stop', model: 'm', usage: { promptTokens: 5, completionTokens: 7 }, attempts: 1,
});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const WIDE = '='.repeat(40) + '\nxx';

test('concurrency is bounded by AI_CONCURRENCY', async () => {
  let inFlight = 0;
  let peak = 0;
  const provider = { chat: async () => { inFlight++; peak = Math.max(peak, inFlight); await sleep(15); inFlight--; return reply('ab\ncd'); } };
  const c = cfg({ AI_CONCURRENCY: '2' });
  const out = await runJob({ request: request('generate', { prompt: 'x', variations: 5 }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.equal(out.ok, true);
  assert.equal(out.results.length, 5);
  assert.equal(peak, 2);
});

test('the number of model calls per job is bounded even when every repair is useless', async () => {
  let calls = 0;
  const provider = { chat: async () => { calls++; return reply(WIDE); } };   // never gets better
  const c = cfg({ AI_MAX_CORRECTIONS: '4', AI_MAX_FORMAT_RETRIES: '1' });
  const out = await runJob({ request: request('generate', { prompt: 'x' }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.equal(out.ok, true, 'the draft is still returned');
  assert.equal(out.results[0].report.wos.level, 'fail', 'and honestly marked');
  assert.ok(calls <= 1 + 2, `a useless repair is retried at most once (saw ${calls} calls)`);
  assert.equal(out.usage.calls, calls);
});

test('AI_MAX_CORRECTIONS=0 turns repair rounds off', async () => {
  let calls = 0;
  const provider = { chat: async () => { calls++; return reply(WIDE); } };
  const c = cfg({ AI_MAX_CORRECTIONS: '0' });
  await runJob({ request: request('generate', { prompt: 'x' }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.equal(calls, 1);
});

test('a job already past its deadline never calls the model', async () => {
  let calls = 0;
  const provider = { chat: async () => { calls++; return reply('ab'); } };
  const c = cfg();
  const out = await runJob({ request: request('generate', { prompt: 'x', variations: 2 }, c), provider, cfg: c, deadlineAt: Date.now() - 1 });
  assert.equal(calls, 0);
  assert.equal(out.ok, false);
  assert.equal(out.error.code, CODES.TIMEOUT);
});

test('running out of time mid-job keeps the variations that finished', async () => {
  let n = 0;
  const provider = {
    chat: async (_m, opts) => {
      n++;
      if (n === 1) return reply('ab\ncd');
      await new Promise((resolve, reject) => {                        // the 2nd call hangs until the job deadline aborts it
        opts.signal.addEventListener('abort', () => reject(new AiError(CODES.TIMEOUT, 'The job ran out of time before the AI provider answered.')));
      });
    },
  };
  const c = cfg({ AI_CONCURRENCY: '1' });
  const out = await runJob({
    request: request('generate', { prompt: 'x', variations: 3 }, c), provider, cfg: c,
    deadlineAt: Date.now() + 250, minCallMs: 20, repairMarginMs: 0,
  });
  assert.equal(out.ok, true);
  assert.deepEqual(out.results.map((r) => r.ok), [true, false, false]);
  assert.equal(out.results[1].error.code, CODES.TIMEOUT);
  assert.equal(out.results[2].error.code, CODES.TIMEOUT);
  assert.equal(n, 2, 'no new call was started once time was short');
});

test('a fatal provider error (bad key) stops further variations from being attempted', async () => {
  let calls = 0;
  const provider = { chat: async () => { calls++; throw new AiError(CODES.AUTH, 'The AI provider rejected the API key (HTTP 401). Check AI_API_KEY.'); } };
  const c = cfg({ AI_CONCURRENCY: '1' });
  const out = await runJob({ request: request('generate', { prompt: 'x', variations: 4 }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.equal(calls, 1);
  assert.equal(out.ok, false);
  assert.equal(out.error.code, CODES.AUTH);
  assert.equal(out.results.length, 4);
  assert.ok(out.results.every((r) => !r.ok && r.error.code === CODES.AUTH));
});

test('a non-fatal error in one variation does not stop the others', async () => {
  let n = 0;
  const provider = { chat: async () => { n++; if (n === 1) throw new AiError(CODES.BLOCKED, 'declined'); return reply('ab\ncd'); } };
  const c = cfg({ AI_CONCURRENCY: '1' });
  const out = await runJob({ request: request('generate', { prompt: 'x', variations: 3 }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.deepEqual(out.results.map((r) => r.ok), [false, true, true]);
  assert.equal(out.ok, true);
});

test('onProgress fires after every variation with the results so far and running usage', async () => {
  const provider = { chat: async () => reply('ab\ncd') };
  const seen = [];
  const c = cfg({ AI_CONCURRENCY: '1' });
  await runJob({
    request: request('generate', { prompt: 'x', variations: 3 }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000,
    onProgress: async (p) => { seen.push([p.done, p.total, p.results.length, p.usage.calls]); },
  });
  assert.deepEqual(seen, [[1, 3, 1, 1], [2, 3, 2, 2], [3, 3, 3, 3]]);
});

test('the user-selected category wins over the model\'s guess; the model\'s is used otherwise', async () => {
  const provider = { chat: async () => ({ ...reply('ab\ncd'), text: JSON.stringify({ title: 'T', art: 'ab\ncd', category: 'scene' }) }) };
  const c = cfg();
  let out = await runJob({ request: request('generate', { prompt: 'x', category: 'animal' }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.equal(out.results[0].category, 'animal');
  out = await runJob({ request: request('generate', { prompt: 'x' }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.equal(out.results[0].category, 'scene');
});

test('refine keeps leading blank rows (deliberate spacing); generate drops them', async () => {
  const provider = { chat: async () => reply('\n\nab\ncd') };
  const c = cfg();
  const g = await runJob({ request: request('generate', { prompt: 'x' }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.equal(g.results[0].art, 'ab\ncd');
  const r = await runJob({ request: request('refine', { instruction: 'x', currentArt: '\n\nab\ncd' }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.equal(r.results[0].art, '\n\nab\ncd');
});

test('modeNotes: advisory only, and silent when the mode is satisfied', () => {
  assert.deepEqual(modeNotes('abc\n def', 'ascii'), []);
  assert.match(modeNotes('ab\u{2588}\u{2588}', 'ascii')[0], /2 characters are not plain ASCII/);
  assert.match(modeNotes('abcd', 'braille')[0], /Less than half/);
  assert.deepEqual(modeNotes('\u{28FF}\u{28FF}a', 'braille'), []);
  assert.deepEqual(modeNotes('   ', 'ascii'), []);
  assert.deepEqual(modeNotes('anything', 'mixed'), []);
});
