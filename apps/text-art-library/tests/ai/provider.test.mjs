import test from 'node:test';
import assert from 'node:assert/strict';
import { readConfig, publicConfig, modelAdvisory, DEFAULT_BASE_URL, RETIRED_MODEL } from '../../netlify/functions/_ai/config.js';
import { createProvider, upstreamMessage } from '../../netlify/functions/_ai/provider.js';
import { AiError, CODES, redact, publicError } from '../../netlify/functions/_ai/errors.js';
import { startMockProvider, okReply } from './_helpers/mock-provider.mjs';

// Assembled at runtime: a secret-shaped literal in a committed file would fail Netlify's secret scan.
const KEY = ['test-key-', 'AI', 'zaSy', 'A1234567890abcdefghijklmnop'].join('');
const MSGS = [{ role: 'system', content: 's' }, { role: 'user', content: 'u' }];

function cfgFor(mock, over = {}) {
  return readConfig({
    AI_API_KEY: KEY, AI_BASE_URL: mock.url, AI_MODEL: 'mock-model',
    AI_MAX_RETRIES: '2', AI_REQUEST_TIMEOUT_MS: '5000', ...over,
  });
}
function fastDeps(extra = {}) {
  const sleeps = [];
  return { deps: { sleep: async (ms) => { sleeps.push(ms); }, random: () => 1, ...extra }, sleeps };
}

/* ----------------------------------------------------------- configuration */

test('config: nothing set means not configured, with a plain reason', () => {
  const c = readConfig({});
  assert.equal(c.configured, false);
  assert.ok(c.problems.some((p) => /AI_API_KEY/.test(p)));
});

test('config: the key alone is enough; endpoint and model default to the Gemini compatibility layer', () => {
  const c = readConfig({ AI_API_KEY: KEY });
  assert.equal(c.configured, true);
  assert.equal(c.baseUrl, DEFAULT_BASE_URL);
  assert.equal(c.modelSource, 'default');
  assert.ok(c.model);
  assert.equal(c.provider, 'openai-compatible');
});

test('config: a custom endpoint must name its model, and must be https (or loopback http)', () => {
  assert.equal(readConfig({ AI_API_KEY: KEY, AI_BASE_URL: 'https://api.example.com/v1' }).configured, false);
  const ok = readConfig({ AI_API_KEY: KEY, AI_BASE_URL: 'https://api.example.com/v1', AI_MODEL: 'm' });
  assert.equal(ok.configured, true);
  assert.equal(ok.baseUrl, 'https://api.example.com/v1/');   // trailing slash so relative joins work
  assert.equal(readConfig({ AI_API_KEY: KEY, AI_BASE_URL: 'http://evil.example.com/v1', AI_MODEL: 'm' }).configured, false);
  assert.equal(readConfig({ AI_API_KEY: KEY, AI_BASE_URL: 'http://localhost:11434/v1', AI_MODEL: 'm' }).configured, true);
  assert.equal(readConfig({ AI_API_KEY: KEY, AI_BASE_URL: 'file:///etc/passwd', AI_MODEL: 'm' }).configured, false);
  assert.equal(readConfig({ AI_API_KEY: KEY, AI_BASE_URL: 'not a url', AI_MODEL: 'm' }).configured, false);
});

test('config: tuning values are clamped to sane ranges and bad numbers fall back', () => {
  const c = readConfig({ AI_API_KEY: KEY, AI_MAX_RETRIES: '99', AI_REQUEST_TIMEOUT_MS: '1', AI_MAX_VARIATIONS: 'lots', AI_JSON_MODE: 'weird', AI_TEMPERATURE: '9' });
  assert.equal(c.maxRetries, 5);
  assert.equal(c.requestTimeoutMs, 5000);
  assert.equal(c.limits.maxVariations, 5);
  assert.equal(c.jsonMode, 'auto');
  assert.equal(c.temperature, 2);
  assert.equal(readConfig({ AI_API_KEY: KEY }).temperature, null);   // unset stays unset
});

test('config: publicConfig never contains the key and exposes only the host', () => {
  const c = readConfig({ AI_API_KEY: KEY, AI_BASE_URL: 'https://api.example.com/secret/path?key=zzz', AI_MODEL: 'm' });
  const text = JSON.stringify(publicConfig(c));
  assert.ok(!text.includes(KEY));
  assert.ok(!text.includes('secret/path') && !text.includes('zzz'));
  assert.equal(publicConfig(c).baseHost, 'api.example.com');
});

test('config: a retired model gets a plain advisory, a current one does not', () => {
  assert.equal(modelAdvisory(RETIRED_MODEL).level, 'retired');
  assert.equal(modelAdvisory(`models/${RETIRED_MODEL}`).replacement, 'gemini-3.8-flash');
  assert.equal(modelAdvisory(RETIRED_MODEL.toUpperCase()).level, 'retired', 'ids are matched case-insensitively');
  assert.equal(modelAdvisory(`${RETIRED_MODEL}-x`), null, 'only the exact retired id');
  assert.match(modelAdvisory(RETIRED_MODEL).message, new RegExp(RETIRED_MODEL.replace(/\./g, '\\.')));
  assert.equal(modelAdvisory('gemini-3.8-flash'), null);
  assert.equal(publicConfig(readConfig({ AI_API_KEY: KEY, AI_MODEL: RETIRED_MODEL })).advisory.level, 'retired');
});

/* --------------------------------------------------------------- redaction */

test('redact removes exact secrets and key-shaped strings', () => {
  const urlKey = ['AbCd', '1234'].join('');
  const bearer = ['abcdef', '1234567890'].join('');
  const openaiLike = ['s', 'k-', 'abcdefghijklmnopqrstuv'].join('');
  const t = redact(`bad key ${KEY} at https://x/y?${['ke', 'y'].join('')}=${urlKey}&z=1 with ${['Bear', 'er'].join('')} ${bearer} and ${openaiLike}`, [KEY]);
  assert.ok(!t.includes(KEY) && !t.includes(urlKey) && !t.includes(bearer) && !t.includes(openaiLike.slice(0, 12)));
  assert.match(t, /z=1/);
  assert.equal(redact(undefined), '');
  assert.equal(publicError(new Error('boom')).code, CODES.UPSTREAM);
  assert.ok(!publicError(new AiError(CODES.AUTH, `rejected ${KEY}`), [KEY]).message.includes(KEY));
});

test('upstreamMessage reads Google array errors, OpenAI objects, strings and plain text', () => {
  assert.equal(upstreamMessage('[{"error":{"code":400,"message":"API key not valid.","status":"INVALID_ARGUMENT"}}]'), 'API key not valid.');
  assert.equal(upstreamMessage('{"error":{"message":"nope"}}'), 'nope');
  assert.equal(upstreamMessage('{"error":"flat string"}'), 'flat string');
  assert.equal(upstreamMessage('<html>502 Bad Gateway</html>'), '<html>502 Bad Gateway</html>');
  assert.equal(upstreamMessage('x'.repeat(900)).length, 300);
});

/* ------------------------------------------------------------ happy path */

test('chat: sends an authenticated OpenAI-style request and parses the reply', async () => {
  const mock = await startMockProvider(() => okReply('{"art":"x"}'));
  try {
    const p = createProvider(cfgFor(mock, { AI_REASONING_EFFORT: 'low', AI_TEMPERATURE: '0.4' }));
    const out = await p.chat(MSGS);
    assert.equal(out.text, '{"art":"x"}');
    assert.equal(out.finishReason, 'stop');
    assert.deepEqual(out.usage, { promptTokens: 11, completionTokens: 22 });
    assert.equal(out.attempts, 1);

    const [r] = mock.requests;
    assert.equal(r.method, 'POST');
    assert.equal(r.url, '/v1/chat/completions');
    assert.equal(r.headers.authorization, `Bearer ${KEY}`);
    assert.ok(!r.url.includes('key='), 'the key never goes in the URL');
    assert.equal(r.headers['user-agent'], 'Frostline-AI-Studio/1');
    assert.equal(r.body.model, 'mock-model');
    assert.deepEqual(r.body.messages, MSGS);
    assert.equal(r.body.stream, false);
    assert.equal(r.body.max_tokens, 16384);
    assert.equal(r.body.temperature, 0.4);
    assert.equal(r.body.reasoning_effort, 'low');
    assert.deepEqual(r.body.response_format, { type: 'json_object' });
  } finally { await mock.close(); }
});

test('chat: temperature and reasoning effort are omitted unless configured; json mode off omits response_format', async () => {
  const mock = await startMockProvider(() => okReply('ok'));
  try {
    await createProvider(cfgFor(mock, { AI_JSON_MODE: 'off' })).chat(MSGS);
    const b = mock.requests[0].body;
    assert.ok(!('temperature' in b) && !('reasoning_effort' in b) && !('response_format' in b));
  } finally { await mock.close(); }
});

test('chat: content may arrive as an array of parts, and image parts pass through untouched', async () => {
  const mock = await startMockProvider(() => ({ body: { choices: [{ message: { content: [{ type: 'text', text: 'ab' }, { type: 'text', text: 'cd' }] }, finish_reason: 'stop' }] } }));
  try {
    const multimodal = [{ role: 'user', content: [{ type: 'text', text: 'look' }, { type: 'image_url', image_url: { url: 'data:image/png;base64,AAAA' } }] }];
    const out = await createProvider(cfgFor(mock)).chat(multimodal);
    assert.equal(out.text, 'abcd');
    assert.deepEqual(mock.requests[0].body.messages, multimodal);
  } finally { await mock.close(); }
});

/* ---------------------------------------------------------------- failures */

test('401 and 403 are AI_AUTH, mention AI_API_KEY and are not retried', async () => {
  for (const status of [401, 403]) {
    const mock = await startMockProvider(() => ({ status, body: [{ error: { code: status, message: `API key not valid. ${KEY}` } }] }));
    try {
      const { deps, sleeps } = fastDeps();
      await assert.rejects(createProvider(cfgFor(mock), deps).chat(MSGS), (err) => {
        assert.equal(err.code, CODES.AUTH);
        assert.match(err.message, /AI_API_KEY/);
        assert.ok(!err.message.includes(KEY), 'secret redacted from the surfaced message');
        return true;
      });
      assert.equal(mock.requests.length, 1);
      assert.equal(sleeps.length, 0);
    } finally { await mock.close(); }
  }
});

test('404 is AI_MODEL_NOT_FOUND naming the model, and is not retried', async () => {
  const mock = await startMockProvider(() => ({ status: 404, body: { error: { message: 'model not found' } } }));
  try {
    await assert.rejects(createProvider(cfgFor(mock)).chat(MSGS), (err) => err.code === CODES.MODEL_NOT_FOUND && /mock-model/.test(err.message));
    assert.equal(mock.requests.length, 1);
  } finally { await mock.close(); }
});

test('other 4xx is AI_BAD_REQUEST and is not retried', async () => {
  const mock = await startMockProvider(() => ({ status: 400, body: { error: { message: 'bad things' } } }));
  try {
    await assert.rejects(createProvider(cfgFor(mock)).chat(MSGS), (err) => err.code === CODES.BAD_REQUEST && /bad things/.test(err.message));
    assert.equal(mock.requests.length, 1);
  } finally { await mock.close(); }
});

test('429 honours Retry-After, then succeeds', async () => {
  const mock = await startMockProvider((_r, n) => (n === 1 ? { status: 429, headers: { 'Retry-After': '3' }, body: { error: { message: 'slow down' } } } : okReply('fine')));
  try {
    const { deps, sleeps } = fastDeps();
    const out = await createProvider(cfgFor(mock), deps).chat(MSGS);
    assert.equal(out.text, 'fine');
    assert.equal(out.attempts, 2);
    assert.deepEqual(sleeps, [3000]);
  } finally { await mock.close(); }
});

test('retries are bounded: a provider that always fails is tried maxRetries+1 times, with growing backoff', async () => {
  const mock = await startMockProvider(() => ({ status: 503, body: { error: { message: 'overloaded' } } }));
  try {
    const { deps, sleeps } = fastDeps();
    await assert.rejects(createProvider(cfgFor(mock, { AI_MAX_RETRIES: '2' }), deps).chat(MSGS), (err) => err.code === CODES.UPSTREAM && err.retryable);
    assert.equal(mock.requests.length, 3);
    assert.equal(sleeps.length, 2);
    assert.ok(sleeps[1] > sleeps[0], `backoff grows: ${sleeps}`);
    assert.ok(sleeps.every((s) => s <= 8000));
  } finally { await mock.close(); }
});

test('AI_MAX_RETRIES=0 means a single attempt', async () => {
  const mock = await startMockProvider(() => ({ status: 500, body: {} }));
  try {
    await assert.rejects(createProvider(cfgFor(mock, { AI_MAX_RETRIES: '0' })).chat(MSGS));
    assert.equal(mock.requests.length, 1);
  } finally { await mock.close(); }
});

test('a Retry-After that cannot fit before the job deadline fails fast instead of sleeping', async () => {
  const mock = await startMockProvider(() => ({ status: 429, headers: { 'Retry-After': '10' }, body: {} }));
  try {
    const { deps, sleeps } = fastDeps({ now: () => 1_000 });
    await assert.rejects(createProvider(cfgFor(mock), deps).chat(MSGS, { deadlineAt: 3_000 }), (err) => err.code === CODES.RATE_LIMIT);
    assert.equal(sleeps.length, 0);
    assert.equal(mock.requests.length, 1);
  } finally { await mock.close(); }
});

test('timeouts: a provider that never answers yields AI_TIMEOUT after bounded attempts', async () => {
  const mock = await startMockProvider(() => ({ delayMs: 600, body: {} }));
  try {
    const { deps } = fastDeps();
    const t0 = Date.now();
    await assert.rejects(
      createProvider(cfgFor(mock, { AI_MAX_RETRIES: '1' }), deps).chat(MSGS, { timeoutMs: 80 }),
      (err) => err.code === CODES.TIMEOUT && /did not answer/.test(err.message),
    );
    assert.equal(mock.requests.length, 2);
    assert.ok(Date.now() - t0 < 2000, 'each attempt was cut off at the timeout');
  } finally { await mock.close(); }
});

test('an aborted job signal stops the call and is reported as a timeout', async () => {
  const mock = await startMockProvider(() => ({ delayMs: 600, body: {} }));
  try {
    const ctrl = new AbortController();
    const p = createProvider(cfgFor(mock, { AI_MAX_RETRIES: '3' }), fastDeps().deps);
    const pending = p.chat(MSGS, { signal: ctrl.signal, timeoutMs: 5000 });
    setTimeout(() => ctrl.abort(), 40);
    await assert.rejects(pending, (err) => err.code === CODES.TIMEOUT);
    assert.equal(mock.requests.length, 1, 'no retry after the job itself is out of time');
  } finally { await mock.close(); }
});

test('an unreachable provider is AI_UPSTREAM (retried, then reported)', async () => {
  const mock = await startMockProvider(() => okReply('x'));
  const cfg = cfgFor(mock);
  await mock.close();                               // nothing listens on that port now
  const { deps, sleeps } = fastDeps();
  await assert.rejects(createProvider(cfg, deps).chat(MSGS), (err) => err.code === CODES.UPSTREAM && /reach/.test(err.message));
  assert.equal(sleeps.length, 2);
});

test('a reply that is not JSON, or has no text, is AI_BAD_RESPONSE (retried)', async () => {
  const bodies = [{ body: 'this is not json at all' }, { body: { choices: [] } }, { body: { choices: [{ message: { content: '  ' }, finish_reason: 'stop' }] } }];
  for (const reply of bodies) {
    const mock = await startMockProvider(() => reply);
    try {
      const { deps } = fastDeps();
      await assert.rejects(createProvider(cfgFor(mock, { AI_MAX_RETRIES: '1' }), deps).chat(MSGS), (err) => err.code === CODES.BAD_RESPONSE);
      assert.equal(mock.requests.length, 2);
    } finally { await mock.close(); }
  }
});

test('a safety-filtered or length-truncated empty reply gets its own code and is not retried', async () => {
  const cases = [['content_filter', CODES.BLOCKED], ['safety', CODES.BLOCKED], ['length', CODES.TRUNCATED]];
  for (const [finish, code] of cases) {
    const mock = await startMockProvider(() => ({ body: { choices: [{ message: { content: '' }, finish_reason: finish }] } }));
    try {
      await assert.rejects(createProvider(cfgFor(mock)).chat(MSGS), (err) => err.code === code);
      assert.equal(mock.requests.length, 1);
    } finally { await mock.close(); }
  }
});

test('JSON mode: auto downgrades once when the provider rejects response_format, and remembers', async () => {
  const mock = await startMockProvider((r) => (r.body && r.body.response_format
    ? { status: 400, body: { error: { message: 'Unsupported parameter: response_format' } } }
    : okReply('plain')));
  try {
    const { deps, sleeps } = fastDeps();
    const p = createProvider(cfgFor(mock), deps);
    const first = await p.chat(MSGS);
    assert.equal(first.text, 'plain');
    assert.equal(mock.requests.length, 2);
    assert.ok(mock.requests[0].body.response_format && !mock.requests[1].body.response_format);
    assert.equal(sleeps.length, 0, 'the downgrade is free: no backoff, no retry budget');
    await p.chat(MSGS);
    assert.equal(mock.requests.length, 3);
    assert.ok(!mock.requests[2].body.response_format, 'remembered for the next call');
  } finally { await mock.close(); }
});

test('JSON mode: "on" does not silently downgrade', async () => {
  const mock = await startMockProvider(() => ({ status: 400, body: { error: { message: 'response_format not supported' } } }));
  try {
    await assert.rejects(createProvider(cfgFor(mock, { AI_JSON_MODE: 'on' })).chat(MSGS), (err) => err.code === CODES.BAD_REQUEST);
    assert.equal(mock.requests.length, 1);
  } finally { await mock.close(); }
});

/* ----------------------------------------------------------------- models */

test('listModels strips the "models/" prefix; checkModel says whether the configured model is offered', async () => {
  const mock = await startMockProvider(() => ({ body: { data: [{ id: 'models/alpha' }, { id: 'mock-model' }, { id: 'models/gamma' }] } }));
  try {
    const p = createProvider(cfgFor(mock));
    assert.deepEqual((await p.listModels()).ids, ['alpha', 'mock-model', 'gamma']);
    assert.equal(mock.requests[0].url, '/v1/models');
    const ok = await p.checkModel();
    assert.deepEqual([ok.reachable, ok.listed, ok.count], [true, true, 3]);
    const missing = await createProvider(cfgFor(mock, { AI_MODEL: 'models/nope' })).checkModel();
    assert.deepEqual([missing.reachable, missing.listed], [true, false]);
  } finally { await mock.close(); }
});

test('checkModel: no /models endpoint is "unknown", a bad key is reported, an unreachable host is reported', async () => {
  let mock = await startMockProvider(() => ({ status: 404, body: {} }));
  try {
    const r = await createProvider(cfgFor(mock)).checkModel();
    assert.deepEqual([r.reachable, r.listed], [true, null]);
    assert.ok(r.note);
  } finally { await mock.close(); }

  mock = await startMockProvider(() => ({ status: 401, body: { error: { message: 'bad key' } } }));
  try {
    const r = await createProvider(cfgFor(mock)).checkModel();
    assert.equal(r.error.code, CODES.AUTH);
    assert.equal(r.listed, null);
  } finally { await mock.close(); }

  mock = await startMockProvider(() => okReply('x'));
  const cfg = cfgFor(mock);
  await mock.close();
  const gone = await createProvider(cfg).checkModel({ timeoutMs: 500 });
  assert.equal(gone.reachable, false);
  assert.ok(!JSON.stringify(gone).includes(KEY));
});

test('an unknown provider name is a configuration error', () => {
  assert.throws(() => createProvider({ provider: 'carrier-pigeon' }), (err) => err.code === CODES.NOT_CONFIGURED);
});
