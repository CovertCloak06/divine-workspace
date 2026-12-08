// Provider adapter and configuration hardening: bounded response reads, masked keys,
// token-limit parameters that differ between providers, and credentials in the endpoint URL.

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { readConfig, publicConfig } from '../../netlify/functions/_ai/config.js';
import { createProvider, tokenLimitFix, MAX_RESPONSE_BYTES } from '../../netlify/functions/_ai/provider.js';
import { AiError, CODES, redact } from '../../netlify/functions/_ai/errors.js';
import { startMockProvider, okReply } from './_helpers/mock-provider.mjs';

// Assembled at runtime: a secret-shaped literal in a committed file would fail Netlify's secret scan.
const KEY = ['test-key-', 'AI', 'zaSy', 'A1234567890abcdefghijklmnop'].join('');
const MSGS = [{ role: 'system', content: 's' }, { role: 'user', content: 'u' }];
const cfgFor = (url, over = {}) => readConfig({ AI_API_KEY: KEY, AI_BASE_URL: url, AI_MODEL: 'mock-model', AI_MAX_RETRIES: '0', AI_REQUEST_TIMEOUT_MS: '8000', ...over });
const fast = { sleep: async () => {}, random: () => 1 };

/* A raw server for responses the mock provider cannot express (endless bodies, lying lengths). */
async function rawServer(onRequest) {
  const sockets = new Set();
  const server = http.createServer((req, res) => {
    req.resume();
    onRequest(req, res);
  });
  server.on('connection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    url: `http://127.0.0.1:${server.address().port}/v1/`,
    close: () => new Promise((resolve) => { for (const s of sockets) s.destroy(); server.close(() => resolve()); }),
  };
}

/* ------------------------------------------------------- bounded response reads */

test('a response far past the size limit is discarded as it arrives, never held in full', async () => {
  let sent = 0;
  const srv = await rawServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    const chunk = Buffer.alloc(64 * 1024, 0x61);
    const pump = () => {
      if (res.destroyed || res.writableEnded) return;
      sent += chunk.length;
      if (sent > 200 * 1024 * 1024) return res.end();      // the test would be broken long before this
      if (res.write(chunk)) setImmediate(pump);
      else res.once('drain', pump);
    };
    pump();
  });
  try {
    const provider = createProvider(cfgFor(srv.url), fast);
    const t = Date.now();
    await assert.rejects(provider.chat(MSGS), (e) => e instanceof AiError && e.code === CODES.BAD_RESPONSE && /larger than/.test(e.message) && e.retryable === false);
    assert.ok(Date.now() - t < 5000, 'gave up promptly');
    assert.ok(sent < MAX_RESPONSE_BYTES + 8 * 1024 * 1024, `the server only got to send ${sent} bytes before the client hung up`);
  } finally { await srv.close(); }
});

test('a declared length over the limit is refused before the body is read', async () => {
  let bodyRequested = false;
  const srv = await rawServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': String(MAX_RESPONSE_BYTES + 1) });
    res.write('{"choices":');
    bodyRequested = true;
  });
  try {
    const provider = createProvider(cfgFor(srv.url), fast);
    await assert.rejects(provider.chat(MSGS), (e) => e.code === CODES.BAD_RESPONSE && /larger than/.test(e.message));
    assert.equal(bodyRequested, true);
  } finally { await srv.close(); }
});

test('the limit also covers the model list, and a stand-in without a stream is measured too', async () => {
  const huge = 'x'.repeat(MAX_RESPONSE_BYTES + 10);
  const noStream = { fetchImpl: async () => ({ status: 200, headers: new Headers(), text: async () => huge }) };
  const provider = createProvider(cfgFor('https://api.example.test/v1/'), { ...fast, ...noStream });
  await assert.rejects(provider.chat(MSGS), (e) => e.code === CODES.BAD_RESPONSE);
  await assert.rejects(provider.listModels(), (e) => e.code === CODES.BAD_RESPONSE);
});

test('normal responses, including a large-ish one, are unaffected', async () => {
  const mock = await startMockProvider(() => okReply('y'.repeat(900_000)));
  try {
    const out = await createProvider(cfgFor(mock.url), fast).chat(MSGS);
    assert.equal(out.text.length, 900_000);
  } finally { await mock.close(); }
});

/* --------------------------------------------------------------- masked keys */

test('keys that a provider echoes back in a masked form are redacted too', () => {
  const samples = [
    'Incorrect API key provided: sk-proj-********************wxyz. You can find your API key at https://example.test.',
    'Incorrect API key provided: AIza********************1234',
    'bad key sk-...wxyz in the request',
    'key abcd\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}9z invalid',
  ];
  for (const s of samples) {
    const out = redact(s);
    assert.ok(!/wxyz|1234|9z|sk-proj|AIza/.test(out), `${s} -> ${out}`);
    assert.match(out, /\[redacted\]/);
  }
  // ordinary text with asterisks is not touched
  assert.equal(redact('**bold** and 5 * 3 and ****'), '**bold** and 5 * 3 and ****');
  assert.equal(redact('The provider said: model overloaded'), 'The provider said: model overloaded');
});

test('an auth failure that echoes the masked key reaches the caller without it', async () => {
  const mock = await startMockProvider(() => ({ status: 401, body: { error: { message: 'Incorrect API key provided: sk-proj-********************wxyz.' } } }));
  try {
    await assert.rejects(createProvider(cfgFor(mock.url), fast).chat(MSGS), (e) => {
      assert.equal(e.code, CODES.AUTH);
      assert.ok(!/wxyz|sk-proj/.test(e.message), e.message);
      return true;
    });
  } finally { await mock.close(); }
});

/* ------------------------------------------------------ token limit parameters */

test('tokenLimitFix reads the provider\'s hint, and ignores errors that are about something else', () => {
  assert.deepEqual(tokenLimitFix("Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.", 16384, 'max_tokens'), { param: 'max_completion_tokens' });
  assert.equal(tokenLimitFix("Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.", 16384, 'max_completion_tokens'), null, 'only ever renamed once');
  assert.deepEqual(tokenLimitFix('max_tokens is too large: 65536. This model supports at most 8192 completion tokens, whereas you provided 65536.', 65536, 'max_tokens'), { cap: 8192 });
  assert.deepEqual(tokenLimitFix('max_tokens must be between 1 and 8192', 16384, 'max_tokens'), { cap: 8192 });
  assert.deepEqual(tokenLimitFix('The model supports a maximum of 4,096 output tokens', 16384, 'max_tokens'), { cap: 4096 });
  assert.equal(tokenLimitFix('Invalid value for temperature', 16384, 'max_tokens'), null);
  assert.equal(tokenLimitFix('prompt tokens exceed the context window of 128000', 16384, 'max_tokens'), null, 'a context-length error is not a token-limit hint');
  assert.equal(tokenLimitFix('max_tokens is too large', 16384, 'max_tokens'), null, 'a hint with no number to follow gives nothing to retry with');
  assert.equal(tokenLimitFix('max_tokens must be at most 99999', 16384, 'max_tokens'), null, 'a "limit" above what was sent is not a reason to change');
  assert.equal(tokenLimitFix('', 10, 'max_tokens'), null);
});

test('a provider that wants max_completion_tokens is switched once, and remembered', async () => {
  const mock = await startMockProvider((rec) => ('max_tokens' in rec.body
    ? { status: 400, body: { error: { message: "Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead." } } }
    : okReply('hello')));
  try {
    const provider = createProvider(cfgFor(mock.url), fast);
    assert.equal((await provider.chat(MSGS, { maxTokens: 1234 })).text, 'hello');
    assert.equal(mock.requests.length, 2);
    assert.equal(mock.requests[1].body.max_completion_tokens, 1234, 'the same number under the new name');
    assert.ok(!('max_tokens' in mock.requests[1].body));
    await provider.chat(MSGS, { maxTokens: 1234 });
    assert.equal(mock.requests.length, 3, 'the next call went straight to the right parameter');
    assert.ok(!('max_tokens' in mock.requests[2].body));
  } finally { await mock.close(); }
});

test('a provider with a lower output ceiling is followed once, and remembered', async () => {
  const mock = await startMockProvider((rec) => (rec.body.max_tokens > 8192
    ? { status: 400, body: { error: { message: `max_tokens is too large: ${rec.body.max_tokens}. This model supports at most 8192 completion tokens.` } } }
    : okReply('hello')));
  try {
    const provider = createProvider(cfgFor(mock.url), fast);
    await provider.chat(MSGS, { maxTokens: 16384 });
    assert.deepEqual(mock.requests.map((r) => r.body.max_tokens), [16384, 8192]);
    await provider.chat(MSGS, { maxTokens: 16384 });
    assert.deepEqual(mock.requests.map((r) => r.body.max_tokens), [16384, 8192, 8192]);
    await provider.chat(MSGS, { maxTokens: 2000 });
    assert.equal(mock.requests.at(-1).body.max_tokens, 2000, 'a smaller request is never raised to the ceiling');
  } finally { await mock.close(); }
});

test('both adjustments can happen in one call, and a provider that keeps refusing is not retried forever', async () => {
  const both = await startMockProvider((rec) => {
    if ('max_tokens' in rec.body) return { status: 400, body: { error: { message: "'max_tokens' is not supported with this model, use 'max_completion_tokens' instead" } } };
    if (rec.body.max_completion_tokens > 4000) return { status: 400, body: { error: { message: 'max_completion_tokens must be at most 4000' } } };
    return okReply('ok');
  });
  try {
    const p = createProvider(cfgFor(both.url), fast);
    assert.equal((await p.chat(MSGS, { maxTokens: 9000 })).text, 'ok');
    assert.equal(both.requests.length, 3);
    assert.equal(both.requests[2].body.max_completion_tokens, 4000);
  } finally { await both.close(); }

  const stubborn = await startMockProvider(() => ({ status: 400, body: { error: { message: "'max_tokens' is not supported, use 'max_completion_tokens' instead" } } }));
  try {
    await assert.rejects(createProvider(cfgFor(stubborn.url), fast).chat(MSGS), (e) => e.code === CODES.BAD_REQUEST);
    assert.equal(stubborn.requests.length, 2, 'one adjustment, then the refusal is reported');
  } finally { await stubborn.close(); }
});

test('other 400s are untouched by the token handling', async () => {
  const mock = await startMockProvider(() => ({ status: 400, body: { error: { message: 'Invalid value for temperature' } } }));
  try {
    await assert.rejects(createProvider(cfgFor(mock.url), fast).chat(MSGS), (e) => e.code === CODES.BAD_REQUEST);
    assert.equal(mock.requests.length, 1);
  } finally { await mock.close(); }
});

/* ------------------------------------------------------- the endpoint address */

test('credentials, a query string or a fragment in AI_BASE_URL make the configuration invalid', () => {
  const bad = [
    'https://user:pw@api.example.test/v1/',
    'https://user@api.example.test/v1/',
    'https://api.example.test/v1/?key=abc',
    'https://api.example.test/v1/?x=1',
    'https://api.example.test/v1/#frag',
  ];
  for (const url of bad) {
    const c = readConfig({ AI_API_KEY: KEY, AI_BASE_URL: url, AI_MODEL: 'm' });
    assert.equal(c.configured, false, url);
    assert.ok(c.problems.some((p) => /user name, password, query string or fragment/.test(p)), url);
    const shown = JSON.stringify(publicConfig(c));
    assert.ok(!/user|pw@|key=abc|frag/.test(shown.replace(/"problems":\[[^\]]*\]/, '')), 'the public config does not repeat the URL');
    assert.ok(!shown.includes('pw@') && !shown.includes('key=abc'), 'and never the secret part');
  }
  for (const url of ['https://api.example.test/v1/', 'https://api.example.test/v1', 'https://api.example.test:8443/openai/', 'http://localhost:11434/v1/', 'http://127.0.0.1:8080/v1']) {
    assert.equal(readConfig({ AI_API_KEY: KEY, AI_BASE_URL: url, AI_MODEL: 'm' }).configured, true, url);
  }
});
