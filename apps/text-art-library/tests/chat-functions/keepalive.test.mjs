// The daily keep-alive job (netlify/functions/chat-keepalive.js).
//   node --test tests/chat-functions/*.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { ping, handler, SUPABASE_URL, SUPABASE_KEY } from '../../netlify/functions/chat-keepalive.js';

test('it calls the public keepalive() function with the publishable key only', async () => {
  const calls = [];
  const r = await ping(async (url, init) => {
    calls.push({ url, init });
    return new Response(JSON.stringify('ok'), { status: 200, headers: { 'Content-Type': 'application/json' } });
  });
  assert.deepEqual(r, { ok: true, status: 200 });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, `${SUPABASE_URL}/rest/v1/rpc/keepalive`);
  assert.equal(calls[0].init.method, 'POST');
  assert.equal(calls[0].init.headers.apikey, SUPABASE_KEY);
  assert.equal(calls[0].init.headers.Authorization, undefined, 'a publishable key never goes on Authorization');
  assert.match(SUPABASE_KEY, /^sb_publishable_/, 'never a secret key');
});

test('a wrong answer is reported as not ok', async () => {
  const r = await ping(async () => new Response('{"message":"nope"}', { status: 401 }));
  assert.deepEqual(r, { ok: false, status: 401 });
});

test('it uses the same project as the chat, and is scheduled daily', () => {
  const api = fs.readFileSync(new URL('../../chat/chat-api.js', import.meta.url), 'utf8');
  assert.ok(api.includes(`'${SUPABASE_URL}'`) && api.includes(`'${SUPABASE_KEY}'`), 'URL and key match chat/chat-api.js');
  const toml = fs.readFileSync(new URL('../../netlify.toml', import.meta.url), 'utf8');
  assert.match(toml, /\[functions\."chat-keepalive"\]\s+schedule = "@daily"/);
});

test('the handler never throws', async () => {
  const real = globalThis.fetch;
  globalThis.fetch = async () => { throw new Error('offline'); };
  try {
    const out = await handler();
    assert.equal(out.statusCode, 502);
  } finally { globalThis.fetch = real; }
});
