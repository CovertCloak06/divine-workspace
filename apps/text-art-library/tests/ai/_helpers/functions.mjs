// Helpers for exercising the real Netlify function files in-process.

import { __reset } from './blobs-stand-in.mjs';

/* Fake credentials are ASSEMBLED AT RUNTIME. A secret-shaped literal in a committed
 * file (even an obviously fake one used to test redaction) is exactly what
 * Netlify's smart secret scanner looks for, and it fails the deploy. */
const assemble = (...parts) => parts.join('');
export const PASSWORD = assemble('editor', '-', 'login', '-', 'for', '-', 'tests');
export const KEY = assemble('AI', 'za', 'Sy', 'FAKE', 'PROVIDER', 'CREDENTIAL', '0123456789');

/* A Lambda-style event, authenticated by default. */
export function event({ method = 'POST', body, headers = {}, auth = PASSWORD, host = 'frostline.test' } = {}) {
  return {
    httpMethod: method,
    headers: {
      host,
      'x-forwarded-proto': 'https',
      ...(auth ? { authorization: `Bearer ${auth}` } : {}),
      ...headers,
    },
    body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
  };
}

/* Calls a handler and parses its JSON body. */
export async function call(handler, opts) {
  const res = await handler(event(opts));
  let json = null;
  try { json = res.body ? JSON.parse(res.body) : null; } catch { /* leave null */ }
  return { status: res.statusCode, json, raw: res.body, headers: res.headers };
}

export function setEnv(extra = {}) {
  Object.assign(process.env, { EDITOR_PASSWORD: PASSWORD, AI_API_KEY: KEY, AI_MODEL: 'mock-model', AI_MAX_RETRIES: '0' }, extra);
}

export function clearEnv() {
  for (const k of Object.keys(process.env)) if (k.startsWith('AI_') && k !== 'AI_LOG') delete process.env[k];
  delete process.env.EDITOR_PASSWORD;
}

export function resetAll() {
  __reset();
  clearEnv();
}

/* Replaces global fetch so a POST to the worker URL behaves like Netlify's
 * background invocation: answer 202 at once and keep the work running. Every
 * other URL (the mock provider on localhost) goes to the real fetch. */
export function installWorkerRouter(workerHandler, { status = 202 } = {}) {
  const realFetch = globalThis.fetch;
  const runs = [];
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    if (u.includes('/.netlify/functions/ai-worker-background')) {
      calls.push({ url: u, init });
      if (status !== 202) return new Response(null, { status });
      const headers = Object.fromEntries(Object.entries(init.headers || {}).map(([k, v]) => [k.toLowerCase(), v]));
      runs.push(workerHandler({ httpMethod: 'POST', headers, body: init.body }));
      return new Response(null, { status: 202 });
    }
    return realFetch(url, init);
  };
  return {
    runs,
    calls,
    settle: () => Promise.all(runs),
    restore: () => { globalThis.fetch = realFetch; },
  };
}
