// Frostline chat — the phone-reminder sender (Wave 4 step 2). Nobody calls it by hand:
//
//   POST  with the header x-push-token (64 hex characters): the database's cron tick (pg_net)
//         wakes it when reminders are due. It answers 202 at once and then, in the background:
//         claims a batch (push_claim), sends each one as a Web Push message, reports what the
//         push services answered (push_settle), and wakes itself again (push_kick) when the batch
//         was full. The token is checked by the database (push_claim / push_settle compare it,
//         and only the server key may call them); here a missing or malformed one is refused
//         before anything else happens.
//   GET   the public VAPID key the phones subscribe with: { publicKey, version } (public by design).
//
// Safety: every push address is checked against the same allow-list as the database
// (chat_push_endpoint_ok in supabase/migrations/20261214000000_chat_reminders.sql) right before
// it is used; redirects are never followed; each send times out after 10 s; at most 10 at once.
// The payload is rebuilt here from checked fields only (the phone writes the words itself).
// Nothing logged ever holds the token, a push address or a payload.
//
// Written as a plain function (deps injected) so it runs under Deno (index.ts, with web-push)
// and Node (tests/chat-functions/push.test.mjs, with fakes).

type Env = Record<string, string | undefined>;
type FetchFn = typeof fetch;

export type Subscription = { endpoint: string; keys: { p256dh: string; auth: string } };
export type RequestDetails = { endpoint: string; method?: string; headers: Record<string, string | number>; body: Uint8Array | null };
export type Deps = {
  fetch: FetchFn;
  /** web-push's generateRequestDetails (encrypts the payload; no VAPID — that is added here). */
  buildRequest: (sub: Subscription, payload: string, opts: { TTL: number; urgency: 'high'; topic?: string }) => RequestDetails;
  /** The Authorization header value ("vapid t=…, k=…") for one push service, valid until expSeconds. */
  signVapid: (audience: string, expSeconds: number) => string | Promise<string>;
  now: () => number;
  /** Keeps the background work alive after the reply (EdgeRuntime.waitUntil). */
  waitUntil: (p: Promise<unknown>) => void;
  log?: (msg: string) => void;
};

export const BATCH = 40;          // rows per run; raise only after measuring CPU on the real runtime
export const PARALLEL = 10;       // sends at the same time
export const SEND_TIMEOUT_MS = 10000;
export const VAPID_REUSE_MS = 6 * 3600 * 1000;   // a signed token is reused for 6 h (Apple asks for reuse)
export const VAPID_LIFETIME_S = 12 * 3600;       // and is valid for 12 h (the limit is 24 h)

/** The push services we send to — the same pattern, character for character, as the database's
 *  chat_push_endpoint_ok (a test compares the two). */
export const ENDPOINT_PATTERN = '^https://(fcm\\.googleapis\\.com|updates\\.push\\.services\\.mozilla\\.com|([a-z0-9-]+\\.)+push\\.apple\\.com|([a-z0-9-]+\\.)+notify\\.windows\\.com)/[A-Za-z0-9._~%/+=:-]+(\\?[A-Za-z0-9._~%/+=:&-]+)?$';
const ENDPOINT_RE = new RegExp(ENDPOINT_PATTERN);
const TOKEN = /^[0-9a-f]{64}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const USER_TAG = /^[0-9a-f]{8}$/;
const START = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
const TOPIC = /^[A-Za-z0-9_-]{1,32}$/;
const PUBLIC_KEY = /^[A-Za-z0-9_-]{87}$/;
const MINUTES = new Set([0, 10, 30, 60]);
// control, invisible and direction-changing characters (as the database strips them)
const STRIP = /[\u0000-\u001F\u007F­͏؜ᅟᅠ឴឵᠎​-‏‪-‮⁠-⁤⁦-⁯⠀ㅤ︀-️﻿ﾠ]|\uDB40[\uDC00-\uDC7F]/g;

const CORS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'content-type',
  'Access-Control-Allow-Methods': 'GET, OPTIONS',
  'Access-Control-Max-Age': '86400',
};

function json(status: number, body: unknown, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...extra },
  });
}

/** The server key: the new secret key when present, else the legacy service_role key. */
export function serverKey(env: Env): string {
  const raw = env.SUPABASE_SECRET_KEYS;
  if (raw) {
    try {
      const keys = JSON.parse(raw);
      if (keys && typeof keys.default === 'string' && keys.default) return keys.default;
    } catch { /* fall through to the legacy key */ }
  }
  const legacy = env.SUPABASE_SERVICE_ROLE_KEY;
  if (legacy) return legacy;
  throw new Error('No server key in the environment');
}

// New sb_secret_ keys go on the apikey header only; legacy JWT keys need both headers.
function keyHeaders(key: string): Record<string, string> {
  return key.startsWith('sb_') ? { apikey: key } : { apikey: key, Authorization: `Bearer ${key}` };
}

/** True when this push address may be used: on the allow-list, https, no user name, no port. */
export function endpointOk(endpoint: unknown): boolean {
  if (typeof endpoint !== 'string' || endpoint.length > 1000 || !ENDPOINT_RE.test(endpoint)) return false;
  let u: URL;
  try { u = new URL(endpoint); } catch { return false; }
  return u.protocol === 'https:' && !u.username && !u.password && !u.port && !u.hash;
}

/** "Bear Trap 1" with nothing hidden in it: no control, invisible or direction characters, one
 *  space at a time, at most 40 characters. */
export function cleanTitle(v: unknown): string {
  const t = String(v ?? '').replace(/\s+/g, ' ').replace(STRIP, '').replace(/\s+/g, ' ').trim();
  return Array.from(t).slice(0, 40).join('').trim();
}

/** The message for the phone, rebuilt from checked fields only (anything else the row held is
 *  dropped), as JSON — or null when something does not check out (then it is never sent). */
export function safePayload(p: any): string | null {
  if (!p || typeof p !== 'object') return null;
  const u = typeof p.u === 'string' && USER_TAG.test(p.u) ? p.u : null;
  if (!u) return null;
  if (p.t === 'test') return JSON.stringify({ t: 'test', u });
  if (p.t !== 'r') return null;
  const e = Number(p.e);
  const min = Number(p.min);
  const title = cleanTitle(p.title);
  if (!Number.isSafeInteger(e) || e <= 0) return null;
  if (typeof p.c !== 'string' || !UUID.test(p.c)) return null;
  if (typeof p.start !== 'string' || !START.test(p.start) || !Number.isFinite(Date.parse(p.start))) return null;
  if (!MINUTES.has(min) || !title) return null;
  return JSON.stringify({ t: 'r', e, c: p.c, title, start: p.start, min, u });
}

/** Retry-After in seconds (a number of seconds or an HTTP date), 1 s to 1 day; null when absent. */
export function retryAfter(v: string | null, nowMs: number): number | null {
  if (!v) return null;
  const s = v.trim();
  let secs: number;
  if (/^\d+$/.test(s)) secs = Number(s);
  else {
    const t = Date.parse(s);
    if (!Number.isFinite(t)) return null;
    secs = Math.ceil((t - nowMs) / 1000);
  }
  return Math.min(Math.max(secs, 1), 86400);
}

/* ---- the signed VAPID token, one per push service, reused for 6 hours ---- */
// (the promise is kept, so ten sends to the same service at once still sign only once)
const vapidCache = new Map<string, { value: Promise<string>; at: number }>();
/** Tests: forget the cached tokens. */
export function resetVapidCache(): void { vapidCache.clear(); }
function vapidAuth(audience: string, deps: Deps): Promise<string> {
  const now = deps.now();
  const hit = vapidCache.get(audience);
  if (hit && now - hit.at < VAPID_REUSE_MS) return hit.value;
  const value = Promise.resolve().then(() => deps.signVapid(audience, Math.floor(now / 1000) + VAPID_LIFETIME_S));
  vapidCache.set(audience, { value, at: now });
  value.catch(() => { if (vapidCache.get(audience)?.value === value) vapidCache.delete(audience); });
  return value;
}

async function rpc(base: string, key: string, fetchFn: FetchFn, name: string, args: unknown): Promise<any> {
  const res = await fetchFn(`${base}/rest/v1/rpc/${name}`, {
    method: 'POST',
    headers: { ...keyHeaders(key), 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify(args),
  });
  if (!res.ok) throw new Error(`${name} answered ${res.status}`);
  try { return await res.json(); } catch { return null; }
}

type Result = { id: number; status: number; retry_after?: number };

/** One push. status 400 = not sent (failed a check here); 0 = no answer from the push service. */
async function sendOne(row: any, deps: Deps): Promise<Result> {
  const id = Number(row?.queue_id);
  const endpoint = row?.endpoint;
  if (!endpointOk(endpoint)) return { id, status: 400 };
  const payload = safePayload(row.payload);
  if (!payload) return { id, status: 400 };
  const ttl = Math.min(Math.max(Math.round(Number(row.ttl) || 0), 0), 2419200);
  let details: RequestDetails;
  try {
    details = deps.buildRequest({ endpoint, keys: { p256dh: String(row.p256dh), auth: String(row.auth) } }, payload,
      { TTL: ttl, urgency: 'high', ...(TOPIC.test(String(row.topic ?? '')) ? { topic: String(row.topic) } : {}) });
  } catch {
    return { id, status: 400 };
  }
  if (!details || details.endpoint !== endpoint) return { id, status: 400 };
  const u = new URL(endpoint);
  let authorization: string;
  try { authorization = await vapidAuth(`${u.protocol}//${u.host}`, deps); } catch { return { id, status: 400 }; }
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(details.headers || {})) {
    const lk = k.toLowerCase();
    if (lk === 'content-length' || lk === 'authorization') continue;   // (fetch sets the length itself)
    headers[k] = String(v);
  }
  headers.Authorization = authorization;
  try {
    const res = await deps.fetch(endpoint, {
      method: 'POST', headers, body: details.body, redirect: 'manual', signal: AbortSignal.timeout(SEND_TIMEOUT_MS),
    });
    const ra = retryAfter(res.headers.get('retry-after'), deps.now());
    try { await res.body?.cancel(); } catch { /* nothing to read */ }
    return ra === null ? { id, status: res.status } : { id, status: res.status, retry_after: ra };
  } catch {
    return { id, status: 0 };
  }
}

/** f over items, at most `limit` at a time, results in the same order. */
async function pool<T, R>(items: T[], limit: number, f: (x: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await f(items[i]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

/** One background run: claim, send, settle, and wake again when there may be more. */
export async function run(token: string, base: string, key: string, deps: Deps): Promise<{ claimed: number; sent: number; failed: number }> {
  const log = deps.log ?? ((m: string) => console.log(m));
  let rows: any[];
  try {
    const got = await rpc(base, key, deps.fetch, 'push_claim', { p_token: token, p_limit: BATCH });
    rows = Array.isArray(got) ? got : [];
  } catch (e) {
    log(`chat-push: could not claim (${e instanceof Error ? e.message : 'error'})`);
    return { claimed: 0, sent: 0, failed: 0 };
  }
  if (!rows.length) return { claimed: 0, sent: 0, failed: 0 };
  const results = await pool(rows, PARALLEL, (r) => sendOne(r, deps));
  const sent = results.filter((r) => r.status >= 200 && r.status < 300).length;
  try {
    await rpc(base, key, deps.fetch, 'push_settle', { p_token: token, p_results: results });
  } catch (e) {
    log(`chat-push: could not settle (${e instanceof Error ? e.message : 'error'})`);
  }
  if (rows.length >= BATCH) {
    try { await rpc(base, key, deps.fetch, 'push_kick', {}); } catch { /* the next tick wakes it anyway */ }
  }
  log(`chat-push: ${rows.length} claimed, ${sent} sent, ${rows.length - sent} not sent`);
  return { claimed: rows.length, sent, failed: rows.length - sent };
}

function publicKey(env: Env): Response {
  const key = String(env.VAPID_PUBLIC_KEY ?? '');
  if (!PUBLIC_KEY.test(key)) return json(503, { error: 'Reminders are not set up yet' }, CORS);
  const version = Number(env.VAPID_VERSION ?? '1');
  return json(200, { publicKey: key, version: Number.isInteger(version) && version >= 1 ? version : 1 },
    { ...CORS, 'Cache-Control': 'public, max-age=3600' });
}

export async function handle(req: Request, env: Env, deps: Deps): Promise<Response> {
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
  if (req.method === 'GET') return publicKey(env);
  if (req.method !== 'POST') return json(405, { error: 'Use POST' });
  const token = req.headers.get('x-push-token') ?? '';
  if (!TOKEN.test(token)) return json(401, { error: 'Not allowed' });
  const base = String(env.SUPABASE_URL ?? '').replace(/\/+$/, '');
  let key: string;
  try { key = serverKey(env); } catch { return json(500, { error: 'Not set up yet' }); }
  if (!base || !PUBLIC_KEY.test(String(env.VAPID_PUBLIC_KEY ?? '')) || !env.VAPID_PRIVATE_KEY || !env.VAPID_SUBJECT) {
    return json(500, { error: 'Not set up yet' });
  }
  const log = deps.log ?? ((m: string) => console.log(m));
  deps.waitUntil(run(token, base, key, deps).catch((e) => log(`chat-push: run failed (${e instanceof Error ? e.message : 'error'})`)));
  return json(202, { ok: true });
}
