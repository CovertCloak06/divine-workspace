// Frostline chat — the phone-reminder sender (Wave 4 step 2). Nobody calls it by hand:
//
//   POST  with the header x-push-token (64 hex characters): the database's cron tick (pg_net)
//         wakes it when reminders are due. It answers 202 at once and then, in the background:
//         claims a batch (push_claim), sends each one as a Web Push message, reports what the
//         push services answered (push_settle, tried 3 times, each result with its lease), and
//         wakes itself again (push_kick) when the batch was full. The token is checked by the
//         database (push_claim / push_settle refuse a wrong one, and only the server key may call
//         them); here a missing or malformed one is refused before anything else happens, and a
//         running copy remembers the last token the database accepted (its hash) for 5 minutes:
//         another one is refused with no database call at all. Refusals are counted and reported
//         (push_bad_token) at most once a minute.
//   GET   the public VAPID key the phones subscribe with: { publicKey, version } (public by design;
//         503 when the database cannot be reached — the app then says reminders are not ready).
//
// The VAPID keys live in the database (push_vapid_keys, supabase/migrations/20261214100000_chat_push_keys.sql),
// one pair per key version (chat_meta 'vapid_version'), never in an Edge Function secret. The first
// time a version is needed this function makes a pair (WebCrypto, P-256) and stores it with
// push_vapid_init; the first pair stored wins, so copies starting together sign with the same one.
// A running copy keeps the pair for 5 minutes (1 minute for GET), then reads the version again, so
// `update chat_meta set value = '2' where key = 'vapid_version'` is all a key change takes. Every
// message is signed with the key version its phone signed up with (push_claim says which). A pair
// that does not work (sign + verify) is never used. VAPID_SUBJECT is optional (default: the site).
//
// Safety: every push address is checked against the same allow-list as the database
// (chat_push_endpoint_ok in supabase/migrations/20261214000000_chat_reminders.sql) right before
// it is used; redirects are never followed; each send times out after 10 s; at most 10 at once.
// The payload is rebuilt here from checked fields only (the phone writes the words itself).
// Nothing logged ever holds the token, a key, a push address or a payload.
//
// Written as a plain function (deps injected) so it runs under Deno (index.ts, with web-push)
// and Node (tests/chat-functions/push.test.mjs, with fakes).

type Env = Record<string, string | undefined>;
type FetchFn = typeof fetch;

export type Subscription = { endpoint: string; keys: { p256dh: string; auth: string } };
export type VapidKeys = { version: number; publicKey: string; privateKey: string };
export type RequestDetails = { endpoint: string; method?: string; headers: Record<string, string | number>; body: Uint8Array | null };
export type Deps = {
  fetch: FetchFn;
  /** web-push's generateRequestDetails (encrypts the payload; no VAPID — that is added here). */
  buildRequest: (sub: Subscription, payload: string, opts: { TTL: number; urgency: 'high'; topic?: string }) => RequestDetails;
  /** The Authorization header value ("vapid t=…, k=…") for one push service, valid until expSeconds,
   *  signed with these keys (web-push's getVapidHeaders in index.ts). */
  signVapid: (audience: string, expSeconds: number, keys: VapidKeys, subject: string) => string | Promise<string>;
  /** Makes a new key pair (default: generateVapidKeys, WebCrypto). */
  generateKeys?: () => Promise<{ publicKey: string; privateKey: string }>;
  now: () => number;
  /** Keeps the background work alive after the reply (EdgeRuntime.waitUntil). */
  waitUntil: (p: Promise<unknown>) => void;
  log?: (msg: string) => void;
  sleep?: (ms: number) => Promise<void>;
};

export const BATCH = 40;          // rows per run; raise only after measuring CPU on the real runtime
export const PARALLEL = 10;       // sends at the same time
export const SEND_TIMEOUT_MS = 10000;
export const VAPID_REUSE_MS = 6 * 3600 * 1000;   // a signed token is reused for 6 h (Apple asks for reuse)
export const VAPID_LIFETIME_S = 12 * 3600;       // and is valid for 12 h (the limit is 24 h)
export const TRUST_MS = 5 * 60 * 1000;           // a running copy trusts the last accepted token this long
export const SETTLE_WAITS = [1000, 3000];        // push_settle is tried again after these waits
export const KEYS_REUSE_MS = 5 * 60 * 1000;      // the key pair is read again after this (a new version is picked up)
export const KEYS_REUSE_GET_MS = 60 * 1000;      // … and after a minute for phones asking for the public key
export const DEFAULT_SUBJECT = 'https://frostline-art.netlify.app';

/** The push services we send to — the same pattern, character for character, as the database's
 *  chat_push_endpoint_ok (a test compares the two). */
export const ENDPOINT_PATTERN = '^https://(fcm\\.googleapis\\.com|updates\\.push\\.services\\.mozilla\\.com|([a-z0-9-]+\\.)+push\\.apple\\.com|([a-z0-9-]+\\.)+notify\\.windows\\.com)/[A-Za-z0-9._~%/+=:-]+(\\?[A-Za-z0-9._~%/+=:&-]+)?$';
const ENDPOINT_RE = new RegExp(ENDPOINT_PATTERN);
const TOKEN = /^[0-9a-f]{64}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const USER_TAG = /^[0-9a-f]{8}$/;
const START = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
const TOPIC = /^[A-Za-z0-9_-]{1,32}$/;
const PUBLIC_KEY = /^B[A-Za-z0-9_-]{86}$/;     // an uncompressed P-256 point (0x04 ‖ x ‖ y), base64url
const PRIVATE_KEY = /^[A-Za-z0-9_-]{43}$/;
const MINUTES = new Set([0, 10, 30, 60]);
// control, invisible and direction-changing characters (as the database strips them). Built from
// code points so this file holds no escape codes or invisible characters (the deploy tool rewrites them).
const STRIP_RANGES: Array<[number, number]> = [
  [0x00, 0x1f], [0x7f, 0x7f], [0xad, 0xad], [0x34f, 0x34f], [0x61c, 0x61c], [0x115f, 0x1160], [0x17b4, 0x17b5],
  [0x180e, 0x180e], [0x200b, 0x200f], [0x202a, 0x202e], [0x2060, 0x2064], [0x2066, 0x206f], [0x2800, 0x2800],
  [0x3164, 0x3164], [0xfe00, 0xfe0f], [0xfeff, 0xfeff], [0xffa0, 0xffa0], [0xe0000, 0xe007f],
];
const STRIP = new RegExp('[' + STRIP_RANGES.map(([a, b]) => String.fromCodePoint(a) + (b > a ? '-' + String.fromCodePoint(b) : '')).join('') + ']', 'gu');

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

/* ---- the key pair (from the database; made here the first time a version needs one) ---- */
const b64u = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
function unb64u(s: string): Uint8Array {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);
  return Uint8Array.from(atob(b64), (ch) => ch.charCodeAt(0));
}
/** A new VAPID key pair: public = base64url(0x04 ‖ x ‖ y), private = base64url(d). */
export async function generateVapidKeys(): Promise<{ publicKey: string; privateKey: string }> {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey('jwk', pair.privateKey) as JsonWebKey;
  const point = new Uint8Array(65);
  point[0] = 4;
  point.set(unb64u(String(jwk.x)), 1);
  point.set(unb64u(String(jwk.y)), 33);
  return { publicKey: b64u(point), privateKey: String(jwk.d) };
}
/** True when the private key signs what the public key verifies (a pair stored broken is never used). */
export async function keysWork(k: { publicKey: string; privateKey: string }): Promise<boolean> {
  try {
    if (!PUBLIC_KEY.test(k.publicKey) || !PRIVATE_KEY.test(k.privateKey)) return false;
    const point = unb64u(k.publicKey);
    if (point.length !== 65 || point[0] !== 4) return false;
    const algo = { name: 'ECDSA', namedCurve: 'P-256' };
    const priv = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: b64u(point.slice(1, 33)), y: b64u(point.slice(33)), d: k.privateKey, ext: true }, algo, false, ['sign']);
    const pub = await crypto.subtle.importKey('raw', point, algo, false, ['verify']);
    const data = new TextEncoder().encode('frostline reminder keys');
    const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, priv, data);
    return await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pub, sig, data);
  } catch {
    return false;
  }
}
const first = (rows: any) => (Array.isArray(rows) ? rows[0] : rows) ?? null;
const keyRow = (r: any) => !!r && Number.isInteger(Number(r.version)) && Number(r.version) >= 1
  && PUBLIC_KEY.test(String(r.public_key ?? '')) && PRIVATE_KEY.test(String(r.private_key ?? ''));
/** The current version's pair from the database — made and stored first when there is none yet
 *  (whichever copy stores first wins, and everyone gets that one back). */
export async function loadKeys(base: string, key: string, deps: Deps): Promise<VapidKeys> {
  for (let attempt = 0; attempt < 2; attempt++) {
    let row = first(await rpc(base, key, deps.fetch, 'push_vapid_get', {}));
    const version = Number(row?.version);
    if (!Number.isInteger(version) || version < 1) throw new Error('no key version');
    if (!keyRow(row)) {
      const made = await (deps.generateKeys ?? generateVapidKeys)();
      try {
        row = first(await rpc(base, key, deps.fetch, 'push_vapid_init', { p_version: version, p_public: made.publicKey, p_private: made.privateKey }));
      } catch (e) {
        if (attempt === 0 && Number((e as any)?.status) === 400) continue;   // (the version changed meanwhile: read again)
        throw e;
      }
    }
    if (!keyRow(row)) throw new Error('no keys stored');
    const keys = { version: Number(row.version), publicKey: String(row.public_key), privateKey: String(row.private_key) };
    if (!(await keysWork(keys))) throw new Error('the stored keys do not work — set a new vapid_version');
    return keys;
  }
  throw new Error('the key version keeps changing');
}
let keyCache: { keys: VapidKeys; at: number } | null = null;
let keyLoad: Promise<VapidKeys> | null = null;
/** The key pair, read again when the copy here is older than maxAge (0: read it now). */
function vapidKeys(base: string, key: string, deps: Deps, maxAge = KEYS_REUSE_MS): Promise<VapidKeys> {
  if (keyCache && deps.now() - keyCache.at < maxAge) return Promise.resolve(keyCache.keys);
  if (!keyLoad) {
    keyLoad = loadKeys(base, key, deps)
      .then((k) => { keyCache = { keys: k, at: deps.now() }; return k; })
      .finally(() => { keyLoad = null; });
  }
  return keyLoad;
}
const subjectOf = (env: Env) => {
  const s = String(env.VAPID_SUBJECT ?? '').trim();
  return /^(https:\/\/|mailto:)\S+$/.test(s) ? s : DEFAULT_SUBJECT;
};

/* ---- the signed VAPID token, one per key version and push service, reused for 6 hours ---- */
// (the promise is kept, so ten sends to the same service at once still sign only once)
const vapidCache = new Map<string, { value: Promise<string>; at: number }>();

/* ---- what a running copy remembers about tokens (hashes only) ---- */
let trusted: { hash: string; at: number } | null = null;   // the last token push_claim accepted
const refused = new Map<string, number>();                  // tokens the database refused → when
let badPending = 0;                                         // refusals not reported yet
let badReportedAt = -Infinity;
/** Tests: forget everything this copy remembers. */
export function resetMemory(): void { vapidCache.clear(); trusted = null; refused.clear(); badPending = 0; badReportedAt = -Infinity; keyCache = null; keyLoad = null; }
export const resetVapidCache = resetMemory;

async function sha256(text: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
/** One more wrong token: reported to the database at most once a minute (in a batch). */
function countBad(base: string, key: string, deps: Deps): void {
  badPending += 1;
  const now = deps.now();
  if (now - badReportedAt < 60000) return;
  badReportedAt = now;
  const n = badPending;
  badPending = 0;
  deps.waitUntil(rpc(base, key, deps.fetch, 'push_bad_token', { p_count: n }).catch(() => { badPending += n; }));
}
function rememberRefused(hash: string, now: number): void {
  refused.set(hash, now);
  if (refused.size > 100) refused.delete(refused.keys().next().value as string);
  if (trusted?.hash === hash) trusted = null;
}
function vapidAuth(audience: string, keys: VapidKeys, subject: string, deps: Deps): Promise<string> {
  const now = deps.now();
  const slot = `${keys.version} ${keys.publicKey} ${audience}`;
  const hit = vapidCache.get(slot);
  if (hit && now - hit.at < VAPID_REUSE_MS) return hit.value;
  const value = Promise.resolve().then(() => deps.signVapid(audience, Math.floor(now / 1000) + VAPID_LIFETIME_S, keys, subject));
  vapidCache.set(slot, { value, at: now });
  value.catch(() => { if (vapidCache.get(slot)?.value === value) vapidCache.delete(slot); });
  return value;
}

async function rpc(base: string, key: string, fetchFn: FetchFn, name: string, args: unknown): Promise<any> {
  const res = await fetchFn(`${base}/rest/v1/rpc/${name}`, {
    method: 'POST',
    headers: { ...keyHeaders(key), 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify(args),
  });
  if (!res.ok) throw Object.assign(new Error(`${name} answered ${res.status}`), { status: res.status });
  try { return await res.json(); } catch { return null; }
}
const isRefusal = (e: unknown) => [401, 403].includes(Number((e as any)?.status));

type Result = { id: number; lease: number; status: number; retry_after?: number };

/** One push. status 400 = never sendable (failed a check here); 0 = try again later (no answer
 *  from the push service, or signing / encrypting it failed this time). */
async function sendOne(row: any, keys: VapidKeys, subject: string, deps: Deps): Promise<Result> {
  const id = Number(row?.queue_id);
  const lease = Number(row?.lease);
  const r = (status: number, extra: Partial<Result> = {}): Result => ({ id, lease, status, ...extra });
  const endpoint = row?.endpoint;
  if (!endpointOk(endpoint)) return r(400);
  const payload = safePayload(row.payload);
  if (!payload) return r(400);
  const ttl = Math.min(Math.max(Math.round(Number(row.ttl) || 0), 0), 2419200);
  let details: RequestDetails;
  try {
    details = deps.buildRequest({ endpoint, keys: { p256dh: String(row.p256dh), auth: String(row.auth) } }, payload,
      { TTL: ttl, urgency: 'high', ...(TOPIC.test(String(row.topic ?? '')) ? { topic: String(row.topic) } : {}) });
  } catch {
    return r(0);                                      // (encrypting failed: try again later)
  }
  if (!details || details.endpoint !== endpoint) return r(400);
  const u = new URL(endpoint);
  let authorization: string;
  try { authorization = await vapidAuth(`${u.protocol}//${u.host}`, keys, subject, deps); } catch { return r(0); }   // (signing failed)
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
    return ra === null ? r(res.status) : r(res.status, { retry_after: ra });
  } catch {
    return r(0);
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
export async function run(token: string, base: string, key: string, deps: Deps, subject = DEFAULT_SUBJECT): Promise<{ claimed: number; sent: number; failed: number }> {
  const log = deps.log ?? ((m: string) => console.log(m));
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((res) => setTimeout(res, ms)));
  const hash = await sha256(token);
  let rows: any[];
  try {
    const got = await rpc(base, key, deps.fetch, 'push_claim', { p_token: token, p_limit: BATCH });
    rows = Array.isArray(got) ? got : [];
  } catch (e) {
    if (isRefusal(e)) {
      rememberRefused(hash, deps.now());
      countBad(base, key, deps);
      log('chat-push: a wrong token was refused');
    } else log(`chat-push: could not claim (${e instanceof Error ? e.message : 'error'})`);
    return { claimed: 0, sent: 0, failed: 0 };
  }
  trusted = { hash, at: deps.now() };
  if (!rows.length) return { claimed: 0, sent: 0, failed: 0 };
  // the key pair: each row is signed with the version its phone signed up with (read again when
  // this copy's pair is older than a row's version — the version was just changed)
  let keys: VapidKeys | null = null;
  try {
    keys = await vapidKeys(base, key, deps);
    if (rows.some((r) => Number(r?.key_version) !== keys!.version)) keys = await vapidKeys(base, key, deps, 0);
  } catch (e) {
    log(`chat-push: the reminder keys are not available (${e instanceof Error ? e.message : 'error'})`);
  }
  const results = await pool(rows, PARALLEL, (r) => (keys && Number(r?.key_version) === keys.version
    ? sendOne(r, keys, subject, deps)
    : Promise.resolve({ id: Number(r?.queue_id), lease: Number(r?.lease), status: 0 })));   // (no key for it right now: later)
  const sent = results.filter((r) => r.status >= 200 && r.status < 300).length;
  // (if the report never arrives, the whole batch goes out again once the leases run out: try hard)
  for (let i = 0; ; i++) {
    try {
      await rpc(base, key, deps.fetch, 'push_settle', { p_token: token, p_results: results });
      break;
    } catch (e) {
      if (i >= SETTLE_WAITS.length || isRefusal(e)) {
        log(`chat-push: could not settle (${e instanceof Error ? e.message : 'error'})`);
        break;
      }
      await sleep(SETTLE_WAITS[i]);
    }
  }
  if (rows.length >= BATCH) {
    try { await rpc(base, key, deps.fetch, 'push_kick', {}); } catch { /* the next tick wakes it anyway */ }
  }
  log(`chat-push: ${rows.length} claimed, ${sent} sent, ${rows.length - sent} not sent`);
  return { claimed: rows.length, sent, failed: rows.length - sent };
}

/** GET: the public key and its version — or 503 when the database cannot be reached right now. */
async function publicKey(env: Env, deps: Deps): Promise<Response> {
  const unavailable = () => json(503, { error: 'Reminders are not available right now' }, CORS);
  const base = String(env.SUPABASE_URL ?? '').replace(/\/+$/, '');
  let key: string;
  try { key = serverKey(env); } catch { return unavailable(); }
  if (!base) return unavailable();
  try {
    const k = await vapidKeys(base, key, deps, KEYS_REUSE_GET_MS);
    return json(200, { publicKey: k.publicKey, version: k.version }, { ...CORS, 'Cache-Control': 'public, max-age=300' });
  } catch (e) {
    (deps.log ?? ((m: string) => console.log(m)))(`chat-push: the reminder keys are not available (${e instanceof Error ? e.message : 'error'})`);
    return unavailable();
  }
}

export async function handle(req: Request, env: Env, deps: Deps): Promise<Response> {
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
  if (req.method === 'GET') return publicKey(env, deps);
  if (req.method !== 'POST') return json(405, { error: 'Use POST' });
  const token = req.headers.get('x-push-token') ?? '';
  if (!TOKEN.test(token)) return json(401, { error: 'Not allowed' });
  const base = String(env.SUPABASE_URL ?? '').replace(/\/+$/, '');
  let key: string;
  try { key = serverKey(env); } catch { return json(500, { error: 'Not set up yet' }); }
  if (!base) return json(500, { error: 'Not set up yet' });
  // a running copy that knows the right token (or this wrong one) answers without the database
  const hash = await sha256(token);
  const now = deps.now();
  const wasRefused = refused.has(hash) && now - (refused.get(hash) as number) < TRUST_MS;
  if (wasRefused || (trusted && trusted.hash !== hash && now - trusted.at < TRUST_MS)) {
    countBad(base, key, deps);
    return json(401, { error: 'Not allowed' });
  }
  const log = deps.log ?? ((m: string) => console.log(m));
  deps.waitUntil(run(token, base, key, deps, subjectOf(env)).catch((e) => log(`chat-push: run failed (${e instanceof Error ? e.message : 'error'})`)));
  return json(202, { ok: true });
}
