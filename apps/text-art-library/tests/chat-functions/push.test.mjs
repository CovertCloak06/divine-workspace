// Tests for supabase/functions/chat-push/handler.ts (the phone-reminder sender) with the
// database RPCs (push_vapid_keys included), the push services and web-push all faked. The VAPID
// keys are throwaway ones made here, at test time (or by the handler itself). Run:
//   node --experimental-strip-types --test tests/chat-functions/*.test.mjs
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import {
  handle, run, BATCH, PARALLEL, ENDPOINT_PATTERN, endpointOk, safePayload, cleanTitle, retryAfter, resetMemory, TRUST_MS,
  generateVapidKeys, keysWork, loadKeys, KEYS_REUSE_MS, DEFAULT_SUBJECT,
} from '../../supabase/functions/chat-push/handler.ts';

const BASE = 'https://proj.supabase.co';
const SECRET = 'sb_secret_test_key';
const TOKEN = 'ab'.repeat(32);
const b64u = (buf) => Buffer.from(buf).toString('base64url');

/** A throwaway VAPID key pair (P-256), in the formats web-push uses. */
function vapidKeys() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const jwk = publicKey.export({ format: 'jwk' });
  const raw = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
  return { publicKey: b64u(raw), privateKey: privateKey.export({ format: 'jwk' }).d, keyObject: privateKey, publicObject: publicKey };
}
const KEYS = vapidKeys();
// (no VAPID settings at all: the keys live in the database)
const ENV = { SUPABASE_URL: BASE, SUPABASE_SECRET_KEYS: JSON.stringify({ default: SECRET }) };
/** Node key objects for a { publicKey, privateKey } pair in web-push's formats. */
function keyObjects(k) {
  const point = Buffer.from(k.publicKey, 'base64url');
  const jwk = { kty: 'EC', crv: 'P-256', x: b64u(point.subarray(1, 33)), y: b64u(point.subarray(33)) };
  return { priv: crypto.createPrivateKey({ key: { ...jwk, d: k.privateKey }, format: 'jwk' }), pub: crypto.createPublicKey({ key: jwk, format: 'jwk' }) };
}
/** A real ES256 VAPID token (what web-push's getVapidHeaders makes), signed with the pair it is given. */
function signVapid(audience, exp, keys = KEYS, subject = DEFAULT_SUBJECT) {
  const part = (o) => b64u(JSON.stringify(o));
  const data = `${part({ typ: 'JWT', alg: 'ES256' })}.${part({ aud: audience, exp, sub: subject })}`;
  const sig = crypto.sign('sha256', Buffer.from(data), { key: keyObjects(keys).priv, dsaEncoding: 'ieee-p1363' });
  return `vapid t=${data}.${b64u(sig)}, k=${keys.publicKey}`;
}
/** The claims of a "vapid t=…, k=…" header, after checking its signature with its own k=. */
function readVapid(header) {
  const m = /^vapid t=([^.]+)\.([^.]+)\.([^,]+), k=(.+)$/.exec(header || '');
  assert.ok(m, 'a vapid Authorization header');
  const ok = crypto.verify('sha256', Buffer.from(`${m[1]}.${m[2]}`), { key: keyObjects({ publicKey: m[4], privateKey: KEYS.privateKey }).pub, dsaEncoding: 'ieee-p1363' }, Buffer.from(m[3], 'base64url'));
  return { claims: JSON.parse(Buffer.from(m[2], 'base64url')), k: m[4], ok };
}

const UUID = '11111111-2222-4333-8444-555555555555';
const ep = (n, host = 'fcm.googleapis.com') => `https://${host}/fcm/send/dev${n}:APA91bH-x${n}`;
const payload = (extra = {}) => ({ t: 'r', e: 7, c: UUID, title: 'Bear Trap 1', start: '2026-12-11T19:00:00Z', min: 10, u: '0123abcd', ...extra });
const row = (n, extra = {}) => ({ queue_id: n, endpoint: ep(n), p256dh: 'B'.repeat(87), auth: 'A'.repeat(22), payload: payload(), ttl: 600, topic: `topic${n}`, lease: 1, key_version: 1, ...extra });

/** The database (RPCs) and the push services, faked. answers: endpoint → status | 'throw' | { status, headers }. */
/** keys: the pairs stored in the fake database by version ({ 1: KEYS } unless given); version: chat_vapid_version(). */
function world({ rows = [], answers = {}, claimFails = false, settleFails = 0, settleRefuses = false, claimDelay = 0, good = TOKEN, now = Date.parse('2026-12-11T18:50:00Z'),
  keys = { 1: KEYS }, version = 1, dbDown = false, getDelay = 0 } = {}) {
  const w = { rpc: [], sends: [], built: [], logs: [], signed: [], pending: [], slept: [], generated: 0, inflight: 0, maxInflight: 0, now, settleFails,
    db: { version, keys: new Map(Object.entries(keys).map(([v, k]) => [Number(v), { publicKey: k.publicKey, privateKey: k.privateKey }])), down: dbDown } };
  const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  w.fetch = async (url, init = {}) => {
    const u = new URL(url);
    if (u.origin === BASE) {
      const name = u.pathname.replace('/rest/v1/rpc/', '');
      const headers = new Headers(init.headers);
      assert.equal(headers.get('apikey'), SECRET, 'the server key on apikey');
      assert.equal(headers.get('Authorization'), null, 'a new-style key never goes on Authorization');
      const args = JSON.parse(init.body);
      w.rpc.push({ name, args });
      if (name === 'push_claim' && claimDelay) await new Promise((r) => setTimeout(r, claimDelay));
      // (the database refuses a wrong token: PostgREST answers 403 for the server key)
      if ((name === 'push_claim' || name === 'push_settle') && args.p_token !== good) return reply(403, { message: 'Not allowed' });
      if (name === 'push_claim') return claimFails ? reply(500, { message: 'down' }) : reply(200, rows);
      if (name === 'push_settle') {
        if (settleRefuses) return reply(403, { message: 'Not allowed' });      // (the token changed meanwhile)
        if (w.settleFails > 0) { w.settleFails -= 1; return reply(503, { message: 'busy' }); }
        return reply(200, args.p_results.length);
      }
      if (name === 'push_bad_token') return reply(200, null);
      // the key pairs (push_vapid_get / push_vapid_init, 20261214100000_chat_push_keys.sql)
      if (name === 'push_vapid_get' || name === 'push_vapid_init') {
        if (w.db.down) return reply(503, { message: 'down' });
        if (name === 'push_vapid_get' && getDelay) await new Promise((r) => setTimeout(r, getDelay));
        const rowOf = (v) => { const k = w.db.keys.get(v); return [{ version: v, public_key: k?.publicKey ?? null, private_key: k?.privateKey ?? null }]; };
        if (name === 'push_vapid_get') return reply(200, rowOf(w.db.version));
        if (args.p_version !== w.db.version) return reply(400, { message: 'That is not the current key version' });
        if (!/^B[A-Za-z0-9_-]{86}$/.test(args.p_public || '') || !/^[A-Za-z0-9_-]{43}$/.test(args.p_private || '')) return reply(400, { message: 'Those are not reminder keys' });
        if (!w.db.keys.has(args.p_version)) w.db.keys.set(args.p_version, { publicKey: args.p_public, privateKey: args.p_private });
        return reply(200, rowOf(args.p_version));
      }
      if (name === 'push_kick') return reply(200, 1);
      return reply(404, {});
    }
    w.inflight += 1;
    w.maxInflight = Math.max(w.maxInflight, w.inflight);
    await new Promise((r) => setTimeout(r, 2));
    w.inflight -= 1;
    w.sends.push({ url, init });
    const a = answers[url] ?? 201;
    if (a === 'throw') throw new TypeError('network down');
    if (typeof a === 'object') return new Response('', { status: a.status, headers: a.headers || {} });
    return new Response(a === 201 ? '' : 'no', { status: a });
  };
  w.deps = {
    fetch: w.fetch,
    buildRequest: (sub, text, opts) => {
      w.built.push({ sub, text, opts });
      return {
        endpoint: sub.endpoint, method: 'POST',
        headers: { TTL: opts.TTL, 'Content-Length': 42, 'Content-Type': 'application/octet-stream', 'Content-Encoding': 'aes128gcm', Urgency: opts.urgency, ...(opts.topic ? { Topic: opts.topic } : {}) },
        body: new Uint8Array(42),
      };
    },
    signVapid: (aud, exp, k, subject) => { w.signed.push({ aud, exp, version: k.version, subject }); return signVapid(aud, exp, k, subject); },
    generateKeys: async () => { w.generated += 1; return generateVapidKeys(); },
    now: () => w.now,
    waitUntil: (p) => w.pending.push(p),
    log: (m) => w.logs.push(m),
    sleep: async (ms) => { w.slept.push(ms); },
  };
  w.settle = () => Promise.all(w.pending.splice(0));
  w.results = () => w.rpc.find((c) => c.name === 'push_settle')?.args.p_results;
  return w;
}
const post = (headers = { 'x-push-token': TOKEN }) => new Request('https://fn.local/chat-push', { method: 'POST', headers, body: '{}' });

beforeEach(() => resetMemory());

test('no token, or a malformed one: 401 at once, before any database call', async () => {
  for (const t of [null, '', 'ab'.repeat(31), 'AB'.repeat(32), `${'ab'.repeat(32)}0`, 'zz'.repeat(32), `${'ab'.repeat(31)} a`]) {
    const w = world({ rows: [row(1)] });
    const res = await handle(post(t === null ? {} : { 'x-push-token': t }), ENV, w.deps);
    assert.equal(res.status, 401, String(t));
    assert.deepEqual(await res.json(), { error: 'Not allowed' });
    await w.settle();
    assert.equal(w.rpc.length, 0, 'no RPC at all');
    assert.equal(w.sends.length, 0);
  }
});

test('other methods; and a server that is not set up yet does nothing', async () => {
  const w = world({ rows: [row(1)] });
  assert.equal((await handle(new Request('https://fn.local/x', { method: 'PUT' }), ENV, w.deps)).status, 405);
  assert.equal((await handle(new Request('https://fn.local/x', { method: 'OPTIONS' }), ENV, w.deps)).status, 204);
  for (const env of [{ ...ENV, SUPABASE_SECRET_KEYS: undefined }, { ...ENV, SUPABASE_URL: '' }]) {
    const res = await handle(post(), env, w.deps);
    assert.equal(res.status, 500);
  }
  await w.settle();
  assert.equal(w.rpc.length, 0);
});

test('GET hands out the stored public key and its version (and only that) for phones to subscribe with', async () => {
  const w = world();
  const res = await handle(new Request('https://fn.local/chat-push'), ENV, w.deps);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('Access-Control-Allow-Origin'), '*');
  assert.match(res.headers.get('Cache-Control'), /max-age=300\b/);
  const body = await res.json();
  assert.deepEqual(body, { publicKey: KEYS.publicKey, version: 1 });
  assert.ok(!JSON.stringify(body).includes(KEYS.privateKey), 'never the private key');
  assert.deepEqual(w.rpc.map((c) => c.name), ['push_vapid_get']);
  await handle(new Request('https://fn.local/chat-push'), ENV, w.deps);
  assert.equal(w.rpc.length, 1, 'kept for a minute: no second database call');
  // a new version: once the minute is over, GET hands out the new pair (made and stored on the way)
  w.db.version = 2;
  w.now += 61000;
  const v2 = await (await handle(new Request('https://fn.local/chat-push'), ENV, w.deps)).json();
  assert.equal(v2.version, 2);
  assert.equal(v2.publicKey, w.db.keys.get(2).publicKey);
  assert.equal(w.generated, 1);
  // no server key: calmly unavailable
  assert.equal((await handle(new Request('https://fn.local/c'), { ...ENV, SUPABASE_SECRET_KEYS: undefined }, w.deps)).status, 503);
});

test('GET while the database cannot be reached: a calm 503 (the app says reminders are not ready yet); nothing about keys in the log', async () => {
  const w = world({ dbDown: true });
  const res = await handle(new Request('https://fn.local/chat-push'), ENV, w.deps);
  assert.equal(res.status, 503);
  assert.deepEqual(await res.json(), { error: 'Reminders are not available right now' });
  assert.equal(res.headers.get('Access-Control-Allow-Origin'), '*', '(the browser can read the answer)');
  assert.match(res.headers.get('Cache-Control'), /no-store/, 'and does not keep it');
  assert.deepEqual(w.logs, ['chat-push: the reminder keys are not available (push_vapid_get answered 503)']);
  const app = fs.readFileSync(new URL('../../chat/chat-push.js', import.meta.url), 'utf8');
  assert.match(app, /if \(!res\.ok \|\| !b \|\| !PUBLIC_KEY\.test\(b\.publicKey \|\| ''\)\) throw new Error\('Reminders are not ready yet — try again later'\)/,
    'the app turns any refusal of the key into "Reminders are not ready yet"');
});

test('a run: 202 at once, then claim → send each → settle, with the token, the server key and the VAPID header', async () => {
  const w = world({ rows: [row(1), row(2), row(3, { endpoint: ep(3, 'web.push.apple.com') })] });
  const res = await handle(post(), ENV, w.deps);
  assert.equal(res.status, 202, 'answers before the work is done');
  assert.equal(w.sends.length, 0);
  assert.equal(w.pending.length, 1, 'the work goes on in the background');
  await w.settle();
  assert.deepEqual(w.rpc.map((c) => c.name), ['push_claim', 'push_vapid_get', 'push_settle'], 'the key pair once; no push_kick: the batch was not full');
  assert.deepEqual(w.rpc[0].args, { p_token: TOKEN, p_limit: BATCH });
  assert.equal(w.rpc.find((c) => c.name === 'push_settle').args.p_token, TOKEN);
  assert.deepEqual(w.results(), [{ id: 1, lease: 1, status: 201 }, { id: 2, lease: 1, status: 201 }, { id: 3, lease: 1, status: 201 }], 'each result with its lease');
  assert.deepEqual(w.sends.map((s) => s.url).sort(), [ep(1), ep(2), ep(3, 'web.push.apple.com')].sort());
  for (const s of w.sends) {
    const h = new Headers(s.init.headers);
    assert.equal(s.init.method, 'POST');
    assert.equal(s.init.redirect, 'manual', 'redirects are never followed');
    assert.ok(s.init.signal instanceof AbortSignal, 'each send can time out');
    assert.equal(h.get('Content-Length'), null, 'fetch sets the length itself');
    assert.equal(h.get('Urgency'), 'high');
    assert.equal(h.get('TTL'), '600');
    assert.match(h.get('Topic'), /^topic\d$/);
    // the VAPID token: for this push service, valid for 12 hours, signed with the stored pair
    const v = readVapid(h.get('Authorization'));
    assert.equal(v.claims.aud, new URL(s.url).origin);
    assert.equal(v.claims.sub, 'https://frostline-art.netlify.app', 'the default subject (no setting needed)');
    assert.equal(v.claims.exp, Math.floor(w.now / 1000) + 12 * 3600);
    assert.equal(v.k, KEYS.publicKey);
    assert.ok(v.ok, 'the signature checks out with the public key');
  }
  assert.deepEqual(w.built.map((b) => b.opts), [1, 2, 3].map((n) => ({ TTL: 600, urgency: 'high', topic: `topic${n}` })));
  assert.deepEqual(w.built[0].sub, { endpoint: ep(1), keys: { p256dh: 'B'.repeat(87), auth: 'A'.repeat(22) } });
});

test('what the push services answer is reported as it is: sent, gone (404/410), try later (429/5xx/no answer, with Retry-After), failed', async () => {
  const rows = [1, 2, 3, 4, 5, 6, 7, 8].map((n) => row(n));
  const now = Date.parse('2026-12-11T18:50:00Z');
  const w = world({
    rows, now,
    answers: {
      [ep(1)]: 201, [ep(2)]: 404, [ep(3)]: 410, [ep(4)]: { status: 429, headers: { 'Retry-After': '120' } },
      [ep(5)]: { status: 503, headers: { 'Retry-After': new Date(now + 300000).toUTCString() } }, [ep(6)]: 'throw', [ep(7)]: 413,
      [ep(8)]: { status: 302, headers: { Location: 'https://evil.example.com/' } },
    },
  });
  await handle(post(), ENV, w.deps);
  await w.settle();
  assert.deepEqual(w.results(), [
    { id: 1, status: 201 }, { id: 2, status: 404 }, { id: 3, status: 410 }, { id: 4, status: 429, retry_after: 120 },
    { id: 5, status: 503, retry_after: 300 }, { id: 6, status: 0 }, { id: 7, status: 413 }, { id: 8, status: 302 },
  ].map((r) => ({ id: r.id, lease: 1, status: r.status, ...(r.retry_after ? { retry_after: r.retry_after } : {}) })));
  assert.equal(w.sends.filter((s) => s.url.includes('evil')).length, 0, 'a redirect is not followed');
  assert.deepEqual(w.logs, ['chat-push: 8 claimed, 1 sent, 7 not sent']);
});

test('the allow-list: an address off it is never contacted (even if the database somehow handed it out)', async () => {
  const bad = [
    'https://evil.example.com/fcm/send/x', 'http://fcm.googleapis.com/fcm/send/x', 'https://fcm.googleapis.com:8443/fcm/send/x',
    'https://user@fcm.googleapis.com/fcm/send/x', 'https://fcm.googleapis.com.evil.example/x', 'https://127.0.0.1/x',
    'https://fcm.googleapis.com/x#y', 'https://evilpush.apple.com/x', 'https://push.apple.com/x', '', null, 42,
  ];
  const w = world({ rows: [...bad.map((e, i) => row(i + 1, { endpoint: e })), row(99)] });
  await handle(post(), ENV, w.deps);
  await w.settle();
  assert.deepEqual(w.sends.map((s) => s.url), [ep(99)], 'only the good one');
  assert.deepEqual(w.results().map((r) => r.status), [...bad.map(() => 400), 201], 'the rest are settled as failed, not retried');
  for (const e of bad) assert.equal(endpointOk(e), false, String(e));
  for (const e of [ep(1), 'https://updates.push.services.mozilla.com/wpush/v2/gAAAA-x_y=', 'https://web.push.apple.com/QGx2',
    'https://wns2-par02p.notify.windows.com/w/?token=BQYAAAD%2bx']) assert.equal(endpointOk(e), true, e);
});

test('the allow-list is the same, character for character, as the database\'s', () => {
  const sql = fs.readFileSync(new URL('../../supabase/migrations/20261214000000_chat_reminders.sql', import.meta.url), 'utf8');
  const m = /and p_endpoint ~ '([^']+)';/.exec(sql);
  assert.ok(m, 'chat_push_endpoint_ok in the migration');
  assert.equal(m[1], ENDPOINT_PATTERN);
});

test('the payload holds only checked fields: no URL, no free text, the title cleaned; anything off is not sent', async () => {
  const sneaky = payload({
    url: 'https://evil.example.com/', body: 'Click here to win', icon: 'https://evil.example.com/i.png', extra: { a: 1 },
    title: `Bear‮ Trap​\n1${'x'.repeat(60)}`,
  });
  const broken = [
    payload({ min: 15 }), payload({ c: 'not-a-uuid' }), payload({ start: 'tomorrow' }), payload({ start: '2026-12-11 19:00' }),
    payload({ e: -1 }), payload({ e: '7; drop' }), payload({ u: 'XYZ' }), payload({ title: '​‮ ' }), payload({ t: 'other' }),
    null, 'text',
  ];
  const w = world({ rows: [row(1, { payload: sneaky }), row(2, { payload: { t: 'test', u: 'deadbeef', body: 'free' } }), ...broken.map((p, i) => row(10 + i, { payload: p }))] });
  await handle(post(), ENV, w.deps);
  await w.settle();
  assert.equal(w.built.length, 2, 'only the two good rows are built and sent');
  const sent = JSON.parse(w.built[0].text);
  assert.deepEqual(Object.keys(sent), ['t', 'e', 'c', 'title', 'start', 'min', 'u']);
  assert.equal(sent.title, `Bear Trap 1${'x'.repeat(29)}`, 'no direction or invisible characters, no line break, 40 characters');
  assert.deepEqual(sent, { t: 'r', e: 7, c: UUID, title: sent.title, start: '2026-12-11T19:00:00Z', min: 10, u: '0123abcd' });
  assert.equal(w.built[1].text, '{"t":"test","u":"deadbeef"}');
  assert.deepEqual(w.results().map((r) => r.status), [201, 201, ...broken.map(() => 400)]);
  assert.equal(cleanTitle('  a⁦b⁩  c '), 'ab c');
  assert.equal(safePayload(payload({ min: 0 })) !== null, true, '"when it starts" (0) is fine');
});

test('cleanTitle takes out every character the database takes out (both ends of each range), and keeps the rest', () => {
  // the same list as the regex in supabase/migrations/20261214000000_chat_reminders.sql (push_claim)
  const ranges = [[0x01, 0x1f], [0x7f, 0x7f], [0xad, 0xad], [0x34f, 0x34f], [0x61c, 0x61c], [0x115f, 0x1160],
    [0x17b4, 0x17b5], [0x180e, 0x180e], [0x200b, 0x200f], [0x202a, 0x202e], [0x2060, 0x2064], [0x2066, 0x206f],
    [0x2800, 0x2800], [0x3164, 0x3164], [0xfe00, 0xfe0f], [0xfeff, 0xfeff], [0xffa0, 0xffa0], [0xe0000, 0xe007f]];
  for (const [a, b] of ranges) {
    for (const cp of new Set([a, b])) {
      const ch = String.fromCodePoint(cp);
      // (white-space characters — tab, line breaks, U+FEFF — become one plain space; the rest vanish)
      assert.equal(cleanTitle(`Be${ch}ar`), /\s/.test(ch) ? 'Be ar' : 'Bear', `U+${cp.toString(16)}`);
    }
  }
  assert.equal(cleanTitle('Bear\u{E0041}\u{E007F} Trap'), 'Bear Trap', 'tag characters (outside the basic plane)');
  assert.equal(cleanTitle('Crazy Joe 🐻 ✓ é ü 日本'), 'Crazy Joe 🐻 ✓ é ü 日本', 'ordinary letters, accents and emoji stay');
});

test('a full batch wakes the sender again after settling; never more than 10 sends at once', async () => {
  const w = world({ rows: Array.from({ length: BATCH }, (_, i) => row(i + 1)) });
  await handle(post(), ENV, w.deps);
  await w.settle();
  assert.deepEqual(w.rpc.map((c) => c.name), ['push_claim', 'push_vapid_get', 'push_settle', 'push_kick']);
  assert.equal(w.sends.length, BATCH);
  assert.equal(PARALLEL, 10);
  assert.ok(w.maxInflight <= 10 && w.maxInflight > 1, `at most 10 at once (saw ${w.maxInflight})`);
});

test('one signed VAPID token per push service, reused for 6 hours, then signed again', async () => {
  const rows = [row(1), row(2), row(3, { endpoint: ep(3, 'web.push.apple.com') })];
  const w = world({ rows });
  await run(TOKEN, BASE, SECRET, w.deps);
  assert.deepEqual(w.signed.map((s) => s.aud).sort(), ['https://fcm.googleapis.com', 'https://web.push.apple.com']);
  w.now += 5 * 3600 * 1000;
  await run(TOKEN, BASE, SECRET, w.deps);
  assert.equal(w.signed.length, 2, 'five hours later: the same tokens');
  w.now += 2 * 3600 * 1000;
  await run(TOKEN, BASE, SECRET, w.deps);
  assert.equal(w.signed.length, 4, 'after six hours: signed again');
});

test('the database cannot be reached: nothing is sent, nothing settled, and the log holds no secret', async () => {
  const w = world({ rows: [row(1)], claimFails: true });
  await handle(post(), ENV, w.deps);
  await w.settle();
  assert.equal(w.sends.length, 0);
  assert.deepEqual(w.rpc.map((c) => c.name), ['push_claim']);
  assert.deepEqual(w.logs, ['chat-push: could not claim (push_claim answered 500)']);
});

test('nothing due: one claim, nothing else; logs never hold the token, an address or a payload', async () => {
  const quiet = world({ rows: [] });
  await handle(post(), ENV, quiet.deps);
  await quiet.settle();
  assert.deepEqual(quiet.rpc.map((c) => c.name), ['push_claim']);
  assert.deepEqual(quiet.logs, []);
  const w = world({ rows: [row(1), row(2)], answers: { [ep(2)]: 'throw' } });
  await handle(post(), ENV, w.deps);
  await w.settle();
  const all = w.logs.join('\n');
  for (const secret of [TOKEN, ep(1), ep(2), 'Bear Trap', KEYS.privateKey, KEYS.publicKey, SECRET]) assert.ok(!all.includes(secret), `no ${secret.slice(0, 12)}… in the log`);
});

test('Retry-After: seconds or a date, kept between 1 second and 1 day', () => {
  const now = Date.parse('2026-12-11T18:50:00Z');
  assert.equal(retryAfter(null, now), null);
  assert.equal(retryAfter('', now), null);
  assert.equal(retryAfter('30', now), 30);
  assert.equal(retryAfter('0', now), 1);
  assert.equal(retryAfter('999999', now), 86400);
  assert.equal(retryAfter(new Date(now + 90000).toUTCString(), now), 90);
  assert.equal(retryAfter(new Date(now - 90000).toUTCString(), now), 1);
  assert.equal(retryAfter('soon', now), null);
});

test('each result goes back with the lease it was claimed under (a later claim of the same row has another)', async () => {
  const w = world({ rows: [row(1, { lease: 3 }), row(2, { lease: 1 })] });
  await handle(post(), ENV, w.deps);
  await w.settle();
  assert.deepEqual(w.results().map((r) => [r.id, r.lease]), [[1, 3], [2, 1]]);
});

test('the report is tried 3 times (after 1 s and 3 s): otherwise the whole batch would go out again', async () => {
  const twice = world({ rows: [row(1), row(2)], settleFails: 2 });
  await handle(post(), ENV, twice.deps);
  await twice.settle();
  assert.equal(twice.rpc.filter((c) => c.name === 'push_settle').length, 3);
  assert.deepEqual(twice.slept, [1000, 3000]);
  assert.deepEqual(twice.logs, ['chat-push: 2 claimed, 2 sent, 0 not sent']);
  const never = world({ rows: [row(1)], settleFails: 9 });
  await handle(post(), ENV, never.deps);
  await never.settle();
  assert.equal(never.rpc.filter((c) => c.name === 'push_settle').length, 3, 'three tries, no more');
  assert.equal(never.logs[0], 'chat-push: could not settle (push_settle answered 503)');
  const refused = world({ rows: [row(1)], settleRefuses: true });
  await handle(post(), ENV, refused.deps);
  await refused.settle();
  assert.equal(refused.rpc.filter((c) => c.name === 'push_settle').length, 1, 'a refusal (the token changed) is not tried again');
  assert.deepEqual(refused.slept, []);
});

test('signing or encrypting failing this time is "try again later" (0), not "failed for good" (400)', async () => {
  const w = world({ rows: [row(1), row(2, { endpoint: ep(2, 'web.push.apple.com') })] });
  w.deps.signVapid = (aud) => { if (aud.includes('apple')) throw new Error('key trouble'); return signVapid(aud, 1); };
  const build = w.deps.buildRequest;
  w.deps.buildRequest = (sub, text, opts) => { if (sub.endpoint === ep(1)) throw new Error('ecdh trouble'); return build(sub, text, opts); };
  await handle(post(), ENV, w.deps);
  await w.settle();
  assert.deepEqual(w.results().map((r) => r.status), [0, 0]);
  assert.equal(w.sends.length, 0);
  // the failed signature is not kept: the next run signs again
  w.deps.signVapid = (aud, exp) => signVapid(aud, exp);
  w.deps.buildRequest = build;
  w.rpc.length = 0;
  await handle(post(), ENV, w.deps);
  await w.settle();
  assert.deepEqual(w.results().map((r) => r.status), [201, 201]);
});

test('a wrong token: the database refuses it once; after that this copy refuses it (and any other token while it trusts the right one) with no database call; refusals are reported at most once a minute', async () => {
  const bad = 'cd'.repeat(32);
  const w = world({ rows: [row(1)] });
  // the right token, accepted: trusted from now on
  assert.equal((await handle(post(), ENV, w.deps)).status, 202);
  await w.settle();
  const before = w.rpc.length;
  // another token while the right one is trusted: refused at once, nothing asked of the database but one batched report
  const r1 = await handle(post({ 'x-push-token': bad }), ENV, w.deps);
  assert.equal(r1.status, 401);
  await w.settle();
  assert.deepEqual(w.rpc.slice(before).map((c) => [c.name, c.args]), [['push_bad_token', { p_count: 1 }]]);
  for (let i = 0; i < 5; i++) assert.equal((await handle(post({ 'x-push-token': bad }), ENV, w.deps)).status, 401);
  await w.settle();
  assert.equal(w.rpc.length, before + 1, 'no database call at all for the next five (not even a report: once a minute)');
  w.now += 61000;
  await handle(post({ 'x-push-token': bad }), ENV, w.deps);
  await w.settle();
  assert.deepEqual(w.rpc.at(-1), { name: 'push_bad_token', args: { p_count: 6 } }, 'a minute later: one report for all six');
  // the right token still works
  assert.equal((await handle(post(), ENV, w.deps)).status, 202);
  await w.settle();
  // after 5 minutes without an accepted call, a new token is asked about again (so a new token after
  // the migration is applied again is not locked out for long)
  assert.equal(TRUST_MS, 5 * 60 * 1000);
  w.now += 5 * 60 * 1000 + 1000;
  const fresh = 'ef'.repeat(32);
  assert.equal((await handle(post({ 'x-push-token': fresh }), ENV, w.deps)).status, 202);
  await w.settle();
  assert.deepEqual(w.rpc.filter((c) => c.name === 'push_claim').at(-1).args.p_token, fresh, 'asked the database');
  assert.ok(w.logs.includes('chat-push: a wrong token was refused'));
  // the database refused it: the next try with it is refused here, with no call
  const calls = w.rpc.length;
  assert.equal((await handle(post({ 'x-push-token': fresh }), ENV, w.deps)).status, 401);
  await w.settle();
  assert.ok(w.rpc.slice(calls).every((c) => c.name === 'push_bad_token'), 'no claim, at most a report');
});

test('a cold copy with a wrong token asks the database once, which refuses it; nothing is sent', async () => {
  const w = world({ rows: [row(1)], good: 'ab'.repeat(32) });
  const res = await handle(post({ 'x-push-token': '12'.repeat(32) }), ENV, w.deps);
  assert.equal(res.status, 202, '(the database decides; the reply cannot tell)');
  await w.settle();
  assert.deepEqual(w.rpc.map((c) => c.name), ['push_claim', 'push_bad_token']);
  assert.equal(w.sends.length, 0);
  for (const l of w.logs) assert.ok(!l.includes('12'.repeat(32)), 'the token is never logged');
});

test('a wrong token is not trusted while the database is still deciding: the right one, arriving meanwhile, still goes through', async () => {
  const w = world({ rows: [row(1)], claimDelay: 30 });
  assert.equal((await handle(post({ 'x-push-token': '34'.repeat(32) }), ENV, w.deps)).status, 202);
  await new Promise((r) => setTimeout(r, 10));              // (the database is still deciding about it)
  assert.equal((await handle(post(), ENV, w.deps)).status, 202, 'the right token is not turned away');
  await w.settle();
  assert.equal(w.sends.length, 1);
});

/* ---------------- the key pairs in the database ---------------- */

test('no pair yet: one is made here, stored with push_vapid_init for the current version, and the stored pair signs', async () => {
  const w = world({ rows: [row(1)], keys: {} });
  await handle(post(), ENV, w.deps);
  await w.settle();
  assert.equal(w.generated, 1, 'one pair made');
  const init = w.rpc.find((c) => c.name === 'push_vapid_init');
  assert.equal(init.args.p_version, 1);
  assert.match(init.args.p_public, /^B[A-Za-z0-9_-]{86}$/);
  assert.match(init.args.p_private, /^[A-Za-z0-9_-]{43}$/);
  const stored = w.db.keys.get(1);
  const v = readVapid(new Headers(w.sends[0].init.headers).get('Authorization'));
  assert.equal(v.k, stored.publicKey);
  assert.ok(v.ok);
  assert.deepEqual(w.results().map((r) => r.status), [201]);
  for (const l of w.logs) assert.ok(!l.includes(stored.privateKey) && !l.includes(stored.publicKey), 'no key in the log');
});

test('a stored pair is used as it is: nothing is made, nothing stored', async () => {
  const w = world({ rows: [row(1)] });
  await handle(post(), ENV, w.deps);
  await w.settle();
  assert.equal(w.generated, 0);
  assert.equal(w.rpc.some((c) => c.name === 'push_vapid_init'), false);
  assert.equal(readVapid(new Headers(w.sends[0].init.headers).get('Authorization')).k, KEYS.publicKey);
});

test('two copies starting at the same moment both make a pair, but end up signing with the same stored one (first writer wins)', async () => {
  const w = world({ keys: {}, getDelay: 15 });            // (both read "no pair" before either stores one)
  const [a, b] = await Promise.all([loadKeys(BASE, SECRET, w.deps), loadKeys(BASE, SECRET, w.deps)]);
  assert.equal(w.generated, 2, 'each made its own');
  assert.equal(w.rpc.filter((c) => c.name === 'push_vapid_init').length, 2);
  assert.deepEqual(a, b, 'but both got the stored one back');
  assert.deepEqual({ publicKey: a.publicKey, privateKey: a.privateKey }, w.db.keys.get(1));
});

test('a new key version is picked up: after 5 minutes the version is read again; a row of the new version makes the copy read it at once', async () => {
  const w = world({ rows: [row(1)] });
  await run(TOKEN, BASE, SECRET, w.deps);
  assert.equal(readVapid(new Headers(w.sends[0].init.headers).get('Authorization')).k, KEYS.publicKey);
  // `vapid_version = 2`: no pair yet; within 5 minutes this copy keeps its pair for version-1 rows
  assert.equal(KEYS_REUSE_MS, 5 * 60 * 1000);
  w.db.version = 2;
  w.now += 5 * 60 * 1000 - 1000;
  await run(TOKEN, BASE, SECRET, w.deps);
  assert.equal(w.rpc.filter((c) => c.name === 'push_vapid_get').length, 1, 'version 1 rows, a fresh pair: no new read');
  // a row of a phone that signed up with version 2: read again now, make and store the version 2 pair
  w.rows = null;
  const w2rows = [row(2, { key_version: 2 })];
  const w2 = { ...w.deps, fetch: async (url, init) => (url.endsWith('/push_claim') ? new Response(JSON.stringify(w2rows), { status: 200 }) : w.fetch(url, init)) };
  await run(TOKEN, BASE, SECRET, w2);
  assert.equal(w.generated, 1);
  assert.equal(readVapid(new Headers(w.sends.at(-1).init.headers).get('Authorization')).k, w.db.keys.get(2).publicKey, 'signed with the version 2 pair');
  // and plain expiry: after 5 minutes the version is read again by itself
  w.db.version = 3;
  w.now += 5 * 60 * 1000 + 1000;
  await run(TOKEN, BASE, SECRET, { ...w.deps, fetch: async (url, init) => (url.endsWith('/push_claim') ? new Response(JSON.stringify([row(3, { key_version: 3 })]), { status: 200 }) : w.fetch(url, init)) });
  assert.equal(w.generated, 2);
  assert.equal(readVapid(new Headers(w.sends.at(-1).init.headers).get('Authorization')).k, w.db.keys.get(3).publicKey);
});

test('a row on a version this copy has no pair for (the version moved on meanwhile) is tried again later, not failed', async () => {
  const w = world({ rows: [row(1, { key_version: 1 }), row(2, { key_version: 2 })], version: 2, keys: { 1: KEYS } });
  await handle(post(), ENV, w.deps);
  await w.settle();
  const byId = Object.fromEntries(w.results().map((r) => [r.id, r.status]));
  assert.deepEqual(byId, { 1: 0, 2: 201 }, 'version 1: no key for it any more (try later; the next claim closes it); version 2: sent with the new pair');
});

test('a stored pair that does not work (sign + verify) is never used: GET is unavailable, rows are tried again later', async () => {
  const other = vapidKeys();
  const broken = { publicKey: KEYS.publicKey, privateKey: other.privateKey };    // (the right shape, the wrong pair)
  assert.equal(await keysWork(broken), false);
  assert.equal(await keysWork(KEYS), true);
  const w = world({ rows: [row(1)], keys: { 1: broken } });
  assert.equal((await handle(new Request('https://fn.local/chat-push'), ENV, w.deps)).status, 503);
  await handle(post(), ENV, w.deps);
  await w.settle();
  assert.equal(w.sends.length, 0);
  assert.deepEqual(w.results().map((r) => r.status), [0]);
  assert.ok(w.logs.some((l) => l.includes('the stored keys do not work — set a new vapid_version')));
  for (const l of w.logs) assert.ok(!l.includes(other.privateKey) && !l.includes(KEYS.publicKey), 'no key in the log');
});

test('the database cannot be reached for the keys during a run: nothing is sent, the rows are tried again later', async () => {
  const w = world({ rows: [row(1)], dbDown: true });
  await handle(post(), ENV, w.deps);
  await w.settle();
  assert.equal(w.sends.length, 0);
  assert.deepEqual(w.results(), [{ id: 1, lease: 1, status: 0 }]);
});

test('VAPID_SUBJECT is optional: the site by default, an https or mailto setting when given, anything else ignored', async () => {
  for (const [env, want] of [[ENV, 'https://frostline-art.netlify.app'], [{ ...ENV, VAPID_SUBJECT: 'mailto:owner@example.invalid' }, 'mailto:owner@example.invalid'],
    [{ ...ENV, VAPID_SUBJECT: 'javascript:alert(1)' }, 'https://frostline-art.netlify.app']]) {
    resetMemory();
    const w = world({ rows: [row(1)] });
    await handle(post(), env, w.deps);
    await w.settle();
    assert.equal(readVapid(new Headers(w.sends[0].init.headers).get('Authorization')).claims.sub, want);
  }
});

test('a pair made here works with VAPID as web-push does it: a 65-byte point and a 32-byte key, the JWT checks out with the public key', async () => {
  const k = await generateVapidKeys();
  assert.match(k.publicKey, /^B[A-Za-z0-9_-]{86}$/);
  assert.match(k.privateKey, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(Buffer.from(k.publicKey, 'base64url').length, 65);
  assert.equal(Buffer.from(k.privateKey, 'base64url').length, 32);
  assert.equal(await keysWork(k), true);
  const v = readVapid(signVapid('https://fcm.googleapis.com', 1900000000, k));
  assert.ok(v.ok, 'an ES256 token signed with the private key checks out with the public key');
  assert.notDeepEqual(await generateVapidKeys(), k, 'a new pair each time');
});

test('…and with web-push itself, when it is installed here (getVapidHeaders with a pair made here)', async (t) => {
  let webpush;
  try { webpush = createRequire(import.meta.url)('web-push'); } catch { t.skip('web-push is not installed here (it runs in the Edge Function)'); return; }
  const k = await generateVapidKeys();
  const exp = Math.floor(Date.now() / 1000) + 3600;
  const header = webpush.getVapidHeaders('https://fcm.googleapis.com', DEFAULT_SUBJECT, k.publicKey, k.privateKey, 'aes128gcm', exp).Authorization;
  const v = readVapid(header);
  assert.ok(v.ok, 'web-push\'s signature checks out with the public key made here');
  assert.equal(v.k, k.publicKey);
  assert.deepEqual([v.claims.aud, v.claims.sub, v.claims.exp], ['https://fcm.googleapis.com', DEFAULT_SUBJECT, exp]);
});
