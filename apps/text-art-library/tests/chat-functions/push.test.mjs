// Tests for supabase/functions/chat-push/handler.ts (the phone-reminder sender) with the
// database RPCs, the push services and web-push all faked. The VAPID keys are throwaway ones
// made here, at test time. Run:
//   node --experimental-strip-types --test tests/chat-functions/*.test.mjs
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import {
  handle, run, BATCH, PARALLEL, ENDPOINT_PATTERN, endpointOk, safePayload, cleanTitle, retryAfter, resetMemory, TRUST_MS,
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
const ENV = {
  SUPABASE_URL: BASE, SUPABASE_SECRET_KEYS: JSON.stringify({ default: SECRET }),
  VAPID_PUBLIC_KEY: KEYS.publicKey, VAPID_PRIVATE_KEY: KEYS.privateKey, VAPID_SUBJECT: 'https://frostline-art.netlify.app',
};
/** A real ES256 VAPID token (what web-push's getVapidHeaders makes), signed with the throwaway key. */
function signVapid(audience, exp) {
  const part = (o) => b64u(JSON.stringify(o));
  const data = `${part({ typ: 'JWT', alg: 'ES256' })}.${part({ aud: audience, exp, sub: ENV.VAPID_SUBJECT })}`;
  const sig = crypto.sign('sha256', Buffer.from(data), { key: KEYS.keyObject, dsaEncoding: 'ieee-p1363' });
  return `vapid t=${data}.${b64u(sig)}, k=${KEYS.publicKey}`;
}

const UUID = '11111111-2222-4333-8444-555555555555';
const ep = (n, host = 'fcm.googleapis.com') => `https://${host}/fcm/send/dev${n}:APA91bH-x${n}`;
const payload = (extra = {}) => ({ t: 'r', e: 7, c: UUID, title: 'Bear Trap 1', start: '2026-12-11T19:00:00Z', min: 10, u: '0123abcd', ...extra });
const row = (n, extra = {}) => ({ queue_id: n, endpoint: ep(n), p256dh: 'B'.repeat(87), auth: 'A'.repeat(22), payload: payload(), ttl: 600, topic: `topic${n}`, lease: 1, ...extra });

/** The database (RPCs) and the push services, faked. answers: endpoint → status | 'throw' | { status, headers }. */
function world({ rows = [], answers = {}, claimFails = false, settleFails = 0, settleRefuses = false, claimDelay = 0, good = TOKEN, now = Date.parse('2026-12-11T18:50:00Z') } = {}) {
  const w = { rpc: [], sends: [], built: [], logs: [], signed: [], pending: [], slept: [], inflight: 0, maxInflight: 0, now, settleFails };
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
    signVapid: (aud, exp) => { w.signed.push({ aud, exp }); return signVapid(aud, exp); },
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
  for (const env of [{ ...ENV, SUPABASE_SECRET_KEYS: undefined }, { ...ENV, SUPABASE_URL: '' }, { ...ENV, VAPID_PRIVATE_KEY: '' },
    { ...ENV, VAPID_SUBJECT: undefined }, { ...ENV, VAPID_PUBLIC_KEY: 'short' }]) {
    const res = await handle(post(), env, w.deps);
    assert.equal(res.status, 500);
  }
  await w.settle();
  assert.equal(w.rpc.length, 0);
});

test('GET hands out the public key (and only that) for phones to subscribe with', async () => {
  const w = world();
  const res = await handle(new Request('https://fn.local/chat-push'), ENV, w.deps);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('Access-Control-Allow-Origin'), '*');
  assert.match(res.headers.get('Cache-Control'), /max-age=3600/);
  const body = await res.json();
  assert.deepEqual(body, { publicKey: KEYS.publicKey, version: 1 });
  assert.ok(!JSON.stringify(body).includes(KEYS.privateKey), 'never the private key');
  assert.deepEqual(await (await handle(new Request('https://fn.local/c'), { ...ENV, VAPID_VERSION: '2' }, w.deps)).json(), { publicKey: KEYS.publicKey, version: 2 });
  const none = await handle(new Request('https://fn.local/c'), { ...ENV, VAPID_PUBLIC_KEY: undefined }, w.deps);
  assert.equal(none.status, 503);
  assert.equal(w.rpc.length, 0);
});

test('a run: 202 at once, then claim → send each → settle, with the token, the server key and the VAPID header', async () => {
  const w = world({ rows: [row(1), row(2), row(3, { endpoint: ep(3, 'web.push.apple.com') })] });
  const res = await handle(post(), ENV, w.deps);
  assert.equal(res.status, 202, 'answers before the work is done');
  assert.equal(w.sends.length, 0);
  assert.equal(w.pending.length, 1, 'the work goes on in the background');
  await w.settle();
  assert.deepEqual(w.rpc.map((c) => c.name), ['push_claim', 'push_settle'], 'no push_kick: the batch was not full');
  assert.deepEqual(w.rpc[0].args, { p_token: TOKEN, p_limit: BATCH });
  assert.equal(w.rpc[1].args.p_token, TOKEN);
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
    // the VAPID token: for this push service, valid for 12 hours, signed with our key
    const m = /^vapid t=([^.]+)\.([^.]+)\.([^,]+), k=(.+)$/.exec(h.get('Authorization'));
    assert.ok(m, 'a vapid Authorization header');
    const claims = JSON.parse(Buffer.from(m[2], 'base64url'));
    assert.equal(claims.aud, new URL(s.url).origin);
    assert.equal(claims.sub, 'https://frostline-art.netlify.app');
    assert.equal(claims.exp, Math.floor(w.now / 1000) + 12 * 3600);
    assert.equal(m[4], KEYS.publicKey);
    assert.ok(crypto.verify('sha256', Buffer.from(`${m[1]}.${m[2]}`), { key: KEYS.publicObject, dsaEncoding: 'ieee-p1363' }, Buffer.from(m[3], 'base64url')));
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

test('a full batch wakes the sender again after settling; never more than 10 sends at once', async () => {
  const w = world({ rows: Array.from({ length: BATCH }, (_, i) => row(i + 1)) });
  await handle(post(), ENV, w.deps);
  await w.settle();
  assert.deepEqual(w.rpc.map((c) => c.name), ['push_claim', 'push_settle', 'push_kick']);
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
  for (const secret of [TOKEN, ep(1), ep(2), 'Bear Trap', KEYS.privateKey, SECRET]) assert.ok(!all.includes(secret), `no ${secret.slice(0, 12)}… in the log`);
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
