// Tests for supabase/functions/chat-account/handler.ts against a fake Supabase
// (Auth admin API + the REST endpoints it reads). Run:
//   node --test tests/chat-functions/*.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { handle, serverKey, EMAIL_DOMAIN, addressKey } from '../../supabase/functions/chat-account/handler.ts';

const BASE = 'https://proj.supabase.co';
const SECRET = 'sb_secret_test_key';
const ENV = { SUPABASE_URL: BASE, SUPABASE_SECRET_KEYS: JSON.stringify({ default: SECRET }) };
const ADMIN = '00000000-0000-4000-8000-00000000000a';
const MEMBER = '00000000-0000-4000-8000-00000000000b';

// A small in-memory Supabase: invites, profiles, logins, and the invite trigger.
function fakeSupabase({ key = SECRET } = {}) {
  const db = {
    invites: new Map([
      ['GOODCODE', { use_count: 0, max_uses: 1, revoked_at: null, expires_at: null }],
      ['USEDCODE', { use_count: 1, max_uses: 1, revoked_at: null, expires_at: null }],
      ['REVOKED1', { use_count: 0, max_uses: 1, revoked_at: '2026-01-01T00:00:00Z', expires_at: null }],
      ['EXPIRED1', { use_count: 0, max_uses: 1, revoked_at: null, expires_at: '2020-01-01T00:00:00Z' }],
      ['TEAMCODE', { use_count: 3, max_uses: 25, revoked_at: null, expires_at: null }],
      ['TEAMFULL', { use_count: 25, max_uses: 25, revoked_at: null, expires_at: null }],
      ['JOINLINK', { use_count: 2, max_uses: 100, revoked_at: null, expires_at: null, kind: 'join' }],
      ['STARTICE', { use_count: 0, max_uses: 1, revoked_at: null, expires_at: null, kind: 'alliance' }],
    ]),
    // what chat_link_info answers (only live join / "New alliance" codes)
    links: new Map([
      ['JOINLINK', { kind: 'join', name: 'Wolves', tag: 'iCe', state: 1234, approval: true }],
      ['STARTICE', { kind: 'alliance', name: 'Bears', tag: null, state: null, approval: false }],
    ]),
    hits: [],          // edge_hit buckets asked for
    deny: null,        // a bucket prefix edge_hit refuses (a rate limit reached)
    limitsDown: false, // edge_hit itself failing
    profiles: new Map([
      [ADMIN, { id: ADMIN, username: 'alice', is_admin: true }],
      [MEMBER, { id: MEMBER, username: 'bob', is_admin: false }],
    ]),
    users: new Map([
      [ADMIN, { id: ADMIN, email: `alice@${EMAIL_DOMAIN}`, password: 'alicepass1' }],
      [MEMBER, { id: MEMBER, email: `bob@${EMAIL_DOMAIN}`, password: 'bobpass12' }],
    ]),
    tokens: new Map([['admin-token', ADMIN], ['member-token', MEMBER]]),
    calls: [],
    failNext: null,
  };
  const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  async function fetchFn(url, init = {}) {
    const u = new URL(url);
    const headers = new Headers(init.headers || {});
    const method = (init.method || 'GET').toUpperCase();
    db.calls.push({ method, path: u.pathname + u.search, headers, body: init.body });
    if (u.pathname === '/rest/v1/rpc/edge_hit') {
      const b = JSON.parse(init.body);
      db.hits.push(b);
      if (db.limitsDown) return reply(500, { msg: 'down' });
      return reply(200, !(db.deny && b.p_bucket.startsWith(db.deny)));
    }
    if (db.failNext) { const f = db.failNext; db.failNext = null; if (f === 'throw') throw new Error('network down'); return reply(f, { msg: 'upstream error' }); }
    assert.equal(u.origin, BASE, 'only talks to the project');
    if (u.pathname === '/auth/v1/user') {
      const id = db.tokens.get((headers.get('Authorization') || '').replace('Bearer ', ''));
      return id ? reply(200, { id }) : reply(401, { msg: 'invalid JWT' });
    }
    // every other call must carry the server key, and a new-style key only on apikey
    assert.equal(headers.get('apikey'), key, 'server key on the apikey header');
    if (key.startsWith('sb_')) assert.equal(headers.get('Authorization'), null, 'new keys never go on Authorization');
    else assert.equal(headers.get('Authorization'), `Bearer ${key}`, 'legacy keys also go on Authorization');
    const eq = (name) => { const v = u.searchParams.get(name); return v?.startsWith('eq.') ? v.slice(3) : null; };
    if (u.pathname === '/rest/v1/rpc/chat_link_info') {
      const info = db.links.get(JSON.parse(init.body).p_code);
      return reply(200, info ? [info] : []);
    }
    if (u.pathname === '/rest/v1/invites') {
      const row = db.invites.get(eq('code'));
      return reply(200, row ? [row] : []);
    }
    if (u.pathname === '/rest/v1/profiles') {
      const rows = [...db.profiles.values()].filter((p) => (eq('id') ? p.id === eq('id') : p.username === eq('username')));
      const cols = (u.searchParams.get('select') || 'id').split(',');
      return reply(200, rows.map((p) => Object.fromEntries(cols.map((c) => [c, p[c]]))));
    }
    if (u.pathname === '/auth/v1/admin/users' && method === 'POST') {
      const b = JSON.parse(init.body);
      if ([...db.users.values()].some((x) => x.email === b.email)) return reply(422, { code: 422, error_code: 'email_exists', msg: 'A user with this email address has already been registered' });
      const inv = db.invites.get(b.user_metadata?.invite);
      if (!inv || inv.use_count >= inv.max_uses) return reply(500, { code: 500, error_code: 'unexpected_failure', msg: 'Database error creating new user' });
      const id = crypto.randomUUID();
      inv.use_count += 1;
      db.users.set(id, { id, email: b.email, password: b.password, confirmed: b.email_confirm, meta: b.user_metadata });
      db.profiles.set(id, { id, username: b.email.split('@')[0], is_admin: false });
      return reply(200, { id, email: b.email });
    }
    const m = u.pathname.match(/^\/auth\/v1\/admin\/users\/([0-9a-f-]{36})$/);
    if (m && method === 'PUT') { db.users.get(m[1]).password = JSON.parse(init.body).password; return reply(200, { id: m[1] }); }
    if (m && method === 'DELETE') { db.users.delete(m[1]); db.profiles.delete(m[1]); return reply(200, {}); }
    return reply(404, { msg: `unexpected ${method} ${u.pathname}` });
  }
  return { db, fetchFn };
}

function post(body, token) {
  return new Request(`${BASE}/functions/v1/chat-account`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}
async function call(body, { token, env = ENV, sb = fakeSupabase() } = {}) {
  const res = await handle(post(body, token), env, sb.fetchFn);
  return { res, data: await res.json(), sb };
}

test('CORS preflight and method checks', async () => {
  const sb = fakeSupabase();
  const pre = await handle(new Request(`${BASE}/x`, { method: 'OPTIONS' }), ENV, sb.fetchFn);
  assert.equal(pre.status, 200);
  assert.equal(pre.headers.get('Access-Control-Allow-Origin'), '*');
  assert.match(pre.headers.get('Access-Control-Allow-Headers'), /apikey/);
  const get = await handle(new Request(`${BASE}/x`), ENV, sb.fetchFn);
  assert.equal(get.status, 405);
  assert.equal(sb.db.calls.length, 0, 'nothing reaches Supabase');
});

test('sign-up with a valid invite makes a confirmed username account', async () => {
  const { res, data, sb } = await call({ action: 'signup', invite: ' good-code ', username: '  Carol_1 ', password: 'longenough', displayName: '  Carol   W ' });
  assert.equal(res.status, 200, JSON.stringify(data));
  assert.deepEqual(data, { ok: true, username: 'carol_1' });
  const user = [...sb.db.users.values()].find((u) => u.email === `carol_1@${EMAIL_DOMAIN}`);
  assert.ok(user, 'login created with the placeholder address');
  assert.equal(user.confirmed, true, 'no confirmation email needed');
  assert.deepEqual(user.meta, { invite: 'GOODCODE', display_name: 'Carol W' });
  assert.equal(sb.db.invites.get('GOODCODE').use_count, 1, 'invite used up');
  assert.equal(res.headers.get('Access-Control-Allow-Origin'), '*');
});

test('sign-up refuses bad input before asking Supabase', async () => {
  for (const [body, field] of [
    [{ invite: 'short', username: 'carol', password: 'longenough' }, 'invite'],
    [{ invite: 'GOODCODE', username: 'ca', password: 'longenough' }, 'username'],
    [{ invite: 'GOODCODE', username: 'carol!', password: 'longenough' }, 'username'],
    [{ invite: 'GOODCODE', username: 'carol', password: 'short' }, 'password'],
    [{ invite: 'GOODCODE', username: 'carol', password: 'é'.repeat(40) }, 'password'],
  ]) {
    const { res, data, sb } = await call({ action: 'signup', ...body });
    assert.equal(res.status, 400, JSON.stringify(body));
    assert.equal(data.field, field);
    assert.equal(sb.db.calls.length, 0, 'no Supabase call for bad input');
  }
});

test('a code for several people keeps working until its last use', async () => {
  const sb = fakeSupabase();
  const { res } = await call({ action: 'signup', invite: 'TEAMCODE', username: 'teammate', password: 'longenough' }, { sb });
  assert.equal(res.status, 200);
  assert.equal(sb.db.invites.get('TEAMCODE').use_count, 4);
  const full = await call({ action: 'signup', invite: 'TEAMFULL', username: 'toolate', password: 'longenough' });
  assert.equal(full.res.status, 400);
  assert.equal(full.data.field, 'invite');
});

test('sign-up explains used, cancelled and expired invites', async () => {
  for (const invite of ['USEDCODE', 'REVOKED1', 'EXPIRED1', 'NOSUCHCD']) {
    const { res, data, sb } = await call({ action: 'signup', invite, username: 'carol', password: 'longenough' });
    assert.equal(res.status, 400, invite);
    assert.equal(data.field, 'invite');
    assert.match(data.error, /not valid/);
    assert.ok(!sb.db.calls.some((c) => c.path.startsWith('/auth/v1/admin')), 'no account attempt');
  }
});

test('sign-up reports a taken username (checked first, and on a race)', async () => {
  let { res, data } = await call({ action: 'signup', invite: 'GOODCODE', username: 'bob', password: 'longenough' });
  assert.equal(res.status, 409);
  assert.equal(data.field, 'username');
  // a race: the name was free when checked, then Auth says the address exists
  const sb = fakeSupabase();
  sb.db.users.set('x', { id: 'x', email: `dave@${EMAIL_DOMAIN}` });
  ({ res, data } = await call({ action: 'signup', invite: 'GOODCODE', username: 'dave', password: 'longenough' }, { sb }));
  assert.equal(res.status, 409);
  assert.equal(data.field, 'username');
});

test('sign-up turns a refused account (the database gate) into a plain message', async () => {
  const sb = fakeSupabase();
  const orig = sb.fetchFn;
  let first = true;
  const racing = async (url, init) => {
    // the invite looks fine when checked, but is used by someone else a moment later
    if (String(url).includes('/auth/v1/admin/users') && first) { first = false; sb.db.invites.get('GOODCODE').use_count = 1; }
    return orig(url, init);
  };
  const res = await handle(post({ action: 'signup', invite: 'GOODCODE', username: 'erin', password: 'longenough' }), ENV, racing);
  const data = await res.json();
  assert.equal(res.status, 400);
  assert.match(data.error, /could not be made/);
});

test('the server key: new secret key preferred, legacy key as fallback (with both headers)', async () => {
  assert.equal(serverKey({ SUPABASE_SECRET_KEYS: JSON.stringify({ default: 'sb_secret_x' }), SUPABASE_SERVICE_ROLE_KEY: 'legacy' }), 'sb_secret_x');
  assert.equal(serverKey({ SUPABASE_SECRET_KEYS: 'not json', SUPABASE_SERVICE_ROLE_KEY: 'legacy' }), 'legacy');
  assert.throws(() => serverKey({}));
  const legacy = 'eyJhbGciOiJIUzI1NiJ9.legacy.sig';
  const sb = fakeSupabase({ key: legacy });
  const { res } = await call({ action: 'signup', invite: 'GOODCODE', username: 'fred', password: 'longenough' },
    { env: { SUPABASE_URL: BASE, SUPABASE_SERVICE_ROLE_KEY: legacy }, sb });
  assert.equal(res.status, 200);
  const { res: bad } = await call({ action: 'signup' }, { env: { SUPABASE_URL: BASE } });
  assert.equal(bad.status, 500);
});

test('admin actions need a signed-in admin', async () => {
  const body = { action: 'reset_password', userId: MEMBER, password: 'newpass123' };
  for (const [token, status] of [[undefined, 401], ['sb_publishable_abc', 401], ['garbage', 401], ['member-token', 403]]) {
    const { res, sb } = await call(body, { token });
    assert.equal(res.status, status, String(token));
    assert.equal(sb.db.users.get(MEMBER).password, 'bobpass12', 'password unchanged');
  }
});

test('an admin can reset a member\'s password', async () => {
  const { res, data, sb } = await call({ action: 'reset_password', userId: MEMBER, password: 'newpass123' }, { token: 'admin-token' });
  assert.equal(res.status, 200, JSON.stringify(data));
  assert.equal(sb.db.users.get(MEMBER).password, 'newpass123');
  let r = await call({ action: 'reset_password', userId: MEMBER, password: 'short' }, { token: 'admin-token' });
  assert.equal(r.res.status, 400);
  r = await call({ action: 'reset_password', userId: ADMIN, password: 'newpass123' }, { token: 'admin-token' });
  assert.equal(r.res.status, 400, 'not your own (use settings)');
  r = await call({ action: 'reset_password', userId: '00000000-0000-4000-8000-0000000000ff', password: 'newpass123' }, { token: 'admin-token' });
  assert.equal(r.res.status, 404);
  r = await call({ action: 'reset_password', userId: 'not-a-uuid', password: 'newpass123' }, { token: 'admin-token' });
  assert.equal(r.res.status, 400);
});

test('an admin can remove a member, but not themselves', async () => {
  const { res, sb } = await call({ action: 'remove_member', userId: MEMBER }, { token: 'admin-token' });
  assert.equal(res.status, 200);
  assert.equal(sb.db.users.has(MEMBER), false);
  const self = await call({ action: 'remove_member', userId: ADMIN }, { token: 'admin-token' });
  assert.equal(self.res.status, 400);
  assert.equal(self.sb.db.users.has(ADMIN), true);
  const notAdmin = await call({ action: 'remove_member', userId: ADMIN }, { token: 'member-token' });
  assert.equal(notAdmin.res.status, 403);
  assert.equal(notAdmin.sb.db.users.has(ADMIN), true);
});

test('an admin cannot reset or remove another admin (demote them first)', async () => {
  const sb = fakeSupabase();
  const other = '00000000-0000-4000-8000-00000000000c';
  sb.db.profiles.set(other, { id: other, username: 'carol', is_admin: true });
  sb.db.users.set(other, { id: other, email: `carol@${EMAIL_DOMAIN}`, password: 'carolpass' });
  let r = await call({ action: 'reset_password', userId: other, password: 'newpass123' }, { token: 'admin-token', sb });
  assert.equal(r.res.status, 400);
  assert.match(r.data.error, /admin rights first/);
  r = await call({ action: 'remove_member', userId: other }, { token: 'admin-token', sb });
  assert.equal(r.res.status, 400);
  assert.equal(sb.db.users.get(other).password, 'carolpass');
  assert.ok(sb.db.users.has(other));
});

test('the size limit holds even when no length header is sent', async () => {
  const sb = fakeSupabase();
  const big = JSON.stringify({ action: 'signup', invite: 'GOODCODE', username: 'zed', password: 'x'.repeat(9000) });
  const stream = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode(big)); c.close(); } });
  const req = new Request(`${BASE}/x`, { method: 'POST', body: stream, duplex: 'half' });
  assert.equal(req.headers.get('Content-Length'), null);
  const res = await handle(req, ENV, sb.fetchFn);
  assert.equal(res.status, 413);
  assert.equal(sb.db.calls.length, 0);
});

test('bad requests and upstream failures get plain answers', async () => {
  assert.equal((await call('not json')).res.status, 400);
  assert.equal((await call('[1,2]')).res.status, 400);
  assert.equal((await call({ action: 'nope' })).res.status, 400);
  const big = await handle(new Request(`${BASE}/x`, { method: 'POST', headers: { 'Content-Length': '9000' }, body: 'x'.repeat(9000) }), ENV, fakeSupabase().fetchFn);
  assert.equal(big.status, 413);
  const sb = fakeSupabase();
  sb.db.failNext = 'throw';
  const { res, data } = await call({ action: 'signup', invite: 'GOODCODE', username: 'gina', password: 'longenough' }, { sb });
  assert.equal(res.status, 502);
  assert.match(data.error, /went wrong/);
  const sb2 = fakeSupabase();
  sb2.db.failNext = 500;
  const r2 = await call({ action: 'signup', invite: 'GOODCODE', username: 'gina', password: 'longenough' }, { sb: sb2 });
  assert.equal(r2.res.status, 503);
});

/* ---------------- alliances: link info, join codes, rate limits ---------------- */

function postFrom(body, ip) {
  return new Request(`${BASE}/functions/v1/chat-account`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'cf-connecting-ip': ip, 'x-forwarded-for': `${ip}, 10.0.0.1` },
    body: JSON.stringify(body),
  });
}

test('link info names the alliance of a live join link — and says nothing about anything else', async () => {
  const { res, data } = await call({ action: 'link_info', code: 'join-link' });
  assert.equal(res.status, 200);
  assert.deepEqual(data, { ok: true, kind: 'join', name: 'Wolves', tag: 'iCe', state: 1234, approval: true });
  for (const code of ['GOODCODE', 'NOPE9999', 'bad']) {
    const r = await call({ action: 'link_info', code });
    assert.equal(r.res.status, 404, code);
    assert.match(r.data.error, /doesn’t work any more/);
    assert.equal(Object.keys(r.data).length, 1, 'one plain refusal, nothing else');
  }
});

test('a join link signs up only from the join screen (join: true) and needs an in-game name', async () => {
  const old = await call({ action: 'signup', invite: 'JOINLINK', username: 'nina', password: 'longenough', displayName: 'Nina' });
  assert.equal(old.res.status, 400);
  assert.match(old.data.error, /Open the join link/);
  const noName = await call({ action: 'signup', invite: 'JOINLINK', username: 'nina', password: 'longenough', join: true });
  assert.equal(noName.res.status, 400);
  assert.equal(noName.data.field, 'displayName');
  const ok = await call({ action: 'signup', invite: 'JOINLINK', username: 'nina', password: 'longenough', displayName: 'Nina', join: true });
  assert.equal(ok.res.status, 200, JSON.stringify(ok.data));
  const start = await call({ action: 'signup', invite: 'STARTICE', username: 'olaf', password: 'longenough', displayName: 'Olaf', join: true });
  assert.equal(start.res.status, 200, JSON.stringify(start.data));
});

test('rate limits: per connection (hashed, never the address itself) and per code; checked before anything else', async () => {
  const sb = fakeSupabase();
  const r = await handle(postFrom({ action: 'signup', invite: 'GOODCODE', username: 'pia', password: 'longenough' }, '203.0.113.9'), ENV, sb.fetchFn);
  assert.equal(r.status, 200);
  const buckets = sb.db.hits.map((h) => h.p_bucket);
  assert.ok(buckets.some((b) => b.startsWith('su:')) && buckets.some((b) => b.startsWith('sd:')) && buckets.includes('sc:GOODCODE'), buckets.join(' '));
  assert.ok(buckets.every((b) => !b.includes('203.0.113.9')), 'no address is ever sent or stored');
  // the same connection on another call lands in the same bucket; another connection doesn't
  const sb2 = fakeSupabase();
  await handle(postFrom({ action: 'link_info', code: 'JOINLINK' }, '203.0.113.9'), ENV, sb2.fetchFn);
  await handle(postFrom({ action: 'link_info', code: 'JOINLINK' }, '203.0.113.9'), ENV, sb2.fetchFn);
  await handle(postFrom({ action: 'link_info', code: 'JOINLINK' }, '198.51.100.7'), ENV, sb2.fetchFn);
  const li = sb2.db.hits.map((h) => h.p_bucket);
  assert.equal(li[0], li[1]);
  assert.notEqual(li[0], li[2]);
  // over the limit: refused, and no account attempt or username check happens
  const sb3 = fakeSupabase();
  sb3.db.deny = 'su:';
  const over = await handle(postFrom({ action: 'signup', invite: 'GOODCODE', username: 'alice', password: 'longenough' }, '203.0.113.9'), ENV, sb3.fetchFn);
  assert.equal(over.status, 429);
  assert.ok(!sb3.db.calls.some((c) => c.path.startsWith('/rest/v1/profiles') || c.path.startsWith('/auth/v1/admin')), 'no username probe past the limit');
  const sb4 = fakeSupabase();
  sb4.db.deny = 'li:';
  assert.equal((await handle(postFrom({ action: 'link_info', code: 'JOINLINK' }, '203.0.113.9'), ENV, sb4.fetchFn)).status, 429);
});

test('IPv6: one home or phone line (a /64) is one connection for the limits', async () => {
  assert.equal(addressKey('203.0.113.9'), '203.0.113.9');
  assert.equal(addressKey('2001:db8:aa:bb:1:2:3:4'), '2001:db8:aa:bb::/64');
  assert.equal(addressKey('2001:DB8:AA:BB::99'), '2001:db8:aa:bb::/64', 'case and :: shortening do not matter');
  assert.equal(addressKey('2001:db8::1'), '2001:db8:0:0::/64');
  const sb = fakeSupabase();
  await handle(postFrom({ action: 'link_info', code: 'JOINLINK' }, '2001:db8:aa:bb:1:2:3:4'), ENV, sb.fetchFn);
  await handle(postFrom({ action: 'link_info', code: 'JOINLINK' }, '2001:db8:aa:bb:ffff:ffff:ffff:1'), ENV, sb.fetchFn);
  await handle(postFrom({ action: 'link_info', code: 'JOINLINK' }, '2001:db8:aa:cc::1'), ENV, sb.fetchFn);
  const b = sb.db.hits.map((h) => h.p_bucket);
  assert.equal(b[0], b[1], 'two addresses in one /64 share a bucket');
  assert.notEqual(b[0], b[2], 'another /64 does not');
});

test('sign-in names can\'t use reserved words (they would look official)', async () => {
  for (const username of ['frostline_team', 'superadmin', 'support1']) {
    const r = await call({ action: 'signup', invite: 'GOODCODE', username, password: 'longenough' });
    assert.equal(r.res.status, 400, username);
    assert.equal(r.data.field, 'username');
    assert.match(r.data.error, /isn’t allowed/);
  }
});

test('if the limits can\'t be checked, sign-ups still work', async () => {
  const sb = fakeSupabase();
  sb.db.limitsDown = true;
  const { res } = await call({ action: 'signup', invite: 'GOODCODE', username: 'quin', password: 'longenough' }, { sb });
  assert.equal(res.status, 200);
});
