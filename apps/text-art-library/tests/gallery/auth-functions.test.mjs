// wos135 — the editor password on the server (netlify/functions/_auth.js and the functions that
// use it), run for real against the in-memory Blobs stand-in:
//   - an ordinary submission (no Authorization header) does no password work at all;
//   - when reading the stored password FAILS, every password is refused — the old env password
//     is used only when the store says there is no stored hash;
//   - wrong passwords are limited (best-effort) per client address: 10 in 15 minutes, then no
//     password is even checked (no PBKDF2) until the window is over; other addresses are not
//     affected; a right password clears the count; the store keeps a hash of the address only.
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/auth-functions.test.mjs

import { describe, test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { __dump, __seed, __failNext, __keys, readKeys } from './_helpers/blobs-stand-in.mjs';
import { PASSWORD, resetBackend } from './harness.mjs';

const { handler: auth } = await import('../../netlify/functions/auth.js');
const { handler: saveArt } = await import('../../netlify/functions/save-art.js');
const { handler: submitArt } = await import('../../netlify/functions/submit-art.js');
const { handler: changePassword } = await import('../../netlify/functions/change-password.js');
const { hashPassword, newSalt, FAIL_LIMIT, FAIL_WINDOW_MS } = await import('../../netlify/functions/_auth.js');

const IP_A = '203.0.113.7';
const IP_B = '198.51.100.23';
const call = async (handler, { body, bearer = null, ip = null, method = 'POST' } = {}) => {
  const headers = {};
  if (bearer !== null) headers.authorization = `Bearer ${bearer}`;
  if (ip) headers['x-nf-client-connection-ip'] = ip;
  const res = await handler({ httpMethod: method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  let json = null;
  try { json = res.body ? JSON.parse(res.body) : null; } catch { /* not JSON */ }
  return { status: res.statusCode, json };
};
const login = (password, ip = IP_A) => call(auth, { body: { password }, ip });
const failKeys = () => __keys('frostline', 'auth-fail/');

/* Count PBKDF2 runs: _auth.js calls crypto.pbkdf2Sync through the same module object. */
let pbkdf2Runs = 0;
const realPbkdf2 = crypto.pbkdf2Sync;
beforeEach(() => {
  pbkdf2Runs = 0;
  crypto.pbkdf2Sync = (...args) => { pbkdf2Runs += 1; return realPbkdf2(...args); };
});
afterEach(() => { crypto.pbkdf2Sync = realPbkdf2; });

describe('no password, no password work', () => {
  beforeEach(() => {
    resetBackend({ library: [] });
    __seed('frostline', 'auth/password', hashPassword('rotated-secret', newSalt()));
  });

  test('an ordinary submission (no Authorization header) never reads the stored password or a counter, and runs no PBKDF2', async () => {
    readKeys.length = 0;
    pbkdf2Runs = 0;
    const OWNER = ['plain', 'visitor', 'device', 'token', 'xyz'].join('-');
    const r = await call(submitArt, {
      ip: IP_A,
      body: { action: 'create', ownerToken: OWNER, piece: { id: 'user-plain1', title: 'Plain', tags: [], art: 'hello', width: 5, height: 1 } },
    });
    assert.equal(r.status, 200);
    assert.deepEqual(readKeys.filter((k) => k.startsWith('auth')), [], 'no auth record was read');
    assert.equal(pbkdf2Runs, 0, 'no password hashing');
    assert.deepEqual(failKeys(), []);
  });

  test('a submission that does send a Bearer password is checked (a wrong one is just a visitor)', async () => {
    const OWNER = ['bearer', 'visitor', 'device', 'token', 'xyz'].join('-');
    pbkdf2Runs = 0;   // (seeding the stored hash ran it once)
    const r = await call(submitArt, {
      bearer: 'not-the-password', ip: IP_A,
      body: { action: 'create', ownerToken: OWNER, piece: { id: 'user-bearer1', title: 'Bearer', tags: [], art: 'hello', width: 5, height: 1, adult: false } },
    });
    assert.equal(r.status, 403, 'not the curator: All ages refused');
    assert.ok(readKeys.includes('auth/password'));
    assert.equal(pbkdf2Runs, 1);
    assert.equal(failKeys().length, 1, 'the wrong password counts');
  });

  test('an empty password is refused before the store is opened', async () => {
    readKeys.length = 0;
    pbkdf2Runs = 0;
    assert.equal((await login('')).status, 401);
    assert.equal((await call(saveArt, { bearer: '', ip: IP_A, body: { piece: { id: 'x' } } })).status, 401);
    assert.deepEqual(readKeys, []);
    assert.equal(pbkdf2Runs, 0);
  });
});

describe('the stored password: no fallback on a read error', () => {
  beforeEach(() => resetBackend({ library: [] }));   // EDITOR_PASSWORD = PASSWORD, no stored hash

  test('no stored hash: the env password works (as before)', async () => {
    assert.equal((await login(PASSWORD)).status, 200);
    assert.equal((await login('nope')).status, 401);
  });

  test('reading the stored password THROWS: the env password is refused — on /auth, save-art and change-password', async () => {
    __failNext({ op: 'get', prefix: 'auth/password' });
    assert.equal((await login(PASSWORD)).status, 401, '/auth');
    __failNext({ op: 'get', prefix: 'auth/password' });
    const before = __dump('frostline')['piece/wolf-x'];
    assert.equal((await call(saveArt, { bearer: PASSWORD, ip: IP_A, body: { piece: { id: 'wolf-x', title: 't', art: 'a' } } })).status, 401, 'save-art');
    assert.equal(__dump('frostline')['piece/wolf-x'], before, 'nothing written');
    __failNext({ op: 'get', prefix: 'auth/password' });
    const r = await call(changePassword, { ip: IP_A, body: { currentPassword: PASSWORD, newPassword: 'brand-new-one' } });
    assert.equal(r.status, 401, 'change-password');
    assert.equal(__dump('frostline')['auth/password'], undefined, 'no password was written');
    // and once the store answers again, it works
    assert.equal((await login(PASSWORD)).status, 200);
  });

  test('a stored hash is the only password: the old env one is refused', async () => {
    __seed('frostline', 'auth/password', hashPassword('rotated-secret', newSalt()));
    assert.equal((await login(PASSWORD)).status, 401);
    assert.equal((await login('rotated-secret')).status, 200);
  });
});

describe('wrong passwords are limited per address (best-effort)', () => {
  beforeEach(() => resetBackend({ library: [] }));

  test(`after ${FAIL_LIMIT} wrong passwords from one address, even the right one is turned away (429) with no PBKDF2; another address is not`, async () => {
    __seed('frostline', 'auth/password', hashPassword('the-right-one', newSalt()));
    pbkdf2Runs = 0;
    for (let i = 0; i < FAIL_LIMIT; i++) assert.equal((await login(`guess-${i}`)).status, 401, `guess ${i}`);
    assert.equal(pbkdf2Runs, FAIL_LIMIT);
    pbkdf2Runs = 0;
    const r = await login('the-right-one');
    assert.equal(r.status, 429);
    assert.match(r.json.error, /Too many wrong passwords/);
    assert.equal(pbkdf2Runs, 0, 'no password work while limited');
    // the editor functions that take the password as a Bearer refuse it too (401)
    assert.equal((await call(saveArt, { bearer: 'the-right-one', ip: IP_A, body: { piece: { id: 'p1', title: 't', art: 'a' } } })).status, 401);
    assert.equal((await call(changePassword, { ip: IP_A, body: { currentPassword: 'the-right-one', newPassword: 'other-one-1' } })).status, 429);
    assert.equal(pbkdf2Runs, 0);
    // another address is not affected
    assert.equal((await login('the-right-one', IP_B)).status, 200);
  });

  test('the count is kept under a hash of the address (never the address), and ends with its 15-minute window', async () => {
    for (let i = 0; i < FAIL_LIMIT; i++) await login(`guess-${i}`);
    const keys = failKeys();
    assert.equal(keys.length, 1);
    assert.equal(keys[0].includes(IP_A), false, 'no raw address in the store');
    assert.equal(JSON.stringify(__dump('frostline')).includes(IP_A), false);
    assert.equal((await login(PASSWORD)).status, 429);
    // the window started more than 15 minutes ago: counting starts again
    const rec = JSON.parse(__dump('frostline')[keys[0]]);
    __seed('frostline', keys[0], { ...rec, since: Date.now() - FAIL_WINDOW_MS - 1000 });
    assert.equal((await login(PASSWORD)).status, 200);
  });

  test('a right password clears the count; a request with no address is not limited', async () => {
    for (let i = 0; i < 3; i++) await login(`guess-${i}`);
    assert.equal(JSON.parse(__dump('frostline')[failKeys()[0]]).n, 3);
    assert.equal((await login(PASSWORD)).status, 200);
    assert.deepEqual(failKeys(), [], 'cleared');
    for (let i = 0; i < FAIL_LIMIT + 2; i++) assert.equal((await login(`guess-${i}`, null)).status, 401);
    assert.equal((await login(PASSWORD, null)).status, 200, 'no address: not limited');
    assert.deepEqual(failKeys(), []);
  });

  test('a counter the store cannot read does not lock anyone out', async () => {
    for (let i = 0; i < FAIL_LIMIT; i++) await login(`guess-${i}`);
    __failNext({ op: 'get', prefix: 'auth-fail/' });
    assert.equal((await login(PASSWORD)).status, 200);
  });
});
