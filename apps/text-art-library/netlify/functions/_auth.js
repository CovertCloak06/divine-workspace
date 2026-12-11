// Shared auth helper for all editor-write functions.
//
// Source of truth precedence:
//   1) Netlify Blob `auth/password` (format "<saltHex>:<hashHex>", PBKDF2-SHA256)
//   2) Process env EDITOR_PASSWORD (plaintext) — used until the user rotates
//
// Once the blob exists it is the ONLY accepted password. Env var becomes
// inert. To "factory reset" the blob password, delete `auth/password` from
// the Netlify Blobs dashboard.
//
// wos135 hardening:
//   - The env password is used ONLY when the store answers that there is no
//     stored hash. If reading the store FAILS (throws), the password is refused:
//     a store hiccup must never bring an old, rotated-away env password back.
//   - Wrong passwords are limited, best-effort: FAIL_LIMIT failures per
//     FAIL_WINDOW_MS from one client address (kept as `auth-fail/<sha256 of the
//     address>` in the same store — never the address itself). While the limit is
//     reached, no password work (PBKDF2) is done at all. Netlify Blobs is
//     eventually consistent and the counter is a read-then-write, so quick or
//     parallel tries can slip a few past the limit and a fresh count may lag:
//     it slows guessing down a lot, it is not an exact limit. A request with no
//     client address (never the case on Netlify) is not limited.
//   - No password, no work: an empty password is refused before the store is
//     even opened (submit-art also skips the check when no Bearer was sent).

import crypto from 'node:crypto';
import { getStore } from '@netlify/blobs';

const PBKDF2_ITERATIONS = 100_000;
const PBKDF2_KEYLEN = 32;
const PBKDF2_DIGEST = 'sha256';

export const FAIL_LIMIT = 10;
export const FAIL_WINDOW_MS = 15 * 60 * 1000;

export function newSalt() {
  return crypto.randomBytes(16).toString('hex');
}

export function hashPassword(plain, saltHex) {
  const salt = Buffer.from(saltHex, 'hex');
  const hash = crypto.pbkdf2Sync(plain, salt, PBKDF2_ITERATIONS, PBKDF2_KEYLEN, PBKDF2_DIGEST);
  return `${saltHex}:${hash.toString('hex')}`;
}

function verifyHash(plain, stored) {
  const [saltHex, hashHex] = (stored || '').split(':');
  if (!saltHex || !hashHex) return false;
  let expected;
  try { expected = Buffer.from(hashHex, 'hex'); }
  catch { return false; }
  const actual = crypto.pbkdf2Sync(
    plain, Buffer.from(saltHex, 'hex'),
    PBKDF2_ITERATIONS, PBKDF2_KEYLEN, PBKDF2_DIGEST,
  );
  if (actual.length !== expected.length) return false;
  try { return crypto.timingSafeEqual(actual, expected); }
  catch { return false; }
}

function sameText(provided, expected) {
  // constant-time compare for the env var path too
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false;
  try { return crypto.timingSafeEqual(a, b); } catch { return false; }
}

function header(event, name) {
  const h = (event && event.headers) || {};
  const key = Object.keys(h).find((k) => k.toLowerCase() === name);
  return key ? String(h[key] ?? '') : '';
}

/* Extract the password string the client provided via Authorization: Bearer */
export function extractBearer(event) {
  return header(event, 'authorization').replace(/^Bearer\s+/i, '');
}

/* Did the request send a (non-empty) Bearer password at all? */
export function hasBearer(event) {
  return /^Bearer\s+\S/i.test(header(event, 'authorization'));
}

/* The client's address as Netlify reports it (null when there is none). */
export function clientIp(event) {
  const raw = header(event, 'x-nf-client-connection-ip')
    || header(event, 'client-ip')
    || header(event, 'x-forwarded-for').split(',')[0];
  const ip = raw.trim();
  return ip || null;
}

const failKey = (ip) => `auth-fail/${crypto.createHash('sha256').update(String(ip)).digest('hex').slice(0, 40)}`;

/* The live failure count for one address: { n, since } inside the window, else null.
 * Best-effort: a store error reads as "no failures" (it must not lock anyone out). */
async function readFails(store, key) {
  try {
    const raw = await store.get(key);
    if (!raw) return null;
    const v = JSON.parse(raw);
    const n = Number(v && v.n);
    const since = Number(v && v.since);
    if (!Number.isFinite(n) || !Number.isFinite(since)) return null;
    if (Date.now() - since >= FAIL_WINDOW_MS) return null;   // the window is over: start again
    return { n, since };
  } catch {
    return null;
  }
}

async function noteFail(store, key, fails) {
  const next = fails ? { n: fails.n + 1, since: fails.since } : { n: 1, since: Date.now() };
  try { await store.set(key, JSON.stringify(next)); } catch { /* best-effort */ }
}

/* Check a password. Returns { ok, limited }:
 *   ok      — it is the current editor password
 *   limited — refused without checking: too many wrong passwords from this address lately
 * `ip` (optional) is the client's address, for the wrong-password limit. */
export async function checkPassword(provided, { ip = null } = {}) {
  if (!provided || typeof provided !== 'string') return { ok: false, limited: false };
  let store;
  let stored;
  let fails = null;
  const key = ip ? failKey(ip) : null;
  try {
    store = getStore('frostline');
    [stored, fails] = await Promise.all([
      store.get('auth/password'),
      key ? readFails(store, key) : null,
    ]);
  } catch {
    // The store could not be read: refuse. Never fall back to the env password here — the
    // stored hash may exist (a rotated password) and the env one may be old.
    return { ok: false, limited: false };
  }
  if (fails && fails.n >= FAIL_LIMIT) return { ok: false, limited: true };
  let ok;
  if (stored) ok = verifyHash(provided, stored);
  else {
    // no stored hash (never rotated): the env password
    const envPw = process.env.EDITOR_PASSWORD;
    ok = !!envPw && sameText(provided, envPw);
  }
  if (key) {
    if (!ok) await noteFail(store, key, fails);
    else if (fails) { try { await store.delete(key); } catch { /* best-effort */ } }
  }
  return { ok, limited: false };
}

/* Returns true iff `provided` matches the current editor password.
 * Reads from blob first; falls back to env var only when no hash is stored. */
export async function verifyPassword(provided, opts) {
  return (await checkPassword(provided, opts)).ok;
}

/* Convenience for handlers: verify Bearer from event (limited per client address). */
export async function verifyRequest(event) {
  return verifyPassword(extractBearer(event), { ip: clientIp(event) });
}
