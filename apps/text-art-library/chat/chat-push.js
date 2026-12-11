// Frostline chat — phone reminders, the browser side (Wave 4 step 2). No screens here (those are
// in chat-reminders.js): turning reminders on for this phone (the browser's question → a push
// subscription → push_subscribe), turning them off, the quiet check every time chat opens (signs
// the phone up again when the browser dropped or changed its subscription, or the keys changed),
// the clean-up when someone signs out, and what the service worker (sw.js) needs to know —
// whose phone this is, quiet hours, the public key — kept in IndexedDB.
// The browser's own question is only ever asked from a tap, never when a page loads.
import { PUSH_FN, PUSH_OPT_KEY } from './chat-api.js';

const OPT_KEY = PUSH_OPT_KEY;             // this browser opted in: { uid, hash, key, version }
const KEY_CACHE = 'frostline:push-key';   // the public key: { publicKey, version, at }
const KEY_TTL = 300000;                   // kept 5 minutes (chat-push serves it with max-age=300)
const QUIET_KEY = 'frostline:quiet';      // quiet hours: { from, to } (the phone's own hours)
const DB_NAME = 'frostline-push';         // shared with sw.js
const PUBLIC_KEY = /^[A-Za-z0-9_-]{87}$/;
export const BLOCKED_TEXT = 'Notifications are blocked for Frostline. Allow them in your phone’s settings, then try again.';

const readJson = (k) => { try { return JSON.parse(localStorage.getItem(k) || 'null'); } catch { return null; } };
const writeJson = (k, v) => { try { if (v === null) localStorage.removeItem(k); else localStorage.setItem(k, JSON.stringify(v)); } catch { /* blocked: fine */ } };

/* ---------------- what this browser can do ---------------- */
const isIos = () => /iPad|iPhone|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
const standalone = () => navigator.standalone === true || !!window.matchMedia?.('(display-mode: standalone)').matches;

/** 'ok' | 'ios-tab' (an iPhone in a Safari tab: only the Home Screen app gets reminders) | 'unsupported'. */
export function pushSupport() {
  if (isIos() && !standalone()) return 'ios-tab';
  if (!('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window)) return 'unsupported';
  return 'ok';
}
export function platformName() {
  if (isIos()) return 'ios';
  if (/Android/i.test(navigator.userAgent)) return 'android';
  return /Mobi/i.test(navigator.userAgent) ? 'other' : 'desktop';
}

/* ---------------- small helpers ---------------- */
const toB64url = (s) => String(s || '').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
function keyBytes(b64url) {
  const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (b64url.length % 4)) % 4);
  return Uint8Array.from(atob(b64), (ch) => ch.charCodeAt(0));
}
export async function sha256hex(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(text)));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
/** The short tag reminders carry for their person (the service worker compares it). */
export const userTag = async (uid) => (await sha256hex(uid)).slice(0, 8);
const withTimeout = (p, ms) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error('timed out')), ms))]);

/* ---------------- what the service worker reads (IndexedDB) ---------------- */
function openDb() {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open(DB_NAME, 1);
    r.onupgradeneeded = () => r.result.createObjectStore('kv');
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
export async function readSwState() {
  try {
    const db = await openDb();
    try {
      return await new Promise((resolve) => {
        const q = db.transaction('kv').objectStore('kv').get('state');
        q.onsuccess = () => resolve(q.result && typeof q.result === 'object' ? q.result : {});
        q.onerror = () => resolve({});
      });
    } finally { db.close(); }
  } catch { return {}; }
}
async function writeSwState(patch) {
  try {
    const next = { ...(await readSwState()), ...patch };
    const db = await openDb();
    try {
      await new Promise((resolve) => {
        const tx = db.transaction('kv', 'readwrite');
        tx.objectStore('kv').put(next, 'state');
        tx.oncomplete = resolve;
        tx.onerror = resolve;
        tx.onabort = resolve;
      });
    } finally { db.close(); }
  } catch { /* private mode: reminders then show without event text */ }
}

/* ---------------- quiet hours (this phone only) ---------------- */
/** { from, to } in the phone's own hours, or null. Reminders still come, without sound. */
export function getQuiet() {
  const q = readJson(QUIET_KEY);
  return q && Number.isInteger(q.from) && Number.isInteger(q.to) && q.from >= 0 && q.from < 24 && q.to >= 0 && q.to < 24 && q.from !== q.to ? q : null;
}
export async function setQuiet(q) {
  writeJson(QUIET_KEY, q);
  const v = getQuiet();
  await writeSwState({ qs: v ? v.from : null, qe: v ? v.to : null });
}

/* ---------------- the public key (served by chat-push) ---------------- */
let keyPromise = null;
/** { publicKey, version }: this phone's copy (an hour old at most), or — force — straight from the
 *  server (every open does that, so new keys reach every phone the next time Frostline opens). */
export function pushKey({ force = false } = {}) {
  const c = readJson(KEY_CACHE);
  if (!force && c && PUBLIC_KEY.test(c.publicKey || '') && Number.isInteger(c.version) && Date.now() - Number(c.at) < KEY_TTL) {
    return Promise.resolve({ publicKey: c.publicKey, version: c.version });
  }
  if (!keyPromise) {
    keyPromise = fetch(PUSH_FN, { method: 'GET', cache: force ? 'no-store' : 'default' }).then(async (res) => {
      let b = null;
      try { b = await res.json(); } catch { /* not JSON */ }
      if (!res.ok || !b || !PUBLIC_KEY.test(b.publicKey || '')) throw new Error('Reminders are not ready yet — try again later');
      const k = { publicKey: b.publicKey, version: Number.isInteger(b.version) && b.version >= 1 ? b.version : 1 };
      writeJson(KEY_CACHE, { ...k, at: Date.now() });
      return k;
    }).catch((e) => {
      throw (/not ready/.test(e?.message || '') ? e : new Error('Can’t reach Frostline — check your connection'));
    }).finally(() => { keyPromise = null; });
  }
  return keyPromise;
}

/* ---------------- the subscription ---------------- */
async function registration() {
  try { return (await navigator.serviceWorker.getRegistration()) || null; } catch { return null; }
}
async function currentSub() {
  const reg = await registration();
  try { return reg ? await reg.pushManager.getSubscription() : null; } catch { return null; }
}
/** { sub, old }: old is the address of a subscription that had to go (another key), so Frostline
 *  can forget it in the same call — otherwise its row would linger and count towards the 5. */
async function subscribe(reg, key) {
  const opts = { userVisibleOnly: true, applicationServerKey: keyBytes(key.publicKey) };
  try { return { sub: await reg.pushManager.subscribe(opts), old: null }; } catch (e) {
    // signed up with another key before: let that one go and sign up again
    const prev = await reg.pushManager.getSubscription().catch(() => null);
    if (!prev) throw e;
    const old = prev.endpoint;
    await prev.unsubscribe().catch(() => {});
    return { sub: await reg.pushManager.subscribe(opts), old };
  }
}
/** The database said no (not just "could not reach it"). */
const refusedByDb = (e) => ['22023', '42501', '54000'].includes(e?.code);
function subParts(sub) {
  const j = sub.toJSON ? sub.toJSON() : sub;
  return { endpoint: j.endpoint, p256dh: toB64url(j.keys?.p256dh), auth: toB64url(j.keys?.auth) };
}
async function saveDevice(api, sub, key, old = null) {
  const dropped = await api.pushSubscribe({ ...subParts(sub), version: key.version, platform: platformName(), old });
  return Number(dropped) || 0;
}

/** How reminders stand on this phone for this member: 'on' | 'off' | 'blocked' | 'ios-tab' | 'unsupported'. */
export async function phoneState(uid) {
  const support = pushSupport();
  if (support !== 'ok') return support;
  if (Notification.permission === 'denied') return 'blocked';
  const opt = readJson(OPT_KEY);
  if (!opt || opt.uid !== uid || Notification.permission !== 'granted') return 'off';
  return (await currentSub()) ? 'on' : 'off';
}

/** "🔔 Turn on reminders on this phone" (call it straight from the tap). Resolves { dropped }:
 *  how many older phones were turned off to stay at five. */
export async function turnOn(app) {
  const support = pushSupport();
  if (support === 'ios-tab') throw new Error('On iPhone: tap Share → Add to Home Screen, then open Frostline from its icon');
  if (support !== 'ok') throw new Error('This browser can’t show reminders — try Chrome');
  const reg = await registration();
  if (!reg) throw new Error('Try again in a moment');
  const key = await pushKey();                       // (usually already on the phone: the screen asked early)
  const perm = await Notification.requestPermission();
  if (perm !== 'granted') throw new Error(perm === 'denied' ? BLOCKED_TEXT : 'Reminders are still off — tap again when you’re ready');
  const { sub, old } = await subscribe(reg, key);
  let dropped;
  try { dropped = await saveDevice(app.api, sub, key, old); } catch (e) {
    await sub.unsubscribe().catch(() => {});        // (not saved: the browser must not keep it either)
    throw e;
  }
  writeJson(OPT_KEY, { uid: app.me.id, hash: await sha256hex(sub.endpoint), key: key.publicKey, version: key.version });
  const q = getQuiet();
  await writeSwState({ u: await userTag(app.me.id), key: key.publicKey, qs: q ? q.from : null, qe: q ? q.to : null, changed: null });
  return { dropped };
}

/** "Turn off on this phone". */
export async function turnOff(app) {
  writeJson(OPT_KEY, null);
  const sub = await currentSub();
  if (!sub) return;
  try { await withTimeout(app.api.pushUnsubscribe(sub.endpoint), 3000); } catch { /* the push service's 410 cleans it up later */ }
  try { await sub.unsubscribe(); } catch { /* already gone */ }
}

/** Every signed-in open, quietly (never asks anything): tells the service worker whose phone
 *  this is, and — only where reminders were turned on here — signs the phone up again when the
 *  browser lost or changed the subscription, the keys changed, or the database lost the phone. */
export async function reconcile(app) {
  const me = app.me;
  if (!me || me.pending) return 'skipped';
  await writeSwState({ u: await userTag(me.id) });   // (reminders for anyone else here show no event text)
  if (pushSupport() !== 'ok') return 'skipped';
  const opt = readJson(OPT_KEY);
  if (!opt || opt.uid !== me.id || Notification.permission !== 'granted') return 'skipped';
  const reg = await registration();
  if (!reg) return 'skipped';
  let key;
  try { key = await pushKey({ force: true }); } catch { return 'skipped'; }   // (fresh: keys may have changed)
  const st = await readSwState();
  let old = typeof st.changed?.old === 'string' ? st.changed.old : null;
  let sub = await reg.pushManager.getSubscription().catch(() => null);
  if (sub && opt.key && opt.key !== key.publicKey) {         // new keys: sign up again, and forget the old one
    old = old || sub.endpoint;
    await sub.unsubscribe().catch(() => {});
    sub = null;
  }
  let renewed = false;
  if (!sub) { const got = await subscribe(reg, key); sub = got.sub; old = old || got.old; renewed = true; }
  const hash = await sha256hex(sub.endpoint);
  let devices;
  try { devices = await app.api.myPushDevices(); } catch { return 'skipped'; }   // (offline, or an older database)
  const known = devices.some((d) => d.endpoint_hash === hash && Number(d.key_version) === key.version);
  if (!known || old) {
    try { await saveDevice(app.api, sub, key, old && old !== sub.endpoint ? old : null); } catch (e) {
      if (refusedByDb(e)) {                                   // (refused: let go here too; offline: try next time)
        await sub.unsubscribe().catch(() => {});
        writeJson(OPT_KEY, null);
      }
      return 'skipped';
    }
  }
  writeJson(OPT_KEY, { uid: me.id, hash, key: key.publicKey, version: key.version });
  await writeSwState({ key: key.publicKey, changed: null });
  return renewed || !known || old ? 'saved' : 'ok';
}

/** Signing out of chat on this phone: the phone stops getting that person's reminders. A forced
 *  sign-out (the login was refused) only lets go of it here; the push service's answer cleans up
 *  the database later. */
export async function forgetThisPhone(api, { forced = false } = {}) {
  writeJson(OPT_KEY, null);
  await writeSwState({ u: '', changed: null });
  if (pushSupport() !== 'ok') return;
  const sub = await currentSub();
  if (!sub) return;
  if (!forced) {
    try { await withTimeout(api.pushUnsubscribe(sub.endpoint), 3000); } catch { /* signing out never waits on this */ }
  }
  try { await sub.unsubscribe(); } catch { /* already gone */ }
}
