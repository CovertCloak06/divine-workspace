/* Frostline service worker
 * Cache the app shell so the PWA opens instantly offline and qualifies for
 * the install prompt. Bumps the cache name on every release so old assets
 * are evicted cleanly.
 */
const CACHE = 'frostline-v77-wos135';
/* SHELL urls are stored WITHOUT version query strings; cache lookups use
 * { ignoreSearch: true } so a request for /app.js?v=wos60 still matches
 * the cached /app.js. This avoids re-listing every URL on each version bump. */
const SHELL = [
  '/',
  '/index.html',
  '/style.css',
  '/app.js',
  '/art.js',
  '/palette-data.js',
  '/chat/chat.css',
  '/chat/boot.js',
  '/chat/chat-api.js',
  '/chat/chat-poll.js',
  '/chat/chat-poll-edit.js',
  '/chat/chat-gift.js',
  '/chat/chat-gift-edit.js',
  '/chat/chat-activity.js',
  '/tools/tools-boot.js',
  '/tools/tools.css',
  '/tools/game-time.js',
  '/tools/wos-time.js',
  '/tools/wos-ui.js',
  '/tools/speedup-calc.js',
  '/tools/speedup-calc.css',
  '/tools/calc.js',
  '/tools/my-look.js',
  '/tools/my-look.css',
  '/themes/viking.css',
  '/manifest.webmanifest',
  '/assets/bg-frostline.webp',
  '/assets/btn-ice.webp',
  '/assets/frostline-art.woff2',
  '/assets/frostline-latinx.woff2',
  '/assets/frostline-thai.woff2',
  '/assets/frostline-braille.woff2',
  '/assets/arrow-ice-left.webp',
  '/assets/arrow-ice-right.webp',
  '/assets/snow-cap.png',
  '/assets/ice-frame.webp',
  '/assets/ice-card.webp',
  '/assets/title.webp',
  '/assets/icon-192.png',
  '/assets/icon-512.png',
  '/assets/icon-180.png',
  '/assets/badge-96.png',
  '/assets/favicon.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) =>
      cache.addAll(SHELL).catch(() => {
        // Don't fail install if a single asset 404s — gives a softer error.
      })
    )
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((names) =>
      Promise.all(names.filter((n) => n !== CACHE).map((n) => caches.delete(n)))
    )
  );
  self.clients.claim();
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  // Only intercept same-origin requests; let API + CDN go straight to network.
  if (url.origin !== self.location.origin) return;
  // wos89: version.json powers the app's auto-update self-heal — it must NEVER
  // be served from cache, or a stale SW would report the old version and defeat
  // the whole mechanism. Always go straight to the network (no cache put/fallback).
  if (url.pathname.endsWith('/version.json')) {
    event.respondWith(fetch(req));
    return;
  }
  // Network-first for HTML so users see fresh content; fall back to cache offline.
  // ignoreSearch on the fallback so /?utm=... still matches the cached /.
  if (req.mode === 'navigate' || req.destination === 'document') {
    event.respondWith(
      fetch(req)
        .then((res) => {
          const copy = res.clone();
          caches.open(CACHE).then((c) => c.put(req, copy));
          return res;
        })
        .catch(() => caches.match(req, { ignoreSearch: true }).then((cached) =>
          cached || caches.match('/', { ignoreSearch: true })))
    );
    return;
  }
  // wos69: NETWORK-FIRST for static assets (CSS, JS, images). Previously
  // cache-first, which meant a returning PWA kept serving the OLD /style.css
  // and /app.js for a new ?v=... — users got stuck on a stale build until
  // they cleared data. Now: try the network, refresh the cache, and only
  // fall back to the cache when offline. Keeps offline support without
  // trapping users on old code.
  event.respondWith(
    fetch(req)
      .then((res) => {
        if (res.ok && res.type === 'basic') {
          const copy = res.clone();
          caches.open(CACHE).then((c) => c.put(req, copy));
        }
        return res;
      })
      .catch(() => caches.match(req, { ignoreSearch: true }))
  );
});

/* wos131: PHONE REMINDERS (Web Push). Frostline's server only sends checked fields (which event,
 * which group, its name, its start in UTC, how many minutes before, a short tag for whose
 * reminder it is). The words are built HERE, on the phone, in the phone's own time — nothing
 * in a message can choose a link or text of its own. A notification is ALWAYS shown (Safari
 * turns reminders off for good otherwise): when something does not check out, or the reminder
 * is for someone else who used this phone, it is the plain "Frostline reminder". Quiet hours
 * (this phone's own, set in Chat account) and a Frostline window on screen make it silent; an
 * open window also shows it as a small message. The page keeps what is needed in IndexedDB. */
const PUSH_DB = 'frostline-push';
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const TAG_RE = /^[0-9a-f]{8}$/;
const START_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
const HIDDEN_RE = /[\u0000-\u001F\u007F­͏؜ᅟᅠ឴឵᠎​-‏‪-‮⁠-⁤⁦-⁯⠀ㅤ︀-️﻿ﾠ]|\uDB40[\uDC00-\uDC7F]/g;
const REMIND_MIN = [0, 10, 30, 60];
const DAY_NAMES = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

function pushState() {
  return new Promise((resolve) => {
    try {
      const r = indexedDB.open(PUSH_DB, 1);
      r.onupgradeneeded = () => r.result.createObjectStore('kv');
      r.onerror = () => resolve({});
      r.onsuccess = () => {
        const db = r.result;
        try {
          const q = db.transaction('kv').objectStore('kv').get('state');
          q.onsuccess = () => { db.close(); resolve(q.result && typeof q.result === 'object' ? q.result : {}); };
          q.onerror = () => { db.close(); resolve({}); };
        } catch (e) { db.close(); resolve({}); }
      };
    } catch (e) { resolve({}); }
  });
}
function savePushState(patch) {
  return pushState().then((cur) => new Promise((resolve) => {
    try {
      const r = indexedDB.open(PUSH_DB, 1);
      r.onupgradeneeded = () => r.result.createObjectStore('kv');
      r.onerror = () => resolve();
      r.onsuccess = () => {
        const db = r.result;
        const tx = db.transaction('kv', 'readwrite');
        tx.objectStore('kv').put(Object.assign({}, cur, patch), 'state');
        tx.oncomplete = () => { db.close(); resolve(); };
        tx.onerror = () => { db.close(); resolve(); };
      };
    } catch (e) { resolve(); }
  }));
}

/** The message, checked field by field: { kind: 'r', e, c, title, start, min, u } or
 *  { kind: 'test', u }, or null. */
function checkPush(d) {
  if (!d || typeof d !== 'object' || typeof d.u !== 'string' || !TAG_RE.test(d.u)) return null;
  if (d.t === 'test') return { kind: 'test', u: d.u };
  if (d.t !== 'r') return null;
  const title = String(typeof d.title === 'string' ? d.title : '').replace(/\s+/g, ' ').replace(HIDDEN_RE, '').replace(/\s+/g, ' ').trim();
  const start = typeof d.start === 'string' && START_RE.test(d.start) ? Date.parse(d.start) : NaN;
  if (!title || Array.from(title).length > 40) return null;
  if (!Number.isSafeInteger(d.e) || d.e <= 0 || typeof d.c !== 'string' || !UUID_RE.test(d.c)) return null;
  if (!Number.isFinite(start) || REMIND_MIN.indexOf(d.min) < 0) return null;
  return { kind: 'r', e: d.e, c: d.c, title, start, min: d.min, u: d.u };
}

const p2 = (n) => String(n).padStart(2, '0');
const utcText = (t) => { const d = new Date(t); return `${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())} UTC`; };
/** The phone's own time, in its own 12/24-hour style, with the day when it is not the UTC day. */
function yourTime(t) {
  const d = new Date(t);
  let clock;
  try {
    const f = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' });
    const cycle = f.resolvedOptions().hourCycle;
    clock = cycle === 'h23' || cycle === 'h24' ? `${p2(d.getHours())}:${p2(d.getMinutes())}` : f.format(d);
  } catch (e) { clock = `${p2(d.getHours())}:${p2(d.getMinutes())}`; }
  const same = d.getFullYear() === d.getUTCFullYear() && d.getMonth() === d.getUTCMonth() && d.getDate() === d.getUTCDate();
  return `${clock} your time${same ? '' : ` (${DAY_NAMES[d.getDay()]})`}`;
}
/** "Bear Trap 1 · 19:00 UTC · 20:00 your time" / "in 28 min" (from the start, at show time). */
function reminderText(p, now) {
  const left = p.start - now;
  const body = left >= 60000 ? `in ${Math.round(left / 60000)} min`
    : left > -60000 ? 'starting now' : `started at ${utcText(p.start)}`;
  return { title: `${p.title} · ${utcText(p.start)} · ${yourTime(p.start)}`, body };
}
/** Inside this phone's quiet hours (its own clock)? */
function quietNow(st, date) {
  const qs = st && st.qs;
  const qe = st && st.qe;
  if (!Number.isInteger(qs) || !Number.isInteger(qe) || qs === qe) return false;
  const hr = date.getHours();
  return qs < qe ? hr >= qs && hr < qe : hr >= qs || hr < qe;
}

async function showReminder(event) {
  let data = null;
  try { data = event.data ? event.data.json() : null; } catch (e) { data = null; }
  const st = await pushState();
  const p = checkPush(data);
  const mine = !!p && typeof st.u === 'string' && TAG_RE.test(st.u) && p.u === st.u;
  let title = 'Frostline reminder';
  let body = 'Open Frostline to see your events.';
  let tag = 'frostline-reminder';
  let c = null;
  if (mine && p.kind === 'test') {
    title = 'Frostline test';
    body = 'Reminders work on this phone.';
    tag = 'frostline-test';
  } else if (mine) {
    ({ title, body } = reminderText(p, Date.now()));
    tag = `ev-${p.e}-${p.start}`;          // (a newer reminder for the same start replaces the older one)
    c = p.c;
  }
  let onScreen = [];
  try {
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    onScreen = wins.filter((w) => w.visibilityState === 'visible');
  } catch (e) { onScreen = []; }
  const silent = onScreen.length > 0 || quietNow(st, new Date());
  for (const w of onScreen) { try { w.postMessage({ type: 'frostline-reminder', title, body, c }); } catch (e) { /* closed */ } }
  return self.registration.showNotification(title, {
    body, tag, silent, renotify: !silent, icon: '/assets/icon-192.png', badge: '/assets/badge-96.png', data: { c },
  });
}
self.addEventListener('push', (event) => { event.waitUntil(showReminder(event)); });

// A tap opens (or brings forward) Frostline on that group's Events. The address is made here
// from the checked group id — never taken from the message.
self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const d = event.notification.data || {};
  const c = typeof d.c === 'string' && UUID_RE.test(d.c) ? d.c : null;
  const url = new URL(c ? `/#chat-events=${c}` : '/', self.location.origin).href;
  event.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    const w = wins.find((x) => { try { return new URL(x.url).origin === self.location.origin; } catch (e) { return false; } });
    if (w) {
      try { await w.focus(); } catch (e) { /* the phone may not allow it; the page still gets told */ }
      if (c) w.postMessage({ type: 'frostline-open-events', c });
      return;
    }
    await self.clients.openWindow(url);
  })());
});

// The browser renewed this phone's push address: sign up again with the same key, and leave a
// note so the page tells Frostline (old → new) the next time it opens.
self.addEventListener('pushsubscriptionchange', (event) => {
  event.waitUntil((async () => {
    const st = await pushState();
    if (typeof st.key !== 'string' || !/^[A-Za-z0-9_-]{87}$/.test(st.key)) return;
    const old = event.oldSubscription ? event.oldSubscription.endpoint : null;
    let sub = event.newSubscription || null;
    if (!sub) {
      const b64 = st.key.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (st.key.length % 4)) % 4);
      const key = Uint8Array.from(atob(b64), (ch) => ch.charCodeAt(0));
      sub = await self.registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
    }
    await savePushState({ changed: { old, new: sub.endpoint } });
  })());
});
