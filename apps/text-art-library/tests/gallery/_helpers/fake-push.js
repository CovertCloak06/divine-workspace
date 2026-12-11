/* A stand-in for the phone's notification parts inside the test browser (added with
 * addInitScript, before the app's own scripts): the service worker registration with its
 * PushManager, and Notification with its permission question. Test-only.
 *
 * Set window.__FAKE_PUSH_SEED__ in an EARLIER init script:
 *   { permission: 'default' | 'granted' | 'denied',   // what Notification.permission says at first
 *     answer: 'granted' | 'denied' | 'default',        // how the person answers the question
 *     host: 'fcm.googleapis.com',                      // the push service the browser uses
 *     subscribed: true,                                // the browser already has a subscription
 *     subscribedKey: 'B…',                             // … made with this key (subscribing with another one
 *                                                      //   fails until it is unsubscribed, as in real browsers)
 *     noRegistration: true,                            // the service worker is not ready yet
 *     noPush: true,                                    // a browser without PushManager
 *     ios: true }                                      // an iPhone in a Safari tab
 * Read what happened from window.__fakePush: { calls, sub, permission, … }; persist: true keeps
 * the subscription across reloads in this tab (sessionStorage), like a real browser. */
(() => {
  const seed = window.__FAKE_PUSH_SEED__ || {};
  const KEEP = '__fakePushState';
  let kept = null;
  try { kept = JSON.parse(sessionStorage.getItem(KEEP) || 'null'); } catch { kept = null; }
  const rand = (n, abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_') => Array.from({ length: n }, () => abc[Math.floor(Math.random() * abc.length)]).join('');
  const fp = {
    permission: kept ? kept.permission : (seed.permission || 'default'),
    answer: seed.answer || 'granted',
    host: seed.host || 'fcm.googleapis.com',
    calls: [],
    sub: null,
    subKey: seed.subscribedKey || null,
    registration: !seed.noRegistration,
    listeners: [],
  };
  window.__fakePush = fp;
  /** update / unregister are also written to this tab's sessionStorage ('__fakePushLog'), so a
   *  test can see what happened before a reload. */
  const logKept = (c) => {
    fp.calls.push(c);
    try { const l = JSON.parse(sessionStorage.getItem('__fakePushLog') || '[]'); l.push(c); sessionStorage.setItem('__fakePushLog', JSON.stringify(l)); } catch { /* blocked */ }
  };
  const save = () => { try { sessionStorage.setItem(KEEP, JSON.stringify({ permission: fp.permission, sub: fp.sub ? fp.sub.toJSON() : null, subKey: fp.subKey })); } catch { /* blocked */ } };
  function makeSub(json) {
    const j = json || {
      endpoint: `https://${fp.host}/fcm/send/${rand(11)}:APA91bH-${rand(40)}`,
      expirationTime: null,
      keys: { p256dh: `B${rand(86)}`, auth: rand(22) },
    };
    const s = {
      endpoint: j.endpoint,
      toJSON: () => JSON.parse(JSON.stringify(j)),
      unsubscribe: async () => { fp.calls.push('unsubscribe'); if (fp.sub === s) { fp.sub = null; fp.subKey = null; save(); } return true; },
    };
    return s;
  }
  if (kept && kept.sub) { fp.sub = makeSub(kept.sub); fp.subKey = kept.subKey || null; }
  else if (seed.subscribed) fp.sub = makeSub();
  logKept('load');                                     // (one mark per page load in the kept log)
  fp.makeSub = makeSub;
  fp.save = save;

  const pushManager = {
    getSubscription: async () => fp.sub,
    subscribe: async (opts) => {
      const key = opts && opts.applicationServerKey;
      const k = key ? btoa(String.fromCharCode(...new Uint8Array(key.buffer || key))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') : null;
      fp.calls.push({ subscribe: k, userVisibleOnly: !!(opts && opts.userVisibleOnly) });
      if (fp.permission !== 'granted') throw new DOMException('Registration failed - permission denied', 'NotAllowedError');
      if (fp.sub && fp.subKey && fp.subKey !== k) throw new DOMException('A subscription with a different application server key already exists.', 'InvalidStateError');
      if (!fp.sub) { fp.sub = makeSub(); fp.subKey = k; }
      save();
      return fp.sub;
    },
  };
  const reg = {
    pushManager,
    active: { state: 'activated' },
    update: async () => { logKept('update'); },
    unregister: async () => { logKept('unregister'); fp.registration = false; return true; },
    showNotification: async (title, options) => { fp.calls.push({ notify: title, options }); },
  };
  fp.reg = reg;
  const container = {
    controller: null,
    ready: Promise.resolve(reg),
    getRegistration: async () => (fp.registration ? reg : undefined),
    getRegistrations: async () => (fp.registration ? [reg] : []),
    // (noRegistration: the service worker is still being set up — register() does not finish it)
    register: async () => { fp.calls.push('register'); if (!seed.noRegistration) fp.registration = true; return reg; },
    addEventListener: (type, fn) => { fp.listeners.push({ type, fn }); },
    removeEventListener: (type, fn) => { fp.listeners = fp.listeners.filter((l) => l.fn !== fn); },
    startMessages: () => { fp.calls.push('startMessages'); },
  };
  /** A message from the service worker to this page. */
  fp.message = (data) => { for (const l of fp.listeners) if (l.type === 'message') l.fn({ data, source: {} }); };
  Object.defineProperty(navigator, 'serviceWorker', { configurable: true, get: () => container });

  function FakeNotification(title, options) { fp.calls.push({ pageNotification: title, options }); }
  Object.defineProperty(FakeNotification, 'permission', { get: () => fp.permission });
  FakeNotification.requestPermission = async () => {
    fp.calls.push('requestPermission');
    if (fp.permission === 'default') fp.permission = fp.answer;
    save();
    return fp.permission;
  };
  window.Notification = FakeNotification;
  if (seed.noPush) { try { delete window.PushManager; } catch { window.PushManager = undefined; } }
  else if (!('PushManager' in window)) window.PushManager = function PushManager() {};
  if (seed.ios) {
    Object.defineProperty(navigator, 'userAgent', { configurable: true, get: () => 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1' });
    Object.defineProperty(navigator, 'standalone', { configurable: true, get: () => false });
    try { delete window.PushManager; } catch { window.PushManager = undefined; }
  }
})();
