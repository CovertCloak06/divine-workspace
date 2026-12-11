// Wave 4 step 2 — phone reminders: turning them on for this phone (Chat account and the Events
// banner), per-event picks (60 / 30 / 10 / When it starts), Send me a test (5 an hour), iPhone
// guidance, sign-out removing this phone, the quiet re-check on every open, the self-heal that no
// longer drops a service worker holding reminders, a database without the update, and the
// service worker itself (sw.js): the words of a notification, silence, and where a tap goes.
// The real app against the fake Supabase (tests/gallery/_helpers/fake-supabase.js — the same
// rules as supabase/migrations/20261214000000_chat_reminders.sql) and a fake service worker
// registration / PushManager / Notification (tests/gallery/_helpers/fake-push.js). The date is
// fixed at 2026-12-10 14:05 UTC (a Thursday); the phone is in Europe/Berlin, 24-hour.
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/reminders.test.mjs

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { siteSuite, test, APP_ROOT } from './harness.mjs';

const FAKE = path.join(APP_ROOT, 'tests/gallery/_helpers/fake-supabase.js');
const PUSH = path.join(APP_ROOT, 'tests/gallery/_helpers/fake-push.js');
const STORE = 'sb-rqfmlniwobkvlenrqfjr-auth-token';
const NOW = new Date('2026-12-10T14:05:00Z');
const ID = {
  alice: '00000000-0000-4000-8000-00000000000a',
  bob: '00000000-0000-4000-8000-00000000000b',
  carol: '00000000-0000-4000-8000-00000000000c',
};
const USERS = [
  { id: ID.alice, username: 'alice', password: 'alicepass1', display_name: 'Alice', is_admin: true },
  { id: ID.bob, username: 'bob', password: 'bobpass12', display_name: 'Bob W' },
  { id: ID.carol, username: 'carol', password: 'carolpass1', display_name: null },
];
const tagOf = (uid) => crypto.createHash('sha256').update(uid).digest('hex').slice(0, 8);
const IOS_TEXT = 'On iPhone, reminders come to the Frostline app: tap Share → Add to Home Screen, then open Frostline from its icon.';

/** The app with the fake Supabase and fake push, a saved chat login for `as`, the date fixed. */
async function remApp(env, { as = 'alice', seed = {}, push = {}, signedIn = true, storage = {}, ...opts } = {}) {
  const s = { users: USERS, invites: [], friends: [['alice', 'bob'], ['alice', 'carol']], persist: true, ...seed };
  const a = await env.app({
    unlocked: false, width: 390, height: 844, timezoneId: 'Europe/Berlin', locale: 'en-GB', clipboard: true, ...opts,
    storage: { ...(signedIn ? { [STORE]: { access_token: 'tok-seed', refresh_token: 'ref-seed', user: { id: ID[as], email: `${as}@frostline.invalid` } } } : {}), ...storage },
    init: [{ fn: (x) => { window.__FAKE_CHAT_SEED__ = x; }, arg: s }, { path: FAKE }, { fn: (x) => { window.__FAKE_PUSH_SEED__ = x; }, arg: push }, { path: PUSH }],
  });
  await a.page.clock.setFixedTime(NOW);
  if (signedIn) await a.page.waitForFunction(() => document.documentElement.dataset.chat === 'member', null, { timeout: 15000 });
  return a;
}
const backend = (page, fn, arg) => page.evaluate(fn, arg);
const makeAlliance = (page) => backend(page, () => {
  const f = window.__fakeChat;
  const g = f.makeAlliance('alice');
  f.as('alice').rpc('add_group_members', { p_conversation: g, p_members: [f.idOf('bob'), f.idOf('carol')] });
  f.as('alice').rpc('set_group_role', { p_conversation: g, p_user: f.idOf('carol'), p_role: 'leader' });
  return g;
});
const addEvent = (page, gid, extra = {}) => backend(page, ({ g, e }) => window.__fakeChat.addEvent(g, e), {
  g: gid, e: { kind: 'bear1', title: 'Bear Trap 1', first_at: '2026-12-11T19:00:00.000Z', every_s: 172800, ...extra },
});
const pushCalls = (page) => page.evaluate(() => window.__fakePush.calls.map((c) => (typeof c === 'string' ? c : Object.keys(c)[0])));
const rpcCalls = (page, name) => page.evaluate((n) => window.__fakeChat.calls.filter((c) => c.name === n).map((c) => c.args), name);
const devices = (page) => page.evaluate(() => window.__fakeChat.pushDevices.map((d) => ({ ...d })));
const toastIs = (page, text) => page.waitForFunction((t) => document.querySelector('.chat-toast.show')?.textContent === t, text);
/** What sw.js finds in IndexedDB (written by the page). */
const idbState = (page) => page.evaluate(() => new Promise((resolve) => {
  const r = indexedDB.open('frostline-push', 1);
  r.onupgradeneeded = () => r.result.createObjectStore('kv');
  r.onsuccess = () => { const q = r.result.transaction('kv').objectStore('kv').get('state'); q.onsuccess = () => { r.result.close(); resolve(q.result || {}); }; };
}));

async function openChat(page) {
  await page.click('#hamburger');
  await page.waitForSelector('#themes-drawer.open');
  await page.click('#btn-chat');
  await page.waitForSelector('.chat-panel[data-screen=home]');
}
async function openSettings(page) {
  await openChat(page);
  await page.click('.chat-settings-btn');
  await page.waitForSelector('.chat-panel[data-screen=settings]');
}
async function openEvents(page) {
  await openChat(page);
  await page.click('.chat-row:has-text("[iCe] Wolves")');
  await page.click('.cm-info-btn');
  await page.waitForSelector('.ev-section button:has-text("📅 Events")');
  await page.click('.ev-section button:has-text("📅 Events")');
  await page.waitForSelector('.chat-panel[data-screen=events] .ev-card');
}
const chips = (page) => page.$$eval('.ev-card .rm-chip', (b) => b.map((x) => [x.textContent, x.getAttribute('aria-pressed')]));

/** sw.js, run in the page with a fake `self` (the page's own IndexedDB is the one the page wrote). */
async function loadSw(page, { visible = false } = {}) {
  await page.evaluate(async (vis) => {
    const src = await (await fetch('/sw.js')).text();
    const sw = { h: {}, shown: [], posted: [], opened: [], focused: 0, subscribed: [], wins: [] };
    const win = { url: `${location.origin}/index.html`, visibilityState: vis ? 'visible' : 'hidden', focus: async () => { sw.focused += 1; }, postMessage: (m) => sw.posted.push(m) };
    if (vis !== null) sw.wins.push(win);
    sw.win = win;
    window.__sw = sw;
    const fakeSelf = {
      addEventListener: (t, f) => { sw.h[t] = f; },
      skipWaiting() {},
      location: { origin: location.origin },
      registration: {
        showNotification: async (title, options) => { sw.shown.push({ title, options: JSON.parse(JSON.stringify(options)) }); },
        pushManager: { subscribe: async (o) => { sw.subscribed.push(btoa(String.fromCharCode(...o.applicationServerKey)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')); return { endpoint: 'https://fcm.googleapis.com/fcm/send/renewed:APA91bH-renewed' }; } },
      },
      clients: { matchAll: async () => sw.wins, openWindow: async (u) => { sw.opened.push(u); }, claim() {} },
    };
    // eslint-disable-next-line no-new-func
    new Function('self', src)(fakeSelf);
  }, visible);
}
/** One push message into sw.js; resolves the notification it showed. data: an object, a string (raw), or undefined (no data). */
const swPush = (page, data) => page.evaluate(async (d) => {
  let p = null;
  const ev = { data: d === undefined ? null : { json: () => (typeof d === 'string' ? JSON.parse(d) : d) }, waitUntil: (x) => { p = x; } };
  window.__sw.h.push(ev);
  await p;
  return window.__sw.shown.at(-1);
}, data);
const swClick = (page, data) => page.evaluate(async (d) => {
  let p = null;
  let closed = false;
  window.__sw.h.notificationclick({ notification: { data: d, close: () => { closed = true; } }, waitUntil: (x) => { p = x; } });
  await p;
  return { closed, opened: window.__sw.opened.slice(), posted: window.__sw.posted.slice(), focused: window.__sw.focused };
}, data);

siteSuite('reminders', (env) => {
  test('Chat account: one tap turns reminders on for this phone (the question, then the subscription, then saved); Send me a test (5 an hour); quiet hours; Turn off', async () => {
    const { page, errors } = await remApp(env);
    await openSettings(page);
    await page.waitForSelector('.rm-section[data-state=off]');
    assert.equal(await page.textContent('.rm-section .chat-section-title'), 'Phone reminders');
    assert.match(await page.textContent('.rm-section'), /🔕 Reminders are off on this phone\. Turn them on to get a reminder before your groups’ events\./);
    assert.match(await page.textContent('.rm-section'), /Reminders need Frostline’s server\. If one is late or missing, check the game\./);
    assert.equal((await pushCalls(page)).includes('requestPermission'), false, 'nothing is asked until the tap');
    await page.click('.rm-section .rm-on:text-is("🔔 Turn on reminders on this phone")');
    await toastIs(page, 'Reminders are on for this phone');
    await page.waitForSelector('.rm-section[data-state=on]');
    assert.deepEqual((await pushCalls(page)).filter((c) => ['requestPermission', 'subscribe', 'unsubscribe'].includes(c)), ['requestPermission', 'subscribe'], 'the question, then the subscription');
    const sub = await page.evaluate(() => window.__fakePush.calls.find((c) => c.subscribe));
    assert.deepEqual(sub, { subscribe: `B${'A'.repeat(86)}`, userVisibleOnly: true }, 'with the key chat-push serves, visible notifications only');
    const [dev] = await devices(page);
    const ep = await page.evaluate(() => window.__fakePush.sub.endpoint);
    assert.deepEqual([dev.user_id, dev.endpoint, dev.key_version, dev.platform], [ID.alice, ep, 1, 'desktop'], '(the test browser says it is a desktop Chrome)');
    const st = await idbState(page);
    assert.equal(st.u, tagOf(ID.alice), 'the service worker knows whose phone this is');
    assert.equal(st.key, `B${'A'.repeat(86)}`);
    assert.match(await page.textContent('.rm-section .rm-on-note'), /✓ Reminders are on for this phone\./);
    // the test button: 5 an hour, then the database's own words
    for (let i = 0; i < 5; i++) {
      await page.click('.rm-test');
      await toastIs(page, 'Test sent — it should arrive in a few seconds');
      await page.evaluate(() => document.querySelector('.chat-toast').classList.remove('show'));
    }
    assert.equal(await page.evaluate(() => window.__fakeChat.pushQueue.filter((q) => q.kind === 'test').length), 5);
    await page.click('.rm-test');
    await toastIs(page, 'You can send 5 tests an hour — try again later');
    // quiet hours (this phone's own clock): written where the service worker reads them
    await page.selectOption('.rm-quiet-from', '22');
    await page.selectOption('.rm-quiet-to', '7');
    await toastIs(page, 'Quiet from 22:00 to 07:00');
    assert.deepEqual([(await idbState(page)).qs, (await idbState(page)).qe], [22, 7]);
    await page.selectOption('.rm-quiet-from', '');
    await toastIs(page, 'Quiet hours off');
    assert.deepEqual([(await idbState(page)).qs, (await idbState(page)).qe], [null, null]);
    // off on this phone: the database forgets it, the browser lets go
    await page.click('.rm-off-btn');
    await toastIs(page, 'Reminders are off on this phone');
    await page.waitForSelector('.rm-section[data-state=off]');
    assert.deepEqual(await devices(page), []);
    assert.deepEqual((await rpcCalls(page, 'push_unsubscribe')).map((a) => a.p_endpoint), [ep]);
    assert.ok((await pushCalls(page)).includes('unsubscribe'));
    assert.deepEqual(errors, []);
  });

  test('when it cannot be turned on: the person says no or has blocked it, the service worker is not ready, a push service off the list, an iPhone Safari tab, a browser without push', async () => {
    {
      const { page, errors } = await remApp(env, { push: { answer: 'denied' } });
      await openSettings(page);
      await page.click('.rm-section .rm-on');
      await toastIs(page, 'Notifications are blocked for Frostline. Allow them in your phone’s settings, then try again.');
      assert.deepEqual(await devices(page), []);
      await page.click('.chat-back');
      await page.click('.chat-settings-btn');
      await page.waitForSelector('.rm-section[data-state=blocked]');
      assert.match(await page.textContent('.rm-section'), /🔕 Reminders are off on this phone\. Notifications are blocked for Frostline\./);
      assert.equal(await page.locator('.rm-section .rm-on').count(), 0, 'no button that cannot work');
      assert.deepEqual(errors, []);
    }
    {
      const { page, errors } = await remApp(env, { push: { noRegistration: true } });
      await openSettings(page);
      await page.click('.rm-section .rm-on');
      await toastIs(page, 'Try again in a moment');
      assert.equal((await pushCalls(page)).includes('requestPermission'), false, 'and nothing was asked');
      assert.deepEqual(errors, []);
    }
    {
      const { page, errors } = await remApp(env, { push: { host: 'push.example.com' } });
      await openSettings(page);
      await page.click('.rm-section .rm-on');
      await toastIs(page, 'Reminders don\'t work in this browser yet — try Chrome');
      assert.deepEqual(await devices(page), [], 'an unknown push service is never saved');
      assert.equal(await page.evaluate(() => window.__fakePush.sub), null, '… and the browser lets go of the subscription too');
      assert.ok((await pushCalls(page)).includes('unsubscribe'));
      assert.deepEqual(errors, []);
    }
    {
      const { page, errors } = await remApp(env, { push: { ios: true } });
      const gid = await makeAlliance(page);
      await addEvent(page, gid);
      await openSettings(page);
      await page.waitForSelector('.rm-section[data-state=ios-tab]');
      assert.equal(await page.textContent('.rm-section .rm-ios'), IOS_TEXT);
      assert.equal(await page.locator('.rm-section .rm-on').count(), 0, 'the guidance instead of the button');
      await page.keyboard.press('Escape');
      await page.keyboard.press('Escape');
      await openEvents(page);
      await page.waitForSelector('.rm-banner[data-state=ios-tab]');
      assert.equal(await page.textContent('.rm-banner'), `🔕 Reminders are off on this phone.${IOS_TEXT}`);
      assert.deepEqual(errors, []);
    }
    {
      const { page, errors } = await remApp(env, { push: { noPush: true } });
      await openSettings(page);
      await page.waitForSelector('.rm-section[data-state=unsupported]');
      assert.match(await page.textContent('.rm-section'), /This browser can’t show reminders\. Try Chrome\./);
      assert.deepEqual(errors, []);
    }
  });

  test('Events: "Remind me" picks per event (60 / 30 / 10 / When it starts) are saved for me; the banner turns this phone on; the calendar file starts with my picks', async () => {
    const { page, errors } = await remApp(env, { as: 'bob' });
    const gid = await makeAlliance(page);
    const eid = await addEvent(page, gid);
    await addEvent(page, gid, { title: 'Over', first_at: '2026-12-01T10:00:00.000Z', every_s: null });
    await openEvents(page);
    await page.waitForSelector('.rm-banner[data-state=off]');
    assert.equal(await page.textContent('.rm-banner p'), '🔕 Reminders are off on this phone.');
    assert.deepEqual(await chips(page), [['60 min', 'false'], ['30 min', 'false'], ['10 min', 'false'], ['When it starts', 'false']], 'nothing is ticked for me');
    assert.equal(await page.locator('.ev-card:has(.ev-title bdi:text-is("Over")) .rm-chip').count(), 0, 'a finished event has no picks');
    await page.click('.ev-card .rm-chip[data-min="10"]');
    await toastIs(page, 'Saved — turn on reminders on this phone to get them');
    await page.click('.ev-card .rm-chip[data-min="60"]');
    await page.waitForFunction(() => window.__fakeChat.calls.filter((c) => c.name === 'set_event_reminder').length === 2);
    assert.deepEqual((await rpcCalls(page, 'set_event_reminder')).map((a) => [a.p_event, a.p_minutes]), [[eid, [10]], [eid, [60, 10]]]);
    assert.deepEqual(await page.evaluate(() => window.__fakeChat.reminders), [{ user_id: ID.bob, event_id: eid, minutes: [60, 10] }]);
    // the banner turns this phone on, then goes
    await page.click('.rm-banner .rm-on:text-is("🔔 Turn on")');
    await toastIs(page, 'Reminders are on for this phone');
    await page.waitForSelector('.rm-banner', { state: 'hidden' });
    await page.click('.ev-card .rm-chip[data-min="0"]');
    await toastIs(page, 'Reminder saved');
    assert.deepEqual(await page.evaluate(() => window.__fakeChat.reminders[0].minutes), [60, 10, 0]);
    // the calendar file's alarms start as my picks
    await page.click('.ev-card button:has-text("📅 Add to calendar")');
    assert.deepEqual(await page.$$eval('.chat-sheet .chat-choice', (b) => b.map((x) => [x.textContent, x.getAttribute('aria-pressed')])),
      [['60 min', 'true'], ['30 min', 'false'], ['10 min', 'true'], ['When it starts', 'true']]);
    const [dl] = await Promise.all([page.waitForEvent('download'), page.click('.chat-sheet button:has-text("Download calendar file")')]);
    const ics = fs.readFileSync(await dl.path(), 'utf8');
    assert.deepEqual(ics.match(/TRIGGER:-PT\d+M/g), ['TRIGGER:-PT60M', 'TRIGGER:-PT10M', 'TRIGGER:-PT0M']);
    // after a reload the picks are still mine (from the database), and the banner stays away
    await page.reload();
    await page.waitForFunction(() => document.documentElement.dataset.chat === 'member', null, { timeout: 15000 });
    await openEvents(page);
    await page.waitForFunction(() => document.querySelectorAll('.ev-card .rm-chip[aria-pressed=true]').length === 3);
    assert.deepEqual(await chips(page), [['60 min', 'true'], ['30 min', 'false'], ['10 min', 'true'], ['When it starts', 'true']]);
    assert.equal(await page.locator('.rm-banner:visible').count(), 0);
    // all off again
    for (const m of ['60', '10', '0']) await page.click(`.ev-card .rm-chip[data-min="${m}"]`);
    await toastIs(page, 'Reminder off');
    await page.waitForFunction(() => window.__fakeChat.reminders.length === 0);
    // a refusal is shown, and the chip goes back
    await backend(page, () => window.__fakeChat.failNext.set('set_event_reminder', { message: 'Up to 60 reminder changes an hour — try again later', code: '54000' }));
    await page.click('.ev-card .rm-chip[data-min="30"]');
    await toastIs(page, 'Up to 60 reminder changes an hour — try again later');
    await page.waitForFunction(() => document.querySelector('.ev-card .rm-chip[data-min="30"]').getAttribute('aria-pressed') === 'false');
    assert.deepEqual(errors, []);
  });

  test('☰ Game time → "Add all to calendar" starts with my reminder picks (10 minutes when I have none)', async () => {
    const { page, errors } = await remApp(env, { as: 'bob' });
    const gid = await makeAlliance(page);
    const bear = await addEvent(page, gid);
    await addEvent(page, gid, { kind: 'foundry', title: 'Foundry', first_at: '2026-12-10T19:00:00.000Z', every_s: 1209600, duration_s: 3600 });
    await backend(page, (e) => { const f = window.__fakeChat; f.reminders.push({ user_id: f.idOf('bob'), event_id: e, minutes: [30] }); }, bear);
    await page.click('#hamburger');
    await page.click('#drawer-time-btn');
    await page.waitForSelector('#tool-overlay.open .wt-event');
    await page.click('.wt-card:has-text("Your alliance") button:has-text("Add all to calendar")');
    assert.deepEqual(await page.$$eval('.wt-cal .wt-chip', (b) => b.map((x) => [x.textContent, x.getAttribute('aria-pressed')])),
      [['60 min', 'false'], ['30 min', 'true'], ['10 min', 'false'], ['When it starts', 'false']]);
    const [dl] = await Promise.all([page.waitForEvent('download'), page.click('.wt-cal button:has-text("Download calendar file")')]);
    assert.deepEqual(fs.readFileSync(await dl.path(), 'utf8').match(/TRIGGER:-PT\d+M/g), ['TRIGGER:-PT30M', 'TRIGGER:-PT30M']);
    assert.deepEqual(errors, []);
  });

  test('the fake database refuses like the real one: every wording and its code', async () => {
    const { page, errors } = await remApp(env, { as: 'bob' });
    const gid = await makeAlliance(page);
    const eid = await addEvent(page, gid);
    const out = (who, name, args) => backend(page, ({ w, n, a }) => {
      try { return { ok: window.__fakeChat.as(w).rpc(n, a) }; } catch (e) { return { err: e.message, code: e.code }; }
    }, { w: who, n: name, a: args });
    const good = { p_endpoint: 'https://fcm.googleapis.com/fcm/send/abc:APA91bH-1', p_p256dh: 'B'.repeat(87), p_auth: 'A'.repeat(22) };
    const cases = [
      ['push_subscribe', { ...good, p_endpoint: 'https://evil.example.com/x' }, 'Reminders don\'t work in this browser yet — try Chrome', '22023'],
      ['push_subscribe', { ...good, p_endpoint: 'https://fcm.googleapis.com:443/x' }, 'Reminders don\'t work in this browser yet — try Chrome', '22023'],
      ['push_subscribe', { ...good, p_p256dh: 'B'.repeat(86) }, 'This phone sent a broken reminder key — turn reminders off and on again', '22023'],
      ['push_subscribe', { ...good, p_key_version: 0 }, 'This copy of Frostline is out of date — reload the page and try again', '22023'],
      ['set_event_reminder', { p_event: eid, p_minutes: [5] }, 'Pick when to be reminded', '22023'],
      ['set_event_reminder', { p_event: 999, p_minutes: [10] }, 'That event is gone', '22023'],
      ['push_test', {}, 'Turn on reminders on this phone first', '22023'],
    ];
    for (const [n, a, msg, code] of cases) {
      const r = await out('bob', n, a);
      assert.deepEqual([r.err, r.code], [msg, code], `${n} ${JSON.stringify(a)}`);
    }
    await backend(page, () => window.__fakeChat.addUser({ username: 'zed', password: 'zedpass123' }));
    assert.deepEqual(Object.values(await out('zed', 'set_event_reminder', { p_event: eid, p_minutes: [10] })), ['You are not in this chat', '42501']);
    // the endpoint allow-list is the database's, character for character
    const sql = fs.readFileSync(path.join(APP_ROOT, 'supabase/migrations/20261214000000_chat_reminders.sql'), 'utf8');
    const pattern = /and p_endpoint ~ '([^']+)';/.exec(sql)[1];
    const src = fs.readFileSync(FAKE, 'utf8');
    assert.ok(src.includes(`new RegExp('${pattern.replace(/\\/g, '\\\\')}')`), 'the fake uses the same pattern');
    // the 6th phone pushes out the least used one, and says how many
    for (let i = 1; i <= 5; i++) assert.equal((await out('bob', 'push_subscribe', { ...good, p_endpoint: `https://fcm.googleapis.com/fcm/send/p${i}:x` })).ok, 0);
    assert.equal((await out('bob', 'push_subscribe', { ...good, p_endpoint: 'https://fcm.googleapis.com/fcm/send/p6:x' })).ok, 1);
    assert.equal((await devices(page)).some((d) => d.endpoint.includes('/p1:')), false);
    // a phone address of another account with other keys: refused (the same browser shows the same keys)
    await backend(page, () => window.__fakeChat.addUser({ username: 'yan', password: 'yanpass123' }));
    assert.deepEqual(Object.values(await out('yan', 'push_subscribe', { ...good, p_endpoint: 'https://fcm.googleapis.com/fcm/send/p6:x', p_p256dh: 'C'.repeat(87) })),
      ['This phone gets reminders for another account — turn them off there first', '42501']);
    assert.equal((await out('yan', 'push_subscribe', { ...good, p_endpoint: 'https://fcm.googleapis.com/fcm/send/p6:x' })).ok, 0, 'the same keys: it moves over (a shared phone)');
    // 100 events with reminders at most
    await backend(page, ({ g }) => { const f = window.__fakeChat; for (let i = 0; i < 100; i++) f.reminders.push({ user_id: f.idOf('bob'), event_id: 1000 + i, minutes: [10] }); f.addEvent(g, { title: 'One more' }); }, { g: gid });
    const more = await backend(page, () => window.__fakeChat.chatEvents.at(-1).id);
    assert.deepEqual(Object.values(await out('bob', 'set_event_reminder', { p_event: more, p_minutes: [10] })), ['You can have reminders on up to 100 events', '54000']);
    assert.deepEqual(errors, []);
  });

  test('the 6th phone: the oldest is turned off and the app says so; Admin → Room shows the phone reminder numbers', async () => {
    const { page, errors } = await remApp(env);
    await backend(page, () => {
      const f = window.__fakeChat;
      for (let i = 1; i <= 5; i++) f.pushDevices.push({ id: f.nextDeviceId++, user_id: f.idOf('alice'), endpoint: `https://fcm.googleapis.com/fcm/send/old${i}:x`, p256dh: 'B'.repeat(87), auth: 'A'.repeat(22), key_version: 1, platform: 'android', created_at: `2026-11-0${i}T10:00:00.000Z`, last_ok_at: null, fail_count: 0 });
      const keep = f.pushDevices.at(-1).id;      // (rows of a phone that stays)
      f.pushQueue.push({ id: 1, device_id: keep, status: 'sent' }, { id: 2, device_id: keep, status: 'sent' }, { id: 3, device_id: keep, status: 'failed' },
        { id: 4, device_id: keep, status: 'dropped', user_id: 'u', event_id: 1, occurrence_at: 'x', minutes: 10 });
      f.pushBadToken = 2;
    });
    await openSettings(page);
    await page.click('.rm-section .rm-on');
    await toastIs(page, 'You have 5 phones with reminders; the oldest one was turned off.');
    assert.equal((await devices(page)).length, 5);
    assert.equal((await devices(page)).some((d) => d.endpoint.includes('old1')), false, 'the oldest went');
    await page.click('.chat-back');
    await page.click('.chat-settings-btn');
    await page.click('button:has-text("🛡 Open admin")');
    await page.click('.chat-seg-btn >> text=Room');
    await page.waitForSelector('.rm-room');
    const room = await page.textContent('.rm-room');
    assert.match(room, /Phone reminders/);
    assert.match(room, /5 phones have reminders on\./);
    assert.match(room, /Last 7 days: 2 sent, 1 could not be delivered\./);
    assert.match(room, /2 calls to the reminder sender with a wrong key in the last day/);
    assert.match(room, /1 reminders were skipped in the last 7 days: one person had more than 40 in the same hour\./);
    assert.deepEqual(errors, []);
  });

  test('signing out removes this phone (every way out goes through ChatApi.signOut); a forced sign-out only lets go on the phone', async () => {
    const { page, errors } = await remApp(env);
    await openSettings(page);
    await page.click('.rm-section .rm-on');
    await toastIs(page, 'Reminders are on for this phone');
    const ep = await page.evaluate(() => window.__fakePush.sub.endpoint);
    await page.click('.chat-panel button:text-is("Sign out of chat")');
    await page.click('.chat-dialog-buttons button:text-is("Sign out")');
    await page.waitForSelector('.chat-panel[data-screen=auth]');
    assert.deepEqual((await rpcCalls(page, 'push_unsubscribe')).map((a) => a.p_endpoint), [ep], 'the database forgets this phone');
    assert.deepEqual(await devices(page), []);
    assert.equal(await page.evaluate(() => window.__fakePush.sub), null, 'the browser lets go of the subscription');
    assert.equal((await idbState(page)).u, '', 'a reminder still on its way shows no event text');
    assert.equal(await page.evaluate(() => localStorage.getItem('frostline:push')), null);
    // signed in again and on again; then the login is refused (an auth error): only the phone lets go
    await page.fill('input[name=username]', 'alice');
    await page.fill('input[name=password]', 'alicepass1');
    await page.click('.chat-form button[type=submit]');
    await page.waitForSelector('.chat-panel[data-screen=home]');
    await page.click('.chat-settings-btn');
    await page.click('.rm-section .rm-on');
    await toastIs(page, 'Reminders are on for this phone');
    const before = (await rpcCalls(page, 'push_unsubscribe')).length;
    await backend(page, () => { const s = JSON.parse(localStorage.getItem('sb-rqfmlniwobkvlenrqfjr-auth-token')); window.__fakeChat.revoked.add(s.access_token); });
    await page.click('.chat-back');
    await page.click('.chat-friends-btn');
    await page.waitForSelector('.chat-panel[data-screen=auth]');
    assert.equal((await rpcCalls(page, 'push_unsubscribe')).length, before, 'no call with a refused login');
    assert.equal(await page.evaluate(() => window.__fakePush.sub), null, 'but the phone let go');
    assert.equal((await devices(page)).length, 1, '(the database row goes when the push service answers 410)');
    assert.deepEqual(errors.filter((e) => !/401|403/.test(e)), []);
  });

  test('chat-push cannot hand out a key right now (503, e.g. the database is unreachable): a calm message, no question asked, and the quiet open check just waits', async () => {
    const { page, errors } = await remApp(env, { seed: { pushKey: null } });
    await openSettings(page);
    await page.waitForSelector('.rm-section[data-state=off]');
    await page.click('.rm-section .rm-on');
    await toastIs(page, 'Reminders are not ready yet — try again later');
    assert.equal((await pushCalls(page)).includes('requestPermission'), false, 'the browser\'s question is not asked');
    assert.deepEqual(await devices(page), []);
    await page.waitForSelector('.rm-section .rm-on', { state: 'visible' });
    // a phone that had them on: the open check finds no key and leaves everything as it is
    await page.evaluate(() => localStorage.setItem('frostline:push', JSON.stringify({ uid: '00000000-0000-4000-8000-00000000000a', hash: 'x', key: `B${'A'.repeat(86)}`, version: 1 })));
    await page.evaluate(() => { window.__fakePush.permission = 'granted'; window.__fakePush.sub = window.__fakePush.makeSub(); window.__fakePush.save(); });
    await page.reload();
    await page.waitForFunction(() => document.documentElement.dataset.chat === 'member', null, { timeout: 15000 });
    await page.waitForFunction(() => window.__fakeChat.calls.some((c) => c.name === 'fn.push-key'), null, { timeout: 15000 });
    await page.waitForTimeout(300);
    assert.equal((await rpcCalls(page, 'push_subscribe')).length, 0);
    assert.notEqual(await page.evaluate(() => window.__fakePush.sub), null, 'the subscription is kept for when the key is back');
    assert.notEqual(await page.evaluate(() => localStorage.getItem('frostline:push')), null);
    assert.deepEqual(errors, []);
  });

  test('Supabase ends the login by itself (SIGNED_OUT, not asked for): this phone stops getting reminders, on the phone only', async () => {
    const { page, errors } = await remApp(env);
    await openSettings(page);
    await page.click('.rm-section .rm-on');
    await toastIs(page, 'Reminders are on for this phone');
    await backend(page, () => window.__fakeChat.fireAuth('SIGNED_OUT'));
    await page.waitForFunction(() => window.__fakePush.sub === null);
    assert.ok((await pushCalls(page)).includes('unsubscribe'), 'the browser lets go of the subscription');
    assert.equal((await rpcCalls(page, 'push_unsubscribe')).length, 0, '(no call with a login that is gone)');
    assert.equal(await page.evaluate(() => localStorage.getItem('frostline:push')), null);
    await page.waitForFunction(() => new Promise((resolve) => {
      const r = indexedDB.open('frostline-push', 1);
      r.onsuccess = () => { const q = r.result.transaction('kv').objectStore('kv').get('state'); q.onsuccess = () => { r.result.close(); resolve(q.result?.u === ''); }; };
    }));
    await page.waitForSelector('.chat-panel[data-screen=auth]');
    assert.match(await page.textContent('.chat-panel'), /You were signed out\. Sign in again to keep chatting\./);
    assert.deepEqual(errors, []);
  });

  test('reminders were on here but nobody is signed in when Frostline opens: the phone lets go (without loading chat, and also when chat finds the login gone)', async () => {
    const opt = { 'frostline:push': { uid: ID.alice, hash: 'x', key: `B${'A'.repeat(86)}`, version: 1 } };
    {
      const { page, errors } = await remApp(env, { signedIn: false, storage: opt, push: { subscribed: true, permission: 'granted' } });
      await page.waitForFunction(() => window.__fakePush.sub === null);
      assert.equal(await page.evaluate(() => localStorage.getItem('frostline:push')), null);
      assert.deepEqual(errors, []);
    }
    {
      // a saved login for an account that is gone: chat starts, finds no session, and lets go too
      const ghost = { 'sb-rqfmlniwobkvlenrqfjr-auth-token': { access_token: 't', refresh_token: 'r', user: { id: '00000000-0000-4000-8000-0000000000ff', email: 'ghost@frostline.invalid' } } };
      const { page, errors } = await remApp(env, { signedIn: false, storage: { ...opt, ...ghost }, push: { subscribed: true, permission: 'granted' } });
      await page.waitForFunction(() => window.__fakePush.sub === null, null, { timeout: 15000 });
      assert.equal(await page.evaluate(() => localStorage.getItem('frostline:push')), null);
      assert.deepEqual(errors, []);
    }
  });

  test('new keys on the server (VAPID_VERSION 2): the next open signs this phone up again with them, and forgets the old address in the same call', async () => {
    const { page, errors } = await remApp(env);
    await openSettings(page);
    await page.click('.rm-section .rm-on');
    await toastIs(page, 'Reminders are on for this phone');
    const ep1 = await page.evaluate(() => window.__fakePush.sub.endpoint);
    await page.evaluate(() => sessionStorage.setItem('__fakePushKey', JSON.stringify({ publicKey: `C${'D'.repeat(86)}`, version: 2 })));
    await page.reload();
    await page.waitForFunction(() => document.documentElement.dataset.chat === 'member', null, { timeout: 15000 });
    await page.waitForFunction(() => window.__fakeChat.calls.some((c) => c.name === 'push_subscribe'), null, { timeout: 15000 });
    const keyCalls = await page.evaluate(() => window.__fakeChat.calls.filter((c) => c.name === 'fn.push-key'));
    assert.equal(keyCalls[0].cache, 'no-store', 'the key is asked for fresh on every open (not from an hour-old copy)');
    const ep2 = await page.evaluate(() => window.__fakePush.sub.endpoint);
    assert.notEqual(ep2, ep1);
    assert.deepEqual((await rpcCalls(page, 'push_subscribe')).map((a) => [a.p_endpoint, a.p_key_version, a.p_old_endpoint]), [[ep2, 2, ep1]]);
    assert.deepEqual((await devices(page)).map((d) => [d.endpoint, d.key_version]), [[ep2, 2]], 'no orphaned row left for the old one');
    assert.equal((await pushCalls(page)).includes('requestPermission'), false, 'never asks');
    assert.deepEqual(errors, []);
  });

  test('turning on where the browser still holds a subscription made with other keys: that one goes, and Frostline forgets its address in the same call', async () => {
    const { page, errors } = await remApp(env, { push: { subscribed: true, subscribedKey: `Z${'Z'.repeat(86)}`, permission: 'granted' } });
    const oldEp = await page.evaluate(() => window.__fakePush.sub.endpoint);
    await backend(page, (e) => { const f = window.__fakeChat; f.pushDevices.push({ id: f.nextDeviceId++, user_id: f.idOf('alice'), endpoint: e, p256dh: 'B'.repeat(87), auth: 'A'.repeat(22), key_version: 1, platform: 'android', created_at: new Date().toISOString(), last_ok_at: null, fail_count: 0 }); }, oldEp);
    await openSettings(page);
    await page.click('.rm-section .rm-on');
    await toastIs(page, 'Reminders are on for this phone');
    const ep = await page.evaluate(() => window.__fakePush.sub.endpoint);
    assert.notEqual(ep, oldEp);
    assert.deepEqual((await rpcCalls(page, 'push_subscribe')).map((a) => a.p_old_endpoint), [oldEp]);
    assert.deepEqual((await devices(page)).map((d) => d.endpoint), [ep], 'the old row is gone (it would never fail, so never be cleaned up)');
    assert.deepEqual(errors, []);
  });

  test('every open checks this phone quietly: a lost subscription, a phone the database forgot, a renewed address (old → new); never a question', async () => {
    const { page, errors } = await remApp(env);
    await openSettings(page);
    await page.click('.rm-section .rm-on');
    await toastIs(page, 'Reminders are on for this phone');
    const subs = () => rpcCalls(page, 'push_subscribe');
    assert.equal((await subs()).length, 1);
    const reopen = async () => {
      await page.reload();
      await page.waitForFunction(() => document.documentElement.dataset.chat === 'member', null, { timeout: 15000 });
      await page.waitForFunction(() => window.__fakeChat.calls.some((c) => c.name === 'my_push_devices'), null, { timeout: 15000 });
      await page.waitForTimeout(300);
    };
    // nothing changed: one cheap read, no write
    await reopen();
    assert.equal((await subs()).length, 0, 'no write when all is well (calls are counted per page)');
    // the browser lost the subscription: signed up again, no question
    await backend(page, () => { window.__fakePush.sub = null; window.__fakePush.save(); });
    await reopen();
    await page.waitForFunction(() => window.__fakeChat.calls.some((c) => c.name === 'push_subscribe'));
    assert.equal((await pushCalls(page)).includes('requestPermission'), false, 'never asks');
    assert.ok((await pushCalls(page)).includes('subscribe'));
    const ep2 = await page.evaluate(() => window.__fakePush.sub.endpoint);
    assert.ok((await devices(page)).some((d) => d.endpoint === ep2));
    // the database lost the phone: saved again
    await backend(page, () => { window.__fakeChat.pushDevices = []; });
    await reopen();
    await page.waitForFunction(() => window.__fakeChat.calls.some((c) => c.name === 'push_subscribe'));
    assert.deepEqual((await devices(page)).map((d) => d.endpoint), [ep2]);
    // the browser renewed the address (sw.js left a note): Frostline is told old → new
    await page.evaluate((old) => new Promise((resolve) => {
      const r = indexedDB.open('frostline-push', 1);
      r.onsuccess = () => {
        const tx = r.result.transaction('kv', 'readwrite');
        const store = tx.objectStore('kv');
        const q = store.get('state');
        q.onsuccess = () => store.put({ ...q.result, changed: { old, new: 'x' } }, 'state');
        tx.oncomplete = () => { r.result.close(); resolve(); };
      };
    }), ep2);
    await backend(page, () => { const f = window.__fakePush; f.sub = f.makeSub(); f.save(); });
    await reopen();
    await page.waitForFunction(() => window.__fakeChat.calls.some((c) => c.name === 'push_subscribe'));
    const ep3 = await page.evaluate(() => window.__fakePush.sub.endpoint);
    assert.deepEqual((await subs()).map((a) => [a.p_endpoint, a.p_old_endpoint]), [[ep3, ep2]]);
    assert.deepEqual((await devices(page)).map((d) => d.endpoint), [ep3], 'the old address is gone');
    assert.equal((await idbState(page)).changed, null, 'the note is cleared');
    // not turned on here: nothing at all
    assert.deepEqual(errors, []);
  });

  test('signed in but never turned on here: the open writes whose phone it is and nothing else', async () => {
    const { page, errors } = await remApp(env, { as: 'bob', push: { permission: 'granted', subscribed: true } });
    await page.waitForFunction(() => window.__fakeChat.calls.some((c) => c.name === 'my_conversations'));
    await page.waitForTimeout(500);
    assert.equal((await idbState(page)).u, tagOf(ID.bob));
    assert.equal((await rpcCalls(page, 'push_subscribe')).length, 0, 'no sign-up the person did not ask for');
    assert.deepEqual((await pushCalls(page)).filter((c) => ['requestPermission', 'subscribe', 'unsubscribe'].includes(c)), []);
    assert.deepEqual(errors, []);
  });

  /** index.html with a fake push registration; version.json answers `versions` in turn (the last one again after that). */
  async function healPage({ subscribed, versions }) {
    const ctx = await env.browser.newContext({ viewport: { width: 390, height: 844 }, serviceWorkers: 'block' });
    await ctx.addInitScript((x) => { window.__FAKE_PUSH_SEED__ = x; }, { subscribed, permission: 'granted' });
    await ctx.addInitScript({ path: PUSH });
    await ctx.addInitScript(() => { try { localStorage.setItem('frostline:age18', '1'); } catch { /* blocked */ } });
    await ctx.route((url) => url.hostname !== '127.0.0.1', (route) => route.abort());
    await ctx.route('**/art.js*', (route) => route.fulfill({ status: 200, contentType: 'text/javascript', body: 'window.ART = [];' }));
    let asked = 0;
    await ctx.route('**/version.json*', (route) => {
      const v = versions[Math.min(asked, versions.length - 1)];
      asked += 1;
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ version: v }) });
    });
    const page = await ctx.newPage();
    await page.goto(`${env.server.url}/index.html`, { waitUntil: 'load' });
    await page.waitForTimeout(2500);                        // (time for every reload it wants to do)
    await page.waitForFunction(() => document.readyState === 'complete');
    // the kept log, cut into page loads: [[calls of load 1], [calls of load 2], …]
    const log = await page.evaluate(() => JSON.parse(sessionStorage.getItem('__fakePushLog') || '[]'));
    const loads = [];
    for (const c of log) { if (c === 'load') loads.push([]); else loads.at(-1)?.push(c); }
    await ctx.close();
    return loads;
  }
  test('the self-heal on a new version keeps a service worker that holds reminders (updated, not dropped); one without them is dropped as before', async () => {
    const kept = await healPage({ subscribed: true, versions: ['wos999', 'wos132'] });
    assert.equal(kept.length, 2, 'one reload, and the new build is running');
    assert.equal(kept.flat().includes('unregister'), false, 'a service worker that holds reminders is never dropped');
    assert.ok(kept[0].includes('update'), 'it is told to update');
    const plain = await healPage({ subscribed: false, versions: ['wos999', 'wos132'] });
    assert.equal(plain.length, 2);
    assert.ok(plain[0].includes('unregister'), 'one without reminders is dropped, as before');
  });

  test('the self-heal\'s safety valve: still the old build after the gentle reload → every service worker is dropped once (reminders sign up again by themselves), then it stops', async () => {
    const loads = await healPage({ subscribed: true, versions: ['wos999'] });
    assert.equal(loads.length, 3, 'two reloads, then it stops (no loop)');
    assert.equal(loads[0].includes('unregister'), false, 'the first try keeps the reminders');
    assert.ok(loads[1].includes('unregister'), 'the second drops the stuck worker anyway');
    assert.equal(loads[2].includes('unregister'), false, 'and then it leaves things alone');
  });

  test('a database without the reminders update: no reminder controls anywhere, nothing shown as broken', async () => {
    const { page, errors } = await remApp(env, { seed: { noReminders: true } });
    const gid = await makeAlliance(page);
    await addEvent(page, gid);
    await openEvents(page);
    assert.equal(await page.locator('.rm-chip').count(), 0, 'no Remind me chips');
    assert.equal(await page.locator('.rm-banner:visible').count(), 0, 'no banner');
    await page.click('.ev-card button:has-text("📅 Add to calendar")');
    assert.deepEqual(await page.$$eval('.chat-sheet .chat-choice[aria-pressed=true]', (b) => b.map((x) => x.textContent)), ['10 min'], 'the calendar still starts at 10 minutes');
    await page.keyboard.press('Escape');
    await page.keyboard.press('Escape');
    await page.keyboard.press('Escape');
    await page.keyboard.press('Escape');
    await page.click('.chat-settings-btn');
    await page.waitForSelector('.chat-panel[data-screen=settings]');
    await page.waitForFunction(() => window.__fakeChat.calls.some((c) => c.name === 'my_push_devices'));
    await page.waitForTimeout(300);
    assert.equal(await page.locator('.rm-section:visible').count(), 0, 'no Phone reminders part');
    await page.click('button:has-text("🛡 Open admin")');
    await page.click('.chat-seg-btn >> text=Room');
    await page.waitForSelector('.chat-admin-pane :text("Chat in numbers")');
    assert.equal(await page.locator('.rm-room').count(), 0, 'no reminder numbers in Room');
    assert.doesNotMatch(await page.textContent('.chat-admin-pane'), /null|undefined|NaN/);
    assert.deepEqual(errors, []);
  });

  test('sw.js: a reminder is written on the phone from checked fields (its own time, "in 28 min"); anything off, or for someone else on this phone, is the plain "Frostline reminder"', async () => {
    const { page, errors } = await remApp(env);
    const gid = await makeAlliance(page);
    await page.waitForFunction((t) => new Promise((resolve) => {
      const r = indexedDB.open('frostline-push', 1);
      r.onupgradeneeded = () => r.result.createObjectStore('kv');
      r.onsuccess = () => { const q = r.result.transaction('kv').objectStore('kv').get('state'); q.onsuccess = () => { r.result.close(); resolve(q.result?.u === t); }; };
    }), tagOf(ID.alice));
    await loadSw(page, { visible: false });
    const u = tagOf(ID.alice);
    const r = { t: 'r', e: 7, c: gid, title: 'Bear Trap 1', start: '2026-12-10T14:33:00Z', min: 30, u };
    let n = await swPush(page, r);
    assert.equal(n.title, 'Bear Trap 1 · 14:33 UTC · 15:33 your time');
    assert.equal(n.options.body, 'in 28 min', 'counted from the start when shown');
    assert.deepEqual([n.options.tag, n.options.silent, n.options.renotify, n.options.icon, n.options.badge, n.options.data],
      [`ev-7-${Date.parse('2026-12-10T14:33:00Z')}`, false, true, '/assets/icon-192.png', '/assets/badge-96.png', { c: gid }]);
    n = await swPush(page, { ...r, start: '2026-12-10T23:30:00Z', min: 60 });
    assert.equal(n.title, 'Bear Trap 1 · 23:30 UTC · 00:30 your time (Fri)', 'the day is named when it is not the UTC day');
    n = await swPush(page, { ...r, start: '2026-12-10T14:05:00Z', min: 0 });
    assert.equal(n.options.body, 'starting now');
    n = await swPush(page, { ...r, start: '2026-12-10T13:00:00Z' });
    assert.equal(n.options.body, 'started at 13:00 UTC');
    // what the message cannot do: choose a link or words of its own
    n = await swPush(page, { ...r, url: 'https://evil.example.com/', body: 'Click here', title: `Bear‮ Trap​ 1`, icon: 'https://evil.example.com/i.png' });
    assert.equal(n.title, 'Bear Trap 1 · 14:33 UTC · 15:33 your time', 'direction and invisible characters are dropped');
    assert.equal(n.options.body, 'in 28 min');
    assert.equal(n.options.icon, '/assets/icon-192.png');
    assert.deepEqual(n.options.data, { c: gid }, 'nothing from the message but the checked group id');
    // anything off: the plain reminder (a notification is always shown — Safari's rule)
    const plain = ['Frostline reminder', 'Open Frostline to see your events.', null];
    for (const bad of [{ ...r, u: '00000000' }, { ...r, min: 15 }, { ...r, c: 'not-a-group' }, { ...r, start: 'tomorrow' }, { ...r, title: 'x'.repeat(41) },
      { ...r, title: '​' }, { ...r, e: 'seven' }, { ...r, t: 'other' }, 'not json at all', undefined]) {
      n = await swPush(page, typeof bad === 'string' ? bad : bad === undefined ? undefined : JSON.stringify(bad));
      assert.deepEqual([n.title, n.options.body, n.options.data.c], plain, JSON.stringify(bad));
    }
    n = await swPush(page, { t: 'test', u });
    assert.deepEqual([n.title, n.options.body, n.options.tag], ['Frostline test', 'Reminders work on this phone.', 'frostline-test']);
    assert.deepEqual(errors, []);
  });

  test('sw.js: silent while Frostline is on screen (shown there instead) and in this phone\'s quiet hours; a tap opens that group\'s Events, never an address from the message', async () => {
    const { page, errors } = await remApp(env);
    const gid = await makeAlliance(page);
    await addEvent(page, gid);
    await openSettings(page);
    await page.click('.rm-section .rm-on');
    await toastIs(page, 'Reminders are on for this phone');
    const u = tagOf(ID.alice);
    const r = { t: 'r', e: 7, c: gid, title: 'Bear Trap 1', start: '2026-12-10T14:33:00Z', min: 30, u };
    // on screen: silent, and the page shows it
    await loadSw(page, { visible: true });
    let n = await swPush(page, r);
    assert.equal(n.options.silent, true);
    assert.equal(n.options.renotify, false);
    assert.deepEqual(await page.evaluate(() => window.__sw.posted), [{ type: 'frostline-reminder', title: 'Bear Trap 1 · 14:33 UTC · 15:33 your time', body: 'in 28 min', c: gid }]);
    await page.evaluate((m) => window.__fakePush.message(m), { type: 'frostline-reminder', title: 'Bear Trap 1 · 14:33 UTC · 15:33 your time', body: 'in 28 min', c: gid });
    await toastIs(page, '🔔 Bear Trap 1 · 14:33 UTC · 15:33 your time — in 28 min');
    // quiet hours (15:05 on this phone): silent; outside them: not
    await page.selectOption('.rm-quiet-from', '15');
    await page.selectOption('.rm-quiet-to', '8');
    await toastIs(page, 'Quiet from 15:00 to 08:00');
    await loadSw(page, { visible: null });
    n = await swPush(page, r);
    assert.equal(n.options.silent, true, 'inside quiet hours (over midnight)');
    await page.selectOption('.rm-quiet-from', '22');
    await toastIs(page, 'Quiet from 22:00 to 08:00');
    n = await swPush(page, r);
    assert.equal(n.options.silent, false, 'outside them');
    // a tap: no Frostline open → it opens at this group's Events (the address is made by sw.js)
    let c = await swClick(page, { c: gid, url: 'https://evil.example.com/' });
    assert.equal(c.closed, true);
    assert.deepEqual(c.opened, [`${env.server.url}/#chat-events=${gid}`]);
    c = await swClick(page, { c: 'javascript:alert(1)' });
    assert.deepEqual(c.opened.at(-1), `${env.server.url}/`, 'a bad group id: just Frostline');
    // Frostline already open: brought forward and told which Events to show
    await loadSw(page, { visible: false });
    c = await swClick(page, { c: gid });
    assert.deepEqual([c.opened, c.focused, c.posted], [[], 1, [{ type: 'frostline-open-events', c: gid }]]);
    await page.keyboard.press('Escape');
    await page.keyboard.press('Escape');
    await page.keyboard.press('Escape');
    await page.waitForSelector('#chat-overlay', { state: 'hidden' });
    await page.evaluate((m) => window.__fakePush.message(m), { type: 'frostline-open-events', c: gid });
    await page.waitForSelector('.chat-panel[data-screen=events] .ev-card:has-text("Bear Trap 1")');
    assert.deepEqual(errors, []);
  });

  test('sw.js: a renewed push address is signed up again with the same key and noted for the page', async () => {
    const { page, errors } = await remApp(env);
    await openSettings(page);
    await page.click('.rm-section .rm-on');
    await toastIs(page, 'Reminders are on for this phone');
    await loadSw(page);
    await page.evaluate(async () => {
      let p = null;
      window.__sw.h.pushsubscriptionchange({ oldSubscription: { endpoint: 'https://fcm.googleapis.com/fcm/send/old:x' }, newSubscription: null, waitUntil: (x) => { p = x; } });
      await p;
    });
    assert.deepEqual(await page.evaluate(() => window.__sw.subscribed), [`B${'A'.repeat(86)}`], 'with the key the page stored');
    assert.deepEqual((await idbState(page)).changed, { old: 'https://fcm.googleapis.com/fcm/send/old:x', new: 'https://fcm.googleapis.com/fcm/send/renewed:APA91bH-renewed' });
    assert.deepEqual(errors, []);
  });

  test('a reminder tapped while the site was closed opens #chat-events=… on load (after sign-in when signed out); while open, on hashchange; the address bar is cleaned', async () => {
    const { page, errors } = await remApp(env);
    const gid = await makeAlliance(page);
    await addEvent(page, gid);
    // (via about:blank, so it is a real page load, not just a new #…)
    await page.goto('about:blank');
    await page.goto(`${env.server.url}/index.html#chat-events=${gid}`);
    await page.waitForSelector('.chat-panel[data-screen=events] .ev-card:has-text("Bear Trap 1")', { timeout: 15000 });
    assert.equal(await page.evaluate(() => location.hash), '', 'the group id left the address bar');
    assert.equal(await page.evaluate(() => sessionStorage.getItem('frostline:open-events')), null);
    // while the site is open
    await page.keyboard.press('Escape');
    await page.keyboard.press('Escape');
    await page.waitForSelector('#chat-overlay', { state: 'hidden' });
    await page.evaluate((g) => { location.hash = `chat-events=${g}`; }, gid);
    await page.waitForSelector('.chat-panel[data-screen=events] .ev-card:has-text("Bear Trap 1")');
    assert.equal(await page.evaluate(() => location.hash), '');
    // signed out on this phone: sign in first, then the Events
    await page.evaluate(() => localStorage.removeItem('sb-rqfmlniwobkvlenrqfjr-auth-token'));
    await page.goto('about:blank');
    await page.goto(`${env.server.url}/index.html#chat-events=${gid}`);
    await page.waitForSelector('.chat-panel[data-screen=auth]', { timeout: 15000 });
    await page.fill('input[name=username]', 'alice');
    await page.fill('input[name=password]', 'alicepass1');
    await page.click('.chat-form button[type=submit]');
    await page.waitForSelector('.chat-panel[data-screen=events] .ev-card:has-text("Bear Trap 1")');
    // junk in the address is ignored
    await page.keyboard.press('Escape');
    await page.keyboard.press('Escape');
    await page.evaluate(() => { location.hash = 'chat-events=not-a-group'; });
    await page.waitForTimeout(300);
    assert.equal(await page.isVisible('#chat-overlay'), false);
    assert.deepEqual(errors, []);
  });
});
