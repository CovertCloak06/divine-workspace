// Wave 4 step 6 — the leaders' "📈 When members open Frostline" chart: the button on the group info page (only
// R5/R4 of alliances with 10+ members; hidden on a database without the chart), the sheet (7 UTC days × 24 UTC
// hours, shaded by the rounded count, hidden cells drawn as "too few to show", the peak line, the note, the
// empty state), your own time next to every UTC hour (Berlin, Kolkata's half hour, a 12-hour New York phone),
// tapping a cell and the keyboard, the 10-minute cache and signing out, a 320px phone, and the fake database's
// rules (the same words and codes as supabase/migrations/20261217000000_chat_activity.sql). The real app against
// the fake Supabase (tests/gallery/_helpers/fake-supabase.js). The date is fixed at 2026-12-10 14:05 UTC (a
// Thursday); the phone is in Europe/Berlin (UTC+1) with a 24-hour locale unless a test says otherwise.
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/activity.test.mjs

import assert from 'node:assert/strict';
import path from 'node:path';
import { siteSuite, test, APP_ROOT } from './harness.mjs';

const FAKE = path.join(APP_ROOT, 'tests/gallery/_helpers/fake-supabase.js');
const STORE = 'sb-rqfmlniwobkvlenrqfjr-auth-token';
const NOW = new Date('2026-12-10T14:05:00Z');
const MIN = 60000;
const ID = {
  alice: '00000000-0000-4000-8000-00000000000a',
  bob: '00000000-0000-4000-8000-00000000000b',
  carol: '00000000-0000-4000-8000-00000000000c',
  zed: '00000000-0000-4000-8000-00000000000d',
};
const MEMBERS = Array.from({ length: 18 }, (_, i) => `m${String(i + 1).padStart(2, '0')}`);
const USERS = [
  { id: ID.alice, username: 'alice', password: 'alicepass1', display_name: 'Alice', is_admin: true },
  { id: ID.bob, username: 'bob', password: 'bobpass12', display_name: 'Bob W' },
  { id: ID.carol, username: 'carol', password: 'carolpass1', display_name: 'Carol' },
  { id: ID.zed, username: 'zed', password: 'zedpass123', display_name: 'Zed' },
  ...MEMBERS.map((u, i) => ({ id: `00000000-0000-4000-8000-0000000001${String(i).padStart(2, '0')}`, username: u, password: `${u}pass12`, display_name: u.toUpperCase() })),
];
/** Everyone in the big alliance but alice (20 people): carol (R4), bob, m01 … m18. */
const OTHERS = ['carol', 'bob', ...MEMBERS];
const NOTE = 'Based on when members open Frostline, not on the game';
const EMPTY = 'Not enough data yet. Check again in a few days.';
const BTN = '.act-section:not([hidden]) .act-open';

async function activityApp(env, { as = 'alice', seed = {}, width = 390, height = 844, timezoneId = 'Europe/Berlin', locale = 'en-GB', ...opts } = {}) {
  const s = { users: USERS, invites: [], friends: USERS.filter((u) => u.username !== 'alice').map((u) => ['alice', u.username]), ...seed };
  const a = await env.app({
    unlocked: false, width, height, timezoneId, locale, ...opts,
    storage: { [STORE]: { access_token: 'tok-seed', refresh_token: 'ref-seed', user: { id: ID[as], email: `${as}@frostline.invalid` } } },
    init: [{ fn: (x) => { window.__FAKE_CHAT_SEED__ = x; }, arg: s }, { path: FAKE }],
  });
  await a.page.clock.setFixedTime(NOW);
  await a.page.waitForFunction(() => document.documentElement.dataset.chat === 'member', null, { timeout: 15000 });
  return a;
}
const backend = (page, fn, arg) => page.evaluate(fn, arg);
/** alice's alliance "[iCe] Wolves" with `others` (carol is R4 when she is in it). */
const makeAlliance = (page, others = OTHERS, opts = {}) => backend(page, ({ list, o }) => {
  const f = window.__fakeChat;
  const g = f.makeAlliance('alice', o);
  f.as('alice').rpc('add_group_members', { p_conversation: g, p_members: list.map((u) => f.idOf(u)) });
  if (list.includes('carol')) f.as('alice').rpc('set_group_role', { p_conversation: g, p_user: f.idOf('carol'), p_role: 'leader' });
  return g;
}, { list: others, o: opts });
/** alice's ordinary group "Friends" of 21. */
const makeGroup = (page) => backend(page, (list) => {
  const f = window.__fakeChat;
  const g = f.as('alice').rpc('create_group', { p_name: 'Friends', p_members: list.map((u) => f.idOf(u)) });
  f.as('alice').rpc('set_group_role', { p_conversation: g, p_user: f.idOf('carol'), p_role: 'leader' });
  return g;
}, OTHERS);
/** The chart's data: see the comments for what each cell should show. */
const seedChart = (page, gid) => backend(page, ({ g, all }) => {
  const f = window.__fakeChat;
  const n = (k) => all.slice(0, k);
  f.seedActivity(g, [
    ...n(20).map((u) => [u, '2026-12-03', [19]]),            // Thu 19:00 — 20 people → 20
    ...n(15).map((u) => [u, '2026-12-03', [20]]),            // Thu 20:00 — 15 → 15
    ...n(17).map((u) => [u, '2026-11-26', [21]]),            // Thu 21:00 (two weeks back) — 17 → 15
    ...n(12).map((u) => [u, '2026-12-07', [19, 20]]),        // Mon 19:00 and 20:00 — 12 → 10 each
    ...n(7).map((u) => [u, '2026-12-05', [3]]),              // Sat 03:00 — 7 → 5
    ...n(4).map((u) => [u, '2026-12-06', [10]]),             // Sun 10:00 — 4 → hidden
    ...n(10).map((u) => [u, '2026-11-12', [5]]),             // Thu 05:00, today - 28: outside the window → hidden
    ...n(5).map((u) => [u, '2026-11-13', [6]]),              // Fri 06:00, today - 27: the window's first day → 5
    ...[...n(4), 'zed'].map((u) => [u, '2026-12-08', [8]]),  // Tue 08:00 — 4 members and an outsider → hidden
  ]);
}, { g: gid, all: OTHERS });
const calls = (page, name = 'alliance_activity') => backend(page, (x) => window.__fakeChat.calls.filter((c) => c.name === x).map((c) => c.uid), name);
const tryAs = (page, who, name, args) => backend(page, ({ w, n, a }) => {
  try { return { ok: window.__fakeChat.as(w).rpc(n, a) }; } catch (e) { return { err: e.message, code: e.code }; }
}, { w: who, n: name, a: args });
const sp = (s) => String(s ?? '').replace(/\s/g, ' ');      // (Intl puts a narrow no-break space before AM/PM)

async function openChat(page) {
  await page.click('#hamburger');
  await page.waitForSelector('#themes-drawer.open');
  await page.click('#btn-chat');
  await page.waitForSelector('.chat-panel[data-screen=home]');
}
/** From the chats list into a group's info page (the Events part shows once it is ready). */
async function openInfo(page, name = '[iCe] Wolves', { chat = true } = {}) {
  if (chat) await openChat(page);
  await page.click(`.chat-row:has-text("${name}")`);
  await page.click('.cm-info-btn');
  await page.waitForSelector('.ev-section:not([hidden])');
}
/** Back from the info page to the chats list. */
async function backHome(page) {
  await page.click('.chat-back');
  await page.waitForSelector('.chat-panel[data-screen=conversation]');
  await page.click('.chat-back');
  await page.waitForSelector('.chat-panel[data-screen=home]');
}
async function openSheet(page) {
  await page.click(BTN);
  await page.waitForSelector('.chat-sheet-wrap.open .act-note');
}
const cell = (dow, hour) => `.act-cell[data-dow="${dow}"][data-hour="${hour}"]`;
const label = (page, dow, hour) => page.getAttribute(cell(dow, hour), 'aria-label').then(sp);
const cls = (page, dow, hour) => page.getAttribute(cell(dow, hour), 'class');
const hourLabel = (page, hour) => page.$eval(`.act-row:nth-child(${hour + 2}) .act-hour`, (e) => e.textContent).then(sp);

siteSuite('activity', (env) => {
  test('the button: R5 and R4 of an alliance of 10+ see "📈 When members open Frostline"; a member, an alliance of 9 and an ordinary group do not (and ask nothing)', async () => {
    const r5 = await activityApp(env);
    await makeAlliance(r5.page);
    // an alliance of 9 and an ordinary group of 21
    await backend(r5.page, () => {
      const f = window.__fakeChat;
      const g = f.makeAlliance('alice', { name: 'Pups', tag: 'PUP' });
      f.as('alice').rpc('add_group_members', { p_conversation: g, p_members: ['carol', 'bob', 'm01', 'm02', 'm03', 'm04', 'm05', 'm06'].map((u) => f.idOf(u)) });
      f.as('alice').rpc('set_group_role', { p_conversation: g, p_user: f.idOf('carol'), p_role: 'leader' });
    });
    await makeGroup(r5.page);
    await openInfo(r5.page);
    await r5.page.waitForSelector(BTN);
    assert.equal(await r5.page.textContent(BTN), '📈 When members open Frostline', 'the R5');
    assert.equal(await r5.page.textContent('.act-section .chat-hint'), 'Only R5/R4 see this.');
    assert.equal(await r5.page.$$eval('.chat-page > section', (els) => els.findIndex((e) => e.matches('.act-section')) - els.findIndex((e) => e.matches('.ev-section'))), 1,
      'right after the Events part');
    assert.deepEqual(await calls(r5.page), [ID.alice], 'read once, to know the database has it');
    await backHome(r5.page);
    await openInfo(r5.page, '[PUP] Pups', { chat: false });
    assert.equal(await r5.page.isVisible('.act-section'), false, 'an alliance of 9: no button');
    await backHome(r5.page);
    await r5.page.waitForSelector('.chat-row:has-text("Friends")');
    await openInfo(r5.page, 'Friends', { chat: false });
    assert.equal(await r5.page.isVisible('.act-section'), false, 'an ordinary group of 21: no button');
    assert.equal((await calls(r5.page)).length, 1, 'neither asked the database');
    assert.deepEqual(r5.errors, []);

    const r4 = await activityApp(env, { as: 'carol' });
    await makeAlliance(r4.page);
    await openInfo(r4.page);
    await r4.page.waitForSelector(BTN);
    assert.deepEqual(await calls(r4.page), [ID.carol], 'the R4 too');
    assert.deepEqual(r4.errors, []);

    const member = await activityApp(env, { as: 'bob' });
    await makeAlliance(member.page);
    await openInfo(member.page);
    await member.page.waitForTimeout(300);
    assert.equal(await member.page.isVisible('.act-section'), false, 'a member: no button');
    assert.deepEqual(await calls(member.page), [], 'and no read');
    assert.deepEqual(member.errors, []);
  });

  test('a database without the chart: the button never shows (PGRST202), it is asked once, nothing breaks', async () => {
    const old = await activityApp(env, { seed: { noActivity: true } });
    await makeAlliance(old.page);
    await openInfo(old.page);
    await old.page.waitForFunction(() => window.__fakeChat.calls.some((c) => c.name === 'alliance_activity'));
    await old.page.waitForTimeout(200);
    assert.equal(await old.page.isVisible('.act-section'), false);
    assert.equal(await old.page.isVisible('.ev-section button:has-text("📅 Events")'), true, '(the rest of the page as before)');
    await backHome(old.page);
    await openInfo(old.page, '[iCe] Wolves', { chat: false });
    await old.page.waitForTimeout(200);
    assert.equal(await old.page.isVisible('.act-section'), false);
    assert.equal((await calls(old.page)).length, 1, 'not asked again: the app remembers the database has no chart');
    assert.equal(await backend(old.page, () => window.__fakeChat.activity.length), 0, 'and opening the chat kept no hour bits');
    assert.deepEqual(old.errors, []);
    // an older database still (before gift codes) has no chart either
    const older = await activityApp(env, { seed: { noGifts: true } });
    await makeAlliance(older.page);
    assert.equal((await tryAs(older.page, 'alice', 'alliance_activity', { p_conversation: await backend(older.page, () => [...window.__fakeChat.convos.keys()][0]) })).code, 'PGRST202');
    assert.deepEqual(older.errors, []);
  });

  test('the chart: 7 UTC days × 24 UTC hours shaded by the rounded count, hidden cells as "too few to show", the peak line, the note, your time next to each hour (Berlin)', async () => {
    const { page, errors } = await activityApp(env);
    const gid = await makeAlliance(page);
    await seedChart(page, gid);
    await openInfo(page);
    await openSheet(page);
    await page.waitForSelector('.act-grid');
    assert.equal(await page.textContent('.chat-sheet .chat-sheet-title'), '📈 When members open Frostline');
    assert.equal(await page.textContent('.chat-sheet .chat-sheet-preview'), '[iCe] Wolves');
    assert.equal(await page.textContent('.act-note'), NOTE);
    assert.equal(await page.isVisible('.act-note'), true);
    assert.equal(await page.textContent('.act-peak'), 'Most online: 19:00–21:00 UTC (20:00–22:00 your time)', '19:00 and 20:00 are within 80% of the busiest hour; 21:00 is not');
    assert.equal(await page.$$eval('.act-cell', (els) => els.length), 168);
    assert.equal(await page.$$eval('.act-grid > .act-row', (els) => els.length), 25, 'a row of day names and 24 hour rows');
    assert.deepEqual(await page.$$eval('.act-day', (els) => els.map((e) => e.textContent)), ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']);
    assert.deepEqual(await page.$$eval('.act-row:nth-child(2) .act-cell', (els) => els.map((e) => e.dataset.dow)), ['1', '2', '3', '4', '5', '6', '0'], 'Mon … Sun across');
    assert.equal(await hourLabel(page, 0), '00:00 · 01:00');
    assert.equal(await hourLabel(page, 19), '19:00 · 20:00', 'each UTC hour with your own time next to it');
    assert.equal(await hourLabel(page, 23), '23:00 · 00:00');
    assert.equal(sp(await page.textContent('.act-corner')), 'UTC · yours');
    // shades: one ramp against the busiest shown cell (20)
    assert.match(await cls(page, 4, 19), /\bact-l4\b/, 'Thu 19:00: 20 people, the brightest shade');
    assert.match(await cls(page, 4, 20), /\bact-l3\b/, 'Thu 20:00: 15');
    assert.match(await cls(page, 4, 21), /\bact-l3\b/, 'Thu 21:00: 17 people → about 15');
    assert.match(await cls(page, 1, 19), /\bact-l2\b/, 'Mon 19:00: 12 → about 10');
    assert.match(await cls(page, 6, 3), /\bact-l1\b/, 'Sat 03:00: 7 → about 5');
    assert.match(await cls(page, 5, 6), /\bact-l1\b/, 'Fri 06:00 (the window\'s first day): 5');
    for (const [d, hr, why] of [[0, 10, '4 people'], [4, 5, 'outside the 28 days'], [2, 8, '4 members and an outsider'], [3, 12, 'nobody']]) {
      assert.match(await cls(page, d, hr), /\bact-hide\b/, `hidden: ${why}`);
      assert.doesNotMatch(await cls(page, d, hr), /act-l\d/, '(never a shade)');
    }
    assert.equal(await page.$$eval('.act-cell:not(.act-hide)', (els) => els.length), 7, 'seven cells shown');
    const hide = await page.$eval(cell(0, 10), (e) => { const s = getComputedStyle(e); return { bg: s.backgroundColor, border: s.borderTopStyle }; });
    assert.deepEqual(hide, { bg: 'rgba(0, 0, 0, 0)', border: 'dashed' }, 'a hidden cell is an empty dashed box (not a pale shade that reads as "nobody")');
    assert.notEqual(await page.$eval(cell(6, 3), (e) => getComputedStyle(e).backgroundColor), 'rgba(0, 0, 0, 0)');
    assert.equal(await label(page, 4, 19), 'Thu 19:00–20:00 UTC · Thu 20:00–21:00 your time · about 20 people');
    assert.equal(await label(page, 0, 10), 'Sun 10:00–11:00 UTC · Sun 11:00–12:00 your time · fewer than 5');
    assert.equal(await label(page, 4, 23), 'Thu 23:00–00:00 UTC · Fri 00:00–01:00 your time · fewer than 5', 'your day when it is another day');
    assert.deepEqual(await page.$$eval('.act-key', (els) => els.map((e) => e.textContent.replace(/\s+/g, ' ').trim())), ['fewer than 5', '5 20 people'],
      'the legend: the hidden box, then the ramp from 5 to 20');
    assert.equal(await page.$$eval('.act-legend .act-swatch', (els) => els.map((e) => e.className.replace('act-swatch ', '')).join(' ')), 'act-hide act-l1 act-l2 act-l3 act-l4');
    assert.equal(await page.getAttribute('.act-grid', 'role'), 'grid');
    assert.equal(await page.$$eval('.act-cell[tabindex="0"]', (els) => els.length), 1, 'one tab stop in the grid');
    assert.deepEqual(errors, []);
  });

  test('your time under other time zones: Kolkata\'s half hour, and a 12-hour phone in New York', async () => {
    const india = await activityApp(env, { timezoneId: 'Asia/Kolkata' });
    const gid = await makeAlliance(india.page);
    await seedChart(india.page, gid);
    await openInfo(india.page);
    await openSheet(india.page);
    await india.page.waitForSelector('.act-grid');
    assert.equal(await hourLabel(india.page, 19), '19:00 · 00:30');
    assert.equal(await india.page.textContent('.act-peak'), 'Most online: 19:00–21:00 UTC (00:30–02:30 your time)');
    assert.equal(await label(india.page, 4, 19), 'Thu 19:00–20:00 UTC · Fri 00:30–01:30 your time · about 20 people');
    assert.deepEqual(india.errors, []);

    const ny = await activityApp(env, { timezoneId: 'America/New_York', locale: 'en-US' });
    const g2 = await makeAlliance(ny.page);
    await seedChart(ny.page, g2);
    await openInfo(ny.page);
    await openSheet(ny.page);
    await ny.page.waitForSelector('.act-grid');
    assert.equal(await hourLabel(ny.page, 19), '19:00 · 2:00 PM', 'UTC stays 24-hour; your time follows the phone');
    assert.equal(await hourLabel(ny.page, 3), '03:00 · 10:00 PM');
    assert.equal(sp(await ny.page.textContent('.act-peak')), 'Most online: 19:00–21:00 UTC (2:00 PM–4:00 PM your time)');
    assert.equal(await label(ny.page, 6, 3), 'Sat 03:00–04:00 UTC · Fri 10:00 PM–11:00 PM your time · about 5 people');
    assert.deepEqual(ny.errors, []);
  });

  test('tapping a cell (and the keyboard): the weekday and hour in UTC and your time, "about N people" or "fewer than 5"', async () => {
    const { page, errors } = await activityApp(env);
    const gid = await makeAlliance(page);
    await seedChart(page, gid);
    await openInfo(page);
    await openSheet(page);
    await page.waitForSelector('.act-grid');
    assert.equal(await page.textContent('.act-pick'), 'Tap a square to see that hour.');
    assert.equal(await page.getAttribute('.act-pick', 'aria-live'), 'polite');
    await page.click(cell(1, 19));
    assert.equal(await page.textContent('.act-pick'), 'Mon 19:00–20:00 UTC · Mon 20:00–21:00 your time · about 10 people');
    assert.equal(await page.getAttribute(cell(1, 19), 'aria-selected'), 'true');
    await page.click(cell(0, 10));
    assert.equal(await page.textContent('.act-pick'), 'Sun 10:00–11:00 UTC · Sun 11:00–12:00 your time · fewer than 5');
    assert.equal(await page.getAttribute(cell(1, 19), 'aria-selected'), 'false', 'one cell chosen at a time');
    assert.equal(await page.evaluate(() => document.activeElement?.dataset?.hour), '10', 'the tapped cell takes the focus');
    // keyboard: arrows move, Enter chooses
    await page.keyboard.press('ArrowUp');
    await page.keyboard.press('ArrowLeft');                 // (Sunday is the last column: left goes to Saturday)
    assert.deepEqual(await page.evaluate(() => [document.activeElement.dataset.dow, document.activeElement.dataset.hour]), ['6', '9']);
    await page.keyboard.press('Enter');
    assert.equal(await page.textContent('.act-pick'), 'Sat 09:00–10:00 UTC · Sat 10:00–11:00 your time · fewer than 5');
    await page.keyboard.press('Home');
    await page.keyboard.press('PageDown');
    await page.keyboard.press(' ');
    assert.equal(await page.textContent('.act-pick'), 'Mon 15:00–16:00 UTC · Mon 16:00–17:00 your time · fewer than 5');
    assert.equal(await page.$$eval('.act-cell[tabindex="0"]', (els) => els.map((e) => `${e.dataset.dow}/${e.dataset.hour}`)).then((x) => x.join()), '1/15', 'the one tab stop follows');
    assert.deepEqual(errors, []);
  });

  test('the empty state: every cell hidden, or no data at all — "Not enough data yet", with the note still there', async () => {
    const { page, errors } = await activityApp(env);
    const gid = await makeAlliance(page);
    await backend(page, (g) => window.__fakeChat.seedActivity(g, ['carol', 'bob', 'm01', 'm02'].map((u) => [u, '2026-12-09', [18, 19]])), gid);
    await openInfo(page);
    await openSheet(page);
    await page.waitForSelector('.act-empty');
    assert.equal(await page.textContent('.act-empty'), EMPTY, '4 people only: every cell hidden');
    assert.equal(await page.textContent('.act-note'), NOTE);
    assert.equal(await page.isVisible('.act-grid'), false);
    assert.equal(await page.isVisible('.act-peak'), false, 'no peak line without data');
    assert.deepEqual(errors, []);
    const none = await activityApp(env);
    await makeAlliance(none.page);
    await openInfo(none.page);
    await openSheet(none.page);
    await none.page.waitForSelector('.act-empty');
    assert.equal(await none.page.textContent('.act-empty'), EMPTY, 'no data at all');
    assert.deepEqual(none.errors, []);
  });

  test('one read per group per 10 minutes (the button and the sheet share it); signing out forgets it, so the next account reads its own', async () => {
    const { page, errors } = await activityApp(env);
    const gid = await makeAlliance(page);
    await seedChart(page, gid);
    await openInfo(page);
    await openSheet(page);
    await page.waitForSelector('.act-grid');
    assert.equal((await calls(page)).length, 1, 'the button\'s read also fills the sheet');
    await page.keyboard.press('Escape');
    await backHome(page);
    await openInfo(page, '[iCe] Wolves', { chat: false });
    await page.waitForSelector(BTN);
    await openSheet(page);
    await page.waitForSelector('.act-grid');
    assert.equal((await calls(page)).length, 1, 'opened again a moment later: no new read');
    await page.keyboard.press('Escape');
    await backHome(page);
    await page.clock.setFixedTime(new Date(NOW.getTime() + 9 * MIN));
    await openInfo(page, '[iCe] Wolves', { chat: false });
    await page.waitForSelector(BTN);
    assert.equal((await calls(page)).length, 1, '9 minutes later: still the same read');
    await backHome(page);
    await page.clock.setFixedTime(new Date(NOW.getTime() + 11 * MIN));
    await openInfo(page, '[iCe] Wolves', { chat: false });
    await page.waitForSelector(BTN);
    await page.waitForFunction(() => window.__fakeChat.calls.filter((c) => c.name === 'alliance_activity').length === 2);
    // sign out, and carol (the R4) signs in on the same phone a moment later
    await backHome(page);
    await page.click('.chat-settings-btn');
    await page.click('.chat-panel button:text-is("Sign out of chat")');
    await page.click('.chat-dialog-buttons button:text-is("Sign out")');
    await page.waitForSelector('.chat-panel[data-screen=auth]');
    await page.fill('input[name=username]', 'carol');
    await page.fill('input[name=password]', 'carolpass1');
    await page.click('.chat-form button[type=submit]');
    await page.waitForSelector('.chat-panel[data-screen=home]');
    await openInfo(page, '[iCe] Wolves', { chat: false });
    await page.waitForSelector(BTN);
    await page.waitForFunction(() => window.__fakeChat.calls.filter((c) => c.name === 'alliance_activity').length === 3);
    assert.deepEqual(await calls(page), [ID.alice, ID.alice, ID.carol], 'carol\'s own read: nothing kept from alice');
    assert.deepEqual(errors, []);
  });

  test('a 320px phone: the chart fits with no sideways scrolling (12-hour labels, the widest), cells keep a usable size', async () => {
    const { page, errors } = await activityApp(env, { width: 320, height: 640, timezoneId: 'America/New_York', locale: 'en-US' });
    const gid = await makeAlliance(page);
    await seedChart(page, gid);
    await openInfo(page);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), 0, 'the info page');
    await openSheet(page);
    await page.waitForSelector('.act-grid');
    const fit = await page.evaluate(() => {
      const sheet = document.querySelector('.chat-sheet');
      const grid = document.querySelector('.act-grid').getBoundingClientRect();
      const widths = [...document.querySelectorAll('.act-cell')].map((e) => e.getBoundingClientRect().width);
      const labels = [...document.querySelectorAll('.act-hour')].map((e) => e.scrollWidth - e.clientWidth);
      return {
        sheet: sheet.scrollWidth - sheet.clientWidth,
        doc: document.documentElement.scrollWidth - document.documentElement.clientWidth,
        body: document.querySelector('.chat-body').scrollWidth - document.querySelector('.chat-body').clientWidth,
        inside: grid.right <= document.documentElement.clientWidth && grid.left >= 0,
        narrowest: Math.min(...widths),
        cut: Math.max(...labels),
      };
    });
    assert.deepEqual({ ...fit, narrowest: fit.narrowest >= 20 }, { sheet: 0, doc: 0, body: 0, inside: true, narrowest: true, cut: 0 }, `fits (narrowest cell ${fit.narrowest}px)`);
    await page.click(cell(4, 19));
    assert.equal(await page.evaluate(() => { const s = document.querySelector('.chat-sheet'); return s.scrollWidth - s.clientWidth; }), 0, 'with a long line under the peak');
    assert.deepEqual(errors, []);
  });

  test('opening the alliance chat keeps this UTC hour\'s bit for the member (once an hour), and the fake refuses like the real database', async () => {
    const { page, errors } = await activityApp(env, { as: 'bob' });
    const gid = await makeAlliance(page);
    await openChat(page);
    await page.click('.chat-row:has-text("[iCe] Wolves")');
    await page.waitForFunction(() => window.__fakeChat.activity.length === 1);
    assert.deepEqual(await backend(page, () => window.__fakeChat.activity.map((a) => ({ ...a }))), [{ conversation_id: gid, user_id: ID.bob, day: '2026-12-10', mask: 1 << 14 }],
      'bob opened it at 14:05 UTC: bit 14 of 10 December (UTC)');
    const writes = await backend(page, () => window.__fakeChat.activityWrites);
    await backend(page, (g) => { window.__fakeChat.as('bob').rpc('mark_read', { p_conversation: g }); window.__fakeChat.as('bob').rpc('mark_read', { p_conversation: g }); }, gid);
    assert.equal(await backend(page, () => window.__fakeChat.activityWrites), writes, 'reading again in the same hour writes nothing');
    // other groups keep nothing; the size rule
    const small = await backend(page, () => {
      const f = window.__fakeChat;
      const g = f.makeAlliance('alice', { name: 'Pups', tag: 'PUP' });
      f.as('alice').rpc('add_group_members', { p_conversation: g, p_members: ['bob', 'carol', 'm01', 'm02', 'm03', 'm04', 'm05', 'm06'].map((u) => f.idOf(u)) });
      return g;
    });
    const plain = await makeGroup(page);
    await backend(page, ({ a, b }) => { const f = window.__fakeChat; f.as('bob').rpc('mark_read', { p_conversation: a }); f.as('bob').rpc('mark_read', { p_conversation: b }); }, { a: small, b: plain });
    assert.equal(await backend(page, () => window.__fakeChat.activity.length), 1, 'an alliance of 9 and an ordinary group keep nothing');
    await backend(page, (s) => { const f = window.__fakeChat; f.as('alice').rpc('add_group_members', { p_conversation: s, p_members: [f.idOf('m07')] }); f.as('bob').rpc('mark_read', { p_conversation: s }); }, small);
    assert.equal(await backend(page, () => window.__fakeChat.activity.length), 2, 'at exactly 10 it counts');
    // refusals: the same words and codes as the database, in its order
    assert.deepEqual(await tryAs(page, 'zed', 'alliance_activity', { p_conversation: gid }), { err: 'You are not in this chat', code: '42501' });
    assert.deepEqual(await tryAs(page, 'alice', 'alliance_activity', { p_conversation: plain }), { err: 'This chart is only for alliances', code: '22023' });
    assert.deepEqual(await tryAs(page, 'bob', 'alliance_activity', { p_conversation: gid }), { err: 'Only R5/R4 can see when members open Frostline', code: '42501' });
    await backend(page, (s) => window.__fakeChat.as('alice').rpc('remove_group_member', { p_conversation: s, p_user: window.__fakeChat.idOf('m07') }), small);
    assert.deepEqual(await tryAs(page, 'alice', 'alliance_activity', { p_conversation: small }), { err: 'The chart is for alliances of 10 or more members', code: '22023' });
    // the numbers: hide under 5, round to 5, distinct people, current members only, the fixed window
    await seedChart(page, gid);
    await backend(page, (g) => window.__fakeChat.seedActivity(g, ['carol', 'bob', 'm01', 'm02'].flatMap((u) => [[u, '2026-12-02', [9]], [u, '2026-11-25', [9]]])), gid);
    const rows = (await tryAs(page, 'carol', 'alliance_activity', { p_conversation: gid })).ok;
    const at = (d, hr) => rows.find((r) => r.dow === d && r.hour === hr);
    assert.equal(rows.length, 168);
    assert.deepEqual(rows.map((r) => r.dow * 24 + r.hour), Array.from({ length: 168 }, (_, i) => i), 'Sunday 00:00 first, in order');
    assert.deepEqual([at(4, 19), at(4, 21), at(6, 3), at(0, 10)], [
      { dow: 4, hour: 19, people: 20, hidden: false }, { dow: 4, hour: 21, people: 15, hidden: false },
      { dow: 6, hour: 3, people: 5, hidden: false }, { dow: 0, hour: 10, people: null, hidden: true }]);
    assert.equal(at(3, 9).hidden, true, 'people, not visits: 4 people on two Wednesdays stay hidden');
    assert.equal(at(2, 8).hidden, true, 'an outsider never counts');
    assert.deepEqual([at(4, 5).hidden, at(5, 6).people], [true, 5], 'today - 28 is outside; today - 27 is in');
    // leaving deletes that person's rows for that group only
    await backend(page, (s) => window.__fakeChat.seedActivity(s, [['m01', '2026-12-09', [1]]]), small);
    await backend(page, (g) => window.__fakeChat.as('m01').rpc('leave_conversation', { p_conversation: g }), gid);
    assert.equal(await backend(page, ({ g, u }) => window.__fakeChat.activity.filter((a) => a.conversation_id === g && a.user_id === u).length, { g: gid, u: await backend(page, () => window.__fakeChat.idOf('m01')) }), 0, 'leaving');
    assert.equal(await backend(page, ({ s, u }) => window.__fakeChat.activity.filter((a) => a.conversation_id === s && a.user_id === u).length, { s: small, u: await backend(page, () => window.__fakeChat.idOf('m01')) }), 1, '(their other group\'s rows stay)');
    await backend(page, (g) => window.__fakeChat.as('carol').rpc('remove_group_member', { p_conversation: g, p_user: window.__fakeChat.idOf('m02') }), gid);
    assert.equal(await backend(page, ({ g, u }) => window.__fakeChat.activity.filter((a) => a.conversation_id === g && a.user_id === u).length, { g: gid, u: await backend(page, () => window.__fakeChat.idOf('m02')) }), 0, 'being removed by an R4');
    // the limit: 30 looks an hour each
    const looks = await backend(page, (g) => { const r = []; for (let i = 0; i < 31; i++) { try { window.__fakeChat.as('alice').rpc('alliance_activity', { p_conversation: g }); r.push('ok'); } catch (e) { r.push(`${e.message}|${e.code}`); } } return r; }, gid);
    assert.equal(looks.filter((x) => x === 'ok').length, 30);
    assert.equal(looks[30], 'Up to 30 looks an hour — try again later|54000');
    assert.equal((await tryAs(page, 'carol', 'alliance_activity', { p_conversation: gid })).ok.length, 168, '(each person has their own 30)');
    assert.deepEqual(errors, []);
  });

  test('the peak rule: hours within 80% of the busiest merge with their neighbours (also across midnight); the busiest span wins; "about the same all day"', async () => {
    const { page, errors } = await activityApp(env);
    const out = await page.evaluate(async () => {
      const m = await import('/chat/chat-activity.js');
      const rows = (cells) => Array.from({ length: 168 }, (_, i) => {
        const v = cells[`${Math.floor(i / 24)}/${i % 24}`];
        return { dow: Math.floor(i / 24), hour: i % 24, people: v ?? null, hidden: !v };
      });
      const span = (cells) => m.peakSpan(m.toGrid(rows(cells)));
      const now = Date.parse('2026-12-10T14:05:00Z');
      return {
        one: span({ '1/19': 20, '1/18': 10 }),
        merged: span({ '1/18': 20, '2/19': 20, '3/20': 16, '4/21': 15 }),
        midnight: span({ '1/23': 20, '2/0': 20, '2/1': 20, '5/12': 25 }),
        tie: span({ '1/3': 20, '1/15': 20 }),
        all: span(Object.fromEntries(Array.from({ length: 24 }, (_, hr) => [`1/${hr}`, 10]))),
        none: span({}),
        lineMid: m.peakLine({ start: 23, len: 3 }, now),
        lineAll: m.peakLine({ start: 0, len: 24 }, now),
        shades: [5, 10, 15, 20].map((p) => m.shade(p, 20)).concat([m.shade(5, 5), m.shade(5, 40)]),
      };
    });
    assert.deepEqual(out.one, { start: 19, len: 1 }, 'one busiest hour');
    assert.deepEqual(out.merged, { start: 18, len: 3 }, '18 and 19 (20 each) and 20 (16 = 80%) merge; 21 (15 = 75%) does not');
    assert.deepEqual(out.midnight, { start: 23, len: 3 }, '23:00, 00:00 and 01:00 make one span across midnight (60 people) — more than 12:00 alone (25)');
    assert.deepEqual(out.tie, { start: 3, len: 1 }, 'a tie: the earlier hour');
    assert.deepEqual(out.all, { start: 0, len: 24 });
    assert.equal(out.none, null);
    assert.equal(out.lineMid, 'Most online: 23:00–02:00 UTC (00:00–03:00 your time)');
    assert.equal(out.lineAll, 'Most online: about the same all day');
    assert.deepEqual(out.shades, [1, 2, 3, 4, 4, 1]);
    assert.deepEqual(errors, []);
  });
});
