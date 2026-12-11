// Wave 4 step 1 — alliance events as repeating cycles: the "📅 Events" part of the group info
// page, the Events screen (Copy for WoS, Add to calendar, R5/R4 Change and Remove), the event
// editor (Joe has no repeat chosen for you), the Game time tool's "Your alliance's events" and
// Back to it. The real app against the fake Supabase (tests/gallery/_helpers/fake-supabase.js —
// the same rules as supabase/migrations/20261213000000_chat_events.sql). The date is fixed at
// 2026-12-10 14:05 UTC (a Thursday), the phone is in Europe/Berlin with a 24-hour locale.
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/events.test.mjs

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { siteSuite, test, APP_ROOT } from './harness.mjs';

const FAKE = path.join(APP_ROOT, 'tests/gallery/_helpers/fake-supabase.js');
const STORE = 'sb-rqfmlniwobkvlenrqfjr-auth-token';
const NOW = new Date('2026-12-10T14:05:00Z');
const ID = {
  alice: '00000000-0000-4000-8000-00000000000a',
  bob: '00000000-0000-4000-8000-00000000000b',
  carol: '00000000-0000-4000-8000-00000000000c',
  dave: '00000000-0000-4000-8000-00000000000d',
};
const USERS = [
  { id: ID.alice, username: 'alice', password: 'alicepass1', display_name: 'Alice', is_admin: true },
  { id: ID.bob, username: 'bob', password: 'bobpass12', display_name: 'Bob W' },
  { id: ID.carol, username: 'carol', password: 'carolpass1', display_name: null },
  { id: ID.dave, username: 'dave', password: 'davepass12', display_name: 'Dave' },
];

/** The app with the fake Supabase, a saved chat login for `as`, and the date fixed. */
async function eventsApp(env, { as = 'alice', seed = {}, width = 390, height = 844, ...opts } = {}) {
  const s = { users: USERS, invites: [], friends: [['alice', 'bob'], ['alice', 'carol']], ...seed };
  const a = await env.app({
    unlocked: false, width, height, timezoneId: 'Europe/Berlin', locale: 'en-GB', clipboard: true, ...opts,
    storage: { [STORE]: { access_token: 'tok-seed', refresh_token: 'ref-seed', user: { id: ID[as], email: `${as}@frostline.invalid` } } },
    init: [{ fn: (x) => { window.__FAKE_CHAT_SEED__ = x; }, arg: s }, { path: FAKE }],
  });
  await a.page.clock.setFixedTime(NOW);
  await a.page.waitForFunction(() => document.documentElement.dataset.chat === 'member', null, { timeout: 15000 });
  return a;
}
const backend = (page, fn, arg) => page.evaluate(fn, arg);
/** alice's alliance "[iCe] Wolves": carol is R4, bob a member. */
const makeAlliance = (page) => backend(page, () => {
  const f = window.__fakeChat;
  const g = f.makeAlliance('alice');
  f.as('alice').rpc('add_group_members', { p_conversation: g, p_members: [f.idOf('bob'), f.idOf('carol')] });
  f.as('alice').rpc('set_group_role', { p_conversation: g, p_user: f.idOf('carol'), p_role: 'leader' });
  return g;
});
/** An event put straight into the fake (the next Bear Trap on Fri 11 Dec 19:00 UTC by default). */
const addEvent = (page, gid, extra = {}) => backend(page, ({ g, e }) => window.__fakeChat.addEvent(g, e), {
  g: gid, e: { kind: 'bear1', title: 'Bear Trap 1', first_at: '2026-12-11T19:00:00.000Z', every_s: 172800, ...extra },
});
const tryAs = (page, who, name, args) => backend(page, ({ w, n, a }) => {
  try { return { ok: window.__fakeChat.as(w).rpc(n, a) }; } catch (e) { return { err: e.message, code: e.code }; }
}, { w: who, n: name, a: args });
const stored = (page) => backend(page, () => window.__fakeChat.chatEvents.map((e) => ({ ...e })));
const logged = (page, cid) => backend(page, (c) => window.__fakeChat.log.filter((x) => x.conversation_id === c && x.action === 'event').map((x) => x.detail), cid);
const toastIs = (page, text) => page.waitForFunction((t) => document.querySelector('.chat-toast.show')?.textContent === t, text);

async function openChat(page) {
  await page.click('#hamburger');
  await page.waitForSelector('#themes-drawer.open');
  await page.click('#btn-chat');
  await page.waitForSelector('.chat-panel[data-screen=home]');
}
/** From the chats list into the alliance's group info page. */
async function openInfo(page) {
  await openChat(page);
  await page.click('.chat-row:has-text("[iCe] Wolves")');
  await page.click('.cm-info-btn');
  await page.waitForSelector('.ev-section');
}
async function openEvents(page) {
  await openInfo(page);
  await page.click('.ev-section button:has-text("📅 Events")');
  await page.waitForSelector('.chat-panel[data-screen=events]');
}
const card = (title) => `.ev-card:has(.ev-title bdi:text-is("${title}"))`;
const radio = (label) => `.ev-edit button[role=radio]:text-is("${label}")`;
const checked = (page, label) => page.getAttribute(radio(label), 'aria-checked');
const closeAll = async (page) => { await page.keyboard.press('Escape'); };
async function download(page, clickSel) {
  const [dl] = await Promise.all([page.waitForEvent('download'), page.click(clickSel)]);
  return { name: dl.suggestedFilename(), text: fs.readFileSync(await dl.path(), 'utf8') };
}
const count = (s, re) => (s.match(re) || []).length;
const noSideways = (page) => page.evaluate(() => {
  const b = document.querySelector('.chat-body');
  return { body: b.scrollWidth - b.clientWidth, doc: document.documentElement.scrollWidth - document.documentElement.clientWidth };
});

siteSuite('events', (env) => {
  test('R5 adds an event (Save waits for the day and time), sees it on the info page and the Events screen, changes it (the next time is pre-selected) and removes it', async () => {
    const { page, errors } = await eventsApp(env);
    const gid = await makeAlliance(page);
    await openInfo(page);
    assert.equal(await page.textContent('.ev-section .chat-section-title'), 'Events');
    assert.equal(await page.textContent('.ev-section .chat-dim'), 'No events yet.');
    assert.equal(await page.isVisible('.ev-section button:has-text("📅 Events (0)")'), true);
    await page.click('.ev-section button:has-text("＋ New event")');
    await page.waitForSelector('.chat-panel[data-screen=event-edit]');
    assert.equal(await page.textContent('#chat-title'), 'New event');
    assert.equal(await checked(page, 'Bear Trap 1'), 'true', 'Bear Trap 1 first');
    assert.equal(await page.inputValue('.ev-edit input.chat-input'), 'Bear Trap 1');
    // nothing is picked for you: the day and the time
    assert.equal(await page.isDisabled('.ev-edit button:text-is("Save")'), true);
    assert.equal(await page.textContent('.ev-savehint'), 'Pick the day');
    await page.click(radio('Fri 11 Dec'));
    assert.equal(await page.textContent('.ev-savehint'), 'Pick the time');
    await page.selectOption('select[aria-label="Hour (UTC)"]', '19');
    assert.equal(await page.textContent('.ev-live'), '= 20:00 your time');
    await page.selectOption('select[aria-label="Minute (UTC)"]', '0');
    assert.equal(await page.isDisabled('.ev-edit button:text-is("Save")'), false);
    assert.equal(await page.textContent('.ev-preview .ev-when >> nth=0'), 'Fri 11 Dec · 19:00 UTC · 20:00 your time');
    assert.equal(await page.locator('.ev-preview .ev-when').count(), 3, 'Next 3 times');
    assert.equal(await page.textContent('.ev-preview .ev-when >> nth=1'), 'Sun 13 Dec · 19:00 UTC · 20:00 your time');
    await page.click('.ev-edit button:text-is("Save")');
    await toastIs(page, 'Saved');
    await page.waitForSelector('.chat-panel[data-screen=convo-info]');
    await page.waitForSelector('.ev-next-line');
    assert.equal(await page.textContent('.ev-next-line'), '🐻 Bear Trap 1 · Fri 11 Dec · 19:00 UTC · 20:00 your time · in 1d 4h 55m');
    assert.equal(await page.isVisible('.ev-section button:has-text("📅 Events (1)")'), true);
    const [e] = await stored(page);
    assert.deepEqual([e.kind, e.title, e.first_at, e.every_s, e.extra_s, e.duration_s, e.created_by, e.updated_by],
      ['bear1', 'Bear Trap 1', '2026-12-11T19:00:00.000Z', 172800, [], 1800, ID.alice, ID.alice]);
    assert.deepEqual(await logged(page, gid), ['Added: Bear Trap 1 · Fri 19:00 UTC']);
    // the Events screen
    await page.click('.ev-section button:has-text("📅 Events (1)")');
    await page.waitForSelector(card('Bear Trap 1'));
    const info = await page.textContent('.ev-info');
    assert.match(info, /All times are game time \(UTC\) and your time\./);
    assert.match(info, /Your time zone: Europe\/Berlin/);
    assert.match(info, /Times are set by your leaders; check the game\./);
    assert.equal(await page.textContent(`${card('Bear Trap 1')} .ev-repeat`), 'Every 2 days · lasts 30 min');
    assert.equal(await page.textContent(`${card('Bear Trap 1')} .ev-when`), 'Next: Fri 11 Dec · 19:00 UTC · 20:00 your time · in 1d 4h 55m');
    // change it: the current next time is pre-selected, and it says so
    await page.click(`${card('Bear Trap 1')} button:has-text("✎ Change")`);
    await page.waitForSelector('.chat-panel[data-screen=event-edit]');
    assert.equal(await page.textContent('#chat-title'), 'Change event');
    assert.equal(await checked(page, 'Fri 11 Dec'), 'true');
    assert.equal(await page.inputValue('select[aria-label="Hour (UTC)"]'), '19');
    assert.equal(await page.inputValue('select[aria-label="Minute (UTC)"]'), '0');
    assert.equal(await checked(page, 'Every 2 days'), 'true');
    assert.equal(await page.isVisible('.ev-edit .chat-note'), true);
    assert.equal(await page.textContent('.ev-edit .chat-note'), 'Changing this moves every future time.');
    await page.selectOption('select[aria-label="Minute (UTC)"]', '5');
    assert.equal(await page.textContent('.ev-live'), '= 20:05 your time');
    await page.click('.ev-edit button:text-is("Save")');
    await toastIs(page, 'Saved');
    await page.waitForSelector('.chat-panel[data-screen=events]');
    await page.waitForFunction(() => document.querySelector('.ev-when')?.textContent.includes('19:05 UTC'));
    assert.equal(await page.textContent(`${card('Bear Trap 1')} .ev-when`), 'Next: Fri 11 Dec · 19:05 UTC · 20:05 your time · in 1d 5h 0m');
    assert.deepEqual(await logged(page, gid), ['Added: Bear Trap 1 · Fri 19:00 UTC', 'Changed: Bear Trap 1 · Fri 19:05 UTC']);
    assert.equal((await stored(page)).length, 1, 'changed in place');
    // remove it
    await page.click(`${card('Bear Trap 1')} button:has-text("🗑 Remove")`);
    await page.waitForSelector('.chat-dialog');
    assert.equal(await page.textContent('.chat-dialog-msg'), 'Remove “Bear Trap 1”? Members will no longer see it.');
    await page.click('.chat-dialog-buttons button:text-is("Remove")');
    await toastIs(page, 'Removed');
    await page.waitForSelector('.ev-empty');
    assert.deepEqual(await stored(page), []);
    assert.equal((await logged(page, gid)).at(-1), 'Removed: Bear Trap 1');
    assert.deepEqual(errors, []);
  });

  test('Crazy Joe: no repeat is chosen for the leader; Save stays off with "Check in your game calendar" until one is picked; "again 2 days later" gives 2 calendar events', async () => {
    const { page, errors } = await eventsApp(env);
    const gid = await makeAlliance(page);
    await openInfo(page);
    await page.click('.ev-section button:has-text("＋ New event")');
    await page.click(radio('Crazy Joe'));
    assert.equal(await page.inputValue('.ev-edit input.chat-input'), 'Crazy Joe', 'the name follows the type');
    for (const [, label] of [[0, 'Every day'], [0, 'Every 2 days'], [0, 'Every week'], [0, 'Every 2 weeks'], [0, 'Every 4 weeks'], [0, 'Only once']]) {
      assert.equal(await checked(page, label), 'false', `nothing chosen: ${label}`);
    }
    assert.equal(await page.isVisible('.ev-edit .chat-hint:text-is("Check in your game calendar")'), true);
    await page.click(radio('Tue 15 Dec'));
    await page.selectOption('select[aria-label="Hour (UTC)"]', '19');
    assert.equal(await page.isDisabled('.ev-edit button:text-is("Save")'), true, 'still no repeat');
    assert.equal(await page.textContent('.ev-savehint'), 'Pick how often it repeats');
    assert.equal(await page.locator('.ev-edit label:has-text("and again 2 days later")').isVisible(), false, 'only offered once a long enough repeat is picked');
    await page.click(radio('Every 2 weeks'));
    assert.equal(await page.isVisible('.ev-edit .chat-hint:text-is("Check in your game calendar")'), false);
    assert.equal(await page.isDisabled('.ev-edit button:text-is("Save")'), false);
    await page.check('.ev-edit label:has-text("and again 2 days later") input');
    assert.equal(await page.textContent('.ev-preview .ev-when >> nth=1'), 'Thu 17 Dec · 19:00 UTC · 20:00 your time', 'the second time of the cycle');
    await page.click('.ev-edit button:text-is("Save")');
    await toastIs(page, 'Saved');
    const [e] = await stored(page);
    assert.deepEqual([e.kind, e.title, e.every_s, e.extra_s, e.duration_s], ['joe', 'Crazy Joe', 1209600, [172800], 2400]);
    await page.click('.ev-section button:has-text("📅 Events (1)")');
    await page.waitForSelector(card('Crazy Joe'));
    assert.equal(await page.textContent(`${card('Crazy Joe')} .ev-repeat`), 'Every 2 weeks · and again 2 days later · lasts 40 min');
    await page.click(`${card('Crazy Joe')} button:has-text("📅 Add to calendar")`);
    await page.waitForSelector('.chat-sheet-wrap.open');
    const f = await download(page, '.chat-sheet button:has-text("Download calendar file")');
    assert.equal(f.name, 'frostline-crazy-joe.ics');
    assert.equal(count(f.text, /BEGIN:VEVENT/g), 2);
    assert.equal(count(f.text, /BEGIN:VALARM/g), 2, 'one -PT10M alarm on each');
    assert.ok(f.text.includes('DTSTART:20261215T190000Z') && f.text.includes('DTSTART:20261217T190000Z'));
    assert.deepEqual(await logged(page, gid), ['Added: Crazy Joe · Tue 19:00 UTC']);
    assert.deepEqual(errors, []);
  });

  test('Foundry and Canyon show their usual start hours as chips; one tap sets the time', async () => {
    const { page, errors } = await eventsApp(env);
    await makeAlliance(page);
    await openInfo(page);
    await page.click('.ev-section button:has-text("＋ New event")');
    assert.equal(await page.locator('.ev-slots button').count(), 0, 'Bear has none');
    await page.click(radio('Foundry'));
    assert.deepEqual(await page.$$eval('.ev-slots button', (b) => b.map((x) => x.textContent)), ['02:00', '12:00', '14:00', '19:00']);
    assert.equal(await checked(page, 'Every 2 weeks'), 'true', 'Foundry: every 2 weeks, to check in the game');
    await page.click('.ev-slots button:text-is("14:00")');
    assert.equal(await page.inputValue('select[aria-label="Hour (UTC)"]'), '14');
    assert.equal(await page.getAttribute('.ev-slots button:text-is("14:00")', 'aria-checked'), 'true');
    await page.click(radio('Canyon Clash'));
    assert.deepEqual(await page.$$eval('.ev-slots button', (b) => b.map((x) => x.textContent)), ['02:00', '12:00', '14:00', '19:00', '21:00']);
    assert.equal(await checked(page, 'Every 2 weeks'), 'false', 'Canyon: nothing chosen');
    assert.deepEqual(errors, []);
  });

  test('a member sees the events with no edit controls; Copy for WoS puts the line on the clipboard', async () => {
    const { page, errors } = await eventsApp(env, { as: 'bob' });
    const gid = await makeAlliance(page);
    await addEvent(page, gid);
    await openInfo(page);
    await page.waitForSelector('.ev-next-line');
    assert.equal(await page.textContent('.ev-next-line'), '🐻 Bear Trap 1 · Fri 11 Dec · 19:00 UTC · 20:00 your time · in 1d 4h 55m');
    assert.equal(await page.locator('.ev-section button:has-text("＋ New event")').count(), 0);
    await page.click('.ev-section button:has-text("📅 Events (1)")');
    await page.waitForSelector(card('Bear Trap 1'));
    assert.equal(await page.locator('.ev-card .ev-actions button').allTextContents().then((t) => t.join('|')), '📋 Copy for WoS|📅 Add to calendar');
    assert.equal(await page.locator('.ev-card button').allTextContents().then((t) => t.filter((x) => !/^(\d+ min|When it starts)$/.test(x)).join('|')), '📋 Copy for WoS|📅 Add to calendar', '(besides the Remind me chips of the reminders step)');
    assert.equal(await page.locator('.chat-panel button:has-text("＋ New event"), .chat-panel button:has-text("✎"), .chat-panel button:has-text("🗑")').count(), 0);
    await page.click(`${card('Bear Trap 1')} button:has-text("📋 Copy for WoS")`);
    await toastIs(page, 'Copied — paste it in WoS');
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), 'Bear Trap 1: Fri 11 Dec, 19:00 UTC, every 2 days');
    // the database refuses a member who forces it
    const r = await tryAs(page, 'bob', 'save_event', { p_conversation: gid, p_id: null, p_kind: 'other', p_title: 'X', p_first_at: '2026-12-12T10:00:00Z', p_every_s: null, p_extra_s: [], p_duration_s: 1800 });
    assert.deepEqual([r.err, r.code], ['Only R5/R4 can set events', '42501']);
    assert.deepEqual(errors, []);
  });

  test('Add to calendar: the default file has one alarm (-PT10M); ticking 60 gives two; the note says copies do not follow changes', async () => {
    const { page, errors } = await eventsApp(env, { as: 'bob' });
    const gid = await makeAlliance(page);
    await addEvent(page, gid);
    await openEvents(page);
    await page.click(`${card('Bear Trap 1')} button:has-text("📅 Add to calendar")`);
    await page.waitForSelector('.chat-sheet-wrap.open');
    assert.deepEqual(await page.$$eval('.chat-sheet .chat-choice', (b) => b.map((x) => [x.textContent, x.getAttribute('aria-pressed')])), [['60 min', 'false'], ['30 min', 'false'], ['10 min', 'true'], ['When it starts', 'false']]);
    assert.match(await page.textContent('.chat-sheet'), /Calendar copies don’t change when leaders change the time\./);
    const one = await download(page, '.chat-sheet button:has-text("Download calendar file")');
    assert.equal(one.name, 'frostline-bear-trap-1.ics');
    assert.equal(count(one.text, /BEGIN:VEVENT/g), 1);
    assert.equal(count(one.text, /BEGIN:VALARM/g), 1);
    assert.ok(one.text.includes('TRIGGER:-PT10M'));
    assert.ok(one.text.includes('DTSTART:20261211T190000Z') && one.text.includes('RRULE:FREQ=DAILY;INTERVAL=2'));
    assert.ok(one.text.split('\r\n').length > 10 && !/[^\r]\n/.test(one.text), 'CRLF');
    await toastIs(page, 'Calendar file ready — open it to add the event');
    await page.click(`${card('Bear Trap 1')} button:has-text("📅 Add to calendar")`);
    await page.waitForSelector('.chat-sheet-wrap.open');
    await page.click('.chat-sheet .chat-choice:text-is("60 min")');
    const two = await download(page, '.chat-sheet button:has-text("Download calendar file")');
    assert.equal(count(two.text, /BEGIN:VALARM/g), 2);
    assert.ok(two.text.includes('TRIGGER:-PT60M') && two.text.includes('TRIGGER:-PT10M'));
    assert.deepEqual(errors, []);
  });

  test('R4 (carol) can set events too; in an ordinary group the owner and leaders can, and the words never say R5/R4', async () => {
    const { page, errors } = await eventsApp(env, { as: 'carol' });
    const alliance = await makeAlliance(page);
    await openInfo(page);
    assert.equal(await page.isVisible('.ev-section button:has-text("＋ New event")'), true, 'an R4 is a leader');
    await closeAll(page);
    // an ordinary group: alice owner, bob leader, carol a member
    const group = await backend(page, () => {
      const f = window.__fakeChat;
      const g = f.as('alice').rpc('create_group', { p_name: 'Friends', p_members: [f.idOf('bob'), f.idOf('carol')] });
      f.as('alice').rpc('set_group_role', { p_conversation: g, p_user: f.idOf('bob'), p_role: 'leader' });
      return g;
    });
    const ok = await tryAs(page, 'bob', 'save_event', { p_conversation: group, p_id: null, p_kind: 'other', p_title: 'Movie night', p_first_at: '2026-12-12T10:00:00Z', p_every_s: null, p_extra_s: [], p_duration_s: 1800 });
    assert.equal(typeof ok.ok, 'number', 'a leader of an ordinary group saves');
    const no = await tryAs(page, 'carol', 'save_event', { p_conversation: group, p_id: null, p_kind: 'other', p_title: 'X', p_first_at: '2026-12-12T10:00:00Z', p_every_s: null, p_extra_s: [], p_duration_s: 1800 });
    assert.deepEqual([no.err, no.code], ['Only the group\'s owner or leaders can set events', '42501']);
    assert.equal(alliance.length > 0, true);
    await page.keyboard.press('Escape');
    await page.keyboard.press('Escape');
    await openChat(page);
    await page.click('.chat-row:has-text("Friends")');
    await page.click('.cm-info-btn');
    await page.waitForSelector('.ev-section');
    await page.waitForSelector('.ev-next-line');
    assert.match(await page.textContent('.ev-section'), /Movie night/);
    assert.doesNotMatch(await page.textContent('.ev-section'), /R5|R4/);
    assert.equal(await page.locator('.ev-section button:has-text("＋ New event")').count(), 0, 'carol is only a member there');
    assert.deepEqual(errors, []);
  });

  test('Change on an old series pre-selects the NEXT start (not the first one, long past); other dates open the date box', async () => {
    const { page, errors } = await eventsApp(env);
    const gid = await makeAlliance(page);
    await addEvent(page, gid, { first_at: '2026-12-01T19:00:00.000Z', every_s: 172800 });                 // 1, 3, 5, 7, 9, 11 Dec: the next is Fri 11 Dec
    await addEvent(page, gid, { kind: 'other', title: 'Far away', first_at: '2027-03-05T08:30:00.000Z', every_s: null });
    await openEvents(page);
    await page.click(`${card('Bear Trap 1')} button:has-text("✎ Change")`);
    await page.waitForSelector('.ev-edit');
    assert.equal(await checked(page, 'Fri 11 Dec'), 'true');
    assert.equal(await page.inputValue('select[aria-label="Hour (UTC)"]'), '19');
    assert.equal(await page.isDisabled('.ev-edit button:text-is("Save")'), false, 'nothing to fix: ready');
    assert.equal(await page.textContent('.ev-preview .ev-when >> nth=0'), 'Fri 11 Dec · 19:00 UTC · 20:00 your time');
    await page.click('.chat-back');
    await page.click(`${card('Far away')} button:has-text("✎ Change")`);
    await page.waitForSelector('.ev-edit');
    assert.equal(await checked(page, 'Other date'), 'true');
    assert.equal(await page.inputValue('.ev-edit input[type=date]'), '2027-03-05');
    assert.equal(await page.inputValue('select[aria-label="Minute (UTC)"]'), '30');
    assert.equal(await checked(page, 'Only once'), 'true');
    assert.equal(await page.locator('.ev-edit .chat-note').isVisible(), false, 'no "moves every future time" for a one-off');
    assert.deepEqual(errors, []);
  });

  test('Change on a Joe event whose next start is the "again 2 days later" one: the MAIN series is pre-selected, an unchanged Save writes nothing, a note change keeps the schedule', async () => {
    const { page, errors } = await eventsApp(env);
    const gid = await makeAlliance(page);
    // Tue 8 Dec 19:00, every 2 weeks, again 2 days later: the next start is the extra one (Thu 10 Dec)
    await addEvent(page, gid, { kind: 'joe', title: 'Crazy Joe', first_at: '2026-12-08T19:00:00.000Z', every_s: 1209600, extra_s: [172800] });
    const times = () => page.$$eval('.ev-preview .ev-when', (t) => t.map((x) => x.textContent));
    const change = async () => {
      await page.click(`${card('Crazy Joe')} button:has-text("✎ Change")`);
      await page.waitForSelector('.ev-edit');
    };
    await openEvents(page);
    await change();
    assert.equal(await checked(page, 'Tue 22 Dec'), 'true', 'the next start of the main series, not the extra one');
    assert.equal(await checked(page, 'Today · Thu 10 Dec'), 'false');
    assert.equal(await page.inputValue('select[aria-label="Hour (UTC)"]'), '19');
    assert.equal(await page.isChecked('.ev-edit .chat-check input'), true, '"and again 2 days later" stays ticked');
    assert.deepEqual(await times(), [
      'Thu 10 Dec · 19:00 UTC · 20:00 your time', 'Tue 22 Dec · 19:00 UTC · 20:00 your time', 'Thu 24 Dec · 19:00 UTC · 20:00 your time',
    ], 'the times the event really has, the extra one first');
    // Save with nothing changed: the database is asked, but nothing moves and nothing is logged
    await page.click('.ev-edit button:text-is("Save")');
    await toastIs(page, 'Saved');
    await page.waitForSelector('.chat-panel[data-screen=events]');
    let [ev] = await stored(page);
    assert.equal(ev.first_at, '2026-12-08T19:00:00.000Z', 'an unchanged save keeps the first time');
    assert.deepEqual(await logged(page, gid), [], 'and writes no log line');
    // only the note changes: the schedule stays Tue + Thu
    await change();
    await page.fill('.ev-edit textarea', 'Bring healers');
    await page.click('.ev-edit button:text-is("Save")');
    await toastIs(page, 'Saved');
    await page.waitForSelector('.chat-panel[data-screen=events]');
    [ev] = await stored(page);
    assert.deepEqual({ first_at: ev.first_at, every_s: ev.every_s, extra_s: ev.extra_s, note: ev.note },
      { first_at: '2026-12-08T19:00:00.000Z', every_s: 1209600, extra_s: [172800], note: 'Bring healers' });
    assert.equal((await logged(page, gid)).length, 1);
    // moving the time does move the series (from the chosen main start)
    await change();
    await page.selectOption('select[aria-label="Hour (UTC)"]', '20');
    assert.deepEqual(await times(), [
      'Tue 22 Dec · 20:00 UTC · 21:00 your time', 'Thu 24 Dec · 20:00 UTC · 21:00 your time', 'Tue 5 Jan · 20:00 UTC · 21:00 your time',
    ]);
    await page.click('.ev-edit button:text-is("Save")');
    await toastIs(page, 'Saved');
    [ev] = await stored(page);
    assert.equal(ev.first_at, '2026-12-22T20:00:00.000Z');
    assert.deepEqual(ev.extra_s, [172800]);
    assert.deepEqual(errors, []);
  });

  test('a series older than a year sends its next start (the database takes start times within 400 days only); the Group log says "changed the events"', async () => {
    const { page, errors } = await eventsApp(env);
    const gid = await makeAlliance(page);
    await addEvent(page, gid, { first_at: '2025-11-01T19:00:00.000Z', every_s: 172800 });     // every 2 days since 1 Nov 2025
    await openEvents(page);
    await page.click(`${card('Bear Trap 1')} button:has-text("✎ Change")`);
    await page.waitForSelector('.ev-edit');
    await page.fill('.ev-edit textarea', 'Rally at 18:55');
    await page.click('.ev-edit button:text-is("Save")');
    await toastIs(page, 'Saved');
    await page.waitForSelector('.chat-panel[data-screen=events]');
    const [ev] = await stored(page);
    assert.equal(ev.first_at, '2026-12-10T19:00:00.000Z', 'the next start of the same series (1 Nov 2025 + 2-day steps)');
    assert.equal(ev.note, 'Rally at 18:55');
    // the Group log line for it
    await page.click('.chat-back');
    await page.waitForSelector('.chat-panel[data-screen=convo-info]');
    await page.click('.chat-panel button:has-text("📜 Group log")');
    await page.waitForSelector('.chat-log-row:has-text("You changed the events")');
    assert.match(await page.textContent('.chat-log-row:has-text("You changed the events") .chat-log-detail'), /^Changed: Bear Trap 1 · /);
    assert.equal(await page.locator('.chat-log-row:has-text("Removed member")').count(), 0);
    assert.deepEqual(errors, []);
  });

  test('the Game time tool tells "could not load" apart from "no events"', async () => {
    const { page, errors } = await eventsApp(env, { as: 'bob' });
    const gid = await makeAlliance(page);
    await addEvent(page, gid);
    await backend(page, () => window.__fakeChat.failNext.set('my_events', { message: 'Failed to fetch', code: '08006' }));
    await page.click('#hamburger');
    await page.click('#drawer-time-btn');
    await page.waitForSelector('.wt-card:has-text("Couldn’t load your alliance’s events. Check your connection and open this again.")');
    assert.equal(await page.locator('.wt-card:has-text("No events yet")').count(), 0, 'not told there are none');
    // opened again: they load
    await page.click('#tool-overlay .tool-close');
    await page.waitForSelector('#tool-overlay', { state: 'hidden' });
    await page.click('#hamburger');
    await page.click('#drawer-time-btn');
    await page.waitForSelector('#tool-overlay.open .wt-event:has-text("Bear Trap 1")');
    assert.deepEqual(errors, []);
  });

  test('Back from the editor asks "Leave without saving?" only when something changed', async () => {
    const { page, errors } = await eventsApp(env);
    await makeAlliance(page);
    await openInfo(page);
    await page.click('.ev-section button:has-text("＋ New event")');
    await page.click('.chat-back');                           // nothing changed: straight out
    await page.waitForSelector('.chat-panel[data-screen=convo-info]');
    await page.click('.ev-section button:has-text("＋ New event")');
    await page.fill('.ev-edit input.chat-input', 'Bear Trap 1 (new)');
    await page.click('.chat-back');
    await page.waitForSelector('.chat-dialog');
    assert.equal(await page.textContent('.chat-dialog-msg'), 'Leave without saving?');
    await page.click('.chat-dialog-buttons button:text-is("Keep editing")');
    assert.equal(await page.isVisible('.chat-panel[data-screen=event-edit]'), true);
    await page.click('.chat-back');
    await page.click('.chat-dialog-buttons button:text-is("Leave")');
    await page.waitForSelector('.chat-panel[data-screen=convo-info]');
    assert.deepEqual(errors, []);
  });

  test('from the Game time tool: your alliance\'s events, a row opens the Events screen, and Back (the "‹ Game time" link, the Back button, the phone Back) returns to the tool', async () => {
    const { page, errors } = await eventsApp(env, { as: 'bob' });
    const gid = await makeAlliance(page);
    await addEvent(page, gid);
    await addEvent(page, gid, { kind: 'foundry', title: 'Foundry', first_at: '2026-12-10T19:00:00.000Z', every_s: 1209600, duration_s: 3600 });
    const openTool = async () => {
      await page.click('#hamburger');
      await page.waitForSelector('#themes-drawer.open');
      await page.click('#drawer-time-btn');
      await page.waitForSelector('#tool-overlay.open .wt-event');
    };
    await openTool();
    assert.deepEqual(await page.$$eval('.wt-event .wt-ev-title', (t) => t.map((x) => x.textContent)), ['Foundry', 'Bear Trap 1'], 'the next one first');
    assert.equal(await page.textContent('.wt-event >> nth=0 >> .wt-ev-when'), 'Thu 10 Dec · 19:00 UTC · 20:00 your time');
    assert.equal(await page.textContent('.wt-event >> nth=0 >> .wt-ev-left'), 'in 4h 55m');
    assert.equal(await page.textContent('.wt-event >> nth=0 >> .wt-ev-group'), '[iCe] Wolves');
    // a row → the chat Events screen of that alliance; the tool is closed
    await page.click('.wt-event:has-text("Bear Trap 1")');
    await page.waitForSelector('.chat-panel[data-screen=events]');
    await page.waitForSelector('#tool-overlay', { state: 'hidden' });
    assert.equal(await page.isVisible('.ev-back:text-is("‹ Game time")'), true);
    await page.click('.ev-back');
    await page.waitForSelector('#tool-overlay.open .wt-event');
    assert.equal(await page.isVisible('#chat-overlay'), false, 'chat is closed again');
    // the same with the chat's own Back button, and the phone's Back button
    await page.click('.wt-event:has-text("Foundry")');
    await page.waitForSelector('.chat-panel[data-screen=events]');
    await page.click('.chat-back');
    await page.waitForSelector('#tool-overlay.open .wt-event');
    await page.click('.wt-event:has-text("Foundry")');
    await page.waitForSelector('.chat-panel[data-screen=events]');
    await page.evaluate(() => history.back());
    await page.waitForSelector('#tool-overlay.open .wt-event');
    assert.equal(await page.isVisible('#chat-overlay'), false);
    assert.equal(await page.evaluate(() => history.state?.frostlineTool ?? null), 'time', 'the tool owns the history entry (nothing stray was pushed)');
    // Back again closes the tool and stays on the gallery (history did not pile up)
    await page.evaluate(() => history.back());
    await page.waitForSelector('#tool-overlay', { state: 'hidden' });
    assert.match(await page.evaluate(() => location.href), /index\.html/);
    assert.equal(await page.evaluate(() => history.state?.frostlineTool ?? history.state?.frostlineChat ?? null), null, 'back on the gallery\'s own entry: no stale tool or chat entries left behind');
    // a plain chat close (no tool): the Events screen forgets "‹ Game time"
    await openTool();
    await page.click('.wt-event:has-text("Foundry")');
    await page.waitForSelector('.ev-back');
    await page.click('.chat-close');
    await page.waitForSelector('#chat-overlay', { state: 'hidden' });
    await page.click('#hamburger');
    await page.click('#btn-chat');
    await page.waitForSelector('.chat-panel[data-screen=events]');
    assert.equal(await page.locator('.ev-back').count(), 0, 'after a plain close the link is gone');
    // add all to calendar: one VEVENT per event, the ticked alarm on each
    await page.click('.chat-close');
    await page.waitForSelector('#chat-overlay', { state: 'hidden' });
    await openTool();
    await page.click('.wt-card:has-text("Your alliance") button:has-text("Add all to calendar")');
    const all = await download(page, '.wt-cal button:has-text("Download calendar file")');
    assert.equal(all.name, 'frostline-events.ics');
    assert.equal(count(all.text, /BEGIN:VEVENT/g), 2);
    assert.deepEqual(errors, []);
  });

  test('the Game time tool for a member with no events says where to add them; a member with no alliance sees the same', async () => {
    const { page, errors } = await eventsApp(env, { as: 'dave' });
    await page.click('#hamburger');
    await page.click('#drawer-time-btn');
    await page.waitForSelector('#tool-overlay.open .wt-card:has-text("Your alliance")');
    await page.waitForSelector('.wt-card:has-text("No events yet — your R5/R4 can add them in the alliance’s info page")');
    assert.deepEqual(errors, []);
  });

  test('on a database without the events update: no Events part, no tool section errors, nothing shown as broken', async () => {
    const { page, errors } = await eventsApp(env, { seed: { noEvents: true } });
    await makeAlliance(page);
    await page.evaluate(() => {           // was the Events part EVER on screen, even for a moment?
      window.__evSeen = false;
      new MutationObserver(() => { for (const s of document.querySelectorAll('.ev-section')) if (!s.hidden && s.querySelector('button')) window.__evSeen = true; })
        .observe(document.body, { subtree: true, childList: true, attributes: true });
    });
    await openChat(page);
    await page.click('.chat-row:has-text("[iCe] Wolves")');
    await page.click('.cm-info-btn');
    await page.waitForSelector('.chat-person');
    await page.waitForFunction(() => { const s = document.querySelector('.ev-section'); return !s || s.hidden; });
    assert.equal(await page.locator('.ev-section:visible').count(), 0, 'no Events part');
    assert.equal(await page.evaluate(() => window.__evSeen), false, 'not even for a moment');
    assert.match(await page.textContent('.chat-page'), /People \(3\)/, 'the rest of the page is whole');
    await page.keyboard.press('Escape');
    await page.keyboard.press('Escape');
    await page.keyboard.press('Escape');
    await page.click('#hamburger');
    await page.click('#drawer-time-btn');
    await page.waitForSelector('.wt-card:has-text("No events yet")');
    assert.deepEqual(errors, []);
  });

  test('the database\'s refusals are shown as they are: 20 events per group, the group\'s 60 changes a day, 30 changes an hour', async () => {
    const { page, errors } = await eventsApp(env);
    const gid = await makeAlliance(page);
    for (let i = 0; i < 20; i++) await addEvent(page, gid, { title: `Event ${i}`, first_at: `2026-12-${String(11 + (i % 10)).padStart(2, '0')}T10:00:00.000Z` });
    await openInfo(page);
    await page.click('.ev-section button:has-text("＋ New event")');
    await page.click(radio('Fri 11 Dec'));
    await page.selectOption('select[aria-label="Hour (UTC)"]', '10');
    await page.click('.ev-edit button:text-is("Save")');
    await toastIs(page, 'Up to 20 events per group');
    assert.equal(await page.isVisible('.chat-panel[data-screen=event-edit]'), true, 'you stay in the editor and keep what you typed');
    assert.equal((await stored(page)).length, 20);
    // 60 changes in the group today: the next save is refused with the group's own words; Remove still works
    await backend(page, (g) => { const f = window.__fakeChat; f.chatEvents.pop(); for (let i = 0; i < 60; i++) f.log.push({ id: 9000 + i, conversation_id: g, actor: f.idOf('carol'), action: 'event', target: null, detail: 'Changed: x', created_at: new Date().toISOString() }); }, gid);
    await page.click('.ev-edit button:text-is("Save")');
    await toastIs(page, 'This group changed its events 60 times today — try again tomorrow');
    const del = await tryAs(page, 'alice', 'delete_event', { p_id: (await stored(page))[0].id });
    assert.equal(del.err, undefined, 'removing still works');
    // 30 changes an hour per person
    await backend(page, () => { const f = window.__fakeChat; f.log.length = 0; f.eventHits = { [f.idOf('alice')]: Array.from({ length: 30 }, () => Date.now()) }; });
    await page.click('.ev-edit button:text-is("Save")');
    await toastIs(page, 'Up to 30 event changes an hour — try again later');
    assert.deepEqual(errors, []);
  });

  test('titles and notes are text: markup shows as typed, names sit in <bdi>', async () => {
    const { page, errors } = await eventsApp(env, { as: 'bob' });
    const gid = await makeAlliance(page);
    await addEvent(page, gid, { title: '<img src=x onerror=alert(1)>', note: '<b>bold?</b> مرحبا' });
    await backend(page, (g) => { const f = window.__fakeChat; f.chatEvents[0].updated_by = f.idOf('alice'); }, gid);
    await openEvents(page);
    await page.waitForSelector('.ev-card');
    assert.equal(await page.textContent('.ev-title bdi'), '<img src=x onerror=alert(1)>');
    assert.equal(await page.textContent('.ev-note bdi'), '<b>bold?</b> مرحبا');
    assert.equal(await page.locator('.ev-card img, .ev-card b').count(), 0);
    assert.equal(await page.textContent('.ev-card .chat-hint bdi'), 'Alice', 'the last editor, in <bdi>');
    await page.evaluate(() => { window.__fakeChat.chatEvents[0].updated_by = null; });
    assert.deepEqual(errors, []);
  });

  test('no sideways scrolling on a 320px phone: info page, Events screen and editor', async () => {
    const { page, errors } = await eventsApp(env, { width: 320, height: 640 });
    const gid = await makeAlliance(page);
    await addEvent(page, gid, { title: 'A very long event name that goes on and on', note: 'Averyveryveryveryveryverylongwordwithoutanyspacesatall'.repeat(2) });
    await openInfo(page);
    await page.waitForSelector('.ev-next-line');
    assert.deepEqual(await noSideways(page), { body: 0, doc: 0 }, 'info');
    await page.click('.ev-section button:has-text("📅 Events")');
    await page.waitForSelector('.ev-card');
    assert.deepEqual(await noSideways(page), { body: 0, doc: 0 }, 'events');
    await page.click('.ev-card button:has-text("✎ Change")');
    await page.waitForSelector('.ev-edit');
    assert.deepEqual(await noSideways(page), { body: 0, doc: 0 }, 'editor');
    assert.deepEqual(errors, []);
  });

  test('the fake database refuses like the real one: every wording and its code', async () => {
    const { page, errors } = await eventsApp(env);
    const gid = await makeAlliance(page);
    const base = { p_conversation: gid, p_id: null, p_kind: 'bear1', p_title: 'Bear', p_first_at: '2026-12-12T19:00:00Z', p_every_s: 172800, p_extra_s: [], p_duration_s: 1800 };
    const save = (o) => tryAs(page, 'alice', 'save_event', { ...base, ...o });
    const cases = [
      [{ p_kind: 'party' }, 'Unknown event type', '22023'],
      [{ p_title: ' ​ ' }, 'Give the event a name', '22023'],
      [{ p_first_at: '2028-03-01T00:00:00Z' }, 'Pick a day within a year', '22023'],
      [{ p_first_at: '2026-12-12T19:03:00Z' }, 'Times go in 5-minute steps', '22023'],
      [{ p_every_s: 3000 }, 'Pick how often it repeats', '22023'],
      [{ p_every_s: 3700 }, 'Pick how often it repeats', '22023'],
      [{ p_every_s: 5000000 }, 'Pick how often it repeats', '22023'],
      [{ p_extra_s: [172800] }, 'Pick when it happens again', '22023'],
      [{ p_every_s: null, p_extra_s: [300] }, 'Pick when it happens again', '22023'],
      [{ p_extra_s: [300, 600, 900, 1200, 1500, 1800, 2100] }, 'Pick when it happens again', '22023'],
      [{ p_duration_s: 60 }, 'Pick how long it lasts', '22023'],
      [{ p_duration_s: 1830 }, 'Pick how long it lasts', '22023'],
      [{ p_until_at: '2026-12-12T19:00:00Z' }, 'The end must be after the start', '22023'],
      [{ p_note: 'x'.repeat(201) }, 'Notes can be up to 200 characters', '22001'],
      [{ p_id: 99 }, 'That event is gone', '22023'],
    ];
    for (const [o, msg, code] of cases) {
      const r = await save(o);
      assert.deepEqual([r.err, r.code], [msg, code], JSON.stringify(o));
    }
    assert.deepEqual(await stored(page), [], 'nothing was saved by any of them');
    // sorted and de-duplicated "again" times are accepted; an invisible-character note is empty
    const good = await save({ p_every_s: 1209600, p_extra_s: [172800, 86400, 172800], p_note: ' ​ ' });
    assert.equal(typeof good.ok, 'number');
    const [e] = await stored(page);
    assert.deepEqual([e.extra_s, e.note], [[86400, 172800], null]);
    // not in the chat / a one-to-one chat / a leader's own group only
    const dm = await backend(page, () => { const f = window.__fakeChat; return f.as('alice').rpc('start_dm', { p_user: f.idOf('bob') }); });
    assert.deepEqual((({ err, code }) => [err, code])(await save({ p_conversation: dm })), ['Events are only for groups', '22023']);
    assert.deepEqual((({ err, code }) => [err, code])(await tryAs(page, 'dave', 'group_events', { p_conversation: gid })), ['You are not in this chat', '42501']);
    assert.deepEqual((({ err, code }) => [err, code])(await tryAs(page, 'dave', 'save_event', { ...base })), ['You are not in this chat', '42501']);
    assert.deepEqual((({ err, code }) => [err, code])(await tryAs(page, 'alice', 'group_events', { p_conversation: dm })), ['Events are only for groups', '22023']);
    // an unchanged save costs nothing and logs nothing
    const before = (await logged(page, gid)).length;
    const again = await save({ p_id: e.id, p_every_s: 1209600, p_extra_s: [86400, 172800] });
    assert.equal(again.ok, e.id);
    assert.equal((await logged(page, gid)).length, before);
    // delete: a member is refused, a leader may, twice is silent
    assert.deepEqual((({ err, code }) => [err, code])(await tryAs(page, 'bob', 'delete_event', { p_id: e.id })), ['Only R5/R4 can set events', '42501']);
    assert.equal((await tryAs(page, 'carol', 'delete_event', { p_id: e.id })).err, undefined);
    assert.equal((await tryAs(page, 'carol', 'delete_event', { p_id: e.id })).err, undefined);
    assert.deepEqual(errors, []);
  });

  test('group_events and my_events: order, next_at, the last editor\'s name only while still a leader, ended one-offs left out', async () => {
    const { page, errors } = await eventsApp(env);
    const gid = await makeAlliance(page);
    const [a, b, c] = [
      await addEvent(page, gid, { title: 'Later', first_at: '2026-12-20T10:00:00.000Z', every_s: null, updated_by: ID.carol }),
      await addEvent(page, gid, { title: 'Soon', first_at: '2026-12-11T10:00:00.000Z', every_s: null, updated_by: ID.alice }),
      await addEvent(page, gid, { title: 'Over', first_at: '2026-12-01T10:00:00.000Z', every_s: null }),
    ];
    const rows = await tryAs(page, 'bob', 'group_events', { p_conversation: gid });
    assert.deepEqual(rows.ok.map((r) => r.title), ['Soon', 'Later', 'Over'], 'by next time, finished ones last');
    assert.equal(rows.ok[2].next_at, null);
    assert.deepEqual(Object.keys(rows.ok[0]), ['id', 'kind', 'title', 'first_at', 'every_s', 'extra_s', 'duration_s', 'until_at', 'note', 'next_at', 'updated_at', 'updated_by_name', 'my_minutes'], '(my_minutes: the reminders step)');
    assert.deepEqual(rows.ok.map((r) => r.updated_by_name), ['Alice', 'carol', null], 'a leader with no display name shows as her username');
    const mine = await tryAs(page, 'bob', 'my_events', {});
    assert.deepEqual(mine.ok.map((r) => r.title), ['Soon', 'Later'], 'the ended one-off is left out');
    assert.deepEqual(Object.keys(mine.ok[0]), ['id', 'conversation_id', 'group_name', 'is_alliance', 'alliance_tag', 'kind', 'title', 'first_at', 'every_s', 'extra_s', 'duration_s', 'until_at', 'note', 'next_at', 'my_minutes']);
    // demoted: the name goes
    await backend(page, (g) => { const f = window.__fakeChat; f.as('alice').rpc('set_group_role', { p_conversation: g, p_user: f.idOf('carol'), p_role: 'member' }); }, gid);
    const after = await tryAs(page, 'bob', 'group_events', { p_conversation: gid });
    assert.deepEqual(after.ok.map((r) => r.updated_by_name), ['Alice', null, null]);
    assert.equal(a + b + c > 0, true);
    assert.deepEqual(errors, []);
  });
});
