// Wave 4 step 4 — quick polls and time votes as chat cards: the 📊 Poll button (R5/R4 in an alliance,
// the owner and leaders of an ordinary group), the editor (both kinds, quick-add chips, Foundry/Canyon
// times, "+1 hour", a day), voting and changing a vote, "I can't make any", closing, results with ties,
// names only for leaders, live card updates at most once a minute, "Use this time" for an existing and
// a new event, a database without polls, and a 320px phone. The real app against the fake Supabase
// (tests/gallery/_helpers/fake-supabase.js — the same rules and words as
// supabase/migrations/20261215000000_chat_polls.sql). The date is fixed at 2026-12-10 14:05 UTC (a
// Thursday), the phone is in Europe/Berlin (UTC+1) with a 24-hour locale.
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/polls.test.mjs

import assert from 'node:assert/strict';
import path from 'node:path';
import { siteSuite, test, APP_ROOT } from './harness.mjs';

const FAKE = path.join(APP_ROOT, 'tests/gallery/_helpers/fake-supabase.js');
const STORE = 'sb-rqfmlniwobkvlenrqfjr-auth-token';
const NOW = new Date('2026-12-10T14:05:00Z');
const DAY = 86400000;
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
  { id: ID.dave, username: 'dave', password: 'davepass12', display_name: '<b>Dave</b>' },
];

/** The app with the fake Supabase, a saved chat login for `as`, and the date fixed. gap: the card's
 *  "at most one read a minute" in ms (shortened for the live-update tests). */
async function pollApp(env, { as = 'alice', seed = {}, width = 390, height = 844, gap = null, ...opts } = {}) {
  const s = { users: USERS, invites: [], friends: [['alice', 'bob'], ['alice', 'carol'], ['alice', 'dave']], ...seed };
  const init = [{ fn: (x) => { window.__FAKE_CHAT_SEED__ = x; }, arg: s }, { path: FAKE }];
  if (gap) init.unshift({ fn: (g) => { window.__frostlineChatTimeouts = { pollGap: g }; }, arg: gap });
  const a = await env.app({
    unlocked: false, width, height, timezoneId: 'Europe/Berlin', locale: 'en-GB', clipboard: true, ...opts,
    storage: { [STORE]: { access_token: 'tok-seed', refresh_token: 'ref-seed', user: { id: ID[as], email: `${as}@frostline.invalid` } } },
    init,
  });
  await a.page.clock.setFixedTime(NOW);
  await a.page.waitForFunction(() => document.documentElement.dataset.chat === 'member', null, { timeout: 15000 });
  return a;
}
const backend = (page, fn, arg) => page.evaluate(fn, arg);
/** alice's alliance "[iCe] Wolves": carol is R4, bob and dave members. */
const makeAlliance = (page) => backend(page, () => {
  const f = window.__fakeChat;
  const g = f.makeAlliance('alice');
  f.as('alice').rpc('add_group_members', { p_conversation: g, p_members: [f.idOf('bob'), f.idOf('carol'), f.idOf('dave')] });
  f.as('alice').rpc('set_group_role', { p_conversation: g, p_user: f.idOf('carol'), p_role: 'leader' });
  return g;
});
/** alice's ordinary group "Friends": carol a leader, bob and dave members. */
const makeGroup = (page) => backend(page, () => {
  const f = window.__fakeChat;
  const g = f.as('alice').rpc('create_group', { p_name: 'Friends', p_members: [f.idOf('bob'), f.idOf('carol'), f.idOf('dave')] });
  f.as('alice').rpc('set_group_role', { p_conversation: g, p_user: f.idOf('carol'), p_role: 'leader' });
  return g;
});
/** A poll started through the backend (a time vote, 12:00 / 19:00 / 21:00 UTC, closing in 2 days). Resolves its id. */
const startPoll = (page, gid, extra = {}, who = 'alice') => backend(page, ({ g, x, w }) => {
  const f = window.__fakeChat;
  const mid = f.as(w).rpc('create_poll', {
    p_conversation: g, p_mode: 'time', p_question: 'Which time for Bear?', p_options: [{ utc_min: 720 }, { utc_min: 1140 }, { utc_min: 1260 }],
    p_multi: true, p_winners: 1, p_closes_at: new Date(Date.now() + 2 * 86400000).toISOString(), ...x,
  });
  return f.messages.find((m) => m.id === mid).card_id;
}, { g: gid, x: extra, w: who });
const vote = (page, who, pid, picks, cant = false) => backend(page, ({ w, p, k, c }) => window.__fakeChat.as(w).rpc('vote_poll', { p_poll: p, p_picks: k, p_cant: c }), { w: who, p: pid, k: picks, c: cant });
const pollRow = (page, pid) => backend(page, (p) => JSON.parse(JSON.stringify(window.__fakeChat.polls.find((x) => x.id === p) || null)), pid);
const tryAs = (page, who, name, args) => backend(page, ({ w, n, a }) => {
  try { return { ok: window.__fakeChat.as(w).rpc(n, a) }; } catch (e) { return { err: e.message, code: e.code }; }
}, { w: who, n: name, a: args });
const reads = (page) => backend(page, () => window.__fakeChat.calls.filter((c) => c.name === 'poll_results').length);
const toastIs = (page, text) => page.waitForFunction((t) => document.querySelector('.chat-toast.show')?.textContent === t, text);

async function openChat(page) {
  await page.click('#hamburger');
  await page.waitForSelector('#themes-drawer.open');
  await page.click('#btn-chat');
  await page.waitForSelector('.chat-panel[data-screen=home]');
}
async function openConvo(page, name = '[iCe] Wolves') {
  await openChat(page);
  await page.click(`.chat-row:has-text("${name}")`);
  await page.waitForSelector('.chat-panel[data-screen=conversation]');
}
const cardSel = (pid) => `.cm-msg.has-card .pl-card[data-poll="${pid}"]`;
/** What a card shows, row by row. */
const cardRows = (page, pid) => page.$$eval(`${cardSel(pid)} .pl-opt`, (els) => els.map((e) => ({
  label: e.querySelector('.pl-label').textContent,
  count: e.querySelector('.pl-count').textContent,
  on: e.classList.contains('is-on'),
  button: e.tagName === 'BUTTON',
  role: e.getAttribute('role'),
  win: !!e.querySelector('.pl-win'),
  tie: !!e.querySelector('.pl-tie'),
  bar: e.querySelector('.pl-bar span').style.width,
})));
const foot = (page, pid) => page.textContent(`${cardSel(pid)} .pl-foot`);
const optBtn = (pid, n) => `${cardSel(pid)} .pl-opt >> nth=${n}`;
const action = (pid, label) => `${cardSel(pid)} .pl-actions button:text-is("${label}")`;
/** Wait until the card shows these counts (in row order). */
const countsAre = (page, pid, counts) => page.waitForFunction(({ s, c }) => {
  const got = [...document.querySelectorAll(`${s} .pl-count`)].map((e) => e.textContent);
  return JSON.stringify(got) === JSON.stringify(c);
}, { s: cardSel(pid), c: counts });
const radio = (scope, label) => `${scope} button[role=radio]:text-is("${label}")`;
const noSideways = (page) => page.evaluate(() => {
  const b = document.querySelector('.chat-body');
  return { body: b.scrollWidth - b.clientWidth, doc: document.documentElement.scrollWidth - document.documentElement.clientWidth };
});

siteSuite('polls', (env) => {
  test('R5 starts a time vote: quick-add chips (tap again to take out), Canyon times, "+1 hour", a day; Start waits for 2 times; the card shows "HH:MM UTC · your time"', async () => {
    const { page, errors } = await pollApp(env);
    const gid = await makeAlliance(page);
    await openConvo(page);
    assert.equal(await page.isVisible('.cm-poll-btn'), true, '📊 next to 🎨 for the R5');
    await page.click('.cm-poll-btn');
    await page.waitForSelector('.chat-panel[data-screen=poll-edit]');
    assert.equal(await page.textContent('#chat-title'), 'New poll');
    assert.equal(await page.getAttribute(radio('.pl-edit', '🕒 Vote for a time'), 'aria-checked'), 'true');
    assert.equal(await page.inputValue('.pl-edit input.chat-input'), 'Which time works best?');
    assert.equal(await page.getAttribute(radio('.pl-edit', 'Tick every time you can make'), 'aria-checked'), 'true', 'tick every time is the default');
    assert.equal(await page.getAttribute(radio('.pl-edit', 'In 2 days'), 'aria-checked'), 'true', 'closes in 2 days by default');
    assert.equal(await page.isDisabled('.pl-edit button:text-is("Start the poll")'), true);
    assert.equal(await page.textContent('.pl-savehint'), 'Add at least 2 times');
    const quick = (t) => `.pl-edit .chat-choice[data-hour]:text-is("${t}")`;
    await page.click(quick('19:00'));
    assert.equal(await page.getAttribute(quick('19:00'), 'aria-pressed'), 'true');
    assert.equal(await page.textContent('.pl-time >> nth=0 >> .pl-live'), '= 20:00 your time');
    await page.click('.pl-edit button[aria-label="Copy time 1 one hour later"]');
    assert.equal(await page.inputValue('select[aria-label="Hour (UTC) of time 2"]'), '20', '+1 hour copies the time an hour later, just below it');
    await page.selectOption('select[aria-label="Day of time 2"]', '6');
    assert.equal(await page.textContent('.pl-time >> nth=1 >> .pl-live'), '= 21:00 your time');
    await page.click('.pl-edit button:text-is("⚔️ Canyon Clash times")');
    assert.equal(await page.locator('.pl-time').count(), 6, 'Canyon adds 02, 12, 14 and 21 (19 is there already)');
    await page.click(quick('02:00'));
    await page.click(quick('14:00'));
    assert.equal(await page.getAttribute(quick('02:00'), 'aria-pressed'), 'false', 'tapping a quick chip again takes that time out');
    assert.equal(await page.locator('.pl-time').count(), 4);
    await page.click('.pl-edit button:text-is("＋ Add a time")');
    assert.equal(await page.textContent('.pl-savehint'), 'Pick a time for every choice');
    await page.selectOption('select[aria-label="Hour (UTC) of time 5"]', '19');
    assert.equal(await page.textContent('.pl-savehint'), 'Each time can only be in the poll once');
    await page.click('.pl-edit button[aria-label="Remove time 5"]');
    assert.equal(await page.isDisabled('.pl-edit button:text-is("Start the poll")'), false);
    await page.click('.pl-edit button:text-is("Start the poll")');
    await toastIs(page, 'Poll started');
    await page.waitForSelector('.chat-panel[data-screen=conversation]');
    const [p] = await backend(page, () => JSON.parse(JSON.stringify(window.__fakeChat.polls)));
    assert.deepEqual([p.mode, p.question, p.multi, p.winners, p.closes_at, p.conversation_id],
      ['time', 'Which time works best?', true, 1, new Date(NOW.getTime() + 2 * DAY).toISOString(), gid]);
    assert.deepEqual(p.options.map((o) => [o.utc_min, o.dow]), [[720, null], [1140, null], [1260, null], [1200, 6]], 'kept in time order, any-day ones first');
    await page.waitForSelector(`${cardSel(p.id)} .pl-opt`);
    assert.equal(await page.textContent(`${cardSel(p.id)} .pl-head`), '📊 Vote for a time · Tick every time you can make');
    assert.equal(await page.textContent(`${cardSel(p.id)} .pl-q`), 'Which time works best?');
    assert.deepEqual((await cardRows(page, p.id)).map((r) => r.label),
      ['12:00 UTC · 13:00 your time', '19:00 UTC · 20:00 your time', '21:00 UTC · 22:00 your time', 'Sat 20:00 UTC · 21:00 your time', "I can't make any"]);
    assert.equal(await foot(page, p.id), '0 of 4 voted · Closes in 2d 0h 0m');
    assert.equal(await backend(page, () => window.__fakeChat.messages.at(-1).body), '📊 Which time works best?', 'the message text, for older apps and the chats list');
    assert.deepEqual(errors, []);
  });

  test('a time vote for one of the group\'s events: the editor offers them (titles in <bdi>), picking one names the question, the card says which', async () => {
    const { page, errors } = await pollApp(env);
    const gid = await makeAlliance(page);
    const ev = await backend(page, (g) => window.__fakeChat.addEvent(g, { kind: 'bear1', title: 'Bear Trap 1', first_at: '2026-12-11T19:00:00.000Z', every_s: 172800 }), gid);
    await openConvo(page);
    await page.click('.cm-poll-btn');
    await page.waitForSelector('.pl-edit-events:not([hidden]) button[role=radio]');
    assert.deepEqual(await page.locator('.pl-edit-events button[role=radio]').allTextContents(), ['No event', '🐻 Bear Trap 1']);
    assert.equal(await page.textContent('.pl-edit-events button[role=radio] bdi'), 'Bear Trap 1');
    await page.click('.pl-edit-events button[role=radio]:has-text("Bear Trap 1")');
    assert.equal(await page.inputValue('.pl-edit input.chat-input'), 'Which time for Bear Trap 1?');
    await page.click('.pl-edit .chat-choice[data-hour]:text-is("19:00")');
    await page.click('.pl-edit .chat-choice[data-hour]:text-is("21:00")');
    await page.click(radio('.pl-edit', 'Choose the 2 best times'));
    assert.equal(await page.textContent('.pl-savehint'), 'Add at least 3 choices to pick the 2 best');
    await page.click('.pl-edit .chat-choice[data-hour]:text-is("12:00")');
    // a quick question cannot be for an event: the choice goes away
    await page.click(radio('.pl-edit', '❓ Quick question'));
    assert.equal(await page.isVisible('.pl-edit-events'), false);
    await page.click(radio('.pl-edit', '🕒 Vote for a time'));
    assert.equal(await page.getAttribute(radio('.pl-edit', 'Tick every time you can make'), 'aria-checked'), 'true', 'each kind starts with its own usual rule');
    await page.click(radio('.pl-edit', 'Choose the 2 best times'));
    await page.click('.pl-edit button:text-is("Start the poll")');
    await toastIs(page, 'Poll started');
    const [p] = await backend(page, () => JSON.parse(JSON.stringify(window.__fakeChat.polls)));
    assert.deepEqual([p.event_id, p.question, p.multi, p.winners], [ev, 'Which time for Bear Trap 1?', false, 2]);
    await page.waitForSelector(`${cardSel(p.id)} .pl-event`);
    assert.equal(await page.textContent(`${cardSel(p.id)} .pl-event`), '📅 For Bear Trap 1');
    assert.deepEqual(errors, []);
  });

  test('voting: tick, Vote, change my vote, "I can\'t make any" (alone), take it back, Cancel; counts, % and bars', async () => {
    const { page, errors } = await pollApp(env, { as: 'bob' });
    const gid = await makeAlliance(page);
    const pid = await startPoll(page, gid);
    await openConvo(page);
    await page.waitForSelector(`${cardSel(pid)} .pl-opt`);
    assert.equal(await page.isVisible('.cm-poll-btn'), false, 'no 📊 for a member');
    let rows = await cardRows(page, pid);
    assert.deepEqual(rows.map((r) => [r.button, r.role]), [[true, 'checkbox'], [true, 'checkbox'], [true, 'checkbox'], [true, 'checkbox']]);
    await page.click(optBtn(pid, 0));
    await page.click(optBtn(pid, 1));
    assert.deepEqual((await cardRows(page, pid)).map((r) => r.on), [true, true, false, false]);
    await page.click(action(pid, 'Vote'));
    await toastIs(page, 'Vote saved');
    await countsAre(page, pid, ['1 · 100%', '1 · 100%', '0 · 0%', '0 · 0%']);
    rows = await cardRows(page, pid);
    assert.deepEqual(rows.map((r) => r.bar), ['100%', '100%', '0%', '0%']);
    assert.equal(await foot(page, pid), '1 of 4 voted · Closes in 2d 0h 0m');
    assert.deepEqual((await pollRow(page, pid)).votes.map((v) => [v.user_id, v.picks, v.cant]), [[ID.bob, [0, 1], false]]);
    assert.equal(await page.isVisible(action(pid, 'Vote')), false, 'nothing to send while the vote is as saved');
    // change it
    await page.click(optBtn(pid, 1));
    await page.click(action(pid, 'Change my vote'));
    await toastIs(page, 'Vote saved');
    await countsAre(page, pid, ['1 · 100%', '0 · 0%', '0 · 0%', '0 · 0%']);
    // "I can't make any" takes the ticks away
    await page.click(optBtn(pid, 3));
    assert.deepEqual((await cardRows(page, pid)).map((r) => r.on), [false, false, false, true]);
    await page.click(action(pid, 'Cancel'));
    assert.deepEqual((await cardRows(page, pid)).map((r) => r.on), [true, false, false, false], 'Cancel goes back to my saved vote');
    await page.click(optBtn(pid, 3));
    await page.click(action(pid, 'Change my vote'));
    await toastIs(page, 'Vote saved');
    await countsAre(page, pid, ['0 · 0%', '0 · 0%', '0 · 0%', '1 · 100%']);
    assert.deepEqual((await pollRow(page, pid)).votes.map((v) => [v.picks, v.cant]), [[[], true]]);
    // take it back
    await page.click(optBtn(pid, 3));
    await page.click(action(pid, 'Take back my vote'));
    await toastIs(page, 'Vote taken back');
    await countsAre(page, pid, ['0 · 0%', '0 · 0%', '0 · 0%', '0 · 0%']);
    assert.deepEqual((await pollRow(page, pid)).votes, []);
    assert.equal(await page.textContent(`${cardSel(pid)} .pl-hint`), 'You can change your vote until it closes.');
    assert.deepEqual(errors, []);
  });

  test('a quick question: Pick one (radio buttons; a second tap moves the pick); "Choose the 2 best" stops at two', async () => {
    const { page, errors } = await pollApp(env);
    const gid = await makeAlliance(page);
    await openConvo(page);
    await page.click('.cm-poll-btn');
    await page.click(radio('.pl-edit', '❓ Quick question'));
    assert.equal(await page.inputValue('.pl-edit input.chat-input'), '', 'no question is filled in for a quick question');
    assert.equal(await page.textContent('.pl-savehint'), 'Write the question');
    assert.deepEqual(await page.locator('.pl-edit [role=radiogroup][aria-label="How do people vote?"] button').allTextContents(), ['Pick one', 'Tick all that fit']);
    assert.equal(await page.getAttribute(radio('.pl-edit', 'Pick one'), 'aria-checked'), 'true');
    await page.fill('.pl-edit input[placeholder="Your question"]', 'Who joins Canyon?');
    await page.fill('input[aria-label="Answer 1"]', 'Me');
    assert.equal(await page.textContent('.pl-savehint'), 'Fill in every answer');
    await page.fill('input[aria-label="Answer 2"]', ' me ');
    assert.equal(await page.textContent('.pl-savehint'), 'Each answer can only be in the poll once');
    await page.fill('input[aria-label="Answer 2"]', 'Not me');
    await page.click('.pl-edit button:text-is("＋ Add an answer")');
    await page.fill('input[aria-label="Answer 3"]', 'Maybe');
    await page.click(radio('.pl-edit', 'In 1 day'));
    await page.click('.pl-edit button:text-is("Start the poll")');
    await toastIs(page, 'Poll started');
    const [p] = await backend(page, () => JSON.parse(JSON.stringify(window.__fakeChat.polls)));
    assert.deepEqual([p.mode, p.multi, p.winners, p.options.map((o) => o.label), p.closes_at],
      ['text', false, 1, ['Me', 'Not me', 'Maybe'], new Date(NOW.getTime() + DAY).toISOString()]);
    await page.waitForSelector(`${cardSel(p.id)} .pl-opt`);
    assert.equal(await page.textContent(`${cardSel(p.id)} .pl-head`), '📊 Quick question · Pick one');
    const rows = await cardRows(page, p.id);
    assert.deepEqual(rows.map((r) => [r.label, r.role]), [['Me', 'radio'], ['Not me', 'radio'], ['Maybe', 'radio']], 'no "I can\'t make any" in a quick question');
    await page.click(optBtn(p.id, 0));
    await page.click(optBtn(p.id, 2));
    assert.deepEqual((await cardRows(page, p.id)).map((r) => r.on), [false, false, true]);
    await page.click(action(p.id, 'Vote'));
    await toastIs(page, 'Vote saved');
    assert.deepEqual((await pollRow(page, p.id)).votes.map((v) => v.picks), [[2]]);
    // "Choose the 2 best times"
    const two = await startPoll(page, gid, { p_multi: false, p_winners: 2, p_question: 'Two traps' });
    await page.waitForSelector(`${cardSel(two)} .pl-opt`);
    assert.equal(await page.textContent(`${cardSel(two)} .pl-head`), '📊 Vote for a time · Choose the 2 best times');
    await page.click(optBtn(two, 0));
    await page.click(optBtn(two, 1));
    await page.click(optBtn(two, 2));
    await toastIs(page, 'Pick up to 2 — untick one first');
    assert.deepEqual((await cardRows(page, two)).map((r) => r.on), [true, true, false, false]);
    assert.deepEqual(errors, []);
  });

  test('closing: Close now (asked first); the winner is marked, nobody can vote, Copy for WoS; a deadline passing closes it by the time alone', async () => {
    const { page, errors } = await pollApp(env, { gap: 400 });
    const gid = await makeAlliance(page);
    const pid = await startPoll(page, gid);
    await vote(page, 'bob', pid, [1]);
    await vote(page, 'dave', pid, [1, 2]);
    await vote(page, 'carol', pid, [0]);
    await openConvo(page);
    await countsAre(page, pid, ['1 · 33%', '2 · 67%', '1 · 33%', '0 · 0%']);
    assert.equal(await page.isVisible(`${cardSel(pid)} .pl-win`), false, 'no winner while it is open');
    await page.click(action(pid, 'Close now'));
    await page.waitForSelector('.chat-dialog');
    assert.equal(await page.textContent('.chat-dialog-msg'), 'Close this poll now? Nobody can vote after that.');
    await page.click('.chat-dialog-buttons button:text-is("Close poll")');
    await toastIs(page, 'Poll closed');
    await page.waitForSelector(`${cardSel(pid)}.is-closed`);
    const rows = await cardRows(page, pid);
    assert.deepEqual(rows.map((r) => [r.button, r.win]), [[false, false], [false, true], [false, false], [false, false]], 'no buttons; ✅ on 19:00');
    assert.equal(await foot(page, pid), 'Closed · 3 of 4 voted');
    assert.equal(await page.isVisible(action(pid, 'Close now')), false);
    await page.click(action(pid, '📋 Copy for WoS'));
    await toastIs(page, 'Copied — paste it in WoS');
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), 'Which time for Bear? → 19:00 UTC');
    assert.deepEqual(await tryAs(page, 'bob', 'vote_poll', { p_poll: pid, p_picks: [0], p_cant: false }), { err: 'This poll is closed', code: '22023' });
    // a deadline that passes while the chat is open: closed by the time alone, then the tick stamps it
    const late = await startPoll(page, gid, { p_closes_at: new Date(NOW.getTime() + 3600000).toISOString(), p_question: 'Soon' });
    await page.waitForSelector(`${cardSel(late)} button.pl-opt`);
    assert.equal(await foot(page, late), '0 of 4 voted · Closes in 1h 0m');
    await page.clock.setFixedTime(new Date(NOW.getTime() + 3600000 + 5000));
    await backend(page, (g) => window.__fakeChat.as('carol').rpc('send_message', { p_conversation: g, p_body: 'later' }), gid);
    await page.waitForSelector(`${cardSel(late)}.is-closed`);
    assert.equal(await page.locator(`${cardSel(late)} button.pl-opt`).count(), 0, 'past its deadline the card closes by itself (no tick needed)');
    assert.equal((await pollRow(page, late)).closed_at, null);
    await backend(page, () => window.__fakeChat.pollTick());
    assert.equal((await pollRow(page, late)).closed_at, new Date(NOW.getTime() + 3600000).toISOString(), 'the tick stamps it closed at its deadline');
    assert.deepEqual(errors, []);
  });

  test('ties are flagged (while open and when closed), and the words fit the group: R5/R4 in an alliance, the owner and leaders elsewhere', async () => {
    const { page, errors } = await pollApp(env, { gap: 300 });
    const gid = await makeAlliance(page);
    const pid = await startPoll(page, gid);
    await vote(page, 'bob', pid, [0]);
    await vote(page, 'dave', pid, [1]);
    await openConvo(page);
    await countsAre(page, pid, ['1 · 50%', '1 · 50%', '0 · 0%', '0 · 0%']);
    assert.deepEqual((await cardRows(page, pid)).map((r) => r.tie), [true, true, false, false]);
    assert.equal(await page.textContent(`${cardSel(pid)} .pl-tie-line`), "It's a tie — R5/R4 decide.");
    await backend(page, (p) => window.__fakeChat.as('alice').rpc('close_poll', { p_poll: p }), pid);
    await page.waitForSelector(`${cardSel(pid)}.is-closed`);
    assert.deepEqual((await cardRows(page, pid)).map((r) => [r.win, r.tie]), [[false, true], [false, true], [false, false], [false, false]], 'a tie has no winner');
    await page.click(action(pid, '📋 Copy for WoS'));
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), 'Which time for Bear? → tie: 12:00 UTC / 19:00 UTC');
    // two winners: the first clear, a tie for the second place
    const two = await startPoll(page, gid, { p_multi: false, p_winners: 2, p_question: 'Two traps' });
    await vote(page, 'bob', two, [0, 1]);
    await vote(page, 'dave', two, [0, 2]);
    await vote(page, 'carol', two, [0]);
    await backend(page, (p) => window.__fakeChat.as('alice').rpc('close_poll', { p_poll: p }), two);
    await page.waitForSelector(`${cardSel(two)}.is-closed`);
    assert.deepEqual((await cardRows(page, two)).map((r) => [r.win, r.tie]), [[true, false], [false, true], [false, true], [false, false]]);
    // an ordinary group
    const g2 = await makeGroup(page);
    const plain = await startPoll(page, g2);
    await vote(page, 'bob', plain, [0]);
    await vote(page, 'carol', plain, [2]);
    await page.click('.chat-back');
    await page.click('.chat-row:has-text("Friends")');
    await page.waitForSelector(`${cardSel(plain)} .pl-tie-line`);
    assert.equal(await page.textContent(`${cardSel(plain)} .pl-tie-line`), "It's a tie — the owner and leaders decide.");
    assert.deepEqual(errors, []);
  });

  test('names: only R5/R4 get them (the database decides); shown in <bdi>, as text, after "Show names"', async () => {
    const { page, errors } = await pollApp(env);
    const gid = await makeAlliance(page);
    const pid = await startPoll(page, gid);
    await vote(page, 'bob', pid, [0, 1]);
    await vote(page, 'dave', pid, [0]);
    await vote(page, 'carol', pid, [], true);
    // what the database sends to each
    const asCarol = await tryAs(page, 'carol', 'poll_results', { p_poll: pid });
    assert.deepEqual(asCarol.ok.map((r) => r.names), [['<b>Dave</b>', 'Bob W'], ['Bob W'], []], 'an R4 gets the names (sorted, as the database sorts them)');
    assert.deepEqual(asCarol.ok[0].cant_names, ['carol']);
    const asBob = await tryAs(page, 'bob', 'poll_results', { p_poll: pid });
    assert.ok(asBob.ok.every((r) => r.names === null && r.cant_names === null), 'a member gets none');
    await openConvo(page);
    await countsAre(page, pid, ['2 · 67%', '1 · 33%', '0 · 0%', '1 · 33%']);
    assert.equal(await page.locator(`${cardSel(pid)} .pl-names`).count(), 0, 'names stay folded away');
    await page.click(action(pid, '👥 Show names'));
    const names = await page.$$eval(`${cardSel(pid)} .pl-names`, (els) => els.map((e) => ({ text: e.textContent, bdi: [...e.querySelectorAll('bdi')].map((b) => b.textContent), html: e.innerHTML.includes('<b>D') })));
    assert.deepEqual(names.map((n) => n.text), ['<b>Dave</b>, Bob W', 'Bob W', 'Nobody', 'carol']);
    assert.deepEqual(names[0].bdi, ['<b>Dave</b>', 'Bob W']);
    assert.equal(names.some((n) => n.html), false, 'a name is text, never markup');
    await page.click(action(pid, '👥 Hide names'));
    assert.equal(await page.locator(`${cardSel(pid)} .pl-names`).count(), 0);
    assert.deepEqual(errors, []);
  });

  test('a member never sees names or leader buttons; members of a leaders-only chat can still vote; in an ordinary group a leader gets 📊', async () => {
    const { page, errors } = await pollApp(env, { as: 'bob' });
    const gid = await makeAlliance(page);
    await backend(page, (g) => window.__fakeChat.as('alice').rpc('set_who_can_write', { p_conversation: g, p_leaders_only: true }), gid);
    const pid = await startPoll(page, gid);
    await vote(page, 'dave', pid, [0]);
    await openConvo(page);
    await page.waitForSelector(`${cardSel(pid)} .pl-opt`);
    assert.equal(await page.isVisible('.cm-composer'), false, 'a leaders-only chat: no message box for a member');
    assert.deepEqual(await page.locator(`${cardSel(pid)} .pl-actions button`).allTextContents(), [], 'no Show names, no Close now');
    assert.equal(await page.locator('.cm-msg.has-card.is-announce').count(), 1, 'a poll there is an announcement, like everything leaders write');
    await page.click(optBtn(pid, 1));
    await page.click(action(pid, 'Vote'));
    await toastIs(page, 'Vote saved');
    await countsAre(page, pid, ['1 · 50%', '1 · 50%', '0 · 0%', '0 · 0%']);
    // an ordinary group: the owner and leaders start polls; a member is refused in those words
    const g2 = await makeGroup(page);
    assert.deepEqual(await tryAs(page, 'bob', 'create_poll', { p_conversation: g2, p_mode: 'time', p_question: 'x', p_options: [{ utc_min: 0 }, { utc_min: 5 }], p_multi: true, p_winners: 1, p_closes_at: null }),
      { err: 'Only the group\'s owner or leaders can start polls', code: '42501' });
    assert.equal(typeof (await tryAs(page, 'carol', 'create_poll', { p_conversation: g2, p_mode: 'time', p_question: 'x', p_options: [{ utc_min: 0 }, { utc_min: 5 }], p_multi: true, p_winners: 1, p_closes_at: null })).ok, 'number');
    assert.deepEqual(errors, []);
  });

  test('live updates: another vote redraws the card from one change signal; reads are at most one per gap per poll; a vote inside the minute waits for the tick', async () => {
    const { page, errors } = await pollApp(env, { gap: 1500 });
    const gid = await makeAlliance(page);
    const pid = await startPoll(page, gid);
    await openConvo(page);
    await countsAre(page, pid, ['0 · 0%', '0 · 0%', '0 · 0%', '0 · 0%']);
    await page.waitForTimeout(1700);                              // (past the first read's gap)
    const r0 = await reads(page);
    const seq0 = await backend(page, (p) => window.__fakeChat.messages.find((m) => m.card_id === p).seq, pid);
    await vote(page, 'bob', pid, [1]);
    assert.ok(await backend(page, (p) => window.__fakeChat.messages.find((m) => m.card_id === p).seq, pid) > seq0, 'the first vote renumbers the poll message');
    await countsAre(page, pid, ['0 · 0%', '1 · 100%', '0 · 0%', '0 · 0%']);
    assert.equal(await reads(page), r0 + 1, 'one read for that signal');
    // a second vote inside the minute: held back by the database (no renumber, no read)
    const seq1 = await backend(page, (p) => window.__fakeChat.messages.find((m) => m.card_id === p).seq, pid);
    await vote(page, 'dave', pid, [1]);
    const held = await pollRow(page, pid);
    assert.equal(held.signal_due, true);
    assert.equal(await backend(page, (p) => window.__fakeChat.messages.find((m) => m.card_id === p).seq, pid), seq1, 'not signalled yet');
    await page.waitForTimeout(1700);
    assert.equal(await reads(page), r0 + 1, 'so the card does not read again');
    // the tick sends it once the minute is over
    await backend(page, (p) => { const f = window.__fakeChat; f.polls.find((x) => x.id === p).signal_at -= 61000; f.pollTick(); }, pid);
    await countsAre(page, pid, ['0 · 0%', '2 · 100%', '0 · 0%', '0 · 0%']);
    assert.equal(await reads(page), r0 + 2);
    // two renumbers close together (reactions): one read at once, the next only after the gap
    await page.waitForTimeout(1700);
    const r1 = await reads(page);
    const mid = await backend(page, (p) => window.__fakeChat.messages.find((m) => m.card_id === p).id, pid);
    await backend(page, (m) => window.__fakeChat.as('bob').rpc('react', { p_message: m, p_emoji: '👍' }), mid);
    await page.waitForFunction((n) => window.__fakeChat.calls.filter((c) => c.name === 'poll_results').length === n, r1 + 1);
    await backend(page, (m) => window.__fakeChat.as('dave').rpc('react', { p_message: m, p_emoji: '🔥' }), mid);
    await page.waitForSelector(`.cm-msg.has-card .cm-react-chip:has-text("🔥")`);
    assert.equal(await reads(page), r1 + 1, 'the second change waits for the gap');
    await page.waitForFunction((n) => window.__fakeChat.calls.filter((c) => c.name === 'poll_results').length === n, r1 + 2, { timeout: 4000 });
    await page.waitForTimeout(1700);
    assert.equal(await reads(page), r1 + 2, 'and then reads once');
    assert.deepEqual(errors, []);
  });

  test('"Use this time" on an existing event: it keeps the event\'s day and repeat, changes only the UTC time; the card shows the event', async () => {
    const { page, errors } = await pollApp(env, { gap: 300 });
    const gid = await makeAlliance(page);
    const ev = await backend(page, (g) => window.__fakeChat.addEvent(g, { kind: 'bear1', title: 'Bear Trap 1', first_at: '2026-12-11T19:00:00.000Z', every_s: 172800 }), gid);
    await backend(page, (g) => window.__fakeChat.addEvent(g, { kind: 'joe', title: 'Crazy Joe', first_at: '2026-12-15T02:00:00.000Z', every_s: 1209600, extra_s: [172800], duration_s: 2400 }), gid);
    const pid = await startPoll(page, gid, { p_event: ev });
    await vote(page, 'bob', pid, [0]);
    await vote(page, 'dave', pid, [0, 2]);
    await openConvo(page);
    await page.waitForSelector(`${cardSel(pid)} .pl-event`);
    assert.equal(await page.textContent(`${cardSel(pid)} .pl-event`), '📅 For Bear Trap 1');
    assert.equal(await page.isVisible(action(pid, '📅 Use this time')), false, 'only on a closed vote');
    await backend(page, (p) => window.__fakeChat.as('alice').rpc('close_poll', { p_poll: p }), pid);
    await page.waitForSelector(action(pid, '📅 Use this time'));
    await page.click(action(pid, '📅 Use this time'));
    await page.waitForSelector('.chat-sheet-wrap.open .pl-use-event');
    assert.deepEqual(await page.locator('.chat-sheet [role=radiogroup][aria-label="Which time?"] button').allTextContents(), ['12:00 UTC (2)', '21:00 UTC (1)', '19:00 UTC (0)'], 'most votes first');
    assert.equal(await page.getAttribute('.chat-sheet button[role=radio]:text-is("12:00 UTC (2)")', 'aria-checked'), 'true', 'the winner is picked');
    assert.equal(await page.textContent('.pl-use-line'), '12:00 UTC · 13:00 your time');
    assert.deepEqual(await page.locator('.pl-use-event').allTextContents(), ['🐻Bear Trap 1 · now 19:00 UTC · this vote’s event', '🃏Crazy Joe · now 02:00 UTC']);
    assert.equal(await page.textContent('.chat-sheet button.wide'), '＋ New event at 12:00 UTC');
    await page.click('.pl-use-event:has-text("Bear Trap 1")');
    await page.waitForSelector('.chat-dialog');
    assert.equal(await page.textContent('.chat-dialog-msg'), 'Move “Bear Trap 1” to 12:00 UTC? Its day and repeat stay the same. Next: Fri 11 Dec · 12:00 UTC · 13:00 your time.');
    await page.click('.chat-dialog-buttons button:text-is("Move it")');
    await toastIs(page, 'Bear Trap 1 is now at 12:00 UTC');
    const e = await backend(page, (id) => ({ ...window.__fakeChat.chatEvents.find((x) => x.id === id) }), ev);
    assert.deepEqual([e.first_at, e.every_s, e.duration_s, e.extra_s], ['2026-12-11T12:00:00.000Z', 172800, 1800, []], 'same day and repeat, the new time');
    assert.equal((await backend(page, (g) => window.__fakeChat.log.filter((x) => x.conversation_id === g && x.action === 'event').map((x) => x.detail), gid)).at(-1), 'Changed: Bear Trap 1 · Fri 12:00 UTC');
    // the Joe event keeps its "again 2 days later" when another time is used for it
    const joe = await backend(page, () => window.__fakeChat.chatEvents.find((x) => x.kind === 'joe').id);
    assert.equal((await tryAs(page, 'carol', 'use_poll_time', { p_poll: pid, p_idx: 2, p_event: joe })).ok, joe);
    const j = await backend(page, (id) => ({ ...window.__fakeChat.chatEvents.find((x) => x.id === id) }), joe);
    assert.deepEqual([j.first_at, j.every_s, j.extra_s], ['2026-12-15T21:00:00.000Z', 1209600, [172800]]);
    assert.deepEqual(errors, []);
  });

  test('"Use this time" → new event: the editor opens with the voted time (and its day when the vote had one); after Save the vote remembers the event', async () => {
    const { page, errors } = await pollApp(env, { gap: 300 });
    const gid = await makeAlliance(page);
    const pid = await startPoll(page, gid, { p_options: [{ utc_min: 720 }, { utc_min: 1200, dow: 6 }] });
    await vote(page, 'bob', pid, [1]);
    await backend(page, (p) => window.__fakeChat.as('alice').rpc('close_poll', { p_poll: p }), pid);
    await openConvo(page);
    await page.click(action(pid, '📅 Use this time'));
    await page.waitForSelector('.chat-sheet-wrap.open .pl-use-events .chat-dim');
    assert.equal(await page.textContent('.pl-use-events'), 'No events yet — make a new one with this time.');
    assert.equal(await page.textContent('.pl-use-line'), 'Sat 20:00 UTC · 21:00 your time');
    await page.click('.chat-sheet button:text-is("＋ New event at 20:00 UTC")');
    await page.waitForSelector('.chat-panel[data-screen=event-edit]');
    assert.equal(await page.textContent('.ev-from-vote'), 'Time from the vote: Sat 20:00 UTC. Pick the day.');
    assert.equal(await page.inputValue('select[aria-label="Hour (UTC)"]'), '20');
    assert.equal(await page.inputValue('select[aria-label="Minute (UTC)"]'), '0');
    assert.equal(await page.getAttribute('.ev-edit button[role=radio]:text-is("Sat 12 Dec")', 'aria-checked'), 'true', 'the voted weekday is picked');
    await page.click('.ev-edit button:text-is("Save")');
    await toastIs(page, 'Saved');
    await page.waitForSelector('.chat-panel[data-screen=conversation]');
    const [e] = await backend(page, () => window.__fakeChat.chatEvents.map((x) => ({ ...x })));
    assert.deepEqual([e.title, e.first_at, e.every_s], ['Bear Trap 1', '2026-12-12T20:00:00.000Z', 172800]);
    await page.waitForFunction((p) => window.__fakeChat.polls.find((x) => x.id === p).event_id !== null, pid);
    assert.equal((await pollRow(page, pid)).event_id, e.id, 'the vote remembers the new event');
    await page.waitForSelector(`${cardSel(pid)} .pl-event`);
    // without a weekday the leader picks the day
    const p2 = await startPoll(page, gid, { p_options: [{ utc_min: 720 }, { utc_min: 1140 }], p_question: 'Again' });
    await vote(page, 'bob', p2, [1]);
    await backend(page, (p) => window.__fakeChat.as('alice').rpc('close_poll', { p_poll: p }), p2);
    await page.click(action(p2, '📅 Use this time'));
    await page.waitForSelector('.chat-sheet-wrap.open .pl-use-event');
    await page.click('.chat-sheet button:text-is("＋ New event at 19:00 UTC")');
    await page.waitForSelector('.chat-panel[data-screen=event-edit]');
    assert.equal(await page.textContent('.ev-savehint'), 'Pick the day');
    await page.click('.ev-edit button[role=radio]:text-is("Fri 11 Dec")');
    await page.click('.ev-edit button:text-is("Save")');
    await toastIs(page, 'Saved');
    await page.waitForFunction((p) => window.__fakeChat.polls.find((x) => x.id === p).event_id !== null, p2);
    assert.deepEqual(errors, []);
  });

  test('a database without polls: no 📊, a poll-looking message is plain text; poll_results gone → plain text and 📊 hides; create_poll gone → a calm word', async () => {
    const old = await pollApp(env, { seed: { noPolls: true } });
    const gid = await makeAlliance(old.page);
    await backend(old.page, (g) => window.__fakeChat.as('carol').rpc('send_message', { p_conversation: g, p_body: '📊 Which time?' }), gid);
    await openConvo(old.page);
    await old.page.waitForSelector('.cm-text:text-is("📊 Which time?")');
    assert.equal(await old.page.isVisible('.cm-poll-btn'), false, 'the messages say this database has no cards: no 📊');
    assert.equal(await old.page.locator('.pl-card').count(), 0);
    assert.equal(await backend(old.page, () => window.__fakeChat.calls.filter((c) => c.name === 'poll_results').length), 0);
    assert.deepEqual(old.errors, []);

    // poll_results missing although the message has a card
    const { page, errors } = await pollApp(env);
    const g2 = await makeAlliance(page);
    await startPoll(page, g2);
    await backend(page, () => window.__fakeChat.failNext.set('poll_results', { message: 'Could not find the function public.poll_results', code: 'PGRST202' }));
    await openConvo(page);
    await page.waitForSelector('.cm-msg .cm-text:text-is("📊 Which time for Bear?")');
    assert.equal(await page.locator('.pl-card').count(), 0, 'shown as its plain text');
    await page.waitForFunction(() => document.querySelector('.cm-poll-btn')?.hidden === true);
    assert.deepEqual(errors, []);

    // a brand-new group on a database without polls: 📊 shows (nothing says otherwise) until create_poll says so
    const fresh = await pollApp(env, { seed: { noPolls: true } });
    await makeAlliance(fresh.page);
    await openConvo(fresh.page);
    await fresh.page.waitForSelector('.cm-empty');
    await fresh.page.click('.cm-poll-btn');
    await fresh.page.click('.pl-edit .chat-choice[data-hour]:text-is("12:00")');
    await fresh.page.click('.pl-edit .chat-choice[data-hour]:text-is("19:00")');
    await fresh.page.click('.pl-edit button:text-is("Start the poll")');
    await toastIs(fresh.page, 'Polls are not ready yet — try again later');
    await fresh.page.waitForSelector('.chat-panel[data-screen=conversation]');
    assert.equal(await fresh.page.isVisible('.cm-poll-btn'), false);
    assert.deepEqual(fresh.errors, []);
  });

  test('no sideways scrolling on a 320px phone: the card (with names and a long answer), the editor and Use this time', async () => {
    const { page, errors } = await pollApp(env, { width: 320, height: 640, gap: 300 });
    const gid = await makeAlliance(page);
    const pid = await startPoll(page, gid, { p_options: [{ utc_min: 1410 }, { utc_min: 1140, dow: 4 }, { utc_min: 1260 }], p_question: 'W'.repeat(140) });
    const txt = await startPoll(page, gid, { p_mode: 'text', p_options: [{ label: 'A'.repeat(60) }, { label: 'Short' }], p_question: 'Long answers?' });
    await vote(page, 'bob', pid, [0, 1]);
    await vote(page, 'dave', txt, [0]);
    await openConvo(page);
    await page.waitForSelector(`${cardSel(pid)} .pl-opt`);
    assert.deepEqual((await cardRows(page, pid)).map((r) => r.label).slice(0, 3),
      ['21:00 UTC · 22:00 your time', '23:30 UTC · 00:30 your time (next day)', 'Thu 19:00 UTC · 20:00 your time'], 'a different day of yours is said');
    await page.click(action(pid, '👥 Show names'));
    assert.deepEqual(await noSideways(page), { body: 0, doc: 0 }, 'chat with cards');
    await backend(page, (p) => window.__fakeChat.as('alice').rpc('close_poll', { p_poll: p }), pid);
    await page.waitForSelector(action(pid, '📅 Use this time'));
    assert.deepEqual(await noSideways(page), { body: 0, doc: 0 }, 'a closed card');
    await page.click(action(pid, '📅 Use this time'));
    await page.waitForSelector('.chat-sheet-wrap.open .pl-use-events .chat-dim');
    assert.equal(await page.evaluate(() => { const s = document.querySelector('.chat-sheet'); return s.scrollWidth - s.clientWidth; }), 0, 'Use this time');
    await page.keyboard.press('Escape');
    await page.click('.cm-poll-btn');
    await page.click('.pl-edit button:text-is("⚔️ Canyon Clash times")');
    await page.selectOption('select[aria-label="Day of time 1"]', '3');
    assert.deepEqual(await noSideways(page), { body: 0, doc: 0 }, 'the editor with five times');
    assert.deepEqual(errors, []);
  });

  test('deleting a poll message asks in poll words; the card goes ("Message deleted") and so does the poll', async () => {
    const { page, errors } = await pollApp(env);
    const gid = await makeAlliance(page);
    const pid = await startPoll(page, gid);
    await vote(page, 'bob', pid, [0]);
    await openConvo(page);
    await page.waitForSelector(`${cardSel(pid)} .pl-opt`);
    await page.click(`${cardSel(pid)} .pl-q`);
    await page.waitForSelector('.chat-sheet-wrap.open');
    await page.click('.chat-sheet-item:has(span:text-is("Delete for everyone"))');
    await page.waitForSelector('.chat-dialog');
    assert.equal(await page.textContent('.chat-dialog-msg'), 'Delete this poll for everyone? Its votes go too.');
    await page.click('.chat-dialog-buttons button:text-is("Delete")');
    await page.waitForSelector('.cm-msg .cm-deleted:text-is("Message deleted")');
    assert.equal(await page.locator('.pl-card').count(), 0);
    assert.equal(await pollRow(page, pid), null);
    assert.deepEqual(errors, []);
  });

  test('the fake database refuses like the real one: every wording and its code', async () => {
    const { page, errors } = await pollApp(env);
    const gid = await makeAlliance(page);
    const g2 = await makeGroup(page);
    const dm = await backend(page, () => window.__fakeChat.as('alice').rpc('start_dm', { p_user: window.__fakeChat.idOf('bob') }));
    const base = { p_conversation: gid, p_mode: 'time', p_question: 'Q', p_options: [{ utc_min: 720 }, { utc_min: 1140 }], p_multi: true, p_winners: 1, p_closes_at: null };
    const cp = (who, x) => tryAs(page, who, 'create_poll', { ...base, ...x });
    const refused = async (got, err, code, label) => assert.deepEqual(await got, { err, code }, label);
    await refused(cp('bob', {}), 'Only R5/R4 can start polls', '42501', 'a member of an alliance');
    await refused(cp('bob', { p_conversation: g2 }), 'Only the group\'s owner or leaders can start polls', '42501', 'a member of an ordinary group');
    await refused(cp('alice', { p_conversation: dm }), 'Polls are only for groups', '22023', 'a one-to-one chat');
    await refused(cp('alice', { p_mode: 'vote' }), 'Pick the kind of poll', '22023');
    await refused(cp('alice', { p_question: '   ' }), 'Write the question', '22023');
    await refused(cp('alice', { p_question: 'q'.repeat(141) }), 'Questions can be up to 140 characters', '22001');
    await refused(cp('alice', { p_options: [{ utc_min: 720 }] }), 'Add 2 to 10 choices', '22023');
    await refused(cp('alice', { p_options: Array.from({ length: 11 }, (_, i) => ({ utc_min: i * 5 })) }), 'Add 2 to 10 choices', '22023');
    await refused(cp('alice', { p_options: [{ utc_min: 720 }, { utc_min: 1440 }] }), 'Pick a time for every choice', '22023');
    await refused(cp('alice', { p_options: [{ utc_min: 720 }, { utc_min: 1140, dow: 7 }] }), 'Pick a time for every choice', '22023');
    await refused(cp('alice', { p_options: [{ utc_min: 720 }, { utc_min: 1141 }] }), 'Times go in 5-minute steps', '22023');
    await refused(cp('alice', { p_options: [{ utc_min: 720 }, { utc_min: 720, dow: null }] }), 'Each time can only be in the poll once', '22023');
    await refused(cp('alice', { p_mode: 'text', p_options: [{ label: 'a' }, { label: ' ' }] }), 'Fill in every answer', '22023');
    await refused(cp('alice', { p_mode: 'text', p_options: [{ label: 'a' }, { label: 'b'.repeat(61) }] }), 'Answers can be up to 60 characters', '22001');
    await refused(cp('alice', { p_mode: 'text', p_options: [{ label: 'Yes' }, { label: 'yes' }] }), 'Each answer can only be in the poll once', '22023');
    await refused(cp('alice', { p_winners: 3 }), 'Pick how people vote', '22023');
    await refused(cp('alice', { p_multi: false, p_winners: 2 }), 'Add at least 3 choices to pick the 2 best', '22023');
    await refused(cp('alice', { p_closes_at: new Date(NOW.getTime() + 30000).toISOString() }), 'Pick when the poll closes', '22023');
    await refused(cp('alice', { p_closes_at: new Date(NOW.getTime() + 15 * DAY).toISOString() }), 'Pick when the poll closes', '22023');
    await refused(cp('alice', { p_mode: 'text', p_options: [{ label: 'a' }, { label: 'b' }], p_event: 1 }), 'Only a time vote can be for an event', '22023');
    await refused(cp('alice', { p_event: 999 }), 'That event is gone', '22023');
    const pid = await startPoll(page, gid);
    const txt = await startPoll(page, gid, { p_mode: 'text', p_options: [{ label: 'a' }, { label: 'b' }], p_multi: false });
    await refused(tryAs(page, 'bob', 'vote_poll', { p_poll: 999, p_picks: [0], p_cant: false }), 'That poll is gone', '22023');
    await refused(tryAs(page, 'bob', 'vote_poll', { p_poll: pid, p_picks: [3], p_cant: false }), 'Pick one of the poll\'s answers', '22023');
    await refused(tryAs(page, 'bob', 'vote_poll', { p_poll: pid, p_picks: [0], p_cant: true }), 'Pick times or “I can\'t make any” — not both', '22023');
    await refused(tryAs(page, 'bob', 'vote_poll', { p_poll: txt, p_picks: [], p_cant: true }), 'That is only for time votes', '22023');
    await refused(tryAs(page, 'bob', 'vote_poll', { p_poll: txt, p_picks: [0, 1], p_cant: false }), 'Pick just one', '22023');
    await refused(tryAs(page, 'bob', 'close_poll', { p_poll: pid }), 'Only R5/R4 can close polls', '42501');
    await refused(tryAs(page, 'bob', 'use_poll_time', { p_poll: pid, p_idx: 0 }), 'Only R5/R4 can set events', '42501');
    await refused(tryAs(page, 'alice', 'use_poll_time', { p_poll: pid, p_idx: 0 }), 'Close the poll first', '22023');
    await refused(tryAs(page, 'alice', 'use_poll_time', { p_poll: txt, p_idx: 0 }), 'Only a time vote can set an event\'s time', '22023');
    await tryAs(page, 'alice', 'close_poll', { p_poll: pid });
    await refused(tryAs(page, 'bob', 'vote_poll', { p_poll: pid, p_picks: [0], p_cant: false }), 'This poll is closed', '22023');
    await refused(tryAs(page, 'alice', 'use_poll_time', { p_poll: pid, p_idx: 5 }), 'Pick one of the poll\'s answers', '22023');
    await refused(tryAs(page, 'alice', 'use_poll_time', { p_poll: pid, p_idx: 0 }), 'Pick the event to change', '22023');
    await refused(tryAs(page, 'alice', 'use_poll_time', { p_poll: pid, p_idx: 0, p_event: 999 }), 'That event is gone', '22023');
    const over = await backend(page, (g) => window.__fakeChat.addEvent(g, { title: 'Over', first_at: '2026-12-10T10:00:00.000Z' }), gid);
    await refused(tryAs(page, 'alice', 'use_poll_time', { p_poll: pid, p_idx: 0, p_event: over }), 'That event is over — make a new one instead', '22023');
    // limits: 10 open polls per group; 10 polls a day per person; 60 vote changes an hour
    for (let i = 0; i < 8; i++) await startPoll(page, g2, { p_question: `G${i}` }, 'carol');
    const open = await startPoll(page, gid, { p_question: 'C9' }, 'carol');
    await startPoll(page, gid, { p_question: 'C10' }, 'carol');
    await startPoll(page, g2, { p_question: 'G8' }, 'alice');
    await startPoll(page, g2, { p_question: 'G9' }, 'alice');
    await refused(cp('alice', { p_conversation: g2 }), 'Up to 10 open polls per group — close one first', '54000');
    await refused(cp('carol', { p_conversation: gid }), 'Up to 10 polls a day — try again tomorrow', '54000');
    await backend(page, () => { const f = window.__fakeChat; f.pollHits.vote[f.idOf('dave')] = Array.from({ length: 60 }, () => Date.now()); });
    await refused(tryAs(page, 'dave', 'vote_poll', { p_poll: open, p_picks: [0], p_cant: false }), 'Up to 60 votes an hour — try again later', '54000');
    // leaving drops the votes; deleting the message deletes the poll
    await vote(page, 'bob', open, [0]);
    await backend(page, (g) => window.__fakeChat.as('bob').rpc('leave_conversation', { p_conversation: g }), gid);
    assert.deepEqual((await pollRow(page, open)).votes, [], 'leaving drops my votes');
    const mid = await backend(page, (p) => window.__fakeChat.polls.find((x) => x.id === p).message_id, open);
    await backend(page, (m) => window.__fakeChat.as('carol').rpc('delete_message', { p_message: m }), mid);
    assert.equal(await pollRow(page, open), null, 'deleting its message deletes the poll');
    assert.equal(await backend(page, (m) => { const x = window.__fakeChat.messages.find((y) => y.id === m); return [x.card_kind, x.card_id, x.body]; }, mid).then(JSON.stringify), '[null,null,null]');
    await refused(tryAs(page, 'alice', 'poll_results', { p_poll: open }), 'That poll is gone', '22023');
    assert.deepEqual(errors, []);
  });

  /* ---------------- review fixes ---------------- */
  const readsAre = (page, n, timeout = 6000) => page.waitForFunction((x) => window.__fakeChat.calls.filter((c) => c.name === 'poll_results').length === x, n, { timeout });
  const countsSoon = (page, pid, counts, timeout = 6000) => page.waitForFunction(({ s, c }) => {
    const got = [...document.querySelectorAll(`${s} .pl-count`)].map((e) => e.textContent);
    return JSON.stringify(got) === JSON.stringify(c);
  }, { s: cardSel(pid), c: counts }, { timeout });
  const msgOf = (page, pid) => backend(page, (p) => window.__fakeChat.polls.find((x) => x.id === p).message_id, pid);
  const sheetHasDelete = async (page, pid) => {
    await page.click(`${cardSel(pid)} .pl-q`);
    await page.waitForSelector('.chat-sheet-wrap.open');
    const n = await page.locator('.chat-sheet-wrap.open .chat-sheet-item:has(span:text-is("Delete for everyone"))').count();
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => !document.querySelector('.chat-sheet-wrap.open'));
    return n === 1;
  };

  test('an R4 who loses the rank: the names this phone held go (read again once), no "Delete for everyone" on their own poll, and the database refuses it politely; the R5 can still delete it', async () => {
    const { page, errors } = await pollApp(env, { as: 'carol' });
    const gid = await makeAlliance(page);
    const pid = await startPoll(page, gid, {}, 'carol');
    await vote(page, 'bob', pid, [0]);
    await openConvo(page);
    await countsAre(page, pid, ['1 · 100%', '0 · 0%', '0 · 0%', '0 · 0%']);
    await page.click(action(pid, '👥 Show names'));
    assert.equal(await page.textContent(`${cardSel(pid)} .pl-names`), 'Bob W');
    assert.equal(await sheetHasDelete(page, pid), true, 'an R4 may delete their own poll');
    const r0 = await reads(page);
    await backend(page, (g) => { const f = window.__fakeChat; f.as('alice').rpc('set_group_role', { p_conversation: g, p_user: f.idOf('carol'), p_role: 'member' }); }, gid);
    await page.waitForFunction(() => document.querySelector('.cm-poll-btn')?.hidden === true);
    await page.waitForFunction((s) => document.querySelector(`${s} .pl-opt`) && !document.querySelector(`${s} .pl-names`), cardSel(pid));
    assert.equal(await page.locator(`${cardSel(pid)} .pl-actions button:has-text("names")`).count(), 0, 'no Show / Hide names any more');
    await readsAre(page, r0 + 1);
    await page.waitForTimeout(300);
    assert.equal(await reads(page), r0 + 1, 'the card read again once');
    assert.equal(await sheetHasDelete(page, pid), false, 'no "Delete for everyone" on their own poll');
    const mid = await msgOf(page, pid);
    assert.deepEqual(await tryAs(page, 'carol', 'delete_message', { p_message: mid }), { err: 'Only R5/R4 can delete polls', code: '42501' });
    assert.notEqual(await pollRow(page, pid), null, 'the poll and its votes stay');
    const plain = await backend(page, (g) => window.__fakeChat.as('carol').rpc('send_message', { p_conversation: g, p_body: 'just text' }), gid);
    assert.equal((await tryAs(page, 'carol', 'delete_message', { p_message: plain })).err, undefined, 'their own plain message: as before');
    assert.equal((await tryAs(page, 'alice', 'delete_message', { p_message: mid })).err, undefined);
    assert.equal(await pollRow(page, pid), null, 'the R5 deletes it (a lower rank\'s message, as before)');
    await page.waitForSelector('.cm-msg .cm-deleted:text-is("Message deleted")');
    assert.deepEqual(errors, []);
  });

  test('my own vote shows at once even when a live-signal read was already on its way (read again right after it, not a minute later)', async () => {
    const { page, errors } = await pollApp(env, { as: 'bob', gap: 1000 });
    const gid = await makeAlliance(page);
    const pid = await startPoll(page, gid);
    await openConvo(page);
    await countsAre(page, pid, ['0 · 0%', '0 · 0%', '0 · 0%', '0 · 0%']);
    await page.waitForTimeout(1200);                              // (past the first read's gap)
    await page.evaluate(() => { window.__frostlineChatTimeouts.pollGap = 60000; window.__fakeChat.delay.poll_results = 1200; });
    const r0 = await reads(page);
    await vote(page, 'dave', pid, [1]);                           // a live signal: the card starts a (slow) read
    await readsAre(page, r0 + 1);
    await page.click(optBtn(pid, 0));
    await page.click(action(pid, 'Vote'));
    await toastIs(page, 'Vote saved');
    // the read already on its way answers without my vote; the card reads again right after it
    await countsSoon(page, pid, ['1 · 50%', '1 · 50%', '0 · 0%', '0 · 0%']);
    assert.equal(await reads(page), r0 + 2);
    assert.deepEqual((await cardRows(page, pid)).map((r) => r.on), [true, false, false, false], 'my vote is ticked');
    assert.deepEqual(errors, []);
  });

  test('the deadline passing reads the final counts once (votes held back in the last minute show; Copy for WoS uses them); votes after it are refused before any tick', async () => {
    const { page, errors } = await pollApp(env);                 // (a minute between reads, as in the app)
    const gid = await makeAlliance(page);
    const pid = await startPoll(page, gid, { p_closes_at: new Date(NOW.getTime() + 3600000).toISOString(), p_question: 'Soon' });
    await openConvo(page);
    await countsAre(page, pid, ['0 · 0%', '0 · 0%', '0 · 0%', '0 · 0%']);
    const r0 = await reads(page);
    await vote(page, 'dave', pid, [1]);                           // renumbers the card: inside this phone's minute
    await vote(page, 'bob', pid, [0, 1]);                         // inside the database's minute: no renumber
    await page.waitForTimeout(500);
    assert.equal(await reads(page), r0, 'nothing read inside the minute');
    await page.clock.setFixedTime(new Date(NOW.getTime() + 3600000 + 5000));
    await backend(page, (g) => window.__fakeChat.as('carol').rpc('send_message', { p_conversation: g, p_body: 'time is up' }), gid);
    await page.waitForSelector(`${cardSel(pid)}.is-closed`);
    await countsSoon(page, pid, ['1 · 50%', '2 · 100%', '0 · 0%', '0 · 0%']);
    await page.waitForTimeout(300);
    assert.equal(await reads(page), r0 + 1, 'one read for the deadline');
    assert.deepEqual((await cardRows(page, pid)).map((r) => r.win), [false, true, false, false]);
    await page.click(action(pid, '📋 Copy for WoS'));
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), 'Soon → 19:00 UTC');
    assert.deepEqual(await tryAs(page, 'bob', 'vote_poll', { p_poll: pid, p_picks: [2], p_cant: false }), { err: 'This poll is closed', code: '22023' });
    assert.equal((await pollRow(page, pid)).closed_at, null, '(no tick has run)');
    assert.deepEqual(errors, []);
  });

  test('opening a chat full of poll cards reads at most 3 at once, each once; opening it again reads nothing; a closed card reads again only when its message changes', async () => {
    const { page, errors } = await pollApp(env, { gap: 500 });
    const gid = await makeAlliance(page);
    const ids = [];
    for (let i = 0; i < 8; i++) ids.push(await startPoll(page, gid, { p_question: `Q${i}` }));
    for (const p of ids.slice(0, 3)) await backend(page, (x) => window.__fakeChat.as('alice').rpc('close_poll', { p_poll: x }), p);
    await page.evaluate(() => { window.__fakeChat.delay.poll_results = 700; });
    await openConvo(page);
    // the chat draws itself again while the first reads are on their way (a message comes in): the
    // cards ask again, but with nothing newer than what those reads bring back
    await backend(page, (g) => window.__fakeChat.as('carol').rpc('send_message', { p_conversation: g, p_body: 'hello' }), gid);
    await page.waitForSelector('.cm-text:text-is("hello")');
    assert.ok(await backend(page, () => window.__fakeChat.out.poll_results) > 0, '(still reading)');
    await readsAre(page, 8, 10000);
    await page.waitForFunction(() => window.__fakeChat.out.poll_results === 0);
    for (const p of ids) await page.waitForSelector(`${cardSel(p)} .pl-opt`);
    assert.equal(await backend(page, () => window.__fakeChat.outPeak.poll_results), 3, 'at most 3 reads on their way at once');
    await page.waitForTimeout(900);                               // (past the gap)
    assert.equal(await reads(page), 8, 'one read per card (nothing read again after the gap: no news)');
    await page.click('.chat-back');
    await page.click('.chat-row:has-text("[iCe] Wolves")');
    await page.waitForSelector('.chat-panel[data-screen=conversation]');
    for (const p of ids) await page.waitForSelector(`${cardSel(p)} .pl-opt`);
    await page.waitForTimeout(600);
    assert.equal(await reads(page), 8, 'opening the chat again: every card is up to date, nothing is read');
    const mid = await msgOf(page, ids[0]);
    await backend(page, (m) => window.__fakeChat.as('bob').rpc('react', { p_message: m, p_emoji: '👍' }), mid);
    await readsAre(page, 9);
    await page.waitForTimeout(600);
    assert.equal(await reads(page), 9, 'a closed card whose message changed reads again, once');
    assert.deepEqual(errors, []);
  });

  test('the editor cleans like the database: an answer with an invisible mark or a no-break space is the same answer; only invisible marks is empty', async () => {
    const { page, errors } = await pollApp(env);
    await makeAlliance(page);
    await openConvo(page);
    await page.click('.cm-poll-btn');
    await page.click(radio('.pl-edit', '❓ Quick question'));
    const q = '.pl-edit input[placeholder="Your question"]';
    await page.fill(q, String.fromCodePoint(0x180b, 0xe0100, 0xfffc, 0x2065, 0x1d17a, 0xa0));
    assert.equal(await page.textContent('.pl-savehint'), 'Write the question');
    await page.fill(q, 'Who comes?');
    await page.fill('input[aria-label="Answer 1"]', 'Yes');
    for (const c of [0x85, 0x180b, 0x180d, 0x2065, 0xfff9, 0xfffc, 0x1d173, 0x1d17a, 0xe0100, 0xe01ef]) {
      await page.fill('input[aria-label="Answer 2"]', `Ye${String.fromCodePoint(c)}s`);
      assert.equal(await page.textContent('.pl-savehint'), 'Each answer can only be in the poll once', `U+${c.toString(16).toUpperCase()}`);
    }
    await page.fill('input[aria-label="Answer 1"]', 'Not me');
    await page.fill('input[aria-label="Answer 2"]', `Not${String.fromCodePoint(0xa0)}me`);
    assert.equal(await page.textContent('.pl-savehint'), 'Each answer can only be in the poll once', 'a no-break space is a space');
    await page.fill('input[aria-label="Answer 2"]', String.fromCodePoint(0xfffc, 0xe01ef));
    assert.equal(await page.textContent('.pl-savehint'), 'Fill in every answer');
    await page.fill('input[aria-label="Answer 2"]', `Maybe${String.fromCodePoint(0xe0100)}`);
    assert.equal(await page.textContent('.pl-savehint'), '');
    await page.click('.pl-edit button:text-is("Start the poll")');
    await toastIs(page, 'Poll started');
    const [p] = await backend(page, () => JSON.parse(JSON.stringify(window.__fakeChat.polls)));
    assert.deepEqual([p.question, p.options.map((o) => o.label)], ['Who comes?', ['Not me', 'Maybe']]);
    assert.deepEqual(errors, []);
  });

  test('"Use this time" with an event already at that time while the vote is for another event: says so, changes nothing (no silent relink)', async () => {
    const { page, errors } = await pollApp(env, { gap: 300 });
    const gid = await makeAlliance(page);
    const ev = await backend(page, (g) => window.__fakeChat.addEvent(g, { kind: 'bear1', title: 'Bear Trap 1', first_at: '2026-12-11T19:00:00.000Z', every_s: 172800 }), gid);
    const ev2 = await backend(page, (g) => window.__fakeChat.addEvent(g, { kind: 'bear2', title: 'Bear Trap 2', first_at: '2026-12-11T12:00:00.000Z', every_s: 172800 }), gid);
    const pid = await startPoll(page, gid, { p_event: ev });
    await vote(page, 'bob', pid, [0]);
    await backend(page, (p) => window.__fakeChat.as('alice').rpc('close_poll', { p_poll: p }), pid);
    const logged = () => backend(page, (g) => window.__fakeChat.log.filter((x) => x.conversation_id === g && x.action === 'event').length, gid);
    const log0 = await logged();
    await openConvo(page);
    await page.click(action(pid, '📅 Use this time'));
    await page.waitForSelector('.chat-sheet-wrap.open .pl-use-event');
    await page.click('.pl-use-event:has-text("Bear Trap 2")');
    await toastIs(page, 'Bear Trap 2 is already at 12:00 UTC');
    assert.equal(await backend(page, () => window.__fakeChat.calls.filter((c) => c.name === 'use_poll_time').length), 0, 'nothing to send');
    // the database (and the fake) say the same: the vote keeps its own event, nothing is logged
    assert.equal((await tryAs(page, 'alice', 'use_poll_time', { p_poll: pid, p_idx: 0, p_event: ev2 })).ok, ev2);
    assert.equal((await pollRow(page, pid)).event_id, ev);
    assert.equal(await logged(), log0);
    const other = await startPoll(page, gid, { p_question: 'No event' });
    await backend(page, (p) => window.__fakeChat.as('alice').rpc('close_poll', { p_poll: p }), other);
    assert.equal((await tryAs(page, 'alice', 'use_poll_time', { p_poll: other, p_idx: 0, p_event: ev2 })).ok, ev2);
    assert.equal((await pollRow(page, other)).event_id, ev2, 'a vote for no event takes it on');
    assert.equal(await logged(), log0);
    assert.deepEqual(errors, []);
  });

  test('someone leaving: open cards are renumbered by the next tick ("X of Y voted"), closed ones are not', async () => {
    const { page, errors } = await pollApp(env, { gap: 300 });
    const gid = await makeAlliance(page);
    const pid = await startPoll(page, gid);
    const shut = await startPoll(page, gid, { p_question: 'Shut' });
    await vote(page, 'bob', pid, [0]);
    await vote(page, 'bob', shut, [1]);
    await backend(page, (p) => window.__fakeChat.as('alice').rpc('close_poll', { p_poll: p }), shut);
    await openConvo(page);
    await countsAre(page, pid, ['1 · 100%', '0 · 0%', '0 · 0%', '0 · 0%']);
    assert.equal(await foot(page, pid), '1 of 4 voted · Closes in 2d 0h 0m');
    const seqOf = (p) => backend(page, (x) => { const f = window.__fakeChat; return f.messages.find((m) => m.id === f.polls.find((y) => y.id === x).message_id).seq; }, p);
    const [s0, t0] = [await seqOf(pid), await seqOf(shut)];
    await backend(page, (g) => window.__fakeChat.as('bob').rpc('leave_conversation', { p_conversation: g }), gid);
    assert.deepEqual([(await pollRow(page, pid)).signal_due, (await pollRow(page, shut)).signal_due], [true, false], 'the open card is marked, the closed one not');
    assert.equal(await seqOf(pid), s0, 'not renumbered by the leaving itself');
    await backend(page, () => { const f = window.__fakeChat; for (const p of f.polls) if (p.signal_at !== null) p.signal_at -= 61000; f.pollTick(); });
    assert.ok(await seqOf(pid) > s0, 'the tick renumbers it');
    assert.equal(await seqOf(shut), t0);
    await page.waitForFunction((s) => document.querySelector(`${s} .pl-foot`)?.textContent === '0 of 3 voted · Closes in 2d 0h 0m', cardSel(pid));
    assert.deepEqual(errors, []);
  });

  test('the fake refuses like the database for the review fixes: picks, a poll you cannot see, "tick all" with 2 winners, deleting a poll after losing the rank or leaving, days Monday first', async () => {
    const { page, errors } = await pollApp(env);
    const gid = await makeAlliance(page);
    const g2 = await makeGroup(page);
    const pair = await backend(page, () => { const f = window.__fakeChat; return f.as('alice').rpc('create_group', { p_name: 'Pair', p_members: [f.idOf('bob')] }); });
    const refused = async (got, err, code, label) => assert.deepEqual(await got, { err, code }, label);
    const pid = await startPoll(page, gid);
    // picks: at most 10, a plain list — checked before the poll is looked up
    const eleven = Array.from({ length: 11 }, () => 0);
    await refused(tryAs(page, 'bob', 'vote_poll', { p_poll: pid, p_picks: eleven, p_cant: false }), 'Pick one of the poll\'s answers', '22023', 'eleven picks');
    await refused(tryAs(page, 'bob', 'vote_poll', { p_poll: pid, p_picks: [[0, 1]], p_cant: false }), 'Pick one of the poll\'s answers', '22023', 'a list of lists');
    await refused(tryAs(page, 'bob', 'vote_poll', { p_poll: 999, p_picks: eleven, p_cant: false }), 'Pick one of the poll\'s answers', '22023', 'before the lookup');
    // a poll in a group you are not in: the same answer as one that does not exist
    const hidden = await startPoll(page, pair, { p_question: 'Just us' });
    for (const [n, a] of [['vote_poll', { p_picks: [0], p_cant: false }], ['poll_results', {}], ['close_poll', {}], ['use_poll_time', { p_idx: 0 }]]) {
      await refused(tryAs(page, 'carol', n, { p_poll: hidden, ...a }), 'That poll is gone', '22023', `${n}: not in that group`);
      await refused(tryAs(page, 'carol', n, { p_poll: 999, ...a }), 'That poll is gone', '22023', `${n}: no such poll`);
    }
    // the fake cleans answers with the database's list (and a no-break space is a space)
    const text2 = (a, b) => tryAs(page, 'alice', 'create_poll', { p_conversation: gid, p_mode: 'text', p_question: 'Q', p_options: [{ label: a }, { label: b }], p_multi: false, p_winners: 1, p_closes_at: null });
    for (const c of [0x85, 0x180b, 0x2065, 0xfff9, 0xfffc, 0x1d173, 0xe0100, 0xe01ef]) {
      await refused(text2('Yes', `Ye${String.fromCodePoint(c)}s`), 'Each answer can only be in the poll once', '22023', `U+${c.toString(16).toUpperCase()}`);
    }
    await refused(text2('Not me', `Not${String.fromCodePoint(0xa0)}me`), 'Each answer can only be in the poll once', '22023', 'a no-break space');
    // "tick every time" has no second winner
    await refused(tryAs(page, 'alice', 'create_poll', { p_conversation: gid, p_mode: 'time', p_question: 'Q', p_options: [{ utc_min: 720 }, { utc_min: 1140 }, { utc_min: 1260 }], p_multi: true, p_winners: 2, p_closes_at: null }),
      'Pick how people vote', '22023');
    // deleting your own poll: only while you could start one (ordinary group words)
    const lp = await startPoll(page, g2, { p_question: 'Leader poll' }, 'carol');
    const lmid = await msgOf(page, lp);
    await backend(page, (g) => { const f = window.__fakeChat; f.as('alice').rpc('set_group_role', { p_conversation: g, p_user: f.idOf('carol'), p_role: 'member' }); }, g2);
    await refused(tryAs(page, 'carol', 'delete_message', { p_message: lmid }), 'Only the group\'s owner or leaders can delete polls', '42501', 'a leader who lost the rank');
    await backend(page, (g) => { const f = window.__fakeChat; f.as('alice').rpc('remove_group_member', { p_conversation: g, p_user: f.idOf('carol') }); }, g2);
    await refused(tryAs(page, 'carol', 'delete_message', { p_message: lmid }), 'Only the group\'s owner or leaders can delete polls', '42501', 'someone removed');
    assert.notEqual(await pollRow(page, lp), null);
    // days: any day first, then Monday to Sunday
    const days = await startPoll(page, gid, { p_question: 'Days', p_options: [{ utc_min: 720, dow: 0 }, { utc_min: 600, dow: 6 }, { utc_min: 720, dow: 1 }, { utc_min: 1140 }] });
    assert.deepEqual((await pollRow(page, days)).options.map((o) => [o.utc_min, o.dow]), [[1140, null], [720, 1], [600, 6], [720, 0]]);
    await openConvo(page);
    await page.waitForSelector(`${cardSel(days)} .pl-opt`);
    assert.deepEqual((await cardRows(page, days)).map((r) => r.label.split(' · ')[0]), ['19:00 UTC', 'Mon 12:00 UTC', 'Sat 10:00 UTC', 'Sun 12:00 UTC', "I can't make any"]);
    assert.deepEqual(errors, []);
  });
});
