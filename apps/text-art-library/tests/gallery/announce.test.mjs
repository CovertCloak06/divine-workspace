// Frostline chat, Wave 2 step 3 — announcements: "📣 Announce" in the message menu (R5/R4),
// the 📣 card with "📋 Copy for WoS", the one top bar (the newest announcement you haven't
// seen, else the latest pin, else "📣 Announcements"), the 📣/📌 sheet, "Who can write"
// (leaders-only groups), "Seen by" for R5/R4 (names, never times), and the calm badge.
// The real app against the fake Supabase in the test browser
// (tests/gallery/_helpers/fake-supabase.js — the same rules as
// supabase/migrations/20261211000000_chat_announcements.sql). Nothing touches the internet.
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/announce.test.mjs

import assert from 'node:assert/strict';
import path from 'node:path';
import { siteSuite, test, APP_ROOT } from './harness.mjs';

const FAKE = path.join(APP_ROOT, 'tests/gallery/_helpers/fake-supabase.js');
const STORE = 'sb-rqfmlniwobkvlenrqfjr-auth-token';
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
const PASS = Object.fromEntries(USERS.map((u) => [u.username, u.password]));
const ART = '  /\\_/\\\n ( o.o )\n  > ^ <';

/** The app with the fake Supabase. signedInAs: plant a saved chat login for that member. */
function chatApp(env, { seed = {}, signedInAs = null, init = [], ...opts } = {}) {
  const s = { users: USERS, invites: ['JOINME23'], friends: [['alice', 'bob'], ['alice', 'carol']], ...seed };
  const storage = signedInAs
    ? { [STORE]: { access_token: 'tok-seed', refresh_token: 'ref-seed', user: { id: ID[signedInAs], email: `${signedInAs}@frostline.invalid` } } }
    : null;
  return env.app({
    unlocked: false, width: 390, height: 844, ...opts, storage,
    init: [...init, { fn: (x) => { window.__FAKE_CHAT_SEED__ = x; }, arg: s }, { path: FAKE }],
  });
}

/** Chat lives in the menu (☰): open the menu, tap Chat. */
async function openChat(page) {
  await page.click('#hamburger');
  await page.waitForSelector('#themes-drawer.open');
  await page.click('#btn-chat');
  await page.waitForSelector('#chat-overlay.open');
}
async function signIn(page, user = 'alice', pass = PASS[user]) {
  await openChat(page);
  await page.waitForSelector('.chat-auth');
  await page.fill('.chat-form input[name=username]', user);
  await page.fill('.chat-form input[name=password]', pass);
  await page.click('.chat-form button[type=submit]');
  await page.waitForSelector('.chat-panel[data-screen=home]');
}
const waitMember = (page) => page.waitForFunction(() => document.documentElement.dataset.chat === 'member', null, { timeout: 15000 });
/** The toast says exactly this. */
const toastIs = (page, text) => page.waitForFunction((t) => document.querySelector('.chat-toast.show')?.textContent === t, text);
/** The red count on the menu button (☰). */
const headerBadge = (page) => page.$eval('#hamburger .chat-badge', (b) => (b.hidden ? null : b.textContent));
/** Run something in the fake backend (e.g. as another member). */
const backend = (page, fn, arg) => page.evaluate(fn, arg);
/** A group made by alice with bob and carol. */
const aliceGroup = (page, name = 'Wolves') => backend(page, (n) => {
  const f = window.__fakeChat;
  return f.as('alice').rpc('create_group', { p_name: n, p_members: [f.idOf('bob'), f.idOf('carol')] });
}, name);
const say = (page, who, cid, body, extra = {}) => backend(page, ({ w, c, b, x }) => window.__fakeChat.as(w).rpc('send_message', { p_conversation: c, p_body: b, ...x }), { w: who, c: cid, b: body, x: extra });
/** The fake's copy of the message with this text. */
const stored = (page, body) => backend(page, (b) => { const m = window.__fakeChat.messages.find((x) => x.body === b); return m ? { ...m } : null; }, body);
/** As `who`, through the backend: the error message, or null when it worked. */
const tryAs = (page, who, name, args) => backend(page, ({ w, n, a }) => {
  try { window.__fakeChat.as(w).rpc(n, a); return null; } catch (e) { return e.message; }
}, { w: who, n: name, a: args });
const callCount = (page, name) => backend(page, (n) => window.__fakeChat.calls.filter((c) => c.name === n).length, name);
const lastReadOf = (page, who, cid) => backend(page, ({ w, c }) => { const f = window.__fakeChat; return f.members.find((m) => m.conversation_id === c && m.user_id === f.idOf(w))?.last_read_at; }, { w: who, c: cid });
/** Open the message menu on the message with this text (tapping its words, not a card button). */
async function menuOn(page, text) {
  await page.click(`.cm-msg:not(.is-pending) .cm-text:text-is("${text}")`);
  await page.waitForSelector('.chat-sheet-wrap.open');
}
/** A message-menu item by its exact label (without the icon). */
const item = (label) => `.chat-sheet-item:has(span:text-is("${label}"))`;
const card = (text) => `.cm-msg.is-announce:has(.cm-text:text-is("${text}"))`;
const bar = (page) => page.$eval('.cm-topbar', (b) => ({
  hidden: b.hidden, announce: b.classList.contains('is-announce'), icon: b.querySelector('.cm-pinbar-icon')?.textContent,
  text: b.querySelector('.cm-pinbar-text')?.textContent, side: b.querySelector('.cm-pinbar-n')?.textContent, label: b.getAttribute('aria-label'),
}));
const closeSheet = async (page) => { await page.keyboard.press('Escape'); await page.waitForSelector('.chat-sheet-wrap', { state: 'detached' }); };

siteSuite('announcements', (env) => {
  test('announce: a leader taps 📣 Announce (with a confirm); the message becomes a 📣 card; Copy for WoS copies the text exactly; Undo takes it back', async () => {
    const { page, errors } = await chatApp(env, { clipboard: true });
    await signIn(page);
    const gid = await aliceGroup(page);
    await say(page, 'bob', gid, 'Bear trap at 20:00');
    await page.click('.chat-row:has-text("Wolves")');
    await page.waitForSelector('.cm-msg.theirs .cm-text:text-is("Bear trap at 20:00")');
    assert.equal(await page.locator('.cm-msg.is-announce').count(), 0);
    await menuOn(page, 'Bear trap at 20:00');
    assert.equal(await page.locator(item('Undo announcement')).count(), 0, 'nothing to undo yet');
    await page.click(item('Announce'));
    await page.waitForSelector('.chat-dialog');
    assert.equal(await page.textContent('.chat-dialog-msg'),
      'Announce this message? Everyone sees it at the top of the chat, and it counts as new for them until they open the chat. You can undo it. Up to 10 a day.');
    await page.click('.chat-dialog-buttons button:text-is("Announce")');
    await toastIs(page, 'Announced — everyone sees it at the top of the chat');
    await page.waitForSelector(`${card('Bear trap at 20:00')} .cm-announce-head`);
    assert.equal(await page.textContent(`${card('Bear trap at 20:00')} .cm-announce-head`), '📣 Announced by You', 'someone other than the sender announced it');
    assert.match(await page.getAttribute(`${card('Bear trap at 20:00')} .cm-bubble`, 'aria-label'), /^Announcement from Bob W — press Enter/);
    const m = await stored(page, 'Bear trap at 20:00');
    assert.ok(m.announced_at, 'announced on the server');
    assert.equal(m.announced_by, ID.alice);
    // your own announcement is never "new" for you: the bar is just the quiet link
    await page.waitForSelector('.cm-topbar:not([hidden]):not(.is-announce) .cm-pinbar-n:text-is("See all")');
    // Copy for WoS: exactly the text (plain spaces, no 📣 header, no "Announced by")
    await page.click(`${card('Bear trap at 20:00')} .cm-announce-copy`);
    await toastIs(page, 'Copied — paste it in WoS');
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), 'Bear trap at 20:00');
    assert.equal(await page.locator('.chat-sheet-wrap').count(), 0, 'the card button does not open the message menu');
    // undo: no confirm
    await menuOn(page, 'Bear trap at 20:00');
    assert.equal(await page.locator(item('Announce')).count(), 0, 'already announced');
    await page.click(item('Undo announcement'));
    await toastIs(page, 'No longer an announcement');
    await page.waitForFunction(() => !document.querySelector('.cm-msg.is-announce'));
    assert.equal((await stored(page, 'Bear trap at 20:00')).announced_at, null);
    await page.waitForSelector('.cm-topbar', { state: 'hidden' });       // nothing pinned or announced any more
    assert.deepEqual(errors, []);
  });

  test('a new announcement counts for you, sits in the top bar, and the bar falls back to the latest pin after you tap it', async () => {
    const { page, errors } = await chatApp(env, { signedInAs: 'alice' });
    await waitMember(page);
    const g = await backend(page, () => {
      const f = window.__fakeChat;
      const bob = f.as('bob');
      const gid = bob.rpc('create_group', { p_name: 'Bears', p_members: [f.idOf('alice')] });
      const rules = bob.rpc('send_message', { p_conversation: gid, p_body: 'rules' });
      bob.rpc('pin_message', { p_message: rules, p_on: true });
      const trap = bob.rpc('send_message', { p_conversation: gid, p_body: 'Bear trap at 20:00' });
      bob.rpc('announce_message', { p_message: trap, p_on: true });
      return gid;
    });
    // group chatter alone would be a quiet dot; a new announcement is for you
    await page.waitForFunction(() => { const b = document.querySelector('#hamburger .chat-badge'); return b && !b.hidden && b.textContent === '1'; }, null, { timeout: 15000 });
    await openChat(page);
    const chip = '.chat-row:has-text("Bears") .chat-unread.is-announce';
    await page.waitForSelector(chip);
    assert.deepEqual(await page.$eval(chip, (e) => [e.textContent, e.getAttribute('aria-label')]), ['📣1', '1 for you — new announcement']);
    const asked = await callCount(page, 'get_announcements');
    await page.click('.chat-row:has-text("Bears")');
    await page.waitForSelector('.cm-topbar.is-announce:not([hidden])');
    assert.deepEqual(await bar(page), { hidden: false, announce: true, icon: '📣', text: 'Bear trap at 20:00', side: 'New', label: 'New announcement: Bear trap at 20:00 — show it' },
      'the announcement beats the pin');
    assert.equal(await callCount(page, 'get_announcements') - asked, 1, 'one extra request — only because something new was waiting');
    // the chat counts as read at once, yet the bar stays for this visit (until you tap it)
    const trap = await stored(page, 'Bear trap at 20:00');
    await page.waitForFunction(({ c, at }) => { const f = window.__fakeChat; return f.members.find((m) => m.conversation_id === c && m.user_id === f.idOf('alice')).last_read_at > at; }, { c: g, at: trap.announced_at });
    await page.waitForTimeout(900);                                   // (the chats list has refreshed meanwhile)
    assert.equal((await bar(page)).announce, true, 'the read position is frozen for the visit');
    await page.click('.cm-topbar');
    await page.waitForSelector('.chat-sheet .chat-pin.is-announce');
    assert.equal(await page.textContent('.chat-sheet .chat-seg-btn[aria-selected="true"]'), '📣 Announcements');
    assert.equal(await page.textContent('.chat-sheet .chat-sheet-title'), '📣 Announcements');
    await page.waitForSelector('.chat-pin.is-announce:has-text("Bear trap at 20:00") .cm-announce-copy:text-is("📋 Copy for WoS")');
    assert.equal(await page.locator('.chat-sheet .chat-pin:not(.is-announce)').count(), 0, 'only the open tab\'s list is on the page');
    await closeSheet(page);
    await page.waitForSelector('.cm-topbar:not(.is-announce) .cm-pinbar-n:text-is("1 pinned")');
    assert.deepEqual(await bar(page), { hidden: false, announce: false, icon: '📌', text: 'rules', side: '1 pinned', label: '1 pinned — show them' });
    await page.click('.chat-back');
    await page.waitForSelector('.chat-panel[data-screen=home]');
    await page.waitForFunction(() => document.querySelector('#hamburger .chat-badge').hidden);
    assert.equal(await page.locator('.chat-row:has-text("Bears") .chat-unread, .chat-row:has-text("Bears") .chat-unread-dot').count(), 0, 'nothing left on the Bears row');
    assert.equal(await headerBadge(page), null);
    assert.deepEqual(errors, []);
  });

  test('an announcement that arrives while you look switches the top bar at once and counts as read', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    const g = await backend(page, () => {
      const f = window.__fakeChat;
      const bob = f.as('bob');
      const gid = bob.rpc('create_group', { p_name: 'Bears', p_members: [f.idOf('alice')] });
      bob.rpc('send_message', { p_conversation: gid, p_body: 'Old rules' });
      let last = null;
      for (let i = 1; i <= 120; i++) last = bob.rpc('send_message', { p_conversation: gid, p_body: `line ${i}` });
      bob.rpc('pin_message', { p_message: last, p_on: true });
      f.as('alice').rpc('mark_read', { p_conversation: gid });           // read it all on another phone
      return gid;
    });
    await page.click('.chat-row:has-text("Bears")');
    await page.waitForSelector('.cm-topbar:not(.is-announce) .cm-pinbar-n:text-is("1 pinned")');
    assert.equal(await page.locator('.cm-text:text-is("Old rules")').count(), 0, '"Old rules" is far back, not on screen');
    await backend(page, () => { const f = window.__fakeChat; f.as('bob').rpc('announce_message', { p_message: f.messages.find((m) => m.body === 'Old rules').id, p_on: true }); });
    await page.waitForSelector('.cm-topbar.is-announce .cm-pinbar-text:text-is("Old rules")');
    assert.equal((await bar(page)).side, 'New', 'switched without a reload');
    // it counts as read while you look (no new message arrived — an old one was announced)
    const at = (await stored(page, 'Old rules')).announced_at;
    await page.waitForFunction(({ c, a }) => { const f = window.__fakeChat; return f.members.find((m) => m.conversation_id === c && m.user_id === f.idOf('alice')).last_read_at > a; }, { c: g, a: at }, { timeout: 5000 });
    // the sheet's "Show in chat" fetches older pages to get there
    await page.click('.cm-topbar');
    await page.click('.chat-pin.is-announce:has-text("Old rules") button:text-is("Show in chat")');
    await page.waitForSelector(`${card('Old rules')}.is-flash`);
    await page.click('.chat-back');
    await page.waitForSelector('.chat-panel[data-screen=home]');
    await page.waitForSelector('.chat-row:has-text("Bears")');
    await page.waitForTimeout(700);
    assert.equal(await page.locator('.chat-row:has-text("Bears") .chat-unread').count(), 0, 'no 📣 chip: it was read while you looked');
    assert.deepEqual(errors, []);
  });

  test('opening a chat with nothing new costs no extra request; an announcement you have seen leaves a quiet "📣 Announcements" link', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    const g = await aliceGroup(page);
    await backend(page, (gid) => {
      const f = window.__fakeChat;
      f.as('alice').rpc('set_group_role', { p_conversation: gid, p_user: f.idOf('bob'), p_role: 'leader' });
      const id = f.as('bob').rpc('send_message', { p_conversation: gid, p_body: 'seen it already' });
      f.as('bob').rpc('announce_message', { p_message: id, p_on: true });
      f.as('alice').rpc('mark_read', { p_conversation: gid });
    }, g);
    await page.waitForSelector('.chat-row:has-text("Wolves")');
    await page.waitForTimeout(800);                                   // (the list has caught up with the read)
    assert.equal(await page.locator('.chat-row:has-text("Wolves") .chat-unread').count(), 0);
    const asked = await callCount(page, 'get_announcements');
    await page.click('.chat-row:has-text("Wolves")');
    await page.waitForSelector(`${card('seen it already')}`);
    await page.waitForSelector('.cm-topbar:not([hidden])');
    assert.deepEqual(await bar(page), { hidden: false, announce: false, icon: '📣', text: 'Announcements', side: 'See all', label: 'Announcements — show them' });
    assert.equal(await callCount(page, 'get_announcements'), asked, 'no get_announcements when nothing new waits');
    await page.click('.cm-topbar');
    await page.waitForSelector('.chat-pin.is-announce:has-text("seen it already")');
    assert.equal(await page.textContent('.chat-sheet .chat-seg-btn[aria-selected="true"]'), '📣 Announcements');
    // the 📌 tab loads when you open it
    await page.click('.chat-sheet .chat-seg-btn:text-is("📌 Pinned")');
    await page.waitForSelector('.chat-sheet .chat-pins >> text=Nothing is pinned any more.');
    assert.equal(await page.textContent('.chat-sheet .chat-sheet-title'), '📌 Pinned');
    assert.equal(await page.locator('.chat-sheet .chat-pin.is-announce').count(), 0, 'only the open tab\'s list is on the page');
    assert.deepEqual(errors, []);
  });

  test('leaders-only: the owner sets Who can write; members see why they can\'t write but can still react and report; leader messages arrive as 📣 cards', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    // part 1: alice owns Wolves and switches it to leaders-only
    const w = await aliceGroup(page);
    await say(page, 'bob', w, 'hi wolves');
    await page.click('.chat-row:has-text("Wolves")');
    await page.waitForSelector('.cm-text:text-is("hi wolves")');
    assert.equal(await page.getAttribute('.cm-input', 'placeholder'), 'Message');
    await page.click('.cm-info-btn');
    await page.waitForSelector('.chat-writers .chat-choice[aria-checked="true"]:text-is("Everyone")');
    assert.equal(await page.textContent('.chat-writers .chat-section-title'), 'Who can write');
    assert.equal(await page.textContent('.chat-writers .chat-hint'), 'Only the owner and leaders: everything they write becomes an announcement. Members can still read, react and report.');
    await page.click('.chat-writers .chat-choice:text-is("Only the owner and leaders")');
    await page.waitForSelector('.chat-dialog');
    assert.equal(await page.textContent('.chat-dialog-msg'),
      'Only the owner and leaders will be able to write here. Everything they write becomes an announcement. Members can still read, react and report. Earlier messages stay as they are.');
    await page.click('.chat-dialog-buttons button:text-is("Change")');
    await toastIs(page, 'Saved');
    await page.waitForSelector('.chat-writers .chat-choice[aria-checked="true"]:text-is("Only the owner and leaders")');
    assert.equal(await backend(page, (c) => window.__fakeChat.convos.get(c).leaders_only, w), true);
    await page.click('.chat-panel button:has-text("📜 Group log")');
    await page.waitForSelector('.chat-log-row:has-text("You changed who can write")');
    assert.equal(await page.textContent('.chat-log-row:has-text("You changed who can write") .chat-log-detail'), 'Only the owner and leaders can write');
    assert.match(await page.textContent('.chat-sheet'), /deleted, changed who can write or changed the events — the last 90 days/);
    await closeSheet(page);
    await page.click('.chat-back');
    await page.waitForSelector('.chat-panel[data-screen=conversation]');
    assert.equal(await page.getAttribute('.cm-input', 'placeholder'), 'Write an announcement', 'the owner writes announcements here now');
    assert.equal(await page.isVisible('.cm-notice'), false);

    // part 2: bob makes his group "Bears" (alice is a member) leaders-only while she has it open
    const b = await backend(page, () => {
      const f = window.__fakeChat;
      const gid = f.as('bob').rpc('create_group', { p_name: 'Bears', p_members: [f.idOf('alice')] });
      f.as('bob').rpc('send_message', { p_conversation: gid, p_body: 'bears rule' });
      return gid;
    });
    await page.click('.chat-back');
    await page.click('.chat-row:has-text("Bears")');
    await page.waitForSelector('.cm-text:text-is("bears rule")');
    assert.equal(await page.isVisible('.cm-input'), true);
    await backend(page, (gid) => window.__fakeChat.as('bob').rpc('set_who_can_write', { p_conversation: gid, p_leaders_only: true }), b);
    await page.waitForSelector('.cm-compose-wrap', { state: 'hidden' });
    await page.waitForSelector('.cm-notice.is-info:not([hidden])');
    assert.equal(await page.textContent('.cm-notice'), 'Only the owner and leaders can write here. You can still read, react, and report a message to the admins.');
    assert.match(await tryAs(page, 'alice', 'send_message', { p_conversation: b, p_body: 'can I?' }), /^Only the owner and leaders can write here$/);
    await menuOn(page, 'bears rule');
    assert.equal(await page.locator(item('Reply')).count(), 0, 'no Reply for a member here');
    assert.equal(await page.locator(item('Announce')).count(), 0, 'members never announce');
    assert.equal(await page.locator(item('Seen by…')).count(), 0);
    await page.click('.cm-react-pick[aria-label="React 👍"]');
    await page.waitForSelector('.cm-msg .cm-react-chip:has-text("👍")');
    await menuOn(page, 'bears rule');
    await page.click(item('Report to the admins'));
    await page.fill('.chat-dialog input', 'test');
    await page.click('.chat-dialog-buttons button:text-is("Report")');
    await toastIs(page, 'Reported — thank you');
    assert.equal(await backend(page, () => window.__fakeChat.reports.length), 1);
    // "Send to…" from the picture view does not offer Bears (Wolves, where alice owns it, stays)
    await page.click('.chat-close');
    await page.click('.card[data-id="cat-1"] .card-title');
    await page.waitForSelector('#lightbox.open');
    await page.click('#lb-send');
    await page.waitForSelector('.chat-panel[data-screen=share] .chat-pick');
    assert.equal(await page.locator('.chat-pick:has-text("Wolves")').count(), 1);
    assert.equal(await page.locator('.chat-pick:has-text("Bears")').count(), 0, 'a read-only group is not offered');
    await page.click('.chat-back');
    await page.waitForSelector('.chat-panel[data-screen=conversation]');
    // a member's group info just says who can write (only the owner/R5 switches it)
    await page.click('.cm-info-btn');
    await page.waitForSelector('.chat-panel[data-screen=convo-info] .chat-writers');
    assert.equal(await page.textContent('.chat-writers'), 'Who can write: Only the owner and leaders');
    assert.equal(await page.locator('.chat-writers .chat-choice').count(), 0);
    await page.click('.chat-back');
    await page.waitForSelector('.chat-panel[data-screen=conversation]');

    // part 3: bob's new message arrives live as a 📣 card
    await say(page, 'bob', b, 'Bear trap at 20:00');
    await page.waitForSelector(card('Bear trap at 20:00'));
    const sent = await stored(page, 'Bear trap at 20:00');
    assert.ok(sent.announced_at && Date.parse(sent.announced_at) >= Date.parse(sent.created_at), 'every leader message here is an announcement (timed as it is written)');
    assert.equal(sent.announced_by, ID.bob);
    assert.equal(await page.textContent(`${card('Bear trap at 20:00')} .cm-announce-copy`), '📋 Copy for WoS');
    assert.equal(await page.locator(`${card('Bear trap at 20:00')} .cm-announce-head`).count(), 0, 'no repeated 📣 head in a leaders-only chat');
    assert.equal(await page.locator(`${card('Bear trap at 20:00')} .cm-announce-seen`).count(), 0, 'members get no Seen by');
    await page.waitForSelector('.cm-topbar.is-announce .cm-pinbar-text:text-is("Bear trap at 20:00")');
    assert.deepEqual(errors, []);
  });

  test('Seen by: R5/R4 see who opened the chat since it was announced (names, no times); members can\'t', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    const g = await backend(page, () => {
      const f = window.__fakeChat;
      const gid = f.makeAlliance('alice');
      // announced while alice was alone: people who join later are never counted
      const early = f.as('alice').rpc('send_message', { p_conversation: gid, p_body: 'Early word' });
      f.as('alice').rpc('announce_message', { p_message: early, p_on: true });
      const code = f.as('alice').rpc('make_join_link', { p_conversation: gid, p_people: 100, p_days: 0, p_approval: true });
      f.as('bob').rpc('request_join', { p_code: code });
      f.as('carol').rpc('request_join', { p_code: code });
      f.as('alice').rpc('decide_join_requests', { p_conversation: gid, p_users: null, p_accept: true });
      return gid;
    });
    await page.click('.chat-row:has-text("[iCe] Wolves")');
    await page.fill('.cm-input', 'Rally soon');
    await page.click('.cm-send');
    await page.waitForSelector('.cm-msg.mine:not(.is-pending) .cm-text:text-is("Rally soon")');
    await menuOn(page, 'Rally soon');
    await page.click(item('Announce'));
    await page.click('.chat-dialog-buttons button:text-is("Announce")');
    await toastIs(page, 'Announced — everyone sees it at the top of the chat');
    await page.waitForSelector(`${card('Rally soon')} .cm-announce-seen`);
    assert.equal(await page.textContent(`${card('Rally soon')} .cm-announce-head`), '📣 Announcement', 'announced by its own sender');
    await backend(page, (gid) => window.__fakeChat.as('bob').rpc('mark_read', { p_conversation: gid }), g);
    await page.click(`${card('Rally soon')} .cm-announce-seen`);
    await page.waitForFunction(() => document.querySelector('.chat-sheet .chat-sheet-title')?.textContent === 'Seen by 1 of 2');
    const lists = await page.$$eval('.chat-sheet .chat-seen-section', (hs) => hs.map((x) => [x.textContent, [...(x.nextElementSibling?.querySelectorAll('.chat-person-name bdi') || [])].map((b) => b.textContent)]));
    assert.deepEqual(lists, [['Seen (1)', ['Bob W']], ['Not opened the chat yet (1)', ['carol']]], 'the sender (alice) is not counted');
    const text = await page.textContent('.chat-sheet');
    assert.match(text, /Seen = opened this chat after it was announced\. It does not prove they read it\./);
    assert.doesNotMatch(text, /\d{1,2}:\d{2}/, 'never a time');
    await closeSheet(page);
    await page.click(`${card('Early word')} .cm-announce-seen`);
    await page.waitForFunction(() => document.querySelector('.chat-sheet .chat-sheet-title')?.textContent === 'Seen by 0 of 0');
    await page.waitForSelector('.chat-sheet .chat-seen >> text=Nobody else was in the group when this was announced.');
    assert.equal(await page.locator('.chat-sheet .chat-seen-section').count(), 0);
    await closeSheet(page);
    // a member can't ask
    const id = (await stored(page, 'Rally soon')).id;
    assert.match(await tryAs(page, 'bob', 'announcement_seen', { p_message: id }), /owner or leaders/);
    assert.deepEqual(errors, []);
  });

  test('undo rules: the R5 can undo a leader\'s announcement; a leader can\'t undo the R5\'s', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    const w = await aliceGroup(page);
    await backend(page, (gid) => {
      const f = window.__fakeChat;
      f.as('alice').rpc('set_group_role', { p_conversation: gid, p_user: f.idOf('bob'), p_role: 'leader' });
      const c = f.as('carol').rpc('send_message', { p_conversation: gid, p_body: 'carol here' });
      f.as('bob').rpc('announce_message', { p_message: c, p_on: true });
    }, w);
    await page.click('.chat-row:has-text("Wolves")');
    await page.waitForSelector(card('carol here'));
    assert.equal(await page.textContent(`${card('carol here')} .cm-announce-head`), '📣 Announced by Bob W');
    // alice announces her own message; bob (R4) can't take it back
    const mine = await say(page, 'alice', w, 'owner speaks');
    await backend(page, (id) => window.__fakeChat.as('alice').rpc('announce_message', { p_message: id, p_on: true }), mine);
    assert.match(await tryAs(page, 'bob', 'announce_message', { p_message: mine, p_on: false }), /your own/);
    await page.waitForSelector(card('owner speaks'));
    // the R5 takes back the R4's announcement
    await menuOn(page, 'carol here');
    assert.equal(await page.locator(item('Seen by…')).count(), 1);
    await page.click(item('Undo announcement'));
    await toastIs(page, 'No longer an announcement');
    await page.waitForFunction(() => ![...document.querySelectorAll('.cm-msg.is-announce .cm-text')].some((t) => t.textContent === 'carol here'));
    assert.equal((await stored(page, 'carol here')).announced_at, null);
    assert.ok((await stored(page, 'owner speaks')).announced_at, 'the owner\'s own stays');
    assert.deepEqual(errors, []);
  });

  test('a leader (R4) sees Undo only on their own announcements — never on the owner\'s or another leader\'s — and Seen by on all', async () => {
    const { page, errors } = await chatApp(env, { seed: { friends: [['alice', 'bob'], ['alice', 'carol'], ['alice', 'dave']] } });
    await signIn(page, 'bob');
    const w = await backend(page, () => {
      const f = window.__fakeChat;
      const gid = f.as('alice').rpc('create_group', { p_name: 'Wolves', p_members: [f.idOf('bob'), f.idOf('carol'), f.idOf('dave')] });
      f.as('alice').rpc('set_group_role', { p_conversation: gid, p_user: f.idOf('bob'), p_role: 'leader' });
      f.as('alice').rpc('set_group_role', { p_conversation: gid, p_user: f.idOf('dave'), p_role: 'leader' });
      const a = f.as('alice').rpc('send_message', { p_conversation: gid, p_body: 'owner news' });
      f.as('alice').rpc('announce_message', { p_message: a, p_on: true });
      const d = f.as('dave').rpc('send_message', { p_conversation: gid, p_body: 'dave news' });
      f.as('dave').rpc('announce_message', { p_message: d, p_on: true });
      f.as('carol').rpc('send_message', { p_conversation: gid, p_body: 'carol asks' });
      return gid;
    });
    await page.click('.chat-row:has-text("Wolves")');
    await page.waitForSelector(card('owner news'));
    await menuOn(page, 'owner news');
    assert.equal(await page.locator(item('Undo announcement')).count(), 0, 'an R4 never undoes the R5\'s announcement');
    assert.equal(await page.locator(item('Announce')).count(), 0, 'already announced');
    assert.equal(await page.locator(item('Seen by…')).count(), 1, 'R4 see who opened it');
    await closeSheet(page);
    await menuOn(page, 'dave news');
    assert.equal(await page.locator(item('Undo announcement')).count(), 0, 'nor another R4\'s (equal rank)');
    assert.equal(await page.locator(item('Seen by…')).count(), 1);
    await closeSheet(page);
    assert.match(await tryAs(page, 'bob', 'announce_message', { p_message: (await stored(page, 'dave news')).id, p_on: false }), /your own/);
    await menuOn(page, 'carol asks');
    await page.click(item('Announce'));
    await page.click('.chat-dialog-buttons button:text-is("Announce")');
    await toastIs(page, 'Announced — everyone sees it at the top of the chat');
    await page.waitForSelector(card('carol asks'));
    await menuOn(page, 'carol asks');
    assert.equal(await page.locator(item('Undo announcement')).count(), 1, 'their own: yes');
    await closeSheet(page);
    // the same in the 📣 sheet
    await page.click('.cm-topbar');
    await page.waitForSelector('.chat-pin.is-announce:has-text("carol asks")');
    await page.waitForSelector('.chat-pin.is-announce:has-text("owner news")');
    await page.waitForSelector('.chat-pin.is-announce:has-text("dave news")');
    const buttons = await page.$$eval('.chat-pin.is-announce', (items) => items.map((x) => [x.querySelector('.chat-pin-text').textContent, [...x.querySelectorAll('.cm-art-actions button')].map((b) => b.textContent)]));
    assert.deepEqual(buttons, [
      ['carol asks', ['📋 Copy for WoS', 'Show in chat', '👁 Seen by…', 'Undo announcement']],
      ['dave news', ['📋 Copy for WoS', 'Show in chat', '👁 Seen by…']],
      ['owner news', ['📋 Copy for WoS', 'Show in chat', '👁 Seen by…']],
    ], 'newest first; Undo only on their own');
    assert.match(await page.textContent('.chat-pin.is-announce:has-text("carol asks") .chat-pin-head'), /^carol · announced by You · /);
    assert.match(await tryAs(page, 'bob', 'announce_message', { p_message: (await stored(page, 'owner news')).id, p_on: false }), /your own/);
    assert.deepEqual(errors, []);
  });

  test('the database before the announcements update: no bar, no crash', async () => {
    const { page, errors } = await chatApp(env, { seed: { noAnnounceShape: true } });
    await signIn(page);
    const w = await aliceGroup(page);
    await backend(page, (gid) => {
      const f = window.__fakeChat;
      const id = f.as('bob').rpc('send_message', { p_conversation: gid, p_body: 'pin me' });
      f.as('alice').rpc('pin_message', { p_message: id, p_on: true });
    }, w);
    await page.click('.chat-row:has-text("Wolves")');
    await page.waitForSelector('.cm-pinbar:not([hidden]) .cm-pinbar-n:text-is("1 pinned")');
    assert.equal(await page.locator('.cm-topbar.is-announce').count(), 0);
    await menuOn(page, 'pin me');
    assert.equal(await page.locator(item('Announce')).count(), 0, 'no Announce on a database that has none');
    assert.equal(await page.locator(item('Seen by…')).count(), 0);
    assert.equal(await page.locator(item('Unpin')).count(), 1, 'the rest of the menu as before');
    await closeSheet(page);
    // the pin bar opens the pins as before (no 📣 tab)
    await page.click('.cm-pinbar');
    await page.waitForSelector('.chat-sheet .chat-pin:has-text("pin me")');
    assert.equal(await page.locator('.chat-sheet .chat-seg').count(), 0);
    assert.equal(await page.textContent('.chat-sheet .chat-sheet-title'), '📌 Pinned');
    await closeSheet(page);
    await page.click('.cm-info-btn');
    await page.waitForSelector('.chat-panel[data-screen=convo-info] .chat-person');
    assert.equal(await page.locator('.chat-writers').count(), 0, 'no "Who can write"');
    assert.equal(await callCount(page, 'get_announcements'), 0);
    assert.equal(await page.locator('.chat-panel :text("Who can write")').count(), 0);
    assert.deepEqual(errors, []);
  });

  test('a new announcement in your alliance shows on its menu row and in the red count', async () => {
    const { page, errors } = await chatApp(env, { signedInAs: 'alice' });
    await waitMember(page);
    await backend(page, () => {
      const f = window.__fakeChat;
      const g = f.makeAlliance('alice');
      const code = f.as('alice').rpc('make_join_link', { p_conversation: g, p_people: 100, p_days: 0, p_approval: true });
      f.as('bob').rpc('request_join', { p_code: code });
      f.as('alice').rpc('decide_join_requests', { p_conversation: g, p_users: null, p_accept: true });
      f.as('alice').rpc('set_group_role', { p_conversation: g, p_user: f.idOf('bob'), p_role: 'leader' });
      const id = f.as('bob').rpc('send_message', { p_conversation: g, p_body: 'Rally at 20:00' });
      f.as('bob').rpc('announce_message', { p_message: id, p_on: true });
    });
    const allianceRow = '#drawer-chat-alliances [data-chat-go="alliance"]';
    await page.waitForFunction((sel) => document.querySelector(`${sel} .drawer-row-sub`)?.textContent === '📣 New announcement', allianceRow, { timeout: 15000 });
    assert.equal(await headerBadge(page), '1');
    await page.click('#hamburger');
    await page.waitForSelector('#themes-drawer.open');
    assert.deepEqual(await page.$eval(allianceRow, (r) => [r.querySelector('.drawer-row-sub').textContent, r.querySelector('.chat-badge')?.textContent ?? null]), ['📣 New announcement', '1']);
    await page.click(allianceRow);
    await page.waitForSelector('.chat-panel[data-screen=conversation]');
    await page.waitForSelector('.cm-topbar.is-announce .cm-pinbar-text:text-is("Rally at 20:00")');
    await page.evaluate(() => history.back());
    await page.waitForSelector('.chat-panel[data-screen=home]');
    await page.keyboard.press('Escape');
    await page.waitForFunction((sel) => document.querySelector(`${sel} .drawer-row-sub`)?.textContent === 'Alliance chat' && !document.querySelector(`${sel} .chat-badge`), allianceRow, { timeout: 15000 });
    assert.equal(await headerBadge(page), null);
    assert.deepEqual(errors, []);
  });

  /* ---------------- review fixes ---------------- */

  /** bob's group "Bears" with alice: a pinned "rules" and an announced "Bear trap at 20:00". */
  const bears = (page) => backend(page, () => {
    const f = window.__fakeChat;
    const bob = f.as('bob');
    const gid = bob.rpc('create_group', { p_name: 'Bears', p_members: [f.idOf('alice')] });
    const rules = bob.rpc('send_message', { p_conversation: gid, p_body: 'rules' });
    bob.rpc('pin_message', { p_message: rules, p_on: true });
    const trap = bob.rpc('send_message', { p_conversation: gid, p_body: 'Bear trap at 20:00' });
    bob.rpc('announce_message', { p_message: trap, p_on: true });
    return { gid, trap };
  });

  test('closing chat and opening it again is a new visit: what you read is no longer "New"; only what came meanwhile is', async () => {
    const { page, errors } = await chatApp(env, { signedInAs: 'alice' });
    await waitMember(page);
    const { gid } = await bears(page);
    await openChat(page);
    await page.click('.chat-row:has-text("Bears")');
    await page.waitForSelector('.cm-topbar.is-announce:not([hidden])');
    const trap = await stored(page, 'Bear trap at 20:00');
    await page.waitForFunction(({ c, at }) => { const f = window.__fakeChat; return f.members.find((m) => m.conversation_id === c && m.user_id === f.idOf('alice')).last_read_at > at; }, { c: gid, at: trap.announced_at });
    await page.click('.chat-close');                                      // close chat with × (the screen stays)
    await page.waitForSelector('#chat-overlay', { state: 'hidden' });
    await openChat(page);                                                 // ☰ → Chat: the same chat again
    await page.waitForSelector('.chat-panel[data-screen=conversation]');
    await page.waitForSelector('.cm-topbar:not(.is-announce) .cm-pinbar-n:text-is("1 pinned")');
    assert.equal(await page.locator('.cm-new-divider').count(), 0, 'no stale "New messages" line either');
    // one more while chat is closed: exactly that one is new
    await page.click('.chat-close');
    await page.waitForSelector('#chat-overlay', { state: 'hidden' });
    await backend(page, (c) => { const bob = window.__fakeChat.as('bob'); const r = bob.rpc('send_message', { p_conversation: c, p_body: 'Rally at 21:00' }); bob.rpc('announce_message', { p_message: r, p_on: true }); }, gid);
    await openChat(page);
    await page.waitForSelector('.cm-topbar.is-announce .cm-pinbar-text:text-is("Rally at 21:00")');
    assert.equal((await bar(page)).side, 'New', 'one new announcement — not "2 new"');
    assert.deepEqual(errors, []);
  });

  test('far behind (over 1000 changes): the top bar is rebuilt from the announcements that are live now', async () => {
    const { page, errors } = await chatApp(env, { signedInAs: 'alice' });
    await waitMember(page);
    const { gid, trap } = await bears(page);
    await openChat(page);
    await page.click('.chat-row:has-text("Bears")');
    await page.waitForSelector('.cm-topbar.is-announce:not([hidden])');
    await page.click('.cm-info-btn');                                    // another screen on top: no catching up meanwhile
    await page.waitForSelector('.chat-panel[data-screen=convo-info]');
    await backend(page, ({ c, t }) => {
      const bob = window.__fakeChat.as('bob');
      for (let i = 0; i < 1005; i++) bob.rpc('send_message', { p_conversation: c, p_body: `filler ${i}` });
      bob.rpc('announce_message', { p_message: t, p_on: false });     // taken back, after all of that
    }, { c: gid, t: trap });
    await page.click('.chat-back');
    await page.waitForSelector('.chat-panel[data-screen=conversation]');
    await page.waitForSelector('.cm-msg .cm-text:text-is("filler 1004")', { timeout: 20000 });
    await page.waitForSelector('.cm-topbar:not(.is-announce) .cm-pinbar-n:text-is("1 pinned")', { timeout: 15000 });
    assert.deepEqual(errors, []);
  });

  test('the 📣/📌 tabs keep the keyboard focus when you switch', async () => {
    const { page, errors } = await chatApp(env, { signedInAs: 'alice' });
    await waitMember(page);
    await bears(page);
    await openChat(page);
    await page.click('.chat-row:has-text("Bears")');
    await page.waitForSelector('.cm-topbar.is-announce:not([hidden])');
    await page.click('.cm-topbar');
    await page.waitForSelector('.chat-sheet .chat-pin.is-announce');
    await page.focus('.chat-sheet .chat-seg-btn:text-is("📌 Pinned")');
    await page.keyboard.press('Enter');
    await page.waitForSelector('.chat-sheet .chat-pin:has-text("rules")');
    const f = await page.evaluate(() => ({ text: document.activeElement?.textContent, selected: document.activeElement?.getAttribute('aria-selected'), inSheet: !!document.activeElement?.closest('.chat-sheet') }));
    assert.deepEqual(f, { text: '📌 Pinned', selected: 'true', inSheet: true });
    await page.keyboard.press('Shift+Tab');
    await page.keyboard.press('Enter');
    await page.waitForSelector('.chat-sheet .chat-pin.is-announce');
    assert.equal(await page.evaluate(() => document.activeElement?.textContent), '📣 Announcements');
    assert.deepEqual(errors, []);
  });

  test('announcement cards and the top bar fit phones (320–412px) and a desktop without sideways scrolling', async () => {
    for (const [width, height] of [[320, 640], [360, 740], [412, 915], [1280, 800]]) {
      const { page, errors } = await chatApp(env, { width, height });
      await signIn(page);
      const w = await aliceGroup(page);
      await backend(page, ({ gid, art }) => {
        const f = window.__fakeChat;
        f.as('alice').rpc('set_group_role', { p_conversation: gid, p_user: f.idOf('bob'), p_role: 'leader' });
        const bob = f.as('bob');
        const a = bob.rpc('send_message', { p_conversation: gid, p_body: 'a long message '.repeat(20).trim() });
        const b = bob.rpc('send_message', { p_conversation: gid, p_body: 'Rally art', p_art_id: 'wolf-1', p_art_title: 'Howling wolf', p_art_text: art });
        bob.rpc('announce_message', { p_message: a, p_on: true });
        bob.rpc('announce_message', { p_message: b, p_on: true });
      }, { gid: w, art: ART });
      await page.click('.chat-row:has-text("Wolves")');
      await page.waitForSelector('.cm-topbar.is-announce:not([hidden])');
      await page.waitForFunction(() => document.querySelectorAll('.cm-msg.is-announce').length === 2);
      assert.equal((await bar(page)).side, '2 new');
      // text and art in one card: "📋 Copy text" for the words, the art keeps its own Copy for WoS
      assert.deepEqual(await page.$$eval(`${card('Rally art')} button`, (bs) => bs.map((b) => b.textContent)), ['📋 Copy for WoS', 'Open in gallery', '📋 Copy text', '👁 Seen by…']);
      const fit = (sel) => page.evaluate((s) => {
        const p = document.querySelector('.chat-panel');
        const pr = p.getBoundingClientRect();
        const worst = [...document.querySelectorAll(s)].reduce((n, el) => Math.max(n, el.getBoundingClientRect().right - pr.right, el.scrollWidth - el.clientWidth), -Infinity);
        const sc = document.querySelector('.cm-scroll');
        return { panel: p.scrollWidth - p.clientWidth, scroll: sc ? sc.scrollWidth - sc.clientWidth : 0, worst, width: pr.width, vw: innerWidth };
      }, sel);
      const m = await fit('.cm-topbar, .cm-msg.is-announce, .cm-msg.is-announce .cm-bubble, .cm-announce-actions');
      assert.ok(m.panel <= 0 && m.scroll <= 0 && m.worst <= 0.5, `no sideways overflow at ${width}px: ${JSON.stringify(m)}`);
      // the 📣/📌 sheet too
      await page.click('.cm-topbar');
      await page.waitForSelector('.chat-pin.is-announce:has-text("Rally art") .cm-wos-pre');
      const s = await fit('.chat-sheet, .chat-board-tabs, .chat-pin.is-announce');
      assert.ok(s.panel <= 0 && s.worst <= 0.5, `the sheet fits at ${width}px: ${JSON.stringify(s)}`);
      assert.deepEqual(errors, []);
    }
  });
});
