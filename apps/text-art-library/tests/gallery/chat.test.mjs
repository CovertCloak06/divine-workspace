// Frostline chat in the real app, against a fake Supabase that lives in the test browser
// (tests/gallery/_helpers/fake-supabase.js — same rules as the real database functions).
// The real project's database rules are tested in tests/chat-db, its Edge Function in
// tests/chat-functions. Nothing here touches the internet.
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/*.test.mjs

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
const screen = (page) => page.getAttribute('.chat-panel', 'data-screen');
const title = (page) => page.textContent('.chat-title');
const inPanel = (page, text) => page.click(`.chat-panel button:has-text("${text}")`);
const toast = (page, re) => page.waitForFunction((src) => new RegExp(src).test(document.querySelector('.chat-toast.show')?.textContent || ''), re.source);
/** The red count on the menu button (☰) — what you see without opening anything. */
const headerBadge = (page) => page.$eval('#hamburger .chat-badge', (b) => (b.hidden ? null : b.textContent));
/** Run something in the fake backend (e.g. as another member). */
const backend = (page, fn, arg) => page.evaluate(fn, arg);
const bobWrites = (page, text) => backend(page, (t) => {
  const f = window.__fakeChat;
  const bob = f.as('bob');
  const cid = bob.rpc('start_dm', { p_user: f.idOf('alice') });
  bob.rpc('send_message', { p_conversation: cid, p_body: t });
  return cid;
}, text);


/** A group made by alice with bob and carol (as the fake backend). Returns its id. */
const aliceGroup = (page, name = 'Wolves') => backend(page, (n) => {
  const f = window.__fakeChat;
  return f.as('alice').rpc('create_group', { p_name: n, p_members: [f.idOf('bob'), f.idOf('carol')] });
}, name);
const say = (page, who, cid, body, extra = {}) => backend(page, ({ w, c, b, x }) => window.__fakeChat.as(w).rpc('send_message', { p_conversation: c, p_body: b, ...x }), { w: who, c: cid, b: body, x: extra });
const msgId = (page, body) => backend(page, (b) => window.__fakeChat.messages.find((m) => m.body === b)?.id ?? null, body);
/** Open the message menu (the same as a long-press) on the message with this text. */
async function menuOn(page, text) {
  await page.click(`.cm-msg:not(.is-pending) .cm-bubble:has-text("${text}")`);
  await page.waitForSelector('.chat-sheet-wrap.open');
}

siteSuite('chat', (env) => {
  test('Chat is the first thing in the menu (for everyone, not just editors); nothing heavy loads until it is opened', async () => {
    const { page, errors } = await chatApp(env);
    assert.equal(await page.locator('.header .chat-btn-header, .header #btn-chat').count(), 0, 'no chat bubble in the header');
    assert.equal(await page.locator('body.editor').count(), 0, 'a regular visitor, not the editor');
    await page.click('#hamburger');
    await page.waitForSelector('#themes-drawer.open');
    const where = await page.$eval('#btn-chat', (b) => ({
      inMenu: !!b.closest('#themes-drawer'),
      first: b === b.closest('#drawer-sections').querySelector('button, section'),
      text: b.textContent.replace(/\s+/g, ' ').trim(),
      label: b.getAttribute('aria-label'),
      badgeHidden: b.querySelector('.chat-badge').hidden,
    }));
    assert.deepEqual(where, { inMenu: true, first: true, text: 'Chat Invite-only · for alliances and friends 0', label: 'Open chat', badgeHidden: true });
    assert.equal(await page.isVisible('#btn-chat'), true);
    // (the whole menu, row by row, is covered in menu.test.mjs)
    const menuItems = await page.$$eval('#btn-chat, #drawer-sections .drawer-row, #drawer-sections .drawer-section-head', (els) => els.filter((e) => e.offsetParent !== null).map((e) => (e.querySelector('.drawer-row-label, .drawer-chat-title') || e).textContent.replace(/\s+/g, ' ').trim()));
    assert.deepEqual(menuItems, ['Chat', 'I have a code', 'Favorites', 'Submit art', 'Share Frostline', 'Game time & events', 'Speedup calculator', 'My look', 'Send Feedback'], 'a visitor\'s menu: Chat first, then the Art rows, the Game tools rows and Send Feedback');
    await page.click('#drawer-close');
    const loaded = () => env.server.hits.filter((h) => /chat-ui|chat-convo|chat-people|vendor\/supabase/.test(h));
    assert.deepEqual(loaded(), [], 'the chat screens and the Supabase library are not downloaded with the gallery');
    await openChat(page);
    await page.waitForSelector('.chat-auth');
    assert.ok(loaded().some((h) => h.includes('chat-ui.js')), 'the chat screens load on first open');
    assert.equal(await title(page), 'Frostline Chat');
    await page.waitForSelector('#themes-drawer', { state: 'hidden' });   // the menu got out of the way
    assert.deepEqual(errors, []);
  });

  test('sign in with username + password (a wrong password is explained, not a crash)', async () => {
    const { page, errors } = await chatApp(env);
    await openChat(page);
    await page.fill('.chat-form input[name=username]', 'alice');
    await page.fill('.chat-form input[name=password]', 'nope-nope');
    await page.click('.chat-form button[type=submit]');
    await page.waitForFunction(() => /Wrong username or password/.test(document.querySelector('.chat-form .chat-error')?.textContent));
    await page.fill('.chat-form input[name=username]', ' @Alice ');
    await page.fill('.chat-form input[name=password]', PASS.alice);
    await page.click('.chat-form button[type=submit]');
    await page.waitForSelector('.chat-panel[data-screen=home]');
    assert.equal(await title(page), 'Chats');
    const signIns = await backend(page, () => window.__fakeChat.calls.filter((c) => c.name === 'auth.signIn').map((c) => c.email));
    assert.deepEqual(signIns, ['alice@frostline.invalid', 'alice@frostline.invalid'], 'the username becomes the hidden placeholder address');
    assert.deepEqual(errors, []);
  });

  test('joining with an invite code: checks first, explains a bad code, then signs straight in', async () => {
    const { page, errors } = await chatApp(env, { seed: { invites: ['JOINME23', 'USEDUP99'] } });
    await backend(page, () => { window.__fakeChat.invites.get('USEDUP99').use_count = 1; });
    await openChat(page);
    await page.click('.chat-seg-btn >> text=I have a code');
    const fnCalls = () => backend(page, () => window.__fakeChat.calls.filter((c) => c.name === 'fn.signup').length);
    await page.fill('.chat-form input[name=invite]', 'abc');
    await page.fill('.chat-form input[name=username]', 'erin');
    await page.fill('.chat-form input[name=new-password]', 'erinpass1');
    await page.click('.chat-form button[type=submit]');
    await page.waitForFunction(() => /8 letters and numbers/.test(document.querySelector('.chat-form .chat-error').textContent));
    assert.equal(await fnCalls(), 0, 'a malformed code never leaves the phone');
    assert.equal(await page.$eval('.chat-form input[name=invite]', (i) => i.classList.contains('invalid')), true);
    await page.fill('.chat-form input[name=invite]', 'used-up99');
    await page.click('.chat-form button[type=submit]');
    await page.waitForFunction(() => /not valid/.test(document.querySelector('.chat-form .chat-error').textContent));
    await page.fill('.chat-form input[name=invite]', 'join-me23');
    await page.fill('.chat-form input[name=username]', 'Bob');
    await page.click('.chat-form button[type=submit]');
    await page.waitForFunction(() => /taken/.test(document.querySelector('.chat-form .chat-error').textContent));
    assert.equal(await page.$eval('.chat-form input[name=username]', (i) => i.classList.contains('invalid')), true);
    await page.fill('.chat-form input[name=username]', 'erin');
    await page.fill('.chat-form input[name=display]', 'Erin K');
    await page.click('.chat-form button[type=submit]');
    await page.waitForSelector('.chat-panel[data-screen=home]');
    await toast(page, /Welcome/);
    const made = await backend(page, () => {
      const f = window.__fakeChat;
      const p = f.profiles.get(f.idOf('erin'));
      return { name: p.display_name, admin: p.is_admin, invite: !!f.invites.get('JOINME23').used_at };
    });
    assert.deepEqual(made, { name: 'Erin K', admin: false, invite: true });
    assert.deepEqual(errors, []);
  });

  test('friends: add by username; an incoming request shows on the header badge; accept it', async () => {
    const { page, errors } = await chatApp(env, { seed: { friends: [] } });
    await signIn(page);
    await page.click('.chat-friends-btn');
    await page.fill('.chat-addfriend input', '@BOB');
    await page.click('.chat-addfriend button');
    await toast(page, /request sent to @bob/);
    await page.waitForSelector('.chat-section-title >> text=Waiting for them to accept');
    await page.fill('.chat-addfriend input', 'nobody');
    await page.click('.chat-addfriend button');
    await page.waitForFunction(() => /No member with that username/.test(document.querySelector('.chat-page > .chat-section .chat-error').textContent));
    await page.click('.chat-close');
    await backend(page, () => window.__fakeChat.as('carol').rpc('send_friend_request', { p_username: 'alice' }));
    await page.waitForFunction(() => document.querySelector('#hamburger .chat-badge').textContent === '1' && !document.querySelector('#hamburger .chat-badge').hidden);
    assert.match(await page.getAttribute('#btn-chat', 'aria-label'), /1 new/);
    assert.match(await page.getAttribute('#hamburger', 'aria-label'), /1 new for you in chat/, 'the menu button says so too');
    assert.equal(await page.$eval('#btn-chat .chat-badge', (b) => (b.hidden ? null : b.textContent)), '1', 'and Chat inside the menu shows the count');
    await openChat(page);
    assert.equal(await screen(page), 'friends', 'chat reopens where you left it');
    await page.click('.chat-back');
    await page.waitForSelector('.chat-friends-btn .chat-dot:not([hidden])');
    await page.click('.chat-friends-btn');
    await page.click('.chat-person:has-text("carol") button:text-is("Accept")');
    await toast(page, /now friends/);
    await page.waitForSelector('.chat-section-title >> text=Friends');
    assert.equal(await headerBadge(page), null, 'nothing waiting any more');
    const status = await backend(page, () => window.__fakeChat.friendships.map((f) => f.status).sort());
    assert.deepEqual(status, ['accepted', 'pending']);
    assert.deepEqual(errors, []);
  });

  test('one-to-one chat: start it, send, and get the reply live; unread shows while away', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    await page.click('.chat-friends-btn');
    await page.click('.chat-person:has-text("Bob W") >> text=Message');
    await page.waitForSelector('.chat-panel[data-screen=conversation]');
    assert.equal(await title(page), 'Bob W');
    await page.fill('.cm-input', 'hi bob 👋');
    await page.press('.cm-input', 'Enter');
    assert.equal(await page.inputValue('.cm-input'), 'hi bob 👋\n', 'on a phone, Enter starts a new line');
    await page.fill('.cm-input', 'hi bob 👋');
    await page.click('.cm-send');
    await page.waitForSelector('.cm-msg.mine >> text=hi bob 👋');
    assert.equal(await page.inputValue('.cm-input'), '', 'the box empties after sending');
    const stored = await backend(page, () => window.__fakeChat.messages.map((m) => m.body));
    assert.deepEqual(stored, ['hi bob 👋']);
    await bobWrites(page, 'hey alice!');
    await page.waitForSelector('.cm-msg.theirs >> text=hey alice!');
    // away from the chat: a new message counts as unread on the list and on the header
    await page.click('.chat-back');
    assert.equal(await screen(page), 'friends', 'Back returns to where the chat was started from');
    await page.click('.chat-back');
    await page.click('.chat-close');
    await bobWrites(page, 'you there?');
    await page.waitForFunction(() => document.querySelector('#hamburger .chat-badge').textContent === '1');
    await openChat(page);
    await page.waitForSelector('.chat-row.has-unread .chat-unread >> text=1');
    assert.match(await page.textContent('.chat-row .chat-row-preview'), /you there\?/);
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg.theirs >> text=you there?');
    await page.waitForFunction(() => document.querySelector('#hamburger .chat-badge').hidden, null, { timeout: 4000 });
    assert.deepEqual(errors, []);
  });

  test('when live updates cannot connect, new messages still arrive (checked every few seconds)', async () => {
    const { page, errors } = await chatApp(env, { seed: { live: false } });
    await signIn(page);
    const cid = await backend(page, () => window.__fakeChat.as('alice').rpc('start_dm', { p_user: window.__fakeChat.idOf('bob') }));
    await backend(page, () => window.__fakeChat.as('bob').rpc('send_message', { p_conversation: [...window.__fakeChat.convos.keys()][0], p_body: 'first' }));
    await page.evaluate(() => {});
    await page.click('.chat-friends-btn');
    await page.click('.chat-back');
    await page.waitForSelector(`.chat-row[data-id="${cid}"]`, { timeout: 15000 });
    await page.click(`.chat-row[data-id="${cid}"]`);
    await page.waitForSelector('.cm-msg >> text=first');
    await backend(page, (c) => window.__fakeChat.as('bob').rpc('send_message', { p_conversation: c, p_body: 'polled in' }), cid);
    await page.waitForSelector('.cm-msg >> text=polled in', { timeout: 8000 });
    assert.deepEqual(errors, []);
  });

  test('messages are text only: markup someone types is shown, never run', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    await bobWrites(page, '<img src=x onerror="window.__pwned=1"><b>bold?</b>');
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg.theirs');
    const r = await page.evaluate(() => ({ img: document.querySelectorAll('.cm-list img, .cm-list b').length, text: document.querySelector('.cm-msg.theirs .cm-text').textContent, pwned: !!window.__pwned }));
    assert.deepEqual(r, { img: 0, text: '<img src=x onerror="window.__pwned=1"><b>bold?</b>', pwned: false });
    assert.deepEqual(errors, []);
  });

  test('your own message can be deleted; someone else\'s can be reported', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    await bobWrites(page, 'rude words');
    await page.click('.chat-row');
    await page.fill('.cm-input', 'oops typo');
    await page.click('.cm-send');
    await page.waitForSelector('.cm-msg.mine:not(.is-pending) >> text=oops typo');
    await page.click('.cm-msg.mine:not(.is-pending) .cm-bubble');
    await page.click('.chat-sheet-item:has-text("Delete for everyone")');
    await page.click('.chat-dialog-buttons button:text-is("Delete")');
    await page.waitForSelector('.cm-msg.mine .cm-deleted >> text=Message deleted');
    await page.click('.cm-msg.theirs .cm-bubble');
    await page.waitForSelector('.chat-sheet');
    assert.equal(await page.locator('.chat-sheet-item:has-text("Delete")').count(), 0, 'no delete on other people\'s messages');
    await page.click('.chat-sheet-item:has-text("Report")');
    await page.fill('.chat-dialog input', 'not nice');
    await page.click('.chat-dialog-buttons button:text-is("Report")');
    await toast(page, /Reported/);
    const r = await backend(page, () => ({ deleted: window.__fakeChat.messages.filter((m) => m.deleted_at).length, reports: window.__fakeChat.reports.map((x) => x.reason) }));
    assert.deepEqual(r, { deleted: 1, reports: ['not nice'] });
    assert.deepEqual(errors, []);
  });

  test('groups: make one from friends, rename it, see who is in it, leave it', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    await page.click('.chat-new-btn');
    await inPanel(page, 'New group');
    await inPanel(page, 'Create group');
    await page.waitForFunction(() => /name/.test(document.querySelector('.chat-page .chat-error').textContent));
    await page.fill('.chat-page .chat-input', 'Family');
    await inPanel(page, 'Create group');
    await page.waitForFunction(() => /at least one/.test(document.querySelector('.chat-page .chat-error').textContent));
    await page.check('.chat-pick:has-text("Bob W") input');
    await page.check('.chat-pick:has-text("carol") input');
    await inPanel(page, 'Create group');
    await page.waitForSelector('.chat-panel[data-screen=conversation]');
    assert.equal(await title(page), 'Family');
    await backend(page, () => { const f = window.__fakeChat; const g = [...f.convos.values()].find((c) => c.is_group); f.as('carol').rpc('send_message', { p_conversation: g.id, p_body: 'hi fam' }); });
    await page.waitForSelector('.cm-msg.theirs >> text=hi fam');
    assert.equal(await page.textContent('.cm-msg.theirs .cm-sender'), 'carol', 'group messages say who wrote them');
    await page.click('.cm-info-btn');
    await page.waitForSelector('.chat-panel[data-screen=convo-info]');
    assert.equal(await page.locator('.chat-people .chat-person').count(), 3);
    await inPanel(page, 'Rename group');
    await page.fill('.chat-dialog input', 'The Fam');
    await page.click('.chat-dialog-buttons button:text-is("Rename")');
    await page.waitForSelector('.chat-info-name >> text=The Fam');
    await inPanel(page, 'Leave group');
    await page.click('.chat-dialog-buttons button:text-is("Leave")');
    await page.waitForSelector('.chat-panel[data-screen=home]');
    await toast(page, /left the group/);
    assert.equal(await page.locator('.chat-row').count(), 0);
    const owner = await backend(page, () => { const f = window.__fakeChat; return f.members.filter((m) => m.role === 'owner').map((m) => f.profiles.get(m.user_id).username); });
    assert.deepEqual(owner, ['bob'], 'the group passed to the next member');
    assert.deepEqual(errors, []);
  });

  test('blocking from a chat stops the conversation and says why', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    await bobWrites(page, 'hello');
    await page.click('.chat-row');
    await page.click('.cm-info-btn');
    await page.click('.chat-page button:text-is("Block")');
    await page.click('.chat-dialog-buttons button:text-is("Block")');
    await toast(page, /blocked/);
    await page.click('.chat-back');
    await page.waitForSelector('.cm-notice:not([hidden])');
    assert.match(await page.textContent('.cm-notice'), /You blocked Bob W/);
    assert.equal(await page.isVisible('.cm-composer'), false);
    assert.match(await page.textContent('.cm-msg.theirs'), /Message from someone you blocked/);
    assert.deepEqual(errors, []);
  });

  test('send art from the picture view: sign in first if needed, pick a friend, it arrives as art', async () => {
    const { page, errors } = await chatApp(env, { clipboard: true });
    await page.click('.card[data-id="cat-1"] .card-title');
    await page.waitForSelector('#lightbox.open');
    await page.click('#lb-send');
    await page.waitForSelector('.chat-auth');
    assert.match(await page.textContent('.chat-auth'), /Sign in to send “Sleepy cat”/);
    await page.fill('.chat-form input[name=username]', 'alice');
    await page.fill('.chat-form input[name=password]', PASS.alice);
    await page.click('.chat-form button[type=submit]');
    await page.waitForSelector('.chat-panel[data-screen=share]');
    assert.match(await page.textContent('.chat-share-title'), /Sleepy cat/);
    await page.click('.chat-pick:has-text("Bob W")');
    await page.waitForSelector('.chat-panel[data-screen=conversation]');
    await toast(page, /Sent/);
    await page.waitForSelector('.cm-msg.mine .cm-art-title >> text=Sleepy cat');
    const sent = await backend(page, () => window.__fakeChat.messages.map((m) => ({ body: m.body, id: m.art_id, title: m.art_title, art: m.art_text })));
    assert.equal(sent.length, 1);
    assert.equal(sent[0].body, null);
    assert.equal(sent[0].id, 'cat-1');
    assert.equal(sent[0].title, 'Sleepy cat');
    assert.equal(sent[0].art, ' /\\_/\\\n( -.- )\n > ~ <'.replace(/ /g, ' '), 'the exact art text, game-safe spaces included');
    // Copy art from the chat copies it the gallery way (game-safe spaces)
    await page.click('.cm-art-copy');
    await page.waitForFunction(() => /Copied/.test(document.querySelector('.cm-art-copy').textContent));
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), sent[0].art);
    // and "Open in gallery" closes chat and shows the piece
    await page.click('.cm-art-actions >> text=Open in gallery');
    await page.waitForSelector('#chat-overlay', { state: 'hidden' });
    await page.waitForSelector('#lightbox.open');
    assert.equal(await page.textContent('#lb-title'), 'Sleepy cat');
    assert.deepEqual(errors, []);
  });

  test('Esc and the phone Back button step back through chat without leaving the site', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    await page.click('.chat-close');
    await page.click('.card[data-id="cat-1"] .card-title');
    await page.waitForSelector('#lightbox.open');
    await page.click('#lb-send');
    await page.waitForSelector('.chat-panel[data-screen=share]');
    await page.keyboard.press('Escape');
    assert.equal(await screen(page), 'home', 'Esc: one screen back');
    await page.keyboard.press('Escape');
    await page.waitForSelector('#chat-overlay', { state: 'hidden' });
    assert.equal(await page.locator('#lightbox.open').count(), 1, 'the picture view underneath stayed open');
    const url = page.url();
    await page.keyboard.press('Escape');
    await page.waitForSelector('#lightbox', { state: 'hidden' });
    await openChat(page);
    await page.click('.chat-settings-btn');
    await page.goBack();
    await page.waitForFunction(() => document.querySelector('.chat-panel').dataset.screen === 'home');
    assert.equal(await page.isVisible('#chat-overlay'), true, 'Back: one screen back, chat still open');
    await page.goBack();
    await page.waitForSelector('#chat-overlay', { state: 'hidden' });
    assert.equal(page.url(), url, 'still on the gallery');
    assert.ok(await page.locator('.grid .card').count() > 0);
    assert.deepEqual(errors, []);
  });

  test('a member already signed in on this device gets the unread badge without opening chat', async () => {
    const { page, errors } = await chatApp(env, { signedInAs: 'alice' });
    await page.waitForFunction(() => window.__fakeChat.channels.size > 0, null, { timeout: 10000 });
    await bobWrites(page, 'ping');
    await page.waitForFunction(() => document.querySelector('#hamburger .chat-badge').textContent === '1' && !document.querySelector('#hamburger .chat-badge').hidden, null, { timeout: 10000 });
    await openChat(page);
    await page.waitForSelector('.chat-panel[data-screen=home] .chat-row');
    assert.deepEqual(errors, []);
  });

  test('a login that stops working (e.g. password reset by an admin) lands on sign-in, with a note', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    await backend(page, () => {
      const s = JSON.parse(localStorage.getItem('sb-rqfmlniwobkvlenrqfjr-auth-token'));
      window.__fakeChat.revoked.add(s.access_token);
    });
    await page.click('.chat-friends-btn');
    await page.waitForSelector('.chat-auth', { timeout: 8000 });
    assert.match(await page.textContent('.chat-auth'), /signed out/i);
    assert.deepEqual(errors, []);
  });

  test('settings: change your name and password; sign out', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page, 'bob');
    await page.click('.chat-settings-btn');
    assert.equal(await page.locator('.chat-panel button:has-text("Open admin")').count(), 0, 'no admin section for members');
    await page.fill('.chat-page input[autocomplete=nickname]', 'Bobby');
    await inPanel(page, 'Save name');
    await toast(page, /Name saved/);
    const pws = page.locator('.chat-page input[type=password]');
    await pws.nth(0).fill('newpass99');
    await pws.nth(1).fill('different');
    await inPanel(page, 'Change password');
    await page.waitForFunction(() => /match/.test([...document.querySelectorAll('.chat-page .chat-error')].map((e) => e.textContent).join(' ')));
    await pws.nth(1).fill('newpass99');
    await inPanel(page, 'Change password');
    await toast(page, /Password changed/);
    const r = await backend(page, () => { const f = window.__fakeChat; return { name: f.profiles.get(f.idOf('bob')).display_name, pw: f.users.get(f.idOf('bob')).password }; });
    assert.deepEqual(r, { name: 'Bobby', pw: 'newpass99' });
    await inPanel(page, 'Sign out of chat');
    await page.click('.chat-dialog-buttons button:text-is("Sign out")');
    await page.waitForSelector('.chat-auth');
    assert.equal(await page.evaluate((k) => localStorage.getItem(k), STORE), null, 'the login is gone from this device');
    const scopes = await backend(page, () => window.__fakeChat.calls.filter((c) => c.name === 'auth.signOut').map((c) => c.scope));
    assert.deepEqual(scopes, ['local'], 'only this device is signed out (other phones stay signed in)');
    assert.doesNotMatch(await page.textContent('.chat-auth'), /You were signed out/, 'no "signed out on you" note after choosing to sign out');
    assert.deepEqual(errors, []);
  });

  test('admin: invite codes, password reset and removing a member', async () => {
    const { page, errors } = await chatApp(env, { clipboard: true });
    await signIn(page);
    await page.click('.chat-settings-btn');
    await inPanel(page, 'Open admin');
    await page.waitForSelector('.chat-panel[data-screen=admin]');
    await page.fill('.chat-admin-pane input', 'for my sister');
    await inPanel(page, 'Make an invite code');
    await page.waitForSelector('.chat-invite-code');
    const code = (await page.textContent('.chat-invite-code')).replace('-', '');
    assert.match(code, /^[A-HJ-NP-Z2-9]{8}$/);
    await inPanel(page, 'Copy invite message');
    const msg = await page.evaluate(() => navigator.clipboard.readText());
    assert.match(msg, /frostline-art\.netlify\.app/);
    assert.ok(msg.includes(`${code.slice(0, 4)}-${code.slice(4)}`), 'the message carries the code');
    assert.match(await page.textContent('.chat-admin-pane'), /for my sister/);
    await page.click('.chat-seg-btn >> text=Members');
    await page.waitForSelector('.chat-person:has-text("@dave")');
    await page.click('.chat-person:has-text("@bob") button:text-is("Password")');
    await page.fill('.chat-dialog input', 'short');
    await page.click('.chat-dialog-buttons button:text-is("Set password")');
    await page.waitForFunction(() => /8 characters/.test(document.querySelector('.chat-dialog .chat-error').textContent));
    await page.fill('.chat-dialog input', 'temp-pass-123');
    await page.click('.chat-dialog-buttons button:text-is("Set password")');
    await toast(page, /tell @bob/);
    await page.click('.chat-person:has-text("@dave") button:text-is("Remove")');
    await page.click('.chat-dialog-buttons button:text-is("Remove member")');
    await toast(page, /@dave was removed/);
    await page.waitForFunction(() => !/@dave/.test(document.querySelector('.chat-admin-pane').textContent));
    const r = await backend(page, () => { const f = window.__fakeChat; return { bobPw: f.users.get(f.idOf('bob')).password, dave: f.idOf('dave') }; });
    assert.deepEqual(r, { bobPw: 'temp-pass-123', dave: null });
    assert.equal(await page.locator('.chat-person:has-text("@alice") button:text-is("Remove")').count(), 0, 'an admin cannot remove themselves');
    assert.equal(await page.locator('.chat-person:has-text("@alice") button:text-is("Remove admin")').count(), 0, 'the only admin cannot step down');
    assert.deepEqual(errors, []);
  });

  test('reopening chat on a conversation shows what arrived meanwhile, and counts it as read', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    await bobWrites(page, 'first');
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg >> text=first');
    await page.click('.chat-close');
    await bobWrites(page, 'while you were away');
    await page.waitForFunction(() => document.querySelector('#hamburger .chat-badge').textContent === '1');
    await openChat(page);
    assert.equal(await screen(page), 'conversation', 'chat reopens on the conversation you left');
    await page.waitForSelector('.cm-msg >> text=while you were away', { timeout: 2500 });
    await page.waitForFunction(() => document.querySelector('#hamburger .chat-badge').hidden, null, { timeout: 3000 });
    assert.deepEqual(errors, []);
  });

  test('coming back to the tab marks a message that arrived while it was hidden as read', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    await bobWrites(page, 'hello');
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg >> text=hello');
    const setHidden = (hidden) => page.evaluate((hd) => {
      Object.defineProperty(document, 'hidden', { value: hd, configurable: true });
      Object.defineProperty(document, 'visibilityState', { value: hd ? 'hidden' : 'visible', configurable: true });
      document.dispatchEvent(new Event('visibilitychange'));
    }, hidden);
    await setHidden(true);
    await bobWrites(page, 'are you there');
    // a hidden tab doesn't fetch the open chat (saves data); the badge still counts it
    await page.waitForFunction(() => document.querySelector('#hamburger .chat-badge').textContent === '1', null, { timeout: 4000 });
    await setHidden(false);
    await page.waitForSelector('.cm-msg >> text=are you there', { timeout: 4000 });
    await page.waitForFunction(() => document.querySelector('#hamburger .chat-badge').hidden, null, { timeout: 4000 });
    assert.deepEqual(errors, []);
  });

  test('a slow reply never moves you: tap a friend, press Back before it answers', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    await backend(page, () => { window.__fakeChat.delay.start_dm = 700; });
    await page.click('.chat-new-btn');
    await page.click('.chat-pick:has-text("Bob W")');
    await page.click('.chat-back');
    assert.equal(await screen(page), 'home');
    await page.waitForTimeout(1200);
    assert.equal(await screen(page), 'home', 'still on the chats list');
    assert.equal(await page.isVisible('.chat-back'), false, 'and nothing was stacked on top of it');
    assert.deepEqual(errors, []);
  });

  test('joining, when the automatic sign-in fails, sends you to Sign in (the invite is not wasted again)', async () => {
    const { page, errors } = await chatApp(env);
    await openChat(page);
    await page.click('.chat-seg-btn >> text=I have a code');
    await page.fill('.chat-form input[name=invite]', 'JOINME23');
    await page.fill('.chat-form input[name=username]', 'erin');
    await page.fill('.chat-form input[name=new-password]', 'erinpass1');
    await backend(page, () => { window.__fakeChat.failNext.set('auth.signIn', {}); });
    await page.click('.chat-form button[type=submit]');
    await page.waitForSelector('.chat-note >> text=Your account is ready');
    assert.equal(await page.getAttribute('.chat-seg-btn:has-text("Sign in")', 'aria-selected'), 'true');
    assert.equal(await page.inputValue('.chat-form input[name=username]'), 'erin', 'username filled in');
    await page.fill('.chat-form input[name=password]', 'erinpass1');
    await page.click('.chat-form button[type=submit]');
    await page.waitForSelector('.chat-panel[data-screen=home]');
    assert.deepEqual(errors, []);
  });

  test('after a long time away, every message that arrived shows (not just the newest page)', async () => {
    const { page, errors } = await chatApp(env, { seed: { live: false } });
    await signIn(page);
    const cid = await bobWrites(page, 'start');
    await page.waitForSelector('.chat-row', { timeout: 15000 });
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg >> text=start');
    await page.click('.chat-close');
    await backend(page, (c) => { const bob = window.__fakeChat.as('bob'); for (let i = 1; i <= 70; i++) bob.rpc('send_message', { p_conversation: c, p_body: `catch-up ${i}` }); }, cid);
    await openChat(page);
    await page.waitForSelector('.cm-msg >> text="catch-up 70"');
    const texts = await page.$$eval('.cm-msg .cm-text', (els) => els.map((e) => e.textContent));
    for (const n of [1, 2, 20, 21, 50, 69, 70]) assert.ok(texts.includes(`catch-up ${n}`), `message ${n} is there`);
    assert.equal(texts.length, 71);
    assert.deepEqual(errors, []);
  });

  test('closing chat drops a "send this art" that was never sent', async () => {
    const { page, errors } = await chatApp(env);
    await page.click('.card[data-id="cat-1"] .card-title');
    await page.waitForSelector('#lightbox.open');
    await page.click('#lb-send');
    await page.waitForSelector('.chat-auth >> text=Sign in to send');
    await page.click('.chat-close');
    await page.keyboard.press('Escape');
    await page.waitForSelector('#lightbox', { state: 'hidden' });
    await openChat(page);
    await page.waitForSelector('.chat-auth');
    assert.doesNotMatch(await page.textContent('.chat-auth'), /Sign in to send/);
    assert.deepEqual(errors, []);
  });

  test('admins cannot reset or remove another admin until its admin rights are removed', async () => {
    const { page, errors } = await chatApp(env);
    await backend(page, () => { const f = window.__fakeChat; f.profiles.get(f.idOf('dave')).is_admin = true; });
    await signIn(page);
    await page.click('.chat-settings-btn');
    await inPanel(page, 'Open admin');
    await page.click('.chat-seg-btn >> text=Members');
    await page.click('.chat-person:has-text("@dave") button:text-is("Remove")');
    await page.click('.chat-dialog-buttons button:text-is("Remove member")');
    await toast(page, /remove their admin rights first/);
    assert.ok(await backend(page, () => !!window.__fakeChat.idOf('dave')), 'dave is still a member');
    assert.deepEqual(errors, []);
  });

  test('checking for new messages fetches only what changed (not the whole page again)', async () => {
    const { page, errors } = await chatApp(env, { seed: { live: false } });
    await signIn(page);
    const cid = await bobWrites(page, 'start');
    await page.waitForSelector('.chat-row', { timeout: 15000 });
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg >> text=start');
    await backend(page, (c) => window.__fakeChat.as('bob').rpc('send_message', { p_conversation: c, p_body: 'one more' }), cid);
    await page.waitForSelector('.cm-msg >> text=one more', { timeout: 8000 });
    await page.waitForTimeout(4500);   // another quiet check
    const calls = await backend(page, () => window.__fakeChat.calls.reduce((n, c) => { n[c.name] = (n[c.name] || 0) + 1; return n; }, {}));
    assert.equal(calls.get_messages, 1, 'the page of messages is loaded once');
    assert.ok(calls.get_message_changes >= 2, 'after that, only changes are fetched');
    const sent = await backend(page, () => window.__fakeChat.calls.filter((c) => c.name === 'get_message_changes').map((c) => c.args.p_after_seq));
    assert.ok(sent.every((n) => n > 0), 'always "changes after the last one I have"');
    assert.deepEqual(errors, []);
  });

  test('a deleted message disappears live through the small change signal', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    await bobWrites(page, 'oops wrong chat');
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg.theirs >> text=oops wrong chat');
    await backend(page, () => {
      const f = window.__fakeChat;
      const m = f.messages.find((x) => x.body === 'oops wrong chat');
      f.as('bob').rpc('delete_message', { p_message: m.id });
    });
    await page.waitForSelector('.cm-msg.theirs .cm-deleted >> text=Message deleted', { timeout: 4000 });
    assert.deepEqual(errors, []);
  });

  test('admin: one invite code for several people, and the "Room" numbers for the free plan', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    await page.click('.chat-settings-btn');
    await inPanel(page, 'Open admin');
    await page.waitForSelector('.chat-panel[data-screen=admin]');
    await page.selectOption('.chat-admin-pane select[aria-label="Who can use it"]', '5');
    await inPanel(page, 'Make an invite code');
    await page.waitForSelector('.chat-invite-card >> text=works for up to 5 people');
    const code = (await page.textContent('.chat-invite-code')).replace('-', '');
    for (const u of ['ana', 'ben']) {
      const r = await page.evaluate(async ([c, name]) => (await fetch('https://rqfmlniwobkvlenrqfjr.supabase.co/functions/v1/chat-account', {
        method: 'POST', body: JSON.stringify({ action: 'signup', invite: c, username: name, password: 'longenough1' }) })).status, [code, u]);
      assert.equal(r, 200, `${u} joined with the shared code`);
    }
    await page.click('.chat-seg-btn >> text=Members');
    await page.click('.chat-seg-btn >> text=Invites');
    await page.waitForSelector(`.chat-person:has-text("${code.slice(0, 4)}-${code.slice(4)}") >> text=used 2 of 5`);
    await page.click('.chat-seg-btn >> text=Room');
    await page.waitForSelector('.chat-meter');
    const room = await page.textContent('.chat-admin-pane');
    assert.match(room, /Plenty of room/);
    assert.match(room, /MB of 500 MB/);
    assert.match(room, /6 members/);
    assert.equal(await page.locator('.chat-meter-bar').count(), 3, 'storage, phones online at once, live updates');
    assert.match(room, /Phones online at once/);
    assert.match(room, /up to 200 phones get instant updates/);
    assert.match(room, /worst case/i, 'the live-updates figure says it is a worst case');
    assert.match(room, /Usage → Realtime messages/, 'and where to find the real count');
    assert.deepEqual(errors, []);
  });


  /* ---------------- wave 1 ---------------- */

  test('reactions: tap a message, pick 🔥; counts show; tap your chip to take it back; a friend\'s arrives live', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    await bobWrites(page, 'rally at nine');
    await page.click('.chat-row');
    await menuOn(page, 'rally at nine');
    assert.equal(await page.locator('.cm-react-pick').count(), 6, 'six reactions to pick from');
    await page.click('.cm-react-pick:text-is("🔥")');
    await page.waitForSelector('.cm-react-chip.is-mine:has-text("🔥1")');
    const id = await msgId(page, 'rally at nine');
    await backend(page, (m) => window.__fakeChat.as('bob').rpc('react', { p_message: m, p_emoji: '🔥' }), id);
    await page.waitForSelector('.cm-react-chip.is-mine:has-text("🔥2")', { timeout: 4000 });
    await page.click('.cm-react-chip:has-text("🔥2")');
    await page.waitForSelector('.cm-react-chip:not(.is-mine):has-text("🔥1")');
    assert.deepEqual(await backend(page, () => window.__fakeChat.reactions.map((r) => r.emoji)), ['🔥'], 'only bob\'s is left');
    await menuOn(page, 'rally at nine');
    await page.click('.chat-sheet-item:has-text("See who reacted")');
    await page.waitForSelector('.chat-reactors-row:has-text("Bob W")');
    assert.deepEqual(errors, []);
  });

  test('replies: Reply from the menu shows what you answer; the reply quotes it; tapping the quote jumps back to it', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    const cid = await bobWrites(page, 'who is leading the bear?');
    for (let i = 0; i < 25; i++) await say(page, 'bob', cid, `filler ${i}`);
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg >> text=filler 24');
    await page.$eval('.cm-scroll', (el) => { el.scrollTop = 0; });
    await menuOn(page, 'who is leading the bear?');
    await page.click('.chat-sheet-item:has-text("Reply")');
    await page.waitForSelector('.cm-reply-bar:not([hidden]) >> text=Replying to Bob W');
    await page.fill('.cm-input', 'me, at 21:00');
    await page.click('.cm-send');
    await page.waitForSelector('.cm-msg.mine:not(.is-pending) .cm-quote:has-text("who is leading the bear?")');
    assert.equal(await page.isVisible('.cm-reply-bar'), false, 'the reply bar closes after sending');
    const sent = await backend(page, () => window.__fakeChat.messages.find((m) => m.body === 'me, at 21:00'));
    assert.equal(sent.reply_to, await msgId(page, 'who is leading the bear?'));
    await page.$eval('.cm-scroll', (el) => { el.scrollTop = el.scrollHeight; });
    await page.click('.cm-msg.mine .cm-quote');
    await page.waitForSelector('.cm-msg.is-flash:has-text("who is leading the bear?")');
    assert.ok(await page.$eval('.cm-msg.is-flash', (el) => { const r = el.getBoundingClientRect(); return r.top >= 0 && r.bottom <= innerHeight; }), 'scrolled into view');
    await backend(page, (m) => window.__fakeChat.as('bob').rpc('delete_message', { p_message: m }), await msgId(page, 'who is leading the bear?'));
    await page.waitForSelector('.cm-msg.mine .cm-quote.is-gone >> text=Message deleted', { timeout: 4000 });
    assert.equal(await page.locator('.cm-msg.mine .cm-quote:has-text("who is leading the bear?")').count(), 0, 'the deleted text is gone from the quote too');
    assert.deepEqual(errors, []);
  });

  test('@mentions: suggestions in a group; a mention of you stands out and counts on the calm badge — group chatter does not', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    const gid = await aliceGroup(page);
    await say(page, 'bob', gid, 'just chatting');
    await say(page, 'carol', gid, 'also chatting');
    await page.click('.chat-close');
    await page.waitForFunction(() => document.querySelector('#btn-chat .chat-badge.is-dot') && !document.querySelector('#btn-chat .chat-badge').hidden, null, { timeout: 4000 });
    assert.equal(await headerBadge(page), null, 'group chatter alone puts no number on the menu button');
    await say(page, 'bob', gid, 'hey @alice can you lead?');
    await page.waitForFunction(() => document.querySelector('#hamburger .chat-badge').textContent === '1' && !document.querySelector('#hamburger .chat-badge').hidden, null, { timeout: 4000 });
    await openChat(page);
    await page.waitForSelector('.chat-row:has-text("Wolves") .chat-unread.is-mention:text-is("@1")');
    await page.click('.chat-row:has-text("Wolves")');
    await page.waitForSelector('.cm-msg.for-me .cm-mention.is-me:text-is("@alice")');
    await page.fill('.cm-input', 'ok @ca');
    await page.waitForSelector('.cm-mention-pick:has-text("@carol")');
    assert.equal(await page.locator('.cm-mention-pick:has-text("@alice")').count(), 0, 'you are not suggested to yourself');
    await page.click('.cm-mention-pick:has-text("@carol")');
    assert.equal(await page.inputValue('.cm-input'), 'ok @carol ');
    await page.click('.cm-send');
    await page.waitForSelector('.cm-msg.mine:not(.is-pending) .cm-mention:text-is("@carol")');
    const m = await backend(page, () => window.__fakeChat.messages.find((x) => x.body === 'ok @carol'));
    assert.deepEqual(m.mentions, [await backend(page, () => window.__fakeChat.idOf('carol'))]);
    assert.deepEqual(errors, []);
  });

  test('pins: the group owner pins art; the pin bar opens the art kit, with Copy for WoS; members cannot pin', async () => {
    const { page, errors } = await chatApp(env, { clipboard: true });
    await signIn(page);
    const gid = await aliceGroup(page);
    await say(page, 'bob', gid, null, { p_art_id: 'wolf-1', p_art_title: 'Howling wolf', p_art_text: '  /\\_/\\\n ( o.o )' });
    await page.click('.chat-row:has-text("Wolves")');
    await page.waitForSelector('.cm-msg.has-art .cm-wos-pre');
    assert.equal(await page.$eval('.cm-wos', (el) => getComputedStyle(el).backgroundColor), 'rgb(197, 255, 197)', 'art shows on the WoS bubble colour');
    await page.click('.cm-msg.has-art .cm-art-title');
    await page.waitForSelector('.chat-sheet-wrap.open');
    await page.click('.chat-sheet-item:has-text("Pin to the top")');
    await page.waitForSelector('.cm-pinbar:not([hidden]) >> text=1 pinned');
    await page.click('.cm-pinbar');
    await page.waitForSelector('.chat-pin .cm-wos-pre');
    await page.click('.chat-pin .cm-art-copy');
    await toast(page, /Copied — paste it in WoS chat/);
    const clip = await page.evaluate(() => navigator.clipboard.readText());
    assert.ok(clip.includes(' ') && clip.includes('( o.o )'.replace(/ /g, ' ')), 'copied with game-safe spaces');
    await page.keyboard.press('Escape');
    // a plain member of the group sees no Pin
    const id = await backend(page, () => window.__fakeChat.messages.find((m) => m.art_id === 'wolf-1').id);
    const refused = await backend(page, (m) => { try { window.__fakeChat.as('carol').rpc('pin_message', { p_message: m, p_on: false }); return null; } catch (e) { return e.message; } }, id);
    assert.match(refused, /owner or leaders/);
    assert.deepEqual(errors, []);
  });

  test('art drawer: 🎨 opens Favorites first, search finds art, Send puts it in the chat as a WoS bubble; Recent remembers it', async () => {
    const { page, errors } = await chatApp(env, { likes: ['cat-1'] });
    await signIn(page);
    await bobWrites(page, 'send me something');
    await page.click('.chat-row');
    await page.click('.cm-art-btn');
    await page.waitForSelector('.cm-drawer .cm-drawer-tab.is-on:has-text("Favorites (1)")');
    assert.deepEqual(await page.$$eval('.cm-drawer-tile .cm-drawer-name', (els) => els.map((e) => e.textContent)), ['Sleepy cat']);
    await page.fill('.cm-drawer-search', 'wolf');
    await page.waitForSelector('.cm-drawer-tile:has-text("Howling wolf")');
    assert.equal(await page.locator('.cm-drawer-tile').count(), 1);
    assert.equal(await page.isDisabled('.cm-drawer-foot button'), true, 'nothing chosen yet');
    await page.click('.cm-drawer-tile:has-text("Howling wolf")');
    await page.click('.cm-drawer-foot button:has-text("Send “Howling wolf”")');
    await page.waitForSelector('.cm-msg.mine:not(.is-pending) .cm-art-title:has-text("Howling wolf")');
    const sent = await backend(page, () => window.__fakeChat.messages.find((m) => m.art_id === 'wolf-1'));
    assert.equal(sent.art_title, 'Howling wolf');
    await page.click('.cm-art-btn');
    await page.click('.cm-drawer-tab:has-text("Recent")');
    assert.deepEqual(await page.$$eval('.cm-drawer-tile .cm-drawer-name', (els) => els.map((e) => e.textContent)), ['Howling wolf']);
    await page.click('.cm-drawer-tab:text-is("All")');
    assert.ok((await page.locator('.cm-drawer-tile').count()) >= 4, 'All shows the whole gallery');
    assert.deepEqual(errors, []);
  });

  test('outbox: a message shows at once, waits through bad signal, sends by itself — and never arrives twice', async () => {
    const { page, errors } = await chatApp(env, { init: [{ fn: () => { window.__frostlineChatTimeouts = { send: 800 }; } }] });
    await signIn(page);
    await bobWrites(page, 'hello');
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg >> text=hello');
    // no signal at all: it shows at once, then says it is waiting, then goes by itself
    await backend(page, () => { window.__fakeChat.hang.add('send_message'); });
    await page.fill('.cm-input', 'are you there?');
    await page.click('.cm-send');
    await page.waitForSelector('.cm-msg.is-pending >> text=are you there?', { timeout: 500 });
    assert.equal(await page.inputValue('.cm-input'), '', 'the box is ready for the next message');
    await page.waitForSelector('.cm-msg.is-waiting >> text=Waiting for signal', { timeout: 3000 });
    await backend(page, () => { window.__fakeChat.hang.delete('send_message'); });
    await page.waitForSelector('.cm-msg.mine:not(.is-pending) >> text=are you there?', { timeout: 6000 });
    // the database got it but the answer was lost: the retry hands back the same message
    await backend(page, () => { window.__fakeChat.loseReply.add('send_message'); });
    await page.fill('.cm-input', 'second try');
    await page.click('.cm-send');
    await page.waitForSelector('.cm-msg.mine:not(.is-pending) >> text=second try', { timeout: 6000 });
    await page.waitForFunction(() => !document.querySelector('.cm-msg.is-pending'), null, { timeout: 6000 });
    await page.waitForTimeout(2500);   // the outbox's retry has run by now
    for (const body of ['are you there?', 'second try']) {
      assert.equal(await page.locator(`.cm-msg .cm-text:text-is("${body}")`).count(), 1, `"${body}" shown once`);
      assert.equal(await backend(page, (b) => window.__fakeChat.messages.filter((m) => m.body === b).length, body), 1, `"${body}" stored once`);
    }
    // a message the chat refuses says so, with Try again / Delete
    await backend(page, () => { window.__fakeChat.failNext.set('send_message', { message: 'Messages can be up to 2000 characters', code: '22001' }); });
    await page.fill('.cm-input', 'refused one');
    await page.click('.cm-send');
    await page.waitForSelector('.cm-msg.is-failed >> text=Not sent: Messages can be up to 2000 characters');
    await page.click('.cm-msg.is-failed button:text-is("Try again")');
    await page.waitForSelector('.cm-msg.mine:not(.is-pending) >> text=refused one');
    assert.deepEqual(errors, []);
  });

  test('outbox and drafts survive closing the app: unsent text comes back, a waiting message sends after reopening', async () => {
    const { page, errors } = await chatApp(env, { seed: { persist: true } });
    await signIn(page);
    await bobWrites(page, 'hi');
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg >> text=hi');
    // no signal: this one stays in the outbox
    await backend(page, () => { window.__fakeChat.hang.add('send_message'); });
    await page.fill('.cm-input', 'sent with no signal');
    await page.click('.cm-send');
    await page.waitForSelector('.cm-msg.is-pending >> text=sent with no signal');
    await page.fill('.cm-input', 'half-typed thought');
    await page.waitForTimeout(600);
    // leaving the chat and coming back keeps the draft
    await page.click('.chat-back');
    await page.click('.chat-row');
    assert.equal(await page.inputValue('.cm-input'), 'half-typed thought', 'the draft is back after leaving the chat');
    assert.equal(await backend(page, () => window.__fakeChat.messages.filter((m) => m.body === 'sent with no signal').length), 0);
    // the phone closes the app; later it opens again with signal
    await page.reload({ waitUntil: 'load' });
    await page.waitForSelector('.grid .card');
    await page.waitForFunction(() => window.__fakeChat.messages.some((m) => m.body === 'sent with no signal'), null, { timeout: 8000 });
    await openChat(page);
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg.mine:not(.is-pending) >> text=sent with no signal');
    assert.equal(await page.locator('.cm-msg >> text=sent with no signal').count(), 1, 'sent once, shown once');
    assert.equal(await page.inputValue('.cm-input'), 'half-typed thought', 'and the draft survived closing the app');
    // signing out on purpose leaves nothing of yours on the phone
    await page.click('.chat-back');
    await page.click('.chat-settings-btn');
    await page.click('button:has-text("Sign out of chat")');
    await page.click('.chat-dialog-buttons button:text-is("Sign out")');
    await page.waitForSelector('.chat-auth');
    const left = await page.evaluate(() => Object.keys(localStorage).filter((k) => /^frostline:chat-/.test(k)));
    assert.deepEqual(left, [], 'outbox, drafts and recent art are wiped');
    assert.deepEqual(errors, []);
  });

  /* A phone whose storage is full. sessionStorage '__fullStorage' (survives reloads in the tab):
   *   'art' — the outbox can't be saved while it holds art itself (only small copies fit);
   *   'all' — nothing of the chat's outbox or Recent art list can be saved at all. */
  const fullStorage = {
    fn: () => {
      const real = Storage.prototype.setItem;
      Storage.prototype.setItem = function setItem(k, v) {
        if (this === window.localStorage) {
          const mode = window.sessionStorage.getItem('__fullStorage');
          if (mode && /^frostline:chat-(outbox|recent-art):/.test(k) && (mode === 'all' || String(v).includes('"art":"'))) {
            throw new DOMException('The quota has been exceeded.', 'QuotaExceededError');
          }
        }
        return real.call(this, k, v);
      };
    },
  };
  const setFull = (page, mode) => page.evaluate((m) => (m ? sessionStorage.setItem('__fullStorage', m) : sessionStorage.removeItem('__fullStorage')), mode);
  const savedOutbox = (page) => page.evaluate((k) => JSON.parse(localStorage.getItem(k) || 'null'), `frostline:chat-outbox:${ID.alice}`);

  test('storage full: gallery art waiting to send is kept by its id, survives closing the app, and arrives whole', async () => {
    const { page, errors } = await chatApp(env, { seed: { persist: true }, init: [fullStorage] });
    await signIn(page);
    await bobWrites(page, 'send me the wolf');
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg >> text=send me the wolf');
    await setFull(page, 'art');
    await backend(page, () => { window.__fakeChat.hang.add('send_message'); });
    await page.click('.cm-art-btn');
    await page.click('.cm-drawer-tab:text-is("All")');
    await page.click('.cm-drawer-tile:has-text("Howling wolf")');
    await page.click('.cm-drawer-foot button:has-text("Send “Howling wolf”")');
    await page.waitForSelector('.cm-msg.is-pending .cm-art-title:has-text("Howling wolf")');
    const saved = await savedOutbox(page);
    assert.equal(saved.length, 1, 'the waiting art message is on the phone');
    assert.deepEqual(saved[0].art, { id: 'wolf-1', title: 'Howling wolf', fromGallery: true }, 'kept by its gallery id, not dropped');
    assert.equal(await page.locator('.cm-not-kept').count(), 0, 'no warning: it is safe');
    // the phone closes the app; it opens again with signal (storage still full)
    await page.reload({ waitUntil: 'load' });
    await page.waitForSelector('.grid .card');
    await page.waitForFunction(() => window.__fakeChat.messages.some((m) => m.art_id === 'wolf-1'), null, { timeout: 8000 });
    const sent = await backend(page, () => window.__fakeChat.messages.find((m) => m.art_id === 'wolf-1'));
    const wolf = '  /\\_/\\\n ( o.o )\n  > ^ <'.replace(/ /g, '\u{A0}');
    assert.equal(sent.art_text, wolf, 'the whole art arrived, put back from the gallery');
    assert.equal(sent.art_title, 'Howling wolf');
    assert.equal(await savedOutbox(page), null, 'nothing left waiting');
    assert.deepEqual(errors, []);
  });

  test('storage full: nothing can be saved — the sender is told, an old saved copy cannot come back, and messages still send', async () => {
    const { page, errors } = await chatApp(env, { init: [fullStorage, { fn: () => { window.__frostlineChatTimeouts = { send: 800 }; } }] });
    await signIn(page);
    await bobWrites(page, 'hi');
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg >> text=hi');
    await backend(page, () => { window.__fakeChat.hang.add('send_message'); });
    await page.fill('.cm-input', 'first, saved fine');
    await page.click('.cm-send');
    await page.waitForSelector('.cm-msg.is-pending >> text=first, saved fine');
    assert.equal((await savedOutbox(page)).length, 1);
    await setFull(page, 'all');
    await page.fill('.cm-input', 'second, no room');
    await page.click('.cm-send');
    await page.waitForSelector('.cm-msg.is-pending >> text=second, no room');
    await toast(page, /storage is full/);
    assert.equal(await page.locator('.cm-msg.is-pending .cm-not-kept').count(), 2, 'every waiting message says it is not saved');
    assert.match(await page.textContent('.cm-not-kept'), /keep chat open until it sends/);
    assert.equal(await savedOutbox(page), null, 'the out-of-date copy is gone (it could bring back sent or deleted messages)');
    await backend(page, () => { window.__fakeChat.hang.delete('send_message'); });
    await page.waitForFunction(() => !document.querySelector('.cm-msg.is-pending'), null, { timeout: 8000 });
    for (const body of ['first, saved fine', 'second, no room']) {
      assert.equal(await backend(page, (b) => window.__fakeChat.messages.filter((m) => m.body === b).length, body), 1, `"${body}" sent once`);
    }
    assert.equal(await page.locator('.cm-not-kept').count(), 0);
    assert.deepEqual(errors, []);
  });

  test('storage full: art kept by id that has left the gallery says so instead of vanishing; other waiting art still sends', async () => {
    const { page, errors } = await chatApp(env, { seed: { persist: true } });
    await signIn(page);
    const cid = await bobWrites(page, 'hi');
    const at = new Date().toISOString();
    await page.evaluate(({ k, v }) => localStorage.setItem(k, JSON.stringify(v)), {
      k: `frostline:chat-outbox:${ID.alice}`,
      v: [
        { client_id: '11111111-1111-4111-8111-111111111111', convo: cid, body: null, art: { id: 'gone-1', title: 'Old dragon', fromGallery: true }, created_at: at, state: 'waiting' },
        { client_id: '22222222-2222-4222-8222-222222222222', convo: cid, body: 'and the cat', art: { id: 'cat-1', title: 'Sleepy cat', fromGallery: true }, created_at: at, state: 'waiting' },
      ],
    });
    await page.reload({ waitUntil: 'load' });
    await page.waitForSelector('.grid .card');
    await page.waitForFunction(() => window.__fakeChat.messages.some((m) => m.art_id === 'cat-1'), null, { timeout: 8000 });
    const cat = await backend(page, () => window.__fakeChat.messages.find((m) => m.art_id === 'cat-1'));
    assert.equal(cat.body, 'and the cat');
    assert.equal(cat.art_text, ' /\\_/\\\n( -.- )\n > ~ <'.replace(/ /g, '\u{A0}'));
    await openChat(page);
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg.is-failed >> text=Not sent: that art is no longer in the gallery');
    assert.equal(await page.textContent('.cm-msg.is-failed .cm-art-title'), '🎨 Old dragon');
    assert.equal(await backend(page, () => window.__fakeChat.messages.filter((m) => m.art_id === 'gone-1').length), 0);
    assert.deepEqual(errors, []);
  });

  test('opens at your first unread message with a "New messages" line; scrolled up, new ones show as "2 new ↓"', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    const cid = await bobWrites(page, 'old 0');
    for (let i = 1; i < 30; i++) await say(page, 'bob', cid, `old ${i}`);
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg >> text=old 29');
    await page.click('.chat-back');
    await page.click('.chat-close');
    for (let i = 0; i < 25; i++) await say(page, 'bob', cid, `new ${i}`);
    await page.waitForFunction(() => document.querySelector('#hamburger .chat-badge').textContent === '25', null, { timeout: 4000 });
    await openChat(page);
    await page.click('.chat-row');
    await page.waitForSelector('.cm-new-divider');
    const at = await page.evaluate(() => {
      const d = document.querySelector('.cm-new-divider');
      const next = d.nextElementSibling;
      const box = document.querySelector('.cm-scroll').getBoundingClientRect();
      const r = d.getBoundingClientRect();
      return { first: next.textContent, visible: r.top >= box.top - 1 && r.bottom <= box.bottom };
    });
    assert.match(at.first, /new 0/, 'the line sits right before the first unread message');
    assert.equal(at.visible, true, 'and the chat opens there, not at the bottom');
    await say(page, 'bob', cid, 'fresh 1');
    await say(page, 'bob', cid, 'fresh 2');
    await page.waitForSelector('.cm-new-pill:not([hidden]):text-is("2 new ↓")', { timeout: 4000 });
    await page.click('.cm-new-pill');
    await page.waitForFunction(() => { const s = document.querySelector('.cm-scroll'); return s.scrollHeight - s.scrollTop - s.clientHeight < 80; });
    await page.waitForSelector('.cm-new-pill', { state: 'hidden' });
    assert.deepEqual(errors, []);
  });

  /* ---------------- wave 0 review fixes ---------------- */

  test('a message that arrives while the chat is still loading shows right away (not 20 s later)', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    const cid = await bobWrites(page, 'first');
    await backend(page, () => { window.__fakeChat.delay.get_messages = 900; });
    await page.click('.chat-row');
    await page.waitForTimeout(200);
    await say(page, 'bob', cid, 'during the load');
    await page.waitForSelector('.cm-msg >> text=during the load', { timeout: 3000 });
    assert.deepEqual(errors, []);
  });

  test('"Show earlier messages" never makes you miss a newer change', async () => {
    const { page, errors } = await chatApp(env, { seed: { live: false } });
    await signIn(page);
    const cid = await bobWrites(page, 'm 0');
    for (let i = 1; i < 60; i++) await say(page, 'bob', cid, `m ${i}`);
    await backend(page, (c) => window.__fakeChat.as('alice').rpc('mark_read', { p_conversation: c }), cid);   // read it all, so it opens at the bottom
    await page.waitForSelector('.chat-row', { timeout: 15000 });
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg >> text=m 59');
    await page.waitForTimeout(4500);         // a quiet check, so the next one is a few seconds away
    await say(page, 'bob', cid, 'brand new');              // change N+1 (not fetched yet)
    await backend(page, (m) => window.__fakeChat.as('bob').rpc('react', { p_message: m, p_emoji: '👍' }), await msgId(page, 'm 3'));   // N+2, on old history
    await page.click('.cm-older');
    await page.waitForSelector('.cm-msg >> text=m 3');
    await page.waitForSelector('.cm-msg >> text=brand new', { timeout: 9000 });
    assert.deepEqual(errors, []);
  });

  test('a message deleted while older history is loading stays deleted', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    const cid = await bobWrites(page, 'old secret');
    for (let i = 1; i < 60; i++) await say(page, 'bob', cid, `x ${i}`);
    await backend(page, (c) => window.__fakeChat.as('alice').rpc('mark_read', { p_conversation: c }), cid);   // read it all, so it opens at the bottom
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg >> text=x 59');
    await backend(page, () => { window.__fakeChat.delay.get_messages = 900; });
    await page.click('.cm-older');
    await page.waitForTimeout(150);
    await backend(page, (m) => window.__fakeChat.as('bob').rpc('delete_message', { p_message: m }), await msgId(page, 'old secret'));
    await page.waitForSelector('.cm-msg .cm-text:text-is("x 1")');
    await page.waitForTimeout(400);
    assert.equal(await page.locator('.cm-msg >> text=old secret').count(), 0, 'the deleted text never comes back');
    assert.ok(await page.locator('.cm-msg .cm-deleted').count() >= 1);
    assert.deepEqual(errors, []);
  });

  test('one stuck catch-up request does not hold up the chat for good', async () => {
    const { page, errors } = await chatApp(env, { init: [{ fn: () => { window.__frostlineChatTimeouts = { changes: 1500 }; } }] });
    await signIn(page);
    const cid = await bobWrites(page, 'start');
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg >> text=start');
    await backend(page, () => { window.__fakeChat.hang.add('get_message_changes'); });
    await say(page, 'bob', cid, 'while stuck');
    await page.waitForTimeout(500);
    await backend(page, () => { window.__fakeChat.hang.delete('get_message_changes'); });
    await say(page, 'bob', cid, 'after');
    await page.waitForSelector('.cm-msg >> text=after', { timeout: 5000 });
    await page.waitForSelector('.cm-msg >> text=while stuck');
    assert.deepEqual(errors, []);
  });


  /* ---------------- wave 2, step 1: ranks ---------------- */

  test('ranks: the owner taps a person to make them a leader; chips show who is owner and leader', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    const gid = await aliceGroup(page);
    await say(page, 'bob', gid, 'hi from bob');
    await page.click('.chat-row:has-text("Wolves")');
    await page.waitForSelector('.cm-msg >> text=hi from bob');
    await page.click('.cm-info-btn');
    await page.waitForSelector('.chat-person:has-text("Alice") .chat-rank.is-owner:text-is("owner")');
    await page.click('.chat-person.is-tappable:has-text("Bob W")');
    await page.waitForSelector('.chat-sheet-wrap.open');
    assert.deepEqual(await page.$$eval('.chat-sheet-item span:last-child', (els) => els.map((e) => e.textContent)),
      ['Make leader', 'Hand the group over', 'Remove from group']);
    await page.click('.chat-sheet-item:has-text("Make leader")');
    await toast(page, /Bob W is now a leader/);
    await page.waitForSelector('.chat-person:has-text("Bob W") .chat-rank.is-leader');
    assert.equal(await page.locator('.chat-person.is-tappable:has-text("Alice")').count(), 0, 'you cannot act on yourself');
    await page.click('.chat-back');
    await say(page, 'bob', gid, 'leading now');
    await page.waitForSelector('.cm-sender:has-text("Bob W") .chat-rank.is-leader');
    assert.equal(await backend(page, (g) => window.__fakeChat.members.find((m) => m.conversation_id === g && m.user_id === window.__fakeChat.idOf('bob')).role, gid), 'leader');
    assert.deepEqual(errors, []);
  });

  test('a leader adds a friend, removes a member and deletes a member\'s message (kept in the group log) — never the owner\'s', async () => {
    const { page, errors } = await chatApp(env);
    const gid = await backend(page, () => {
      const f = window.__fakeChat;
      const g = f.as('alice').rpc('create_group', { p_name: 'Wolves', p_members: [f.idOf('bob'), f.idOf('carol')] });
      f.as('alice').rpc('set_group_role', { p_conversation: g, p_user: f.idOf('bob'), p_role: 'leader' });
      f.befriend('bob', 'dave');
      f.as('alice').rpc('send_message', { p_conversation: g, p_body: 'owner rules' });
      f.as('carol').rpc('send_message', { p_conversation: g, p_body: 'rude words' });
      return g;
    });
    await signIn(page, 'bob');
    await page.click('.chat-row:has-text("Wolves")');
    await page.waitForSelector('.cm-msg >> text=rude words');
    await menuOn(page, 'owner rules');
    assert.equal(await page.locator('.chat-sheet-item:has-text("Delete")').count(), 0, 'no delete on the owner\'s message');
    await page.keyboard.press('Escape');
    await menuOn(page, 'rude words');
    await page.click('.chat-sheet-item:has-text("Delete (as leader)")');
    assert.match(await page.textContent('.chat-dialog-msg'), /A copy stays in the group log/);
    await page.click('.chat-dialog-buttons button:text-is("Delete")');
    await page.waitForSelector('.cm-msg.theirs .cm-deleted >> text=Message deleted');
    await page.click('.cm-info-btn');
    await page.waitForSelector('.chat-person:has-text("Alice") .chat-rank.is-owner');
    assert.equal(await page.locator('.chat-person.is-tappable:has-text("Alice")').count(), 0, 'a leader cannot act on the owner');
    await page.click('.chat-person.is-tappable:has-text("carol")');
    assert.deepEqual(await page.$$eval('.chat-sheet-item span:last-child', (els) => els.map((e) => e.textContent)), ['Remove from group']);
    await page.click('.chat-sheet-item:has-text("Remove from group")');
    await page.click('.chat-dialog-buttons button:text-is("Remove")');
    await toast(page, /Removed/);
    await page.waitForFunction(() => !document.querySelector('.chat-person:has(.chat-person-sub)') || ![...document.querySelectorAll('.chat-person-sub')].some((e) => e.textContent === '@carol'));
    await page.click('button:has-text("Add people")');
    await page.click('.chat-pick:has-text("Dave")');
    await page.click('.chat-page > button:has-text("Add")');
    await toast(page, /Added/);
    await page.click('button:has-text("Group log")');
    await page.waitForSelector('.chat-log-row');
    const log = await page.$$eval('.chat-log-row', (els) => els.map((e) => e.textContent));
    assert.ok(log.some((t) => /You added Dave/.test(t)), 'adds are logged');
    assert.ok(log.some((t) => /You removed carol/.test(t)), 'removals are logged');
    assert.ok(log.some((t) => /You deleted a message from carol/.test(t) && /rude words/.test(t)), 'the deleted text is kept as evidence');
    assert.ok(log.some((t) => /Alice made you a leader/.test(t)), 'rank changes are logged');
    assert.deepEqual(errors, []);
  });

  test('hand-over takes two steps (type their sign-in name); the old owner becomes a leader', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    const gid = await aliceGroup(page);
    await say(page, 'bob', gid, 'hello group');
    await page.click('.chat-row:has-text("Wolves")');
    await page.click('.cm-info-btn');
    await page.click('.chat-person.is-tappable:has-text("Bob W")');
    await page.click('.chat-sheet-item:has-text("Hand the group over")');
    assert.match(await page.textContent('.chat-dialog-msg'), /Bob W \(@bob\).*you become a leader/);
    await page.click('.chat-dialog-buttons button:text-is("Next")');
    await page.fill('.chat-dialog input', 'carol');
    await page.click('.chat-dialog-buttons button:text-is("Hand over")');
    await page.waitForSelector('.chat-dialog .chat-error >> text=That isn’t their sign-in name');
    await page.fill('.chat-dialog input', '@Bob');
    await page.click('.chat-dialog-buttons button:text-is("Hand over")');
    await toast(page, /Bob W is now the owner/);
    await page.waitForSelector('.chat-person:has-text("Bob W") .chat-rank.is-owner');
    await page.waitForSelector('.chat-person:has-text("Alice") .chat-rank.is-leader');
    assert.equal(await page.locator('button:has-text("Rename group")').count(), 0, 'the old owner has no owner buttons');
    assert.equal(await page.locator('.chat-person.is-tappable').count(), 1, 'as a leader, alice can still act on carol (a member) only');
    const roles = await backend(page, (g) => window.__fakeChat.members.filter((m) => m.conversation_id === g).map((m) => m.role).sort(), gid);
    assert.deepEqual(roles, ['leader', 'member', 'owner'], 'still exactly one owner');
    assert.deepEqual(errors, []);
  });


  /* ---------------- wave 1 review fixes ---------------- */

  test('two messages sent quickly while the first is still on its way both arrive, in order', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    await bobWrites(page, 'hi');
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg >> text=hi');
    await backend(page, () => { window.__fakeChat.delay.send_message = 700; });
    await page.fill('.cm-input', 'first');
    await page.click('.cm-send');
    await page.fill('.cm-input', 'second');
    await page.click('.cm-send');
    await page.waitForSelector('.cm-msg.mine:not(.is-pending) .cm-text:text-is("second")', { timeout: 6000 });
    const order = await backend(page, () => window.__fakeChat.messages.filter((m) => ['first', 'second'].includes(m.body)).map((m) => m.body));
    assert.deepEqual(order, ['first', 'second']);
    assert.deepEqual(errors, []);
  });

  test('Esc closes the @mention suggestions, not the chat', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    const gid = await aliceGroup(page);
    await say(page, 'bob', gid, 'hello');
    await page.click('.chat-row:has-text("Wolves")');
    await page.fill('.cm-input', 'hi @ca');
    await page.waitForSelector('.cm-mention-pick:has-text("@carol")');
    await page.keyboard.press('Escape');
    await page.waitForSelector('.cm-mentions', { state: 'hidden' });
    assert.equal(await screen(page), 'conversation', 'still in the chat');
    assert.equal(await page.inputValue('.cm-input'), 'hi @ca', 'and the text is untouched');
    assert.deepEqual(errors, []);
  });

  test('a reply whose original is deleted before it sends goes out as a plain message', async () => {
    const { page, errors } = await chatApp(env, { init: [{ fn: () => { window.__frostlineChatTimeouts = { send: 800 }; } }] });
    await signIn(page);
    await bobWrites(page, 'answer me');
    await page.click('.chat-row');
    await menuOn(page, 'answer me');
    await page.click('.chat-sheet-item:has-text("Reply")');
    await backend(page, () => { window.__fakeChat.hang.add('send_message'); });
    await page.fill('.cm-input', 'my answer');
    await page.click('.cm-send');
    await page.waitForSelector('.cm-msg.is-pending >> text=my answer');
    await backend(page, (m) => { const f = window.__fakeChat; f.as('bob').rpc('delete_message', { p_message: m }); f.hang.delete('send_message'); }, await msgId(page, 'answer me'));
    await page.waitForSelector('.cm-msg.mine:not(.is-pending) .cm-text:text-is("my answer")', { timeout: 8000 });
    assert.equal(await backend(page, () => window.__fakeChat.messages.find((m) => m.body === 'my answer').reply_to), null);
    assert.deepEqual(errors, []);
  });

  test('picking art in the drawer does not rebuild the grid or lose your place', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    await bobWrites(page, 'hi');
    await page.click('.chat-row');
    await page.click('.cm-art-btn');
    await page.waitForSelector('.cm-drawer-tile');
    const before = await page.$eval('.cm-drawer-tile', (el) => { el.dataset.marker = 'x'; return el.getBoundingClientRect().height; });
    assert.ok(before > 60, `tiles keep their height (${before}px)`);
    await page.click('.cm-drawer-tile');
    assert.equal(await page.$eval('.cm-drawer-tile.is-on', (el) => el.dataset.marker), 'x', 'the same tile, not a rebuilt one');
    assert.deepEqual(errors, []);
  });


  /* ---------------- wave 2, step 2: alliances ---------------- */

  /** An alliance "Wolves" [iCe] with alice as R5, and a live join link. Returns its code. */
  const allianceWithLink = (page, { approval = true, people = 100, days = 0 } = {}) => backend(page, (o) => {
    const f = window.__fakeChat;
    const g = f.makeAlliance('alice');
    const code = f.as('alice').rpc('make_join_link', { p_conversation: g, p_people: o.people, p_days: o.days, p_approval: o.approval });
    return { g, code };
  }, { approval, people, days });
  /** Open the site the way a join link does (a fresh page load with #join=CODE). */
  const openJoinLink = (page, code) => page.goto(`${page.url().split('#')[0].split('?')[0]}?via=link#join=${code}`, { waitUntil: 'load' });

  test('a join link: the code leaves the address bar at once; a new player joins in a few taps and waits to be let in', async () => {
    const { page, errors } = await chatApp(env, { seed: { persist: true } });
    const { code } = await allianceWithLink(page);
    await openJoinLink(page, code);
    await page.waitForSelector('.chat-panel[data-screen=join]');
    assert.equal(await page.evaluate(() => location.hash), '', 'the code is gone from the address bar (nothing can log it)');
    assert.match(await page.textContent('.chat-join-title'), /\[iCe\] Wolves · State 1234/);
    assert.match(await page.textContent('.chat-join'), /An R5\/R4 lets each person in/);
    await page.fill('input[name=game-name]', '김철수');
    const suggested = await page.inputValue('input[name=username]');
    assert.match(suggested, /^ice_\d{3}$/, `a sign-in name is made for a Korean name (${suggested})`);
    await page.fill('input[name=game-name]', 'Wolf Rider');
    assert.equal(await page.inputValue('input[name=username]'), 'wolf_rider', 'and follows the name as it is typed');
    await page.fill('input[name=new-password]', 'snowfall99');
    await page.click('.chat-join button[type=submit]');
    await page.waitForSelector('.chat-signin-card >> text=wolf_rider');
    await page.click('button:has-text("Continue")');
    await page.waitForSelector('.chat-panel[data-screen=waiting]');
    await page.waitForSelector('.chat-waiting-row >> text=[iCe] Wolves');
    const waiting = await backend(page, () => { const f = window.__fakeChat; const p = f.profiles.get(f.idOf('wolf_rider')); return { pending: p.pending, name: p.display_name, member: f.members.some((m) => m.user_id === p.id) }; });
    assert.deepEqual(waiting, { pending: true, name: 'Wolf Rider', member: false }, 'a waiting account is in nothing yet');
    // an R5/R4 lets them in; "Check again" takes them into chat
    await backend(page, () => { const f = window.__fakeChat; const g = [...f.convos.values()].find((c) => c.is_alliance).id; f.as('alice').rpc('decide_join_requests', { p_conversation: g, p_users: null, p_accept: true }); });
    await page.click('button:has-text("Check again")');
    await page.waitForSelector('.chat-panel[data-screen=home]');
    await page.waitForSelector('.chat-row:has-text("[iCe] Wolves")');
    assert.deepEqual(errors, []);
  });

  test('already on Frostline: the link joins in one tap (approval: waiting; no approval: straight into the chat)', async () => {
    const { page, errors } = await chatApp(env, { seed: { persist: true } });
    await signIn(page, 'bob');
    const { code } = await allianceWithLink(page);
    await openJoinLink(page, code);
    await page.waitForSelector('.chat-panel[data-screen=join-confirm]');
    await page.click('button:has-text("Join [iCe] Wolves")');
    await toast(page, /an R5\/R4 will let you in/);
    assert.equal(await backend(page, () => window.__fakeChat.joinRequests.filter((r) => r.status === 'pending').length), 1);
    // the R5 makes a link without approval: bob goes straight in
    const open = await backend(page, () => { const f = window.__fakeChat; const g = [...f.convos.values()].find((c) => c.is_alliance).id; return f.as('alice').rpc('make_join_link', { p_conversation: g, p_people: 5, p_days: 1, p_approval: false }); });
    // the site is already open in this tab: the link only changes the #… (no reload)
    await page.goto(`${page.url().split('#')[0]}#join=${open}`);
    await page.waitForSelector('.chat-panel[data-screen=join-confirm]');
    assert.equal(await page.evaluate(() => location.hash), '', 'the code leaves the address bar here too');
    assert.match(await page.textContent('.chat-join'), /You’ll go straight in/);
    await page.click('button:has-text("Join [iCe] Wolves")');
    await page.waitForSelector('.chat-panel[data-screen=conversation]');
    assert.match(await title(page), /\[iCe\] Wolves/);
    assert.deepEqual(errors, []);
  });

  test('R5/R4: a banner says who wants to join; let one in, decline one (with undo); the join link card copies a WoS-ready message', async () => {
    const { page, errors } = await chatApp(env, { clipboard: true });
    await signIn(page);
    const { g, code } = await allianceWithLink(page);
    await backend(page, (c) => { const f = window.__fakeChat; f.as('bob').rpc('request_join', { p_code: c }); f.as('carol').rpc('request_join', { p_code: c }); }, code);
    await say(page, 'alice', g, 'welcome all');
    await page.click('.chat-row:has-text("[iCe] Wolves")');
    await page.waitForSelector('.cm-askbar:not([hidden]) >> text=2 want to join · Review');
    await page.click('.cm-askbar');
    await page.waitForSelector('.chat-requests >> text=2 want to join');
    await page.click('.chat-request:has-text("@bob") button:text-is("Let in")');
    await toast(page, /Let in/);
    await page.click('.chat-request:has-text("@carol") button:text-is("Decline")');
    await page.click('.chat-dialog-buttons button:text-is("Decline")');
    await page.waitForSelector('.chat-request.is-declined:has-text("@carol")');
    await page.click('.chat-request.is-declined button:has-text("Let in after all")');
    await toast(page, /Let in/);
    const members = await backend(page, (gid) => window.__fakeChat.members.filter((m) => m.conversation_id === gid).map((m) => window.__fakeChat.profiles.get(m.user_id).username).sort(), g);
    assert.deepEqual(members, ['alice', 'bob', 'carol']);
    // the link card
    await page.waitForSelector('.chat-joinlink-card .chat-invite-code');
    assert.match(await page.textContent('.chat-joinlink-card'), /People: \d+ of 100 used · works until stopped · R5\/R4 let each person in/);
    await page.click('.chat-joinlink-card button:has-text("Copy message for WoS")');
    const clip = await page.evaluate(() => navigator.clipboard.readText());
    assert.match(clip, new RegExp(`#join=${code}`), 'the message has the link');
    assert.match(clip, new RegExp(`${code.slice(0, 4)}-${code.slice(4)}`), 'and the code, for games that don\'t make links tappable');
    // a new link stops the old one
    await page.click('.chat-joinlink button:text-is("New link")');
    await page.click('.chat-choice:text-is("50 people")');
    await page.click('.chat-choice:text-is("7 days")');
    await page.click('button:text-is("Make the link")');
    await page.click('.chat-dialog-buttons button:text-is("New link")');
    await page.waitForSelector('.chat-joinlink-card >> text=of 50 used');
    assert.ok(await backend(page, (c) => !!window.__fakeChat.invites.get(c).revoked_at, code), 'the old link stopped');
    assert.deepEqual(errors, []);
  });

  /* ---------------- wave 2, step 2: review fixes ---------------- */

  test('a join link survives the one-time reload of a first visit; closing chat lets it go', async () => {
    const { page, errors } = await chatApp(env, { seed: { persist: true } });
    const { code } = await allianceWithLink(page);
    await openJoinLink(page, code);
    await page.waitForSelector('.chat-panel[data-screen=join]');
    await page.reload({ waitUntil: 'load' });                      // what the offline cache does on a first visit
    await page.waitForSelector('.chat-panel[data-screen=join]');
    assert.match(await page.textContent('.chat-join-title'), /\[iCe\] Wolves/);
    assert.equal(await page.evaluate(() => location.hash), '', 'still nothing in the address bar');
    await page.keyboard.press('Escape');
    await page.waitForSelector('#chat-overlay', { state: 'hidden' });
    await page.reload({ waitUntil: 'load' });
    await page.waitForTimeout(1500);
    assert.equal(await page.isVisible('#chat-overlay'), false, 'closed chat: the link is not opened again');
    assert.deepEqual(errors, []);
  });

  test('"Let all N in" lets in exactly the people shown — not someone who asked a second later', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    const { g, code } = await allianceWithLink(page);
    await backend(page, (c) => { const f = window.__fakeChat; f.as('bob').rpc('request_join', { p_code: c }); f.as('carol').rpc('request_join', { p_code: c }); }, code);
    await say(page, 'alice', g, 'hello');
    await page.click('.chat-row:has-text("[iCe] Wolves")');
    await page.waitForSelector('.cm-askbar:not([hidden])');
    await page.click('.cm-askbar');
    await page.waitForSelector('.chat-requests >> text=2 want to join');
    await backend(page, (c) => window.__fakeChat.as('dave').rpc('request_join', { p_code: c }), code);   // asks while the list is up
    await page.click('.chat-requests button:text-is("Let all 2 in")');
    await page.click('.chat-dialog-buttons button:text-is("Let them in")');
    await toast(page, /Let 2 people in/);
    const st = await backend(page, (gid) => Object.fromEntries(window.__fakeChat.joinRequests.filter((r) => r.conversation_id === gid)
      .map((r) => [window.__fakeChat.profiles.get(r.user_id).username, r.status])), g);
    assert.deepEqual(st, { bob: 'approved', carol: 'approved', dave: 'pending' }, 'dave was not on the list shown, so he still waits');
    assert.deepEqual(errors, []);
  });

  test('a nearly full alliance: "Let all in" lets in who fits and says the alliance is full', async () => {
    const { page, errors } = await chatApp(env, { seed: { cap: 2 } });
    await signIn(page);
    const { g, code } = await allianceWithLink(page);
    await backend(page, (c) => { const f = window.__fakeChat; f.as('bob').rpc('request_join', { p_code: c }); f.as('carol').rpc('request_join', { p_code: c }); }, code);
    await say(page, 'alice', g, 'hello');
    await page.click('.chat-row:has-text("[iCe] Wolves")');
    await page.click('.cm-askbar');
    await page.click('.chat-requests button:text-is("Let all 2 in")');
    await page.click('.chat-dialog-buttons button:text-is("Let them in")');
    await toast(page, /Let 1 in — the alliance is full now/);
    await page.waitForSelector('.chat-requests >> text=1 wants to join');
    assert.deepEqual(errors, []);
  });

  test('already on Frostline: Back from a join link\'s one-tap screen goes to Chats, not out of chat', async () => {
    const { page, errors } = await chatApp(env, { seed: { persist: true } });
    await signIn(page, 'bob');
    const { code } = await allianceWithLink(page);
    await openJoinLink(page, code);
    await page.waitForSelector('.chat-panel[data-screen=join-confirm]');
    await page.evaluate(() => history.back());
    await page.waitForSelector('.chat-panel[data-screen=home]');
    assert.equal(await page.isVisible('#chat-overlay'), true);
    assert.deepEqual(errors, []);
  });

  test('a waiting account let in through a link without approval is a full member at once (no stale "waiting")', async () => {
    const users = [
      { id: ID.alice, username: 'alice', password: 'alicepass1', display_name: 'Alice', is_admin: true },
      { id: ID.dave, username: 'dave', password: 'davepass12', display_name: 'Dave', pending: true },
    ];
    const { page, errors } = await chatApp(env, { signedInAs: 'dave', seed: { users, friends: [], persist: true } });
    await page.waitForFunction(() => document.documentElement.dataset.chat === 'waiting', null, { timeout: 15000 });
    const open = await backend(page, () => {
      const f = window.__fakeChat;
      const g = f.makeAlliance('alice');
      return f.as('alice').rpc('make_join_link', { p_conversation: g, p_people: 5, p_days: 1, p_approval: false });
    });
    await openJoinLink(page, open);
    await page.waitForSelector('.chat-panel[data-screen=join-confirm]');
    await page.click('button:has-text("Join [iCe] Wolves")');
    await page.waitForSelector('.chat-panel[data-screen=conversation]');
    await page.fill('.cm-input', 'hi all');
    await page.click('.cm-send');
    await page.waitForFunction(() => window.__fakeChat.messages.some((m) => m.body === 'hi all'), null, { timeout: 10000 });
    await page.waitForFunction(() => document.documentElement.dataset.chat === 'member', null, { timeout: 15000 });
    assert.deepEqual(errors, []);
  });

  test('only the R5 sees the no-approval option, limited to 20 people and 2 days, with a warning', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    const { g } = await allianceWithLink(page);
    await say(page, 'alice', g, 'hi');
    await page.click('.chat-row:has-text("[iCe] Wolves")');
    await page.click('.cm-info-btn');
    await page.click('.chat-joinlink button:text-is("New link")');
    await page.click('.chat-more summary');
    await page.check('.chat-more input[type=checkbox]');
    await page.waitForSelector('.chat-open-warn:not([hidden])');
    assert.deepEqual(await page.$$eval('.chat-sheet .chat-choice', (els) => els.map((e) => e.textContent)), ['20 people', '1 day'], 'only small, short choices');
    await page.click('button:text-is("Make the link")');
    await page.click('.chat-dialog-buttons button:text-is("New link")');
    await page.waitForSelector('.chat-joinlink-card >> text=anyone with it gets in');
    assert.deepEqual(errors, []);
  });

  test('"I have a code" takes a whole pasted WoS message and opens the alliance\'s join screen', async () => {
    const { page, errors } = await chatApp(env, { seed: { persist: true } });
    const { code } = await allianceWithLink(page);
    await openChat(page);
    await page.click('.chat-seg-btn >> text=I have a code');
    await page.fill('.chat-form input[name=invite]', `[iCe] Kim: Join our [iCe] chat on Frostline: https://example.test/#join=${code} (or ☰ → Chat → I have a code)`);
    await page.fill('.chat-form input[name=username]', 'nora');
    await page.fill('.chat-form input[name=new-password]', 'norapass1');
    await page.click('.chat-form button[type=submit]');
    await page.waitForSelector('.chat-panel[data-screen=join]');
    assert.match(await page.textContent('.chat-join-title'), /\[iCe\] Wolves/);
    assert.deepEqual(errors, []);
  });

  test('admin: start an alliance with one code for its R5 (the admin never joins), then see it in the list', async () => {
    const { page, errors } = await chatApp(env, { seed: { persist: true }, clipboard: true });
    await signIn(page);
    await page.click('.chat-settings-btn');
    await inPanel(page, 'Open admin');
    await page.click('.chat-seg-btn >> text=Alliances');
    await page.fill('input[aria-label="Alliance name"]', 'Bears');
    await page.fill('input[aria-label^="Alliance tag"]', 'BrS');
    await page.fill('input[aria-label="State number"]', '777');
    await page.click('button:has-text("Make a code for its R5")');
    await page.waitForSelector('.chat-invite-card .chat-invite-code');
    const code = (await page.textContent('.chat-invite-card .chat-invite-code')).replace('-', '');
    await page.waitForSelector('.chat-person:has-text("[BrS] Bears · State 777") >> text=waiting for its R5');
    // bob (already a member) uses it and becomes R5
    await backend(page, (c) => window.__fakeChat.as('bob').rpc('request_join', { p_code: c }), code);
    await page.click('.chat-seg-btn >> text=Members');
    await page.click('.chat-seg-btn >> text=Alliances');
    await page.waitForSelector('.chat-alliance-row:has-text("[BrS] Bears · State 777") >> text=R5 Bob W (@bob)');
    const inIt = await backend(page, () => { const f = window.__fakeChat; const g = [...f.convos.values()].find((c) => c.alliance_tag === 'BrS'); return f.members.filter((m) => m.conversation_id === g.id).map((m) => m.user_id === f.idOf('alice')); });
    assert.deepEqual(inIt, [false], 'only the R5 is in it — not the admin');
    assert.deepEqual(errors, []);
  });

  test('an alliance\'s R5 can\'t just leave (hand over first); R5/R4 chips in alliances', async () => {
    const { page, errors } = await chatApp(env);
    await signIn(page);
    const { g } = await allianceWithLink(page);
    await backend(page, (gid) => { const f = window.__fakeChat; f.as('alice').rpc('add_group_members', { p_conversation: gid, p_members: [f.idOf('bob')] }); f.as('alice').rpc('set_group_role', { p_conversation: gid, p_user: f.idOf('bob'), p_role: 'leader' }); }, g);
    await say(page, 'bob', g, 'R4 here');
    await page.click('.chat-row:has-text("[iCe] Wolves")');
    await page.waitForSelector('.cm-sender:has-text("Bob W") .chat-rank.is-leader:text-is("R4")');
    await page.click('.cm-info-btn');
    await page.waitForSelector('.chat-person:has-text("Alice") .chat-rank:text-is("R5")');
    await page.click('button:has-text("Leave group")');
    await page.click('.chat-dialog-buttons button:text-is("Leave")');
    await toast(page, /Hand the alliance over first/);
    assert.deepEqual(errors, []);
  });

  test('the chat fits a small phone (320px) and a desktop without sideways scrolling', async () => {
    for (const [width, height] of [[320, 640], [1280, 800]]) {
      const { page, errors } = await chatApp(env, { width, height });
      await signIn(page);
      await bobWrites(page, 'a long message '.repeat(20));
      await page.click('.chat-row');
      await page.waitForSelector('.cm-msg.theirs');
      const m = await page.evaluate(() => {
        const p = document.querySelector('.chat-panel');
        const top = document.querySelector('.chat-top');
        const r = p.getBoundingClientRect();
        return { overflow: p.scrollWidth - p.clientWidth, topOverflow: top.scrollWidth - top.clientWidth, width: r.width, right: r.right, vw: innerWidth };
      });
      assert.ok(m.overflow <= 0 && m.topOverflow <= 0, `no sideways overflow at ${width}px: ${JSON.stringify(m)}`);
      if (width >= 1000) assert.ok(m.width <= 460 && m.right === m.vw, 'a side panel on desktop');
      else assert.equal(m.width, m.vw, 'full screen on a phone');
      assert.deepEqual(errors, []);
    }
  });

  test('the real Supabase library file loads and makes a client (no network needed)', async () => {
    const { page, errors } = await env.app({ unlocked: false });
    const r = await page.evaluate(async () => {
      const api = await import('/chat/chat-api.js');
      const lib = await api.loadLibrary();
      const c = lib.createClient(api.SUPABASE_URL, api.SUPABASE_KEY, { auth: { persistSession: false, autoRefreshToken: false } });
      return { fn: typeof lib.createClient, rpc: typeof c.rpc, auth: typeof c.auth.signInWithPassword, channel: typeof c.channel };
    });
    assert.deepEqual(r, { fn: 'function', rpc: 'function', auth: 'function', channel: 'function' });
    assert.ok(env.server.hits.some((h) => h.includes('/vendor/supabase-js-2.119.2.min.js')));
    assert.deepEqual(errors, []);
  });
});
