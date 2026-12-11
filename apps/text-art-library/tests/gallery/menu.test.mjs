// The menu (☰) as a hub: the Chat card says who you are, chat rows open chat screens
// directly, the Art group (Favorites, Submit art, My art, Drafts, Share) never needs a
// sign-in, and the gallery editor's tools come last. Real app + fake Supabase
// (tests/gallery/_helpers/fake-supabase.js); nothing here touches the internet.
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/menu.test.mjs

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

/** The app with the fake Supabase. signedInAs: a saved chat login on this device. */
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
const backend = (page, fn, arg) => page.evaluate(fn, arg);
const chatState = (page) => page.evaluate(() => document.documentElement.dataset.chat);
const waitState = (page, state) => page.waitForFunction((s) => document.documentElement.dataset.chat === s, state, { timeout: 15000 });
async function openMenu(page) {
  await page.click('#hamburger');
  await page.waitForSelector('#themes-drawer.open');
}
/** What the menu shows, top to bottom: the card, each visible row, each accordion head. */
const menuLabels = (page) => page.$$eval('#btn-chat, #drawer-sections .drawer-row, #drawer-sections .drawer-group-label, #drawer-sections .drawer-section-head',
  (els) => els.filter((e) => e.offsetParent !== null && getComputedStyle(e).display !== 'none')
    .map((e) => (e.matches('.drawer-row') ? e.querySelector('.drawer-row-label').textContent : e.matches('#btn-chat') ? 'Chat' : e.textContent).replace(/\s+/g, ' ').trim()));
const row = (page, go) => `#drawer-sections [data-chat-go="${go}"]`;
const visible = (page, sel) => page.isVisible(sel);
const screen = (page) => page.getAttribute('.chat-panel', 'data-screen');
/** Chat screens / Supabase downloaded since `from` (the server's log is shared by the tests). */
const heavy = (env, from = 0) => env.server.hits.slice(from).filter((h) => /chat-ui|chat-convo|chat-people|vendor\/supabase/.test(h));
/** Back inside chat (the phone's Back button: one screen back). */
const goBack = (page) => page.evaluate(() => history.back());

siteSuite('menu', (env) => {
  test('a visitor: Chat card, "I have a code", the Art group, Send Feedback — and nothing heavy loads', async () => {
    const from = env.server.hits.length;
    const { page, errors } = await chatApp(env);
    await openMenu(page);
    assert.equal(await chatState(page), 'visitor');
    assert.deepEqual(await menuLabels(page), ['Chat', 'I have a code', 'Art', 'Favorites', 'Submit art', 'Share Frostline', 'Hide 18+ art on this device', 'Game tools', 'Game time & events', 'Speedup calculator', 'Send Feedback']);
    assert.match(await page.textContent('#drawer-chat-sub'), /Invite-only/);
    assert.equal(await page.locator('#drawer-sections .editor-only-label:visible').count(), 0, 'no editor tools for a visitor');
    await page.click('#drawer-close');
    assert.deepEqual(heavy(env, from), [], 'the chat screens and Supabase are not downloaded just to draw the menu');
    // "I have a code" goes straight to the code tab of the sign-in screen
    await openMenu(page);
    await page.click(row(page, 'code'));
    await page.waitForSelector('#chat-overlay.open .chat-auth');
    assert.equal(await page.textContent('.chat-seg-btn[aria-selected=true]'), 'I have a code');
    assert.equal(await page.isVisible('input[name=invite]'), true);
    await page.waitForSelector('#themes-drawer', { state: 'hidden' });
    assert.deepEqual(errors, []);
  });

  test('Art rows work without any sign-in: Favorites (with its count), Submit art, Share Frostline, My art', async () => {
    const from = env.server.hits.length;
    const { page, errors } = await chatApp(env, { likes: ['wolf-1', 'cat-1'], clipboard: true });
    await page.waitForSelector('.grid .card');
    await openMenu(page);
    assert.equal(await page.textContent('#drawer-fav-btn .drawer-row-count'), '2');
    await page.click('#drawer-fav-btn');
    await page.waitForSelector('#themes-drawer', { state: 'hidden' });
    await page.waitForFunction(() => document.getElementById('btn-favorites').classList.contains('active'));
    assert.deepEqual(await page.$$eval('.grid .card', (cs) => cs.map((c) => c.dataset.id).sort()), ['cat-1', 'wolf-1']);
    await openMenu(page);
    assert.equal(await page.getAttribute('#drawer-fav-btn', 'aria-pressed'), 'true');
    await page.click('#drawer-fav-btn');                                      // again: back to all
    await page.waitForFunction(() => !document.getElementById('btn-favorites').classList.contains('active'));
    // Share Frostline copies the site link and says so
    await openMenu(page);
    await page.click('#drawer-share-btn');
    await page.waitForFunction(() => /Link copied/.test(document.getElementById('session-toast')?.textContent || ''));
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), 'https://frostline-art.netlify.app');
    // My art appears once this device has published art, and keeps its icon + name
    await page.evaluate(() => { state.myLiveIds = ['wolf-1']; syncMineTab(); });
    await openMenu(page);
    assert.equal(await page.isVisible('#drawer-mine-btn'), true);
    assert.equal(await page.textContent('#drawer-mine-btn .drawer-row-label'), 'My art');
    assert.equal(await page.textContent('#drawer-mine-btn .drawer-row-count'), '1');
    // Submit art opens the public editor
    await page.click('#drawer-submit-btn');
    await page.waitForFunction(() => document.getElementById('edit-title')?.textContent === 'Submit your art');
    assert.deepEqual(heavy(env, from), [], 'still no chat download');
    assert.deepEqual(errors, []);
  });

  test('a saved chat login: member rows show at once; with the chat ready, the card says who you are', async () => {
    const { page, errors } = await chatApp(env, { signedInAs: 'alice', seed: { hang: ['my_profile'] } });
    await openMenu(page);
    assert.equal(await chatState(page), 'saved');
    assert.equal(await page.textContent('#drawer-chat-sub'), 'Signed in on this device');
    assert.deepEqual(await menuLabels(page), ['Chat', 'New chat', 'Friends', 'Chat account', 'Art', 'Favorites', 'Submit art', 'Share Frostline', 'Hide 18+ art on this device', 'Game tools', 'Game time & events', 'Speedup calculator', 'Send Feedback']);
    assert.equal(await visible(page, row(page, 'admin')), false, 'no admin row before we know');
    // the chat answers again: tapping Friends signs in quietly and lands on Friends
    await backend(page, () => window.__fakeChat.hang.clear());
    await page.click(row(page, 'friends'));
    await page.waitForSelector('.chat-panel[data-screen=friends]');
    await goBack(page);
    await page.waitForSelector('.chat-panel[data-screen=home]');
    assert.equal(await page.isVisible('#chat-overlay'), true, 'Back goes to Chats, not out of chat');
    await page.keyboard.press('Escape');
    await waitState(page, 'member');
    await openMenu(page);
    assert.equal(await page.textContent('#drawer-chat-sub'), 'Signed in as Alice');
    assert.equal(await visible(page, row(page, 'admin')), true, 'alice is a chat admin');
    assert.deepEqual(errors, []);
  });

  test('a saved login that no longer works: the menu goes back to what a visitor sees, without a tap', async () => {
    const { page, errors } = await chatApp(env, { signedInAs: 'dave', seed: { users: USERS.filter((u) => u.username !== 'dave') } });
    await waitState(page, 'visitor');
    await openMenu(page);
    assert.deepEqual(await menuLabels(page), ['Chat', 'I have a code', 'Art', 'Favorites', 'Submit art', 'Share Frostline', 'Hide 18+ art on this device', 'Game tools', 'Game time & events', 'Speedup calculator', 'Send Feedback']);
    assert.deepEqual(errors.filter((e) => !/removed from Frostline chat/.test(e)), []);
  });

  test('a member: "Signed in as …", friend requests counted on the Friends row, rows open their screens, sign out resets the menu', async () => {
    const { page, errors } = await chatApp(env, { signedInAs: 'bob' });
    await waitState(page, 'member');
    await openMenu(page);
    assert.equal(await page.textContent('#drawer-chat-sub'), 'Signed in as Bob W');
    assert.deepEqual(await menuLabels(page), ['Chat', 'New chat', 'Friends', 'I have a code', 'Chat account', 'Art', 'Favorites', 'Submit art', 'Share Frostline', 'Hide 18+ art on this device', 'Game tools', 'Game time & events', 'Speedup calculator', 'Send Feedback'],
      'no alliance yet: "I have a code" is offered to paste an alliance join link');
    await page.click('#drawer-close');
    await backend(page, () => window.__fakeChat.as('dave').rpc('send_friend_request', { p_username: 'bob' }));
    await page.waitForFunction(() => document.querySelector('#drawer-sections [data-chat-go="friends"] .drawer-row-badge')?.textContent === '1'
      && !document.querySelector('#drawer-sections [data-chat-go="friends"] .drawer-row-badge').hidden, null, { timeout: 15000 });
    assert.equal(await page.$eval('#hamburger .chat-badge', (b) => b.textContent), '1');
    await openMenu(page);
    await page.click(row(page, 'new'));
    await page.waitForSelector('.chat-panel[data-screen=new-chat]');
    await goBack(page);
    await page.waitForSelector('.chat-panel[data-screen=home]');
    await page.keyboard.press('Escape');
    await openMenu(page);
    await page.click(row(page, 'settings'));
    await page.waitForSelector('.chat-panel[data-screen=settings]');
    await page.click('.chat-panel button:has-text("Sign out of chat")');
    await page.click('.chat-dialog-buttons button:text-is("Sign out")');
    await page.waitForSelector('.chat-auth');
    await waitState(page, 'visitor');
    await page.keyboard.press('Escape');
    await openMenu(page);
    assert.deepEqual(await menuLabels(page), ['Chat', 'I have a code', 'Art', 'Favorites', 'Submit art', 'Share Frostline', 'Hide 18+ art on this device', 'Game tools', 'Game time & events', 'Speedup calculator', 'Send Feedback']);
    assert.equal(await page.$eval('#hamburger .chat-badge', (b) => b.hidden), true);
    assert.deepEqual(errors, []);
  });

  test('a menu row picked while signed out: sign in first, then that screen', async () => {
    const { page, errors } = await chatApp(env);
    await page.evaluate(() => window.FrostlineChat.openTo('friends'));
    await page.waitForSelector('.chat-auth');
    await page.fill('.chat-form input[name=username]', 'alice');
    await page.fill('.chat-form input[name=password]', 'alicepass1');
    await page.click('.chat-form button[type=submit]');
    await page.waitForSelector('.chat-panel[data-screen=friends]');
    await goBack(page);
    await page.waitForSelector('.chat-panel[data-screen=home]');
    assert.deepEqual(errors, []);
  });

  test('a waiting account: the card says so; no chat rows; the card opens the waiting screen (also after a reload)', async () => {
    const users = USERS.map((u) => (u.username === 'dave' ? { ...u, pending: true } : u));
    const { page, errors } = await chatApp(env, { signedInAs: 'dave', seed: { users, persist: true } });
    await waitState(page, 'waiting');
    await openMenu(page);
    assert.match(await page.textContent('#drawer-chat-sub'), /Waiting for your R5\/R4/);
    assert.deepEqual(await menuLabels(page), ['Chat', 'Art', 'Favorites', 'Submit art', 'Share Frostline', 'Hide 18+ art on this device', 'Game tools', 'Game time & events', 'Speedup calculator', 'Send Feedback']);
    await page.click('#btn-chat');
    await page.waitForSelector('.chat-panel[data-screen=waiting]');
    await page.reload({ waitUntil: 'load' });
    await waitState(page, 'waiting');
    assert.deepEqual(errors, []);
  });

  test('R5/R4: the alliance and its requests sit in the menu; each opens the right screen', async () => {
    const { page, errors } = await chatApp(env, { signedInAs: 'alice' });
    await waitState(page, 'member');
    await backend(page, () => {
      const f = window.__fakeChat;
      const g = f.makeAlliance('alice');
      const code = f.as('alice').rpc('make_join_link', { p_conversation: g, p_people: 100, p_days: 0, p_approval: true });
      f.as('dave').rpc('request_join', { p_code: code });
    });
    await page.waitForFunction(() => document.querySelectorAll('#drawer-chat-alliances .drawer-row').length === 2, null, { timeout: 15000 });
    await openMenu(page);
    const rows = await page.$$eval('#drawer-chat-alliances .drawer-row', (rs) => rs.map((r) => ({
      go: r.dataset.chatGo, ico: r.querySelector('.drawer-row-ico').textContent, label: r.querySelector('.drawer-row-label').textContent,
      badge: r.querySelector('.chat-badge')?.textContent || null,
    })));
    assert.deepEqual(rows, [
      { go: 'alliance', ico: 'iCe', label: '[iCe] Wolves', badge: null },
      { go: 'alliance-info', ico: '📋', label: 'Requests & join link', badge: '1' },
    ]);
    assert.equal(await visible(page, row(page, 'code')), false, 'already in an alliance: no "I have a code" row');
    await page.click('#drawer-chat-alliances [data-chat-go="alliance-info"]');
    await page.waitForSelector('.chat-panel[data-screen=convo-info]');
    await page.waitForFunction(() => /1 wants? to join/.test(document.querySelector('.chat-panel')?.textContent || ''));
    await goBack(page);
    await page.waitForSelector('.chat-panel[data-screen=home]');
    await page.keyboard.press('Escape');
    await openMenu(page);
    await page.click('#drawer-chat-alliances [data-chat-go="alliance"]');
    await page.waitForSelector('.chat-panel[data-screen=conversation]');
    assert.match(await page.textContent('.chat-title'), /\[iCe\] Wolves/);
    assert.deepEqual(errors, []);
  });

  test('a plain member of an alliance sees it, but not its requests row', async () => {
    const { page, errors } = await chatApp(env, { signedInAs: 'bob' });
    await waitState(page, 'member');
    await backend(page, () => {
      const f = window.__fakeChat;
      const g = f.makeAlliance('alice');
      const code = f.as('alice').rpc('make_join_link', { p_conversation: g, p_people: 100, p_days: 0, p_approval: true });
      f.as('bob').rpc('request_join', { p_code: code });
      f.as('alice').rpc('decide_join_requests', { p_conversation: g, p_users: null, p_accept: true });
    });
    await page.waitForFunction(() => document.querySelectorAll('#drawer-chat-alliances .drawer-row').length === 1, null, { timeout: 15000 });
    assert.equal(await page.getAttribute('#drawer-chat-alliances .drawer-row', 'data-chat-go'), 'alliance');
    assert.deepEqual(errors, []);
  });

  test('a wide alliance tag ("WWW") is never cut off in its chip', async () => {
    const { page, errors } = await chatApp(env, { signedInAs: 'alice' });
    await waitState(page, 'member');
    await backend(page, () => window.__fakeChat.makeAlliance('alice', { name: 'Wide', tag: 'WWW' }));
    await page.waitForFunction(() => document.querySelectorAll('#drawer-chat-alliances .drawer-row').length >= 1, null, { timeout: 15000 });
    await openMenu(page);
    const fit = await page.$eval('#drawer-chat-alliances .drawer-row-ico.is-tag', (e) => ({ text: e.textContent, sw: e.scrollWidth, cw: e.clientWidth }));
    assert.equal(fit.text, 'WWW');
    assert.ok(fit.sw <= fit.cw, `the tag fits its chip (${fit.sw} <= ${fit.cw})`);
    assert.deepEqual(errors, []);
  });

  test('a name with markup in it is shown as text, never as page code', async () => {
    const { page, errors } = await chatApp(env, { signedInAs: 'alice' });
    await waitState(page, 'member');
    await backend(page, () => window.__fakeChat.makeAlliance('alice', { name: '<img src=x onerror=alert(1)>', tag: 'XSS' }));
    await page.waitForFunction(() => document.querySelectorAll('#drawer-chat-alliances .drawer-row').length >= 1, null, { timeout: 15000 });
    assert.equal(await page.locator('#drawer-chat-alliances img').count(), 0);
    assert.match(await page.textContent('#drawer-chat-alliances'), /<img src=x onerror=alert\(1\)>/);
    assert.deepEqual(errors, []);
  });

  test('the live database before the alliance update: no alliance rows, nothing breaks', async () => {
    const { page, errors } = await chatApp(env, { signedInAs: 'alice', seed: { oldConvoShape: true } });
    await waitState(page, 'member');
    await backend(page, () => {
      const f = window.__fakeChat;
      f.makeAlliance('alice');
      const g = f.as('alice').rpc('create_group', { p_name: 'Wolves', p_members: [f.idOf('bob')] });
      f.as('bob').rpc('send_message', { p_conversation: g, p_body: 'hi @alice', p_mentions: [f.idOf('alice')] });
    });
    await page.waitForFunction(() => document.querySelector('#hamburger .chat-badge') && !document.querySelector('#hamburger .chat-badge').hidden, null, { timeout: 15000 }).catch(() => {});
    await openMenu(page);
    assert.equal(await page.locator('#drawer-chat-alliances .drawer-row').count(), 0);
    assert.equal(await visible(page, row(page, 'code')), false, 'without alliance details we cannot tell: no member "I have a code"');
    assert.deepEqual(errors, []);
  });

  test('Chat admin: only for chat admins, opens the admin screen; a member forcing it lands on Chats', async () => {
    const a = await chatApp(env, { signedInAs: 'alice' });
    await waitState(a.page, 'member');
    await openMenu(a.page);
    await a.page.click(row(a.page, 'admin'));
    await a.page.waitForSelector('.chat-panel[data-screen=admin]');
    assert.equal(await a.page.textContent('.chat-seg-btn[aria-selected=true]'), 'Invites');
    assert.deepEqual(a.errors, []);
    const b = await chatApp(env, { signedInAs: 'bob' });
    await waitState(b.page, 'member');
    await openMenu(b.page);
    assert.equal(await visible(b.page, row(b.page, 'admin')), false);
    await b.page.click('#drawer-close');
    await b.page.evaluate(() => window.FrostlineChat.openTo('admin'));
    await b.page.waitForSelector('.chat-panel[data-screen=home]');
    assert.notEqual(await screen(b.page), 'admin');
    assert.deepEqual(b.errors, []);
  });

  test('the gallery editor: Drafts in the Art group, the editor tools last (after Send Feedback), all still working', async () => {
    const { page, errors } = await chatApp(env, { unlocked: true });
    await page.waitForSelector('body.editor');
    await openMenu(page);
    const labels = await menuLabels(page);
    assert.deepEqual(labels, ['Chat', 'I have a code', 'Art', 'Favorites', 'Submit art', 'Drafts', 'Share Frostline', 'Hide 18+ art on this device', 'Game tools', 'Game time & events', 'Speedup calculator', 'Send Feedback',
      'Editor tools', 'Sort art for all ages', '🐛 Bug Inbox', '📊 Analytics', 'Character Palette', 'Site Text', 'Change Password']);
    assert.equal(await page.textContent('#drawer-drafts-btn .drawer-row-count'), '1');
    await page.click('#drawer-sections [data-section=bugs] .drawer-section-head');
    assert.equal(await page.$eval('#drawer-sections [data-section=bugs]', (s) => s.classList.contains('is-open')), true);
    await page.click('#drawer-drafts-btn');
    await page.waitForSelector('#drafts-banner', { state: 'visible' });
    await page.waitForSelector('#themes-drawer', { state: 'hidden' });
    assert.deepEqual(errors, []);
  });

  test('on a small phone every row is thumb-sized and a visitor sees the whole menu without scrolling', async () => {
    const { page, errors } = await chatApp(env, { width: 360, height: 640 });
    await openMenu(page);
    const sizes = await page.$$eval('#btn-chat, #drawer-sections .drawer-row', (els) => els.filter((e) => e.offsetParent !== null).map((e) => Math.round(e.getBoundingClientRect().height)));
    assert.ok(sizes.length >= 4 && sizes.every((h) => h >= 44), `rows ≥ 44px tall: ${sizes}`);
    const close = await page.$eval('#drawer-close', (e) => { const r = e.getBoundingClientRect(); return [Math.round(r.width), Math.round(r.height)]; });
    assert.ok(close[0] >= 44 && close[1] >= 44, `close button ≥ 44×44: ${close}`);
    const feedbackBottom = await page.$eval('[data-section=feedback] .drawer-section-head', (e) => e.getBoundingClientRect().bottom);
    assert.ok(feedbackBottom <= 640, `Send Feedback is on screen (${feedbackBottom})`);
    assert.deepEqual(errors, []);
  });

  test('on a computer the menu keeps its width and order', async () => {
    const { page, errors } = await chatApp(env, { width: 1280, height: 800 });
    await openMenu(page);
    assert.equal(await page.$eval('#themes-drawer', (d) => Math.round(d.getBoundingClientRect().width)), 320);
    assert.deepEqual(await menuLabels(page), ['Chat', 'I have a code', 'Art', 'Favorites', 'Submit art', 'Share Frostline', 'Hide 18+ art on this device', 'Game tools', 'Game time & events', 'Speedup calculator', 'Send Feedback']);
    assert.deepEqual(errors, []);
  });
});
