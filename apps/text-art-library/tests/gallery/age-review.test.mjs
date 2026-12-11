// wos135 review fixes — "18+ only where it's needed", second pass:
//   1. a chat art card uncovers only when it IS the All-ages piece now (id + text + title)
//   2. "Hide 18+ art" in another tab, or clearing site data, re-covers this tab too
//   3. Sort art for all ages: double taps, ↩ Undo last, a refused save, "N left · N skipped", focus
//   4. owners see their own new art (My art, their cards, the picture view); plain words
//   5. an owner's save never keeps All ages (the client's copy follows the server)
//   6. analytics "Most-copied" never shows an 18+ title or thumbnail before the check
//   7. chat previews (top bar, reply bar, quotes, message menu, reports) never name covered art
//   8. wording, focus after the check, counts, chat cards drawn before the library arrives
// Real app + real function files + in-memory Blobs (and the fake Supabase for chat).
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/age-review.test.mjs

import assert from 'node:assert/strict';
import path from 'node:path';
import crypto from 'node:crypto';
import { beforeEach } from 'node:test';
import { siteSuite, test, APP_ROOT } from './harness.mjs';
import { __dump, __seed, __failNext } from './_helpers/blobs-stand-in.mjs';

const nbsp = (s) => s.replace(/ /g, '\u{A0}');
const piece = (id, title, art, extra = {}) => ({
  id, title, tags: [], art: nbsp(art), width: 8, height: art.split('\n').length, wosVerified: false, draft: false, ...extra,
});
const CAT_ART = ' /\\_/\\\n( -.- )';
const SNOW_ART = '~~~~\n~~~~';
const WOLF_ART = '  /\\_/\\\n ( o.o )\n  > ^ <';
const TS = (Date.now() - 60000).toString(36);
const OWNER = ['owner', 'device', 'secret', 'for', 'review', 'tests'].join('-');
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const MINE_18 = `user-${TS}-mine`;        // the owner's own piece, not sorted (18+)
const MINE_ALL = `user-${TS}-mineall`;    // the owner's own piece a curator marked All ages
const LIB = [
  piece('cat-1', 'Sleepy cat', CAT_ART, { adult: false, tabs: ['animal'] }),       // All ages
  piece('plain-1', 'Snow line', SNOW_ART, { adult: false }),                       // All ages
  piece('cafe-1', 'Café', 'café ~~', { adult: false }),                            // All ages (accents: NFC)
  piece('wolf-1', 'Howling wolf', WOLF_ART, { tabs: ['animal'] }),                 // not sorted → 18+
  piece('love-1', 'Big heart', ' /\\ /\\\n \\  /', { adult: true }),               // 18+
  piece('banner-1', 'Alliance banner', '╔════╗\n║ALLY║\n╚════╝'),                   // not sorted → 18+
  piece(MINE_18, 'My own wolf', '<o_o>'),
  piece(MINE_ALL, 'My kind one', '(^_^)', { adult: false }),
  piece('draft-1', 'Unfinished dragon', '~~~~', { draft: true }),                   // draft, not sorted
  piece('draft-2', 'Kind draft', '-~-~', { draft: true, adult: false }),             // draft, All ages
];
const ALL_AGES = ['cafe-1', 'cat-1', MINE_ALL, 'plain-1'].sort();
const PUBLISHED = LIB.filter((p) => !p.draft).map((p) => p.id).sort();
const UNSORTED = LIB.filter((p) => typeof p.adult !== 'boolean').map((p) => p.id);
const seedOwner = () => { for (const id of [MINE_18, MINE_ALL]) __seed('frostline', `owner/${id}`, sha(OWNER)); };

const FAKE = path.join(APP_ROOT, 'tests/gallery/_helpers/fake-supabase.js');
const USERS = [
  { id: '00000000-0000-4000-8000-00000000000a', username: 'alice', password: 'alicepass1', display_name: 'Alice', is_admin: true },
  { id: '00000000-0000-4000-8000-00000000000b', username: 'bob', password: 'bobpass12', display_name: 'Bob W' },
  { id: '00000000-0000-4000-8000-00000000000c', username: 'carol', password: 'carolpass1', display_name: null },
];

const ids = (page) => page.$$eval('.grid .card', (cs) => cs.map((c) => c.dataset.id).sort());
const serverPiece = (id) => JSON.parse(__dump('frostline')[`piece/${id}`]);
const active = (page) => page.evaluate(() => {
  const a = document.activeElement;
  return a ? (a.id || a.className || a.tagName) : null;
});
const waitFor = async (fn, what, ms = 8000) => {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await fn()) return;
    await new Promise((r) => setTimeout(r, 50));
  }
  assert.fail(`timed out waiting for: ${what}`);
};
async function openMenu(page) {
  await page.click('#hamburger');
  await page.waitForSelector('#themes-drawer.open');
}
async function answer(page, year) {
  await page.waitForSelector('#content-gate:not([hidden])');
  await page.fill('#cg-year', String(year));
  await page.click('#cg-enter');
}
const toastHas = (page, re) => page.waitForFunction((src) => new RegExp(src).test(document.getElementById('session-toast')?.textContent || ''), re.source);

/* ============================== the chat ============================== */
siteSuite('wos135 review — chat cards and previews', (env) => {
  beforeEach(() => env.reset({ library: LIB }));
  const chatApp = (opts = {}) => env.app({
    unlocked: false, age: false, width: 390, height: 844, ...opts,
    init: [{ fn: (x) => { window.__FAKE_CHAT_SEED__ = x; }, arg: { users: USERS, invites: ['JOINME23'], friends: [['alice', 'bob']] } }, { path: FAKE }],
  });
  async function signIn(page) {
    await openMenu(page);
    await page.click('#btn-chat');
    await page.waitForSelector('.chat-auth');
    await page.fill('.chat-form input[name=username]', 'alice');
    await page.fill('.chat-form input[name=password]', 'alicepass1');
    await page.click('.chat-form button[type=submit]');
    await page.waitForSelector('.chat-panel[data-screen=home]');
  }
  /** Bob's group with alice; returns its id. */
  const bobGroup = (page) => page.evaluate(() => {
    const f = window.__fakeChat;
    return f.as('bob').rpc('create_group', { p_name: 'Bears', p_members: [f.idOf('alice')] });
  });
  const bobDm = (page) => page.evaluate(() => { const f = window.__fakeChat; return f.as('bob').rpc('start_dm', { p_user: f.idOf('alice') }); });
  const bobSends = (page, cid, a, extra = {}) => page.evaluate(({ c, a: x, e }) => window.__fakeChat.as('bob').rpc('send_message', {
    p_conversation: c, p_body: x.body ?? null, p_art_id: x.id ?? null, p_art_title: x.title ?? null, p_art_text: x.art ?? null, ...e,
  }), { c: cid, a, e: extra });
  const bobDoes = (page, name, args) => page.evaluate(({ n, a }) => window.__fakeChat.as('bob').rpc(n, a), { n: name, a: args });

  test('a card uncovers only when it IS the All-ages piece now — a forged text or title, or an old copy, stays covered in messages, pins, announcements and the message menu', async () => {
    const { page, errors } = await chatApp({ clipboard: true });
    // the host's rule itself: id + text (normalised like the app saves art) + title
    const rule = await page.evaluate(({ cat, snow }) => {
      const f = window.FrostlineHost.isAllAgesArt;
      return {
        exact: f('cat-1', state.merged.find((p) => p.id === 'cat-1').art, 'Sleepy cat'),
        spaces: f('cat-1', cat, 'Sleepy cat'),                                   // plain spaces, not NBSP
        trailing: f('cat-1', `${cat}\n  \n `, '  Sleepy cat  '),             // trailing blank rows, padded title
        nfd: f('cafe-1', 'café ~~', 'Café'),                          // the same letters, decomposed
        otherText: f('cat-1', 'something else', 'Sleepy cat'),
        otherTitle: f('cat-1', cat, 'Naughty title'),
        noTitle: f('cat-1', cat, null),
        oldCopy: f('plain-1', `${snow}\n~~~~`, 'Snow line'),
        adultPiece: f('wolf-1', state.merged.find((p) => p.id === 'wolf-1').art, 'Howling wolf'),
        unknown: f('nope-1', 'x', 'x'),
        noText: f('cat-1', null, 'Sleepy cat'),
      };
    }, { cat: CAT_ART, snow: SNOW_ART });
    assert.deepEqual(rule, { exact: true, spaces: true, trailing: true, nfd: true, otherText: false, otherTitle: false, noTitle: false, oldCopy: false, adultPiece: false, unknown: false, noText: false });
    await signIn(page);
    const g = await bobGroup(page);
    const normal = await bobSends(page, g, { id: 'cat-1', title: 'Sleepy cat', art: `${CAT_ART}\n` });          // what the art drawer sends (as typed)
    const forged = await bobSends(page, g, { id: 'cat-1', title: 'Sleepy cat', art: 'FORGED ADULT TEXT' });      // All-ages id, other text
    const badTitle = await bobSends(page, g, { id: 'cat-1', title: 'Naughty title', art: CAT_ART });             // All-ages id + art, other title
    const old = await bobSends(page, g, { id: 'plain-1', title: 'Snow line', art: 'OLD SNOW COPY' });            // the piece has changed since
    await bobDoes(page, 'pin_message', { p_message: normal, p_on: true });
    await bobDoes(page, 'pin_message', { p_message: forged, p_on: true });
    await bobDoes(page, 'announce_message', { p_message: old, p_on: true });
    await bobDoes(page, 'announce_message', { p_message: badTitle, p_on: true });
    await page.click('.chat-row:has-text("Bears")');
    await page.waitForSelector('.cm-msg.has-art >> nth=3');
    const secret = ['FORGED ADULT TEXT', 'Naughty title', 'OLD SNOW COPY'];
    // messages: one card shows, three are covered
    assert.equal(await page.locator('.chat-panel .cm-art.is-covered').count(), 3);
    assert.deepEqual(await page.$$eval('.chat-panel .cm-art-title', (els) => els.map((e) => e.textContent)), ['🎨 Sleepy cat']);
    assert.equal(await page.locator('.chat-panel .cm-art-copy').count(), 1, 'Copy only on the real All-ages card');
    let html = await page.$eval('#chat-overlay', (el) => el.innerHTML);
    for (const t of secret) assert.equal(html.includes(t), false, `${t} is not in the page`);
    // the message menu: covered → "Show 18+ art" and "🎨 Art"; the real one → "Copy for WoS" and its title
    const menuOn = async (mid) => {
      await page.locator(`.cm-msg[data-id="${mid}"] .cm-bubble`).focus();
      await page.keyboard.press('Enter');
      await page.waitForSelector('.chat-sheet-wrap.open');
      const r = {
        copy: await page.locator('.chat-sheet-item:has-text("Copy for WoS")').count(),
        show: await page.locator('.chat-sheet-item:has-text("Show 18+ art")').count(),
        preview: await page.textContent('.chat-sheet-preview'),
      };
      await page.keyboard.press('Escape');
      await page.waitForSelector('.chat-sheet-wrap', { state: 'detached' });
      return r;
    };
    for (const mid of [forged, badTitle, old]) assert.deepEqual(await menuOn(mid), { copy: 0, show: 1, preview: '🎨 Art' }, `message ${mid}`);
    assert.deepEqual(await menuOn(normal), { copy: 1, show: 0, preview: '🎨 Sleepy cat' });
    // the top bar names no covered art
    await page.waitForSelector('.cm-topbar.is-announce:not([hidden])');
    assert.equal(await page.textContent('.cm-topbar .cm-pinbar-text'), '🎨 Art');
    // announcements: both covered, no art Copy
    await page.click('.cm-topbar');
    await page.waitForSelector('.chat-sheet .chat-pin.is-announce >> nth=1');
    assert.equal(await page.locator('.chat-sheet .chat-pin.is-announce .cm-art.is-covered').count(), 2);
    assert.equal(await page.locator('.chat-sheet .cm-art-copy').count(), 0);
    // pins: the forged one covered, the real one shown with its Copy
    await page.click('.chat-sheet .chat-seg-btn:has-text("Pinned")');
    await page.waitForSelector('.chat-sheet .chat-pin >> nth=1');
    assert.equal(await page.locator('.chat-sheet .chat-pin .cm-art.is-covered').count(), 1);
    assert.deepEqual(await page.$$eval('.chat-sheet .chat-pin .cm-art-title', (els) => els.map((e) => e.textContent)), ['🎨 Sleepy cat']);
    assert.equal(await page.locator('.chat-sheet .cm-art-copy').count(), 1);
    html = await page.$eval('#chat-overlay', (el) => el.innerHTML);
    for (const t of secret) assert.equal(html.includes(t), false, `${t} is not in the sheet`);
    // the cover opens the check; confirming shows the card and puts focus on it (not on the page)
    await page.click('.chat-sheet .chat-pin .cm-art-cover');
    await answer(page, 1980);
    await page.waitForSelector('#content-gate', { state: 'hidden' });
    await page.waitForSelector('.chat-sheet .chat-pin .cm-art-title:has-text("Sleepy cat") >> nth=1');
    assert.equal(await page.evaluate(() => document.activeElement?.classList.contains('cm-art-copy')), true, 'focus on the card that replaced the cover');
    assert.deepEqual(errors, []);
  });

  test('previews never name covered art: the top bar, the reply bar, quotes (loaded or not), the message menu and admin reports', async () => {
    const { page, errors } = await chatApp();
    await signIn(page);
    const dm = await bobDm(page);
    const far = await bobSends(page, dm, { id: 'wolf-1', title: 'Howling wolf', art: WOLF_ART });   // 18+, soon out of reach
    await page.evaluate((c) => { for (let i = 0; i < 55; i++) window.__fakeChat.as('bob').rpc('send_message', { p_conversation: c, p_body: `filler ${i}` }); }, dm);   // more than one page
    const forged = await bobSends(page, dm, { id: 'cat-1', title: 'Forged pin title', art: 'FORGED ADULT TEXT' });
    const kind = await bobSends(page, dm, { id: 'cat-1', title: 'Sleepy cat', art: CAT_ART });
    await bobSends(page, dm, { body: 'about that one' }, { p_reply_to: forged });
    await bobSends(page, dm, { body: 'and the kind one' }, { p_reply_to: kind });
    await bobSends(page, dm, { body: 'remember this?' }, { p_reply_to: far });
    await bobDoes(page, 'pin_message', { p_message: forged, p_on: true });
    await page.evaluate(({ mid, c }) => {
      const alice = window.__fakeChat.as('alice');
      alice.rpc('report', { p_message: mid, p_reason: 'look' });
      alice.rpc('mark_read', { p_conversation: c });   // read: the chat opens at the newest page only
    }, { mid: forged, c: dm });
    await page.click('.chat-row:has-text("Bob")');
    await page.waitForSelector('.cm-msg:has(.cm-text:text-is("remember this?"))');
    const quote = (body) => page.textContent(`.cm-msg:has(.cm-text:text-is("${body}")) .cm-quote-text`);
    assert.equal(await page.locator(`.cm-msg[data-id="${far}"]`).count(), 0, 'the far one is not loaded');
    assert.equal(await quote('about that one'), '🎨 Art', 'quote of a loaded, covered card');
    assert.equal(await quote('and the kind one'), '🎨 Sleepy cat', 'quote of a loaded All-ages card');
    assert.equal(await quote('remember this?'), '🎨 Art', 'quote of art that is not loaded: never its title');
    assert.equal(await page.textContent('.cm-topbar .cm-pinbar-text'), '🎨 Art', 'the pin bar');
    assert.match(await page.getAttribute('.cm-msg:has(.cm-text:text-is("about that one")) .cm-quote', 'aria-label'), /: 🎨 Art\./);
    // reply to the covered card: the reply bar, and the unsent message's quote
    await page.locator(`.cm-msg[data-id="${forged}"] .cm-bubble`).focus();
    await page.keyboard.press('Enter');
    await page.waitForSelector('.chat-sheet-wrap.open');
    assert.equal(await page.textContent('.chat-sheet-preview'), '🎨 Art');
    await page.click('.chat-sheet-item:has-text("Reply")');
    await page.waitForSelector('.cm-reply-bar:not([hidden])');
    assert.equal(await page.textContent('.cm-reply-text'), '🎨 Art');
    const html = await page.$eval('#chat-overlay', (el) => el.innerHTML);
    for (const t of ['Forged pin title', 'Howling wolf', 'FORGED ADULT TEXT']) assert.equal(html.includes(t), false, `${t} is not in the page`);
    // admin › Reports keeps only the title, so it is "🎨 Art" until confirmed
    await page.evaluate(() => window.FrostlineChat.openTo('admin'));
    await page.click('.chat-seg-btn:text-is("Reports")');
    await page.waitForSelector('.chat-report-msg');
    assert.equal(await page.textContent('.chat-report-msg'), '🎨 Art');
    // once confirmed, titles are fine everywhere
    await page.evaluate(() => { window.FrostlineHost.askAge(); });   // (not awaited: it resolves when the check closes)
    await answer(page, 1980);
    await page.waitForSelector('#content-gate', { state: 'hidden' });
    await page.click('.chat-seg-btn:text-is("Members")');
    await page.click('.chat-seg-btn:text-is("Reports")');
    await page.waitForSelector('.chat-report-msg:text-is("🎨 Forged pin title")');
    assert.deepEqual(errors, []);
  });

  test('chat cards drawn before the library arrives are drawn again once it does', async () => {
    // the gallery's library is held back until the test lets it through
    const hold = {
      fn: () => {
        const real = window.fetch.bind(window);
        let release;
        const gate = new Promise((r) => { release = r; });
        window.__releaseArt = () => release();
        window.fetch = (u, o) => (String(u).includes('get-art') ? gate.then(() => real(u, o)) : real(u, o));
      },
    };
    const { page, errors } = await env.app({
      unlocked: false, age: false, width: 390, height: 844, ready: '#hamburger',
      init: [hold, { fn: (x) => { window.__FAKE_CHAT_SEED__ = x; }, arg: { users: USERS, invites: ['JOINME23'], friends: [['alice', 'bob']] } }, { path: FAKE }],
    });
    assert.equal(await page.evaluate(() => state.booted), false, 'the library has not arrived');
    await signIn(page);
    const dm = await bobDm(page);
    await bobSends(page, dm, { id: 'cat-1', title: 'Sleepy cat', art: CAT_ART });
    await page.click('.chat-row:has-text("Bob")');
    await page.waitForSelector('.cm-msg.has-art');
    assert.equal(await page.locator('.cm-art.is-covered').count(), 1, 'unknown art is covered meanwhile');
    await page.evaluate(() => window.__releaseArt());
    await page.waitForSelector('.cm-msg.has-art .cm-art-title:text-is("🎨 Sleepy cat")');
    assert.equal(await page.locator('.cm-art.is-covered').count(), 0);
    assert.deepEqual(errors, []);
  });

  test('the 🎨 art drawer says plainly when all the art is 18+ for now', async () => {
    env.reset({ library: LIB.map((p) => ({ ...p, adult: true })) });
    const { page, errors } = await chatApp({ ready: '#age-row:not([hidden])' });
    await signIn(page);
    await bobDm(page);
    await page.click('.chat-row:has-text("Bob")');
    await page.click('.cm-art-btn');
    await page.waitForSelector('.cm-drawer .cm-drawer-age:not([hidden])');
    assert.equal(await page.textContent('.cm-drawer-grid'), 'All the art here is 18+ for now. Tap Show 18+ art to see it.');
    assert.deepEqual(errors, []);
  });
});

/* ============================== the gallery ============================== */
siteSuite('wos135 review — the gallery', (env) => {
  beforeEach(() => {
    env.reset({ library: LIB, tabs: { v: 2, tags: ['animal'] } });
    __seed('frostline', 'stat/copy/wolf-1', '9');
    __seed('frostline', 'stat/copy/cat-1', '3');
  });

  test('"Hide 18+ art" in one tab re-covers another open tab; so does clearing site data', async () => {
    const a = await env.app({ unlocked: false, age: false });
    const b = await a.ctx.newPage();
    const bErrors = [];
    b.on('pageerror', (e) => bErrors.push(e.message));
    await b.goto(`${env.server.url}/index.html`, { waitUntil: 'load' });
    await b.waitForSelector('#age-row:not([hidden])');
    // confirm in A: both tabs show everything
    await a.page.click('#age-row-btn');
    await answer(a.page, 1980);
    await a.page.waitForSelector('#age-row', { state: 'hidden' });
    assert.deepEqual(await ids(a.page), PUBLISHED);
    await b.waitForSelector('#age-row', { state: 'hidden' });
    assert.deepEqual(await ids(b), PUBLISHED);
    // hide in B: A — the tab that confirmed — covers again
    await openMenu(b);
    await b.click('#drawer-age-btn');
    await b.waitForSelector('#age-row:not([hidden])');
    await a.page.waitForSelector('#age-row:not([hidden])');
    assert.deepEqual(await ids(a.page), ALL_AGES);
    assert.equal(await a.page.evaluate(() => adultOk()), false);
    // confirm in A again, then clear site data in B
    await a.page.click('#age-row-btn');
    await answer(a.page, 1980);
    await a.page.waitForSelector('#age-row', { state: 'hidden' });
    await b.evaluate(() => localStorage.clear());
    await a.page.waitForSelector('#age-row:not([hidden])');
    assert.deepEqual(await ids(a.page), ALL_AGES);
    // the key goes without any event in this tab (the browser cleared site data): the next draw covers
    await a.page.click('#age-row-btn');
    await answer(a.page, 1980);
    await a.page.waitForSelector('#age-row', { state: 'hidden' });
    await a.page.evaluate(() => { localStorage.removeItem('frostline:age18'); render(); });
    assert.deepEqual(await ids(a.page), ALL_AGES, 'the page does not remember a confirmation the device no longer has');
    assert.deepEqual(a.errors, []);
    assert.deepEqual(bErrors, []);
  });

  test('focus after the check: a confirm from the row lands on the gallery; from the picture cover, inside the picture view', async () => {
    const { page, errors } = await env.app({ unlocked: false, age: false });
    await page.focus('#age-row-btn');
    await page.keyboard.press('Enter');
    await answer(page, 1980);
    await page.waitForSelector('#content-gate', { state: 'hidden' });
    assert.equal(await active(page), 'grid', 'the row went away: focus is on the gallery, not lost');
    // hide again, then confirm from a covered picture
    await page.evaluate(() => setAdultOk(false));
    await page.evaluate(() => window.FrostlineHost.openPiece('wolf-1'));
    await page.focus('#lb-cover-btn');
    await page.keyboard.press('Enter');
    await answer(page, 1980);
    await page.waitForSelector('#content-gate', { state: 'hidden' });
    assert.equal(await page.textContent('#lb-title'), 'Howling wolf');
    assert.equal(await page.evaluate(() => document.getElementById('lightbox').contains(document.activeElement)), true, 'focus stays in the picture view');
    assert.deepEqual(errors, []);
  });

  test('owners see their own new art without the check — My art, their cards, the picture view — and nobody else does', async () => {
    seedOwner();
    const { page, errors } = await env.app({ unlocked: false, age: false, clipboard: true, storage: { 'frostline:owner': OWNER } });
    await page.waitForSelector(`.card[data-id="${MINE_18}"]`);
    assert.deepEqual(await ids(page), [...ALL_AGES, MINE_18].sort(), 'their own 18+ piece shows, other 18+ art does not');
    assert.match(await page.textContent(`.card[data-id="${MINE_18}"] .card-title`), /My own wolf.*YOURS/);
    assert.equal(await page.isVisible('#age-row'), true, 'other 18+ art is still hidden');
    // My art: both of theirs, and the count says so
    await openMenu(page);
    assert.equal(await page.textContent('#drawer-mine-btn .drawer-row-count'), '2');
    await page.click('#drawer-mine-btn');
    await page.waitForSelector('#themes-drawer', { state: 'hidden' });
    assert.deepEqual(await ids(page), [MINE_18, MINE_ALL].sort());
    // the picture view and Copy
    await page.click(`.card[data-id="${MINE_18}"] .card-title`);
    await page.waitForSelector('#lightbox.open');
    assert.equal(await page.textContent('#lb-title'), 'My own wolf');
    assert.equal(await page.isVisible('#lb-cover'), false);
    await page.click('#lb-copy');
    await page.waitForFunction(() => /Copied/.test(document.getElementById('lb-copy').textContent));
    assert.equal(await page.isVisible('#content-gate'), false, 'no check for their own art');
    // another device does not see it
    const other = await env.app({ unlocked: false, age: false });
    assert.equal(await other.page.locator(`.card[data-id="${MINE_18}"]`).count(), 0);
    assert.deepEqual(errors, []);
    assert.deepEqual(other.errors, []);
  });

  test('an owner who re-saves their All-ages art unchanged: it is not sorted any more — on the server and on their screen', async () => {
    seedOwner();
    const { page, errors } = await env.app({ unlocked: false, age: true, storage: { 'frostline:owner': OWNER } });
    await page.waitForFunction((id) => isMine(id), MINE_ALL);
    await page.evaluate((id) => openSubmitEdit(state.merged.find((p) => p.id === id)), MINE_ALL);
    await page.waitForSelector('#edit.open');
    await page.click('#edit-save');
    await page.waitForSelector('#save-sheet.open');
    assert.equal(await page.textContent('#edit-age-note'), "Your changes go live at once. People who haven't confirmed they're 18+ won't see it until the site owner has looked at it.");
    await page.click('#save-confirm');
    await page.waitForSelector('#edit', { state: 'hidden' });
    await waitFor(() => !('adult' in serverPiece(MINE_ALL)), 'the server copy is not sorted');
    const mine = await page.evaluate((id) => {
      const p = state.library.find((x) => x.id === id);
      return { local: p.adult, remembered: recentSubs.get(id)?.rec.adult };
    }, MINE_ALL);
    assert.deepEqual(mine, { local: undefined, remembered: undefined }, 'the screen follows the server: no All ages kept');
    await toastHas(page, /^Your art was updated\. People who haven't confirmed they're 18\+ won't see it until the site owner has looked at it\.$/);
    assert.deepEqual(errors, []);
  });

  test('analytics "Most-copied" shows "🔞 18+ art" and a plain thumbnail for 18+ pieces before the check — titles once confirmed', async () => {
    const { page, errors } = await env.app({ unlocked: true, age: false });
    await page.evaluate(() => loadAnalytics());
    await page.waitForSelector('#analytics-content li[data-piece-id="wolf-1"]', { state: 'attached' });
    const row = (id) => page.$eval(`#analytics-content li[data-piece-id="${id}"]`, (li) => ({
      title: li.querySelector('.an-title').textContent,
      thumb: li.querySelector('.an-thumb').textContent,
      art: !!li.querySelector('.an-thumb .art-freeze'),
    }));
    assert.deepEqual(await row('wolf-1'), { title: '🔞 18+ art', thumb: '🔞', art: false });
    assert.equal((await row('cat-1')).title, 'Sleepy cat');
    assert.equal((await row('cat-1')).art, true);
    const html = await page.$eval('#analytics-content', (el) => el.innerHTML);
    assert.equal(html.includes('Howling wolf'), false);
    await page.evaluate(() => { askAge(); });
    await answer(page, 1980);
    await page.waitForFunction(() => document.querySelector('#analytics-content li[data-piece-id="wolf-1"] .an-title')?.textContent === 'Howling wolf');
    assert.deepEqual(errors, []);
  });

  test('the Drafts, flagged and My art counts are what each view can show on this device', async () => {
    const { page, errors } = await env.app({ unlocked: true, age: false, ready: '#age-row:not([hidden])' });
    await page.evaluate(() => { state.flags = { 'wolf-1': { n: 1 }, 'cat-1': { n: 1 }, 'draft-1': { n: 1 } }; render(); });
    assert.equal(await page.textContent('#theme-tabs .theme-tab.flagged-tab'), 'flagged (1)', 'only the All-ages flagged piece shows here');
    await page.click('#theme-tabs .theme-tab.flagged-tab');
    assert.deepEqual(await ids(page), ['cat-1']);
    await openMenu(page);
    assert.equal(await page.isVisible('#drawer-drafts-btn'), true);
    assert.equal(await page.textContent('#drawer-drafts-btn .drawer-row-count'), '1', 'one of two drafts is All ages');
    await page.click('#drawer-drafts-btn');
    await page.waitForSelector('#themes-drawer', { state: 'hidden' });
    assert.deepEqual(await ids(page), ['draft-2']);
    // once confirmed, the counts include 18+ art
    await page.evaluate(() => { askAge(); });
    await answer(page, 1980);
    await page.waitForSelector('#content-gate', { state: 'hidden' });
    await openMenu(page);
    assert.equal(await page.textContent('#drawer-drafts-btn .drawer-row-count'), '2');
    assert.equal(await page.textContent('#theme-tabs .theme-tab.flagged-tab'), 'flagged (2)');
    assert.deepEqual(errors, []);
  });
});

/* ============================== Sort art for all ages ============================== */
siteSuite('wos135 review — Sort art for all ages', (env) => {
  beforeEach(() => env.reset({ library: LIB }));
  const open = async (page) => {
    await openMenu(page);
    await page.click('#drawer-sort-btn');
    await page.waitForSelector('#sort-modal.open');
    await page.waitForSelector('#themes-drawer', { state: 'hidden' });
  };
  const cur = (page) => page.evaluate(() => sortCurId);
  const left = (page) => page.textContent('#sort-count');
  const calm = (page) => page.waitForSelector('#sort-modal.open:not(.is-busy)');

  test('a double tap decides ONE piece: taps in the next ~400 ms are ignored', async () => {
    const { page, errors } = await env.app({ unlocked: true, age: true });
    await open(page);
    const first = await cur(page);
    await page.dblclick('#sort-all');
    const second = await cur(page);
    assert.notEqual(second, first);
    await page.click('#sort-adult');          // still within the quiet time
    assert.equal(await cur(page), second, 'the next piece was not decided by the extra taps');
    await waitFor(() => serverPiece(first).adult === false, 'the first piece saved');
    await page.waitForTimeout(300);
    assert.equal('adult' in serverPiece(second), false, 'the second piece was never saved');
    assert.equal(await left(page), `${UNSORTED.length - 1} left`);
    await calm(page);
    await page.click('#sort-adult');
    await waitFor(() => serverPiece(second).adult === true, 'after the pause, taps work again');
    assert.deepEqual(errors, []);
  });

  test('↩ Undo last puts the previous piece back as it was (saved the same way) and shows it again; it also undoes a Skip', async () => {
    const { page, errors } = await env.app({ unlocked: true, age: true });
    await open(page);
    assert.equal(await page.isVisible('#sort-undo'), false);
    const first = await cur(page);
    await page.click('#sort-all');
    await waitFor(() => serverPiece(first).adult === false, 'saved All ages');
    assert.equal(await page.textContent('#sort-undo'), '↩ Undo last');
    await calm(page);
    await page.click('#sort-undo');
    assert.equal(await cur(page), first, 'the undone piece is on screen again');
    assert.equal(await left(page), `${UNSORTED.length} left`);
    await waitFor(() => !('adult' in serverPiece(first)), 'back to not sorted on the server');
    assert.equal(serverPiece(first).title, LIB.find((p) => p.id === first).title, 'nothing else changed');
    // Skip, then undo the skip
    await calm(page);
    await page.click('#sort-skip');
    assert.equal(await left(page), `${UNSORTED.length - 1} left · 1 skipped`);
    await calm(page);
    await page.click('#sort-undo');
    assert.equal(await cur(page), first);
    assert.equal(await left(page), `${UNSORTED.length} left`);
    assert.equal(await page.isVisible('#sort-undo'), false, 'nothing more to undo');
    assert.deepEqual(errors, []);
  });

  test('a refused save shows a toast and does not move the screen off the piece on it', async () => {
    const { page, errors } = await env.app({ unlocked: true, age: true });
    await open(page);
    const first = await cur(page);
    __failNext({ op: 'set', prefix: `piece/${first}` });
    await page.click('#sort-all');
    const second = await cur(page);
    assert.notEqual(second, first);
    await toastHas(page, /Couldn’t save that/);
    await page.waitForTimeout(200);
    assert.equal(await cur(page), second, 'still on the same piece');
    assert.equal(await page.textContent('#sort-name'), LIB.find((p) => p.id === second).title);
    assert.equal(await left(page), `${UNSORTED.length} left`, 'the refused one counts as not sorted again');
    assert.equal('adult' in serverPiece(first), false);
    assert.deepEqual(errors, []);
  });

  test('focus stays inside the review screen and goes back to the ☰ button when it closes', async () => {
    const { page, errors } = await env.app({ unlocked: true, age: true });
    await page.focus('#hamburger');
    await page.keyboard.press('Enter');
    await page.waitForSelector('#themes-drawer.open');
    await page.focus('#drawer-sort-btn');
    await page.keyboard.press('Enter');
    await page.waitForSelector('#sort-modal.open');
    await page.waitForFunction(() => document.getElementById('sort-modal').contains(document.activeElement));
    for (let i = 0; i < 8; i++) {
      await page.keyboard.press('Tab');
      assert.equal(await page.evaluate(() => document.getElementById('sort-modal').contains(document.activeElement)), true, `Tab ${i}`);
    }
    for (let i = 0; i < 8; i++) {
      await page.keyboard.press('Shift+Tab');
      assert.equal(await page.evaluate(() => document.getElementById('sort-modal').contains(document.activeElement)), true, `Shift+Tab ${i}`);
    }
    await page.keyboard.press('Escape');
    await page.waitForSelector('#sort-modal', { state: 'hidden' });
    assert.equal(await active(page), 'hamburger', 'focus is back on the ☰ button');
    assert.deepEqual(errors, []);
  });
});
