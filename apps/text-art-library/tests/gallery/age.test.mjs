// wos135 — "18+ only where it's needed". Nothing is gated on load; each piece has its own
// marker (`adult`: false = All ages, true = 18+, missing = not sorted yet = 18+). A device that
// has not confirmed the birth-year check sees only All-ages art (one quiet row says 18+ art is
// hidden), 18+ pieces are covered in the picture view and in chat, and the game tools, chat
// sign-in, join links, events and Send feedback never ask. The curator sorts art with a chip on
// every card, "Who can see it" in the save sheet and ☰ › Sort art for all ages; submit-art never
// lets a submitter mark art All ages. Real app + real function files + in-memory Blobs (and the
// fake Supabase for chat); nothing here touches the internet.
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/age.test.mjs

import assert from 'node:assert/strict';
import path from 'node:path';
import { describe, beforeEach } from 'node:test';
import { siteSuite, test, APP_ROOT, PASSWORD, resetBackend } from './harness.mjs';
import { __dump, __seed, __writesBy, __serveStale } from './_helpers/blobs-stand-in.mjs';

const nbsp = (s) => s.replace(/ /g, '\u{A0}');
const piece = (id, title, art, extra = {}) => ({
  id, title, tags: [], art: nbsp(art), width: 8, height: art.split('\n').length, wosVerified: false, draft: false, ...extra,
});
const NEW_TS = (Date.now() - 60000).toString(36);
const WOLF_ART = '  /\\_/\\\n ( o.o )\n  > ^ <';
/* A small library with every kind of marker. Nothing in the real gallery ships marked. */
const LIB = [
  piece('cat-1', 'Sleepy cat', ' /\\_/\\\n( -.- )', { adult: false, tabs: ['animal'] }),        // All ages
  piece('plain-1', 'Snow line', '~~~~\n~~~~', { adult: false }),                                // All ages
  piece('wolf-1', 'Howling wolf', WOLF_ART, { tabs: ['animal'] }),                              // old piece, no marker → 18+
  piece('love-1', 'Big heart', ' /\\ /\\\n \\  /', { adult: true, tabs: ['love'] }),              // 18+
  piece('banner-1', 'Alliance banner', '╔════╗\n║ALLY║\n╚════╝'),                                // no marker → 18+
  piece('odd-1', 'Odd marker', '....', { adult: 'no' }),                                        // not a real marker → 18+
  piece(`user-${NEW_TS}-aaaa`, 'New for all', '++++', { adult: false }),
  piece(`user-${NEW_TS}-bbbb`, 'New grown-up', '####'),
  piece('draft-1', 'Unfinished dragon', '~~~~'),                                                // a draft, not sorted
].map((p) => (p.id === 'draft-1' ? { ...p, draft: true } : p));
const ALL_AGES = ['cat-1', 'plain-1', `user-${NEW_TS}-aaaa`].sort();
const PUBLISHED = LIB.filter((p) => !p.draft).map((p) => p.id).sort();
const UNSORTED = LIB.filter((p) => typeof p.adult !== 'boolean').map((p) => p.id);   // 5 (with the draft)

const FAKE = path.join(APP_ROOT, 'tests/gallery/_helpers/fake-supabase.js');
const USERS = [
  { id: '00000000-0000-4000-8000-00000000000a', username: 'alice', password: 'alicepass1', display_name: 'Alice', is_admin: true },
  { id: '00000000-0000-4000-8000-00000000000b', username: 'bob', password: 'bobpass12', display_name: 'Bob W' },
  { id: '00000000-0000-4000-8000-00000000000c', username: 'carol', password: 'carolpass1', display_name: null },
];
/** Records whether the age check was EVER on screen in this page load. */
const watchGate = {
  fn: () => {
    window.__gateSeen = false;
    document.addEventListener('DOMContentLoaded', () => {
      const g = document.getElementById('content-gate');
      if (!g) return;
      if (!g.hidden) window.__gateSeen = true;
      new MutationObserver(() => { if (!g.hidden) window.__gateSeen = true; }).observe(g, { attributes: true });
    });
  },
};

const ids = (page) => page.$$eval('.grid .card', (cs) => cs.map((c) => c.dataset.id).sort());
const gateOpen = (page) => page.evaluate(() => !document.getElementById('content-gate').hidden);
const confirmed = (page) => page.evaluate(() => localStorage.getItem('frostline:age18'));
const nowYear = (page) => page.evaluate(() => new Date().getFullYear());
const serverPiece = (id) => JSON.parse(__dump('frostline')[`piece/${id}`]);
const sideways = (page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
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
async function closeMenu(page) {
  await page.click('#drawer-close');
  await page.waitForSelector('#themes-drawer', { state: 'hidden' });
}
/** Fill the birth-year check and press the "18 or older" button. */
async function answer(page, year) {
  await page.waitForSelector('#content-gate:not([hidden])');
  await page.fill('#cg-year', String(year));
  await page.click('#cg-enter');
}

siteSuite('18+ only where it\'s needed — the gallery', (env) => {
  beforeEach(() => {
    env.reset({ library: LIB, tabs: { v: 2, tags: ['animal', 'love'] } });
    __seed('frostline', 'stat/copy/wolf-1', '9');
    __seed('frostline', 'stat/copy/cat-1', '3');
  });

  test('no gate on load: a new visitor sees the gallery at once — only All-ages art, and one quiet row', async () => {
    const { page, errors } = await env.app({ unlocked: false, age: false, init: [watchGate] });
    assert.equal(await gateOpen(page), false, 'no birth-year check on load');
    assert.equal(await page.evaluate(() => window.__gateSeen), false, 'not even for a moment');
    assert.equal(await page.evaluate(() => document.documentElement.classList.contains('gate-open')), false, 'the page scrolls');
    assert.deepEqual(await ids(page), ALL_AGES);
    assert.equal(await page.isVisible('#age-row'), true);
    assert.equal((await page.textContent('#age-row')).replace(/\s+/g, ' ').trim(), '🔞 18+ art is hidden — Show 18+ art');
    assert.equal(await page.locator('#age-row button').count(), 1, 'one quiet row, one button');
    // nothing of the 18+ pieces is on the page: not their titles, not their art
    const html = await page.content();
    for (const t of ['Howling wolf', 'Big heart', 'Alliance banner', 'Odd marker', 'New grown-up']) assert.equal(html.includes(t), false, t);
    assert.equal(html.includes(nbsp('( o.o )')), false, 'no 18+ art text');
    assert.equal(await confirmed(page), null);
    assert.deepEqual(errors, []);
  });

  test('every view leaves 18+ out: tabs, search, Favorites (and its count), the New and Popular rails', async () => {
    const { page, errors } = await env.app({ unlocked: false, age: false, likes: ['wolf-1', 'cat-1', 'love-1'] });
    // the rails: Popular has the most-copied ALL-AGES piece only, New the newest all-ages one
    await page.waitForSelector('#rail-popular:not([hidden]) .rail-card');
    assert.deepEqual(await page.$$eval('#rail-popular .rail-card', (els) => els.map((e) => e.dataset.id)), ['cat-1']);
    assert.deepEqual(await page.$$eval('#rail-new .rail-card', (els) => els.map((e) => e.dataset.id)), [`user-${NEW_TS}-aaaa`]);
    // tabs
    await page.click('#theme-tabs .theme-tab[data-tag="animal"]');
    assert.deepEqual(await ids(page), ['cat-1']);
    await page.click('#theme-tabs .theme-tab[data-tag="love"]');
    assert.deepEqual(await ids(page), []);
    assert.equal(await page.textContent('.grid-empty'), 'All the art here is 18+ for now. Tap Show 18+ art to see it.');
    assert.equal(await page.isVisible('#age-row'), true, 'the row says why, and offers the check');
    await page.click('#theme-tabs .theme-tab[data-tag="love"]');
    // search
    await page.fill('#search', 'wolf');
    assert.deepEqual(await ids(page), []);
    assert.equal(await page.textContent('.grid-empty'), 'All the art here is 18+ for now. Tap Show 18+ art to see it.');
    await page.fill('#search', 'cat');
    assert.deepEqual(await ids(page), ['cat-1']);
    await page.fill('#search', '');
    // Favorites: three liked, one All ages
    assert.equal(await page.textContent('#btn-favorites .favs-count'), '1', 'the count is what the view can show');
    await page.click('#btn-favorites');
    assert.deepEqual(await ids(page), ['cat-1']);
    assert.equal(await page.isVisible('#age-row'), true);
    assert.deepEqual(errors, []);
  });

  test('pieces with no marker (everything from before wos135) or a broken one count as 18+', async () => {
    const { page, errors } = await env.app({ unlocked: false, age: false });
    const shown = await page.evaluate(() => state.merged.filter((p) => canSee(p)).map((p) => p.id).sort());
    assert.deepEqual(shown, [...ALL_AGES, ].sort());
    assert.equal(await page.evaluate(() => canSee(state.merged.find((p) => p.id === 'odd-1'))), false, '"no" is not a marker');
    assert.equal(await page.evaluate(() => canSee({ id: 'x', art: 'x' })), false, 'no marker at all');
    assert.equal(await page.evaluate(() => canSee({ id: 'x', art: 'x', adult: null })), false);
    assert.equal(await page.evaluate(() => canSee({ id: 'x', art: 'x', adult: false })), true);
    assert.deepEqual(errors, []);
  });

  test('the check: a missing year is explained; the boundary year is refused (focus stays inside) and the check just closes (nobody is sent away); "Not now" and Esc close it', async () => {
    const { page, errors } = await env.app({ unlocked: false, age: false });
    const start = page.url();
    const year = await nowYear(page);
    await page.click('#age-row-btn');
    await page.waitForSelector('#content-gate:not([hidden])');
    assert.equal(await page.textContent('#cg-title'), '18+ art');
    assert.match(await page.textContent('#cg-desc'), /^Some art here is for adults only\./);
    assert.equal(await page.evaluate(() => document.activeElement.id), 'cg-year', 'the year box has focus');
    assert.equal(await page.evaluate(() => document.documentElement.classList.contains('gate-open')), true);
    assert.equal(await page.evaluate(() => document.getElementById('grid').inert), true, 'the gallery is out of reach meanwhile');
    // nothing typed
    await page.click('#cg-enter');
    assert.equal(await page.textContent('#cg-error'), 'Please enter your 4-digit birth year to continue.');
    for (const bad of ['12', String(year + 1), '1800']) {
      await page.fill('#cg-year', bad);
      await page.click('#cg-enter');
      assert.equal(await page.textContent('#cg-error'), 'Please enter your 4-digit birth year to continue.', bad);
    }
    assert.equal(await gateOpen(page), true, 'still open after a bad year');
    // the boundary year: could still be 17 — refused, then the check closes by itself
    await answer(page, year - 18);
    assert.equal(await page.textContent('#cg-error'), 'You must be 18 or older to see 18+ art.');
    assert.equal(await page.isDisabled('#cg-enter'), true, 'no second try while the refusal shows');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'cg-leave', 'focus stays inside the check (on "Not now")');
    await page.waitForSelector('#content-gate', { state: 'hidden', timeout: 4000 });
    assert.equal(page.url(), start, 'still on Frostline');
    assert.equal(await confirmed(page), null);
    assert.deepEqual(await ids(page), ALL_AGES, '18+ art stays hidden');
    assert.equal(await page.evaluate(() => document.getElementById('grid').inert), false, 'the gallery is back');
    // "Not now" only closes it
    await page.click('#age-row-btn');
    await page.waitForSelector('#content-gate:not([hidden])');
    assert.equal(await page.textContent('#cg-leave'), 'Not now');
    assert.equal(await page.getAttribute('#cg-year', 'autocomplete'), 'off', 'no birthday autofill');
    assert.equal(await page.inputValue('#cg-year'), '', 'a fresh check every time');
    await page.click('#cg-leave');
    await page.waitForSelector('#content-gate', { state: 'hidden' });
    assert.equal(page.url(), start);
    assert.deepEqual(await ids(page), ALL_AGES);
    // Esc
    await page.click('#age-row-btn');
    await page.waitForSelector('#content-gate:not([hidden])');
    await page.keyboard.press('Escape');
    await page.waitForSelector('#content-gate', { state: 'hidden' });
    assert.equal(await confirmed(page), null);
    assert.deepEqual(errors, []);
  });

  test('confirming (born more than 18 years ago) shows everything as before; the row goes; the menu offers to hide it again', async () => {
    const { page, errors } = await env.app({ unlocked: false, age: false });
    await page.click('#age-row-btn');
    await answer(page, (await nowYear(page)) - 19);
    await page.waitForSelector('#content-gate', { state: 'hidden' });
    assert.equal(await confirmed(page), '1', 'remembered on this device, under the same key as before');
    assert.deepEqual(await ids(page), PUBLISHED);
    assert.equal(await page.isVisible('#age-row'), false);
    assert.deepEqual(await page.$$eval('#rail-popular .rail-card', (els) => els.map((e) => e.dataset.id)), ['wolf-1', 'cat-1']);
    await openMenu(page);
    assert.equal(await page.textContent('#drawer-age-btn .drawer-row-label'), 'Hide 18+ art on this device');
    assert.deepEqual(errors, []);
  });

  test('people who confirmed before wos135 are not asked again: everything shows, no row', async () => {
    const { page, errors } = await env.app({ unlocked: false, age: true, init: [watchGate] });
    assert.deepEqual(await ids(page), PUBLISHED);
    assert.equal(await page.isVisible('#age-row'), false);
    assert.equal(await page.evaluate(() => window.__gateSeen), false);
    assert.deepEqual(errors, []);
  });

  test('hide again: ☰ › Hide 18+ art on this device takes it away at once and after a reload; the next look asks again', async () => {
    const { page, errors } = await env.app({ unlocked: false, age: false });
    await page.click('#age-row-btn');
    await answer(page, 1990);
    await page.waitForSelector('#age-row', { state: 'hidden' });
    await openMenu(page);
    await page.click('#drawer-age-btn');
    await page.waitForSelector('#themes-drawer', { state: 'hidden' });
    await page.waitForFunction(() => /18\+ art is hidden on this device/.test(document.getElementById('session-toast')?.textContent || ''));
    assert.equal(await confirmed(page), null);
    assert.deepEqual(await ids(page), ALL_AGES);
    assert.equal(await page.isVisible('#age-row'), true);
    await page.reload();
    await page.waitForSelector('.grid .card');
    assert.deepEqual(await ids(page), ALL_AGES, 'still hidden after a reload');
    await openMenu(page);
    assert.equal(await page.textContent('#drawer-age-btn .drawer-row-label'), 'Show 18+ art');
    await page.click('#drawer-age-btn');
    await page.waitForSelector('#content-gate:not([hidden])');
    await page.click('#cg-leave');
    assert.deepEqual(errors, []);
  });

  test('a remembered picture / "Open in gallery" of an 18+ piece shows a cover — never its title, art or Copy; confirming from the cover shows it', async () => {
    const { page, errors } = await env.app({ unlocked: false, age: false, clipboard: true, storage: { 'frostline:session': { lightboxId: 'wolf-1' } } });
    await page.waitForSelector('#lightbox.open');
    assert.equal(await page.textContent('#lb-title'), '🔞 18+ art');
    assert.equal(await page.isVisible('#lb-cover'), true);
    assert.equal((await page.textContent('#lb-cover')).replace(/\s+/g, ' ').trim(), '🔞 This piece is 18+ Show 18+ art');
    assert.equal(await page.isVisible('#lb-copy'), false);
    assert.equal(await page.isVisible('#lb-send'), false);
    assert.equal(await page.$eval('#lb-pre', (el) => el.textContent), '', 'the art is not in the page');
    assert.equal(await page.evaluate(() => document.getElementById('lightbox').textContent.includes('Howling wolf')), false);
    // Copy cannot run for it either (the check opens instead) — even if something calls it
    await page.evaluate(() => copyArt(state.merged.find((p) => p.id === 'wolf-1').art, document.createElement('button'), true, 'wolf-1'));
    await page.waitForSelector('#content-gate:not([hidden])');
    await page.click('#cg-leave');
    // the chat's "Open in gallery" for another 18+ piece: the same cover
    await page.evaluate(() => window.FrostlineHost.openPiece('love-1'));
    assert.equal(await page.textContent('#lb-title'), '🔞 18+ art');
    // an All-ages piece opens as usual
    await page.evaluate(() => window.FrostlineHost.openPiece('cat-1'));
    assert.equal(await page.textContent('#lb-title'), 'Sleepy cat');
    assert.equal(await page.isVisible('#lb-cover'), false);
    assert.equal(await page.isVisible('#lb-copy'), true);
    // back to the wolf, and confirm from its cover
    await page.evaluate(() => window.FrostlineHost.openPiece('wolf-1'));
    await page.click('#lb-cover-btn');
    await answer(page, 1980);
    await page.waitForSelector('#content-gate', { state: 'hidden' });
    assert.equal(await page.textContent('#lb-title'), 'Howling wolf', 'the picture opens in place');
    assert.equal(await page.isVisible('#lb-cover'), false);
    assert.ok((await page.$eval('#lb-pre', (el) => el.textContent)).includes(nbsp('( o.o )')));
    await page.click('#lb-copy');
    await page.waitForFunction(() => /Copied/.test(document.getElementById('lb-copy').textContent));
    assert.ok((await page.evaluate(() => navigator.clipboard.readText())).includes('( o.o )'.replace(/ /g, ' ')));
    assert.deepEqual(errors, []);
  });

  test('copy on a card works for All-ages art, and no Copy for 18+ art exists anywhere on the page', async () => {
    const { page, errors } = await env.app({ unlocked: false, age: false, clipboard: true });
    assert.equal(await page.locator('.card[data-id="wolf-1"], .card[data-id="love-1"]').count(), 0);
    await page.click('.card[data-id="cat-1"] .copy-btn');
    await page.waitForFunction(() => document.querySelector('.card[data-id="cat-1"] .copy-btn').classList.contains('copied'));
    assert.ok((await page.evaluate(() => navigator.clipboard.readText())).includes('( -.- )'.replace(/ /g, ' ')));
    assert.deepEqual(errors, []);
  });

  test('at 320px wide: the row, the check and the cover fit with no sideways scroll', async () => {
    const { page, errors } = await env.app({ unlocked: false, age: false, width: 320, height: 640 });
    assert.equal(await sideways(page), 0);
    const row = await page.$eval('#age-row', (el) => { const r = el.getBoundingClientRect(); return { left: r.left, right: r.right }; });
    assert.ok(row.left >= 0 && row.right <= 320, `the row fits: ${JSON.stringify(row)}`);
    await page.click('#age-row-btn');
    await page.waitForSelector('#content-gate:not([hidden])');
    assert.equal(await sideways(page), 0);
    const card = await page.$eval('.content-gate-card', (el) => { const r = el.getBoundingClientRect(); return { left: r.left, right: r.right }; });
    assert.ok(card.left >= 0 && card.right <= 320, `the check fits: ${JSON.stringify(card)}`);
    for (const id of ['cg-year', 'cg-leave', 'cg-enter']) {
      const h = await page.$eval(`#${id}`, (el) => el.getBoundingClientRect().height);
      assert.ok(h >= 40, `${id} is thumb-sized (${h}px)`);
    }
    await page.click('#cg-leave');
    await page.evaluate(() => window.FrostlineHost.openPiece('wolf-1'));
    await page.waitForSelector('#lb-cover:not([hidden])');
    assert.equal(await sideways(page), 0);
    assert.deepEqual(errors, []);
  });
});

siteSuite('18+ only where it\'s needed — never gated', (env) => {
  beforeEach(() => env.reset({ library: LIB }));
  const chatApp = (opts = {}) => env.app({
    unlocked: false, age: false, width: 390, height: 844, ...opts,
    init: [watchGate, { fn: (x) => { window.__FAKE_CHAT_SEED__ = x; }, arg: { users: USERS, invites: ['JOINME23'], friends: [['alice', 'bob']], ...(opts.seed || {}) } }, { path: FAKE }],
  });

  test('☰ Game tools (Game time, calculator), chat sign-in, events links and Send feedback open with no age check', async () => {
    const { page, errors } = await chatApp();
    await openMenu(page);
    await page.click('#drawer-time-btn');
    await page.waitForSelector('#tool-overlay.open .wt-clock');
    await page.keyboard.press('Escape');
    await page.waitForSelector('#tool-overlay', { state: 'hidden' });
    await openMenu(page);
    await page.click('#drawer-calc-btn');
    await page.waitForSelector('#tool-overlay.open');
    await page.keyboard.press('Escape');
    await page.waitForSelector('#tool-overlay', { state: 'hidden' });
    // chat: the sign-in screen
    await openMenu(page);
    await page.click('#btn-chat');
    await page.waitForSelector('#chat-overlay.open .chat-auth');
    await page.keyboard.press('Escape');
    await page.waitForSelector('#chat-overlay', { state: 'hidden' });
    // Send feedback
    await openMenu(page);
    await page.click('[data-section=feedback] .drawer-section-head');
    await page.waitForSelector('#feedback-form', { state: 'visible' });
    await closeMenu(page);
    assert.equal(await page.evaluate(() => window.__gateSeen), false, 'the check never showed');
    // a reminder's events link (#chat-events=…) opens chat straight away
    await page.goto(`${env.server.url}/index.html#chat-events=00000000-0000-4000-8000-0000000000e1`, { waitUntil: 'load' });
    await page.waitForSelector('#chat-overlay.open');
    assert.equal(await page.evaluate(() => window.__gateSeen), false);
    assert.deepEqual(errors, []);
  });

  test('an alliance join link (#join=…) opens the join screen with no age check', async () => {
    const { page, errors } = await chatApp({ seed: { persist: true } });
    const code = await page.evaluate(() => {
      const f = window.__fakeChat;
      const g = f.makeAlliance('alice');
      return f.as('alice').rpc('make_join_link', { p_conversation: g, p_people: 100, p_days: 0, p_approval: true });
    });
    await page.goto(`${env.server.url}/index.html?via=link#join=${code}`, { waitUntil: 'load' });
    await page.waitForSelector('.chat-panel[data-screen=join]');
    assert.equal(await page.evaluate(() => window.__gateSeen), false);
    assert.equal(await gateOpen(page), false);
    assert.deepEqual(errors, []);
  });
});

siteSuite('18+ only where it\'s needed — chat', (env) => {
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
  const send = (page, art) => page.evaluate((a) => {
    const f = window.__fakeChat;
    const bob = f.as('bob');
    const cid = bob.rpc('start_dm', { p_user: f.idOf('alice') });
    bob.rpc('send_message', { p_conversation: cid, p_body: null, p_art_id: a.id, p_art_title: a.title, p_art_text: a.art });
    return cid;
  }, art);

  test('18+ art cards are covered (no title, art or Copy in the page); All-ages cards show; the cover confirms and shows them', async () => {
    const { page, errors } = await chatApp({ clipboard: true });
    await signIn(page);
    await send(page, { id: 'wolf-1', title: 'Howling wolf', art: WOLF_ART });         // no marker → 18+
    await send(page, { id: 'cat-1', title: 'Sleepy cat', art: ' /\\_/\\\n( -.- )' });   // All ages
    await send(page, { id: null, title: 'Mystery piece', art: 'zz top zz' });           // unknown art → 18+
    await page.click('.chat-row');
    await page.waitForSelector('.cm-msg.has-art >> nth=2');
    const covers = await page.$$eval('.cm-art.is-covered .cm-art-cover', (els) => els.map((e) => e.textContent));
    assert.deepEqual(covers, ['🔞 18+ art — tap to confirm your age', '🔞 18+ art — tap to confirm your age']);
    assert.deepEqual(await page.$$eval('.cm-art-title', (els) => els.map((e) => e.textContent)), ['🎨 Sleepy cat']);
    assert.equal(await page.locator('.cm-art-copy').count(), 1, 'Copy only on the All-ages card');
    const panel = await page.$eval('.chat-panel', (el) => el.innerHTML);
    for (const t of ['Howling wolf', 'Mystery piece', 'zz top zz', '( o.o )']) assert.equal(panel.includes(t), false, `${t} is not in the page`);
    // the message menu offers the check, never "Copy for WoS"
    await page.locator('.cm-msg.has-art').nth(0).locator('.cm-bubble').focus();   // (a tap on the card would hit the cover)
    await page.keyboard.press('Enter');
    await page.waitForSelector('.chat-sheet-wrap.open');
    assert.equal(await page.locator('.chat-sheet-item:has-text("Copy for WoS")').count(), 0);
    await page.click('.chat-sheet-item:has-text("Show 18+ art")');
    await page.waitForSelector('#content-gate:not([hidden])');
    await page.keyboard.press('Escape');                       // closes the check, not chat
    await page.waitForSelector('#content-gate', { state: 'hidden' });
    assert.equal(await page.isVisible('#chat-overlay'), true, 'chat is still open');
    // tap a cover → the check (above chat) → confirmed → every card shows
    await page.click('.cm-art-cover >> nth=0');
    await answer(page, 1985);
    await page.waitForSelector('#content-gate', { state: 'hidden' });
    await page.waitForFunction(() => document.querySelectorAll('.cm-art.is-covered').length === 0);
    assert.deepEqual(await page.$$eval('.cm-art-title', (els) => els.map((e) => e.textContent)), ['🎨 Howling wolf', '🎨 Sleepy cat', '🎨 Mystery piece']);
    assert.equal(await page.locator('.cm-art-copy').count(), 3);
    await page.click('.cm-art-copy >> nth=0');
    await page.waitForFunction(() => /Copied/.test(document.querySelector('.chat-toast.show')?.textContent || ''));
    assert.deepEqual(errors, []);
  });

  test('the 🎨 art drawer leaves 18+ art out with a quiet row; confirming there fills it', async () => {
    const { page, errors } = await chatApp({ likes: ['wolf-1', 'cat-1'] });
    await signIn(page);
    await send(page, { id: 'cat-1', title: 'Sleepy cat', art: 'x' });
    await page.click('.chat-row');
    await page.click('.cm-art-btn');
    await page.waitForSelector('.cm-drawer .cm-drawer-tile');
    assert.equal(await page.textContent('.cm-drawer-tab.is-on'), '⭐ Favorites (1)');
    await page.click('.cm-drawer-tab:text-is("All")');
    assert.deepEqual((await page.$$eval('.cm-drawer-tile .cm-drawer-name', (els) => els.map((e) => e.textContent))).sort(), ['New for all', 'Sleepy cat', 'Snow line']);
    assert.equal((await page.textContent('.cm-drawer-age')).replace(/\s+/g, ' ').trim(), '🔞 18+ art is hidden — Show 18+ art');
    await page.click('.cm-drawer-age-btn');
    await answer(page, 1975);
    await page.waitForSelector('.cm-drawer-age', { state: 'hidden' });
    assert.equal(await page.locator('.cm-drawer-tile').count(), PUBLISHED.length);
    assert.match(await page.textContent('.cm-drawer-tabs'), /Favorites \(2\)/);
    assert.deepEqual(errors, []);
  });
});

siteSuite('18+ only where it\'s needed — the curator', (env) => {
  beforeEach(() => env.reset({ library: LIB }));

  test('every card has an "All ages / 18+" chip; a tap saves at once through save-art (with the editor password)', async () => {
    const { page, errors } = await env.app({ unlocked: true, age: true });
    const chip = (id) => page.$eval(`.card[data-id="${id}"] .chip-age`, (c) => ({ text: c.textContent, all: c.classList.contains('is-all'), unsorted: c.classList.contains('is-unsorted'), pressed: c.getAttribute('aria-pressed') }));
    assert.deepEqual(await chip('cat-1'), { text: 'All ages', all: true, unsorted: false, pressed: 'true' });
    assert.deepEqual(await chip('love-1'), { text: '18+', all: false, unsorted: false, pressed: 'false' });
    assert.deepEqual(await chip('wolf-1'), { text: '18+', all: false, unsorted: true, pressed: 'false' }, 'not sorted yet: 18+, dashed');
    await page.click('.card[data-id="wolf-1"] .chip-age');
    assert.deepEqual(await chip('wolf-1'), { text: 'All ages', all: true, unsorted: false, pressed: 'true' });
    await waitFor(() => serverPiece('wolf-1').adult === false, 'wolf-1 saved as All ages');
    assert.ok(__writesBy('frostline', 'save-art').some((w) => w.key === 'piece/wolf-1'), 'through save-art');
    await page.click('.card[data-id="cat-1"] .chip-age');
    await waitFor(() => serverPiece('cat-1').adult === true, 'cat-1 saved as 18+');
    assert.equal(serverPiece('cat-1').title, 'Sleepy cat', 'nothing else changed');
    // a visitor's page has no chip at all
    const v = await env.app({ unlocked: false, age: true });
    assert.equal(await v.page.locator('.chip-age').count(), 0);
    assert.deepEqual(errors, []);
    assert.deepEqual(v.errors, []);
  });

  test('☰ › Sort art for all ages: one piece at a time, All ages / 18+ / Skip, "N left · N skipped", drafts last, skipped ones again at the end', async () => {
    const { page, errors } = await env.app({ unlocked: true, age: true });
    await openMenu(page);
    assert.equal(await page.textContent('#drawer-sort-btn .drawer-row-label'), 'Sort art for all ages');
    assert.equal(await page.textContent('#drawer-sort-btn .drawer-row-count'), String(UNSORTED.length));
    await page.click('#drawer-sort-btn');
    await page.waitForSelector('#sort-modal.open');
    await page.waitForSelector('#themes-drawer', { state: 'hidden' });
    const left = () => page.textContent('#sort-count');
    const cur = () => page.evaluate(() => sortCurId);
    // taps right after a decision are ignored for a moment: wait for the screen to take taps again
    const tap = async (sel) => { await page.waitForSelector('#sort-modal.open:not(.is-busy)'); await page.click(sel); };
    assert.equal(await left(), `${UNSORTED.length} left`);
    assert.equal(await page.isVisible('#sort-art .art-freeze'), true, 'the piece is shown big');
    assert.equal(await page.isVisible('#sort-undo'), false, 'nothing to undo yet');
    const seen = [];
    // 1: All ages
    let id = await cur(); seen.push(id);
    assert.equal(await page.textContent('#sort-name'), LIB.find((p) => p.id === id).title);
    await tap('#sort-all');
    await waitFor(() => serverPiece(id).adult === false, `${id} → All ages`);
    assert.equal(await left(), `${UNSORTED.length - 1} left`);
    // 2: 18+
    id = await cur(); seen.push(id);
    await tap('#sort-adult');
    await waitFor(() => serverPiece(id).adult === true, `${id} → 18+`);
    assert.equal(await left(), `${UNSORTED.length - 2} left`);
    // 3: Skip — still not sorted; counted apart
    const skipped = await cur(); seen.push(skipped);
    await tap('#sort-skip');
    assert.equal(await left(), `${UNSORTED.length - 3} left · 1 skipped`);
    assert.notEqual(typeof serverPiece(skipped).adult, 'boolean', 'a skipped piece is not saved');
    // 4 and 5: 18+, then the draft comes last
    id = await cur(); seen.push(id);
    await tap('#sort-adult');
    await waitFor(() => serverPiece(id).adult === true, `${id} → 18+`);
    id = await cur(); seen.push(id);
    assert.equal(id, 'draft-1', 'drafts come after the published art');
    assert.match(await page.textContent('#sort-name'), /DRAFT/);
    await tap('#sort-skip');
    // only skipped ones are left
    await page.waitForSelector('#sort-done:not([hidden])');
    assert.equal(await page.textContent('#sort-done-text'), 'You skipped 2 pieces — still 18+ until sorted.');
    assert.equal(await left(), '0 left · 2 skipped');
    await tap('#sort-again');
    assert.equal(await left(), '2 left');
    id = await cur();
    assert.equal(id, skipped, 'the skipped ones come round again, in order');
    await tap('#sort-all');
    await tap('#sort-adult');
    await page.waitForSelector('#sort-done:not([hidden])');
    assert.equal(await page.textContent('#sort-done-text'), 'All sorted ✓ Every piece is marked All ages or 18+.');
    assert.equal(await left(), '0 left');
    assert.equal(await page.isVisible('#sort-again'), false);
    await waitFor(() => LIB.every((p) => typeof serverPiece(p.id).adult === 'boolean'), 'everything saved');
    assert.equal(new Set(seen).size, seen.length, 'never the same piece twice in a round');
    await page.click('#sort-close');
    await page.waitForSelector('#sort-modal', { state: 'hidden' });
    assert.equal(await page.locator('.chip-age.is-unsorted').count(), 0, 'the cards show the new markers');
    await openMenu(page);
    assert.equal(await page.isVisible('#drawer-sort-btn .drawer-row-count'), false, 'nothing left to sort');
    assert.deepEqual(errors, []);
  });

  test('a curator who has not confirmed their age is asked first ("under 18" opens nothing)', async () => {
    const { page, errors } = await env.app({ unlocked: true, age: false });
    await openMenu(page);
    await page.click('#drawer-sort-btn');
    await page.waitForSelector('#content-gate:not([hidden])');
    await page.click('#cg-leave');
    await page.waitForSelector('#content-gate', { state: 'hidden' });
    assert.equal(await page.isVisible('#sort-modal'), false);
    await openMenu(page);
    await page.click('#drawer-sort-btn');
    await answer(page, 1970);
    await page.waitForSelector('#sort-modal.open');
    assert.equal(await page.textContent('#sort-count'), `${UNSORTED.length} left`);
    assert.deepEqual(errors, []);
  });

  test('the review screen fits 320px with no sideways scroll', async () => {
    const { page, errors } = await env.app({ unlocked: true, age: true, width: 320, height: 640 });
    await page.evaluate(() => openSortArt());
    await page.waitForSelector('#sort-modal.open .sort-btn');
    assert.equal(await sideways(page), 0);
    const btns = await page.$$eval('#sort-modal .sort-btn', (els) => els.map((e) => { const r = e.getBoundingClientRect(); return { l: r.left, r: r.right, h: r.height }; }));
    assert.ok(btns.every((b) => b.l >= 0 && b.r <= 320 && b.h >= 48), `big buttons that fit: ${JSON.stringify(btns)}`);
    assert.deepEqual(errors, []);
  });

  test('"Who can see it" in the save sheet: the curator picks All ages or 18+; new art starts not sorted', async () => {
    const { page, errors } = await env.app({ unlocked: true, age: true });
    await page.click('.card[data-id="cat-1"] .icon-btn[title="Edit"]');
    await page.waitForSelector('#edit.open');
    await page.click('#edit-save');
    await page.waitForSelector('#save-sheet.open');
    assert.equal(await page.isVisible('#edit-age-editor'), true);
    assert.equal(await page.isVisible('#edit-age-own'), false, 'no visitor checkbox for the curator');
    assert.equal(await page.getAttribute('#edit-age-editor .age-opt[data-age="all"]', 'aria-pressed'), 'true');
    assert.equal(await page.textContent('#edit-age-note'), 'Everyone sees it.');
    await page.click('#edit-age-editor .age-opt[data-age="adult"]');
    assert.equal(await page.getAttribute('#edit-age-editor .age-opt[data-age="adult"]', 'aria-pressed'), 'true');
    await page.click('#save-confirm');
    await page.waitForSelector('#edit', { state: 'hidden' });
    await waitFor(() => serverPiece('cat-1').adult === true, 'cat-1 is 18+ now');
    // new art
    await page.click('#btn-add');
    await page.waitForSelector('#edit.open');
    await page.evaluate(() => { const t = document.getElementById('edit-art-input'); t.value = 'fresh'; t.dispatchEvent(new Event('input', { bubbles: true })); });
    await page.click('#edit-save');
    await page.waitForSelector('#save-sheet.open');
    assert.deepEqual(await page.$$eval('#edit-age-editor .age-opt', (bs) => bs.map((b) => b.getAttribute('aria-pressed'))), ['false', 'false']);
    assert.equal(await page.textContent('#edit-age-note'), 'Not sorted yet — it shows as 18+ until you pick.');
    await page.fill('#edit-title-input', 'Fresh one');
    await page.click('#save-confirm');
    await page.waitForSelector('#edit', { state: 'hidden' });
    await waitFor(() => Object.values(__dump('frostline')).some((v) => v.includes('"Fresh one"')), 'saved');
    const fresh = JSON.parse(Object.values(__dump('frostline')).find((v) => v.includes('"Fresh one"')));
    assert.equal('adult' in fresh, false, 'nothing ships pre-marked');
    assert.deepEqual(errors, []);
  });

  test('a visitor\'s submission is 18+ until a curator marks it; they can mark it 18+ but get no All-ages choice; they are told so plainly', async () => {
    const { page, errors } = await env.app({ unlocked: false, age: false });
    const NOTE = "Your art goes live at once. People who haven't confirmed they're 18+ won't see it until the site owner has looked at it.";
    const submit = async (title, mark) => {
      await page.click('#btn-submit-art');
      await page.waitForSelector('#edit.open');
      await page.evaluate(() => { const t = document.getElementById('edit-art-input'); t.value = 'my art'; t.dispatchEvent(new Event('input', { bubbles: true })); });
      await page.click('#edit-save');
      await page.waitForSelector('#save-sheet.open');
      assert.equal(await page.isVisible('#edit-age-editor'), false, 'no All ages choice');
      assert.equal(await page.isVisible('#edit-age-own'), true);
      assert.equal(await page.isChecked('#edit-age-own-input'), false);
      assert.equal(await page.textContent('#edit-age-note'), NOTE);
      if (mark) await page.check('#edit-age-own-input');
      await page.fill('#edit-title-input', title);
      await page.click('#save-confirm');
      await page.waitForSelector('#edit', { state: 'hidden' });
      await waitFor(() => Object.values(__dump('frostline')).some((v) => v.includes(`"${title}"`)), `${title} saved`);
      return JSON.parse(Object.values(__dump('frostline')).find((v) => v.includes(`"${title}"`)));
    };
    const plain = await submit('Mine plain', false);
    assert.equal('adult' in plain, false, 'not sorted (18+)');
    await page.waitForFunction(() => document.getElementById('session-toast')?.textContent
      === "Your art is live. People who haven't confirmed they're 18+ won't see it until the site owner has looked at it.");
    const marked = await submit('Mine marked', true);
    assert.equal(marked.adult, true);
    assert.deepEqual(errors, []);
  });

  test('export (⬇ art.js) keeps the markers', async () => {
    const { page, errors } = await env.app({ unlocked: true, age: true });
    const [dl] = await Promise.all([page.waitForEvent('download'), page.click('#btn-export')]);
    const text = await (await import('node:fs/promises')).readFile(await dl.path(), 'utf8');
    const block = (id) => text.slice(text.indexOf(`id: "${id}"`), text.indexOf('},', text.indexOf(`id: "${id}"`)));
    assert.match(block('cat-1'), /adult: false,/);
    assert.match(block('love-1'), /adult: true,/);
    assert.doesNotMatch(block('wolf-1'), /adult:/);
    assert.doesNotMatch(block('odd-1'), /adult:/, 'a broken marker is not exported');
    assert.deepEqual(errors, []);
  });
});

/* ---------------- the functions (no browser) ---------------- */
const { handler: submitArt } = await import('../../netlify/functions/submit-art.js');
const { handler: saveArt } = await import('../../netlify/functions/save-art.js');
const { handler: getArt } = await import('../../netlify/functions/get-art.js');
const call = async (handler, { method = 'POST', body, auth = null } = {}) => {
  const res = await handler({ httpMethod: method, headers: auth ? { authorization: `Bearer ${auth}` } : {}, body: body === undefined ? undefined : JSON.stringify(body) });
  let json = null;
  try { json = res.body ? JSON.parse(res.body) : null; } catch { /* not JSON */ }
  return { status: res.statusCode, json };
};
const OWNER = ['visitor', 'device', 'secret', 'for', 'age', 'tests'].join('-');
const visitor = (body) => call(submitArt, { body: { ownerToken: OWNER, ...body } });
const stored = (id) => { const raw = __dump('frostline')[`piece/${id}`]; return raw === undefined ? undefined : JSON.parse(raw); };
const mine = (extra = {}) => ({ id: 'user-age1', title: 'My art', tags: ['snow'], art: 'hi there', width: 8, height: 1, ...extra });

describe('submit-art: a submitter can mark their art 18+, never All ages', () => {
  beforeEach(() => resetBackend({ library: [] }));

  test('new art with no marker is stored not sorted (it shows as 18+)', async () => {
    assert.equal((await visitor({ action: 'create', piece: mine() })).status, 200);
    assert.equal('adult' in stored('user-age1'), false);
  });

  test('new art marked 18+ by its submitter is stored 18+', async () => {
    assert.equal((await visitor({ action: 'create', piece: mine({ adult: true }) })).status, 200);
    assert.equal(stored('user-age1').adult, true);
  });

  test('new art claiming All ages is refused (403) and nothing is stored', async () => {
    const r = await visitor({ action: 'create', piece: mine({ adult: false }) });
    assert.equal(r.status, 403);
    assert.equal(r.json.error, 'Only a curator can mark art All ages');
    assert.equal(stored('user-age1'), undefined);
    assert.equal(__dump('frostline')['owner/user-age1'], undefined);
  });

  test('a marker that is not true/false is refused', async () => {
    for (const adult of ['no', 0, 1, 'false', {}]) {
      const r = await visitor({ action: 'create', piece: mine({ adult }) });
      assert.equal(r.status, 400, JSON.stringify(adult));
      assert.equal(r.json.error, 'Invalid adult');
    }
  });

  test('an owner edit cannot claim All ages either (403, the stored piece is untouched)', async () => {
    await visitor({ action: 'create', piece: mine() });
    const before = __dump('frostline')['piece/user-age1'];
    const r = await visitor({ action: 'update', piece: mine({ title: 'v2', adult: false }) });
    assert.equal(r.status, 403);
    assert.equal(__dump('frostline')['piece/user-age1'], before);
  });

  test('an owner edit — even one that changes nothing — takes a curator\'s All ages away (back to not sorted); it never writes adult:false', async () => {
    await visitor({ action: 'create', piece: mine() });
    const base = stored('user-age1');                                                   // as the server keeps it
    for (const change of [{}, { art: 'hi there!' }, { title: 'My art 2' }, { tags: ['snow', 'night'] }]) {
      __seed('frostline', 'piece/user-age1', { ...base, adult: false });                // the curator marked it
      assert.equal((await visitor({ action: 'update', piece: mine(change) })).status, 200);
      assert.equal('adult' in stored('user-age1'), false, `${JSON.stringify(change)}: back to not sorted (18+)`);
    }
  });

  test('a stale read of an older All-ages copy cannot bring All ages back', async () => {
    await visitor({ action: 'create', piece: mine({ adult: true }) });
    const now = stored('user-age1');
    // the store still answers with an older copy the curator had marked All ages
    __serveStale('piece/user-age1', { ...now, adult: false }, 5);
    assert.equal((await visitor({ action: 'update', piece: mine() })).status, 200);
    assert.notEqual(__dump('frostline')['piece/user-age1'].includes('"adult":false'), true, 'never adult:false from an owner');
  });

  test('18+ stays 18+ through an owner edit; an owner can move their All-ages art to 18+', async () => {
    await visitor({ action: 'create', piece: mine({ adult: true }) });
    await visitor({ action: 'update', piece: mine({ art: 'changed' }) });
    assert.equal(stored('user-age1').adult, true);
    __seed('frostline', 'piece/user-age1', { ...stored('user-age1'), adult: false });
    await visitor({ action: 'update', piece: mine({ art: 'changed', adult: true }) });
    assert.equal(stored('user-age1').adult, true);
  });

  test('the admin password may set either marker through submit-art too', async () => {
    const r = await call(submitArt, { body: { action: 'create', piece: mine({ adult: false }) }, auth: PASSWORD });
    assert.equal(r.status, 200);
    assert.equal(stored('user-age1').adult, false);
    await call(submitArt, { body: { action: 'update', piece: mine({ art: 'admin fix' }) }, auth: PASSWORD });
    assert.equal(stored('user-age1').adult, false, 'the admin\'s own edit keeps the marker');
  });
});

describe('save-art / get-art: the marker lives on the piece; only the editor password changes it', () => {
  beforeEach(() => resetBackend({ library: [piece('wolf-1', 'Howling wolf', 'x')] }));

  test('without the editor password save-art refuses (401) and nothing changes', async () => {
    const before = __dump('frostline')['piece/wolf-1'];
    for (const auth of [null, 'wrong']) {
      const r = await call(saveArt, { body: { piece: { ...JSON.parse(before), adult: false } }, auth });
      assert.equal(r.status, 401);
    }
    assert.equal(__dump('frostline')['piece/wolf-1'], before);
  });

  test('with it, the marker is stored on the piece and get-art returns it as stored (no marker → none)', async () => {
    resetBackend({ library: [piece('wolf-1', 'Howling wolf', 'x'), piece('cat-1', 'Sleepy cat', 'y')] });
    const r = await call(saveArt, { body: { piece: { ...stored('wolf-1'), adult: false } }, auth: PASSWORD });
    assert.equal(r.status, 200);
    const lib = (await call(getArt, { method: 'GET' })).json.library;
    assert.equal(lib.find((p) => p.id === 'wolf-1').adult, false);
    assert.equal('adult' in lib.find((p) => p.id === 'cat-1'), false, 'an older piece has no marker (the app counts it as 18+)');
  });
});
