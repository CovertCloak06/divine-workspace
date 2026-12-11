// Wave 4 step 5 — gift codes as chat cards: 🎁 in the message box (every member of a group) and "Share a
// gift code" in the menu of my own message, the editor (the database's checks in its words, an end day in
// UTC and your time, a note), the card (the code in a pill, Copy, the official page, how to redeem, the note
// in <bdi>), my own state (Redeemed, Didn't work and its reasons, Hide/Show, taking it back), the advice
// lines, Mark as ended (the poster and leaders), the ☰ "🎁 N codes to redeem" row and its Gift codes sheet,
// a database without gift codes, signing out, reads (batched, at most once a minute per card, at once after
// my own tap), and a 320px phone. The real app against the fake Supabase
// (tests/gallery/_helpers/fake-supabase.js — the same rules and words as
// supabase/migrations/20261216000000_chat_gift_codes.sql). The date is fixed at 2026-12-10 14:05 UTC (a
// Thursday), the phone is in Europe/Berlin (UTC+1) with a 24-hour locale.
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/gifts.test.mjs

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
  erin: '00000000-0000-4000-8000-00000000000e',
  finn: '00000000-0000-4000-8000-00000000000f',
};
const USERS = [
  { id: ID.alice, username: 'alice', password: 'alicepass1', display_name: 'Alice', is_admin: true },
  { id: ID.bob, username: 'bob', password: 'bobpass12', display_name: 'Bob W' },
  { id: ID.carol, username: 'carol', password: 'carolpass1', display_name: null },
  { id: ID.dave, username: 'dave', password: 'davepass12', display_name: '<b>Dave</b>' },
  { id: ID.erin, username: 'erin', password: 'erinpass12', display_name: 'Erin' },
  { id: ID.finn, username: 'finn', password: 'finnpass12', display_name: 'Finn' },
];

/** The app with the fake Supabase, a saved chat login for `as`, and the date fixed. gap: the card's
 *  "at most one read a minute" in ms (shortened for the read tests). */
async function giftApp(env, { as = 'alice', seed = {}, width = 390, height = 844, gap = null, ...opts } = {}) {
  const s = { users: USERS, invites: [], friends: [['alice', 'bob'], ['alice', 'carol'], ['alice', 'dave'], ['alice', 'erin'], ['alice', 'finn']], ...seed };
  const init = [{ fn: (x) => { window.__FAKE_CHAT_SEED__ = x; }, arg: s }, { path: FAKE }];
  if (gap) init.unshift({ fn: (g) => { window.__frostlineChatTimeouts = { giftGap: g }; }, arg: gap });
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
/** alice's alliance "[iCe] Wolves": carol is R4; bob, dave, erin and finn members. */
const makeAlliance = (page) => backend(page, () => {
  const f = window.__fakeChat;
  const g = f.makeAlliance('alice');
  f.as('alice').rpc('add_group_members', { p_conversation: g, p_members: ['bob', 'carol', 'dave', 'erin', 'finn'].map((u) => f.idOf(u)) });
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
/** A code shared through the backend. Resolves the code's id. */
const share = (page, gid, code, who = 'carol', extra = {}) => backend(page, ({ g, c, w, x }) => {
  const f = window.__fakeChat;
  const mid = f.as(w).rpc('share_gift_code', { p_conversation: g, p_code: c, ...x });
  return f.messages.find((m) => m.id === mid).card_id;
}, { g: gid, c: code, w: who, x: extra });
const mark = (page, who, id, status, reason = null) => backend(page, ({ w, i, s, r }) => window.__fakeChat.as(w).rpc('mark_gift_code', { p_code: i, p_status: s, p_reason: r }), { w: who, i: id, s: status, r: reason });
const tryAs = (page, who, name, args) => backend(page, ({ w, n, a }) => {
  try { return { ok: window.__fakeChat.as(w).rpc(n, a) }; } catch (e) { return { err: e.message, code: e.code }; }
}, { w: who, n: name, a: args });
const codeRow = (page, id) => backend(page, (i) => JSON.parse(JSON.stringify(window.__fakeChat.giftCodes.find((g) => g.id === i) || null)), id);
const marksOf = (page, id) => backend(page, (i) => window.__fakeChat.giftMarks.filter((k) => k.code_id === i).map((k) => ({ ...k })), id);
const myMark = (page, id, who = 'alice') => backend(page, ({ i, u }) => { const k = window.__fakeChat.giftMarks.find((x) => x.code_id === i && x.user_id === window.__fakeChat.idOf(u)); return k ? [k.status, k.reason] : null; }, { i: id, u: who });
const msgSeq = (page, id) => backend(page, (i) => window.__fakeChat.messages.find((m) => m.card_id === i && m.card_kind === 'gift').seq, id);
const reads = (page) => backend(page, () => window.__fakeChat.calls.filter((c) => c.name === 'gift_code_status').length);
const lastRead = (page) => backend(page, () => window.__fakeChat.calls.filter((c) => c.name === 'gift_code_status').at(-1)?.args.p_ids || null);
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
const cardSel = (id) => `.cm-msg.has-card .gf-card[data-gift="${id}"]`;
const inCard = (id, sel) => `${cardSel(id)} ${sel}`;
const cardBtn = (id, k) => inCard(id, `button[data-k="${k}"]`);
const state = (page, id) => page.textContent(inCard(id, '.gf-state'));
const advice = (page, id) => page.$$eval(inCard(id, '.gf-adv'), (els) => els.map((e) => e.textContent));
const stateIs = (page, id, text) => page.waitForFunction(({ s, t }) => document.querySelector(s)?.textContent === t, { s: inCard(id, '.gf-state'), t: text });
const adviceIs = (page, id, list) => page.waitForFunction(({ s, l }) => JSON.stringify([...document.querySelectorAll(s)].map((e) => e.textContent)) === JSON.stringify(l), { s: inCard(id, '.gf-adv'), l: list });
const noSideways = (page) => page.evaluate(() => {
  const b = document.querySelector('.chat-body');
  return { body: b.scrollWidth - b.clientWidth, doc: document.documentElement.scrollWidth - document.documentElement.clientWidth };
});
const giftRow = '#drawer-sections [data-chat-go="gifts"]';

siteSuite('gifts', (env) => {
  test('any member shares from 🎁: the editor speaks the database\'s words, the end day shows in UTC and your time; the card has the code pill, Copy, the official page and how to redeem, the note in <bdi>', async () => {
    const { page, errors } = await giftApp(env, { as: 'bob' });
    const gid = await makeAlliance(page);
    await openConvo(page);
    assert.equal(await page.isVisible('.cm-gift-btn'), true, '🎁 for a member');
    assert.equal(await page.isVisible('.cm-poll-btn'), false, '(📊 is for R5/R4)');
    await page.click('.cm-gift-btn');
    await page.waitForSelector('.chat-sheet-wrap.open .gf-edit');
    assert.equal(await page.textContent('.chat-sheet .chat-sheet-title'), '🎁 Share a gift code');
    assert.equal(await page.isDisabled('.gf-share'), true);
    assert.equal(await page.textContent('.gf-savehint'), 'Type the gift code');
    await page.fill('.gf-code-input', 'WOS 24');
    assert.equal(await page.textContent('.gf-savehint'), 'A gift code is 4 to 24 letters and numbers (no spaces)');
    await page.fill('.gf-code-input', `  WOS2024xmas${'​'} `);
    assert.equal(await page.textContent('.gf-savehint'), '');
    assert.equal(await page.isDisabled('.gf-share'), false);
    assert.equal(await page.getAttribute('.gf-end-input', 'min'), '2026-12-10', 'today (UTC) …');
    assert.equal(await page.getAttribute('.gf-end-input', 'max'), '2027-02-08', '… to 60 days ahead');
    assert.equal(await page.textContent('.gf-end-line'), 'A UTC day: the code works until 23:59 UTC that day.');
    await page.fill('.gf-end-input', '2026-12-19');
    assert.equal(await page.textContent('.gf-end-line'), 'Ends Sat 19 Dec · 23:59 UTC · 00:59 your time (Sun)');
    await page.fill('.gf-note-input', '<b>Bring</b> a friend');
    await page.click('.gf-share');
    await toastIs(page, 'Gift code shared');
    const [g] = await backend(page, () => window.__fakeChat.giftCodes.map((x) => ({ ...x })));
    assert.deepEqual([g.code, g.ends_on, g.note, g.posted_by, g.conversation_id], ['WOS2024xmas', '2026-12-19', '<b>Bring</b> a friend', ID.bob, gid], 'kept exactly as typed (spaces and invisible characters around it dropped)');
    assert.equal(await backend(page, () => window.__fakeChat.messages.at(-1).body), '🎁 WOS2024xmas — <b>Bring</b> a friend', 'the message text, for older apps and the chats list');
    await page.waitForSelector(inCard(g.id, '.gf-code'));
    assert.equal(await page.textContent(inCard(g.id, '.gf-head')), '🎁 Gift code');
    assert.equal(await page.textContent(inCard(g.id, '.gf-code')), 'WOS2024xmas');
    assert.equal(await page.getAttribute(inCard(g.id, '.gf-code'), 'translate'), 'no');
    assert.equal(await page.$eval(inCard(g.id, '.gf-code'), (e) => getComputedStyle(e).fontFamily), "\"JetBrains Mono\", ui-monospace, monospace", 'a monospace pill');
    assert.equal(await page.textContent(inCard(g.id, '.gf-note bdi')), '<b>Bring</b> a friend', 'the note as text, in <bdi>');
    assert.equal(await page.locator(inCard(g.id, '.gf-note b')).count(), 0, '(never as HTML)');
    assert.equal(await page.textContent(inCard(g.id, '.gf-ends')), 'Ends Sat 19 Dec · 23:59 UTC · 00:59 your time (Sun)');
    const link = await page.$eval(inCard(g.id, 'a.gf-official'), (a) => [a.textContent, a.href, a.target, a.rel]);
    assert.deepEqual(link, ['Open the official page', 'https://wos-giftcode.centurygame.com/', '_blank', 'noopener noreferrer']);
    assert.deepEqual(await page.$$eval(inCard(g.id, '.gf-how li'), (els) => els.map((e) => e.textContent)),
      ['Android: Avatar → Settings → Gift Code', 'iPhone: Use the website with your Player ID']);
    assert.deepEqual(await advice(page, g.id), ['New, nobody checked yet']);
    assert.equal(await state(page, g.id), 'Not done yet');
    assert.equal(await page.isVisible(cardBtn(g.id, 'end')), true, 'the poster may mark it ended');
    await page.click(cardBtn(g.id, 'copy'));
    await toastIs(page, 'Code copied — paste it in the game');
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), 'WOS2024xmas');
    assert.equal(await page.isVisible('.chat-sheet-wrap'), false, 'tapping a card button does not open the message menu');
    // the database has the last word: the same code again is refused in its words, and the editor stays
    await page.click('.cm-gift-btn');
    await page.fill('.gf-code-input', 'WOS2024xmas');
    await page.click('.gf-share');
    await page.waitForFunction(() => document.querySelector('.gf-edit-error')?.textContent === 'This code was already shared here');
    assert.equal(await page.isVisible('.gf-edit'), true);
    await page.keyboard.press('Escape');
    assert.deepEqual(errors, []);
  });

  test('"Share a gift code" in the menu of my own text message, filled in with the code it most likely carries; not on others\' messages, not on cards', async () => {
    const { page, errors } = await giftApp(env);
    const gid = await makeAlliance(page);
    const send = (who, body) => backend(page, ({ g, w, b }) => window.__fakeChat.as(w).rpc('send_message', { p_conversation: g, p_body: b }), { g: gid, w: who, b: body });
    const m1 = await send('alice', 'Use this code: WOSXMAS! Quick');
    const m2 = await send('alice', 'try the new one, Happy2026.');
    const m3 = await send('carol', 'my code: CAROL2026');
    const m4 = await send('alice', 'hi all');
    await openConvo(page);
    const menuFor = async (mid) => {
      await page.click(`.cm-msg[data-id="${mid}"] .cm-bubble`);
      await page.waitForSelector('.chat-sheet-wrap.open .chat-sheet-list');
      return page.$$eval('.chat-sheet-item span:last-child', (els) => els.map((e) => e.textContent));
    };
    assert.ok((await menuFor(m3)).every((t) => t !== 'Share a gift code'), 'not on someone else\'s message');
    await page.keyboard.press('Escape');
    assert.ok((await menuFor(m1)).includes('Share a gift code'));
    await page.click('.chat-sheet-item:has(span:text-is("Share a gift code"))');
    await page.waitForSelector('.chat-sheet-wrap.open .gf-edit');
    assert.equal(await page.inputValue('.gf-code-input'), 'WOSXMAS', 'the capitals word, not "this" or "code"');
    await page.click('.gf-share');
    await toastIs(page, 'Gift code shared');
    const id = await backend(page, () => window.__fakeChat.giftCodes.at(-1).id);
    await page.waitForSelector(inCard(id, '.gf-code'));
    assert.equal(await page.textContent(inCard(id, '.gf-code')), 'WOSXMAS');
    await menuFor(m2);
    await page.click('.chat-sheet-item:has(span:text-is("Share a gift code"))');
    assert.equal(await page.inputValue('.gf-code-input'), 'Happy2026', 'a word with a digit first (punctuation around it dropped)');
    await page.keyboard.press('Escape');
    await menuFor(m4);
    await page.click('.chat-sheet-item:has(span:text-is("Share a gift code"))');
    assert.equal(await page.inputValue('.gf-code-input'), '', 'no code in it: an empty editor');
    await page.keyboard.press('Escape');
    const cardMsg = await backend(page, (i) => window.__fakeChat.giftCodes.find((g) => g.id === i).message_id, id);
    await page.click(`.cm-msg[data-id="${cardMsg}"] .gf-head`);
    await page.waitForSelector('.chat-sheet-wrap.open .chat-sheet-list');
    assert.equal(await page.locator('.chat-sheet-item:has(span:text-is("Share a gift code"))').count(), 0, 'not on a gift card itself');
    await page.keyboard.press('Escape');
    // the guess, word by word: letters with digits first, then an all-capitals word of 5+ letters, else
    // nothing (never a plain number or an ordinary word)
    const guesses = await page.evaluate(async () => {
      const { guessCode } = await import('/chat/chat-gift.js');
      return ['code: "Frost2025"', 'Code WOSMAGIC now', 'here frost', 'no', 'a-b-c-d ABCD', 'x'.repeat(25),
        'I have 2000 gems, code is HAPPY2026', 'Posted 1200 UTC: ABCD1234', 'new code frostfest', 'use WOSXMAS now', '2000 1200 9999', 'THE CODE: Abcd'].map(guessCode);
    });
    assert.deepEqual(guesses, ['Frost2025', 'WOSMAGIC', '', '', '', '', 'HAPPY2026', 'ABCD1234', '', 'WOSXMAS', '', '']);
    assert.deepEqual(errors, []);
  });

  test('my own state: Redeemed, Didn\'t work with each reason, changing my mark and taking it back — no live signal; the counts and advice follow', async () => {
    const { page, errors } = await giftApp(env);
    const gid = await makeAlliance(page);
    const id = await share(page, gid, 'STATE001');
    await openConvo(page);
    await page.waitForSelector(cardBtn(id, 'got'));
    const seq0 = await msgSeq(page, id);
    assert.equal(await page.getAttribute(inCard(id, '.gf-state'), 'class'), 'gf-state is-none', '"Not done yet" is grey');
    await page.click(cardBtn(id, 'got'));
    await stateIs(page, id, '✓ Redeemed');
    assert.equal(await page.getAttribute(cardBtn(id, 'got'), 'aria-pressed'), 'true');
    await page.waitForFunction((i) => window.__fakeChat.giftMarks.some((k) => k.code_id === i && k.status === 'got'), id);
    await adviceIs(page, id, ['✓ Worked for 1']);
    await page.click(cardBtn(id, 'failed'));
    await stateIs(page, id, "✗ Didn't work");
    assert.deepEqual(await page.$$eval(inCard(id, '.gf-reasons button'), (els) => els.map((e) => e.textContent)), ['Expired', 'Not found', 'Limit reached', 'Already had it']);
    await page.waitForFunction((i) => window.__fakeChat.giftMarks.some((k) => k.code_id === i && k.status === 'failed'), id);
    for (const [label, reason] of [['Not found', 'not_found'], ['Expired', 'expired'], ['Limit reached', 'limit'], ['Already had it', 'had_it']]) {
      await page.click(inCard(id, `.gf-reasons button:text-is("${label}")`));
      await stateIs(page, id, `✗ Didn't work · ${label}`);
      await page.waitForFunction(({ i, r }) => window.__fakeChat.giftMarks.some((k) => k.code_id === i && k.reason === r), { i: id, r: reason });
      assert.equal(await page.getAttribute(inCard(id, `.gf-reasons button:text-is("${label}")`), 'aria-checked'), 'true');
    }
    await page.click(inCard(id, '.gf-reasons button:text-is("Already had it")'));
    await stateIs(page, id, "✗ Didn't work");
    await page.waitForFunction((i) => window.__fakeChat.giftMarks.some((k) => k.code_id === i && k.status === 'failed' && k.reason === null), id);
    await page.click(cardBtn(id, 'failed'));
    await stateIs(page, id, 'Not done yet');
    await page.waitForFunction((i) => !window.__fakeChat.giftMarks.some((k) => k.code_id === i), id);
    await page.click(cardBtn(id, 'got'));
    await stateIs(page, id, '✓ Redeemed');
    await page.click(cardBtn(id, 'got'));
    await stateIs(page, id, 'Not done yet');
    await page.waitForFunction((i) => !window.__fakeChat.giftMarks.some((k) => k.code_id === i), id);
    assert.equal(await msgSeq(page, id), seq0, 'no tap renumbered the message: nobody else gets a live signal');
    // a refusal puts my mark back as it was
    await backend(page, () => window.__fakeChat.failNext.set('mark_gift_code', { message: 'Up to 120 taps on gift codes an hour — try again later', code: '54000' }));
    await page.click(cardBtn(id, 'got'));
    await toastIs(page, 'Up to 120 taps on gift codes an hour — try again later');
    await stateIs(page, id, 'Not done yet');
    assert.deepEqual(errors, []);
  });

  test('Hide this code folds the card to one line with Show; Show brings it back as "Not done yet"', async () => {
    const { page, errors } = await giftApp(env);
    const gid = await makeAlliance(page);
    const id = await share(page, gid, 'HIDE0001', 'carol', { p_note: 'a note' });
    await openConvo(page);
    await page.click(cardBtn(id, 'hidden'));
    await page.waitForSelector(inCard(id, '.gf-hidden-row'));
    assert.equal(await page.textContent(inCard(id, '.gf-hidden-text')), '🎁 HIDE0001 · hidden');
    assert.equal(await page.locator(inCard(id, '.gf-code, .gf-note, .gf-marks, .gf-official')).count(), 0, 'one line only');
    assert.deepEqual(await myMark(page, id), ['hidden', null]);
    await page.click(cardBtn(id, 'show'));
    await stateIs(page, id, 'Not done yet');
    assert.equal(await page.isVisible(inCard(id, '.gf-code')), true);
    await page.waitForFunction((i) => !window.__fakeChat.giftMarks.some((k) => k.code_id === i), id);
    assert.deepEqual(errors, []);
  });

  test('the advice: New / ✓ Worked for N / "Some people say it did not work (N)" only for 3+ failures after the last Redeemed / Check the spelling / Ended (marked or past its end day) / May have expired after 14 days — the code itself never hides or greys', async () => {
    const { page, errors } = await giftApp(env, { gap: 300 });
    const gid = await makeAlliance(page);
    const fresh = await share(page, gid, 'ADVNEW01');
    const fails = await share(page, gid, 'ADVFAIL1');
    await mark(page, 'bob', fails, 'failed', 'not_found');
    await mark(page, 'dave', fails, 'failed', 'not_found');
    const two = await share(page, gid, 'ADVTWO01');
    await mark(page, 'bob', two, 'failed', 'not_found');
    await mark(page, 'dave', two, 'failed', 'had_it');
    const worked = await share(page, gid, 'ADVGOT01');
    for (const u of ['bob', 'dave', 'erin']) await mark(page, u, worked, 'got');
    const ended = await share(page, gid, 'ADVEND01');
    await mark(page, 'carol', ended, 'ended');
    const dated = await share(page, gid, 'ADVDATE1', 'carol', { p_ends_on: '2026-12-10' });
    const old = await share(page, gid, 'ADVOLD01');
    await backend(page, (i) => { window.__fakeChat.giftCodes.find((g) => g.id === i).posted_at = new Date(Date.now() - 15 * 86400000).toISOString(); }, old);
    await openConvo(page);
    await page.waitForSelector(inCard(old, '.gf-adv'));
    assert.deepEqual(await advice(page, fresh), ['New, nobody checked yet']);
    assert.deepEqual(await advice(page, fails), ['Check the spelling'], 'two "Not found": check the spelling (but two failures are not yet "some people")');
    assert.deepEqual(await advice(page, two), [], '"Already had it" is not a failure (and the code was checked)');
    assert.deepEqual(await advice(page, worked), ['✓ Worked for 3']);
    assert.deepEqual(await advice(page, ended), ['Ended']);
    assert.deepEqual(await advice(page, dated), ['New, nobody checked yet'], 'an end day of today: still on');
    assert.deepEqual(await advice(page, old), ['May have expired']);
    // a third failure: "some people say"; then someone redeems it: gone; then 3 more failures after that
    await mark(page, 'erin', fails, 'failed', 'expired');
    await page.click(cardBtn(fails, 'got'));                          // my own tap reads at once
    await adviceIs(page, fails, ['✓ Worked for 1']);
    await page.click(cardBtn(fails, 'got'));
    await adviceIs(page, fails, ['Some people say it did not work (3)', 'Check the spelling']);
    await mark(page, 'finn', fails, 'got');
    for (const u of ['bob', 'dave', 'erin']) await mark(page, u, fails, 'failed', 'limit');
    await page.click(cardBtn(fails, 'hidden'));
    await page.click(cardBtn(fails, 'show'));
    await adviceIs(page, fails, ['✓ Worked for 1', 'Some people say it did not work (3)']);
    // the end day passes at 23:59 UTC (the card follows the clock)
    await page.clock.setFixedTime(new Date('2026-12-11T00:00:30Z'));
    await page.click(cardBtn(dated, 'got'));
    await adviceIs(page, dated, ['Ended', '✓ Worked for 1']);
    assert.equal(await page.textContent(inCard(dated, '.gf-ends')), 'Ended Thu 10 Dec · 23:59 UTC · 00:59 your time (Fri)');
    for (const id of [fails, ended, dated, old]) {
      const look = await page.$eval(inCard(id, '.gf-code'), (e) => ({ shown: e.offsetParent !== null, opacity: getComputedStyle(e).opacity, filter: getComputedStyle(e).filter }));
      assert.deepEqual(look, { shown: true, opacity: '1', filter: 'none' }, 'advice only: the code stays shown as it is');
    }
    assert.deepEqual(errors, []);
  });

  test('Mark as ended: the poster and leaders (owner/leaders in ordinary groups) only; asked first; the card renumbers once and other phones see "Ended"', async () => {
    const r5 = await giftApp(env, { gap: 300 });
    const gid = await makeAlliance(r5.page);
    const g2 = await makeGroup(r5.page);
    const byBob = await share(r5.page, gid, 'ENDBOB01', 'bob');
    const plain = await share(r5.page, g2, 'ENDPLN01', 'dave');
    assert.equal((await tryAs(r5.page, 'alice', 'gift_code_status', { p_ids: [plain] })).ok[0].can_end, true, 'the owner of an ordinary group may end a member\'s code');
    await openConvo(r5.page);
    await r5.page.waitForSelector(cardBtn(byBob, 'end'));
    const seq0 = await msgSeq(r5.page, byBob);
    await r5.page.click(cardBtn(byBob, 'end'));
    await r5.page.waitForSelector('.chat-dialog');
    assert.equal(await r5.page.textContent('.chat-dialog-msg'), 'Mark this code as ended? Everyone in the group sees “Ended” on it.');
    await r5.page.click('.chat-dialog-buttons button:text-is("Mark as ended")');
    await toastIs(r5.page, 'Marked as ended');
    await adviceIs(r5.page, byBob, ['Ended']);
    assert.equal(await r5.page.isVisible(cardBtn(byBob, 'end')), false, 'ended: no button any more');
    assert.ok(await msgSeq(r5.page, byBob) > seq0, 'the message got a new change number');
    const seq1 = await msgSeq(r5.page, byBob);
    assert.deepEqual(await tryAs(r5.page, 'carol', 'mark_gift_code', { p_code: byBob, p_status: 'ended' }), { ok: null }, 'ending it again is fine');
    assert.equal(await msgSeq(r5.page, byBob), seq1, '… and renumbers nothing');
    assert.equal(await r5.page.isVisible(cardBtn(byBob, 'got')), true, 'people can still mark an ended code');
    assert.deepEqual(r5.errors, []);

    // a member who did not post it: no button; the poster (a member): the button
    const dave = await giftApp(env, { as: 'dave', gap: 300 });
    const gd = await makeAlliance(dave.page);
    const fromBob = await share(dave.page, gd, 'ENDBOB02', 'bob');
    const fromDave = await share(dave.page, gd, 'ENDDAV02', 'dave');
    await openConvo(dave.page);
    await dave.page.waitForSelector(cardBtn(fromDave, 'end'));
    assert.equal(await dave.page.isVisible(cardBtn(fromBob, 'got')), true);
    assert.equal(await dave.page.locator(cardBtn(fromBob, 'end')).count(), 0, 'a member cannot end someone else\'s code');
    // the database: R5/R4 wording in an alliance, owner/leaders wording in an ordinary group
    assert.deepEqual(await tryAs(dave.page, 'dave', 'mark_gift_code', { p_code: fromBob, p_status: 'ended' }), { err: 'Only the poster or R5/R4 can mark a code as ended', code: '42501' });
    const gp = await makeGroup(dave.page);
    const fromCarol = await share(dave.page, gp, 'ENDCAR02', 'alice');
    assert.deepEqual(await tryAs(dave.page, 'dave', 'mark_gift_code', { p_code: fromCarol, p_status: 'ended' }), { err: 'Only the poster, the owner or leaders can mark a code as ended', code: '42501' });
    assert.deepEqual(await tryAs(dave.page, 'carol', 'mark_gift_code', { p_code: fromCarol, p_status: 'ended' }), { ok: null }, 'a leader of an ordinary group ends the owner\'s code');
    // another phone sees "Ended" from the change number (a leader ends it while dave is looking)
    await tryAs(dave.page, 'carol', 'mark_gift_code', { p_code: fromBob, p_status: 'ended' });
    await adviceIs(dave.page, fromBob, ['Ended']);
    assert.deepEqual(dave.errors, []);
  });

  test('the ☰ row: a quiet grey "🎁 N codes to redeem" under the alliance row (9+); it opens the Gift codes sheet — Copy and the same buttons, codes to redeem first — and the count follows', async () => {
    const { page, errors } = await giftApp(env, { gap: 300 });
    const gid = await makeAlliance(page);
    const g2 = await makeGroup(page);
    const a1 = await share(page, gid, 'MENU0001', 'carol', { p_note: 'for <i>everyone</i>' });
    const a2 = await share(page, gid, 'MENU0002', 'bob');
    const done = await share(page, gid, 'MENU0003', 'bob');
    await mark(page, 'alice', done, 'got');
    const p1 = await share(page, g2, 'MENU0004', 'dave');
    await page.click('#hamburger');
    await page.waitForSelector('#themes-drawer.open');
    await page.waitForSelector(`${giftRow}:not([hidden])`);
    assert.equal(await page.textContent(`${giftRow} .drawer-row-label`), '3 codes to redeem');
    assert.equal(await page.textContent(`${giftRow} .drawer-row-ico`), '🎁');
    assert.equal(await page.locator(`${giftRow} .chat-badge`).count(), 0, 'not a red badge');
    assert.equal(await page.textContent(`${giftRow} .drawer-row-count`), '3', 'a grey count');
    assert.equal(await page.$eval(giftRow, (r) => r.previousElementSibling.id), 'drawer-chat-alliances', 'right under the alliance row');
    const colors = await page.$eval(giftRow, (r) => [getComputedStyle(r).color, getComputedStyle(r.querySelector('.drawer-row-count')).backgroundColor]);
    assert.deepEqual(colors, ['rgba(207, 225, 245, 0.72)', 'rgba(255, 255, 255, 0.12)'], 'quiet grey');
    await page.click(giftRow);
    await page.waitForSelector('.chat-sheet-wrap.open .gf-item .gf-code');
    assert.equal(await page.textContent('.chat-sheet .chat-sheet-title'), '🎁 Gift codes');
    assert.equal(await page.getAttribute('.chat-panel', 'data-screen'), 'home', 'over Chats');
    assert.equal(await page.textContent('.gf-sheet-count'), '3 to redeem');
    const items = await page.$$eval('.gf-item', (els) => els.map((e) => [e.querySelector('.gf-item-where').textContent, e.querySelector('.gf-code').textContent, e.querySelector('.gf-state').textContent]));
    assert.deepEqual(items, [
      ['Friends · <b>Dave</b>', 'MENU0004', 'Not done yet'],
      ['[iCe] Wolves · Bob W', 'MENU0002', 'Not done yet'],
      ['[iCe] Wolves · carol', 'MENU0001', 'Not done yet'],
      ['[iCe] Wolves · Bob W', 'MENU0003', '✓ Redeemed'],
    ], 'to redeem first (newest first), then the rest; names as text');
    assert.equal(await page.textContent(`.gf-card[data-gift="${a1}"] .gf-note bdi`), 'for <i>everyone</i>');
    assert.equal(await page.locator('.gf-item .gf-official').count(), 0, 'the official page is said once, at the top');
    assert.equal(await page.getAttribute('.gf-sheet-how a.gf-official', 'href'), 'https://wos-giftcode.centurygame.com/');
    await page.click(`.gf-card[data-gift="${p1}"] button[data-k="copy"]`);
    await toastIs(page, 'Code copied — paste it in the game');
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), 'MENU0004');
    await page.click(`.gf-card[data-gift="${a2}"] button[data-k="got"]`);
    await page.waitForFunction(() => document.querySelector('.gf-sheet-count')?.textContent === '2 to redeem');
    await page.waitForFunction((i) => window.__fakeChat.giftMarks.some((k) => k.code_id === i && k.status === 'got'), a2);
    await page.click(`.gf-card[data-gift="${a1}"] button[data-k="failed"]`);
    await page.click(`.gf-card[data-gift="${a1}"] .gf-reasons button:text-is("Expired")`);
    await page.waitForFunction(() => document.querySelector('.gf-sheet-count')?.textContent === '1 to redeem');
    await page.keyboard.press('Escape');
    // the menu count follows (the chats list is read again shortly)
    await page.click('.chat-close');
    await page.click('#hamburger');
    await page.waitForFunction((s) => document.querySelector(`${s} .drawer-row-label`)?.textContent === '1 code to redeem', giftRow);
    // 9 or more: "9+"
    await backend(page, (g) => { for (let i = 0; i < 10; i++) window.__fakeChat.as('erin').rpc('share_gift_code', { p_conversation: g, p_code: `MANY${String(i).padStart(4, '0')}` }); }, gid);
    await page.click('#drawer-close');
    await page.click('#hamburger');
    await page.click('#btn-chat');
    await page.waitForSelector('.chat-panel[data-screen=home]');
    await page.click('.chat-close');
    await page.click('#hamburger');
    await page.waitForFunction((s) => document.querySelector(`${s} .drawer-row-count`)?.textContent === '9+', giftRow);
    assert.equal(await page.textContent(`${giftRow} .drawer-row-label`), '9+ codes to redeem');
    assert.equal(await backend(page, (g) => window.__fakeChat.as('alice').rpc('my_conversations', {}).find((c) => c.id === g).gift_pending, gid), 9, 'the database stops counting at 9');
    assert.deepEqual(errors, []);
  });

  test('the menu row stays away when nothing is waiting, for visitors, and on a database without gift codes', async () => {
    const { page, errors } = await giftApp(env);
    const gid = await makeAlliance(page);
    const id = await share(page, gid, 'ONLY0001', 'carol');
    await mark(page, 'alice', id, 'hidden');
    await page.click('#hamburger');
    await page.waitForSelector('#themes-drawer.open');
    await page.waitForSelector('#drawer-chat-alliances .drawer-row');
    await page.waitForTimeout(300);
    assert.equal(await page.isVisible(giftRow), false, 'a hidden code is not waiting');
    assert.deepEqual(errors, []);
    const old = await giftApp(env, { seed: { noGifts: true } });
    await makeAlliance(old.page);
    await old.page.click('#hamburger');
    await old.page.waitForSelector('#drawer-chat-alliances .drawer-row');
    await old.page.waitForTimeout(300);
    assert.equal(await old.page.isVisible(giftRow), false);
    assert.deepEqual(old.errors, []);
  });

  test('a database without gift codes: no 🎁, a gift-looking message is plain text; gift_code_status gone → plain text and 🎁 hides; share gone → a calm word', async () => {
    const old = await giftApp(env, { seed: { noGifts: true } });
    const gid = await makeAlliance(old.page);
    await backend(old.page, (g) => window.__fakeChat.as('carol').rpc('send_message', { p_conversation: g, p_body: '🎁 WOS2024' }), gid);
    await openConvo(old.page);
    await old.page.waitForSelector('.cm-text:text-is("🎁 WOS2024")');
    assert.equal(await old.page.isVisible('.cm-gift-btn'), false, 'the chats list has no gift_pending: no 🎁');
    assert.equal(await old.page.isVisible('.cm-poll-btn'), true, '(polls are there)');
    const mid = await backend(old.page, () => window.__fakeChat.messages.at(-1).id);
    await old.page.click(`.cm-msg[data-id="${mid}"] .cm-bubble`);
    await old.page.waitForSelector('.chat-sheet-wrap.open .chat-sheet-list');
    await old.page.keyboard.press('Escape');
    const mine = await backend(old.page, (g) => window.__fakeChat.as('alice').rpc('send_message', { p_conversation: g, p_body: 'code WOS2025' }), gid);
    await old.page.waitForSelector(`.cm-msg[data-id="${mine}"]`);
    await old.page.click(`.cm-msg[data-id="${mine}"] .cm-bubble`);
    await old.page.waitForSelector('.chat-sheet-wrap.open .chat-sheet-list');
    assert.equal(await old.page.locator('.chat-sheet-item:has(span:text-is("Share a gift code"))').count(), 0, 'no "Share a gift code" either');
    await old.page.keyboard.press('Escape');
    assert.equal(await backend(old.page, () => window.__fakeChat.calls.filter((c) => /gift/.test(c.name)).length), 0, 'nothing asked of gift functions');
    assert.deepEqual(old.errors, []);

    // gift_code_status missing although the message has a card
    const { page, errors } = await giftApp(env);
    const g2 = await makeAlliance(page);
    await share(page, g2, 'GONE2024', 'carol');
    await backend(page, () => window.__fakeChat.failNext.set('gift_code_status', { message: 'Could not find the function public.gift_code_status', code: 'PGRST202' }));
    await openConvo(page);
    await page.waitForSelector('.cm-msg .cm-text:text-is("🎁 GONE2024")');
    assert.equal(await page.locator('.gf-card .gf-code').count(), 0, 'shown as its plain text');
    await page.waitForFunction(() => document.querySelector('.cm-gift-btn')?.hidden === true);
    assert.deepEqual(errors, []);

    // share_gift_code missing: a calm word, and 🎁 hides
    const fresh = await giftApp(env);
    const g3 = await makeAlliance(fresh.page);
    await openConvo(fresh.page);
    await fresh.page.waitForSelector('.cm-empty');
    await backend(fresh.page, () => window.__fakeChat.failNext.set('share_gift_code', { message: 'Could not find the function public.share_gift_code', code: 'PGRST202' }));
    await fresh.page.click('.cm-gift-btn');
    await fresh.page.fill('.gf-code-input', 'ABCD1234');
    await fresh.page.click('.gf-share');
    await toastIs(fresh.page, 'Gift codes are not ready yet — try again later');
    await fresh.page.waitForFunction(() => document.querySelector('.cm-gift-btn')?.hidden === true);
    assert.ok(g3);
    assert.deepEqual(fresh.errors, []);
  });

  test('reads: one batched call for every card; at most one a minute per card; my own tap reads at once; a card that is gone shows its text', async () => {
    const { page, errors } = await giftApp(env, { gap: 1500 });
    const gid = await makeAlliance(page);
    const ids = [];
    for (let i = 0; i < 4; i++) ids.push(await share(page, gid, `READ000${i}`, 'carol'));
    await openConvo(page);
    await page.waitForSelector(inCard(ids[3], '.gf-code'));
    assert.equal(await reads(page), 1, 'one call …');
    assert.deepEqual((await lastRead(page)).slice().sort((a, b) => a - b), ids, '… for all four cards');
    // other people's taps send no signal: new messages redraw the chat, but inside the minute nothing is read
    await mark(page, 'bob', ids[0], 'got');
    await backend(page, (g) => window.__fakeChat.as('carol').rpc('send_message', { p_conversation: g, p_body: 'redraw' }), gid);
    await page.waitForSelector('.cm-text:text-is("redraw")');
    assert.equal(await reads(page), 1, 'inside the minute: no read');
    assert.deepEqual(await advice(page, ids[0]), ['New, nobody checked yet'], '(so it still says new)');
    // after the minute, the next redraw (or the clock) reads again — once, for all of them
    await page.waitForFunction(() => window.__fakeChat.calls.filter((c) => c.name === 'gift_code_status').length === 2, null, { timeout: 5000 });
    await adviceIs(page, ids[0], ['✓ Worked for 1']);
    await page.waitForTimeout(300);
    assert.equal(await reads(page), 2);
    // my own tap: at once, just that card
    await page.click(cardBtn(ids[1], 'got'));
    await page.waitForFunction(() => window.__fakeChat.calls.filter((c) => c.name === 'gift_code_status').length === 3);
    assert.deepEqual(await lastRead(page), [ids[1]]);
    // a code deleted elsewhere (its message deleted by a leader): the card shows the message as text
    const mid = await backend(page, (i) => window.__fakeChat.giftCodes.find((g) => g.id === i).message_id, ids[2]);
    await backend(page, (m) => window.__fakeChat.as('alice').rpc('delete_message', { p_message: m }), mid);
    await page.waitForSelector(`.cm-msg[data-id="${mid}"] .cm-deleted`);
    assert.equal(await codeRow(page, ids[2]), null, 'deleting the message deleted the code');
    assert.deepEqual(await marksOf(page, ids[2]), []);
    await backend(page, (i) => { const f = window.__fakeChat; f.giftCodes = f.giftCodes.filter((g) => g.id !== i); }, ids[3]);   // (cleaned up after 60 days)
    await page.waitForFunction((s) => document.querySelector(s) === null, inCard(ids[3], '.gf-code'), { timeout: 5000 });
    assert.equal(await page.textContent(`${cardSel(ids[3])} .cm-text`), '🎁 READ0003', 'a code that is gone: its text');
    assert.deepEqual(errors, []);
  });

  test('signing out forgets the gift data: the next account sees its own marks at once', async () => {
    const { page, errors } = await giftApp(env);
    const gid = await makeAlliance(page);
    const id = await share(page, gid, 'SIGNOUT1', 'carol');
    await openConvo(page);
    await page.click(cardBtn(id, 'got'));
    await stateIs(page, id, '✓ Redeemed');
    const before = await reads(page);
    await page.click('.chat-back');
    await page.click('.chat-settings-btn');
    await page.click('.chat-panel button:text-is("Sign out of chat")');
    await page.click('.chat-dialog-buttons button:text-is("Sign out")');
    await page.waitForSelector('.chat-panel[data-screen=auth]');
    await page.fill('input[name=username]', 'bob');
    await page.fill('input[name=password]', 'bobpass12');
    await page.click('.chat-form button[type=submit]');
    await page.waitForSelector('.chat-panel[data-screen=home]');
    await page.click('.chat-row:has-text("[iCe] Wolves")');
    await stateIs(page, id, 'Not done yet');
    assert.equal(await reads(page), before + 1, 'read again for the new account (nothing kept from the last one)');
    assert.deepEqual(await backend(page, () => window.__fakeChat.calls.filter((c) => c.name === 'gift_code_status').at(-1).uid), ID.bob);
    assert.equal(await page.isVisible(cardBtn(id, 'end')), false, '(and no leader button from the last account)');
    assert.deepEqual(errors, []);
  });

  test('the menu of a gift card: "Copy code" copies just the code (in place of "Copy text"); Delete says the code and everyone\'s marks go too', async () => {
    const { page, errors } = await giftApp(env);
    const gid = await makeAlliance(page);
    const own = await share(page, gid, 'MyCode2026', 'alice', { p_note: 'before Friday' });
    const bobs = await share(page, gid, 'BOBCODE1', 'bob');
    await mark(page, 'carol', own, 'got');
    const plain = await backend(page, (g) => window.__fakeChat.as('alice').rpc('send_message', { p_conversation: g, p_body: 'just words' }), gid);
    await openConvo(page);
    await page.waitForSelector(inCard(bobs, '.gf-code'));
    const msgOf = (i) => backend(page, (x) => window.__fakeChat.giftCodes.find((g) => g.id === x).message_id, i);
    const menuFor = async (sel) => {
      await page.click(sel);
      await page.waitForSelector('.chat-sheet-wrap.open .chat-sheet-list');
      return page.$$eval('.chat-sheet-item span:last-child', (els) => els.map((e) => e.textContent));
    };
    const dialogIs = (t) => page.waitForFunction((x) => document.querySelector('.chat-dialog-msg')?.textContent === x, t);
    const ownMsg = await msgOf(own);
    const items = await menuFor(`.cm-msg[data-id="${ownMsg}"] .gf-head`);
    assert.ok(items.includes('Copy code') && !items.includes('Copy text'), `"Copy code" in place of "Copy text" (${items.join(', ')})`);
    await page.click('.chat-sheet-item:has(span:text-is("Copy code"))');
    await toastIs(page, 'Code copied — paste it in the game');
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), 'MyCode2026', 'just the code: no 🎁, no note');
    await menuFor(`.cm-msg[data-id="${ownMsg}"] .gf-head`);
    await page.click('.chat-sheet-item:has(span:text-is("Delete for everyone"))');
    await dialogIs("Delete this gift code for everyone? Everyone's ✓/✗ marks go too.");
    await page.click('.chat-dialog-buttons button:text-is("Cancel")');
    await page.waitForFunction(() => !document.querySelector('.chat-dialog-msg')?.offsetParent);
    assert.ok(await codeRow(page, own), '(cancelled: the code stays)');
    // a leader deleting someone else's code
    await menuFor(`.cm-msg[data-id="${await msgOf(bobs)}"] .gf-head`);
    await page.click('.chat-sheet-item:has(span:text-is("Delete (as leader)"))');
    await dialogIs("Delete this gift code from Bob W for everyone? Everyone's ✓/✗ marks go too. A copy stays in the group log.");
    await page.click('.chat-dialog-buttons button:text-is("Delete")');
    await page.waitForFunction((i) => !window.__fakeChat.giftCodes.some((g) => g.id === i), bobs);
    // an ordinary message keeps "Copy text" and its own words
    const plainItems = await menuFor(`.cm-msg[data-id="${plain}"] .cm-bubble`);
    assert.ok(plainItems.includes('Copy text') && !plainItems.includes('Copy code'));
    await page.click('.chat-sheet-item:has(span:text-is("Delete for everyone"))');
    await dialogIs('Delete this message for everyone?');
    await page.click('.chat-dialog-buttons button:text-is("Cancel")');
    assert.deepEqual(errors, []);
  });

  test('a copy the phone would not make says so, and how to copy the code by hand', async () => {
    const { page, errors } = await giftApp(env);
    const gid = await makeAlliance(page);
    const id = await share(page, gid, 'NOCOPY01', 'carol');
    await openConvo(page);
    await page.waitForSelector(cardBtn(id, 'copy'));
    await page.evaluate(() => {
      navigator.clipboard.writeText = () => Promise.reject(new Error('not allowed'));
      document.execCommand = () => false;
    });
    await page.click(cardBtn(id, 'copy'));
    await toastIs(page, 'Could not copy — long-press the code to copy it');
    const mid = await backend(page, (i) => window.__fakeChat.giftCodes.find((g) => g.id === i).message_id, id);
    await page.click(`.cm-msg[data-id="${mid}"] .gf-head`);
    await page.waitForSelector('.chat-sheet-wrap.open .chat-sheet-list');
    await page.click('.chat-sheet-item:has(span:text-is("Copy code"))');
    await toastIs(page, 'Could not copy — long-press the code to copy it');
    assert.deepEqual(errors, []);
  });

  test('the keyboard stays on the button I pressed while my tap is saved and after (or moves to the one that takes its place)', async () => {
    const { page, errors } = await giftApp(env);
    const gid = await makeAlliance(page);
    const id = await share(page, gid, 'FOCUS001', 'carol');
    await openConvo(page);
    await page.waitForSelector(cardBtn(id, 'got'));
    const focused = () => page.evaluate((s) => { const a = document.activeElement; return a?.closest(s) ? a.dataset.k : `outside the card: ${a?.tagName}`; }, cardSel(id));
    const readAgain = async (n) => {
      await page.waitForFunction((x) => window.__fakeChat.calls.filter((c) => c.name === 'gift_code_status').length > x, n);
      await page.waitForTimeout(250);
    };
    let n = await reads(page);
    await page.focus(cardBtn(id, 'got'));
    await page.keyboard.press('Enter');
    await stateIs(page, id, '✓ Redeemed');
    await adviceIs(page, id, ['✓ Worked for 1']);                     // (drawn from the read after my tap)
    await readAgain(n);
    assert.equal(await focused(), 'got', 'still on ✓ Redeemed after the busy and the final redraw');
    n = await reads(page);
    await page.keyboard.press('Enter');                                // again: taken back
    await stateIs(page, id, 'Not done yet');
    await adviceIs(page, id, ['New, nobody checked yet']);
    await readAgain(n);
    assert.equal(await focused(), 'got');
    n = await reads(page);
    await page.focus(cardBtn(id, 'failed'));
    await page.keyboard.press('Space');
    await page.waitForSelector(inCard(id, '.gf-reasons'));
    await readAgain(n);
    assert.equal(await focused(), 'failed');
    n = await reads(page);
    await page.focus(inCard(id, '.gf-reasons button[data-reason="limit"]'));
    await page.keyboard.press('Enter');
    await stateIs(page, id, "✗ Didn't work · Limit reached");
    await readAgain(n);
    assert.equal(await focused(), 'r-limit', 'a reason too');
    // Hide folds the card: the keyboard goes to Show; Show unfolds it: back to "Hide this code"
    n = await reads(page);
    await page.focus(cardBtn(id, 'hidden'));
    await page.keyboard.press('Enter');
    await page.waitForSelector(inCard(id, '.gf-hidden-row'));
    await readAgain(n);
    assert.equal(await focused(), 'show');
    n = await reads(page);
    await page.keyboard.press('Enter');
    await stateIs(page, id, 'Not done yet');
    await readAgain(n);
    assert.equal(await focused(), 'hidden');
    assert.deepEqual(errors, []);
  });

  test('a card is drawn again only when something on it changes: the minute\'s tick and a read with the same numbers keep its nodes, so a selection or long-press on the code survives', async () => {
    const { page, errors } = await giftApp(env, { gap: 1000 });
    const gid = await makeAlliance(page);
    const id = await share(page, gid, 'KEEP2026', 'carol');
    await openConvo(page);
    await page.waitForSelector(inCard(id, '.gf-code'));
    await page.evaluate((s) => { const c = document.querySelector(s); c.__same = true; getSelection().selectAllChildren(c); }, inCard(id, '.gf-code'));
    const n0 = await reads(page);
    // two more reads (the minute shortened to a second), each with ticks around it
    await page.waitForFunction((n) => window.__fakeChat.calls.filter((c) => c.name === 'gift_code_status').length >= n + 2, n0, { timeout: 10000 });
    await page.waitForTimeout(1200);
    const same = () => page.evaluate((s) => document.querySelector(s)?.__same === true, inCard(id, '.gf-code'));
    assert.equal(await same(), true, 'the same node after ticks and reads with nothing new');
    assert.equal(await page.evaluate(() => getSelection().toString()), 'KEEP2026', 'the selection is still there');
    // something that changes the card draws it again
    await mark(page, 'bob', id, 'got');
    await adviceIs(page, id, ['✓ Worked for 1']);
    assert.equal(await same(), false, '(a real change is drawn)');
    assert.deepEqual(errors, []);
  });

  test('my own codes never wait for me: not in the ☰ count, not "to redeem" in the Gift codes sheet; codes to redeem come first and the 100 never cut one off', async () => {
    const { page, errors } = await giftApp(env, { gap: 300 });
    const gid = await makeAlliance(page);
    await share(page, gid, 'MINE0001', 'alice');
    await share(page, gid, 'THEIRS01', 'carol');
    await share(page, gid, 'MINE0002', 'alice');
    const pendingFor = (who) => backend(page, ({ g, w }) => window.__fakeChat.as(w).rpc('my_conversations', {}).find((c) => c.id === g).gift_pending, { g: gid, w: who });
    assert.equal(await pendingFor('alice'), 1, 'only carol\'s code waits for me');
    assert.equal(await pendingFor('carol'), 2, '(and only my two wait for carol)');
    await page.click('#hamburger');
    await page.waitForSelector('#themes-drawer.open');
    await page.waitForSelector(`${giftRow}:not([hidden])`);
    assert.equal(await page.textContent(`${giftRow} .drawer-row-label`), '1 code to redeem');
    await page.click(giftRow);
    await page.waitForSelector('.chat-sheet-wrap.open .gf-item .gf-code');
    assert.equal(await page.textContent('.gf-sheet-count'), '1 to redeem');
    assert.deepEqual(await page.$$eval('.gf-item .gf-code', (els) => els.map((e) => e.textContent)), ['THEIRS01', 'MINE0002', 'MINE0001'], 'the one to redeem first, then mine');
    await page.keyboard.press('Escape');
    // a hundred newer codes of my own do not push the one to redeem out of the list of 100
    await backend(page, (g) => {
      const f = window.__fakeChat;
      const top = Math.max(...f.giftCodes.map((x) => Date.parse(x.posted_at)));   // (newer than every code so far)
      for (let i = 0; i < 100; i++) {
        f.giftCodes.push({ id: f.nextGiftId++, conversation_id: g, message_id: null, code: `BULK${String(i).padStart(4, '0')}`, ends_on: null, ended_at: null,
          note: null, posted_by: f.idOf('alice'), posted_at: new Date(top + 1000 + i).toISOString() });
      }
    }, gid);
    const list = (await tryAs(page, 'alice', 'my_gift_codes', {})).ok;
    assert.equal(list.length, 100);
    assert.deepEqual([list[0].code, list[0].pending, list.filter((r) => r.pending).length], ['THEIRS01', true, 1], 'the code to redeem comes first and is not cut off');
    assert.deepEqual(list.slice(1, 3).map((r) => r.code), ['BULK0099', 'BULK0098'], '… then the newest');
    assert.deepEqual(errors, []);
  });

  test('no sideways scrolling on a 320px phone: the message box with four buttons (smaller only when 🎨 📊 🎁 all show), cards (a long note, reasons open, a hidden one), the editor and the Gift codes sheet', async () => {
    const { page, errors } = await giftApp(env, { width: 320, height: 640 });
    const gid = await makeAlliance(page);
    await backend(page, () => {
      const f = window.__fakeChat;
      const dm = f.as('alice').rpc('start_dm', { p_user: f.idOf('bob') });
      f.as('bob').rpc('send_message', { p_conversation: dm, p_body: 'hi' });
    });
    const long = await share(page, gid, 'W'.repeat(24), 'carol', { p_note: 'N'.repeat(140), p_ends_on: '2027-02-08' });
    const failing = await share(page, gid, 'ABCDEFGHIJKL1234', 'bob');
    const hidden = await share(page, gid, 'HIDDEN0000000000000001', 'bob');
    await mark(page, 'alice', failing, 'failed', 'not_found');
    await mark(page, 'alice', hidden, 'hidden');
    for (const u of ['bob', 'dave', 'erin']) await mark(page, u, failing, 'failed', 'not_found');
    await openConvo(page);
    await page.waitForSelector(inCard(failing, '.gf-reasons'));
    await page.waitForSelector(inCard(hidden, '.gf-hidden-row'));
    assert.equal(await page.isVisible('.cm-poll-btn') && await page.isVisible('.cm-gift-btn') && await page.isVisible('.cm-art-btn'), true, 'the R5 has 🎨 📊 🎁');
    const box = await page.$eval('.cm-composer', (f) => ({ over: f.scrollWidth - f.clientWidth, input: f.querySelector('.cm-input').getBoundingClientRect().width }));
    assert.equal(box.over, 0, 'the message box fits');
    assert.ok(box.input >= 70, `the text box keeps some room (${box.input}px)`);
    assert.deepEqual(await page.$$eval('.cm-composer .cm-art-btn', (bs) => bs.map((b) => b.getBoundingClientRect().width)), [40, 40, 40], '🎨 📊 🎁: three round buttons, a little smaller');
    assert.deepEqual(await noSideways(page), { body: 0, doc: 0 }, 'chat with cards');
    assert.equal(await page.$eval(inCard(long, '.gf-code'), (e) => e.getBoundingClientRect().right <= document.documentElement.clientWidth), true);
    await page.click('.cm-gift-btn');
    await page.fill('.gf-code-input', 'X'.repeat(24));
    await page.fill('.gf-end-input', '2026-12-31');
    assert.equal(await page.evaluate(() => { const s = document.querySelector('.chat-sheet'); return s.scrollWidth - s.clientWidth; }), 0, 'the editor');
    await page.keyboard.press('Escape');
    await page.click('.chat-back');
    await page.click('.chat-close');
    await page.click('#hamburger');
    await page.waitForSelector(`${giftRow}:not([hidden])`);
    assert.equal(await page.$eval(giftRow, (r) => r.scrollWidth - r.clientWidth), 0, 'the ☰ row');
    await page.click(giftRow);
    await page.waitForSelector('.chat-sheet-wrap.open .gf-item .gf-code');
    assert.equal(await page.evaluate(() => { const s = document.querySelector('.chat-sheet'); return s.scrollWidth - s.clientWidth; }), 0, 'the Gift codes sheet');
    // 🎨 alone (a one-to-one chat) keeps its 44px; a member's 🎨 🎁 too
    await page.keyboard.press('Escape');
    await page.click('.chat-row:has(.chat-row-name:text-is("Bob W"))');
    await page.waitForSelector('.chat-panel[data-screen=conversation] .cm-composer .cm-input');
    const look = () => page.$eval('.cm-composer', (f) => ({
      shown: [...f.querySelectorAll('.cm-art-btn')].filter((b) => !b.hidden).map((b) => b.getBoundingClientRect().width), over: f.scrollWidth - f.clientWidth }));
    assert.deepEqual(await look(), { shown: [44], over: 0 }, '🎨 alone stays 44px');
    assert.deepEqual(await noSideways(page), { body: 0, doc: 0 });
    const bob = await giftApp(env, { as: 'bob', width: 320, height: 640 });
    await makeAlliance(bob.page);
    await openConvo(bob.page);
    await bob.page.waitForSelector('.cm-gift-btn:not([hidden])');
    assert.deepEqual(await bob.page.$eval('.cm-composer', (f) => ({
      shown: [...f.querySelectorAll('.cm-art-btn')].filter((b) => !b.hidden).map((b) => b.getBoundingClientRect().width), over: f.scrollWidth - f.clientWidth })),
    { shown: [44, 44], over: 0 }, 'a member\'s 🎨 🎁 stay 44px');
    assert.deepEqual(bob.errors, []);
    assert.deepEqual(errors, []);
  });

  test('the fake database refuses like the real one: every wording and its code; limits; the 14-day rule; leaving drops marks; deleting the message deletes the code', async () => {
    const { page, errors } = await giftApp(env);
    const gid = await makeAlliance(page);
    const g2 = await makeGroup(page);
    const dm = await backend(page, () => window.__fakeChat.as('alice').rpc('start_dm', { p_user: window.__fakeChat.idOf('bob') }));
    const sg = (who, x) => tryAs(page, who, 'share_gift_code', { p_conversation: gid, p_code: 'ABCD1234', ...x });
    const refused = async (got, err, code, label) => assert.deepEqual(await got, { err, code }, label);
    await refused(sg('alice', { p_conversation: dm }), 'Gift codes are only for groups', '22023', 'a one-to-one chat');
    await refused(sg('erin', { p_conversation: g2 }), 'You are not in this chat', '42501', 'an outsider');
    await refused(sg('alice', { p_code: '  ' }), 'Type the gift code', '22023');
    await refused(sg('alice', { p_code: null }), 'Type the gift code', '22023');
    for (const c of ['abc', 'A'.repeat(25), 'AB CD', 'WOS-2024', 'ÄBCD1']) await refused(sg('alice', { p_code: c }), 'A gift code is 4 to 24 letters and numbers (no spaces)', '22023', c);
    await refused(sg('alice', { p_ends_on: '2026-12-09' }), 'Pick an end date from today to 60 days ahead', '22023', 'yesterday (UTC)');
    await refused(sg('alice', { p_ends_on: '2027-02-09' }), 'Pick an end date from today to 60 days ahead', '22023', '61 days ahead');
    await refused(sg('alice', { p_note: 'n'.repeat(141) }), 'Notes can be up to 140 characters', '22001');
    await backend(page, (g) => window.__fakeChat.as('alice').rpc('set_who_can_write', { p_conversation: g, p_leaders_only: true }), gid);
    await backend(page, (g) => window.__fakeChat.as('alice').rpc('set_who_can_write', { p_conversation: g, p_leaders_only: true }), g2);
    await refused(sg('bob'), 'Only R5/R4 can write here', '42501');
    await refused(sg('bob', { p_conversation: g2 }), 'Only the owner and leaders can write here', '42501');
    const ann = (await sg('carol', { p_code: 'LEADONLY' })).ok;
    assert.equal(await backend(page, (m) => window.__fakeChat.messages.find((x) => x.id === m).announced_by, ann), ID.carol, 'a leader\'s code in a leaders-only chat is an announcement');
    await backend(page, (g) => window.__fakeChat.as('alice').rpc('set_who_can_write', { p_conversation: g, p_leaders_only: false }), gid);
    await backend(page, (g) => window.__fakeChat.as('alice').rpc('set_who_can_write', { p_conversation: g, p_leaders_only: false }), g2);
    assert.equal(typeof (await sg('bob', { p_code: ' Frost2025 ', p_ends_on: '2027-02-08', p_note: ` keep${'​'}  it ` })).ok, 'number', '60 days ahead is fine');
    const fr = await backend(page, () => ({ ...window.__fakeChat.giftCodes.at(-1), body: window.__fakeChat.messages.at(-1).body }));
    assert.deepEqual([fr.code, fr.note, fr.body], ['Frost2025', 'keep it', '🎁 Frost2025 — keep it']);
    await refused(sg('dave', { p_code: 'Frost2025' }), 'This code was already shared here', '23505', 'the same code in the group within 14 days');
    await refused(sg('dave', { p_code: 'FROST2025' }), 'This code was already shared here', '23505', 'other capitals are the same code (lower(code))');
    await refused(sg('dave', { p_code: 'frost2025' }), 'This code was already shared here', '23505');
    assert.equal(typeof (await sg('dave', { p_code: 'Frost2025', p_conversation: g2 })).ok, 'number', 'another group is fine');
    const abc = await share(page, gid, 'ABCD1234', 'finn');
    await refused(sg('bob', { p_code: 'abcd1234' }), 'This code was already shared here', '23505', 'ABCD1234, then abcd1234: refused');
    assert.equal((await codeRow(page, abc)).code, 'ABCD1234', 'the stored code keeps its capitals');
    await mark(page, 'finn', abc, 'ended');
    await refused(sg('bob', { p_code: 'Abcd1234' }), 'This code was already shared here', '23505', '"ended" does not free it');
    await backend(page, (i) => { window.__fakeChat.giftCodes.find((g) => g.id === i).posted_at = new Date(Date.now() - 14 * 86400000 - 60000).toISOString(); }, fr.id);
    assert.equal(typeof (await sg('dave', { p_code: 'Frost2025' })).ok, 'number', 'after 14 days again');
    // 10 a day per person
    for (let i = 0; i < 9; i++) assert.equal(typeof (await sg('erin', { p_code: `LIMIT0${i}0` })).ok, 'number');
    await refused(sg('erin', { p_code: 'LIMIT000' }), 'This code was already shared here', '23505', 'a refused one does not count …');
    assert.equal(typeof (await sg('erin', { p_code: 'LIMIT999' })).ok, 'number', '… the 10th');
    await refused(sg('erin', { p_code: 'LIMIT998' }), 'Up to 10 gift codes a day — try again tomorrow', '54000');
    // marks
    const id = await share(page, gid, 'MARKS001', 'carol');
    const mk = (who, s, r = null, code = id) => tryAs(page, who, 'mark_gift_code', { p_code: code, p_status: s, p_reason: r });
    await refused(mk('bob', 'nope'), 'Pick what happened with the code', '22023');
    await refused(mk('bob', null), 'Pick what happened with the code', '22023');
    await refused(mk('bob', 'got', 'expired'), 'A reason only goes with “Didn\'t work”', '22023');
    await refused(mk('bob', 'ended', 'expired'), 'A reason only goes with “Didn\'t work”', '22023');
    await refused(mk('bob', 'failed', 'nope'), 'Pick one of the reasons', '22023');
    await refused(mk('bob', 'got', null, 999), 'That gift code is gone', '22023');
    const other = await share(page, g2, 'OTHER001', 'dave');
    await refused(mk('erin', 'got', null, other), 'That gift code is gone', '22023', 'another group\'s code: the same answer as a missing one (no telling which ids exist)');
    await refused(mk('erin', 'ended', null, other), 'That gift code is gone', '22023');
    await refused(mk('bob', 'ended'), 'Only the poster or R5/R4 can mark a code as ended', '42501');
    assert.deepEqual(await mk('bob', 'none'), { ok: null }, 'taking back nothing is fine (and free)');
    await backend(page, () => { const f = window.__fakeChat; f.giftHits.mark[f.idOf('dave')] = Array.from({ length: 120 }, () => Date.now()); });
    await refused(mk('dave', 'got'), 'Up to 120 taps on gift codes an hour — try again later', '54000');
    // status: members only, duplicates ignored, up to 100
    await mk('bob', 'failed', 'not_found');
    const st = await tryAs(page, 'erin', 'gift_code_status', { p_ids: [id, id, other, null, 999] });
    assert.deepEqual(st.ok.map((r) => [r.code_id, r.code, r.failed_not_found, r.mine, r.mine_reason, r.can_end]), [[id, 'MARKS001', 1, null, null, false]],
      'only codes of my groups, once each (another group\'s, a missing one and nulls are left out)');
    assert.deepEqual((await tryAs(page, 'bob', 'gift_code_status', { p_ids: [id] })).ok.map((r) => [r.mine, r.mine_reason]), [['failed', 'not_found']]);
    assert.deepEqual(Object.keys(st.ok[0]), ['code_id', 'code', 'ends_on', 'ended', 'posted_at', 'got', 'failed_expired', 'failed_not_found', 'failed_limit', 'mine', 'mine_reason',
      'note', 'failed_other', 'failed_had_it', 'failed_since_got', 'can_end', 'seq'], 'the columns, in the database\'s order');
    await refused(tryAs(page, 'bob', 'gift_code_status', { p_ids: Array.from({ length: 101 }, (_, i) => i + 1) }), 'Up to 100 codes at a time', '22023');
    await refused(tryAs(page, 'bob', 'gift_code_status', { p_ids: Array.from({ length: 201 }, () => id) }), 'Up to 100 codes at a time', '22023', 'over 200 ids in all: refused before de-duplicating');
    await refused(tryAs(page, 'bob', 'gift_code_status', { p_ids: [[id, id]] }), 'Up to 100 codes at a time', '22023', 'a nested array');
    assert.equal((await tryAs(page, 'bob', 'gift_code_status', { p_ids: Array.from({ length: 200 }, () => id) })).ok.length, 1, '200 copies of one code: fine, once');
    // leaving drops my marks in that group (not elsewhere); deleting the message deletes the code
    await mk('dave', 'hidden');
    await backend(page, () => { const f = window.__fakeChat; f.giftHits.mark[f.idOf('dave')] = []; });
    await tryAs(page, 'dave', 'mark_gift_code', { p_code: other, p_status: 'got' });
    await backend(page, (g) => window.__fakeChat.as('dave').rpc('leave_conversation', { p_conversation: g }), gid);
    assert.deepEqual((await marksOf(page, id)).map((k) => k.user_id), [ID.bob], 'leaving drops my marks on that group\'s codes');
    assert.deepEqual((await marksOf(page, other)).map((k) => k.user_id), [ID.dave], 'but not in my other groups');
    // leaving and coming straight back (nothing read in between): the marks went when leaving
    await backend(page, ({ g, i }) => {
      const f = window.__fakeChat;
      f.as('erin').rpc('mark_gift_code', { p_code: i, p_status: 'got' });
      f.as('erin').rpc('leave_conversation', { p_conversation: g });
      f.as('alice').rpc('add_group_members', { p_conversation: g, p_members: [f.idOf('erin')] });
    }, { g: gid, i: id });
    assert.deepEqual((await marksOf(page, id)).map((k) => k.user_id), [ID.bob], 'dropped at once, not when next read');
    await backend(page, (g) => window.__fakeChat.as('alice').rpc('remove_group_member', { p_conversation: g, p_user: window.__fakeChat.idOf('bob') }), gid);
    assert.deepEqual(await marksOf(page, id), [], 'being removed drops them too');
    const mid = (await codeRow(page, other)).message_id;
    await backend(page, (m) => window.__fakeChat.as('dave').rpc('delete_message', { p_message: m }), mid);
    assert.equal(await codeRow(page, other), null, 'deleting the message deletes the code');
    assert.deepEqual(await marksOf(page, other), []);
    await refused(mk('alice', 'got', null, other), 'That gift code is gone', '22023');
    // my_gift_codes
    const list = (await tryAs(page, 'alice', 'my_gift_codes', {})).ok;
    assert.deepEqual(Object.keys(list[0]), ['code_id', 'conversation_id', 'group_name', 'is_alliance', 'alliance_tag', 'message_id', 'code', 'ends_on', 'ended', 'posted_at', 'note',
      'posted_by_name', 'got', 'failed_expired', 'failed_not_found', 'failed_limit', 'failed_other', 'failed_had_it', 'failed_since_got', 'mine', 'mine_reason', 'can_end', 'pending']);
    assert.ok(list.every((r) => r.code !== 'Frost2025' || r.conversation_id !== gid || Date.parse(r.posted_at) > Date.now() - 14 * DAY), 'the last 14 days only');
    assert.deepEqual(errors, []);
  });
});
