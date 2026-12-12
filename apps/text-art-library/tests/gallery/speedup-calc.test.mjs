// Wave 4 step 3 — ☰ Game tools › "Speedup calculator", for a visitor (no sign-in, no database):
// the Training tab (the research example: 2h 30m still to wait, 1,400 troops), the Speedups tab
// (a type picker, "Enough — X wasted"), the +/− steppers and "Other (d h m)", the "add a buff"
// estimate, numbers remembered on the phone (and a phone whose storage throws), the phone's Back
// button, a 360px phone with the keyboard open, and that none of it downloads chat or Supabase.
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/speedup-calc.test.mjs

import assert from 'node:assert/strict';
import { siteSuite, test } from './harness.mjs';

/** Chat screens or Supabase downloaded since `from` (chat-api.js is a small part of every page load). */
const heavy = (env, from = 0) => env.server.hits.slice(from).filter((h) => /chat-ui|chat-convo|chat-people|chat-events|vendor\/supabase/.test(h));
/** Anything from chat at all, or Supabase, since `from` (counted after the page has loaded). */
const anyChat = (env, from) => env.server.hits.slice(from).filter((h) => /\/chat\/|supabase/i.test(h));
const calcApp = (env, opts = {}) => env.app({ unlocked: false, width: 360, height: 740, ...opts });
async function openCalc(page) {
  await page.click('#hamburger');
  await page.waitForSelector('#themes-drawer.open');
  await page.click('#drawer-calc-btn');
  await page.waitForSelector('#tool-overlay.open .sc-tabs');
}
const closed = (page) => page.waitForSelector('#tool-overlay', { state: 'hidden' });
/** A box or button by its label, in the tab that is showing (both tabs have General rows). */
const box = (label) => `#tool-overlay .sc-panel:not([hidden]) [aria-label="${label}"]`;
const more = (label) => box(`One more: ${label}`);
const fewer = (label) => box(`One fewer: ${label}`);
async function tap(page, sel, times = 1) { for (let i = 0; i < times; i++) await page.click(sel); }
const overflow = (page) => page.evaluate(() => {
  const o = document.querySelector('#tool-overlay .tool-body');
  return { body: o.scrollWidth - o.clientWidth, doc: document.documentElement.scrollWidth - document.documentElement.clientWidth };
});
/** What a tab's Result card shows (only what is visible). */
const results = (page, panel) => page.$eval(`#sc-panel-${panel} .sc-out`, (card) => {
  const vis = (e) => !!e && !e.closest('[hidden]');
  return {
    hint: vis(card.querySelector('.sc-hint')) ? card.querySelector('.sc-hint').textContent : null,
    big: [...card.querySelectorAll('.sc-big')].filter(vis).map((b) => [b.querySelector('.sc-k').textContent, b.querySelector('.sc-v').textContent, b.querySelector('.sc-list').textContent]),
    lines: Object.fromEntries([...card.querySelectorAll('.sc-line')].filter(vis).map((l) => [l.querySelector('.sc-k').textContent.trim(), l.querySelector('.sc-lv').textContent])),
    note: [...card.querySelectorAll('.wt-dim')].filter(vis).map((n) => n.textContent),
  };
});
const inAll = (page, panel) => page.textContent(`#sc-panel-${panel} .sc-have`);
/** The research example, typed the way a player would: 1h 40m for 400 troops, 2,000 wanted,
 *  3×1h Training + 10×5m Training + 2×1h General. */
async function typeExample(page) {
  await page.fill(box('Time for one batch: hours'), '1');
  await page.fill(box('Time for one batch: minutes'), '40');
  await page.fill(box('Troops in one batch'), '400');
  await page.fill(box('Troops you want'), '2,000');
  await tap(page, more('Training 1h speedups'), 3);
  await page.fill(box('Training 5m speedups'), '10');
  await tap(page, more('General 1h speedups'), 2);
}

siteSuite('speedup calculator', (env) => {
  test('☰ › Game tools › Speedup calculator opens the Training tab — with no chat, no Supabase, no sideways scroll', async () => {
    const from = env.server.hits.length;
    const { page, errors } = await calcApp(env);
    const loaded = env.server.hits.length;
    await page.click('#hamburger');
    await page.waitForSelector('#themes-drawer.open');
    // (☰ › My look, wos135, opens in the same overlay but sits in a group of its own)
    const rows = await page.$$eval('#drawer-sections [aria-labelledby="drawer-group-tools"] [data-tool]', (rs) => rs.map((r) => [r.id, r.dataset.tool, r.querySelector('.drawer-row-ico').textContent, r.querySelector('.drawer-row-label').textContent, r.querySelector('.drawer-row-sub').textContent]));
    assert.deepEqual(rows, [
      ['drawer-time-btn', 'time', '🕒', 'Game time & events', 'UTC, resets, your alliance’s times'],
      ['drawer-calc-btn', 'calc', '🧮', 'Speedup calculator', 'Training time and speedups'],
    ], 'next to Game time & events, in the Game tools group');
    assert.equal(await page.$eval('#drawer-calc-btn', (b) => b.closest('.drawer-group').querySelector('h3').textContent), 'Game tools');
    await page.click('#drawer-calc-btn');
    await page.waitForSelector('#tool-overlay.open .sc-tabs');
    await page.waitForSelector('#themes-drawer', { state: 'hidden' });
    assert.equal(await page.textContent('#tool-title'), 'Speedup calculator');
    assert.deepEqual(await page.$$eval('.sc-tab', (ts) => ts.map((t) => [t.textContent, t.getAttribute('aria-selected')])), [['Training', 'true'], ['Speedups', 'false']]);
    assert.equal(await page.isVisible('#sc-panel-train'), true);
    assert.equal(await page.isVisible('#sc-panel-speed'), false);
    assert.deepEqual(await results(page, 'train'), { hint: 'Type the time the camp shows for one batch and the troops in it.', big: [], lines: {}, note: [] });
    assert.match(await page.textContent('.tool-body'), /Maths from Frostline, not from the game\. Check in the game before you use speedups\./);
    const mine = env.server.hits.slice(from).filter((h) => /tools\//.test(h)).map((h) => h.replace(/^\w+ /, '').replace(/\?.*/, ''));
    for (const f of ['/tools/speedup-calc.js', '/tools/calc.js', '/tools/speedup-calc.css']) assert.ok(mine.includes(f), `${f} loaded: ${mine}`);
    assert.equal(mine.includes('/tools/game-time.js'), false, 'not the other tool');
    assert.deepEqual(heavy(env, from), [], 'no chat screens, no Supabase');
    assert.deepEqual(anyChat(env, loaded), [], 'opening the tool asks chat for nothing');
    assert.deepEqual(await overflow(page), { body: 0, doc: 0 }, 'no sideways scrolling at 360px');
    assert.deepEqual(errors, []);
  });

  test('Training: the research example gives 2h 30m still to wait and 1,400 troops; the results follow every change', async () => {
    const { page, errors } = await calcApp(env);
    await openCalc(page);
    await typeExample(page);
    assert.equal(await inAll(page, 'train'), 'Training + General in all: 5h 50m');
    assert.deepEqual(await results(page, 'train'), {
      hint: null,
      big: [['Still to wait', '2h 30m', ''], ['Your speedups can finish', '1,400 troops', ''], ['Speedups left over', 'None', '']],
      lines: { Batches: '5', 'Total time': '8h 20m', Use: 'all of them: 3× 1h Training · 10× 5m Training · 2× 1h General', Wasted: 'none' },
      note: [],
    });
    // the results are biggest first
    const sizes = await page.$$eval('#sc-panel-train .sc-big .sc-v', (vs) => vs.map((v) => parseFloat(getComputedStyle(v).fontSize)));
    assert.ok(sizes[0] > sizes[1] && sizes[1] > sizes[2], `largest first: ${sizes}`);
    // one General 1h fewer: 4h 50m of speedups
    await page.click(fewer('General 1h speedups'));
    assert.equal(await page.inputValue(box('General 1h speedups')), '1');
    let r = await results(page, 'train');
    assert.deepEqual(r.big.slice(0, 2), [['Still to wait', '3h 30m', ''], ['Your speedups can finish', '1,160 troops', '']]);
    // one batch: enough, with a mix and what is left over
    await page.fill(box('Troops you want'), '400');
    r = await results(page, 'train');
    assert.deepEqual(r.big, [
      ['Still to wait', 'Nothing — all done', ''],
      ['Your speedups can finish', '1,160 troops', ''],
      ['Speedups left over', '3h 10m', '2× 1h Training · 2× 5m Training · 1× 1h General']]);
    assert.deepEqual(r.lines, { Batches: '1', 'Total time': '1h 40m', Use: '1× 1h Training · 8× 5m Training', Wasted: 'none' });
    assert.deepEqual(r.note, ['Training speedups are used first. General ones are kept when that wastes little.']);
    // troops wanted cleared: what the speedups can finish, and a hint
    await page.fill(box('Troops you want'), '');
    r = await results(page, 'train');
    assert.equal(r.hint, 'Type how many troops you want.');
    assert.deepEqual(r.big, [['Your speedups can finish', '1,160 troops', '']]);
    assert.deepEqual(errors, []);
  });

  test('steppers: + and − (never below 0), typing a count, and “Other (d h m)” behind a link', async () => {
    const { page, errors } = await calcApp(env);
    await openCalc(page);
    const g1m = box('General 1m speedups');
    assert.equal(await page.getAttribute(g1m, 'placeholder'), '0');
    assert.equal(await page.inputValue(g1m), '');
    await page.click(fewer('General 1m speedups'));
    assert.equal(await page.inputValue(g1m), '', 'not below 0');
    await tap(page, more('General 1m speedups'), 2);
    assert.equal(await page.inputValue(g1m), '2');
    assert.equal(await inAll(page, 'train'), 'Training + General in all: 2m');
    await page.fill(g1m, '1,200');
    assert.equal(await inAll(page, 'train'), 'Training + General in all: 20h');
    await page.click(box('General 8h speedups'));               // leaving the box tidies what was typed
    assert.equal(await page.inputValue(g1m), '1200');
    await page.click(more('General 1m speedups'));
    assert.equal(await page.inputValue(g1m), '1201');
    await page.fill(g1m, 'abc');
    assert.equal(await inAll(page, 'train'), 'Training + General in all: 0m');
    // Other sizes: hidden until the link is tapped
    const link = '#sc-panel-train .sc-link:has-text("Other sizes")';
    assert.equal(await page.textContent(link), '＋ Other sizes (d h m)');
    assert.equal(await page.getAttribute(link, 'aria-expanded'), 'false');
    assert.equal(await page.isVisible(box('Other General size: days')), false);
    await page.click(link);
    assert.equal(await page.getAttribute(link, 'aria-expanded'), 'true');
    assert.deepEqual(await page.$$eval('#sc-panel-train .sc-other-h', (hs) => hs.map((h) => h.textContent)), ['Other Training speedups', 'Other General speedups']);
    await page.fill(box('Other General size: days'), '1');
    assert.equal(await page.inputValue(box('How many other General speedups')), '1', 'one of them to begin with');
    assert.equal(await inAll(page, 'train'), 'Training + General in all: 1d');
    await page.fill(box('Other Training size: hours'), '2');
    await page.fill(box('Other Training size: minutes'), '30');
    await page.click(more('How many other Training speedups'));
    assert.equal(await inAll(page, 'train'), 'Training + General in all: 1d 5h');
    await page.click(fewer('How many other General speedups'));
    assert.equal(await inAll(page, 'train'), 'Training + General in all: 5h');
    // the other items are used like any other size
    await page.fill(box('Time for one batch: hours'), '5');
    await page.fill(box('Troops in one batch'), '100');
    await page.fill(box('Troops you want'), '100');
    assert.deepEqual((await results(page, 'train')).lines.Use, 'all of them: 2× 2h 30m Training', 'exactly enough');
    await page.click(link);
    assert.equal(await page.isVisible(box('Other General size: days')), false);
    assert.deepEqual(errors, []);
  });

  test('Speedups: a one-line type picker; time left after speedups, or “Enough — X wasted”; General works on any type', async () => {
    const { page, errors } = await calcApp(env);
    await openCalc(page);
    await page.click('#sc-tab-speed');
    assert.equal(await page.isVisible('#sc-panel-speed'), true);
    assert.equal(await page.isVisible('#sc-panel-train'), false);
    const chips = await page.$$eval('#sc-panel-speed .sc-type', (cs) => cs.map((c) => { const r = c.getBoundingClientRect(); return { text: c.textContent, on: c.getAttribute('aria-checked'), top: Math.round(r.top), right: r.right }; }));
    assert.deepEqual(chips.map((c) => [c.text, c.on]), [['Building', 'true'], ['Research', 'false'], ['Training', 'false'], ['Healing', 'false']]);
    assert.equal(new Set(chips.map((c) => c.top)).size, 1, 'one line');
    assert.ok(chips[3].right <= 360 - 16, 'inside the screen');
    assert.deepEqual(await page.$$eval('#sc-panel-speed .sc-col', (cs) => cs.map((c) => c.textContent)), ['Building', 'General']);
    assert.equal((await results(page, 'speed')).hint, 'Type the time left on the timer.');
    await page.fill(box('Time left on the timer: hours'), '2');
    assert.deepEqual((await results(page, 'speed')).big, [['Time left after speedups', '2h', '']]);
    await page.click(more('General 1h speedups'));
    assert.deepEqual((await results(page, 'speed')).big, [['Time left after speedups', '1h', '']]);
    await page.click(more('Building 1h speedups'));
    let r = await results(page, 'speed');
    assert.deepEqual(r.big, [['Time left after speedups', 'Enough — none wasted', '']]);
    assert.deepEqual(r.lines, { Use: 'all of them: 1× 1h Building · 1× 1h General', 'Left over': 'none' });
    // 1h 50m: the 1h Building, then the 1h General covers the last 50m → 10m wasted
    await page.fill(box('Time left on the timer: hours'), '1');
    await page.fill(box('Time left on the timer: minutes'), '50');
    r = await results(page, 'speed');
    assert.deepEqual(r.big, [['Time left after speedups', 'Enough — 10m wasted', '']]);
    assert.deepEqual(r.lines, { Use: '1× 1h Building · 1× 1h General', 'Left over': 'none' });
    assert.deepEqual(r.note, ['Building speedups are used first. General ones are kept when that wastes little.']);
    // Research: the Building speedup does not count, General still does
    await page.click('#sc-panel-speed .sc-type:has-text("Research")');
    assert.equal(await page.getAttribute('#sc-panel-speed .sc-type:has-text("Research")', 'aria-checked'), 'true');
    assert.equal(await page.getAttribute('#sc-panel-speed .sc-type:has-text("Building")', 'aria-checked'), 'false');
    assert.deepEqual(await page.$$eval('#sc-panel-speed .sc-col', (cs) => cs.map((c) => c.textContent)), ['Research', 'General']);
    assert.equal(await inAll(page, 'speed'), 'Research + General in all: 1h');
    assert.deepEqual((await results(page, 'speed')).big, [['Time left after speedups', '50m', '']]);
    assert.equal(await page.inputValue(box('Research 1h speedups')), '', 'its own counts');
    await page.click('#sc-panel-speed .sc-type:has-text("Building")');
    assert.equal(await page.inputValue(box('Building 1h speedups')), '1', 'Building kept its count');
    // the speedups are the same items on both tabs
    await page.click('#sc-tab-train');
    assert.equal(await page.inputValue(box('General 1h speedups')), '1');
    await page.click(more('General 1h speedups'));
    await page.click('#sc-tab-speed');
    assert.equal(await page.inputValue(box('General 1h speedups')), '2');
    assert.deepEqual((await results(page, 'speed')).big, [['Time left after speedups', 'Enough — 10m wasted', '']]);
    // the arrow keys move between the tabs
    await page.focus('#sc-tab-speed');
    await page.keyboard.press('ArrowLeft');
    assert.equal(await page.getAttribute('#sc-tab-train', 'aria-selected'), 'true');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'sc-tab-train');
    assert.deepEqual(errors, []);
  });

  test('“What if I add a buff” is marked “about” and uses shown × (100 + b) ÷ (100 + b + extra)', async () => {
    const { page, errors } = await calcApp(env);
    await openCalc(page);
    await typeExample(page);
    const link = '#sc-panel-train .sc-link:has-text("buff")';
    assert.equal(await page.textContent(link), 'What if I add a buff? (about)');
    assert.equal(await page.getAttribute(link, 'aria-expanded'), 'false');
    await page.click(link);
    assert.equal(await page.getAttribute(link, 'aria-expanded'), 'true');
    assert.equal(await page.textContent('.sc-about'), 'Type a buff to see about how long it takes.');
    await page.fill(box('Your training speed now, in percent'), '20');
    await page.fill(box('Buff to add, in percent'), '30');
    assert.equal(await page.textContent('.sc-about'), 'About 1h 20m per batch · about 6h 40m in all · about 50m still to wait');
    await page.fill(box('Your training speed now, in percent'), '');
    await page.fill(box('Buff to add, in percent'), '50');
    assert.equal(await page.textContent('.sc-about'), 'About 1h 7m per batch · about 5h 34m in all · nothing left to wait');
    // the exact results above are not changed by the estimate
    assert.equal((await results(page, 'train')).big[0][1], '2h 30m');
    await page.fill(box('Troops in one batch'), '');
    assert.equal(await page.textContent('.sc-about'), 'Fill in the camp above first.');
    assert.deepEqual(errors, []);
  });

  test('the last numbers are remembered after a reload: tab, type, times, counts, Other and the buff', async () => {
    const { page, errors } = await calcApp(env);
    await openCalc(page);
    await typeExample(page);
    await page.click('#sc-panel-train .sc-link:has-text("Other sizes")');
    await page.fill(box('Other General size: hours'), '24');
    await page.click('#sc-panel-train .sc-link:has-text("buff")');
    await page.fill(box('Buff to add, in percent'), '12.5');
    await page.click('#sc-tab-speed');
    await page.click('#sc-panel-speed .sc-type:has-text("Healing")');
    await page.fill(box('Time left on the timer: minutes'), '45');
    const stored = await page.evaluate(() => JSON.parse(localStorage.getItem('frostline:speedup-calc')));
    assert.equal(stored.tab, 'speed');
    assert.equal(stored.inv.training.h1, 3);
    await page.reload();
    await page.waitForSelector('.grid .card');
    await openCalc(page);
    assert.equal(await page.getAttribute('#sc-tab-speed', 'aria-selected'), 'true');
    assert.equal(await page.getAttribute('#sc-panel-speed .sc-type:has-text("Healing")', 'aria-checked'), 'true');
    assert.equal(await page.inputValue(box('Time left on the timer: minutes')), '45');
    assert.equal(await page.inputValue(box('General 1h speedups')), '2');
    assert.equal(await page.getAttribute('#sc-panel-speed .sc-link:has-text("Other sizes")', 'aria-expanded'), 'true', 'Other is open: it has a size');
    assert.equal(await page.inputValue(box('Other General size: hours')), '24');
    assert.deepEqual((await results(page, 'speed')).big, [['Time left after speedups', 'Enough — 15m wasted', '']], 'a 1h General on a 45m timer');
    await page.click('#sc-tab-train');
    assert.equal(await page.inputValue(box('Time for one batch: hours')), '1');
    assert.equal(await page.inputValue(box('Time for one batch: minutes')), '40');
    assert.equal(await page.inputValue(box('Troops you want')), '2,000');
    assert.equal(await page.inputValue(box('Training 1h speedups')), '3');
    assert.equal(await page.inputValue(box('Training 5m speedups')), '10');
    assert.equal(await page.inputValue(box('Buff to add, in percent')), '12.5');
    assert.equal(await page.getAttribute('#sc-panel-train .sc-link:has-text("buff")', 'aria-expanded'), 'true');
    assert.equal((await results(page, 'train')).big[0][1], 'Nothing — all done', 'the 24h General counts too');
    assert.deepEqual(errors, []);
  });

  test('a phone whose storage throws, or holds nonsense, still gets a working calculator', async () => {
    const throwing = await calcApp(env, { init: [{ fn: () => {
      const get = Storage.prototype.getItem;
      const set = Storage.prototype.setItem;
      Storage.prototype.getItem = function (k) { if (/speedup-calc/.test(k)) throw new Error('blocked'); return get.call(this, k); };
      Storage.prototype.setItem = function (k, v) { if (/speedup-calc/.test(k)) throw new Error('blocked'); return set.call(this, k, v); };
    } }] });
    await openCalc(throwing.page);
    await typeExample(throwing.page);
    assert.equal((await results(throwing.page, 'train')).big[0][1], '2h 30m');
    await throwing.page.click('#tool-overlay .tool-close');
    await closed(throwing.page);
    await openCalc(throwing.page);
    assert.deepEqual((await results(throwing.page, 'train')).hint, 'Type the time the camp shows for one batch and the troops in it.', 'nothing remembered, but it opens');
    assert.deepEqual(throwing.errors, []);
    for (const junk of ['{not json', '[1,2,3]', '"text"', JSON.stringify({ tab: 'speed', type: '<img src=x>', inv: { general: { h1: 'lots' } }, left: { h: '<b>3</b>' } })]) {
      const odd = await calcApp(env, { storage: { 'frostline:speedup-calc': junk } });
      await openCalc(odd.page);
      await odd.page.waitForSelector('#tool-overlay .sc-panel:not([hidden]) .sc-out');
      assert.equal(await odd.page.locator('#tool-overlay img').count(), 0);
      assert.deepEqual(odd.errors, [], junk);
    }
  });

  test('× , Escape and the phone Back button close it; Back does not leave the page; its code loads once', async () => {
    const from = env.server.hits.length;
    const { page, errors } = await calcApp(env);
    const loaded = env.server.hits.length;
    const depth = () => page.evaluate(() => history.length);
    const d0 = await depth();
    await openCalc(page);
    assert.equal(await depth(), d0 + 1, 'one history entry');
    await page.focus(box('Troops you want'));
    await page.evaluate(() => history.back());
    await closed(page);
    assert.match(await page.evaluate(() => location.href), /index\.html/, 'still on the gallery');
    await openCalc(page);
    await page.click('#tool-overlay .tool-close');
    await closed(page);
    await openCalc(page);
    await page.keyboard.press('Escape');
    await closed(page);
    assert.equal(await depth(), d0 + 1, 'history entries are not piling up');
    const mine = env.server.hits.slice(from).filter((h) => /tools\/(speedup-calc|calc)\./.test(h)).map((h) => h.replace(/^\w+ /, '').replace(/\?.*/, ''));
    assert.deepEqual(mine.sort(), ['/tools/calc.js', '/tools/speedup-calc.css', '/tools/speedup-calc.js'], `loaded once each: ${mine}`);
    assert.equal(await page.locator('#tool-overlay').count(), 1);
    assert.deepEqual(heavy(env, from), []);
    assert.deepEqual(anyChat(env, loaded), []);
    assert.deepEqual(errors, []);
  });

  test('keyboard: the type picker is one Tab stop; arrows, Home and End pick a type; Home and End work on the tabs too', async () => {
    const { page, errors } = await calcApp(env);
    await openCalc(page);
    const chips = () => page.$$eval('#sc-panel-speed .sc-type', (cs) => cs.map((c) => `${c.textContent}:${c.getAttribute('aria-checked')}:${c.tabIndex}`));
    // set from the start, before the Speedups tab is ever shown
    assert.deepEqual(await chips(), ['Building:true:0', 'Research:false:-1', 'Training:false:-1', 'Healing:false:-1']);
    const active = () => page.evaluate(() => document.activeElement.id || document.activeElement.textContent || document.activeElement.getAttribute('aria-label'));
    await page.focus('#sc-tab-train');
    await page.keyboard.press('End');
    assert.equal(await page.getAttribute('#sc-tab-speed', 'aria-selected'), 'true');
    assert.equal(await active(), 'sc-tab-speed');
    await page.keyboard.press('Home');
    assert.equal(await page.getAttribute('#sc-tab-train', 'aria-selected'), 'true');
    assert.equal(await active(), 'sc-tab-train');
    await page.keyboard.press('End');
    // Tab from the tabs lands on the picked type only
    await page.keyboard.press('Tab');
    assert.equal(await active(), 'Building');
    const steps = [['ArrowRight', 'Research'], ['ArrowDown', 'Training'], ['ArrowLeft', 'Research'], ['ArrowUp', 'Building'],
      ['ArrowLeft', 'Healing'], ['ArrowRight', 'Building'], ['End', 'Healing'], ['Home', 'Building'], ['End', 'Healing']];
    for (const [key, type] of steps) {
      await page.keyboard.press(key);
      assert.equal(await active(), type, `${key} → ${type}`);
      assert.deepEqual(await chips(), ['Building', 'Research', 'Training', 'Healing'].map((t) => (t === type ? `${t}:true:0` : `${t}:false:-1`)),
        `${key}: only ${type} is picked and in the Tab order`);
    }
    assert.deepEqual(await page.$$eval('#sc-panel-speed .sc-col', (cs) => cs.map((c) => c.textContent)), ['Healing', 'General']);
    await page.keyboard.press('Home');
    await page.keyboard.press('Tab');
    assert.equal(await active(), 'Time left on the timer: days', 'the next Tab leaves the picker (not the other three types)');
    await page.keyboard.press('Shift+Tab');
    assert.equal(await active(), 'Building');
    await page.keyboard.press('End');
    assert.equal(await page.evaluate(() => JSON.parse(localStorage.getItem('frostline:speedup-calc')).type), 'healing');
    assert.deepEqual(errors, []);
  });

  test('the four types are never cut off: one line at 360px, two rows of two when they do not fit (320px)', async () => {
    const { page, errors } = await calcApp(env);
    await openCalc(page);
    await page.click('#sc-tab-speed');
    // (after a resize the page gets its resize event on the next frame)
    const fit = () => page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))))
      .then(() => page.$$eval('#sc-panel-speed .sc-type', (cs) => cs.map((c) => {
      const r = document.createRange();
      r.selectNodeContents(c);
      const st = getComputedStyle(c);
      const room = c.clientWidth - parseFloat(st.paddingLeft) - parseFloat(st.paddingRight);
      return { text: c.textContent, cut: r.getBoundingClientRect().width > room + 0.5 || c.scrollWidth > c.clientWidth, top: Math.round(c.getBoundingClientRect().top) };
    })));
    let f = await fit();
    assert.deepEqual(f.filter((c) => c.cut), [], '360px: nothing cut off');
    assert.equal(new Set(f.map((c) => c.top)).size, 1, '360px: one line');
    await page.setViewportSize({ width: 320, height: 640 });
    f = await fit();
    assert.deepEqual(f.filter((c) => c.cut), [], `320px: nothing cut off: ${JSON.stringify(f)}`);
    const rows = [...new Set(f.map((c) => c.top))];
    assert.ok(rows.length === 1 || (rows.length === 2 && f.filter((c) => c.top === rows[0]).length === 2), `one line or two rows of two: ${JSON.stringify(f)}`);
    await page.setViewportSize({ width: 412, height: 800 });
    f = await fit();
    assert.equal(new Set(f.map((c) => c.top)).size, 1, 'back on one line when there is room');
    assert.deepEqual(await overflow(page), { body: 0, doc: 0 });
    assert.deepEqual(errors, []);
  });

  test('a screen reader hears the result once typing pauses, not at every key', async () => {
    const { page, errors } = await calcApp(env);
    await openCalc(page);
    const live = await page.$$eval('#tool-overlay .tool-body [aria-live]', (ls) => ls.map((l) => [l.getAttribute('role'), l.getAttribute('aria-live'), l.className]));
    assert.deepEqual(live, [['status', 'polite', 'wt-sr']], 'one quiet live region; the numbers on screen are not live themselves');
    const said = () => page.textContent('#tool-overlay .tool-body [aria-live]');
    assert.equal(await said(), 'Type the time the camp shows for one batch and the troops in it.', 'what is there on opening');
    await page.fill(box('Time for one batch: hours'), '1');
    await page.fill(box('Time for one batch: minutes'), '40');
    await page.fill(box('Troops in one batch'), '400');
    await page.waitForFunction(() => document.querySelector('#tool-overlay .tool-body [aria-live]').textContent === 'Type how many troops you want. Your speedups can finish: 0 troops.');
    // from here on, time moves only when the test says (an installed clock runs until it is paused)
    await page.clock.install();
    await page.clock.pauseAt((await page.evaluate(() => Date.now())) + 1000);
    await page.evaluate(() => {
      window.__said = 0;
      new MutationObserver(() => { window.__said += 1; }).observe(document.querySelector('#tool-overlay .tool-body [aria-live]'), { childList: true, characterData: true, subtree: true });
    });
    await page.type(box('Troops you want'), '2000');
    assert.equal(await page.textContent('#sc-panel-train .sc-big .sc-v'), '8h 20m', 'the screen itself follows every key');
    await page.clock.runFor(399);
    assert.equal(await page.evaluate(() => window.__said), 0, 'nothing read out while typing');
    await page.clock.runFor(2);
    assert.equal(await page.evaluate(() => window.__said), 1, 'read out once');
    assert.equal(await said(), 'Still to wait: 8h 20m. Your speedups can finish: 0 troops. Speedups left over: None.');
    // the same result again is not read out twice
    await page.click(more('General 1m speedups'));
    await page.click(fewer('General 1m speedups'));
    await page.clock.runFor(1000);
    assert.equal(await page.evaluate(() => window.__said), 1);
    await page.click(more('General 8h speedups'));
    await page.clock.runFor(401);
    assert.equal(await said(), 'Still to wait: 20m. Your speedups can finish: 1,920 troops. Speedups left over: None.');
    assert.deepEqual(errors, []);
  });

  test('huge numbers (99,999 × 8h, 9,999,999 troops, the biggest times) stay plain text and fit the screen', async () => {
    const { page, errors } = await calcApp(env);
    await openCalc(page);
    for (const [u, v] of [['days', '999'], ['hours', '99999'], ['minutes', '99999'], ['seconds', '99999']]) await page.fill(box(`Time for one batch: ${u}`), v);
    await page.fill(box('Troops in one batch'), '999999');
    await page.fill(box('Troops you want'), '9,999,999');
    for (const k of ['Training 1m', 'Training 5m', 'Training 1h', 'General 1m', 'General 5m', 'General 1h', 'General 3h', 'General 8h']) await page.fill(box(`${k} speedups`), '99999');
    await page.click('#sc-panel-train .sc-link:has-text("Other sizes")');
    await page.fill(box('Other General size: days'), '999');
    await page.fill(box('How many other General speedups'), '99999');
    await page.click('#sc-panel-train .sc-link:has-text("buff")');
    await page.fill(box('Your training speed now, in percent'), '10000');
    await page.fill(box('Buff to add, in percent'), '99999');
    // a pasted 400-digit number (maxlength does not stop every way in): read as the cap
    await page.$eval(box('General 1m speedups'), (i) => {
      i.value = '9'.repeat(400);
      i.dispatchEvent(new Event('input', { bubbles: true }));
      i.dispatchEvent(new Event('change', { bubbles: true }));
    });
    assert.equal(await page.inputValue(box('General 1m speedups')), '99999', 'tidied to the cap');
    const plain = /NaN|Infinity|\de[+-]?\d|undefined|null/;
    const text = await page.textContent('#sc-panel-train');
    assert.doesNotMatch(text, plain, text);
    const r = await results(page, 'train');
    assert.equal(r.hint, null);
    assert.equal(r.big.length, 3);
    assert.match(await page.textContent('.sc-about'), /^About \S/);
    assert.deepEqual(await overflow(page), { body: 0, doc: 0 }, 'long numbers wrap, no sideways scroll');
    await page.click('#sc-tab-speed');
    for (const [u, v] of [['days', '999'], ['hours', '99999'], ['minutes', '99999'], ['seconds', '99999']]) await page.fill(box(`Time left on the timer: ${u}`), v);
    assert.doesNotMatch(await page.textContent('#sc-panel-speed'), plain);
    assert.equal((await results(page, 'speed')).big.length, 1);
    assert.deepEqual(await overflow(page), { body: 0, doc: 0 });
    assert.deepEqual(errors, []);
  });

  test('Back pressed while the tool is still loading closes it; the code that arrives late does not open it again', async () => {
    const { page, errors } = await calcApp(env);
    let release;
    const gate = new Promise((r) => { release = r; });
    let asked = 0;
    await page.route('**/tools/speedup-calc.js*', async (route) => { asked += 1; await gate; await route.continue(); });
    const depth = () => page.evaluate(() => history.length);
    const d0 = await depth();
    await page.click('#hamburger');
    await page.waitForSelector('#themes-drawer.open');
    await page.click('#drawer-calc-btn');
    await page.waitForSelector('#tool-overlay.open .tool-wait');
    assert.equal(await page.textContent('.tool-wait'), 'Loading…');
    assert.equal(await depth(), d0 + 1);
    await page.evaluate(() => history.back());
    await closed(page);
    assert.equal(asked, 1);
    release();
    await page.waitForFunction(() => performance.getEntriesByType('resource').some((e) => /speedup-calc\.js/.test(e.name) && e.responseEnd > 0));
    await page.waitForTimeout(300);
    assert.equal(await page.isVisible('#tool-overlay'), false, 'still closed');
    assert.equal(await page.locator('#tool-overlay .sc-tabs').count(), 0, 'nothing drawn into it');
    assert.match(await page.evaluate(() => location.href), /index\.html/, 'still on the gallery');
    assert.equal(await depth(), d0 + 1, 'no extra history entry');
    await openCalc(page);
    assert.equal(await page.textContent('#tool-title'), 'Speedup calculator');
    await page.evaluate(() => history.back());
    await closed(page);
    assert.deepEqual(errors, []);
  });

  test('360px with the phone keyboard open: every box can be reached, number keyboards, no sideways scroll (also 320px)', async () => {
    const { page, errors } = await calcApp(env);
    await openCalc(page);
    await page.click('#sc-panel-train .sc-link:has-text("Other sizes")');
    await page.click('#sc-panel-train .sc-link:has-text("buff")');
    await page.setViewportSize({ width: 360, height: 300 });     // about what is left above a phone keyboard
    for (const panel of ['train', 'speed']) {
      if (panel === 'speed') {
        await page.click('#sc-tab-speed');
        await page.click('#sc-panel-speed .sc-link:has-text("Other sizes")');
      }
      const labels = await page.$$eval(`#sc-panel-${panel} input`, (ins) => ins.map((i) => i.getAttribute('aria-label')));
      // Training: 4 time + 2 troop boxes, 8 counts, 2 × Other (3 + 1), 2 buff; Speedups: 4 + 8 + 8
      assert.equal(labels.length, panel === 'train' ? 24 : 20, `${panel}: ${labels}`);
      for (const label of labels) {
        await page.focus(box(label));
        await page.waitForTimeout(30);   // (let the scroll settle)
        const seen = await page.$eval(box(label), (i) => {
          const r = i.getBoundingClientRect();
          const b = document.querySelector('#tool-overlay .tool-body').getBoundingClientRect();
          return { on: r.top >= b.top - 1 && r.bottom <= b.bottom + 1 && r.left >= 0 && r.right <= innerWidth, mode: i.inputMode, type: i.type, focused: document.activeElement === i };
        });
        assert.ok(seen.on && seen.focused, `${label} can be reached: ${JSON.stringify(seen)}`);
        assert.equal(seen.type, 'text');
        assert.equal(seen.mode, /percent/.test(label) ? 'decimal' : 'numeric', label);
      }
      assert.deepEqual(await overflow(page), { body: 0, doc: 0 }, `${panel}: no sideways scrolling with the keyboard open`);
    }
    await page.setViewportSize({ width: 320, height: 640 });
    for (const panel of ['speed', 'train']) {
      await page.click(`#sc-tab-${panel}`);
      assert.deepEqual(await overflow(page), { body: 0, doc: 0 }, `${panel} at 320px`);
    }
    await page.setViewportSize({ width: 1100, height: 800 });
    assert.deepEqual(await overflow(page), { body: 0, doc: 0 }, 'a computer');
    assert.deepEqual(errors, []);
  });
});
