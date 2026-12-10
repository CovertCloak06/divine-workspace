// Wave 4 step 1 — ☰ Game tools › "Game time & events", for a visitor (no sign-in): the clock,
// your time and time zone, the daily reset, the new game week, the UTC ↔ my time converter,
// and that none of it downloads chat or Supabase. The date is fixed at 2026-12-10 14:05 UTC
// (a Thursday) in Europe/Berlin with a 24-hour locale, so every text is exact.
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/tools.test.mjs

import assert from 'node:assert/strict';
import { siteSuite, test } from './harness.mjs';

const NOW = new Date('2026-12-10T14:05:00Z');
const heavy = (env, from = 0) => env.server.hits.slice(from).filter((h) => /chat-ui|chat-convo|chat-people|chat-events|vendor\/supabase/.test(h));

async function toolApp(env, opts = {}) {
  const a = await env.app({ unlocked: false, width: 360, height: 740, timezoneId: 'Europe/Berlin', locale: 'en-GB', clipboard: true, ...opts });
  await a.page.clock.setFixedTime(NOW);
  return a;
}
async function openTool(page) {
  await page.click('#hamburger');
  await page.waitForSelector('#themes-drawer.open');
  await page.click('#drawer-time-btn');
  await page.waitForSelector('#tool-overlay.open .wt-clock');
}
const closed = (page) => page.waitForSelector('#tool-overlay', { state: 'hidden' });
const overflow = (page) => page.evaluate(() => {
  const o = document.querySelector('#tool-overlay .tool-body');
  return { body: o.scrollWidth - o.clientWidth, doc: document.documentElement.scrollWidth - document.documentElement.clientWidth };
});

siteSuite('game time tool', (env) => {
  test('the menu has Game tools › Game time & events; opening it shows the clock, your time, the resets — and downloads no chat code', async () => {
    const from = env.server.hits.length;
    const { page, errors } = await toolApp(env);
    await page.click('#hamburger');
    await page.waitForSelector('#themes-drawer.open');
    assert.equal(await page.textContent('#drawer-group-tools'), 'Game tools');
    assert.equal(await page.textContent('#drawer-time-btn .drawer-row-label'), 'Game time & events');
    assert.equal(await page.textContent('#drawer-time-btn .drawer-row-sub'), 'UTC, resets, your alliance’s times');
    const order = await page.$$eval('#drawer-sections > *', (els) => els.map((e) => e.querySelector('h3')?.textContent || e.dataset.section || e.id || ''));
    assert.ok(order.indexOf('Game tools') > order.indexOf('Art') && order.indexOf('Game tools') < order.indexOf('feedback'), `Game tools sits after Art and before Send Feedback: ${order}`);
    await page.click('#drawer-time-btn');
    await page.waitForSelector('#tool-overlay.open .wt-clock');
    await page.waitForSelector('#themes-drawer', { state: 'hidden' });
    assert.equal(await page.textContent('#tool-title'), 'Game time & events');
    assert.equal(await page.textContent('.wt-clock'), '14:05:00');
    assert.equal(await page.textContent('.wt-line'), 'Your time: 15:05');
    assert.match(await page.textContent('.wt-card'), /Your time zone: Europe\/Berlin/);
    const text = await page.textContent('.tool-body');
    assert.match(text, /Daily reset in 9h 55m/);
    assert.match(text, /New game week in 3d 9h 55m/);
    assert.match(text, /Alliance Championship and weekly shops/);
    assert.match(text, /Times are from Frostline, not from the game\. Check the game if something looks wrong\./);
    assert.equal(await page.locator('.wt-events, .wt-card:has-text("Your alliance")').count(), 0, 'no alliance section for a visitor');
    assert.deepEqual(await page.evaluate(() => window.FrostlineChat.myEvents()), [], 'a visitor has no events to ask for');
    assert.deepEqual(heavy(env, from), [], 'no chat screens, no Supabase');
    assert.deepEqual(await overflow(page), { body: 0, doc: 0 }, 'no sideways scrolling at 360px');
    assert.deepEqual(errors, []);
  });

  test('the converter: 23:30 UTC is 00:30 your time (Fri); the other way round; Copy copies the UTC time; the direction is remembered', async () => {
    const { page, errors } = await toolApp(env);
    await openTool(page);
    await page.selectOption('#wt-hour', '23');
    await page.selectOption('#wt-min', '30');
    assert.equal(await page.textContent('.wt-result'), '= 00:30 your time (Fri)');
    await page.click('.tool-body button:has-text("Copy UTC time")');
    await page.waitForFunction(() => /Copied 23:30 UTC/.test(document.querySelector('#tool-overlay .tool-toast')?.textContent || ''));
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), '23:30 UTC');
    // 15:00 your time = 14:00 UTC (same day: no day mark); 00:15 your time = 23:15 UTC (the day before: Wed)
    await page.click('.wt-chip:has-text("My time → UTC")');
    await page.selectOption('#wt-hour', '15');
    await page.selectOption('#wt-min', '0');
    assert.equal(await page.textContent('.wt-result'), '= 14:00 UTC');
    await page.selectOption('#wt-hour', '0');
    await page.selectOption('#wt-min', '15');
    assert.equal(await page.textContent('.wt-result'), '= 23:15 UTC (Wed)');
    // a 12/24-hour phone: UTC stays 24-hour. Remembered after a reload.
    await page.reload();
    await page.waitForSelector('.grid .card');
    await page.clock.setFixedTime(NOW);
    await openTool(page);
    assert.equal(await page.getAttribute('.wt-chip:has-text("My time → UTC")', 'aria-checked'), 'true');
    assert.deepEqual(errors, []);
  });

  test('× , Escape and the phone Back button close the tool; Back does not leave the page', async () => {
    const { page, errors } = await toolApp(env);
    const depth = () => page.evaluate(() => history.length);
    const d0 = await depth();
    await openTool(page);
    assert.equal(await depth(), d0 + 1, 'one history entry');
    await page.click('#tool-overlay .tool-close');
    await closed(page);
    assert.equal(await page.isVisible('#hamburger'), true);
    await openTool(page);
    await page.keyboard.press('Escape');
    await closed(page);
    await openTool(page);
    await page.evaluate(() => history.back());
    await closed(page);
    assert.match(await page.evaluate(() => location.href), /index\.html/, 'still on the gallery');
    assert.equal(await depth(), d0 + 1 + 0, 'history entries are not piling up');
    assert.deepEqual(errors, []);
  });

  test('a phone as small as 320px and a computer: no sideways scrolling; the clock text keeps ticking only as text', async () => {
    const small = await toolApp(env, { width: 320, height: 640 });
    await openTool(small.page);
    assert.deepEqual(await overflow(small.page), { body: 0, doc: 0 });
    assert.deepEqual(small.errors, []);
    const wide = await toolApp(env, { width: 1100, height: 800 });
    await openTool(wide.page);
    assert.deepEqual(await overflow(wide.page), { body: 0, doc: 0 });
    // the same node keeps being updated (no rebuilding): its identity survives a tick
    const same = await wide.page.evaluate(async () => {
      const n = document.querySelector('.wt-clock');
      await new Promise((r) => setTimeout(r, 1300));
      return n === document.querySelector('.wt-clock');
    });
    assert.equal(same, true);
    assert.deepEqual(wide.errors, []);
  });

  test('the tool can be opened again and again; its code and styles load once', async () => {
    const from = env.server.hits.length;
    const { page, errors } = await toolApp(env);
    for (let i = 0; i < 3; i++) {
      await openTool(page);
      await page.click('#tool-overlay .tool-close');
      await closed(page);
    }
    const mine = env.server.hits.slice(from).filter((h) => /tools\/(game-time|tools\.css)/.test(h));
    assert.equal(mine.filter((h) => /game-time/.test(h)).length, 1, `game-time.js loaded once: ${mine}`);
    assert.equal(mine.filter((h) => /tools\.css/.test(h)).length, 1);
    assert.equal(await page.locator('#tool-overlay').count(), 1, 'one overlay');
    assert.deepEqual(errors, []);
  });
});
