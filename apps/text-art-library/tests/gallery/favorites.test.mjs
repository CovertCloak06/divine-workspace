// Favorites is its OWN BUTTON in the header — not a tab — and it opens the favorites section.
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/*.test.mjs

import assert from 'node:assert/strict';
import { siteSuite, test, PUBLISHED } from './harness.mjs';

const ids = (page) => page.$$eval('.grid .card', (cs) => cs.map((c) => c.dataset.id).sort());
const like = (page, id) => page.click(`.card[data-id="${id}"] .like-btn`);
const badge = (page) => page.$eval('#btn-favorites .favs-count', (b) => ({ text: b.textContent, hidden: b.hidden || getComputedStyle(b).display === 'none' }));
const pressed = (page) => page.getAttribute('#btn-favorites', 'aria-pressed');

siteSuite('favorites: a button of its own', (env) => {
  test('there is a Favorites button in the header and NO Favorites tab in the tab strip', async () => {
    env.reset({ tabs: { v: 2, tags: ['love', 'sign cat'] } });
    const { page, errors } = await env.app({ unlocked: false });
    assert.equal(await page.locator('#btn-favorites').count(), 1);
    assert.equal(await page.locator('.favs-btn').count(), 1);
    assert.equal(await page.locator('#theme-tabs .favs-tab').count(), 0);
    assert.equal(await page.locator('#theme-tabs [data-tag="__favs"]').count(), 0);
    assert.equal(await page.locator('#tag-strip [data-tag="__favs"]').count(), 0);
    // the button lives in the page header, outside the tab strip
    assert.equal(await page.$eval('#btn-favorites', (b) => Boolean(b.closest('.header')) && !b.closest('#theme-tabs')), true);
    assert.equal(await page.isVisible('#btn-favorites'), true);
    assert.deepEqual(errors, []);
  });

  test('it is there even when there are no tabs at all (only "All")', async () => {
    env.reset({ tabs: { v: 2, tags: [] } });
    const { page } = await env.app({ unlocked: false });
    assert.equal(await page.isVisible('#btn-favorites'), true);
    assert.equal(await page.locator('#theme-tabs .theme-tab[data-tag]').count(), 1);
  });

  test('before anything is saved: no count, not pressed', async () => {
    env.reset();
    const { page } = await env.app({ unlocked: false });
    assert.equal((await badge(page)).hidden, true);
    assert.equal(await pressed(page), 'false');
  });

  test('liking art fills the count; tapping the button opens ONLY those pieces; tapping again goes back', async () => {
    env.reset();
    const { page } = await env.app({ unlocked: false });
    await like(page, 'cat-1');
    await like(page, 'wolf-1');
    assert.deepEqual(await badge(page), { text: '2', hidden: false });
    assert.match(await page.getAttribute('#btn-favorites', 'aria-label'), /\(2\)/);

    await page.click('#btn-favorites');
    await page.waitForFunction(() => document.querySelectorAll('.grid .card').length === 2);
    assert.deepEqual(await ids(page), ['cat-1', 'wolf-1']);
    assert.equal(await pressed(page), 'true');
    assert.equal(await page.evaluate(() => document.getElementById('btn-favorites').classList.contains('active')), true);
    assert.match(await page.textContent('#active-theme-label'), /favorites \(2\)/);

    await page.click('#btn-favorites');
    await page.waitForFunction((n) => document.querySelectorAll('.grid .card').length === n, PUBLISHED.length);
    assert.equal(await pressed(page), 'false');
  });

  test('the ✕ pill also leaves the favorites section, and the button un-lights', async () => {
    env.reset();
    const { page } = await env.app({ unlocked: false, likes: ['cat-1'] });
    await page.click('#btn-favorites');
    await page.waitForFunction(() => document.querySelectorAll('.grid .card').length === 1);
    await page.click('#active-theme-chip');
    await page.waitForFunction((n) => document.querySelectorAll('.grid .card').length === n, PUBLISHED.length);
    assert.equal(await pressed(page), 'false');
  });

  test('un-liking from inside favorites leaves the card until the view refreshes, and the count drops', async () => {
    env.reset();
    const { page } = await env.app({ unlocked: false, likes: ['cat-1', 'wolf-1'] });
    await page.click('#btn-favorites');
    await page.waitForFunction(() => document.querySelectorAll('.grid .card').length === 2);
    await like(page, 'cat-1');                                   // un-like
    assert.deepEqual(await badge(page), { text: '1', hidden: false });
    assert.deepEqual(await ids(page), ['cat-1', 'wolf-1'], 'the card stays so a slip can be undone');
    await page.click('#btn-favorites');                           // leave…
    await page.click('#btn-favorites');                           // …and come back
    await page.waitForFunction(() => document.querySelectorAll('.grid .card').length === 1);
    assert.deepEqual(await ids(page), ['wolf-1']);
  });

  test('an empty favorites section says how to fill it', async () => {
    env.reset();
    const { page } = await env.app({ unlocked: false });
    await page.click('#btn-favorites');
    await page.waitForSelector('.grid-empty');
    assert.match(await page.textContent('.grid-empty'), /No favorites yet/);
  });

  test('favorites are remembered on this device; the section is still open after a reload', async () => {
    env.reset();
    const { page } = await env.app({ unlocked: false });
    await like(page, 'banner-1');
    await page.click('#btn-favorites');
    await page.waitForFunction(() => document.querySelectorAll('.grid .card').length === 1);
    await page.reload();
    await page.waitForSelector('.grid .card');
    assert.deepEqual(await ids(page), ['banner-1']);
    assert.equal(await pressed(page), 'true');
    assert.deepEqual(await badge(page), { text: '1', hidden: false });
  });

  test('a favorite whose art was deleted does not inflate the count', async () => {
    env.reset();
    const { page } = await env.app({ unlocked: false, likes: ['cat-1', 'long-gone-id'] });
    assert.deepEqual(await badge(page), { text: '1', hidden: false });
  });

  test('the first like points at the button, once', async () => {
    env.reset();
    const { page } = await env.app({ unlocked: false });
    await like(page, 'cat-1');
    await page.waitForFunction(() => /Saved to Favorites/.test(document.querySelector('.session-toast')?.textContent || ''));
    await page.waitForTimeout(100);
    await page.evaluate(() => document.querySelector('.session-toast')?.classList.remove('show'));
    await like(page, 'wolf-1');
    await page.waitForTimeout(200);
    assert.equal(await page.evaluate(() => document.querySelector('.session-toast')?.classList.contains('show')), false, 'no second hint');
  });

  test('a like made in another open tab of the app shows up here', async () => {
    env.reset();
    const { page } = await env.app({ unlocked: false });
    await page.evaluate(() => {
      localStorage.setItem('frostline:liked-art', JSON.stringify(['cat-1']));
      window.dispatchEvent(new StorageEvent('storage', { key: 'frostline:liked-art' }));
    });
    assert.deepEqual(await badge(page), { text: '1', hidden: false });
    assert.equal(await page.getAttribute('.card[data-id="cat-1"] .like-btn', 'aria-pressed'), 'true');
  });

  test('the editor has it too, next to the editing tools', async () => {
    env.reset({ tabs: { v: 2, tags: ['love'] } });
    const { page } = await env.app({ likes: ['love-1'] });
    assert.equal(await page.isVisible('#btn-favorites'), true);
    await page.click('#btn-favorites');
    await page.waitForFunction(() => document.querySelectorAll('.grid .card').length === 1);
    assert.deepEqual(await ids(page), ['love-1']);
  });
});

siteSuite('favorites: the button never sits on anything else in the header', (env) => {
  for (const width of [320, 340, 360, 390, 412, 480, 768, 1100, 1440]) {
    test(`${width}px wide`, async () => {
      env.reset({ tabs: { v: 2, tags: ['love'] } });
      const { page } = await env.app({ width, height: 800, unlocked: false, likes: ['cat-1', 'wolf-1', 'banner-1'] });
      const r = await page.evaluate(() => {
        const box = (el) => { const b = el.getBoundingClientRect(); return { l: b.left, r: b.right, t: b.top, b: b.bottom }; };
        const hit = (a, b) => a.l < b.r - 0.5 && b.l < a.r - 0.5 && a.t < b.b - 0.5 && b.t < a.b - 0.5;
        const fav = box(document.getElementById('btn-favorites'));
        const others = {
          hamburger: box(document.getElementById('hamburger')),
          snowflake: box(document.getElementById('snowflake')),
          title: box(document.querySelector('.title-img')),
          subtitle: box(document.querySelector('.subtitle')),
          share: box(document.getElementById('share-bar')),
        };
        const overlaps = Object.entries(others).filter(([, b]) => hit(fav, b)).map(([k]) => k);
        return { overlaps, fav, vw: window.innerWidth, scrollW: document.documentElement.scrollWidth };
      });
      assert.deepEqual(r.overlaps, [], JSON.stringify(r));
      assert.ok(r.fav.r <= r.vw + 0.5 && r.fav.l >= 0, 'fully on screen');
      assert.ok(r.scrollW <= r.vw + 1, 'it does not make the page scroll sideways');
    });
  }
});
