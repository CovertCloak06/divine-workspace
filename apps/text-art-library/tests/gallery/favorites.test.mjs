// Favorites is its OWN BUTTON at the bottom of the search panel — with its thumbs-up and its name, not a tab —
// and it opens the favorites section.
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/*.test.mjs

import assert from 'node:assert/strict';
import { siteSuite, test, PUBLISHED } from './harness.mjs';

const ids = (page) => page.$$eval('.grid .card', (cs) => cs.map((c) => c.dataset.id).sort());
const like = (page, id) => page.click(`.card[data-id="${id}"] .like-btn`);
const badge = (page) => page.$eval('#btn-favorites .favs-count', (b) => ({ text: b.textContent, hidden: b.hidden || getComputedStyle(b).display === 'none' }));
const pressed = (page) => page.getAttribute('#btn-favorites', 'aria-pressed');

siteSuite('favorites: a button of its own', (env) => {
  test('there is a Favorites button — thumbs-up + the word "Favorites" — in the search panel, and NO Favorites tab', async () => {
    env.reset({ tabs: { v: 2, tags: ['love', 'sign cat'] } });
    const { page, errors } = await env.app({ unlocked: false });
    assert.equal(await page.locator('#btn-favorites').count(), 1);
    assert.equal(await page.locator('#theme-tabs .favs-tab').count(), 0);
    assert.equal(await page.locator('#theme-tabs [data-tag="__favs"]').count(), 0);
    assert.equal(await page.locator('#tag-strip [data-tag="__favs"]').count(), 0);
    const where = await page.$eval('#btn-favorites', (b) => ({
      inPanel: Boolean(b.closest('.controls-inner')),
      inHeader: Boolean(b.closest('.header')),
      inTabs: Boolean(b.closest('#theme-tabs')),
      label: b.querySelector('.favs-cap').textContent.trim(),
      icon: Boolean(b.querySelector('svg.ico')),
    }));
    assert.deepEqual(where, { inPanel: true, inHeader: false, inTabs: false, label: 'Favorites', icon: true });
    assert.equal(await page.isVisible('#btn-favorites'), true);
    assert.deepEqual(errors, []);
  });

  test('the thumbs-up on each card is labelled "favorite" (never "like"), saved or not', async () => {
    env.reset();
    const { page } = await env.app({ unlocked: false });
    const caption = () => page.$eval('.card[data-id="cat-1"] .like-btn .act-label', (e) => e.textContent.trim());
    assert.equal(await caption(), 'favorite');
    assert.equal(await page.getAttribute('.card[data-id="cat-1"] .like-btn', 'aria-label'), 'Add to favorites');
    await page.click('.card[data-id="cat-1"] .like-btn');
    assert.equal(await caption(), 'favorite');
    assert.equal(await page.getAttribute('.card[data-id="cat-1"] .like-btn', 'aria-pressed'), 'true');
    assert.equal(await page.getAttribute('.card[data-id="cat-1"] .like-btn', 'aria-label'), 'Remove from favorites');
    const anyLike = await page.$$eval('.card .act-label', (ls) => ls.some((l) => /\blik(e|ed)\b/i.test(l.textContent)));
    assert.equal(anyLike, false, 'no card says "like"');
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

siteSuite('the search panel: Favorites at the bottom, a long search bar, nothing on top of anything', (env) => {
  for (const width of [320, 340, 360, 390, 412, 480, 600, 641, 768, 1100, 1440]) {
    for (const editor of [false, true]) {
      test(`${width}px wide (${editor ? 'editor' : 'visitor'})`, async () => {
        env.reset({ tabs: { v: 2, tags: ['love', 'cats', 'funny'] } });
        const { page } = await env.app({ width, height: 800, unlocked: editor, likes: ['cat-1', 'wolf-1', 'banner-1'] });
        const r = await page.evaluate(() => {
          const box = (el) => { const b = el.getBoundingClientRect(); return { l: b.left, r: b.right, t: b.top, b: b.bottom, w: b.width, h: b.height }; };
          const hit = (a, b) => a.l < b.r - 0.5 && b.l < a.r - 0.5 && a.t < b.b - 0.5 && b.t < a.b - 0.5;
          const vis = (el) => el && getComputedStyle(el).display !== 'none' && el.getBoundingClientRect().width > 0;
          const panel = box(document.querySelector('.controls-inner'));
          const fav = box(document.getElementById('btn-favorites'));
          const submitEl = [document.getElementById('btn-submit-art'), document.getElementById('btn-add')].find(vis);
          const others = {
            search: box(document.querySelector('.search-input')),
            tabs: box(document.querySelector('#theme-tabs')),
            submit: box(submitEl),
          };
          return {
            panel, fav, ...others,
            overlaps: Object.entries(others).filter(([, b]) => hit(fav, b)).map(([k]) => k),
            submitOverSearch: hit(others.submit, others.search),
            vw: window.innerWidth, scrollW: document.documentElement.scrollWidth,
          };
        });
        assert.deepEqual(r.overlaps, [], 'Favorites sits on nothing');
        assert.equal(r.submitOverSearch, false);
        assert.ok(r.fav.l >= r.panel.l - 0.5 && r.fav.r <= r.panel.r + 0.5 && r.fav.b <= r.panel.b + 0.5, 'inside the panel');
        assert.ok(r.fav.t >= r.search.b - 0.5, 'below the search bar — at the bottom of the panel');
        assert.ok(r.scrollW <= r.vw + 1, 'no sideways scrolling');
        if (width <= 640) {
          assert.ok(r.search.w >= r.panel.w * 0.9, `phones: the search bar takes (nearly) the whole width (${Math.round(r.search.w)} of ${Math.round(r.panel.w)})`);
          assert.ok(Math.abs((r.fav.t + r.fav.b) / 2 - (r.submit.t + r.submit.b) / 2) < 4, 'phones: Favorites and Submit Art share the bottom row');
          assert.ok(r.fav.r <= r.submit.l + 0.5, 'phones: Favorites on the left, Submit Art on the right');
        }
      });
    }
  }

  test('the tabs are smaller on phones than on a desktop', async () => {
    env.reset({ tabs: { v: 2, tags: ['love'] } });
    const size = async (width) => {
      const { page, ctx } = await env.app({ width, height: 800, unlocked: false });
      const v = await page.$eval('#theme-tabs .theme-tab', (t) => ({ font: parseFloat(getComputedStyle(t).fontSize), h: t.getBoundingClientRect().height }));
      await ctx.close();
      return v;
    };
    const phone = await size(360);
    const desk = await size(1100);
    assert.ok(phone.font < desk.font, `font ${phone.font}px on a phone vs ${desk.font}px on a desktop`);
    assert.ok(phone.h < desk.h, `height ${phone.h} vs ${desk.h}`);
  });
});
