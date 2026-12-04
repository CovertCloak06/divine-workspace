// Update safety, the service worker, and "did we break the gallery?".

import assert from 'node:assert/strict';
import { uiSuite, test, okReply, artJson, PASSWORD, openStudio } from './harness.mjs';

const SW_CACHE = 'frostline-v62-wos120';

/* A context the tests configure themselves (routes, init scripts, service workers). */
async function context(env, { serviceWorkers = 'block', init, routes } = {}) {
  const ctx = await env.browser.newContext({ viewport: { width: 360, height: 780 }, isMobile: true, hasTouch: true, serviceWorkers, permissions: ['clipboard-read', 'clipboard-write'] });
  await ctx.addInitScript((pw) => {
    try { localStorage.setItem('frostline:age18', '1'); localStorage.setItem('frostline:remember', pw); } catch { /* storage unavailable */ }
  }, PASSWORD);
  if (init) await ctx.addInitScript(init);
  await ctx.route((url) => url.hostname !== '127.0.0.1', (route) => route.abort());
  if (routes) await routes(ctx);
  const page = await ctx.newPage();
  const errors = [];
  const navigations = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('framenavigated', (f) => { if (f === page.mainFrame()) navigations.push(f.url()); });
  return { ctx, page, errors, navigations };
}
const load = async (page, env) => { await page.goto(`${env.server.url}/index.html`, { waitUntil: 'load' }); await page.waitForSelector('.grid .card', { timeout: 20000 }); };

uiSuite('Update safety and the service worker', (env) => {
  test('a normal load does not trigger the auto-update self-heal (version.json, the stylesheet and app.js all agree)', async () => {
    const { ctx, page, navigations } = await context(env);
    await load(page, env);
    await page.waitForTimeout(2500);
    assert.equal(navigations.length, 1, `no reload happened: ${navigations}`);
    assert.equal(await page.evaluate(() => sessionStorage.getItem('fl:heal')), null);
    const versions = await page.evaluate(async () => ({
      css: document.querySelector('link[href*="style.css"]').href.match(/v=(wos\d+)/)[1],
      server: (await (await fetch('version.json', { cache: 'no-store' })).json()).version,
      app: [...document.scripts].find((s) => /app\.js/.test(s.src)).src.match(/v=(wos\d+)/)[1],
      host: [...document.scripts].find((s) => /ai\/host\.js/.test(s.src)).src.match(/v=(wos\d+)/)[1],
    }));
    assert.equal(new Set(Object.values(versions)).size, 1, JSON.stringify(versions));
    await ctx.close();
  });

  test('control: if the deployed version differs, the app heals itself once (so the test above would catch a mismatch)', async () => {
    const { ctx, page, navigations } = await context(env, { routes: (c) => c.route('**/version.json*', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: '{"version":"wos999"}' })) });
    await load(page, env);
    await page.waitForFunction(() => sessionStorage.getItem('fl:heal') === 'wos999');
    await page.waitForTimeout(2000);
    assert.equal(navigations.length, 2, 'exactly one reload, never a loop');
    await ctx.close();
  });

  test('the service worker caches the shell (including the bridge), removes the previous build\'s cache, and leaves the Studio to load on demand', async () => {
    const { ctx, page } = await context(env, {
      serviceWorkers: 'allow',
      init: () => {
        // an old build's cache, planted once before the first service worker runs
        if (!sessionStorage.getItem('seeded')) { sessionStorage.setItem('seeded', '1'); caches.open('frostline-v61-wos119').then((c) => c.put('/old.txt', new Response('old'))); }
      },
    });
    await load(page, env);
    await page.waitForFunction(async () => (await navigator.serviceWorker.getRegistration()) && (await caches.keys()).includes('frostline-v62-wos120'), null, { timeout: 15000 });
    await page.waitForFunction(() => navigator.serviceWorker.controller, null, { timeout: 15000 }).catch(() => {});
    await page.waitForTimeout(800);
    const state = await page.evaluate(async (name) => {
      const keys = await caches.keys();
      const urls = (await (await caches.open(name)).keys()).map((r) => new URL(r.url).pathname);
      return { keys, urls };
    }, SW_CACHE);
    assert.deepEqual(state.keys, [SW_CACHE], 'the old build\'s cache is gone');
    assert.ok(state.urls.includes('/ai/host.js'), 'the bridge is pre-cached');
    assert.ok(state.urls.includes('/index.html') && state.urls.includes('/app.js'));
    assert.ok(!state.urls.includes('/ai/studio.js'), 'the Studio is not pre-cached');
    await ctx.close();
  });

  test('once opened, the Studio is cached by the service worker too, and still refreshes from the network first', async () => {
    const { ctx, page } = await context(env, { serviceWorkers: 'allow' });
    await load(page, env);
    await page.waitForFunction(async () => (await caches.keys()).includes('frostline-v62-wos120'), null, { timeout: 15000 });
    await page.waitForTimeout(1200);
    await page.waitForSelector('body.editor');
    await openStudio(page);
    await page.waitForTimeout(800);
    const cached = await page.evaluate(async (name) => (await (await caches.open(name)).keys()).map((r) => new URL(r.url).pathname), SW_CACHE);
    for (const f of ['/ai/studio.js', '/ai/studio.css', '/ai/create-view.js']) assert.ok(cached.includes(f), `${f} was cached on first use`);
    // network first: a changed file is picked up, the cache is only the offline fallback
    const before = env.server.hits.filter((h) => h.endsWith('/ai/studio.js')).length;
    await page.evaluate(() => import('/ai/studio.js?again=1'));
    assert.ok(env.server.hits.filter((h) => h.includes('/ai/studio.js')).length > before, 'it went to the network');
    await ctx.close();
  });
});

uiSuite('The existing gallery is unchanged by the Studio', (env) => {
  test('browse, like, search, open, copy and flag all still work for a visitor and for an editor with the Studio loaded', async () => {
    for (const unlocked of [false, true]) {
      const { page, errors } = await env.app({ unlocked });
      if (unlocked) { await openStudio(page); await page.keyboard.press('Escape'); await page.waitForSelector('#ais-root', { state: 'hidden' }); }
      const cards = await page.$$eval('.grid .card', (c) => c.length);
      assert.ok(cards >= 5, `${cards} cards`);
      const first = page.locator('.grid .card').first();
      const like = first.locator('.like-btn');
      const before = await like.getAttribute('aria-pressed');
      await like.click();
      assert.notEqual(await like.getAttribute('aria-pressed'), before, 'the thumbs-up toggles');
      await like.click();
      assert.equal(await first.locator('.flag-corner').count(), 1);
      assert.match((await first.locator('.flag-corner').textContent()).trim(), /\S/, 'the flag has its visible label');
      await page.fill('#search', 'zzzz-no-such-art');
      await page.waitForFunction(() => /No art matches/.test(document.querySelector('.grid-empty')?.textContent || ''));
      await page.fill('#search', '');
      await page.waitForSelector('.grid .card');
      await first.locator('.copy-btn').click();
      await page.waitForFunction(async () => (await navigator.clipboard.readText()).length > 0, null, { timeout: 4000 });
      const clip = await page.evaluate(() => navigator.clipboard.readText());
      assert.ok(!clip.includes(' '), 'copied text never contains regular spaces, only NBSP');
      await first.locator('.art-freeze, .preview').first().click();
      await page.waitForFunction(() => document.getElementById('lightbox').classList.contains('open'));
      await page.click('#lb-close');
      await page.waitForFunction(() => !document.getElementById('lightbox').classList.contains('open'));
      assert.deepEqual(errors, [], `no page errors (unlocked=${unlocked})`);
    }
  });

  test('the Studio adds no globals the app could trip over, and touches nothing of the page until opened', async () => {
    const { page } = await env.app();
    const before = await page.evaluate(() => ({ keys: Object.keys(window).filter((k) => /ais|studio|FrostlineHost/i.test(k)), bodyClass: document.body.className, ids: [...document.querySelectorAll('[id^="ais-"]')].length }));
    assert.deepEqual(before.keys, ['FrostlineHost'], 'one global: the bridge');
    assert.ok(!/ais-open/.test(before.bodyClass));
    assert.equal(before.ids, 0, 'no Studio elements exist until it is opened');
    assert.equal(await page.evaluate(() => Object.isFrozen(window.FrostlineHost)), true, 'and it is frozen');
    assert.ok(!(await page.evaluate(() => JSON.stringify(Object.keys(window.FrostlineHost)))).includes('password'), 'the bridge exposes no password');
  });
});
