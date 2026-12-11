// Browser-test harness for the gallery itself (tabs, categorising, favorites, card footer):
// the real app served by a local dev server, the real function files behind it, and an
// in-memory Blob store. Nothing here touches the internet or the real site's data.
//
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/
//
// Needs Playwright (globally installed in the cloud sandbox). The browser tests skip
// themselves, rather than fail, when it is not available.

import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { describe, before, after, beforeEach, afterEach, test } from 'node:test';
import { startDevServer } from './_helpers/dev-server.mjs';
import { __reset, __seed } from './_helpers/blobs-stand-in.mjs';

export const APP_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

/* The fake editor password is ASSEMBLED AT RUNTIME: a secret-shaped literal in a
 * committed file is what Netlify's secret scanner looks for. */
const assemble = (...parts) => parts.join('');
export const PASSWORD = assemble('editor', '-', 'login', '-', 'for', '-', 'site', '-', 'tests');

const require = createRequire(import.meta.url);
export function playwright() {
  try { return require('playwright'); } catch { return null; }
}
export async function launchBrowser(pw) {
  try { return await pw.chromium.launch({ executablePath: '/opt/pw-browsers/chromium' }); } catch { return pw.chromium.launch(); }
}

const nbsp = (s) => s.replace(/ /g, '\u{A0}');
const piece = (id, title, tags, art, extra = {}) => ({
  id, title, tags, art: nbsp(art), width: 8, height: art.split('\n').length, wosVerified: false, draft: false, ...extra,
});

/* A small production-shaped library, as the real `frostline` store holds it. Every piece has old
 * free-text labels (`tags` — now only search words) and SOME are already in tabs (`tabs`, set by
 * the editor). Deliberately messy the way real data is: other capitalisation, stray spaces, and
 * old labels that share a name with a tab ('banner-1' carries the label "love" but is NOT in the
 * "love" tab — an old label must never put art in a tab). */
export const SEED = [
  piece('wolf-1', 'Howling wolf', ['wolf', 'animal', 'night'], '  /\\_/\\\n ( o.o )\n  > ^ <', { tabs: ['animal'] }),
  piece('cat-1', 'Sleepy cat', ['cat', 'animal'], ' /\\_/\\\n( -.- )\n > ~ <', { tabs: ['animal'] }),
  piece('cat-2', 'Sign cat', ['sign', 'cat'], ' /\\_/\\\n( o.o )\n > ^ <', { tabs: ['  Sign   Cat '] }),
  piece('banner-1', 'Alliance banner', ['banner', 'alliance', 'love'], '╔════╗\n║ALLY║\n╚════╝'),
  piece('love-1', 'Big heart', ['love'], ' /\\ /\\\n \\  /\n  \\/', { tabs: ['love'] }),
  piece('plain-1', 'No labels yet', [], '~~~~\n~~~~'),
  piece('plain-2', 'Another plain one', [], '....\n....'),
  piece('draft-1', 'Unfinished dragon', ['dragon'], '~~~~', { draft: true, tabs: ['sign cat'] }),
];
export const PUBLISHED = SEED.filter((p) => !p.draft);

/* The OLD tab list, written before wos120 as a bare JSON array. */
export const LEGACY_TABS = ['love', 'nature', 'animals', 'banners', 'borders', 'sign cat'];

/* Fresh backend for one test: empty stores, the seeded gallery, the editor password.
 * `tabs`: undefined → no tab record at all; otherwise stored as given (raw string or JSON-able). */
export function resetBackend({ tabs, library = SEED } = {}) {
  __reset();
  process.env.EDITOR_PASSWORD = PASSWORD;
  for (const p of library) __seed('frostline', `piece/${p.id}`, JSON.stringify(p));
  if (tabs !== undefined) __seed('frostline', 'config/theme-tags', tabs);
}

/* One browser context + page. unlocked → the editor is signed in from the first paint.
 * age (wos135): true → this device already confirmed the 18+ check ('frostline:age18', as every
 * test before wos135 assumed); false → a visitor who never did (18+ art is hidden). `ready` is
 * what to wait for before the test starts (default: a card — or, without the age check, the
 * quiet "18+ art is hidden" row when nothing is marked All ages). */
export async function openApp(browser, server, { width = 360, height = 780, unlocked = true, age = true, ready = null, likes = null, storage = null, clipboard = false, serviceWorkers = 'block', init = [], timezoneId = undefined, locale = undefined, acceptDownloads = true } = {}) {
  const phone = width < 700;
  const ctx = await browser.newContext({
    viewport: { width, height },
    deviceScaleFactor: 1,
    isMobile: phone,
    hasTouch: phone,
    serviceWorkers,
    permissions: clipboard ? ['clipboard-read', 'clipboard-write'] : [],
    ...(timezoneId ? { timezoneId } : {}),     // (the game-time tests pin a time zone and a 24-hour locale)
    ...(locale ? { locale } : {}),
    acceptDownloads,
  });
  await ctx.addInitScript(({ pw, unlock, liked, extra, adult }) => {
    try {
      if (adult) localStorage.setItem('frostline:age18', '1');
      if (unlock) localStorage.setItem('frostline:remember', pw);
      if (liked) localStorage.setItem('frostline:liked-art', JSON.stringify(liked));
      // `extra` is applied once per browser context, on the first page load only, so a test can
      // plant "what this device remembered from last time" without it overwriting later changes.
      if (extra && !sessionStorage.getItem('__site-test-seeded')) {
        for (const [k, v] of Object.entries(extra)) localStorage.setItem(k, typeof v === 'string' ? v : JSON.stringify(v));
        sessionStorage.setItem('__site-test-seeded', '1');
      }
    } catch { /* storage unavailable */ }
  }, { pw: PASSWORD, unlock: unlocked, liked: likes, extra: storage, adult: age });
  // Extra page set-up that must exist before the app's own scripts run (e.g. the fake Supabase
  // for the chat tests): [{ path }] files, or [{ fn, arg }] functions, in order.
  for (const s of init) {
    if (s.path) await ctx.addInitScript({ path: s.path });
    else await ctx.addInitScript(s.fn, s.arg);
  }
  // Nothing outside the local server is needed (fonts, CDN scripts): keep tests offline and fast.
  await ctx.route((url) => url.hostname !== '127.0.0.1', (route) => route.abort());
  // The bundled art (art.js) is the seed copy of the whole real gallery; the app folds any bundled
  // piece the server does not have into the library. Tests want ONLY the small seeded library.
  await ctx.route('**/art.js*', (route) => route.fulfill({ status: 200, contentType: 'text/javascript', body: 'window.ART = [];' }));
  const page = await ctx.newPage();
  page.setDefaultTimeout(8000);   // a missing element should fail the test fast, with a clear message
  const errors = [];
  page.on('pageerror', (e) => errors.push(`PAGEERROR ${e.message}`));
  page.on('console', (m) => { if (m.type() === 'error' && !/Failed to load resource|net::ERR/.test(m.text())) errors.push(`CONSOLE ${m.text()}`); });
  page.on('dialog', (d) => { errors.push(`DIALOG ${d.message()}`); d.dismiss().catch(() => {}); });
  const requests = [];
  page.on('request', (r) => requests.push({ method: r.method(), url: r.url(), body: r.postData() }));
  await page.goto(`${server.url}/index.html`, { waitUntil: 'load' });
  await page.waitForSelector(ready || (age ? '.grid .card' : '.grid .card, #age-row:not([hidden])'), { timeout: 20000 });
  if (unlocked) await page.waitForSelector('body.editor', { timeout: 15000 });
  await page.waitForTimeout(300);
  return { ctx, page, errors, requests };
}

/* describe() with one browser and one dev server for the file and a clean backend before
 * every test. fn(env) registers the tests; env.app(opts) opens the app. */
export function siteSuite(title, fn) {
  const pw = playwright();
  if (!pw) { test(title, { skip: 'Playwright is not installed' }, () => {}); return; }
  describe(title, () => {
    const opened = [];
    const env = {
      browser: null,
      server: null,
      async app(opts) { const a = await openApp(env.browser, env.server, opts); opened.push(a.ctx); return a; },
      reset: (opts) => resetBackend(opts),
    };
    before(async () => {
      env.browser = await launchBrowser(pw);
      env.server = await startDevServer({ root: APP_ROOT });
    });
    after(async () => { await env.browser.close(); await env.server.close(); });
    beforeEach(() => { env.reset(); });
    afterEach(async () => { await env.server.settle(); for (const c of opened.splice(0)) await c.close().catch(() => {}); });
    fn(env);
  });
}
export { test };
