// Browser-test harness: the real app served by the dev server, the real function
// files behind it, an in-memory Blob store, and a mock AI provider.
//
// Needs Playwright (globally installed in the cloud sandbox). The tests skip
// themselves, rather than fail, when it is not available.

import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { startDevServer } from '../ai/_helpers/dev-server.mjs';
import { __reset, __seed } from '../ai/_helpers/blobs-stand-in.mjs';
import { startMockProvider, okReply, artJson } from '../ai/_helpers/mock-provider.mjs';
import { setEnv, clearEnv, PASSWORD, KEY } from '../ai/_helpers/functions.mjs';

export const APP_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export { PASSWORD, KEY, okReply, artJson, startMockProvider };

const require = createRequire(import.meta.url);
export function playwright() {
  try { return require('playwright'); } catch { return null; }
}

export async function launchBrowser(pw) {
  try { return await pw.chromium.launch({ executablePath: '/opt/pw-browsers/chromium' }); } catch { return pw.chromium.launch(); }
}

const nbsp = (s) => s.replace(/ /g, '\u{A0}');

/* A small production-shaped library, as the real `frostline` store holds it. */
export const SEED = [
  { id: 'wolf-1', title: 'Howling wolf', tags: ['wolf', 'animal', 'night'], art: nbsp('  /\\_/\\\n ( o.o )\n  > ^ <'), width: 8, height: 3, wosVerified: false, draft: false },
  { id: 'cat-1', title: 'Sleepy cat', tags: ['cat', 'animal'], art: nbsp(' /\\_/\\\n( -.- )\n > ~ <'), width: 7, height: 3, wosVerified: false, draft: false },
  { id: 'banner-1', title: 'Alliance banner', tags: ['banner', 'alliance'], art: '╔════╗\n║ALLY║\n╚════╝', width: 6, height: 3, wosVerified: false, draft: false },
  { id: 'bear-1', title: 'Braille bear', tags: ['bear', 'animal'], art: '\u{28FF}\u{28FF}\u{28FF}\n\u{28FF}\u{2800}\u{28FF}', width: 3, height: 2, wosVerified: false, draft: false },
  { id: 'draft-1', title: 'Unfinished dragon', tags: ['dragon'], art: nbsp('~~~~'), width: 4, height: 1, wosVerified: false, draft: true },
];

/* Fresh backend for one test: empty stores, seeded gallery, configured or not. */
export async function resetBackend({ configured = true, provider = null, env = {} } = {}) {
  __reset();
  clearEnv();
  for (const p of SEED) __seed('frostline', `piece/${p.id}`, JSON.stringify(p));
  setEnv({ AI_LOG: 'off', AI_MAX_RETRIES: '0', ...env });
  if (!configured) delete process.env.AI_API_KEY;
  if (provider) process.env.AI_BASE_URL = provider.url;
}

/* One browser context + page with the editor unlocked (or not). */
export async function openApp(browser, server, { phone = true, unlocked = true, serviceWorkers = 'block', permissions = true } = {}) {
  const ctx = await browser.newContext({
    viewport: phone ? { width: 360, height: 780 } : { width: 1280, height: 860 },
    deviceScaleFactor: phone ? 2 : 1,
    isMobile: phone,
    hasTouch: phone,
    serviceWorkers,
    acceptDownloads: true,
    permissions: permissions ? ['clipboard-read', 'clipboard-write'] : [],
  });
  await ctx.addInitScript(({ pw, unlock }) => {
    try {
      localStorage.setItem('frostline:age18', '1');
      if (unlock) localStorage.setItem('frostline:remember', pw);
    } catch { /* storage unavailable */ }
  }, { pw: PASSWORD, unlock: unlocked });
  // Nothing outside the local server is needed (fonts, CDN scripts): keep tests offline and fast.
  await ctx.route((url) => url.hostname !== '127.0.0.1', (route) => route.abort());
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push(`PAGEERROR ${e.message}`));
  page.on('console', (m) => { if (m.type() === 'error' && !/Failed to load resource|net::ERR/.test(m.text())) errors.push(`CONSOLE ${m.text()}`); });
  const requests = [];
  const responses = [];
  page.on('request', (r) => requests.push({ method: r.method(), url: r.url(), headers: r.headers(), body: r.postData() }));
  page.on('response', async (r) => {
    if (!r.url().includes('/.netlify/functions/')) return;
    try { responses.push({ url: r.url(), status: r.status(), body: await r.text() }); } catch { /* navigation or abort */ }
  });
  await page.goto(`${server.url}/index.html`, { waitUntil: 'load' });
  await page.waitForSelector('.grid .card', { timeout: 20000 });
  if (unlocked) await page.waitForSelector('body.editor', { timeout: 15000 });
  await page.waitForTimeout(400);
  return { ctx, page, errors, requests, responses };
}

export async function openStudio(page) {
  await page.click('#hamburger');
  await page.waitForSelector('#drawer-ai-btn:not([hidden])', { timeout: 5000 });
  await page.click('#drawer-ai-btn');
  await page.waitForSelector('#ais-root:not([hidden])', { timeout: 10000 });
  await page.waitForSelector('#ais-status:not(:has-text("Checking"))', { timeout: 10000 });
}

/* A tiny grayscale PNG (a left-to-right gradient) for the picture converter. */
export function gradientPng(w = 48, h = 24) {
  const zlib = require('node:zlib');
  const raw = Buffer.alloc((w + 1) * h);
  for (let y = 0; y < h; y++) {
    raw[y * (w + 1)] = 0;
    for (let x = 0; x < w; x++) raw[y * (w + 1) + 1 + x] = Math.round((x / (w - 1)) * 255);
  }
  const crcTable = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
  const crc = (buf) => { let c = 0xffffffff; for (const b of buf) c = crcTable[(c ^ b) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
  const chunk = (type, data) => {
    const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
    const body = Buffer.concat([Buffer.from(type), data]);
    const sum = Buffer.alloc(4); sum.writeUInt32BE(crc(body));
    return Buffer.concat([len, body, sum]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 0;
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ihdr), chunk('IDAT', zlib.deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}

export { startDevServer };

/* describe() with one browser, one dev server and one mock provider for the file,
 * and a clean backend before every test. fn(env) registers the tests. */
import { describe, before, after, beforeEach, afterEach, test } from 'node:test';
export function uiSuite(title, fn) {
  const pw = playwright();
  if (!pw) { test(title, { skip: 'Playwright is not installed' }, () => {}); return; }
  describe(title, () => {
    const opened = [];
    const env = {
      browser: null, server: null, mock: null,
      reply: () => okReply(artJson()),
      /* open the app (unlocked, phone-sized by default) */
      async app(opts) { const a = await openApp(env.browser, env.server, opts); opened.push(a.ctx); return a; },
      async studio(opts) { const a = await env.app(opts); await openStudio(a.page); return a; },
      async reset(opts) { env.mock.requests.length = 0; env.server.hits.length = 0; await resetBackend({ provider: env.mock, ...(opts || {}) }); },
    };
    before(async () => {
      env.browser = await launchBrowser(pw);
      env.server = await startDevServer({ root: APP_ROOT });
      env.mock = await startMockProvider((rec, n) => env.reply(rec, n));
    });
    after(async () => { await env.browser.close(); await env.server.close(); await env.mock.close(); });
    beforeEach(async () => { env.reply = () => okReply(artJson()); await env.reset(); });
    afterEach(async () => { await env.server.settle(); for (const c of opened.splice(0)) await c.close().catch(() => {}); });
    fn(env);
  });
}
export { test };
