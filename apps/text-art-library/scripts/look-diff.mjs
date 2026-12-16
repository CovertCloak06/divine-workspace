// Screenshot diff of the DEFAULT look: the same screens shot from an older commit and from the
// working tree, compared pixel by pixel. Used for the wos135 colour clean-up (every colour moved
// onto the --fl-* settings), whose rule was "the default look stays visually identical".
//
//   cd apps/text-art-library
//   node --import ./tests/gallery/_helpers/register.mjs scripts/look-diff.mjs [--before <commit>] [--out <dir>]
//
// --before  the commit to compare against (default: HEAD — i.e. "what did my edits change?")
// --out     where the shots and diff images go (default: a new folder under the system temp folder)
//
// Screens: gallery, ☰ open, picture view, chat sign-in, a chat with messages and cards (fake Supabase,
// no network), Game time, Speedup calculator — each at 360px and 1280px. Time, time zone and
// Math.random are fixed so both sides draw the same thing; animations are stopped for the shot.
// Prints one line per screen (changed pixels, the largest change in one colour channel) and exits 1
// if any screen differs by more than --max-share (default 0.001 = 0.1% of its pixels).
// Test-only, offline: nothing here touches the internet.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { startDevServer } from '../tests/gallery/_helpers/dev-server.mjs';
import { playwright, launchBrowser, resetBackend, APP_ROOT } from '../tests/gallery/harness.mjs';

const args = process.argv.slice(2);
const opt = (name, dflt) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : dflt; };
const BEFORE = opt('before', 'HEAD');
const OUT = opt('out', fs.mkdtempSync(path.join(os.tmpdir(), 'look-diff-')));
const MAX_SHARE = Number(opt('max-share', '0.001'));
const ONLY = opt('only', '');
const FAKE = path.join(APP_ROOT, 'tests/gallery/_helpers/fake-supabase.js');
const STORE = 'sb-rqfmlniwobkvlenrqfjr-auth-token';
const NOW = new Date('2026-12-10T14:05:00Z');
const ID = {
  alice: '00000000-0000-4000-8000-00000000000a',
  bob: '00000000-0000-4000-8000-00000000000b',
  carol: '00000000-0000-4000-8000-00000000000c',
  dave: '00000000-0000-4000-8000-00000000000d',
};
const USERS = [
  { id: ID.alice, username: 'alice', password: 'alicepass1', display_name: 'Alice', is_admin: true },
  { id: ID.bob, username: 'bob', password: 'bobpass12', display_name: 'Bob W' },
  { id: ID.carol, username: 'carol', password: 'carolpass1', display_name: null },
  { id: ID.dave, username: 'dave', password: 'davepass12', display_name: 'Dave' },
];

/** The older commit's app folder, unpacked into a temp folder. */
function unpack(rev) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'look-before-'));
  const top = execFileSync('git', ['rev-parse', '--show-toplevel'], { cwd: APP_ROOT }).toString().trim();
  const rel = path.relative(top, APP_ROOT);
  const tar = execFileSync('git', ['archive', '--format=tar', rev, rel], { cwd: top, maxBuffer: 1 << 30 });
  execFileSync('tar', ['-x', '-C', dir], { input: tar, maxBuffer: 1 << 30 });
  return path.join(dir, rel);
}

/** A deterministic Math.random (the gallery shuffles with it), the same on both sides. */
function seededRandom() {
  let a = 0x9e3779b9;
  Math.random = () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export async function open(browser, server, { width, chat = null, look = null }) {
  resetBackend();
  const phone = width < 700;
  const ctx = await browser.newContext({
    viewport: { width, height: phone ? 780 : 900 }, deviceScaleFactor: 1, isMobile: phone, hasTouch: phone,
    serviceWorkers: 'block', timezoneId: 'UTC', locale: 'en-GB',
  });
  await ctx.addInitScript(seededRandom);
  await ctx.addInitScript(({ signedIn, store, uid, look }) => {
    try {
      localStorage.setItem('frostline:age18', '1');
      if (look && !sessionStorage.getItem('__look-seeded')) { localStorage.setItem('frostline:look:v1', JSON.stringify(look)); sessionStorage.setItem('__look-seeded', '1'); }
      if (signedIn) localStorage.setItem(store, JSON.stringify({ access_token: 'tok-seed', refresh_token: 'ref-seed', user: { id: uid, email: 'alice@frostline.invalid' } }));
    } catch { /* storage blocked */ }
  }, { signedIn: chat === 'member', store: STORE, uid: ID.alice, look });
  if (chat) {
    await ctx.addInitScript((x) => { window.__FAKE_CHAT_SEED__ = x; }, { users: USERS, invites: ['JOINME23'], friends: [['alice', 'bob'], ['alice', 'carol'], ['alice', 'dave']] });
    await ctx.addInitScript({ path: FAKE });
  }
  await ctx.route((url) => url.hostname !== '127.0.0.1', (route) => route.abort());
  await ctx.route('**/art.js*', (route) => route.fulfill({ status: 200, contentType: 'text/javascript', body: 'window.ART = [];' }));
  const page = await ctx.newPage();
  page.setDefaultTimeout(15000);
  await page.clock.setFixedTime(NOW);
  await page.goto(`${server.url}/index.html`, { waitUntil: 'load' });
  await page.waitForSelector('.grid .card', { timeout: 20000 });
  if (chat === 'member') await page.waitForFunction(() => document.documentElement.dataset.chat === 'member', null, { timeout: 15000 });
  await settle(page);
  return { ctx, page };
}
/** Fonts in, art re-fitted to them, nothing still moving. */
export async function settle(page) {
  await page.evaluate(() => document.fonts.ready);
  await page.waitForFunction(() => [...document.images].every((i) => i.complete), null, { timeout: 5000 }).catch(() => {});
  await page.waitForTimeout(500);
  await page.evaluate(() => document.fonts.ready);
  // the art previews are re-fitted when the fonts land; do it once more now so both sides agree
  await page.evaluate(() => { try { window.refitAllArt(); } catch { /* no art on this screen */ } });
  await page.waitForTimeout(200);
}
const menu = async (page) => { await page.click('#hamburger'); await page.waitForSelector('#themes-drawer.open'); await page.waitForTimeout(400); };

/** name → [chat mode, steps]. */
export const SCENES = {
  gallery: [null, async () => {}],
  menu: [null, menu],
  // wos135 added one row (☰ › My look), which moves Send Feedback down: the same menu with that
  // row hidden shows every other row's colours are untouched
  'menu-without-new-row': [null, async (page) => { await page.addStyleTag({ content: '.drawer-group-plain { display: none !important; }' }); await menu(page); }],
  picture: [null, async (page) => { await page.click('.card[data-id="cat-1"] .card-title'); await page.waitForSelector('#lightbox.open'); await page.waitForTimeout(400); }],
  'chat-signin': ['visitor', async (page) => { await menu(page); await page.click('#btn-chat'); await page.waitForSelector('#chat-overlay.open .chat-auth'); await page.waitForTimeout(500); }],
  'chat-convo': ['member', async (page) => {
    await page.evaluate(() => {
      const f = window.__fakeChat;
      const g = f.makeAlliance('alice');
      f.as('alice').rpc('add_group_members', { p_conversation: g, p_members: [f.idOf('bob'), f.idOf('carol'), f.idOf('dave')] });
      f.as('alice').rpc('set_group_role', { p_conversation: g, p_user: f.idOf('carol'), p_role: 'leader' });
      f.as('bob').rpc('send_message', { p_conversation: g, p_body: 'Bear trap at 19:00 tonight?' });
      f.as('alice').rpc('send_message', { p_conversation: g, p_body: 'Yes — rally leads please be online 5 min early.' });
      f.as('carol').rpc('create_poll', {
        p_conversation: g, p_mode: 'time', p_question: 'Which time for Bear?', p_options: [{ utc_min: 720 }, { utc_min: 1140 }, { utc_min: 1260 }],
        p_multi: true, p_winners: 1, p_closes_at: new Date(Date.now() + 2 * 86400000).toISOString(),
      });
      f.as('carol').rpc('share_gift_code', { p_conversation: g, p_code: 'FROST2026' });
      f.as('dave').rpc('send_message', { p_conversation: g, p_body: 'thanks!' });
    });
    await menu(page);
    await page.click('#btn-chat');
    await page.waitForSelector('.chat-panel[data-screen=home]');
    await page.click('.chat-row:has-text("[iCe] Wolves")');
    await page.waitForSelector('.chat-panel[data-screen=conversation]');
    await page.waitForSelector('.pl-card');
    await page.waitForSelector('.gf-card');
    await page.waitForTimeout(800);
  }],
  'tool-time': [null, async (page) => { await menu(page); await page.click('#drawer-time-btn'); await page.waitForSelector('#tool-overlay.open .wt-clock'); await page.waitForTimeout(500); }],
  'tool-calc': [null, async (page) => {
    await menu(page); await page.click('#drawer-calc-btn'); await page.waitForSelector('#tool-overlay.open .sc-tabs');
    const box = (l) => `#tool-overlay .sc-panel:not([hidden]) [aria-label="${l}"]`;
    await page.fill(box('Time for one batch: hours'), '1');
    await page.fill(box('Time for one batch: minutes'), '40');
    await page.fill(box('Troops in one batch'), '400');
    await page.fill(box('Troops you want'), '2,000');
    await page.click(box('One more: Training 1h speedups'));
    await page.waitForTimeout(500);
  }],
};

/** Compares two PNGs in the browser (canvas): changed pixels, the largest channel change, a diff image. */
async function compare(page, a, b) {
  return page.evaluate(async ({ a, b }) => {
    const load = (src) => new Promise((ok, no) => { const i = new Image(); i.onload = () => ok(i); i.onerror = no; i.src = `data:image/png;base64,${src}`; });
    const [ia, ib] = await Promise.all([load(a), load(b)]);
    const w = Math.max(ia.width, ib.width); const h = Math.max(ia.height, ib.height);
    const px = (img) => { const c = new OffscreenCanvas(w, h); const x = c.getContext('2d'); x.drawImage(img, 0, 0); return x.getImageData(0, 0, w, h).data; };
    const da = px(ia); const db = px(ib);
    const out = new OffscreenCanvas(w, h); const ox = out.getContext('2d'); const od = ox.createImageData(w, h);
    let changed = 0; let max = 0; let over8 = 0;
    for (let i = 0; i < da.length; i += 4) {
      const d = Math.max(Math.abs(da[i] - db[i]), Math.abs(da[i + 1] - db[i + 1]), Math.abs(da[i + 2] - db[i + 2]), Math.abs(da[i + 3] - db[i + 3]));
      if (d) { changed += 1; if (d > 8) over8 += 1; }
      if (d > max) max = d;
      const g = (da[i] + da[i + 1] + da[i + 2]) / 12;
      od.data[i] = d ? 255 : g; od.data[i + 1] = d ? Math.max(0, 200 - d * 4) : g; od.data[i + 2] = d ? 0 : g; od.data[i + 3] = 255;
    }
    ox.putImageData(od, 0, 0);
    const blob = await out.convertToBlob({ type: 'image/png' });
    const buf = new Uint8Array(await blob.arrayBuffer());
    let s = ''; for (let i = 0; i < buf.length; i += 0x8000) s += String.fromCharCode.apply(null, buf.subarray(i, i + 0x8000));
    return { w, h, sameSize: ia.width === ib.width && ia.height === ib.height, changed, over8, max, share: changed / (w * h), diff: btoa(s) };
  }, { a: a.toString('base64'), b: b.toString('base64') });
}

async function main() {
  const pw = playwright();
  if (!pw) { console.log('Playwright is not installed — nothing to compare.'); return; }
  const beforeRoot = unpack(BEFORE);
  const browser = await launchBrowser(pw);
  const before = await startDevServer({ root: beforeRoot });
  const after = await startDevServer({ root: APP_ROOT });
  const scratch = await (await browser.newContext()).newPage();
  fs.mkdirSync(OUT, { recursive: true });
  console.log(`before: ${BEFORE} (${beforeRoot})\nafter:  working tree\nshots:  ${OUT}\n`);
  let worst = 0;
  for (const width of [360, 1280]) {
    for (const [name, [chat, steps]] of Object.entries(SCENES)) {
      if (ONLY && !name.includes(ONLY)) continue;
      const shots = [];
      for (const [side, server] of [['before', before], ['after', after]]) {
        const { ctx, page } = await open(browser, server, { width, chat });
        await steps(page);
        await settle(page);
        // the chat's clock times come from the real clock (the fake backend's), so they are masked
        const mask = name === 'chat-convo' ? [page.locator('.cm-meta, .cm-day, .pl-foot, .pl-meta')] : [];
        shots.push(await page.screenshot({ animations: 'disabled', caret: 'hide', fullPage: false, mask, maskColor: '#ff00ff' }));
        fs.writeFileSync(path.join(OUT, `${name}-${width}-${side}.png`), shots.at(-1));
        await ctx.close();
      }
      const r = await compare(scratch, shots[0], shots[1]);
      if (r.changed) fs.writeFileSync(path.join(OUT, `${name}-${width}-diff.png`), Buffer.from(r.diff, 'base64'));
      worst = Math.max(worst, r.share);
      console.log(`${`${name} @${width}`.padEnd(22)} ${r.changed ? `${r.changed} px changed (${(r.share * 100).toFixed(3)}%), ${r.over8} by more than 8/255, largest change ${r.max}/255` : 'identical'}${r.sameSize ? '' : ' — SIZE DIFFERS'}`);
    }
  }
  await browser.close(); await before.close(); await after.close();
  fs.rmSync(path.dirname(path.dirname(beforeRoot)), { recursive: true, force: true });
  if (worst > MAX_SHARE) { console.log(`\nA screen differs by more than ${(MAX_SHARE * 100).toFixed(2)}% of its pixels.`); process.exitCode = 1; }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) main().catch((e) => { console.error(e); process.exit(1); });
