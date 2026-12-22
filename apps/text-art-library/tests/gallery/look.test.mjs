// ☰ › My look (wos135): this device's own look — ready-made looks, accent and background
// pickers with automatic readable text, text size, Reset — drawn before the first paint by the
// <head> script in index.html (window.FrostlineLook) and stored as frostline:look:v1.
// Real app + fake Supabase (tests/gallery/_helpers/fake-supabase.js); nothing here touches the internet.
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/look.test.mjs

import assert from 'node:assert/strict';
import path from 'node:path';
import { siteSuite, test, APP_ROOT, SEED } from './harness.mjs';

const KEY = 'frostline:look:v1';
const FAKE = path.join(APP_ROOT, 'tests/gallery/_helpers/fake-supabase.js');
const AUDIT = path.join(APP_ROOT, 'tests/gallery/_helpers/contrast-audit.js');
const STORE = 'sb-rqfmlniwobkvlenrqfjr-auth-token';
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
const PRESETS = ['frostline', 'frostfire', 'aurora', 'monochrome', 'midnight', 'light', 'contrast'];
const NUDGED = 'Adjusted slightly so text stays readable';
/* a member-submitted piece (its id carries its time) — it puts the 🆕 New row on screen */
const NEW_PIECE = { id: `user-${Date.now().toString(36)}-ab12`, title: 'Fresh fox', tags: [], tabs: ['animal'], art: '\u{A0}/\\_/\\\n(\u{A0}^.^\u{A0})', width: 7, height: 2, wosVerified: false, draft: false };

const look = (preset = 'frostline', extra = {}) => ({ v: 1, preset, accent: null, bg: null, text: 'normal', ...extra });
const rgb = (hex) => `rgb(${parseInt(hex.slice(1, 3), 16)}, ${parseInt(hex.slice(3, 5), 16)}, ${parseInt(hex.slice(5, 7), 16)})`;
/** The app with the fake Supabase. `saved`: this device's stored look; signedIn: alice's chat login. */
function lookApp(env, { saved, signedIn = false, init = [], ...opts } = {}) {
  const storage = {};
  if (saved !== undefined) storage[KEY] = saved;
  if (signedIn) storage[STORE] = { access_token: 'tok-seed', refresh_token: 'ref-seed', user: { id: ID.alice, email: 'alice@frostline.invalid' } };
  return env.app({
    unlocked: false, width: 390, height: 844, ...opts, storage,
    init: [...init, { fn: (x) => { window.__FAKE_CHAT_SEED__ = x; }, arg: { users: USERS, invites: ['JOINME23'], friends: [['alice', 'bob'], ['alice', 'carol'], ['alice', 'dave']] } }, { path: FAKE }, { path: AUDIT }],
  });
}
const css = (page, sel, prop) => page.$eval(sel, (e, p) => getComputedStyle(e).getPropertyValue(p), prop);
const rootVar = (page, name) => page.evaluate((n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim(), name);
const varsOf = (page, l) => page.evaluate((x) => window.FrostlineLook.compute(x).vars, l);
const stored = (page) => page.evaluate((k) => localStorage.getItem(k), KEY);
const rootState = (page) => page.evaluate(() => ({
  look: document.documentElement.getAttribute('data-look'),
  mode: document.documentElement.getAttribute('data-look-mode'),
  size: [...document.documentElement.classList].filter((c) => c.startsWith('look-text-')),
  style: document.getElementById('frostline-look')?.textContent ?? null,
}));
const audit = (page, root, min) => page.evaluate(({ r, m }) => window.__contrastAudit(document.querySelector(r), { min: m }), { r: root, m: min });
async function openMenu(page) {
  await page.click('#hamburger');
  await page.waitForSelector('#themes-drawer.open');
  await page.waitForTimeout(300);
}
async function openLook(page) {
  await openMenu(page);
  await page.click('#drawer-look-btn');
  await page.waitForSelector('#tool-overlay.open .lk-looks');
  await page.waitForSelector('#themes-drawer', { state: 'hidden' });
}
async function closeTool(page) {
  await page.click('#tool-overlay .tool-close');
  await page.waitForSelector('#tool-overlay', { state: 'hidden' });
}
const radio = (page, group, value) => page.locator(`#tool-overlay [role=radiogroup][aria-labelledby="${group}"] [role=radio][data-value="${value}"]`);
const checked = (page, group) => page.$eval(`#tool-overlay [role=radiogroup][aria-labelledby="${group}"] [aria-checked="true"]`, (b) => b.dataset.value);
const note = (page) => page.$eval('#tool-overlay .lk-note', (n) => (n.hidden ? null : n.textContent));
const noSideways = (page) => page.evaluate(() => {
  const bad = [document.documentElement.scrollWidth - document.documentElement.clientWidth];
  for (const e of document.querySelectorAll('.tool-body, .chat-panel, .chat-body, .drawer-sections, .cm-list')) if (e.offsetParent !== null) bad.push(e.scrollWidth - e.clientWidth);
  return Math.max(...bad);
});

siteSuite('my look', (env) => {
  test('with no look of its own the site is exactly Frostline: nothing is defined, the default colours are the same as wos134', async () => {
    const from = env.server.hits.length;
    const { page, errors } = await lookApp(env);
    assert.deepEqual(await rootState(page), { look: null, mode: null, size: [], style: '' });
    for (const n of ['--look-text', '--look-surface-1', '--look-accent', '--text-scale']) assert.equal(await rootVar(page, n), '', `${n} is not defined`);
    assert.equal(await rootVar(page, '--accent'), '#115555', 'the editor\'s site-wide accent');
    assert.equal(await page.getAttribute('meta[name="theme-color"]', 'content'), '#07111e', 'the status bar colour');
    // computed colours, as wos134 draws them (scripts/look-diff.mjs compares whole screens)
    assert.equal(await page.getAttribute('html', 'data-theme'), null);
    assert.equal(await css(page, '.fx-embers', 'display'), 'none', 'the Viking fire is not shown');
    assert.ok(!env.server.hits.slice(from).some((h) => h.includes('/assets/viking/')), 'no theme pictures are downloaded');
    assert.equal(await css(page, '.grid .card', 'color'), 'rgb(136, 140, 148)');
    assert.equal(await css(page, '.grid .card .card-title', 'color'), 'rgb(195, 198, 203)');
    assert.equal(await css(page, '.grid .card .copy-btn', 'background-image'), 'linear-gradient(rgb(143, 212, 238) 0%, rgb(74, 159, 212) 55%, rgb(42, 127, 184) 100%)');
    await openMenu(page);
    assert.equal(await css(page, '#themes-drawer', 'background-image'), 'linear-gradient(rgb(10, 24, 40) 0%, rgb(13, 31, 54) 100%)');
    assert.equal(await css(page, '#drawer-fav-btn', 'color'), 'rgb(207, 225, 245)');
    assert.equal(await css(page, '#drawer-submit-btn .drawer-row-sub', 'color'), 'rgba(207, 225, 245, 0.6)');
    assert.equal(await css(page, '#drawer-group-art', 'color'), 'rgb(123, 169, 220)');
    await page.click('#drawer-time-btn');
    await page.waitForSelector('#tool-overlay.open .wt-clock');
    assert.equal(await css(page, '#tool-overlay', 'background-color'), 'rgb(15, 30, 51)');
    assert.equal(await css(page, '#tool-overlay .wt-card', 'background-color'), 'rgb(23, 42, 69)');
    assert.equal(await css(page, '#tool-overlay .wt-h', 'color'), 'rgb(124, 196, 240)');
    assert.equal(await css(page, '#tool-overlay .wt-line', 'font-size'), '17px');
    await closeTool(page);
    await openMenu(page);
    await page.click('#btn-chat');
    await page.waitForSelector('#chat-overlay.open .chat-auth');
    assert.equal(await css(page, '.chat-panel', 'background-color'), 'rgb(15, 30, 51)');
    assert.equal(await css(page, '.chat-form button[type=submit]', 'background-color'), 'rgb(74, 159, 212)');
    assert.equal(await css(page, '.chat-form input[name=username]', 'background-color'), 'rgb(10, 22, 40)');
    assert.deepEqual(errors, []);
  });

  test('☰ › My look sits on its own between Game tools and Send Feedback and opens the look screen (no chat, no Supabase)', async () => {
    const from = env.server.hits.length;
    const { page, errors } = await lookApp(env);
    await openMenu(page);
    const order = await page.$$eval('#drawer-sections > *', (els) => els.map((e) => e.querySelector('h3')?.textContent || e.dataset.section || e.getAttribute('aria-label') || ''));
    assert.ok(order.indexOf('My look') === order.indexOf('Game tools') + 1 && order.indexOf('My look') === order.indexOf('feedback') - 1, `My look right after Game tools, right before Send Feedback: ${order}`);
    assert.equal(await page.textContent('#drawer-look-btn .drawer-row-label'), 'My look');
    assert.equal(await page.textContent('#drawer-look-btn .drawer-row-ico'), '🎨');
    assert.equal(await page.getAttribute('#drawer-look-btn', 'aria-haspopup'), 'dialog');
    await page.click('#drawer-look-btn');
    await page.waitForSelector('#tool-overlay.open .lk-looks');
    assert.equal(await page.textContent('#tool-title'), 'My look');
    assert.deepEqual(await page.$$eval('#tool-overlay .wt-h', (hs) => hs.map((h) => h.textContent)), ['Ready-made looks', 'Accent colour', 'Background colour', 'Text size']);
    assert.deepEqual(await page.$$eval('#tool-overlay .lk-look .lk-look-name', (n) => n.map((x) => x.textContent)), ['Frostline', 'Viking', 'Frostfire', 'Aurora', 'Monochrome', 'Midnight', 'Light', 'High contrast']);
    assert.deepEqual(await page.$$eval('#tool-overlay .lk-look', (b) => b.filter((x) => x.querySelector('.lk-look-tag')).map((x) => [x.dataset.value, x.querySelector('.lk-look-tag').textContent])), [['viking', 'Full theme']], 'Viking is marked as a full theme');
    assert.equal(await page.$$eval('#tool-overlay .lk-look-sw', (s) => s.every((x) => /--sw-bg:#[0-9a-f]{6};--sw-ac:#[0-9a-f]{6}/.test(x.getAttribute('style')))), true, 'each ready-made look has its preview swatch');
    assert.deepEqual(await page.$$eval('[aria-labelledby="lk-h-accent"] [role=radio]', (b) => b.map((x) => x.getAttribute('aria-label'))),
      ['Accent: the look’s own', 'Accent: Ice blue', 'Accent: Teal', 'Accent: Green', 'Accent: Gold', 'Accent: Orange', 'Accent: Red', 'Accent: Pink', 'Accent: Purple', 'Accent: Custom…']);
    assert.deepEqual(await page.$$eval('[aria-labelledby="lk-h-bg"] [role=radio]', (b) => b.map((x) => x.getAttribute('aria-label'))),
      ['Background: the look’s own', 'Background: Navy', 'Background: Midnight', 'Background: Charcoal', 'Background: Forest', 'Background: Plum', 'Background: Cocoa', 'Background: Mist', 'Background: White', 'Background: Custom…']);
    assert.equal(await page.locator('#tool-overlay input[type=color]').count(), 2, 'Custom… uses the phone\'s colour picker');
    assert.equal(await checked(page, 'lk-h-look'), 'frostline');
    assert.equal(await checked(page, 'lk-h-accent'), 'own');
    assert.equal(await checked(page, 'lk-h-text'), 'normal');
    assert.equal(await note(page), null);
    assert.deepEqual(env.server.hits.slice(from).filter((h) => /chat-ui|chat-convo|chat-people|vendor\/supabase/.test(h)), [], 'no chat screens, no Supabase');
    assert.deepEqual(errors, []);
  });

  test('every ready-made look colours the gallery, the ☰ menu, chat and a tool — and all text on them stays readable (4.5:1, High contrast 7:1)', async () => {
    for (const preset of PRESETS) {
      env.reset({ library: [...SEED, NEW_PIECE] });   // with a member's new piece, so the 🆕 New row shows
      const l = look(preset);
      const { page, errors, ctx } = await lookApp(env, { saved: l });
      const v = await varsOf(page, l);
      const st = await rootState(page);
      const need = preset === 'contrast' ? 7 : 4.5;
      if (preset === 'frostline') {
        assert.deepEqual(st, { look: null, mode: null, size: [], style: '' }, 'Frostline = the site\'s own look');
        await ctx.close();
        continue;
      }
      assert.equal(st.look, preset);
      assert.equal(await page.getAttribute('meta[name="theme-color"]', 'content'), v['--look-page'], `${preset}: the phone's status bar`);
      assert.equal(st.mode, { contrast: 'contrast', light: 'light' }[preset] || 'dark');
      // gallery
      assert.equal(await css(page, '.grid .card', 'background-color'), rgb(v['--look-surface-1']), `${preset}: card panel`);
      assert.equal(await css(page, '.grid .card .card-title', 'color'), rgb(v['--look-text']), `${preset}: card title`);
      assert.equal(await rootVar(page, '--accent'), v['--look-accent'], `${preset}: the site's buttons follow the accent`);
      assert.deepEqual(await audit(page, '.grid', need), [], `${preset}: gallery text`);
      assert.equal(await css(page, '#rail-new .rail-name', 'color'), rgb(v['--look-text-soft']), `${preset}: New row names`);
      assert.deepEqual(await audit(page, '#discovery', need), [], `${preset}: New row text`);
      // menu
      await openMenu(page);
      assert.equal(await css(page, '#themes-drawer', 'background-image'), `linear-gradient(${rgb(v['--look-surface-0'])} 0%, ${rgb(v['--look-surface-1'])} 100%)`, `${preset}: menu`);
      assert.equal(await css(page, '#drawer-fav-btn', 'color'), rgb(v['--look-text-soft']), `${preset}: menu rows`);
      assert.deepEqual(await audit(page, '#themes-drawer', need), [], `${preset}: menu text`);
      // a tool
      await page.click('#drawer-time-btn');
      await page.waitForSelector('#tool-overlay.open .wt-clock');
      assert.equal(await css(page, '#tool-overlay', 'background-color'), rgb(v['--look-surface-1']), `${preset}: tool`);
      const on = '#tool-overlay .wt-chip[aria-pressed="true"], #tool-overlay .wt-chip[aria-checked="true"]';
      assert.equal(await css(page, on, 'background-color'), rgb(v['--look-accent']), `${preset}: tool chip`);
      assert.equal(await css(page, on, 'color'), rgb(v['--look-on-accent']), `${preset}: text on the accent`);
      assert.deepEqual(await audit(page, '#tool-overlay', need), [], `${preset}: tool text`);
      await closeTool(page);
      // chat
      await openMenu(page);
      await page.click('#btn-chat');
      await page.waitForSelector('#chat-overlay.open .chat-auth');
      assert.equal(await css(page, '.chat-panel', 'background-color'), rgb(v['--look-surface-1']), `${preset}: chat`);
      assert.equal(await css(page, '.chat-form button[type=submit]', 'background-color'), rgb(v['--look-accent']), `${preset}: chat button`);
      assert.equal(await css(page, '.chat-form input[name=username]', 'color'), rgb(v['--look-text']), `${preset}: chat input`);
      assert.deepEqual(await audit(page, '#chat-overlay', need), [], `${preset}: chat text`);
      assert.deepEqual(errors, [], preset);
      await ctx.close();
    }
  });

  test('Viking is a full theme: its own pictures and living fire, no ice; text stays readable; Frostline brings the ice back', async () => {
    env.reset({ library: [...SEED, NEW_PIECE] });   // a member's new piece: the 🆕 New row shows too
    const from = env.server.hits.length;
    const { page, errors } = await lookApp(env, { saved: look('viking') });
    const v = await varsOf(page, look('viking'));
    assert.equal(await page.getAttribute('html', 'data-theme'), 'viking');
    assert.equal((await rootState(page)).mode, 'dark');
    assert.equal(await page.getAttribute('meta[name="theme-color"]', 'content'), v['--look-page'], 'the phone\'s status bar');
    // the pictures: card frames, the plank bar, the buttons, the title — all Viking, all downloaded
    assert.match(await css(page, '.grid .card', 'border-image-source'), /assets\/viking\/viking-card\.webp/);
    assert.match(await css(page, 'nav.controls', 'border-image-source'), /assets\/viking\/viking-bar\.webp/);
    assert.match(await css(page, '.controls .controls-inner > .btn-submit-art', 'background-image'), /assets\/viking\/viking-btn\.webp/);
    assert.match(await css(page, '.title-img', 'content'), /assets\/viking\/viking-title\.webp/);
    assert.ok(await page.$eval('.title-img', (i) => i.getBoundingClientRect().width > 150), 'the gold title is full size');
    const vikingHits = () => env.server.hits.slice(from).filter((h) => h.includes('/assets/viking/')).map((h) => h.split('/').pop());
    for (let t = 0; t < 50 && new Set(vikingHits()).size < 4; t++) await page.waitForTimeout(100);
    const got = vikingHits();
    for (const f of ['viking-bar.webp', 'viking-btn.webp', 'viking-card.webp', 'viking-title.webp']) assert.ok(got.includes(f), `${f} was downloaded`);
    assert.deepEqual(env.server.hits.slice(from).filter((h) => /ice-card|ice-frame|btn-ice|bg-frostline|arrow-ice|snow-cap/.test(h)), [], 'no ice pictures are fetched');
    // the room is firelit: the backdrop is on the page itself, the fire glows and sparks rise; no snow, no smoke, no snowflake
    assert.equal(await css(page, 'body', 'background-color'), 'rgba(0, 0, 0, 0)');
    assert.match(await css(page, 'html', 'background-image'), /radial-gradient/);
    assert.equal(await css(page, '.fx-hearth', 'display'), 'block');
    assert.equal(await css(page, '.fx-embers', 'display'), 'block');
    assert.equal(await page.locator('.fx-embers span').count(), 18);
    assert.ok(await page.$eval('.fx-embers span', (e) => e.getAnimations().length > 0), 'the sparks move');
    assert.equal(await css(page, '.smoke', 'display'), 'none');
    assert.equal(await css(page, '.snow-drift', 'display'), 'none');
    assert.equal(await css(page, '#snowflake svg', 'display'), 'none');
    assert.equal(await page.evaluate(() => getComputedStyle(document.body, '::before').display), 'none', 'no snowfall');
    assert.equal(await page.evaluate(() => getComputedStyle(document.querySelector('#snowflake'), '::before').borderRadius), '50%', 'a round shield instead');
    assert.equal(await css(page, '.drawer-snowflake', 'display'), 'none', 'the menu heading has no snowflake either');
    // colours: gold accent, readable text everywhere the look's colours show
    assert.equal(await rootVar(page, '--accent'), v['--look-accent']);
    assert.equal(await css(page, '.grid .card .card-title', 'color'), rgb(v['--look-text']));
    assert.equal(await page.locator('#rail-new .rail-card').count(), 1, 'the New row shows');
    assert.match(await css(page, '#rail-new .rail-card', 'border-image-source'), /assets\/viking\/viking-card\.webp/, 'New tiles are oak too');
    assert.deepEqual(await audit(page, 'body', 4.5), [], 'gallery text');
    assert.equal(await noSideways(page), 0, 'no sideways scroll on a phone');
    // My look: Viking is ticked; picking Frostline brings the ice look straight back
    await openLook(page);
    assert.equal(await checked(page, 'lk-h-look'), 'viking');
    assert.deepEqual(await audit(page, '#tool-overlay', 4.5), [], 'My look text');
    await radio(page, 'lk-h-look', 'frostline').click();
    assert.equal(await page.getAttribute('html', 'data-theme'), null);
    assert.match(await css(page, '.grid .card', 'border-image-source'), /assets\/ice-card\.webp/);
    assert.match(await css(page, '.title-img', 'content'), /^(normal|none)$/);
    assert.equal(await css(page, '.fx-embers', 'display'), 'none');
    assert.notEqual(await css(page, '#snowflake svg', 'display'), 'none', 'the snowflake is back');
    assert.equal(await stored(page), null, 'back to the default: nothing saved');
    await radio(page, 'lk-h-look', 'viking').click();
    assert.equal(await page.getAttribute('html', 'data-theme'), 'viking');
    assert.equal(JSON.parse(await stored(page)).preset, 'viking');
    assert.deepEqual(errors, []);
  });

  test('Viking keeps its own dark room: a picked background colour is ignored and its pickers are hidden; the accent still changes', async () => {
    const { page, errors } = await lookApp(env, { saved: look('viking', { bg: '#ffffff' }) });
    assert.equal((await rootState(page)).mode, 'dark', 'a white background never makes Viking text dark');
    const r = await page.evaluate(() => window.FrostlineLook.set({ v: 1, preset: 'viking', accent: '#d9434b', bg: '#e8edf3', text: 'normal' }));
    assert.deepEqual([r.look.bg, r.look.accent, r.mode], [null, '#d9434b', 'dark']);
    assert.equal(JSON.parse(await stored(page)).bg, null);
    assert.deepEqual(await audit(page, 'body', 4.5), [], 'gallery text');
    await openLook(page);
    assert.equal(await page.locator('#tool-overlay [aria-labelledby="lk-h-bg"]').isVisible(), false, 'no background pickers');
    assert.equal(await page.locator('#tool-overlay [aria-labelledby="lk-h-accent"]').isVisible(), true, 'the accent pickers stay');
    assert.match(await page.textContent('#tool-overlay .lk-theme-note'), /^Viking has its own room and frames/);
    assert.equal(await checked(page, 'lk-h-accent'), '#d9434b');
    await radio(page, 'lk-h-look', 'midnight').click();
    assert.equal(await page.locator('#tool-overlay [aria-labelledby="lk-h-bg"]').isVisible(), true, 'other looks have them back');
    assert.equal(await page.locator('#tool-overlay .lk-theme-note').isVisible(), false);
    assert.deepEqual(errors, []);
  });

  test('Viking on a small phone (360px): two cards a row with room for the art, the footer laid out as in the ice look, nothing sideways', async () => {
    const { page, errors } = await lookApp(env, { saved: look('viking'), width: 360, height: 780 });
    const box = await page.$eval('.grid .card', (c) => { const s = getComputedStyle(c); return c.clientWidth - parseFloat(s.paddingLeft) - parseFloat(s.paddingRight); });
    assert.ok(box >= 110, `card content is ${box}px wide`);
    const rows = () => page.$eval('.grid .card .card-footer', (f) => new Set([...f.querySelectorAll('*')].filter((k) => k.offsetParent && !k.children.length).map((k) => Math.round(k.getBoundingClientRect().bottom))).size);
    const viking = await rows();
    await page.evaluate(() => window.FrostlineLook.set({ v: 1, preset: 'frostline', accent: null, bg: null, text: 'normal' }));
    assert.equal(viking, await rows(), 'the card footer wraps no more than in the ice look');
    assert.equal(await noSideways(page), 0);
    assert.deepEqual(errors, []);
  });

  test('Viking with reduced motion: the fire stays lit but nothing moves', async () => {
    const { page, errors, ctx } = await lookApp(env, { saved: look('viking') });
    await page.emulateMedia({ reducedMotion: 'reduce' });
    assert.equal(await css(page, '.fx-embers', 'display'), 'none');
    assert.equal(await css(page, '.fx-hearth', 'display'), 'block');
    assert.equal(await css(page, '.fx-hearth', 'animation-name'), 'none');
    assert.deepEqual(errors, []);
    await ctx.close();
  });

  test('chat with messages, names, a poll and a gift code stays readable in Light and High contrast', async () => {
    for (const preset of ['light', 'contrast']) {
      env.reset();
      const { page, errors, ctx } = await lookApp(env, { saved: look(preset), signedIn: true });
      await page.waitForFunction(() => document.documentElement.dataset.chat === 'member', null, { timeout: 15000 });
      await page.evaluate(() => {
        const f = window.__fakeChat;
        const g = f.makeAlliance('alice');
        f.as('alice').rpc('add_group_members', { p_conversation: g, p_members: [f.idOf('bob'), f.idOf('carol'), f.idOf('dave')] });
        f.as('alice').rpc('set_group_role', { p_conversation: g, p_user: f.idOf('carol'), p_role: 'leader' });
        f.as('bob').rpc('send_message', { p_conversation: g, p_body: 'Bear trap at 19:00 tonight?' });
        f.as('alice').rpc('send_message', { p_conversation: g, p_body: 'Yes — be online 5 min early.' });
        f.as('carol').rpc('create_poll', { p_conversation: g, p_mode: 'time', p_question: 'Which time for Bear?', p_options: [{ utc_min: 720 }, { utc_min: 1140 }], p_multi: true, p_winners: 1, p_closes_at: new Date(Date.now() + 2 * 86400000).toISOString() });
        f.as('carol').rpc('share_gift_code', { p_conversation: g, p_code: 'FROST2026' });
        f.as('dave').rpc('send_message', { p_conversation: g, p_body: 'thanks!' });
      });
      await openMenu(page);
      await page.click('#btn-chat');
      await page.waitForSelector('.chat-panel[data-screen=home]');
      await page.click('.chat-row:has-text("[iCe] Wolves")');
      await page.waitForSelector('.chat-panel[data-screen=conversation] .pl-card');
      await page.waitForSelector('.gf-card');
      const v = await varsOf(page, look(preset));
      const need = preset === 'contrast' ? 7 : 4.5;
      assert.equal(await css(page, '.cm-msg.mine .cm-bubble', 'color'), rgb(v['--look-on-accent']), 'my own bubble: text on the accent');
      const names = await page.$$eval('.cm-sender', (s) => s.map((x) => getComputedStyle(x).color));
      assert.ok(names.length >= 2, 'group names are shown');
      for (const c of names) assert.ok(Object.keys(v).some((k) => k.startsWith('--look-name-') && rgb(v[k]) === c), `a name uses the look's readable name colour: ${c}`);
      assert.deepEqual(await audit(page, '#chat-overlay', need), [], `${preset}: chat text`);
      assert.deepEqual(errors, [], preset);
      await ctx.close();
    }
  });

  test('random picks (property test): text, grey text, statuses, names and the accent always reach 4.5:1 (7:1 in High contrast); the button text on the accent too', async () => {
    const { page, errors } = await lookApp(env);
    const fails = await page.evaluate((presets) => {
      let seed = 0x2545f491;
      const rand = () => { seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5; return (seed >>> 0) / 4294967296; };
      const colour = () => '#' + Math.floor(rand() * 0x1000000).toString(16).padStart(6, '0');
      const C = window.FrostlineLook.contrast;
      const out = [];
      for (let i = 0; i < 600; i++) {
        const l = { v: 1, preset: presets[i % presets.length], accent: rand() < 0.85 ? colour() : null, bg: rand() < 0.85 ? colour() : null, text: 'normal' };
        const v = window.FrostlineLook.compute(l).vars;
        if (!v['--look-accent']) continue;
        const need = l.preset === 'contrast' ? 7 : 4.5;
        const S = [0, 1, 2, 3].map((k) => v[`--look-surface-${k}`]).filter(Boolean);
        const panels = S.length ? S : null;
        const inks = ['text', 'text-soft', 'text-muted', 'accent-soft', 'warn', 'danger-text', 'success', ...Array.from({ length: 12 }, (_, k) => `name-${k}`)];
        if (panels) for (const t of inks) for (const s of panels) if (C(v[`--look-${t}`], s) < need) out.push([l, t, s]);
        if (panels) for (const [t, b] of [['warn', 'warn-bg'], ['danger-text', 'danger-bg'], ['success', 'success-bg']]) if (C(v[`--look-${t}`], v[`--look-${b}`]) < need) out.push([l, t, b]);
        if (C(v['--look-on-accent'], v['--look-accent']) < need) out.push([l, 'on-accent']);
        if (C(v['--look-danger'], '#ffffff') < need) out.push([l, 'danger']);
        if (panels) for (const s of panels.slice(0, 3)) if (C(v['--look-accent'], s) < 3) out.push([l, 'accent on panel', s]);
        if (panels) for (const s of panels) if (C(v['--look-focus'], s) < 3) out.push([l, 'focus', s]);
      }
      return out.slice(0, 5);
    }, [...PRESETS, 'viking']);
    assert.deepEqual(fails, []);
    assert.deepEqual(errors, []);
  });

  test('a pick that would make the accent unreadable is nudged, with one quiet line; a readable one is not', async () => {
    const { page, errors } = await lookApp(env);
    await openLook(page);
    await radio(page, 'lk-h-look', 'light').click();
    assert.equal(await note(page), null, 'the Light look with its own accent: fine');
    await radio(page, 'lk-h-accent', '#e0a526').click();          // Gold on Light's panels: under 3:1
    assert.equal(await note(page), NUDGED);
    assert.equal(await page.getAttribute('#tool-overlay .lk-note', 'role'), 'status');
    const saved = JSON.parse(await stored(page));
    assert.equal(saved.accent, '#e0a526', 'what the person picked is kept');
    const v = await varsOf(page, saved);
    assert.notEqual(v['--look-accent'], '#e0a526', 'what is shown is moved');
    assert.equal(await rootVar(page, '--look-accent'), v['--look-accent']);
    const C = (a, b) => page.evaluate(([x, y]) => window.FrostlineLook.contrast(x, y), [a, b]);
    assert.ok(await C(v['--look-accent'], v['--look-surface-0']) >= 3, 'the nudged accent shows on the panels');
    assert.ok(await C(v['--look-accent'], v['--look-on-accent']) >= 4.5, 'and its button text reads');
    await radio(page, 'lk-h-bg', '#0d1a2e').click();              // Gold on navy: readable as it is
    assert.equal(await note(page), null);
    assert.equal(await rootVar(page, '--look-accent'), '#e0a526');
    // the colour picker (Custom…) works the same way: a pale accent on Mist is nudged
    await radio(page, 'lk-h-bg', '#e8edf3').click();
    await page.$eval('#tool-overlay [aria-labelledby="lk-h-accent"] ~ input[type=color]', (i) => { i.value = '#f4f8ff'; i.dispatchEvent(new Event('input', { bubbles: true })); i.dispatchEvent(new Event('change', { bubbles: true })); });
    await page.waitForFunction(() => JSON.parse(localStorage.getItem('frostline:look:v1') || '{}').accent === '#f4f8ff');
    assert.equal(await checked(page, 'lk-h-accent'), 'custom');
    assert.equal(await note(page), NUDGED);
    assert.deepEqual(errors, []);
  });

  test('text size: Smaller / Normal / Larger scale the gallery, the menu, chat bubbles and tools; nothing scrolls sideways at 320px with Larger', async () => {
    const { page, errors } = await lookApp(env, { signedIn: true, width: 320, height: 700 });
    await page.waitForFunction(() => document.documentElement.dataset.chat === 'member', null, { timeout: 15000 });
    await page.evaluate(() => {
      const f = window.__fakeChat;
      const cid = f.as('bob').rpc('start_dm', { p_user: f.idOf('alice') });
      f.as('bob').rpc('send_message', { p_conversation: cid, p_body: 'Bear trap at 19:00 tonight? Rally leads be early please.' });
    });
    const px = (sel) => css(page, sel, 'font-size').then(parseFloat);
    const sizes = async () => {
      const out = { card: await px('.grid .card .card-title') };
      await openMenu(page);
      out.menu = await px('#drawer-fav-btn .drawer-row-label');
      await page.click('#drawer-time-btn');
      await page.waitForSelector('#tool-overlay.open .wt-line');
      out.tool = await px('#tool-overlay .wt-line');
      out.toolSideways = await noSideways(page);
      await closeTool(page);
      await openMenu(page);
      await page.click('#btn-chat');
      // (chat opens where it was left: the chats list the first time, then the chat with Bob)
      await page.waitForSelector('.chat-panel[data-screen=home], .chat-panel[data-screen=conversation]');
      if (await page.getAttribute('.chat-panel', 'data-screen') === 'home') await page.click('.chat-row:has-text("Bob W")');
      await page.waitForSelector('.cm-msg .cm-bubble');
      out.bubble = await px('.cm-msg .cm-text');
      out.chatSideways = await noSideways(page);
      await page.click('.chat-panel .chat-close');
      await page.waitForSelector('#chat-overlay', { state: 'hidden' });
      out.gallerySideways = await noSideways(page);
      return out;
    };
    const normal = await sizes();
    for (const [size, k] of [['larger', 1.15], ['smaller', 0.9]]) {
      await page.evaluate((s) => window.FrostlineLook.set({ v: 1, preset: 'frostline', accent: null, bg: null, text: s }), size);
      assert.deepEqual((await rootState(page)).size, [`look-text-${size}`]);
      const now = await sizes();
      for (const part of ['card', 'menu', 'tool', 'bubble']) assert.ok(Math.abs(now[part] - normal[part] * k) < 0.6, `${size}: ${part} ${normal[part]} → ${now[part]}`);
      if (size === 'larger') for (const part of ['toolSideways', 'chatSideways', 'gallerySideways']) assert.ok(now[part] <= 0, `${part} at 320px: ${now[part]}`);
    }
    // the look screen itself, and the calculator, at 320px with Larger
    await page.evaluate(() => window.FrostlineLook.set({ v: 1, preset: 'contrast', accent: null, bg: null, text: 'larger' }));
    await openLook(page);
    assert.ok(await noSideways(page) <= 0, 'My look at 320px with Larger');
    await closeTool(page);
    await openMenu(page);
    await page.click('#drawer-calc-btn');
    await page.waitForSelector('#tool-overlay.open .sc-tabs');
    assert.ok(await noSideways(page) <= 0, 'calculator at 320px with Larger');
    assert.deepEqual(errors, []);
  });

  test('Reset to Frostline default always works (from any look), and the look stays after a reload', async () => {
    const { page, errors } = await lookApp(env, { saved: look('contrast', { accent: '#d4508f', text: 'larger' }) });
    assert.equal((await rootState(page)).look, 'contrast');
    await openLook(page);
    assert.equal(await checked(page, 'lk-h-look'), 'contrast');
    assert.equal(await checked(page, 'lk-h-accent'), '#d4508f');
    assert.equal(await checked(page, 'lk-h-text'), 'larger');
    await page.click('#tool-overlay .lk-reset');
    await page.waitForFunction(() => /Back to the Frostline look/.test(document.querySelector('.tool-toast.show')?.textContent || ''));
    assert.equal(await stored(page), null, 'nothing is kept for the default look');
    assert.deepEqual(await rootState(page), { look: null, mode: null, size: [], style: '' });
    assert.equal(await page.getAttribute('meta[name="theme-color"]', 'content'), '#07111e', 'Frostline\'s status bar colour again');
    assert.equal(await checked(page, 'lk-h-look'), 'frostline');
    assert.equal(await checked(page, 'lk-h-accent'), 'own');
    assert.equal(await checked(page, 'lk-h-bg'), 'own');
    assert.equal(await checked(page, 'lk-h-text'), 'normal');
    assert.equal(await css(page, '#tool-overlay', 'background-color'), 'rgb(15, 30, 51)', 'Frostline\'s own colours again');
    // pick a look on the screen, then reload: it is still there
    await radio(page, 'lk-h-look', 'light').click();
    await radio(page, 'lk-h-text', 'larger').click();
    await radio(page, 'lk-h-accent', '#3fa35a').click();
    assert.deepEqual(JSON.parse(await stored(page)), look('light', { accent: '#3fa35a', text: 'larger' }));
    await page.reload({ waitUntil: 'load' });
    await page.waitForSelector('.grid .card');
    assert.deepEqual(await rootState(page).then((s) => [s.look, s.mode, s.size]), ['light', 'light', ['look-text-larger']]);
    assert.equal(await rootVar(page, '--look-accent'), (await varsOf(page, look('light', { accent: '#3fa35a' })))['--look-accent']);
    await openLook(page);
    assert.equal(await checked(page, 'lk-h-look'), 'light');
    assert.equal(await checked(page, 'lk-h-accent'), '#3fa35a');
    assert.equal(await checked(page, 'lk-h-text'), 'larger');
    // the API reset works too, even from a look the screen never saw
    await page.evaluate(() => window.FrostlineLook.set({ v: 1, preset: 'aurora', accent: '#123456', bg: '#fedcba', text: 'smaller' }));
    assert.equal(await checked(page, 'lk-h-look'), 'aurora', 'the open screen follows a change made elsewhere');
    await page.evaluate(() => window.FrostlineLook.reset());
    assert.deepEqual(await rootState(page), { look: null, mode: null, size: [], style: '' });
    assert.equal(await stored(page), null);
    assert.deepEqual(errors, []);
  });

  test('no flash: the look is drawn in <head> — before app.js runs and by DOMContentLoaded', async () => {
    const { ctx } = await lookApp(env);
    await ctx.close();
    env.reset();
    const probe = { fn: () => {
      const seen = () => ({
        look: document.documentElement.getAttribute('data-look'),
        mode: document.documentElement.getAttribute('data-look-mode'),
        size: [...document.documentElement.classList].filter((c) => c.startsWith('look-text-')).join(' '),
        style: !!document.getElementById('frostline-look')?.textContent,
        page: getComputedStyle(document.documentElement).getPropertyValue('--look-page').trim(),
        bodyChildren: document.body ? document.body.children.length : -1,
      });
      document.addEventListener('DOMContentLoaded', () => { window.__atDcl = seen(); });
      window.__seen = seen;
    } };
    // app.js reports what it found when it starts
    const a = await lookApp(env, { saved: look('midnight', { text: 'larger' }), init: [probe] });
    await a.ctx.route('**/app.js*', async (route) => {
      const res = await route.fetch();
      route.fulfill({ response: res, body: `window.__atAppJs = window.__seen();\n${await res.text()}` });
    });
    await a.page.reload({ waitUntil: 'load' });
    await a.page.waitForSelector('.grid .card');
    const v = await varsOf(a.page, look('midnight'));
    const expect = { look: 'midnight', mode: 'dark', size: 'look-text-larger', style: true, page: v['--look-page'] };
    const atApp = await a.page.evaluate(() => window.__atAppJs);
    const atDcl = await a.page.evaluate(() => window.__atDcl);
    assert.deepEqual({ ...atApp, bodyChildren: undefined }, { ...expect, bodyChildren: undefined }, 'already drawn when app.js starts');
    assert.deepEqual({ ...atDcl, bodyChildren: undefined }, { ...expect, bodyChildren: undefined }, 'and at DOMContentLoaded');
    // the very first frame: the <head> script runs before <body> exists
    const order = await a.page.evaluate(() => {
      const scripts = [...document.head.querySelectorAll('script:not([src])')].map((s) => s.textContent);
      return { first: scripts.findIndex((t) => t.includes('window.FrostlineLook')), heal: scripts.findIndex((t) => t.includes('AUTO-UPDATE self-heal')) };
    });
    assert.ok(order.first >= 0 && order.first < order.heal, 'the look script is in <head>, before the rest');
    assert.equal(await css(a.page, 'body', 'background-color'), rgb(v['--look-page']));
    assert.deepEqual(a.errors, []);
  });

  test('a broken or blocked stored value is ignored (the page draws Frostline and works)', async () => {
    const bad = ['not json {', 'null', '[]', '42', '"frostfire"', '{"v":2,"preset":"light"}', '{"v":1,"preset":"evil","accent":"red","bg":"#12345","text":"huge"}',
      '{"v":1,"preset":"__proto__"}', '{"v":1,"preset":"toString","accent":"#zzzzzz"}', '{"v":1,"preset":"frostline","accent":"#12345g","bg":"javascript:alert(1)"}', 'x'.repeat(5000)];
    for (const raw of bad) {
      env.reset();
      const { page, errors, ctx } = await lookApp(env, { saved: raw });
      assert.deepEqual(await rootState(page), { look: null, mode: null, size: [], style: '' }, raw.slice(0, 40));
      assert.deepEqual(await page.evaluate(() => window.FrostlineLook.get()), look(), raw.slice(0, 40));
      await openLook(page);
      assert.equal(await checked(page, 'lk-h-look'), 'frostline');
      assert.deepEqual(errors, [], raw.slice(0, 40));
      await ctx.close();
    }
    // only the broken parts are dropped from a half-good value
    env.reset();
    const half = await lookApp(env, { saved: '{"v":1,"preset":"light","accent":"blue","bg":"#ABCDEF","text":"huge","extra":1}' });
    assert.deepEqual(await half.page.evaluate(() => window.FrostlineLook.get()), look('light', { bg: '#abcdef' }));
    assert.equal((await rootState(half.page)).look, 'light');
    // storage blocked (a private window that throws): Frostline, no errors, and a look can still be shown
    env.reset();
    const blocked = { fn: () => {
      const no = () => { throw new DOMException('blocked', 'SecurityError'); };
      const get = Storage.prototype.getItem;
      const remove = Storage.prototype.removeItem;
      Storage.prototype.getItem = function (k) { if (String(k).startsWith('frostline:look')) no(); return get.call(this, k); };
      const set = Storage.prototype.setItem;
      Storage.prototype.setItem = function (k, v) { if (String(k).startsWith('frostline:look')) no(); return set.call(this, k, v); };
      Storage.prototype.removeItem = function (k) { if (String(k).startsWith('frostline:look')) no(); return remove.call(this, k); };
    } };
    const b = await lookApp(env, { init: [blocked] });
    assert.deepEqual(await rootState(b.page), { look: null, mode: null, size: [], style: '' });
    const r = await b.page.evaluate(() => window.FrostlineLook.set({ v: 1, preset: 'light' }));
    assert.equal(r.mode, 'light');
    assert.equal((await rootState(b.page)).look, 'light', 'shown for now even though it cannot be kept');
    await b.page.evaluate(() => window.FrostlineLook.reset());
    assert.equal((await rootState(b.page)).look, null);
    assert.deepEqual(b.errors, []);
  });

  test('the 18+ gate still shows on load for a new visitor — with or without a look', async () => {
    for (const saved of [null, JSON.stringify(look('light', { text: 'larger' }))]) {
      const ctx = await env.browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, serviceWorkers: 'block' });
      if (saved) await ctx.addInitScript((s) => { try { if (!sessionStorage.getItem('__s')) { localStorage.setItem('frostline:look:v1', s); sessionStorage.setItem('__s', '1'); } } catch { /* blocked */ } }, saved);
      await ctx.addInitScript({ path: AUDIT });
      await ctx.route((url) => url.hostname !== '127.0.0.1', (route) => route.abort());
      await ctx.route('**/art.js*', (route) => route.fulfill({ status: 200, contentType: 'text/javascript', body: 'window.ART = [];' }));
      const page = await ctx.newPage();
      const errors = [];
      page.on('pageerror', (e) => errors.push(e.message));
      await page.goto(`${env.server.url}/index.html`, { waitUntil: 'load' });
      await page.waitForSelector('#content-gate', { state: 'visible' });
      assert.equal(await page.evaluate(() => document.documentElement.classList.contains('gate-open')), true);
      assert.equal(await page.isVisible('#cg-enter'), true);
      assert.equal(await page.evaluate(() => document.documentElement.getAttribute('data-look')), saved ? 'light' : null);
      assert.deepEqual(await audit(page, '#content-gate', 4.5).then((r) => (saved ? r : [])), [], 'the gate reads in the look');
      await page.fill('#cg-year', '1990');
      await page.click('#cg-enter');
      await page.waitForSelector('#content-gate', { state: 'hidden' });
      assert.deepEqual(errors, []);
      await ctx.close();
    }
  });

  test('the editor\'s site-wide look (FROSTLINE_TWEAKS) stays the default underneath a personal look', async () => {
    // the site as an editor set it: another accent and card text colour
    const site = { fn: () => {} };
    const editorSite = async (ctx) => ctx.route('**/index.html*', async (route) => {
      const res = await route.fetch();
      const html = (await res.text()).replace('"accentColor": "#115555"', '"accentColor": "#aa3377"').replace('"cardTextColor": "#888c94"', '"cardTextColor": "#9a8c70"');
      route.fulfill({ response: res, body: html });
    });
    const cases = [
      [undefined, '#aa3377', 'rgb(154, 140, 112)'],                                   // no look
      [look('frostline', { text: 'larger' }), '#aa3377', 'rgb(154, 140, 112)'],      // only the text size
      [look('frostline', { bg: '#ffffff' }), '#aa3377', null],                       // only a background: the site's buttons stay
      [look('frostfire'), '#e87420', null],                                          // a look with its own accent
    ];
    for (const [saved, accent, cardText] of cases) {
      env.reset();
      const { page, ctx, errors } = await lookApp(env, { saved, init: [site] });
      await editorSite(ctx);
      await page.reload({ waitUntil: 'load' });
      await page.waitForSelector('.grid .card');
      assert.equal(await rootVar(page, '--accent'), accent, JSON.stringify(saved));
      assert.equal(await rootVar(page, '--btn-grad-mid'), accent);
      if (cardText) assert.equal(await css(page, '.grid .card', 'color'), cardText, 'the site\'s card text colour');
      else assert.equal(await css(page, '.grid .card', 'color'), rgb((await varsOf(page, saved))['--look-text-muted']), 'the look\'s readable card text');
      assert.equal(await page.evaluate(() => document.body.classList.contains('fx-snowfall')), true, 'the site\'s other settings (snow) stay');
      assert.deepEqual(errors, []);
      await ctx.close();
    }
  });

  test('keyboard: looks, swatches and text sizes are radio groups (one tab stop, arrow keys choose), focus shows in every look, Esc closes', async () => {
    const { page, errors } = await lookApp(env);
    await page.focus('#hamburger');
    await page.keyboard.press('Enter');
    await page.waitForSelector('#themes-drawer.open');
    await page.focus('#drawer-look-btn');
    await page.keyboard.press('Enter');
    await page.waitForSelector('#tool-overlay.open .lk-looks');
    const focused = () => page.evaluate(() => ({ group: document.activeElement.closest('[role=radiogroup]')?.getAttribute('aria-labelledby') || null, value: document.activeElement.dataset.value || document.activeElement.className }));
    const tabStops = (g) => page.$$eval(`[aria-labelledby="${g}"] [role=radio]`, (b) => b.filter((x) => x.tabIndex === 0).length);
    for (const g of ['lk-h-look', 'lk-h-accent', 'lk-h-bg', 'lk-h-text']) assert.equal(await tabStops(g), 1, `${g}: one tab stop`);
    await radio(page, 'lk-h-look', 'frostline').focus();
    await page.keyboard.press('ArrowRight');
    assert.deepEqual(await focused(), { group: 'lk-h-look', value: 'viking' });
    assert.equal(await checked(page, 'lk-h-look'), 'viking');
    assert.equal((await rootState(page)).look, 'viking', 'the arrow key chose it, and it shows at once');
    assert.equal(await page.getAttribute('html', 'data-theme'), 'viking', 'a full theme too');
    await page.keyboard.press('End');
    assert.equal(await checked(page, 'lk-h-look'), 'contrast');
    await page.keyboard.press('ArrowDown');
    assert.equal(await checked(page, 'lk-h-look'), 'frostline', 'wraps round');
    await page.keyboard.press('ArrowLeft');
    assert.equal(await checked(page, 'lk-h-look'), 'contrast');
    await page.keyboard.press('Home');
    assert.equal(await checked(page, 'lk-h-look'), 'frostline');
    await page.keyboard.press('Tab');
    assert.deepEqual(await focused(), { group: 'lk-h-accent', value: 'own' }, 'Tab goes on to the next group');
    await page.keyboard.press('ArrowRight');
    assert.equal(await checked(page, 'lk-h-accent'), '#4a9fd4');
    assert.equal(JSON.parse(await stored(page)).accent, '#4a9fd4');
    await page.keyboard.press('ArrowLeft');
    assert.equal(await checked(page, 'lk-h-accent'), 'own');
    assert.equal(await stored(page), null, 'back to the default look: nothing stored');
    await page.keyboard.press('ArrowLeft');
    assert.deepEqual(await focused(), { group: 'lk-h-accent', value: 'custom' }, 'the arrow keys reach Custom…');
    assert.equal(await checked(page, 'lk-h-accent'), 'own', 'with no custom colour yet it is only focused (Enter opens the picker)');
    await page.keyboard.press('ArrowRight');
    assert.deepEqual(await focused(), { group: 'lk-h-accent', value: 'own' });
    await radio(page, 'lk-h-text', 'normal').focus();
    await page.keyboard.press('ArrowRight');
    assert.deepEqual((await rootState(page)).size, ['look-text-larger']);
    await page.keyboard.press(' ');
    assert.equal(await checked(page, 'lk-h-text'), 'larger');
    // focus is visible in every look
    for (const preset of PRESETS) {
      await page.evaluate((p) => window.FrostlineLook.set({ v: 1, preset: p, accent: null, bg: null, text: 'larger' }), preset);
      await radio(page, 'lk-h-look', preset).focus();
      await page.keyboard.press('Shift+Tab');
      await page.keyboard.press('Tab');
      const ring = await page.evaluate(() => { const cs = getComputedStyle(document.activeElement); return { style: cs.outlineStyle, width: parseFloat(cs.outlineWidth), colour: cs.outlineColor }; });
      assert.equal(ring.style, 'solid', `${preset}: focus ring`);
      assert.ok(ring.width >= (preset === 'contrast' ? 3 : 2), `${preset}: focus ring width ${ring.width}`);
    }
    // the menu button shows its focus too (it showed nothing before wos135)
    await page.keyboard.press('Escape');
    await page.waitForSelector('#tool-overlay', { state: 'hidden' });
    const back = await page.evaluate(() => ({ id: document.activeElement.id, ring: getComputedStyle(document.activeElement).outlineStyle }));
    assert.equal(back.id, 'hamburger', 'Esc closes and focus goes back to ☰');
    await page.keyboard.press('Tab');
    await page.keyboard.press('Shift+Tab');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'hamburger');
    assert.equal(await page.evaluate(() => getComputedStyle(document.activeElement).outlineStyle), 'solid', '☰ has a visible focus ring');
    assert.deepEqual(errors, []);
  });

  test('High contrast really is high contrast; motion is calm for people who ask for less', async () => {
    const { page, errors } = await lookApp(env, { saved: look('contrast') });
    const v = await varsOf(page, look('contrast'));
    assert.equal(v['--look-text'], '#ffffff');
    assert.equal(v['--look-surface-0'], '#000000');
    const C = (a, b) => page.evaluate(([x, y]) => window.FrostlineLook.contrast(x, y), [a, b]);
    for (const t of ['text', 'text-soft', 'text-muted', 'accent-soft', 'warn', 'danger-text', 'success']) assert.ok(await C(v[`--look-${t}`], v['--look-surface-3']) >= 7, t);
    assert.ok(await C(v['--look-accent'], v['--look-on-accent']) >= 7, 'button text');
    assert.equal(v['--look-border'], '#ffffff', 'lines are white');
    await openLook(page);
    assert.deepEqual(await audit(page, '#tool-overlay', 7), []);
    await page.emulateMedia({ reducedMotion: 'reduce' });
    assert.equal(await css(page, '#tool-overlay .lk-look', 'transition-duration'), '0s');
    assert.equal(await css(page, '#tool-overlay', 'transition-duration'), '0s');
    assert.deepEqual(errors, []);
  });

  test('the editor still unlocks and works with a look on (no console errors)', async () => {
    const { page, errors } = await lookApp(env, { saved: look('light'), unlocked: true });
    await page.waitForSelector('body.editor');
    await openMenu(page);
    assert.equal(await page.isVisible('#drawer-look-btn'), true);
    assert.deepEqual(await audit(page, '#themes-drawer', 4.5), []);
    assert.deepEqual(errors, []);
  });
});

export { test };
