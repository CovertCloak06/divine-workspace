// Pictures, characters, saved styles, remembered settings, phone layout, keyboard use.

import assert from 'node:assert/strict';
import { uiSuite, test, okReply, artJson, gradientPng } from './harness.mjs';
import { __dump, __keys, __writesBy } from '../ai/_helpers/blobs-stand-in.mjs';

const send = async (page, text) => { await page.fill('#ais-prompt', text); await page.click('#ais-send'); };
const waitAnswer = (page, n = 1) => page.waitForFunction((k) => document.querySelectorAll('.ais-msg.assistant').length >= k, n, { timeout: 20000 });
const tab = async (page, name) => { await page.click(`#ais-tab-${name}`); await page.waitForSelector(`#ais-panel-${name}:not([hidden])`); };
const dialogBtn = (page, label) => page.click(`.ais-dialog button:has-text("${label}")`);
const setRange = (page, sel, value) => page.evaluate(({ sel, value }) => {
  const el = document.querySelector(sel);
  el.value = String(value);
  el.dispatchEvent(new Event('input', { bubbles: true }));
}, { sel, value });
const preview = (page) => page.$eval('.ais-arthost .art-freeze-pre', (n) => n.textContent);
const png = () => ({ name: 'grad.png', mimeType: 'image/png', buffer: gradientPng(48, 24) });
const BRAILLE = /[\u{2801}-\u{28FF}]/u;

uiSuite('AI Studio: pictures', (env) => {
  test('a picture is converted on the device, with live controls, and used as the artwork; no AI call is made', async () => {
    const { page } = await env.studio();
    await page.setInputFiles('#ais-s-file', png());
    await page.waitForSelector('.ais-dialog:has-text("Picture to text art")');
    const text = () => page.$eval('.ais-dialog .ais-pre', (n) => n.textContent);
    const first = await text();
    assert.ok(first.includes('@'), 'the dark side of the gradient is the densest character');
    assert.ok(first.split('\n').length >= 2);
    await page.selectOption('.ais-dialog select >> nth=0', 'braille');
    await page.waitForFunction((src) => new RegExp(src, 'u').test(document.querySelector('.ais-dialog .ais-pre').textContent), BRAILLE.source);
    await page.evaluate(() => { const r = document.querySelector('.ais-dialog input[type=range]'); r.value = '16'; r.dispatchEvent(new Event('input', { bubbles: true })); });
    await page.waitForFunction(() => /^16 columns by/.test(document.querySelector('.ais-dialog .ais-hint:last-of-type, .ais-dialog p.ais-hint + .ais-pre + p')?.textContent || document.body.textContent.match(/16 columns by \d+ rows/)?.[0] || ''));
    await dialogBtn(page, 'Use as artwork');
    await page.waitForSelector('.ais-arthost .art-freeze-pre');
    assert.match(await preview(page), BRAILLE);
    assert.equal(await page.locator('.ais-dialog').count(), 0);
    assert.equal(env.mock.requests.length, 0, 'no model was involved');
    await page.waitForSelector('#ais-root .ais-badge:has-text("Unsaved changes")');
  });

  test('"Let the AI see it" attaches the picture to the next request, and the server does not keep it', async () => {
    const { page } = await env.studio();
    await page.setInputFiles('#ais-s-file', png());
    await page.waitForSelector('.ais-dialog:has-text("Picture to text art")');
    await dialogBtn(page, 'Let the AI see it');
    await page.waitForSelector('.ais-attach');
    assert.match(await page.textContent('.ais-attach'), /grad\.png attached for the AI/);
    await send(page, 'turn this into a wolf');
    await waitAnswer(page);
    const parts = env.mock.requests[0].body.messages.at(-1).content;
    assert.ok(Array.isArray(parts), 'the request is multimodal');
    assert.match(parts[1].image_url.url, /^data:image\/jpeg;base64,/);
    await page.waitForFunction(() => !document.querySelector('.ais-attach'));
    await env.server.settle();
    assert.equal(__keys('frostline-ai', 'jobs/').filter((k) => k.endsWith('.image')).length, 0);
    assert.ok(!JSON.stringify(__dump('frostline-ai')).includes('base64,/9j'), 'no picture data is left in any record');
  });

  test('a file that is not a picture is explained, not crashed on', async () => {
    const { page, errors } = await env.studio();
    await page.setInputFiles('#ais-s-file', { name: 'notes.txt', mimeType: 'text/plain', buffer: Buffer.from('hello') });
    await page.waitForFunction(() => /Could not read that picture/.test(document.getElementById('session-toast')?.textContent || ''));
    assert.equal(await page.locator('.ais-dialog').count(), 0);
    assert.deepEqual(errors.filter((e) => !/Failed to load|decode/i.test(e)), []);
  });
});

uiSuite('AI Studio: characters, styles and remembered settings', (env) => {
  test('choosing characters from the editor\'s own palette tells the AI to prefer them; strict re-draws the answer from them', async () => {
    env.reply = () => okReply(artJson({ art: 'wolf\nwolf' }));
    const { page } = await env.studio();
    const group = await page.evaluate(() => window.FrostlineHost.paletteGroups().find((g) => g.chars.length >= 4 && g.chars.every((c) => c.length === 1)));
    assert.ok(group, 'the editor has a palette group to choose');
    await page.click('#ais-s-palette');
    await page.waitForSelector('.ais-dialog:has-text("Characters to draw with")');
    await page.click(`.ais-dialog .ais-qchip:has-text("${group.label} (")`);
    assert.match(await page.textContent('.ais-dialog'), new RegExp(`${group.chars.length} characters chosen`));
    await page.check('.ais-dialog input[type=checkbox]');
    await dialogBtn(page, 'Use these');
    await page.waitForFunction((n) => new RegExp(`${n} characters \\(strict\\)`).test(document.getElementById('ais-s-palette').textContent), group.chars.length);

    await send(page, 'a wolf');
    await waitAnswer(page);
    const prompt = env.mock.requests[0].body.messages.at(-1).content;
    assert.match(prompt, /Use ONLY these characters \(plus spaces\):/);
    assert.ok(group.chars.slice(0, 3).every((c) => prompt.includes(c)));
    await page.waitForSelector('.ais-arthost .art-freeze-pre');
    const allowed = new Set([...group.chars, ' ', '\n', '\u{A0}']);
    assert.ok([...(await preview(page))].every((c) => allowed.has(c)), 'every character the AI used was swapped into the chosen set');
    assert.equal(env.mock.requests.length, 1, 'repainting the characters is done by code, not by asking the AI again');
  });

  test('a saved style brings its notes and its reference pieces to the next request', async () => {
    const { page } = await env.studio();
    await tab(page, 'styles');
    await page.click('#ais-new-style');
    await page.waitForSelector('.ais-dialog:has-text("New style")');
    await page.fill('.ais-dialog input[type=text]', 'Cute and round');
    await page.fill('.ais-dialog textarea', 'soft shapes, small eyes');
    await page.click('.ais-dialog button:has-text("Choose pieces")');
    await page.waitForSelector('.ais-dialog:has-text("Style references")');
    await page.check('label.ais-pick:has-text("Sleepy cat") input');
    assert.match(await page.textContent('.ais-dialog:has-text("Style references")'), /1 of 12 picked/);
    assert.equal(await page.locator('label.ais-pick:has-text("Unfinished dragon")').count(), 0, 'drafts are never offered');
    await page.locator('.ais-scrim').last().locator('button:has-text("Use these")').click();
    await page.locator('.ais-scrim').last().locator('button:has-text("Save style")').click();
    await page.waitForSelector('#ais-panel-styles .ais-card:has-text("Cute and round")');
    assert.match(await page.textContent('#ais-panel-styles article'), /1 reference piece/);
    await page.click('#ais-panel-styles button:has-text("Use this style")');
    await page.waitForSelector('#ais-panel-styles .ais-badge:has-text("In use")');

    await tab(page, 'create');
    assert.equal(await page.$eval('#ais-s-style', (s) => s.options[s.selectedIndex].textContent), 'Cute and round');
    await send(page, 'a wolf');
    await waitAnswer(page);
    const user = env.mock.requests[0].body.messages.at(-1).content;
    assert.match(user, /STYLE NOTES \(written by the editor\): soft shapes, small eyes/);
    assert.match(user, /title="Sleepy cat"/);
    assert.match(user, /STYLE PROFILE: Typically about/);
    assert.deepEqual(__writesBy('frostline', 'ai-'), []);
  });

  test('settings you change are remembered on the server: reload and they are still there', async () => {
    const a = await env.studio();
    await setRange(a.page, '#ais-s-width', 20);
    await a.page.selectOption('#ais-s-mode', 'braille');
    await a.page.selectOption('#ais-s-symmetry', 'symmetrical');
    await a.page.waitForTimeout(1300);                     // the save is debounced
    const prefs = JSON.parse(__dump('frostline-ai')['settings/prefs']);
    assert.equal(prefs.defaults.width, 20);
    assert.equal(prefs.defaults.mode, 'braille');
    await a.page.reload();
    await a.page.waitForSelector('body.editor');
    await a.page.click('#hamburger');
    await a.page.click('#drawer-ai-btn');
    await a.page.waitForSelector('#ais-root:not([hidden])');
    await a.page.waitForFunction(() => document.getElementById('ais-s-width').value === '20');
    assert.equal(await a.page.inputValue('#ais-s-mode'), 'braille');
    assert.equal(await a.page.inputValue('#ais-s-symmetry'), 'symmetrical');
    assert.match(await a.page.textContent('label[for="ais-s-width"]'), /20 columns/);
  });
});

uiSuite('AI Studio: on a phone and by keyboard', (env) => {
  test('nothing overflows sideways on a 360px phone: any tab, any dialog', async () => {
    const { page } = await env.studio();
    await page.fill('#ais-prompt', 'a wolf');
    await page.click('#ais-send');
    await waitAnswer(page);
    const fits = () => page.evaluate(() => {
      const main = document.querySelector('.ais-main');
      const dlg = document.querySelector('.ais-dialog');
      return { page: document.documentElement.scrollWidth <= innerWidth, main: main.scrollWidth <= main.clientWidth, dialog: dlg ? dlg.scrollWidth <= dlg.clientWidth : true };
    });
    for (const name of ['create', 'library', 'styles']) {
      await tab(page, name);
      const f = await fits();
      assert.deepEqual(f, { page: true, main: true, dialog: true }, `${name} tab`);
    }
    await tab(page, 'create');
    await page.click('#ais-status');
    assert.equal((await fits()).dialog, true, 'status dialog');
    await page.keyboard.press('Escape');
    await page.click('#ais-s-palette');
    assert.equal((await fits()).dialog, true, 'characters dialog');
    await page.keyboard.press('Escape');
    await page.setInputFiles('#ais-s-file', png());
    await page.waitForSelector('.ais-dialog .ais-pre');
    assert.equal((await fits()).dialog, true, 'picture dialog');
  });

  test('touch targets are comfortable and text fields do not trigger a phone zoom', async () => {
    const { page } = await env.studio();
    await send(page, 'a wolf');
    await waitAnswer(page);
    const sizes = await page.evaluate(() => {
      const out = { small: [], font: [] };
      const visible = (el) => el.offsetParent !== null && el.getBoundingClientRect().width > 0;
      for (const el of document.querySelectorAll('#ais-root button, #ais-root .ais-tab')) {
        if (!visible(el)) continue;
        const r = el.getBoundingClientRect();
        const min = el.classList.contains('ais-x') || el.classList.contains('ais-tab') ? 44 : 36;
        if (r.height < min - 0.5) out.small.push(`${(el.getAttribute('aria-label') || el.textContent).trim().slice(0, 24)} ${Math.round(r.height)}px`);
      }
      for (const el of document.querySelectorAll('#ais-root input[type=text], #ais-root input[type=search], #ais-root textarea, #ais-root select')) {
        if (visible(el) && parseFloat(getComputedStyle(el).fontSize) < 16) out.font.push(el.id || el.tagName);
      }
      return out;
    });
    assert.deepEqual(sizes.small, [], 'every button is at least 36px tall (tabs and close 44px)');
    assert.deepEqual(sizes.font, [], 'inputs are 16px or larger');
  });

  test('keyboard: arrow keys move between tabs, Escape closes the top dialog first, focus returns, every control has a name', async () => {
    const { page } = await env.studio();
    await page.focus('#ais-tab-create');
    await page.keyboard.press('ArrowRight');
    await page.waitForSelector('#ais-panel-library:not([hidden])');
    assert.equal(await page.getAttribute('#ais-tab-library', 'aria-selected'), 'true');
    assert.equal(await page.getAttribute('#ais-tab-create', 'aria-selected'), 'false');
    await page.keyboard.press('ArrowLeft');
    await page.waitForSelector('#ais-panel-create:not([hidden])');
    assert.equal(await page.getAttribute('#ais-panel-create', 'role'), 'tabpanel');
    assert.equal(await page.getAttribute('#ais-panel-create', 'aria-labelledby'), 'ais-tab-create');

    await page.focus('#ais-status');
    await page.keyboard.press('Enter');
    const dlg = page.locator('.ais-dialog');
    await dlg.waitFor();
    assert.equal(await dlg.getAttribute('role'), 'dialog');
    assert.equal(await dlg.getAttribute('aria-modal'), 'true');
    const labelId = await dlg.getAttribute('aria-labelledby');
    assert.ok(await page.locator(`#${labelId}`).count(), 'the dialog is labelled by its heading');
    await page.keyboard.press('Escape');
    assert.equal(await dlg.count(), 0);
    assert.equal(await page.evaluate(() => document.activeElement.id), 'ais-status', 'focus went back to what opened it');
    assert.equal(await page.isVisible('#ais-root'), true, 'the first Escape only closed the dialog');
    await page.keyboard.press('Escape');
    await page.waitForSelector('#ais-root', { state: 'hidden' });

    await page.click('#hamburger');
    await page.click('#drawer-ai-btn');
    await page.waitForSelector('#ais-root:not([hidden])');
    const unnamed = await page.evaluate(() => [...document.querySelectorAll('#ais-root button, #ais-root input, #ais-root select, #ais-root textarea')]
      .filter((el) => el.offsetParent !== null && el.type !== 'hidden' && el.type !== 'file')
      .filter((el) => {
        const label = el.getAttribute('aria-label') || (el.labels && [...el.labels].map((l) => l.textContent).join('')) || el.textContent || el.getAttribute('placeholder') || el.getAttribute('title');
        return !String(label || '').trim();
      })
      .map((el) => `${el.tagName}#${el.id}`));
    assert.deepEqual(unnamed, [], 'no control is announced as just "button"');
  });

  test('wide screens use two columns; the preview stays visible beside the chat', async () => {
    const { page } = await env.studio({ phone: false });
    await send(page, 'a wolf');
    await waitAnswer(page);
    const cols = await page.evaluate(() => {
      const stage = document.querySelector('.ais-stage').getBoundingClientRect();
      const chat = document.querySelector('.ais-chatcol').getBoundingClientRect();
      return { sideBySide: chat.left >= stage.right - 1, stageW: Math.round(stage.width), chatW: Math.round(chat.width) };
    });
    assert.equal(cols.sideBySide, true);
    assert.ok(cols.stageW > 400 && cols.chatW > 350, JSON.stringify(cols));
  });
});
