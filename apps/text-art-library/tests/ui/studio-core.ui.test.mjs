// AI Studio in a real browser, against the real function files.
//   node --import ./tests/ai/_helpers/register.mjs --test tests/ui/*.test.mjs

import assert from 'node:assert/strict';
import { uiSuite, test, okReply, artJson, KEY, PASSWORD } from './harness.mjs';
import { __dump, __keys, __writesBy } from '../ai/_helpers/blobs-stand-in.mjs';
import { RETIRED_MODEL } from '../../netlify/functions/_ai/config.js';

const WOLF = '  /\\_/\\\n ( o.o )\n  > ^ <';
const send = async (page, text) => {
  await page.fill('#ais-prompt', text);
  await page.click('#ais-send');
};
const waitAnswer = (page, n = 1) => page.waitForFunction((k) => document.querySelectorAll('.ais-msg.assistant').length >= k, n, { timeout: 20000 });
const previewText = (page) => page.$eval('.ais-arthost .art-freeze-pre', (n) => n.textContent);
/* The Studio repaints one animation frame after a change, so wait for the visible result. */
const textareaIs = (page, value) => page.waitForFunction((v) => document.querySelector('.ais-arttext').value === v, value, { timeout: 5000 });
const previewChanged = (page, before) => page.waitForFunction((b) => {
  const n = document.querySelector('.ais-arthost .art-freeze-pre');
  return n && n.textContent !== b;
}, before, { timeout: 5000 });
const previewMatches = (page, re) => page.waitForFunction(({ src, flags }) => {
  const n = document.querySelector('.ais-arthost .art-freeze-pre');
  return n && new RegExp(src, flags).test(n.textContent);
}, { src: re.source, flags: re.flags }, { timeout: 5000 });

uiSuite('AI Studio: entry, isolation and honesty', (env) => {
  test('a visitor gets nothing: the button is hidden, no Studio code is downloaded, and the bridge refuses', async () => {
    const { page, errors, requests } = await env.app({ unlocked: false });
    await page.click('#hamburger');
    await page.waitForTimeout(400);
    assert.equal(await page.isVisible('#drawer-ai-btn'), false);
    const aiHits = env.server.hits.filter((h) => h.includes('/ai/'));
    assert.ok(aiHits.length > 0 && aiHits.every((h) => h.endsWith('/ai/host.js')), `only the tiny bridge loads: ${aiHits}`);
    assert.deepEqual(await page.evaluate(() => window.FrostlineHost.contract()), { ok: true, missing: [] });
    assert.equal(await page.evaluate(() => window.FrostlineHost.isEditor()), false);
    // even calling the bridge directly does nothing for a visitor
    await page.evaluate(() => window.FrostlineHost.openStudio());
    assert.equal(await page.locator('#ais-root').count(), 0);
    const r = await page.evaluate(() => window.FrostlineHost.post('ai-library', { action: 'list' }));
    assert.equal(r.status, 401);
    assert.ok(!requests.some((q) => q.url.includes('ai-library')), 'no request was even sent');
    assert.deepEqual(errors, []);
  });

  test('an editor sees the button; the Studio code is fetched only when it is tapped', async () => {
    const { page, errors } = await env.app();
    assert.ok(!env.server.hits.some((h) => h.endsWith('/ai/studio.js')), 'not downloaded at load');
    await page.click('#hamburger');
    assert.equal(await page.isVisible('#drawer-ai-btn'), true);
    assert.match(await page.textContent('#drawer-ai-btn'), /AI Studio/);
    await page.click('#drawer-ai-btn');
    await page.waitForSelector('#ais-root:not([hidden])');
    assert.ok(env.server.hits.some((h) => h.endsWith('/ai/studio.js')));
    assert.ok(env.server.hits.some((h) => h.endsWith('/ai/studio.css')));
    assert.equal(await page.getAttribute('#ais-tab-create', 'aria-selected'), 'true');
    assert.deepEqual(errors, []);
  });

  test('closing and reopening keeps the work; Escape closes; the drawer closes when the Studio opens', async () => {
    const { page } = await env.studio();
    await page.fill('#ais-prompt', 'half-typed idea');
    await page.keyboard.press('Escape');
    await page.waitForSelector('#ais-root', { state: 'hidden' });
    assert.equal(await page.evaluate(() => document.body.classList.contains('ais-open')), false, 'page scrolling is restored');
    await page.click('#hamburger');
    await page.click('#drawer-ai-btn');
    await page.waitForSelector('#ais-root:not([hidden])');
    assert.equal(await page.inputValue('#ais-prompt'), 'half-typed idea');
  });

  test('NOT configured: says so plainly, makes no job and no model call, and every non-AI tool still works', async () => {
    await env.reset({ configured: false });
    const { page } = await env.studio();
    assert.match(await page.textContent('#ais-status'), /AI not set up/);
    assert.match(await page.textContent('.ais-chatcol'), /AI_API_KEY/);
    await send(page, 'a howling wolf');
    await waitAnswer(page);
    const bubble = await page.textContent('.ais-msg.assistant.error');
    assert.match(bubble, /AI_API_KEY/);
    assert.equal(env.mock.requests.length, 0);
    assert.equal(__keys('frostline-ai', 'jobs/').length, 0, 'no job was created');

    // drawing by hand + deterministic tools need no AI at all
    await page.click('#ais-root >> text=Edit text');
    await page.fill('.ais-arttext', '12\n34');
    await page.click('#ais-root button[aria-label="Flip left to right"]');
    await textareaIs(page, '21\n43');
    await page.click('#ais-root button[aria-label="Flip left to right"]');
    await textareaIs(page, '12\n34');      // flipping twice restores it
    assert.equal(await page.locator('.ais-live .art-freeze-pre').count(), 1, 'exactly one live preview follows the typing');
  });

  test('the status dialog explains what is missing and where to add it', async () => {
    await env.reset({ configured: false });
    const { page } = await env.studio();
    await page.click('#ais-status');
    const dlg = await page.textContent('.ais-dialog');
    assert.match(dlg, /Not set up yet/);
    assert.match(dlg, /AI_API_KEY is not set/);
    assert.match(dlg, /Netlify/);
    assert.match(dlg, /stored on the server/i);
    assert.match(dlg, /frostline-ai \(separate from the gallery\)/);
    await page.keyboard.press('Escape');
    assert.equal(await page.locator('.ais-dialog').count(), 0, 'Escape closes the dialog first');
    assert.equal(await page.isVisible('#ais-root'), true, 'and leaves the Studio open');
  });

  test('"Check the connection" asks the provider for its model list and reports it', async () => {
    env.reply = (rec) => (rec.url.endsWith('/models') ? { body: { data: [{ id: 'models/mock-model' }] } } : okReply(artJson()));
    const { page } = await env.studio();
    await page.click('#ais-status');
    await page.click('text=Check the connection');
    await page.waitForFunction(() => /Connected/.test(document.querySelector('.ais-dialog').textContent));
    assert.match(await page.textContent('.ais-dialog'), /key works and the model is offered/);
    assert.equal(env.mock.requests.at(-1).url, '/v1/models');
    assert.equal(env.mock.requests.at(-1).headers.authorization, `Bearer ${KEY}`);
  });

  test('a retired model is called out in the Studio', async () => {
    await env.reset({ env: { AI_MODEL: RETIRED_MODEL } });
    const { page } = await env.studio();
    assert.match(await page.textContent('.ais-chatcol'), /retired gemini-2\.5-pro/);
  });
});

uiSuite('AI Studio: generating and refining', (env) => {
  test('generate: the answer appears in the game-view preview with an honest, labelled prediction', async () => {
    env.reply = () => okReply(artJson({ title: 'Howling wolf', description: 'A small wolf.' }));
    const { page, errors } = await env.studio();
    await send(page, 'a howling wolf');
    await waitAnswer(page);
    await page.waitForSelector('.ais-arthost .art-freeze-pre');
    assert.equal(await previewText(page), WOLF.replace(/ /g, '\u{A0}'), 'shown exactly as it will paste (NBSP), as the gallery shows art');
    const text = await page.textContent('.ais-stage');
    assert.match(text, /Predicted to fit \(heuristic\)/);
    assert.match(text, /Not tested in game/);
    assert.match(text, /Unsaved changes/);
    assert.match(text, /Only pasting it into Whiteout Survival can confirm it/);
    assert.match(await page.textContent('.ais-msg.assistant'), /predicted to fit the chat \(a prediction, not tested in the game\)/);
    assert.deepEqual(errors, []);
  });

  test('the width figure is the app\'s own: Studio meter, server report and wosClassifyWidth all agree', async () => {
    const wide = `${'='.repeat(20)}\n${'#'.repeat(18)}`;                       // '#' counts 1.5: width 27
    env.reply = () => okReply(artJson({ art: wide }));
    const { page } = await env.studio();
    await send(page, 'wide thing');
    await waitAnswer(page);
    const fromApp = await page.evaluate((art) => window.FrostlineHost.classifyWidth(art), wide);
    const meterText = await page.textContent('.ais-meter-line');
    assert.match(meterText, new RegExp(`${fromApp.width.toFixed(1)} / 30 safe`));
    assert.equal(fromApp.width, 27);
    const job = Object.values(__dump('frostline-ai')).map((v) => { try { return JSON.parse(v); } catch { return null; } }).find((j) => j && j.kind === 'generate');
    assert.equal(job.results[0].report.wos.width, fromApp.width, 'the server computed the same number');
  });

  test('the provider key never reaches the browser, in either direction', async () => {
    const { page, requests, responses } = await env.studio();
    await send(page, 'a howling wolf');
    await waitAnswer(page);
    const seen = JSON.stringify({ requests, responses });
    assert.ok(!seen.includes(KEY), 'no request or response carries the provider key');
    const html = await page.content();
    assert.ok(!html.includes(KEY));
    const storage = await page.evaluate(() => JSON.stringify({ l: { ...localStorage }, s: { ...sessionStorage } }));
    assert.ok(!storage.includes(KEY), 'nor browser storage');
    assert.ok(env.mock.requests[0].headers.authorization.endsWith(KEY), 'while the server did use it');
  });

  test('the editor password is only ever sent as an Authorization header to the site\'s own functions', async () => {
    const { page, requests } = await env.studio();
    await send(page, 'a howling wolf');
    await waitAnswer(page);
    for (const r of requests.filter((q) => q.url.includes('/.netlify/functions/ai-'))) {
      assert.equal(r.headers.authorization, `Bearer ${PASSWORD}`);
      assert.ok(!(r.body || '').includes(PASSWORD) && !r.url.includes(PASSWORD));
      assert.ok(r.url.startsWith(env.server.url));
    }
  });

  test('local commands never call the model: symmetrical, Braille, caption; and Undo brings the art back', async () => {
    env.reply = () => okReply(artJson({ art: '/\\__\n|   ' }));
    const { page } = await env.studio();
    await send(page, 'a corner');
    await waitAnswer(page);
    const before = await previewText(page);
    const calls = env.mock.requests.length;

    await send(page, 'Make the artwork symmetrical');
    await waitAnswer(page, 2);
    await previewChanged(page, before);
    assert.match(await page.textContent('.ais-msg.assistant:last-of-type'), /symmetrical/);

    await send(page, 'Convert this into Braille artwork');
    await waitAnswer(page, 3);
    await previewMatches(page, /[\u{2800}-\u{28FF}]/u);

    await send(page, 'add "Frost Wolves" underneath');
    await waitAnswer(page, 4);
    await previewMatches(page, /Frost\u{A0}Wolves/u);

    assert.equal(env.mock.requests.length, calls, 'four edits, zero model calls');
    for (let i = 0; i < 3; i++) await page.click('#ais-root button[aria-label="Undo"]');
    await page.waitForFunction((b) => document.querySelector('.ais-arthost .art-freeze-pre').textContent === b, before, { timeout: 5000 });   // three Undos return the original
  });

  test('"Add an alliance name underneath" asks for the name instead of inventing one', async () => {
    const { page } = await env.studio();
    await send(page, 'a wolf');
    await waitAnswer(page);
    const calls = env.mock.requests.length;
    await send(page, 'Add an alliance name underneath');
    await waitAnswer(page, 2);
    assert.match(await page.textContent('.ais-msg.assistant:last-of-type'), /What should the name say\? Tell me like this: add "Frost Wolves" underneath/);
    assert.equal(env.mock.requests.length, calls);
  });

  test('a change request goes to the AI with the current art; its answer replaces the art, Undo restores it', async () => {
    let n = 0;
    env.reply = () => okReply(artJson(n++ === 0 ? {} : { art: '  /\\_/\\\n ( *.* )\n  > ^ <', assistant_message: 'Stars for eyes.' }));
    const { page } = await env.studio();
    await send(page, 'a wolf');
    await waitAnswer(page);
    await send(page, 'Replace the eyes with stars');
    await waitAnswer(page, 2);
    await previewMatches(page, /\*\.\*/);
    const body = env.mock.requests.at(-1).body.messages.at(-1).content;
    assert.match(body, /INSTRUCTION: Replace the eyes with stars/);
    assert.match(body, /<<<CURRENT ARTWORK #[0-9a-f]{12}>>>/);
    await page.click('#ais-root button[aria-label="Undo"]');
    await previewMatches(page, /o\.o/);
  });

  test('"Start new" generates fresh instead of refining, and a variations request makes a strip to choose from', async () => {
    let n = 0;
    env.reply = () => { n++; return okReply(artJson({ title: `Wolf ${n}`, art: `v${n}\nrow${n}` })); };
    const { page } = await env.studio();
    await send(page, 'a wolf');
    await waitAnswer(page);
    await page.click('button:has-text("Start new")');
    await send(page, 'a cat');
    await waitAnswer(page, 2);
    assert.match(env.mock.requests.at(-1).body.messages.at(-1).content, /REQUEST: a cat/);

    await page.click('button:has-text("Change this")');
    await send(page, 'Generate five variations of this design');
    await waitAnswer(page, 3);
    await page.waitForSelector('.ais-variant');
    assert.equal(await page.locator('.ais-variant').count(), 5);
    assert.equal(await page.getAttribute('.ais-variant >> nth=0', 'aria-pressed'), 'true');
    const first = await previewText(page);
    await page.click('.ais-variant >> nth=3');
    await previewChanged(page, first);
    await page.waitForFunction(() => document.querySelectorAll('.ais-variant')[3].getAttribute('aria-pressed') === 'true');
    await page.click('#ais-root button[aria-label="Undo"]');
    await page.waitForFunction((b) => document.querySelector('.ais-arthost .art-freeze-pre').textContent === b, first, { timeout: 5000 });   // switching variation is undoable
  });

  test('failures are explained in plain words with the next step', async () => {
    env.reply = () => ({ status: 401, body: { error: { message: 'bad key' } } });
    const { page } = await env.studio();
    await send(page, 'a wolf');
    await waitAnswer(page);
    assert.match(await page.textContent('.ais-msg.assistant.error'), /refused the API key.*AI_API_KEY/);
    assert.equal(await page.isDisabled('#ais-send'), false, 'the composer is usable again');

    env.reply = () => okReply('no json at all, sorry');
    await send(page, 'a wolf again');
    await waitAnswer(page, 2);
    assert.match(await page.textContent('.ais-msg.assistant.error:last-of-type'), /answered in a way that could not be used/);
  });

  test('Stop gives up waiting without breaking anything', async () => {
    env.reply = () => ({ delayMs: 4000, ...okReply(artJson()) });
    const { page } = await env.studio();
    await send(page, 'a slow wolf');
    await page.waitForSelector('.ais-progress');
    await page.click('.ais-progress button:has-text("Stop")');
    await waitAnswer(page);
    assert.match(await page.textContent('.ais-msg.assistant.error'), /Stopped/);
    assert.equal(await page.locator('.ais-progress').count(), 0);
    assert.equal(await page.isDisabled('#ais-send'), false);
  });

  test('the spend guard is shown to the editor in words', async () => {
    await env.reset({ env: { AI_MAX_UNITS_PER_HOUR: '1' } });
    const { page } = await env.studio();
    await send(page, 'one');
    await waitAnswer(page);
    await send(page, 'two');
    await waitAnswer(page, 2);
    assert.match(await page.textContent('.ais-msg.assistant.error:last-of-type'), /hourly AI allowance \(1\) is used up/);
  });

  test('the model is shown library pieces for style, never drafts; and turning it off sends none', async () => {
    const { page } = await env.studio();
    await send(page, 'a howling wolf');
    await waitAnswer(page);
    const user = env.mock.requests[0].body.messages.at(-1).content;
    assert.equal((user.match(/<<<REFERENCE/g) || []).length, 3, 'three similar pieces by default');
    assert.match(user, /title="Howling wolf"/);
    assert.ok(!/Unfinished dragon/.test(user), 'a draft is never used');
    await page.fill('#ais-s-count', '0');
    await page.dispatchEvent('#ais-s-count', 'input');
    await send(page, 'another howling wolf');
    await waitAnswer(page, 2);
    assert.ok(!/<<<REFERENCE/.test(env.mock.requests.at(-1).body.messages.at(-1).content));
  });

  test('chat is saved to the AI library as it happens', async () => {
    const { page } = await env.studio();
    await send(page, 'a howling wolf');
    await waitAnswer(page);
    await page.waitForFunction(() => true);
    await env.server.settle();
    const chats = __keys('frostline-ai', 'conversations/');
    assert.equal(chats.length, 1);
    const c = JSON.parse(__dump('frostline-ai')[chats[0]]);
    assert.deepEqual(c.turns.map((t) => t.role), ['user', 'assistant']);
    assert.equal(c.title, 'a howling wolf');
    assert.deepEqual(__writesBy('frostline', 'ai-'), [], 'no AI function ever wrote to the production store');
  });
});
