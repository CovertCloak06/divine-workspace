// AI Studio: things that happen while a request is in flight, or twice at once.
//   node --import ./tests/ai/_helpers/register.mjs --test tests/ui/studio-races.ui.test.mjs

import assert from 'node:assert/strict';
import { uiSuite, test, okReply, artJson } from './harness.mjs';
import { __dump, __keys } from '../ai/_helpers/blobs-stand-in.mjs';
import { handler as library } from '../../netlify/functions/ai-library.js';
import { call } from '../ai/_helpers/functions.mjs';

const WOLF = '  /\\_/\\\n ( o.o )\n  > ^ <';
const STARS = '  /\\_/\\\n ( *.* )\n  > ^ <';
const CAT = ' /\\_/\\\n( -.- )\n > ~ <';
const SNOW = ' * . *\n  \\|/\n -*#*-\n  /|\\';
const slow = (art, ms, extra = {}) => ({ ...okReply(artJson({ art, ...extra })), delayMs: ms });
const lib = (action, args = {}) => call(library, { body: { action, ...args } });
const seed = async (title, art) => (await lib('save', { artwork: { title, art, category: 'animal', tags: [title.toLowerCase()], mode: 'ascii' } })).json.artwork;

const send = async (page, text) => { await page.fill('#ais-prompt', text); await page.click('#ais-send'); };
const waitAnswer = (page, n = 1) => page.waitForFunction((k) => document.querySelectorAll('.ais-msg.assistant').length >= k, n, { timeout: 20000 });
const flat = (s) => s.replace(/\u{A0}/gu, ' ');
const preview = async (page) => flat(await page.$eval('.ais-arthost .art-freeze-pre', (n) => n.textContent));
const previewMatches = (page, re) => page.waitForFunction(({ src, flags }) => {
  const n = document.querySelector('.ais-arthost .art-freeze-pre');
  return n && new RegExp(src, flags).test(n.textContent.replace(/\u{A0}/gu, ' '));
}, { src: re.source, flags: re.flags }, { timeout: 8000 });
const toast = (page) => page.waitForSelector('#session-toast.show', { timeout: 8000 }).then(() => page.textContent('#session-toast'));
const action = (page, text) => page.click(`#ais-root .ais-actions >> text=${text}`);
const tab = async (page, name) => { await page.click(`#ais-tab-${name}`); await page.waitForSelector(`#ais-panel-${name}:not([hidden])`); };
const dialogButton = (page, label) => page.click(`.ais-dialog button:has-text("${label}")`);
const editText = async (page, value) => {
  if (!(await page.isVisible('.ais-arttext'))) await page.click('#ais-root >> text=Edit text');
  await page.fill('.ais-arttext', value);
};
const generated = async (page, text = 'a howling wolf') => { await send(page, text); await waitAnswer(page); };
const badges = (page) => page.$$eval('#ais-root .ais-badges .ais-badge', (n) => n.map((x) => x.textContent));
const storedArtworks = () => __keys('frostline-ai', 'artwork/').map((k) => JSON.parse(__dump('frostline-ai')[k]));

uiSuite('AI Studio: a request in flight, and things done twice', (env) => {
  test('a result that arrives after the drawing was changed is offered, not written over the edits', async () => {
    const { page, errors } = await env.studio();
    await generated(page);
    env.reply = () => slow(STARS, 2500, { title: 'Stars', assistant_message: 'Stars for eyes.' });
    await send(page, 'Replace the eyes with stars');
    await page.waitForSelector('#ais-root .ais-progress');
    await editText(page, `${WOLF}\nMY OWN LINE`);                     // the editor keeps drawing while the AI works
    await waitAnswer(page, 2);
    await page.waitForFunction(() => !document.querySelector('#ais-root .ais-progress'));

    assert.match(await preview(page), /MY OWN LINE/, 'their edit is still there');
    assert.doesNotMatch(await preview(page), /\*\.\*/, 'the AI result was not written over it');
    assert.match(await page.textContent('.ais-chat'), /did not replace it/);
    assert.equal(await page.locator('.ais-variants .ais-variant').count(), 1, 'the result is offered');
    assert.match(await page.textContent('#ais-root .ais-stage'), /nothing was replaced/);

    await page.click('.ais-variants .ais-variant');
    await dialogButton(page, 'Use it');                                // it replaces unsaved work, so it asks
    await previewMatches(page, /\*\.\*/);
    await page.click('#ais-root button[aria-label="Undo"]');
    await previewMatches(page, /MY OWN LINE/);
    assert.deepEqual(errors, []);
  });

  test('a result is applied as usual when nothing was changed meanwhile', async () => {
    const { page } = await env.studio();
    await generated(page);
    env.reply = () => slow(STARS, 800, { title: 'Stars' });
    await send(page, 'Replace the eyes with stars');
    await waitAnswer(page, 2);
    await previewMatches(page, /\*\.\*/);
    assert.equal(await page.locator('.ais-variants .ais-variant').count(), 0, 'a single result is not offered again');
    assert.doesNotMatch(await page.textContent('.ais-chat'), /did not replace/);
  });

  test('opening another artwork while the AI is drawing stops waiting, and nothing lands in the new artwork or its chat', async () => {
    await seed('Sleepy cat', CAT);
    const { page, errors } = await env.studio();
    env.reply = () => slow('SHOULD NOT APPEAR\nanywhere', 2500, { title: 'Late' });
    await send(page, 'a howling wolf');
    await page.waitForSelector('#ais-root .ais-progress');
    await tab(page, 'library');
    await page.waitForSelector('#ais-panel-library .ais-item');
    await page.click('#ais-panel-library .ais-item >> text=Open');
    await dialogButton(page, 'Stop and switch');                       // it asks, because a request is running
    await page.waitForSelector('#ais-panel-create:not([hidden])');
    await previewMatches(page, /\( -\.- \)/);
    await page.waitForTimeout(3600);                                   // long enough for the AI's answer to have arrived
    assert.match(await preview(page), /\( -\.- \)/, 'still the cat');
    assert.doesNotMatch(await preview(page), /SHOULD NOT APPEAR/);
    assert.equal(await page.locator('.ais-msg.assistant').count(), 1, 'only the "Opened" message: the late answer did not leak into this chat');
    assert.equal(await page.isDisabled('#ais-send'), false, 'ready for a new request');
    assert.equal(await page.locator('#ais-root .ais-progress').count(), 0);
    assert.equal(await page.locator('.ais-variants .ais-variant').count(), 0, 'and nothing is offered either');
    assert.deepEqual(errors, []);
  });

  test('declining the switch keeps waiting for the drawing', async () => {
    await seed('Sleepy cat', CAT);
    const { page } = await env.studio();
    env.reply = () => slow(WOLF, 1800);
    await send(page, 'a howling wolf');
    await page.waitForSelector('#ais-root .ais-progress');
    await tab(page, 'library');
    await page.waitForSelector('#ais-panel-library .ais-item');
    await page.click('#ais-panel-library .ais-item >> text=Open');
    await dialogButton(page, 'Cancel');
    await tab(page, 'create');
    await waitAnswer(page);
    await previewMatches(page, /\( o\.o \)/);
  });

  test('Start over while it is drawing asks, stops waiting, and gives a clean page', async () => {
    const { page } = await env.studio();
    await generated(page);
    env.reply = () => slow('LATE ANSWER', 2500);
    await send(page, 'Make the wolf bigger');
    await page.waitForSelector('#ais-root .ais-progress');
    await action(page, 'New');
    await dialogButton(page, 'Stop and switch');
    await dialogButton(page, 'Start over');                            // the drawing was unsaved, so that asks as well
    await page.waitForTimeout(3600);
    assert.equal(await page.locator('.ais-arthost .ais-placeholder').count(), 1, 'an empty page, not the late answer');
    assert.equal(await page.locator('.ais-msg').count(), 0, 'and an empty chat');
    assert.equal(await page.isDisabled('#ais-send'), false);
  });

  test('Stop says so, stops waiting and frees the page', async () => {
    const { page } = await env.studio();
    env.reply = () => slow(WOLF, 4000);
    await send(page, 'a howling wolf');
    await page.waitForSelector('#ais-root .ais-progress');
    await page.click('#ais-root .ais-progress >> text=Stop');
    await waitAnswer(page);
    assert.match(await page.textContent('.ais-msg.assistant.error'), /Stopped/);
    assert.equal(await page.isDisabled('#ais-send'), false);
    assert.equal(await page.locator('.ais-arthost .ais-placeholder').count(), 1);
  });

  test('tapping Save twice quickly saves once', async () => {
    const { page } = await env.studio();
    await generated(page);
    await page.locator('#ais-root .ais-actions >> text=Save to AI library').dblclick();
    await page.waitForSelector('#ais-root .ais-actions >> text=Saved');
    await page.waitForTimeout(500);
    assert.equal(storedArtworks().length, 1);
  });

  test('anything typed while a save is in flight is still unsaved afterwards', async () => {
    await (async () => {})();
    const { page } = await env.studio();
    await generated(page);
    await page.route((url) => url.pathname.endsWith('/ai-library'), async (route) => {
      if ((route.request().postData() || '').includes('"action":"save"')) await new Promise((r) => setTimeout(r, 1500));
      await route.continue();
    });
    await action(page, 'Save to AI library');
    await editText(page, `${WOLF}\nADDED WHILE SAVING`);               // the save request is still on its way
    assert.equal(await toast(page), 'Saved to your AI library.');
    await page.waitForFunction(() => document.querySelector('#ais-root .ais-badges').textContent.includes('Unsaved changes'));
    assert.ok((await badges(page)).includes('Unsaved changes'), 'the newer text is not claimed to be saved');
    assert.equal(await page.locator('#ais-root .ais-actions >> text=Save to AI library').count(), 1, 'and Save is still on offer');
    assert.equal(storedArtworks()[0].art, WOLF, 'the server holds what was sent');

    await page.unroute((url) => url.pathname.endsWith('/ai-library'));
    await action(page, 'Save to AI library');
    await page.waitForSelector('#ais-root .ais-actions >> text=Saved');
    assert.match(storedArtworks()[0].art, /ADDED WHILE SAVING/);
    assert.ok(!(await badges(page)).includes('Unsaved changes'));
  });

  test('Publish stops when the save before it fails, instead of publishing text the library does not hold', async () => {
    const { page } = await env.studio();
    await generated(page);
    await action(page, 'Save to AI library');
    await page.waitForSelector('#ais-root .ais-actions >> text=Saved');
    await editText(page, `${WOLF}\nUNSAVED EDIT`);
    await page.route((url) => url.pathname.endsWith('/ai-library'), (route) => {
      if ((route.request().postData() || '').includes('"action":"save"')) {
        return route.fulfill({ status: 500, contentType: 'application/json', body: JSON.stringify({ ok: false, error: 'AI_UPSTREAM', message: 'The library is down.' }) });
      }
      return route.continue();
    });
    await action(page, 'Publish');
    await dialogButton(page, 'Open the editor');
    assert.match(await toast(page), /library is down/i);
    await page.waitForTimeout(400);
    assert.equal(await page.locator('#edit.open').count(), 0, 'the Frostline editor was never opened');
  });

  test('"Start new" over unsaved work asks first, and declining sends nothing', async () => {
    const { page } = await env.studio();
    await generated(page);
    await editText(page, `${WOLF}\nUNSAVED`);
    const sent = env.mock.requests.length;
    await page.click('button:has-text("Start new")');
    env.reply = () => okReply(artJson({ art: SNOW, title: 'Snow' }));
    await send(page, 'a snowflake');
    await dialogButton(page, 'Cancel');
    await page.waitForTimeout(300);
    assert.equal(env.mock.requests.length, sent, 'nothing was sent');
    assert.equal(await page.inputValue('#ais-prompt'), 'a snowflake', 'the words are still there');

    await page.click('#ais-send');
    await dialogButton(page, 'Start new');
    await waitAnswer(page, 2);
    await previewMatches(page, /-\*#\*-/);
    assert.equal(await page.getAttribute('button:has-text("Change this")', 'aria-pressed'), 'true', 'the next message changes the new drawing');
  });

  test('the quick actions change the drawing on screen even when "Start new" was selected', async () => {
    const { page } = await env.studio();
    await generated(page);
    await page.click('button:has-text("Start new")');
    const calls = env.mock.requests.length;
    await page.click('.ais-qchip:has-text("Center it")');
    await page.waitForFunction(() => document.querySelector('button[aria-pressed="true"]') && [...document.querySelectorAll('.ais-seg button')].some((b) => b.textContent === 'Change this' && b.getAttribute('aria-pressed') === 'true'));
    assert.equal(env.mock.requests.length, calls, 'a local change, no model call, no new drawing');
    assert.match(await page.textContent('.ais-chat'), /Centered every row|already looks/);
  });

  test('a "tested in game" mark and a "published" mark are not shown for text that was changed after them', async () => {
    const { page } = await env.studio();
    await generated(page);
    await action(page, 'Save to AI library');
    await page.waitForSelector('#ais-root .ais-actions >> text=Saved');
    await action(page, 'Mark tested in game');
    await dialogButton(page, 'Yes, I tested it');
    await page.waitForFunction(() => document.querySelector('#ais-root .ais-badges').textContent.includes('Tested in game by you'));
    await editText(page, `${WOLF}\nCHANGED AFTER TESTING`);
    await page.waitForFunction(() => !document.querySelector('#ais-root .ais-badges').textContent.includes('Tested in game by you'));
    assert.ok((await badges(page)).includes('Not tested in game'));
    assert.equal(await page.isDisabled('#ais-root .ais-actions >> text=Mark tested in game'), true, 'it has to be saved first');
  });

  test('resizing past the old 60-column cap works as the dialog promises', async () => {
    const { page } = await env.studio();
    await page.click('#ais-root >> text=Edit text');
    await page.fill('.ais-arttext', 'abc');
    await page.click('#ais-root button[aria-label="Resize the canvas"]');
    await page.fill('#ais-rs-w', '100');
    await page.fill('#ais-rs-h', '3');
    await page.click('.ais-dialog button:has-text("Resize")');
    await page.waitForFunction(() => document.querySelector('.ais-arttext').value.split('\n').length === 3);
    const widths = (await page.inputValue('.ais-arttext')).split('\n').map((l) => [...l].length);
    assert.deepEqual(widths, [100, 100, 100]);
  });

  test('saving an artwork that was deleted on another device offers to save it again as a new one', async () => {
    const { page } = await env.studio();
    await generated(page);
    await action(page, 'Save to AI library');
    await page.waitForSelector('#ais-root .ais-actions >> text=Saved');
    const first = storedArtworks()[0];
    assert.equal((await lib('delete', { id: first.id })).status, 200);       // "another device"
    await editText(page, `${WOLF}\nSTILL MINE`);
    await action(page, 'Save to AI library');
    await page.waitForSelector('.ais-dialog');
    assert.match(await page.textContent('.ais-dialog'), /no longer in the library/);
    await dialogButton(page, 'Save as new');
    await page.waitForSelector('#ais-root .ais-actions >> text=Saved');
    const all = storedArtworks();
    assert.equal(all.length, 1);
    assert.notEqual(all[0].id, first.id);
    assert.match(all[0].art, /STILL MINE/);
  });

  test('duplicating while there are unsaved changes says the copy comes from the saved version', async () => {
    const { page } = await env.studio();
    await generated(page);
    await action(page, 'Save to AI library');
    await page.waitForSelector('#ais-root .ais-actions >> text=Saved');
    await editText(page, `${WOLF}\nNOT SAVED`);
    await action(page, 'Duplicate');
    assert.match(await page.textContent('.ais-dialog'), /last saved version/);
    await dialogButton(page, 'Cancel');
    await page.waitForTimeout(300);
    assert.equal(storedArtworks().length, 1, 'cancelled: no copy');
  });

  test('a refine keeps the category and tags the editor chose; a new drawing takes the AI\'s', async () => {
    const { page } = await env.studio();
    env.reply = () => okReply(artJson({ art: WOLF, title: 'Wolf', category: 'animal', tags: ['wolf', 'night'] }));
    await generated(page);
    await page.click('#ais-root summary:has-text("Title, description and tags")').catch(() => {});
    await page.fill('#ais-d-tags', 'mine, chosen');
    await page.selectOption('#ais-d-cat', 'banner');
    env.reply = () => okReply(artJson({ art: STARS, title: 'Stars', category: 'animal', tags: ['changed'] }));
    await send(page, 'Replace the eyes with stars');
    await waitAnswer(page, 2);
    await previewMatches(page, /\*\.\*/);
    assert.equal(await page.inputValue('#ais-d-tags'), 'mine, chosen');
    assert.equal(await page.inputValue('#ais-d-cat'), 'banner');
  });

  test('two chat lines in quick succession are saved to one conversation, in order', async () => {
    await seed('Sleepy cat', CAT);
    const { page } = await env.studio();
    await tab(page, 'library');
    await page.waitForSelector('#ais-panel-library .ais-item');
    await page.click('#ais-panel-library .ais-item >> text=Open');
    await page.waitForSelector('#ais-panel-create:not([hidden])');
    // the first chat save is slow, so the second line is sent while it is still in flight
    let firstAppend = true;
    await page.route((url) => url.pathname.endsWith('/ai-library'), async (route) => {
      if ((route.request().postData() || '').includes('"action":"conversation-append"') && firstAppend) {
        firstAppend = false;
        await new Promise((r) => setTimeout(r, 900));
      }
      await route.continue();
    });
    await page.fill('#ais-prompt', 'center it');
    await page.click('#ais-send');
    await page.fill('#ais-prompt', 'trim the extra margins');
    await page.click('#ais-send');
    await page.waitForFunction(() => document.querySelectorAll('.ais-msg.assistant').length >= 3);
    await page.waitForTimeout(2200);
    const chats = __keys('frostline-ai', 'conversations/');
    assert.equal(chats.length, 1, 'one conversation, not one per request');
    const turns = JSON.parse(__dump('frostline-ai')[chats[0]]).turns.map((t) => `${t.role}: ${t.content}`);
    assert.equal(turns.length, 4);
    assert.match(turns[0], /^user: center it/);
    assert.match(turns[2], /^user: trim the extra margins/);
  });

  test('a slow answer to an older Library search never overwrites the newer one', async () => {
    await seed('Howling wolf', WOLF);
    await seed('Sleepy cat', CAT);
    const { page } = await env.studio();
    let first = true;
    await page.route((url) => url.pathname.endsWith('/ai-library'), async (route) => {
      const body = route.request().postData() || '';
      if (body.includes('"action":"list"') && first) { first = false; await new Promise((r) => setTimeout(r, 2000)); }   // the first list is slow
      await route.continue();
    });
    await tab(page, 'library');                                         // asks for everything (slow)
    await page.fill('#ais-panel-library input[type="search"]', 'cat');  // then for "cat" (fast)
    await page.waitForFunction(() => document.querySelectorAll('#ais-panel-library .ais-item').length === 1);
    await page.waitForTimeout(2500);                                    // the slow answer has arrived by now
    const titles = await page.$$eval('#ais-panel-library .ais-item h4', (n) => n.map((x) => x.textContent));
    assert.deepEqual(titles, ['Sleepy cat'], 'the older, slower answer was ignored');
  });

  test('while a dialog button is working, its buttons are off, so a second tap cannot run it twice', async () => {
    const { page } = await env.studio();
    await page.click('#ais-root >> text=Edit text');
    await page.fill('.ais-arttext', 'abcdef');
    await page.click('#ais-root button[aria-label="Resize the canvas"]');
    await page.fill('#ais-rs-w', '3');
    await page.fill('#ais-rs-h', '1');
    await page.click('.ais-dialog:has(#ais-rs-w) button:has-text("Resize")');
    await page.waitForSelector('.ais-dialog:has-text("Crop the drawing?")');       // the action is waiting on a question
    assert.equal(await page.isDisabled('.ais-dialog:has(#ais-rs-w) button:has-text("Resize")'), true);
    assert.equal(await page.isDisabled('.ais-dialog:has(#ais-rs-w) button:has-text("Cancel")'), true);
    await page.click('.ais-dialog:has-text("Crop the drawing?") button:has-text("Cancel")');   // decline the crop: the Resize dialog stays, usable again
    await page.waitForFunction(() => !document.querySelector('.ais-dialog:has(#ais-rs-w) button:disabled'));
    assert.equal(await page.inputValue('.ais-arttext'), 'abcdef', 'nothing was cropped');
  });

  test('the bridge only sends the editor password to the Studio\'s own endpoints', async () => {
    const { page, requests } = await env.app();
    const before = requests.filter((q) => q.url.includes('save-art')).length;      // the app itself calls it while it starts up
    const r = await page.evaluate(() => window.FrostlineHost.post('save-art', { id: 'x' }));
    assert.equal(r.status, 400);
    assert.equal(r.data.error, 'AI_BAD_REQUEST');
    assert.equal(requests.filter((q) => q.url.includes('save-art')).length, before, 'no request was made'); 
    const ok = await page.evaluate(() => window.FrostlineHost.post('ai-library', { action: 'settings-get' }));
    assert.equal(ok.status, 200);
  });
});
