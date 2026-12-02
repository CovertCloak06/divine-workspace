// The AI library, in a real browser against the real functions.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import { uiSuite, test, okReply, artJson, PASSWORD } from './harness.mjs';
import { __dump, __keys, __writesBy } from '../ai/_helpers/blobs-stand-in.mjs';
import { handler as library } from '../../netlify/functions/ai-library.js';
import { call } from '../ai/_helpers/functions.mjs';

const WOLF = '  /\\_/\\\n ( o.o )\n  > ^ <';
const CAT = ' /\\_/\\\n( -.- )\n > ~ <';
const lib = (action, args = {}) => call(library, { body: { action, ...args } });
const seed = async (title, art = WOLF, extra = {}) => (await lib('save', { artwork: { title, art, category: 'animal', tags: [title.toLowerCase()], mode: 'ascii', ...extra } })).json.artwork;

const send = async (page, text) => { await page.fill('#ais-prompt', text); await page.click('#ais-send'); };
const waitAnswer = (page, n = 1) => page.waitForFunction((k) => document.querySelectorAll('.ais-msg.assistant').length >= k, n, { timeout: 20000 });
const toast = (page) => page.waitForSelector('#session-toast.show', { timeout: 5000 }).then(() => page.textContent('#session-toast'));
const tab = async (page, name) => { await page.click(`#ais-tab-${name}`); await page.waitForSelector(`#ais-panel-${name}:not([hidden])`); };
const action = (page, text) => page.click(`#ais-root .ais-actions >> text=${text}`);
const items = (page) => page.$$eval('#ais-panel-library .ais-item h4', (n) => n.map((x) => x.textContent));
const waitItems = (page, n) => page.waitForFunction((k) => document.querySelectorAll('#ais-panel-library .ais-item').length === k, n, { timeout: 8000 });
const waitToastGone = (page) => page.waitForFunction(() => !document.querySelector('#session-toast.show'), null, { timeout: 5000 });

uiSuite('AI library: save, find, keep safe', (env) => {
  test('save: stored in the AI library only, shown in Library, and still there after a reload', async () => {
    const { page } = await env.studio();
    await send(page, 'a howling wolf');
    await waitAnswer(page);
    await action(page, 'Save to AI library');
    assert.equal(await toast(page), 'Saved to your AI library.');
    const keys = __keys('frostline-ai', 'artwork/');
    assert.equal(keys.length, 1);
    const rec = JSON.parse(__dump('frostline-ai')[keys[0]]);
    assert.equal(rec.art, WOLF);
    assert.equal(rec.wos.basis, 'heuristic');
    assert.equal(rec.verification.state, 'unverified');
    assert.equal(rec.source.kind, 'generate');
    assert.equal(rec.source.prompt, 'a howling wolf');
    assert.deepEqual(__writesBy('frostline', 'ai-'), [], 'the gallery store was not touched');
    await page.waitForSelector('#ais-root .ais-actions >> text=Saved');

    await tab(page, 'library');
    await waitItems(page, 1);
    assert.deepEqual(await items(page), ['Wolf']);

    await page.reload();
    await page.waitForSelector('body.editor');
    await page.click('#hamburger');
    await page.click('#drawer-ai-btn');
    await page.waitForSelector('#ais-root:not([hidden])');
    await tab(page, 'library');
    await waitItems(page, 1);
    assert.deepEqual(await items(page), ['Wolf'], 'it lives on the server, not in the browser');
  });

  test('an artwork with no title asks for one instead of saving "Untitled"', async () => {
    const { page } = await env.studio();
    await page.click('#ais-root >> text=Edit text');
    await page.fill('.ais-arttext', 'hand drawn');
    await action(page, 'Save to AI library');
    await page.waitForSelector('.ais-dialog:has-text("Name this artwork")');
    await page.fill('#ais-prompt-field', 'My doodle');
    await page.click('.ais-dialog button:has-text("Save")');
    assert.equal(await toast(page), 'Saved to your AI library.');
    assert.equal(JSON.parse(__dump('frostline-ai')[__keys('frostline-ai', 'artwork/')[0]]).title, 'My doodle');
  });

  test('search, filters, favourites, duplicate and delete (with confirmation) act on ONE artwork at a time', async () => {
    const wolf = await seed('Wolf');
    const cat = await seed('Cat', CAT);
    await seed('Banner', '╔═╗', { category: 'banner' });
    const { page } = await env.studio();
    await tab(page, 'library');
    await waitItems(page, 3);

    await page.fill('#ais-panel-library input[type=search]', 'cat');
    await waitItems(page, 1);
    assert.deepEqual(await items(page), ['Cat']);
    await page.fill('#ais-panel-library input[type=search]', '');
    await waitItems(page, 3);

    await page.selectOption('#ais-panel-library select', 'banner');
    await waitItems(page, 1);
    await page.selectOption('#ais-panel-library select', '');
    await waitItems(page, 3);

    await page.click(`#ais-panel-library button[aria-label="Add to favourites"] >> nth=0`);
    await page.click('#ais-panel-library .ais-qchip:has-text("Favourites")');
    await waitItems(page, 1);
    await page.click('#ais-panel-library .ais-qchip:has-text("All")');
    await waitItems(page, 3);

    // duplicate
    await page.click('#ais-panel-library button[aria-label="Duplicate Cat"]');
    await waitItems(page, 4);
    assert.ok((await items(page)).includes('Cat (copy)'));

    // delete: cancel keeps everything
    await page.click('#ais-panel-library button[aria-label="Delete Cat"]');
    await page.waitForSelector('.ais-dialog:has-text("Delete")');
    assert.match(await page.textContent('.ais-dialog'), /Frostline gallery is not touched/);
    await page.click('.ais-dialog button:has-text("Cancel")');
    assert.equal((await items(page)).length, 4);
    // delete: confirm removes only that one
    await page.click('#ais-panel-library button[aria-label="Delete Cat"]');
    await page.click('.ais-dialog button:has-text("Delete it")');
    await waitItems(page, 3);
    assert.ok(!(await items(page)).includes('Cat'));
    assert.ok((await items(page)).includes('Cat (copy)') && (await items(page)).includes('Wolf'));
    assert.equal((await lib('get', { id: wolf.id })).status, 200);
    assert.equal((await lib('get', { id: cat.id })).status, 404);
    assert.deepEqual(__writesBy('frostline', 'ai-'), []);
  });

  test('Open loads an artwork into Create with its tools; Copy puts the NBSP-safe text on the clipboard', async () => {
    const a = await seed('Wolf');
    const { page } = await env.studio();
    await tab(page, 'library');
    await waitItems(page, 1);
    await page.click('#ais-panel-library button[aria-label="Copy Wolf"]');
    await page.waitForFunction(async () => (await navigator.clipboard.readText()).length > 0, null, { timeout: 5000 });
    const clip = await page.evaluate(() => navigator.clipboard.readText());
    assert.equal(clip, WOLF.replace(/ /g, '\u{A0}'), 'copied exactly as the gallery copies it');
    await page.click('#ais-panel-library .ais-item >> text=Open');
    await page.waitForSelector('#ais-panel-create:not([hidden])');
    await page.waitForSelector('.ais-arthost .art-freeze-pre');
    assert.match(await page.textContent('.ais-msg.assistant'), /Opened “Wolf”/);
    assert.ok(await page.locator('#ais-root .ais-actions >> text=History').count());
    assert.equal(a.id.startsWith('ai-'), true);
  });

  test('history: every real change is a version, Restore brings one back as a NEW version', async () => {
    await seed('Wolf');
    const { page } = await env.studio();
    await tab(page, 'library');
    await waitItems(page, 1);
    await page.click('#ais-panel-library .ais-item >> text=Open');
    await page.waitForSelector('.ais-arthost .art-freeze-pre');
    await page.click('#ais-root >> text=Edit text');
    await page.fill('.ais-arttext', `${WOLF}\n  ~~~~`);
    await action(page, 'Save to AI library');
    await toast(page);
    await action(page, 'History');
    await page.waitForSelector('.ais-dialog:has-text("Version history")');
    assert.deepEqual(await page.$$eval('.ais-dialog .ais-pick b', (n) => n.map((x) => x.textContent)), ['Version 2', 'Version 1']);
    await page.click('.ais-dialog .ais-pick:has-text("Version 1") >> text=Restore');
    await page.waitForFunction(() => /Restored version 1/.test(document.querySelector('#session-toast').textContent));
    const rec = JSON.parse(__dump('frostline-ai')[__keys('frostline-ai', 'artwork/')[0]]);
    assert.equal(rec.art, WOLF);
    assert.equal(rec.revision, 3, 'a restore is a new version, so nothing is ever lost');
    assert.equal(__keys('frostline-ai', 'revisions/').length, 3);
  });

  test('"tested in game" is bound to the exact text: editing the art withdraws it', async () => {
    await seed('Wolf');
    const { page } = await env.studio();
    await tab(page, 'library');
    await waitItems(page, 1);
    await page.click('#ais-panel-library .ais-item >> text=Open');
    await page.waitForSelector('.ais-arthost .art-freeze-pre');
    assert.match(await page.textContent('.ais-badges'), /Not tested in game/);
    await action(page, 'Mark tested in game');
    await page.waitForSelector('.ais-dialog:has-text("Mark as tested")');
    assert.match(await page.textContent('.ais-dialog'), /only vouches for this exact text/);
    await page.click('.ais-dialog button:has-text("Yes, I tested it")');
    await page.waitForSelector('.ais-badge:has-text("Tested in game by you")');
    await waitToastGone(page);
    await tab(page, 'library');
    assert.ok(await page.locator('#ais-panel-library .ais-badge:has-text("Tested")').count());
    await tab(page, 'create');
    await page.click('#ais-root >> text=Edit text');
    await page.fill('.ais-arttext', `${WOLF}\n!`);
    await action(page, 'Save to AI library');
    await page.waitForSelector('.ais-badge:has-text("Not tested in game")');
    assert.equal(JSON.parse(__dump('frostline-ai')[__keys('frostline-ai', 'artwork/')[0]]).verification.state, 'unverified');
  });

  test('editing the same artwork on two devices: the second save is not allowed to clobber the first', async () => {
    const a = await seed('Wolf');
    const { page } = await env.studio();
    await tab(page, 'library');
    await waitItems(page, 1);
    await page.click('#ais-panel-library .ais-item >> text=Open');
    await page.waitForSelector('.ais-arthost .art-freeze-pre');
    // "another device" saves a change first
    await lib('save', { artwork: { id: a.id, title: 'Wolf from the other phone', art: 'other', category: 'animal', tags: [], mode: 'ascii' }, expectedVersion: 1 });
    await page.click('#ais-root >> text=Edit text');
    await page.fill('.ais-arttext', 'my version');
    await action(page, 'Save to AI library');
    await page.waitForSelector('.ais-dialog:has-text("Changed somewhere else")');
    assert.equal(JSON.parse(__dump('frostline-ai')[`artwork/${a.id}`]).art, 'other', 'nothing was overwritten while the dialog was open');
    await page.click('.ais-dialog button:has-text("Save as copy")');
    await toast(page);
    assert.equal(__keys('frostline-ai', 'artwork/').length, 2);
    assert.equal(JSON.parse(__dump('frostline-ai')[`artwork/${a.id}`]).art, 'other', 'the other device\'s work is intact');
  });

  test('chats are kept: reopen one from the Library and carry on', async () => {
    const { page } = await env.studio();
    await send(page, 'a howling wolf');
    await waitAnswer(page);
    await env.server.settle();
    await page.click('#ais-root >> text=New');
    await page.click('.ais-dialog button:has-text("Start over")');      // the wolf is unsaved, so it asks first
    await page.waitForFunction(() => document.querySelectorAll('.ais-msg').length === 0);
    await tab(page, 'library');
    await page.click('#ais-chats-toggle');
    await page.waitForSelector('#ais-panel-library .ais-item:has-text("a howling wolf")');
    assert.match(await page.textContent('#ais-panel-library .ais-item'), /2 messages/);
    await page.click('#ais-panel-library .ais-item >> text=Open');
    await page.waitForSelector('#ais-panel-create:not([hidden])');
    assert.equal(await page.locator('.ais-msg').count(), 2);
    assert.match(await page.textContent('.ais-msg.user'), /a howling wolf/);
    await tab(page, 'library');                       // the Library remembers it was showing Chats
    await page.waitForSelector('#ais-panel-library .ais-item:has-text("a howling wolf")');
    await page.click('#ais-panel-library button[aria-label^="Delete chat"]');
    await page.click('.ais-dialog button:has-text("Delete chat")');
    await page.waitForSelector('#ais-panel-library .ais-empty');
    assert.equal(__keys('frostline-ai', 'conversations/').length, 0);
  });

  test('independent backup: download everything, lose it, restore it from the file', async () => {
    const a = await seed('Wolf');
    await seed('Cat', CAT);
    await lib('favorite', { id: a.id, value: true });
    await lib('verify', { id: a.id, state: 'verified', note: 'ok' });
    await lib('profile-save', { profile: { name: 'Cute', notes: 'round' } });
    const { page } = await env.studio();
    await tab(page, 'library');
    await waitItems(page, 2);

    const [download] = await Promise.all([page.waitForEvent('download'), page.click('#ais-backup')]);
    assert.match(download.suggestedFilename(), /^frostline-ai-backup-\d{4}-\d{2}-\d{2}\.json$/);
    const file = await download.path();
    const bundle = JSON.parse(fs.readFileSync(file, 'utf8'));
    assert.equal(bundle.format, 'frostline-ai-backup');
    assert.equal(bundle.artwork.length, 2);
    assert.equal(bundle.profiles[0].name, 'Cute');
    assert.deepEqual(bundle.favorites, [a.id]);
    assert.ok(!JSON.stringify(bundle).includes(PASSWORD));
    await page.waitForFunction(() => /Saved 2 artworks/.test(document.querySelector('#ais-panel-library .ais-card .ais-hint').textContent));

    // total loss
    for (const k of __keys('frostline-ai')) await (await import('@netlify/blobs')).getStore('frostline-ai').delete(k);
    await page.click('#ais-tab-styles');
    await tab(page, 'library');
    await page.waitForSelector('#ais-panel-library .ais-empty');

    await page.setInputFiles('#ais-panel-library input[type=file]', file);
    await page.waitForSelector('.ais-dialog:has-text("Restore this backup?")');
    assert.match(await page.textContent('.ais-dialog'), /2 artworks/);
    await page.click('.ais-dialog button:has-text("Restore")');
    await waitItems(page, 2);
    assert.deepEqual((await items(page)).sort(), ['Cat', 'Wolf']);
    assert.equal((await lib('get', { id: a.id })).json.favorite, true);
    assert.equal((await lib('get', { id: a.id })).json.artwork.verification.state, 'verified');
    assert.equal((await lib('profile-list')).json.items.length, 1);
    assert.deepEqual(__writesBy('frostline', 'ai-'), []);
  });

  test('a file that is not a backup is refused without touching anything', async () => {
    await seed('Wolf');
    const { page } = await env.studio();
    await tab(page, 'library');
    await waitItems(page, 1);
    const before = JSON.stringify(__dump('frostline-ai'));
    await page.setInputFiles('#ais-panel-library input[type=file]', { name: 'notes.json', mimeType: 'application/json', buffer: Buffer.from('{"hello":"world"}') });
    await page.waitForFunction(() => /not a Frostline AI Studio backup/.test(document.querySelector('#ais-panel-library .ais-card .ais-hint').textContent));
    await page.setInputFiles('#ais-panel-library input[type=file]', { name: 'junk.json', mimeType: 'application/json', buffer: Buffer.from('not json at all') });
    await page.waitForFunction(() => /could not be read/.test(document.querySelector('#ais-panel-library .ais-card .ais-hint').textContent));
    assert.equal(JSON.stringify(__dump('frostline-ai')), before);
  });
});
