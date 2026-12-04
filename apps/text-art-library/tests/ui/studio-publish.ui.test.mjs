// Publishing: the Studio never writes to the gallery. It opens the EXISTING editor,
// pre-filled, and the editor's own Save button (the app's established path) does
// the publishing. These tests drive that whole hand-off in a real browser against
// the real save-art function.

import assert from 'node:assert/strict';
import { uiSuite, test, okReply, artJson } from './harness.mjs';
import { __dump, __keys, __writesBy, writes } from '../ai/_helpers/blobs-stand-in.mjs';

const WOLF = '  /\\_/\\\n ( o.o )\n  > ^ <';
const send = async (page, text) => { await page.fill('#ais-prompt', text); await page.click('#ais-send'); };
const waitAnswer = (page, n = 1) => page.waitForFunction((k) => document.querySelectorAll('.ais-msg.assistant').length >= k, n, { timeout: 20000 });
const action = (page, text) => page.click(`#ais-root .ais-actions >> text=${text}`);
const dialogBtn = (page, label) => page.click(`.ais-dialog button:has-text("${label}")`);
const editorOpen = (page) => page.evaluate(() => document.getElementById('edit').classList.contains('open'));
/* The existing app seeds its bundled library into the store on an editor's first load
 * (through its own save-art), so "new gallery pieces" means: new since that settled. */
const pieceKeys = () => new Set(__keys('frostline', 'piece/'));
async function settledPieces(page) {
  let last = -1;
  for (let i = 0; i < 40; i++) {
    const n = pieceKeys().size;
    if (n === last) return pieceKeys();
    last = n;
    await page.waitForTimeout(200);
  }
  return pieceKeys();
}
const newPieces = (before) => [...pieceKeys()].filter((k) => !before.has(k));
const aiArtworks = () => __keys('frostline-ai', 'artwork/').map((k) => JSON.parse(__dump('frostline-ai')[k]));

async function generated(env) {
  env.reply = () => okReply(artJson({ title: 'Howling wolf', tags: ['wolf', 'night'] }));
  const a = await env.studio();
  await send(a.page, 'a howling wolf');
  await waitAnswer(a.page);
  await a.page.waitForSelector('.ais-arthost .art-freeze-pre');
  a.before = await settledPieces(a.page);
  return a;
}

uiSuite('Publishing goes through the existing editor', (env) => {
  test('Publish asks first; cancelling does nothing at all', async () => {
    const { page } = await generated(env);
    const before = writes.length;
    await action(page, 'Publish');
    await page.waitForSelector('.ais-dialog:has-text("Publish to the Frostline gallery?")');
    const text = await page.textContent('.ais-dialog');
    assert.match(text, /Nothing is public until you press Save there/);
    assert.match(text, /starts as a Draft/);
    await dialogBtn(page, 'Cancel');
    assert.equal(await editorOpen(page), false);
    assert.equal(aiArtworks().length, 0, 'not even a copy was kept');
    assert.equal(writes.length, before, 'nothing was written anywhere');
  });

  test('confirming opens the real editor pre-filled as a Draft; closing it unsaved publishes nothing', async () => {
    const { page, before } = await generated(env);
    await action(page, 'Publish');
    await dialogBtn(page, 'Open the editor');
    await page.waitForFunction(() => document.getElementById('edit').classList.contains('open'));
    assert.equal(await page.inputValue('#edit-title-input'), 'Howling wolf');
    assert.equal(await page.inputValue('#edit-tags-input'), 'wolf, night');
    assert.equal(await page.inputValue('#edit-art-input'), WOLF);
    assert.equal(await page.getAttribute('.status-opt[data-status="draft"]', 'aria-pressed'), 'true', 'it starts as a Draft');
    assert.equal(aiArtworks().length, 1, 'the AI library kept its own copy first');

    await page.click('#edit-cancel');
    await page.waitForFunction(() => !document.getElementById('edit').classList.contains('open'));
    await page.waitForFunction(() => /Not published/.test(document.getElementById('session-toast').textContent));
    assert.deepEqual(newPieces(before), [], 'the gallery got nothing');
    assert.equal(aiArtworks()[0].publishedPieceId, null);
  });

  test('pressing Save in the editor publishes through the app\'s own path, and the Studio records the link', async () => {
    const { page, before } = await generated(env);
    await action(page, 'Publish');
    await dialogBtn(page, 'Open the editor');
    await page.waitForFunction(() => document.getElementById('edit').classList.contains('open'));
    await page.click('#edit-save');
    await page.waitForSelector('#save-sheet.open');
    await page.click('#save-confirm');
    await page.waitForFunction(() => !document.getElementById('edit').classList.contains('open'), null, { timeout: 10000 });
    await page.waitForFunction(() => /Saved to the Frostline library/.test(document.getElementById('session-toast').textContent), null, { timeout: 10000 });

    const keys = newPieces(before);
    assert.equal(keys.length, 1, 'exactly one new gallery piece');
    const piece = JSON.parse(__dump('frostline')[keys[0]]);
    assert.match(piece.id, /^user-/);
    assert.equal(piece.title, 'Howling wolf');
    assert.deepEqual(piece.tags, ['wolf', 'night']);
    assert.equal(piece.draft, true, 'a Draft until the editor switches it on');
    assert.equal(piece.wosVerified, false);
    assert.equal(piece.art, WOLF.replace(/ /g, '\u{A0}'), 'saved the way the editor saves: spaces become NBSP');
    assert.ok(!piece.art.includes(' '));
    const w = writes.filter((x) => x.store === 'frostline' && x.key === keys[0]);
    assert.ok(w.length && w.every((x) => x.fn === 'save-art'), 'written by the existing save-art function');
    assert.deepEqual(__writesBy('frostline', 'ai-'), [], 'and by no AI function');

    const ai = aiArtworks()[0];
    assert.equal(ai.publishedPieceId, piece.id, 'the AI library notes which gallery piece it became');
    await page.waitForSelector('#ais-root .ais-badge:has-text("Published")');
    await page.click('#ais-tab-library');
    await page.waitForSelector('#ais-panel-library .ais-badge:has-text("Published")');
  });

  test('"Open in editor" is the same hand-off without the AI-library copy or the link', async () => {
    const { page, before } = await generated(env);
    await action(page, 'Open in editor');
    await page.waitForFunction(() => document.getElementById('edit').classList.contains('open'));
    assert.equal(await page.inputValue('#edit-art-input'), WOLF);
    assert.equal(aiArtworks().length, 0, 'nothing was saved to the AI library');
    await page.click('#edit-cancel');
    await page.waitForFunction(() => /closed the editor without saving/i.test(document.getElementById('session-toast').textContent));
    assert.deepEqual(newPieces(before), []);
  });

  test('an unfinished new piece already in the editor is never replaced silently', async () => {
    const { page } = await generated(env);
    await page.evaluate(() => localStorage.setItem('frostline:drafts:v1', JSON.stringify({ new: { title: 'My unfinished dragon', tags: '', art: 'old work', ts: Date.now() } })));
    const asked = [];
    page.on('dialog', async (d) => { asked.push(d.message()); await d.dismiss(); });
    await action(page, 'Open in editor');
    await page.waitForFunction(() => true);
    await page.waitForTimeout(300);
    assert.equal(asked.length, 1);
    assert.match(asked[0], /unfinished new piece/);
    assert.equal(await editorOpen(page), false, 'declining leaves the editor closed');
    assert.match(await page.evaluate(() => localStorage.getItem('frostline:drafts:v1')), /My unfinished dragon/, 'and the old draft is intact');
  });

  test('the Studio stays underneath: after the editor closes you are back where you were', async () => {
    const { page } = await generated(env);
    await action(page, 'Open in editor');
    await page.waitForFunction(() => document.getElementById('edit').classList.contains('open'));
    const z = await page.evaluate(() => ({ studio: +getComputedStyle(document.getElementById('ais-root')).zIndex, editor: +getComputedStyle(document.getElementById('edit')).zIndex }));
    assert.ok(z.editor > z.studio, `editor (${z.editor}) is above the Studio (${z.studio})`);
    await page.click('#edit-cancel');
    await page.waitForFunction(() => !document.getElementById('edit').classList.contains('open'));
    assert.equal(await page.isVisible('#ais-root'), true);
    assert.equal(await page.locator('.ais-arthost .art-freeze-pre').count(), 1, 'the artwork is still on screen');
  });
});
