// The tab list on the server: save-tags + get-art, run for real against the in-memory store.
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/*.test.mjs

import { describe, test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { __dump, __seed, __reset } from './_helpers/blobs-stand-in.mjs';
import { PASSWORD, LEGACY_TABS, resetBackend } from './harness.mjs';

const { handler: saveTags } = await import('../../netlify/functions/save-tags.js');
const { handler: getArt } = await import('../../netlify/functions/get-art.js');

const call = async (handler, { method = 'POST', body, auth = PASSWORD } = {}) => {
  const res = await handler({
    httpMethod: method,
    headers: auth ? { authorization: `Bearer ${auth}` } : {},
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let json = null;
  try { json = res.body ? JSON.parse(res.body) : null; } catch { /* not JSON */ }
  return { status: res.statusCode, json };
};
const stored = () => __dump('frostline')['config/theme-tags'];
const themeTags = async () => (await call(getArt, { method: 'GET', auth: null })).json.themeTags;

describe('get-art: the tab list', () => {
  beforeEach(() => resetBackend());

  test('no tab record at all → null (the app shows just "All")', async () => {
    assert.equal(await themeTags(), null);
  });

  test('the OLD unversioned list reads as erased — the old tabs are not brought back', async () => {
    resetBackend({ tabs: LEGACY_TABS });
    assert.deepEqual(await themeTags(), []);
    // …and nothing was rewritten or removed: the old record is still there, untouched
    assert.deepEqual(JSON.parse(stored()), LEGACY_TABS);
  });

  test('a saved list ({ v: 2, tags }) is returned as a plain array — the response shape is unchanged', async () => {
    resetBackend({ tabs: { v: 2, tags: ['sign cat', 'love'] } });
    assert.deepEqual(await themeTags(), ['sign cat', 'love']);
  });

  test('a saved EMPTY list is a real answer: no tabs', async () => {
    resetBackend({ tabs: { v: 2, tags: [] } });
    assert.deepEqual(await themeTags(), []);
  });

  test('unreadable or unknown records are treated as no list, never an error', async () => {
    for (const raw of ['{not json', '"love"', '{"v":3,"tags":["x"]}', '{"v":2,"tags":"love"}', '42']) {
      resetBackend({ tabs: raw });
      const r = await call(getArt, { method: 'GET', auth: null });
      assert.equal(r.status, 200, raw);
      assert.equal(r.json.themeTags, null, raw);
      assert.ok(r.json.library.length > 0, 'the art still loads');
    }
  });

  test('non-text entries inside a saved list are dropped', async () => {
    resetBackend({ tabs: { v: 2, tags: ['love', 5, null, 'cats'] } });
    assert.deepEqual(await themeTags(), ['love', 'cats']);
  });
});

describe('save-tags', () => {
  beforeEach(() => resetBackend({ tabs: LEGACY_TABS }));

  test('an empty list is allowed and leaves "All" alone (start fresh)', async () => {
    const r = await call(saveTags, { body: { tags: [] } });
    assert.equal(r.status, 200);
    assert.deepEqual(r.json.tags, []);
    assert.deepEqual(JSON.parse(stored()), { v: 2, tags: [] });
    assert.deepEqual(await themeTags(), []);
  });

  test('tabs are saved in order, lowercase, single-spaced, without duplicates', async () => {
    const r = await call(saveTags, { body: { tags: ['  Sign   Cat ', 'LOVE', 'sign cat', 'animals'] } });
    assert.equal(r.status, 200);
    assert.deepEqual(r.json.tags, ['sign cat', 'love', 'animals']);
    assert.deepEqual(JSON.parse(stored()), { v: 2, tags: ['sign cat', 'love', 'animals'] });
    assert.deepEqual(await themeTags(), ['sign cat', 'love', 'animals']);
  });

  test('a new list replaces the old tab list completely', async () => {
    await call(saveTags, { body: { tags: ['one'] } });
    await call(saveTags, { body: { tags: ['two', 'three'] } });
    assert.deepEqual(await themeTags(), ['two', 'three']);
  });

  test('bad lists are refused and change nothing', async () => {
    const before = stored();
    const tooMany = Array.from({ length: 41 }, (_, i) => `tab ${i}`);
    for (const tags of [undefined, 'love', { 0: 'x' }, tooMany, ['all'], ['ALL'], [''], ['   '], ['has,comma'], ['x'.repeat(25)], [5], ['ok', null]]) {
      const r = await call(saveTags, { body: { tags } });
      assert.equal(r.status, 400, JSON.stringify(tags)?.slice(0, 60));
    }
    assert.equal(stored(), before, 'a refused request must not touch the stored list');
  });

  test('exactly 40 tabs is fine', async () => {
    const forty = Array.from({ length: 40 }, (_, i) => `tab ${i}`);
    assert.equal((await call(saveTags, { body: { tags: forty } })).status, 200);
    assert.equal((await themeTags()).length, 40);
  });

  test('only the signed-in editor can change the list', async () => {
    const before = stored();
    assert.equal((await call(saveTags, { body: { tags: ['x'] }, auth: null })).status, 401);
    assert.equal((await call(saveTags, { body: { tags: ['x'] }, auth: 'wrong' })).status, 401);
    assert.equal((await call(saveTags, { method: 'GET' })).status, 405);
    assert.equal(stored(), before);
  });

  test('a storage failure is reported, not swallowed', async () => {
    const { __failNext } = await import('./_helpers/blobs-stand-in.mjs');
    __failNext({ op: 'set', prefix: 'config/theme-tags' });
    const r = await call(saveTags, { body: { tags: ['x'] } });
    assert.equal(r.status, 500);
  });
});

test('a fresh start survives the whole round trip: erase → add a tab → read it back', async () => {
  resetBackend({ tabs: LEGACY_TABS });
  assert.deepEqual(await themeTags(), [], 'the old tabs are gone from the first read');
  await call(saveTags, { body: { tags: ['sign cat'] } });
  assert.deepEqual(await themeTags(), ['sign cat']);
  __seed('frostline', 'piece/extra', JSON.stringify({ id: 'extra', title: 'x', tags: ['sign cat'], art: 'x', width: 1, height: 1 }));
  const r = await call(getArt, { method: 'GET', auth: null });
  assert.ok(r.json.library.some((p) => p.id === 'extra'));
  __reset();
});
