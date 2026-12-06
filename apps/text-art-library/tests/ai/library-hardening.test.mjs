// AI library behaviour added in review: stale writes are refused for verification and
// publishing marks, housekeeping failures do not undo a save, titles keep their suffix,
// the revision counter stays in order, and restoring a backup never loses data quietly.

import test, { beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { handler as library } from '../../netlify/functions/ai-library.js';
import { dispatch } from '../../netlify/functions/_ai/library.js';
import { KEY as K } from '../../netlify/functions/_ai/store.js';
import { MAX_REVISIONS, MAX_REVISION_NUMBER, IMPORT_NOTE } from '../../netlify/functions/_ai/records.js';
import { aiStore } from '../../netlify/functions/_ai/store.js';
import { __keys, __dump, __failNext, __serveStale } from './_helpers/blobs-stand-in.mjs';
import { call, setEnv, resetAll } from './_helpers/functions.mjs';

const GRIN = '\u{1F600}';
const act = (action, body = {}) => call(library, { body: { action, ...body } });
const art = (over = {}) => ({ title: 'Wolf', art: ' /\\_/\\\n( o.o )', category: 'animal', ...over });
const save = async (over, extra = {}) => (await act('save', { artwork: art(over), ...extra })).json.artwork;

beforeEach(() => {
  resetAll();
  setEnv();
});

/* ------------------------------------------------------- stale verification marks */

test('verifying or marking as published a version that has since changed is refused, not applied to the wrong text', async () => {
  const a = await save();
  const edited = (await act('save', { artwork: { ...art({ art: 'changed\ntext' }), id: a.id }, expectedVersion: a.version })).json.artwork;
  assert.equal(edited.version, a.version + 1);

  const stale = await act('verify', { id: a.id, state: 'verified', expectedVersion: a.version });
  assert.equal(stale.status, 409);
  assert.equal(stale.json.error, 'AI_CONFLICT');
  assert.equal(stale.json.details.current.version, edited.version, 'the reply carries the current record');
  assert.equal((await act('get', { id: a.id })).json.artwork.verification.state, 'unverified', 'nothing was changed');

  const staleMark = await act('mark-published', { id: a.id, pieceId: 'piece-1', expectedVersion: a.version });
  assert.equal(staleMark.status, 409);
  assert.equal((await act('get', { id: a.id })).json.artwork.publishedPieceId, null);

  const ok = await act('verify', { id: a.id, state: 'verified', note: 'pasted in game', expectedVersion: edited.version });
  assert.equal(ok.status, 200);
  assert.equal(ok.json.artwork.verification.state, 'verified');
  assert.equal(ok.json.artwork.verification.artHash, edited.artHash, 'bound to the text that was current');
  const marked = await act('mark-published', { id: a.id, pieceId: 'piece-1', expectedVersion: ok.json.artwork.version });
  assert.equal(marked.status, 200);
  assert.equal(marked.json.artwork.publishedPieceId, 'piece-1');
});

test('the version check is optional for callers that do not send one, and strict about what it accepts', async () => {
  const a = await save();
  assert.equal((await act('verify', { id: a.id, state: 'verified' })).status, 200);
  assert.equal((await act('mark-published', { id: a.id, pieceId: 'piece-2' })).status, 200);
  assert.equal((await act('verify', { id: a.id, state: 'verified', expectedVersion: 'abc' })).status, 400);
  assert.equal((await act('verify', { id: a.id, state: 'verified', expectedVersion: 1.5 })).status, 400);
});

/* -------------------------------------------------- housekeeping after a save */

test('a failure while tidying old revisions does not turn a completed save into an error', async () => {
  const a = await save();
  __failNext({ op: 'list', prefix: 'revisions/', times: 1 });
  const res = await act('save', { artwork: { ...art({ art: 'edited' }), id: a.id }, expectedVersion: a.version });
  assert.equal(res.status, 200, 'the editor is told the save worked, because it did');
  const stored = (await act('get', { id: a.id })).json.artwork;
  assert.equal(stored.art, 'edited');
  assert.equal(stored.revision, 2);
  assert.ok(__keys('frostline-ai', `revisions/${a.id}/`).length >= 2, 'and its revision was written');
});

/* --------------------------------------------------------------- duplicate titles */

test('a duplicate always says it is a copy, even when the title already fills the limit', async () => {
  const plain = await save({ title: 'Wolf' });
  assert.equal((await act('duplicate', { id: plain.id })).json.artwork.title, 'Wolf (copy)');

  const full = await save({ title: 'T'.repeat(80) });
  const copy = (await act('duplicate', { id: full.id })).json.artwork;
  assert.ok(copy.title.endsWith(' (copy)'));
  assert.ok(copy.title.length <= 80);
  assert.notEqual(copy.title, full.title, 'it is not mistaken for the original');
  assert.equal(copy.title, `${'T'.repeat(73)} (copy)`);

  // a character that straddles the cut is dropped whole, never split
  const emoji = await save({ title: `${'a'.repeat(72)}${GRIN}bcd` });
  const copy2 = (await act('duplicate', { id: emoji.id })).json.artwork;
  assert.equal(copy2.title, `${'a'.repeat(72)} (copy)`);
  assert.ok(![...copy2.title].some((c) => c.length === 1 && c >= '\u{D800}' && c <= '\u{DFFF}'));
});

/* ---------------------------------------------------------- revision numbering */

test('the oldest revisions are the ones pruned, whatever the key sort order would say', async () => {
  const a = await save({ art: 'v0' });
  for (let i = 1; i <= MAX_REVISIONS + 5; i++) {
    const cur = (await act('get', { id: a.id })).json.artwork;
    await act('save', { artwork: { ...art({ art: `v${i}` }), id: a.id }, expectedVersion: cur.version });
  }
  const list = (await act('revisions', { id: a.id })).json.items;
  assert.equal(list.length, MAX_REVISIONS);
  assert.equal(list[0].n, MAX_REVISIONS + 6, 'newest first');
  assert.equal(list.at(-1).n, 7, 'the oldest survivor');
  assert.ok(list.every((r, i) => i === 0 || list[i - 1].n > r.n));
});

test('a restored backup that claims a very high revision keeps its newest history, and the counter stops cleanly', async () => {
  const high = MAX_REVISION_NUMBER - 1;
  const imported = (await act('import', { section: 'artwork', items: [{ id: 'ai-high', ...art({ title: 'High' }), revision: high }] })).json;
  assert.equal(imported.imported, 1);
  // a claim at or beyond the padding limit is not believed
  const beyond = (await act('import', { section: 'artwork', items: [{ id: 'ai-beyond', ...art({ title: 'Beyond' }), revision: MAX_REVISION_NUMBER + 1 }] })).json;
  assert.equal(beyond.imported, 1);
  assert.equal((await act('get', { id: 'ai-beyond' })).json.artwork.revision, 1);

  const cur = (await act('get', { id: 'ai-high' })).json.artwork;
  assert.equal(cur.revision, high);
  const next = await act('save', { artwork: { ...art({ title: 'High', art: 'next' }), id: 'ai-high' }, expectedVersion: cur.version });
  assert.equal(next.status, 200);
  assert.equal(next.json.artwork.revision, MAX_REVISION_NUMBER);
  const list = (await act('revisions', { id: 'ai-high' })).json.items;
  assert.equal(list[0].n, MAX_REVISION_NUMBER, 'the newest revision is listed first and was not pruned');

  const over = await act('save', { artwork: { ...art({ title: 'High', art: 'again' }), id: 'ai-high' }, expectedVersion: next.json.artwork.version });
  assert.equal(over.status, 409);
  assert.match(over.json.message, /history numbers/);
  assert.equal((await act('get', { id: 'ai-high' })).json.artwork.art, 'next', 'the refused save changed nothing');
});

test('a revision number beyond the counter is rejected on import', async () => {
  await save({ title: 'Has history' });
  const id = (await act('list')).json.items[0].id;
  const r = (await act('import', { section: 'revisions', artworkId: id, items: [{ n: MAX_REVISION_NUMBER + 1, ...art() }, { n: 0, ...art() }, { n: 2.5, ...art() }] })).json;
  assert.equal(r.imported, 0);
  assert.equal(r.rejected.length, 3);
});

/* ----------------------------------------------------------- restoring a backup */

test('an import call with more items than a page is refused outright instead of quietly dropping the rest', async () => {
  const items = Array.from({ length: 51 }, (_, i) => ({ id: `ai-bulk-${i}`, ...art({ title: `P${i}` }) }));
  const r = await act('import', { section: 'artwork', items });
  assert.equal(r.status, 400);
  assert.match(r.json.message, /Too many items/);
  assert.equal(__keys('frostline-ai', 'artwork/').length, 0, 'nothing was imported');
  assert.equal((await act('import', { section: 'artwork', items: items.slice(0, 50) })).json.imported, 50, 'exactly a full page is fine');
});

test('replacing an artwork with different text gives that text its own revision, and keeps the old history', async () => {
  const a = await save({ title: 'Original', art: 'old text' });
  const cur = (await act('save', { artwork: { ...art({ title: 'Original', art: 'old text two' }), id: a.id }, expectedVersion: a.version })).json.artwork;
  assert.equal(cur.revision, 2);

  const backup = { id: a.id, ...art({ title: 'From backup', art: 'backup text' }), revision: 2 };
  assert.equal((await act('import', { section: 'artwork', items: [backup], overwrite: true })).json.imported, 1);
  const after = (await act('get', { id: a.id })).json.artwork;
  assert.equal(after.art, 'backup text');
  assert.equal(after.revision, 3, 'a new revision, not a collision with the existing revision 2');

  const history = (await act('revisions', { id: a.id })).json.items;
  assert.deepEqual(history.map((h) => h.n), [3, 2, 1]);
  const newest = (await act('revision', { id: a.id, n: 3 })).json.revision;
  assert.equal(newest.art, 'backup text', 'the newest history entry is the text now in the library');
  assert.equal(newest.note, IMPORT_NOTE);
  assert.equal((await act('revision', { id: a.id, n: 2 })).json.revision.art, 'old text two', 'what it replaced is still there to restore');
});

test('replacing an artwork with identical text changes no history', async () => {
  const a = await save({ title: 'Same', art: 'same text' });
  const backup = { id: a.id, ...art({ title: 'Same', art: 'same text' }), revision: 1, category: 'animal' };
  assert.equal((await act('import', { section: 'artwork', items: [backup], overwrite: true })).json.imported, 1);
  assert.equal((await act('get', { id: a.id })).json.artwork.revision, 1);
  assert.equal((await act('revisions', { id: a.id })).json.items.length, 1);
});

test('history restored for an artwork that was not restored is reported, and does not stop what follows', async () => {
  const lost = await act('import', { section: 'revisions', artworkId: 'ai-missing', items: [{ n: 1, ...art() }] });
  assert.equal(lost.status, 200);
  assert.equal(lost.json.imported, 0);
  assert.match(lost.json.rejected[0].reason, /not in the library/);
  const after = await act('import', { section: 'artwork', items: [{ id: 'ai-next', ...art({ title: 'Next' }) }] });
  assert.equal(after.json.imported, 1, 'the next part of the restore went through');
});

test('importing history prunes to the retention limit, newest kept', async () => {
  const a = await save({ title: 'Long history' });
  const items = Array.from({ length: 50 }, (_, i) => ({ n: i + 2, ...art({ title: `H${i}`, art: `h${i}` }), note: 'from backup' }));
  const first = (await act('import', { section: 'revisions', artworkId: a.id, items })).json;
  assert.equal(first.imported, 50);
  const keys = __keys('frostline-ai', `revisions/${a.id}/`);
  assert.equal(keys.length, MAX_REVISIONS, 'pruned to the limit');
  assert.ok(keys.includes(K.revision(a.id, 51)), 'the newest survived');
  assert.ok(!keys.includes(K.revision(a.id, 1)), 'the oldest went');
});

test('the store is still the only place any of this wrote to', async () => {
  const a = await save();
  await act('duplicate', { id: a.id });
  await act('verify', { id: a.id, state: 'verified', expectedVersion: a.version });
  assert.ok(__keys('frostline-ai').every((k) => /^(artwork|revisions|favorites|conversations|style-profiles|settings|usage|jobs)\//.test(k)));
  assert.equal(await aiStore().get('piece/anything'), null);
});

/* ------------------------------------- a read that is older than what the caller already saw */

test('a save made right after another one waits for storage to catch up instead of reporting a false conflict', async () => {
  const a = await save({ art: 'v1 text' });
  const v2 = (await act('save', { artwork: { ...art({ art: 'v2 text' }), id: a.id }, expectedVersion: a.version })).json.artwork;
  assert.equal(v2.version, 2);
  const old = await aiStore().get(K.artwork(a.id));
  const stale = JSON.stringify({ ...JSON.parse(old), version: 1, art: 'v1 text', revision: 1 });
  __serveStale(K.artwork(a.id), stale, 1);                // the next read shows the copy from before the last save
  const res = await act('save', { artwork: { ...art({ art: 'v3 text' }), id: a.id }, expectedVersion: v2.version });
  assert.equal(res.status, 200, 'not a conflict: the stale read was recognised as stale');
  assert.equal(res.json.artwork.version, 3);
  assert.equal(res.json.artwork.revision, 3, 'a new revision number, not a reuse of 2');
  const history = (await act('revisions', { id: a.id })).json.items;
  assert.deepEqual(history.map((h) => h.n), [3, 2, 1]);
  assert.equal((await act('revision', { id: a.id, n: 2 })).json.revision.art, 'v2 text', 'the previous revision is intact');
});

test('if storage never catches up the caller is asked to retry and nothing is written', async () => {
  const a = await save({ art: 'one' });
  const v2 = (await act('save', { artwork: { ...art({ art: 'two' }), id: a.id }, expectedVersion: a.version })).json.artwork;
  const stale = JSON.stringify({ ...JSON.parse(await aiStore().get(K.artwork(a.id))), version: 1, art: 'one', revision: 1 });
  const before = __keys('frostline-ai', `revisions/${a.id}/`).length;
  __serveStale(K.artwork(a.id), stale, 1000);
  const waits = [];
  const sleep = async (ms) => { waits.push(ms); };
  for (const body of [
    { action: 'save', artwork: { ...art({ art: 'three' }), id: a.id }, expectedVersion: v2.version },
    { action: 'verify', id: a.id, state: 'verified', expectedVersion: v2.version },
    { action: 'mark-published', id: a.id, pieceId: 'piece-9', expectedVersion: v2.version },
    { action: 'restore', id: a.id, n: 1, expectedVersion: v2.version },
  ]) {
    waits.length = 0;
    await assert.rejects(dispatch(body, aiStore(), Date.now(), { sleep }), (e) => e.code === 'AI_STALE' && e.retryable === true, body.action);
    assert.ok(waits.length >= 3 && waits.length <= 5, `${body.action} looked again a bounded number of times (${waits.length})`);
  }
  assert.equal(__keys('frostline-ai', `revisions/${a.id}/`).length, before, 'no revision was written');
  const kept = JSON.parse(__dump('frostline-ai')[K.artwork(a.id)]);        // what is really stored
  assert.equal(kept.art, 'two');
  assert.equal(kept.version, 2);
  assert.equal(kept.verification.state, 'unverified');
  assert.equal(kept.publishedPieceId, null);
});

test('the stale-read error reaches the browser as a 503 the client can explain', async () => {
  const a = await save({ art: 'one' });
  const v2 = (await act('save', { artwork: { ...art({ art: 'two' }), id: a.id }, expectedVersion: a.version })).json.artwork;
  __serveStale(K.artwork(a.id), JSON.stringify({ ...JSON.parse(await aiStore().get(K.artwork(a.id))), version: 1 }), 1000);
  // (real waits here: 0.5 + 1 + 1.5 + 2 seconds)
  const res = await act('verify', { id: a.id, state: 'verified', expectedVersion: v2.version });
  assert.equal(res.status, 503);
  assert.equal(res.json.error, 'AI_STALE');
  assert.match(res.json.message, /catching up/);
});

test('without expectedVersion there is nothing to compare, so nothing waits', async () => {
  const a = await save({ art: 'one' });
  const waits = [];
  const out = await dispatch({ action: 'verify', id: a.id, state: 'verified' }, aiStore(), Date.now(), { sleep: async (ms) => { waits.push(ms); } });
  assert.equal(out.artwork.verification.state, 'verified');
  assert.deepEqual(waits, []);
});
