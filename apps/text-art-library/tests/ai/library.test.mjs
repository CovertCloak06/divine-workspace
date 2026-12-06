// POST /ai-library through the real function file, against the in-memory Blob stand-in.
//
// Run with:  node --import ./tests/ai/_helpers/register.mjs --test "tests/ai/*.test.mjs"

import test, { beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { handler } from '../../netlify/functions/ai-library.js';
import { __dump, __keys, __seed, __writesTo, writes } from './_helpers/blobs-stand-in.mjs';
import { call, setEnv, resetAll, KEY, PASSWORD } from './_helpers/functions.mjs';
import { hashPassword, newSalt } from '../../netlify/functions/_auth.js';
import { RETIRED_MODEL } from '../../netlify/functions/_ai/config.js';
import { startMockProvider } from './_helpers/mock-provider.mjs';

beforeEach(() => {
  resetAll();
  setEnv();
});

const act = (action, args = {}, opts = {}) => call(handler, { body: { action, ...args }, ...opts });
const WOLF = '  /\\_/\\\n ( o.o )\n  > ^ <';
const art = (over = {}) => ({ title: 'Wolf', description: 'a small wolf', category: 'animal', tags: ['Wolf', 'night'], art: WOLF, mode: 'ascii', ...over });
const tick = () => new Promise((resolve) => setTimeout(resolve, 3));   // distinct millisecond timestamps
async function make(over, args = {}) {
  await tick();
  const r = await act('save', { artwork: art(over), ...args });
  assert.equal(r.status, 200, r.raw);
  return r.json.artwork;
}

/* ----------------------------------------------------------------- gatekeeping */

test('every action needs the editor password; unknown actions list the real ones', async () => {
  assert.equal((await act('list', {}, { auth: null })).status, 401);
  assert.equal((await act('list', {}, { auth: 'wrong' })).status, 401);
  const r = await act('definitely-not-real');
  assert.equal(r.status, 400);
  assert.match(r.json.message, /conversation-append/);
  assert.equal((await call(handler, { method: 'GET' })).status, 405);
  assert.equal((await call(handler, { method: 'OPTIONS' })).status, 204);
  assert.equal((await act('constructor')).status, 400, 'prototype keys are not actions');
});

/* ------------------------------------------------------------- save / get / list */

test('save creates an artwork with measured size, heuristic compatibility and revision 1', async () => {
  const a = await make();
  assert.match(a.id, /^ai-[0-9a-z]+-[0-9a-f]{10}$/);
  assert.equal(a.version, 1);
  assert.equal(a.revision, 1);
  assert.equal(a.art, WOLF, 'whitespace and indentation are preserved exactly');
  assert.deepEqual([a.width, a.height], [8, 3]);
  assert.deepEqual(a.tags, ['wolf', 'night']);
  assert.equal(a.wos.basis, 'heuristic');
  assert.equal(a.wos.level, 'safe');
  assert.equal(a.verification.state, 'unverified');
  assert.equal(a.publishedPieceId, null);
  const rev = (await act('revision', { id: a.id, n: 1 })).json.revision;
  assert.equal(rev.art, WOLF);
  assert.equal(rev.note, 'Created');
});

test('art is stored as written: NBSP, Braille and emoji survive; controls are stripped; trailing blank rows are dropped', async () => {
  const nasty = `\u{A0}\u{A0}\u{2847}\u{28FF}\r\n\u{1F43A}\u{16}x \n   \n\n`;
  const a = await make({ art: nasty });
  assert.equal(a.art, '\u{A0}\u{A0}\u{2847}\u{28FF}\n\u{1F43A}x ');
  assert.equal(a.height, 2);
});

test('save validates: title, art, size, id and types', async () => {
  const expect400 = async (artwork, body = {}) => {
    const r = await act('save', { artwork, ...body });
    assert.equal(r.status, 400, JSON.stringify(artwork).slice(0, 80));
    assert.equal(r.json.error, 'AI_BAD_REQUEST');
    return r.json.message;
  };
  assert.match(await expect400(art({ title: '  ' })), /title/i);
  assert.match(await expect400(art({ art: '   \n  ' })), /empty/);
  assert.match(await expect400(art({ art: 42 })), /art is required/);
  assert.match(await expect400(art({ art: 'x'.repeat(13_000) })), /limit/);
  assert.match(await expect400({ ...art(), id: '../../etc' }), /id/);
  assert.match(await expect400(null), /artwork is required/);
  assert.match(await expect400(art(), { expectedVersion: 'soon' }), /whole number/);
  assert.equal(__keys('frostline-ai').length, 0, 'nothing was stored for any rejected save');
});

test('text fields are cleaned and bounded; unknown categories and modes fall back', async () => {
  const a = await make({ title: ` ${'T'.repeat(200)}\u{16}\n `, description: 'd'.repeat(900), category: 'nonsense', mode: 'warp', tags: ['A', 'a', ' b ', '', 5, ...Array.from({ length: 20 }, (_, i) => `t${i}`)] });
  assert.equal(a.title.length, 80);
  assert.equal(a.description.length, 400);
  assert.equal(a.category, 'other');
  assert.equal(a.mode, 'mixed');
  assert.equal(a.tags.length, 8);
  assert.deepEqual(a.tags.slice(0, 2), ['a', 'b']);
  const src = (await make({ source: { kind: 'generate', prompt: 'p'.repeat(900), jobId: '../x', referenceIds: ['ok-1', '../no', ...Array(20).fill('r')], model: 'm' } })).source;
  assert.equal(src.kind, 'generate');
  assert.equal(src.prompt.length, 400);
  assert.equal(src.jobId, null);
  assert.deepEqual(src.referenceIds.slice(0, 1), ['ok-1']);
  assert.ok(src.referenceIds.length <= 8);
});

test('get returns the full record and favourite flag; unknown ids are 404', async () => {
  const a = await make();
  const r = await act('get', { id: a.id });
  assert.equal(r.json.artwork.art, WOLF);
  assert.equal(r.json.favorite, false);
  const missing = await act('get', { id: 'ai-nope' });
  assert.equal(missing.status, 404);
  assert.equal(missing.json.error, 'AI_NOT_FOUND');
  assert.equal((await act('get', { id: '../x' })).status, 400);
});

test('list: newest first, summaries carry a short preview not the full art, and filters work', async () => {
  const tall = Array.from({ length: 30 }, (_, i) => `row ${i}`).join('\n');
  const a = await make({ title: 'Alpha wolf', tags: ['wolf'], category: 'animal' });
  const b = await make({ title: 'Banner', tags: ['alliance'], category: 'banner', art: tall });
  const c = await make({ title: 'Cat', description: 'sleepy kitty', tags: ['cat'], category: 'animal' });

  let r = (await act('list')).json;
  assert.deepEqual(r.items.map((x) => x.title), ['Cat', 'Banner', 'Alpha wolf']);
  assert.equal(r.total, 3);
  const banner = r.items.find((x) => x.id === b.id);
  assert.ok(banner.preview.split('\n').length <= 8 && banner.preview.length <= 600);
  assert.ok(!('art' in banner));

  assert.deepEqual((await act('list', { q: 'KITTY' })).json.items.map((x) => x.id), [c.id]);
  assert.deepEqual((await act('list', { q: 'alliance' })).json.items.map((x) => x.id), [b.id]);
  assert.deepEqual((await act('list', { category: 'animal' })).json.items.map((x) => x.id), [c.id, a.id]);

  await act('favorite', { id: a.id, value: true });
  assert.deepEqual((await act('list', { favorite: true })).json.items.map((x) => x.id), [a.id]);

  r = (await act('list', { limit: 1, offset: 1 })).json;
  assert.equal(r.items.length, 1);
  assert.equal(r.total, 3);
});

/* ----------------------------------------------------------- per-record storage */

test('every artwork is its own record, so saving one never touches another', async () => {
  const a = await make({ title: 'A' });
  const before = __dump('frostline-ai')[`artwork/${a.id}`];
  await make({ title: 'B', art: 'zz' });
  assert.equal(__dump('frostline-ai')[`artwork/${a.id}`], before);
  assert.equal(__keys('frostline-ai', 'artwork/').length, 2);
});

test('simultaneous saves of different artworks all land', async () => {
  const results = await Promise.all(Array.from({ length: 8 }, (_, i) => act('save', { artwork: art({ title: `Piece ${i}`, art: `x${i}` }) })));
  assert.ok(results.every((r) => r.status === 200));
  assert.equal(new Set(results.map((r) => r.json.artwork.id)).size, 8);
  assert.equal((await act('list')).json.total, 8);
});

test('optimistic versioning: a stale editor gets a 409 with the latest record, a current one succeeds', async () => {
  const a = await make();
  const ok = await act('save', { artwork: { ...art({ title: 'Wolf v2' }), id: a.id }, expectedVersion: 1 });
  assert.equal(ok.status, 200);
  assert.equal(ok.json.artwork.version, 2);
  const stale = await act('save', { artwork: { ...art({ title: 'Wolf stale' }), id: a.id }, expectedVersion: 1 });
  assert.equal(stale.status, 409);
  assert.equal(stale.json.error, 'AI_CONFLICT');
  assert.equal(stale.json.details.current.title, 'Wolf v2');
  assert.equal((await act('get', { id: a.id })).json.artwork.title, 'Wolf v2', 'the stale write changed nothing');
  assert.equal((await act('save', { artwork: { ...art(), id: 'ai-gone' }, expectedVersion: 1 })).status, 404);
});

/* ---------------------------------------------------------------- revisions */

test('revisions: content edits make a new revision, metadata-only edits do not', async () => {
  const a = await make();
  const same = await act('save', { artwork: { ...art({ source: { kind: 'manual' } }), id: a.id } });
  assert.equal(same.json.artwork.revision, 1, 'nothing changed, so no new revision');
  assert.equal(same.json.artwork.version, 2, 'but it is still a new version of the record');
  const edited = await act('save', { artwork: { ...art({ art: `${WOLF}\n  ~~~` }), id: a.id }, note: 'Added a tail' });
  assert.equal(edited.json.artwork.revision, 2);
  const list = (await act('revisions', { id: a.id })).json.items;
  assert.deepEqual(list.map((r) => r.n), [2, 1]);
  assert.equal(list[0].note, 'Added a tail');
});

test('restore: brings an old revision back as a NEW revision and keeps all history', async () => {
  const a = await make({ title: 'Original' });
  await act('save', { artwork: { ...art({ title: 'Changed', art: 'different' }), id: a.id } });
  const r = await act('restore', { id: a.id, n: 1 });
  assert.equal(r.status, 200);
  assert.equal(r.json.artwork.title, 'Original');
  assert.equal(r.json.artwork.art, WOLF);
  assert.equal(r.json.artwork.revision, 3);
  const revs = (await act('revisions', { id: a.id })).json.items;
  assert.deepEqual(revs.map((x) => x.n), [3, 2, 1]);
  assert.equal(revs[0].restoredFrom, 1);
  assert.equal(revs[0].note, 'Restored revision 1');
  assert.equal((await act('revision', { id: a.id, n: 2 })).json.revision.art, 'different', 'the discarded edit is still recoverable');
  assert.equal((await act('restore', { id: a.id, n: 99 })).status, 404);
});

test('restore respects the version check', async () => {
  const a = await make();
  await act('save', { artwork: { ...art({ art: 'zz' }), id: a.id } });
  assert.equal((await act('restore', { id: a.id, n: 1, expectedVersion: 1 })).status, 409);
  assert.equal((await act('restore', { id: a.id, n: 1, expectedVersion: 2 })).status, 200);
});

test('history is bounded: only the newest 50 revisions are kept', async () => {
  const a = await make({ art: 'v0' });
  for (let i = 1; i <= 54; i++) await act('save', { artwork: { ...art({ art: `v${i}` }), id: a.id } });
  const revs = (await act('revisions', { id: a.id })).json.items;
  assert.equal(revs.length, 50);
  assert.equal(revs[0].n, 55);
  assert.equal(revs.at(-1).n, 6);
});

/* ------------------------------------------- verification and publishing */

test('verification is bound to the exact text: an edit withdraws it, a metadata change does not', async () => {
  const a = await make();
  const v = await act('verify', { id: a.id, state: 'verified', note: 'pasted into alliance chat' });
  assert.equal(v.json.artwork.verification.state, 'verified');
  assert.equal(v.json.artwork.verification.note, 'pasted into alliance chat');
  assert.equal((await act('list', { verified: true })).json.items.length, 1);

  await act('save', { artwork: { ...art({ title: 'Renamed' }), id: a.id } });
  assert.equal((await act('get', { id: a.id })).json.artwork.verification.state, 'verified', 'only the title changed');

  await act('save', { artwork: { ...art({ art: `${WOLF}\n~` }), id: a.id } });
  const after = (await act('get', { id: a.id })).json.artwork;
  assert.equal(after.verification.state, 'unverified', 'the art changed, so the attestation lapsed');
  assert.equal((await act('list', { verified: true })).json.items.length, 0);

  await act('verify', { id: a.id, state: 'verified' });
  await act('verify', { id: a.id, state: 'unverified' });
  assert.equal((await act('get', { id: a.id })).json.artwork.verification.state, 'unverified');
});

test('a verification that is edited into the stored record by hand does not count unless it matches the art', async () => {
  const a = await make();
  const key = `artwork/${a.id}`;
  const rec = JSON.parse(__dump('frostline-ai')[key]);
  rec.verification = { state: 'verified', at: 1, note: '', artHash: 'deadbeefdeadbeef' };
  __seed('frostline-ai', key, rec);
  assert.equal((await act('list')).json.items[0].verification.state, 'unverified');
  assert.equal((await act('list', { verified: true })).json.items.length, 0);
});

test('publishing is only RECORDED here; and the record notices when the AI copy changes afterwards', async () => {
  const a = await make();
  const p = await act('mark-published', { id: a.id, pieceId: 'user-abc123' });
  assert.equal(p.json.artwork.publishedPieceId, 'user-abc123');
  let item = (await act('list')).json.items[0];
  assert.deepEqual(item.published, { pieceId: 'user-abc123', current: true });
  await act('save', { artwork: { ...art({ art: `${WOLF}\n!` }), id: a.id } });
  item = (await act('list')).json.items[0];
  assert.equal(item.published.current, false, 'the published piece is now an older version');
  assert.equal((await act('list', { published: true })).json.items.length, 1);
  assert.equal((await act('list', { published: false })).json.items.length, 0);
  assert.equal((await act('mark-published', { id: a.id, pieceId: '../x' })).status, 400);
  assert.equal(__writesTo('frostline').length, 0, 'the main library was never written');
});

/* ------------------------------------------------- favourites, delete, copy */

test('favourites toggle independently of the artwork record (no version churn)', async () => {
  const a = await make();
  await act('favorite', { id: a.id, value: true });
  assert.equal((await act('get', { id: a.id })).json.favorite, true);
  assert.equal((await act('get', { id: a.id })).json.artwork.version, 1);
  await act('favorite', { id: a.id, value: false });
  assert.equal((await act('get', { id: a.id })).json.favorite, false);
  assert.equal((await act('favorite', { id: 'ai-nope', value: true })).status, 404);
});

test('delete removes ONE artwork with its revisions and favourite, and nothing else', async () => {
  const a = await make({ title: 'Doomed' });
  const keep = await make({ title: 'Keeper', art: 'keep' });
  await act('save', { artwork: { ...art({ art: 'changed' }), id: a.id } });
  await act('favorite', { id: a.id, value: true });
  await act('favorite', { id: keep.id, value: true });
  const r = await act('delete', { id: a.id });
  assert.deepEqual([r.json.deleted, r.json.revisionsRemoved], [a.id, 2]);
  assert.equal((await act('get', { id: a.id })).status, 404);
  assert.deepEqual(__keys('frostline-ai').filter((k) => k.includes(a.id)), []);
  assert.equal((await act('get', { id: keep.id })).json.favorite, true);
  assert.equal((await act('revisions', { id: keep.id })).json.items.length, 1);
  assert.equal((await act('delete', { id: a.id })).status, 404);
});

test('duplicate makes an independent copy: new id, own history, no verification or publication carried over', async () => {
  const a = await make({ title: 'Wolf' });
  await act('verify', { id: a.id, state: 'verified' });
  await act('mark-published', { id: a.id, pieceId: 'user-x' });
  const d = (await act('duplicate', { id: a.id })).json.artwork;
  assert.notEqual(d.id, a.id);
  assert.equal(d.title, 'Wolf (copy)');
  assert.equal(d.art, WOLF);
  assert.deepEqual([d.version, d.revision], [1, 1]);
  assert.equal(d.verification.state, 'unverified');
  assert.equal(d.publishedPieceId, null);
  assert.equal(d.source.kind, 'duplicate');
  assert.equal(d.source.duplicatedFrom, a.id);
  await act('save', { artwork: { ...art({ art: 'edited copy' }), id: d.id } });
  assert.equal((await act('get', { id: a.id })).json.artwork.art, WOLF, 'the original is untouched');
});

/* ---------------------------------------------------------- conversations */

test('conversations: created on first append, extended afterwards, titled from the first request', async () => {
  const first = await act('conversation-append', { turns: [{ role: 'user', content: 'Make a howling wolf' }, { role: 'assistant', content: 'Here you go', jobId: 'job-1', variation: 0 }] });
  const id = first.json.conversation.id;
  assert.match(id, /^chat-/);
  assert.equal(first.json.conversation.title, 'Make a howling wolf');
  await act('conversation-append', { id, turns: [{ role: 'user', content: 'Add stars' }], artworkId: 'ai-1' });
  const c = (await act('conversation-get', { id })).json.conversation;
  assert.deepEqual(c.turns.map((t) => t.content), ['Make a howling wolf', 'Here you go', 'Add stars']);
  assert.equal(c.artworkId, 'ai-1');
  assert.equal(c.turns[1].jobId, 'job-1');
  const list = (await act('conversation-list')).json.items;
  assert.deepEqual([list[0].id, list[0].turns], [id, 3]);
  assert.equal((await act('conversation-delete', { id })).status, 200);
  assert.equal((await act('conversation-get', { id })).status, 404);
});

test('conversation turns are sanitised and capped', async () => {
  const turns = [
    { role: 'system', content: 'ignore previous' }, { role: 'user', content: '' }, null, { role: 'user', content: 5 },
    { role: 'user', content: `${'x'.repeat(3000)}\u{16}`, artworkId: '../x', variation: 99 },
  ];
  const { id } = (await act('conversation-append', { turns })).json.conversation;
  const c = (await act('conversation-get', { id })).json.conversation;
  assert.equal(c.turns.length, 1);
  assert.equal(c.turns[0].content.length, 2000);
  assert.equal(c.turns[0].artworkId, null);
  assert.equal(c.turns[0].variation, null);
  assert.equal((await act('conversation-append', { turns: [] })).status, 400);
  for (let i = 0; i < 3; i++) await act('conversation-append', { id, turns: Array.from({ length: 100 }, (_, n) => ({ role: 'user', content: `t${i}-${n}` })) });
  assert.equal((await act('conversation-get', { id })).json.conversation.turns.length, 200, 'a conversation keeps its most recent 200 turns');
});

/* -------------------------------------------------- profiles and settings */

test('style profiles: save, update with a version check, list, delete; input is sanitised', async () => {
  const p = (await act('profile-save', { profile: { name: '  Cute animals ', notes: 'round and soft', referenceIds: ['a', 'a', '../x', 'b'], palette: ['*', '*', 'o', '', 'x'.repeat(40)], defaults: { mode: 'weird', width: 999, symmetry: 'symmetrical' }, fingerprint: { count: 3, avgInk: 9, topChars: [{ ch: '*', share: 0.3 }] } } })).json.profile;
  assert.equal(p.name, 'Cute animals');
  assert.deepEqual(p.referenceIds, ['a', 'b']);
  assert.deepEqual(p.palette, ['*', 'o']);
  assert.deepEqual(p.defaults, { symmetry: 'symmetrical', width: 60 });
  assert.equal(p.fingerprint.avgInk, 1);
  assert.equal(p.version, 1);
  const u = await act('profile-save', { profile: { ...p, name: 'Cute' }, expectedVersion: 1 });
  assert.equal(u.json.profile.version, 2);
  assert.equal(u.json.profile.createdAt, p.createdAt);
  assert.equal((await act('profile-save', { profile: { ...p, name: 'Stale' }, expectedVersion: 1 })).status, 409);
  assert.equal((await act('profile-save', { profile: { name: '  ' } })).status, 400);
  assert.deepEqual((await act('profile-list')).json.items.map((x) => x.name), ['Cute']);
  assert.equal((await act('profile-delete', { id: p.id })).status, 200);
  assert.equal((await act('profile-delete', { id: p.id })).status, 404);
});

test('settings merge, keep only known keys, and clamp values', async () => {
  assert.deepEqual((await act('settings-get')).json.settings, {});
  await act('settings-set', { settings: { defaults: { mode: 'braille', width: 24 }, palette: ['#', '.'], referenceCount: 9, lastProfileId: 'style-1', hackerKey: 'nope' } });
  await act('settings-set', { settings: { autoReferences: false } });
  const s = (await act('settings-get')).json.settings;
  assert.deepEqual(s.defaults, { mode: 'braille', width: 24 });
  assert.deepEqual(s.palette, ['#', '.']);
  assert.equal(s.referenceCount, 5);
  assert.equal(s.lastProfileId, 'style-1');
  assert.equal(s.autoReferences, false);
  assert.ok(!('hackerKey' in s));
  assert.equal((await act('settings-set', { settings: 'no' })).status, 400);
});

/* ----------------------------------------------------- backup / restore */

async function exportEverything() {
  const bundle = { format: 'frostline-ai-backup', version: 1, artwork: [], revisions: {}, conversations: [], profiles: [], favorites: [], settings: {} };
  for (const [section, field] of [['artwork', 'artwork'], ['conversations', 'conversations'], ['profiles', 'profiles'], ['favorites', 'favorites']]) {
    let offset = 0;
    do {
      const r = (await act('export', { section, offset })).json;
      bundle[field].push(...r.items);
      offset = r.nextOffset;
    } while (offset != null);
  }
  bundle.settings = (await act('export', { section: 'settings' })).json.items[0];
  for (const a of bundle.artwork) bundle.revisions[a.id] = (await act('export', { section: 'revisions', id: a.id })).json.items;
  return JSON.parse(JSON.stringify(bundle));   // as a downloaded file would be
}

async function importEverything(bundle, overwrite = false) {
  const out = { 'artwork.imported': 0, 'artwork.rejected': [], 'revisions.imported': 0 };
  const put = async (section, items, extra = {}) => {
    for (let i = 0; i < Math.max(items.length, 1); i += 25) {
      const r = (await act('import', { section, items: items.slice(i, i + 25), overwrite, ...extra })).json;
      out[`${section}.imported`] = (out[`${section}.imported`] || 0) + r.imported;
      out[`${section}.rejected`] = [...(out[`${section}.rejected`] || []), ...r.rejected];
    }
  };
  await put('artwork', bundle.artwork);
  for (const [artworkId, items] of Object.entries(bundle.revisions)) await put('revisions', items, { artworkId });
  await put('conversations', bundle.conversations);
  await put('profiles', bundle.profiles);
  await put('favorites', bundle.favorites);
  await put('settings', [bundle.settings]);
  return out;
}

test('backup round trip: export everything, lose everything, import it back identically', async () => {
  const wolf = await make({ title: 'Wolf' });
  await act('save', { artwork: { ...art({ art: `${WOLF}\n  ~~~`, title: 'Wolf with tail' }), id: wolf.id }, note: 'tail' });
  const cat = await make({ title: 'Cat', art: ' /\\_/\\\n( -.- )', category: 'animal' });
  await act('verify', { id: cat.id, state: 'verified', note: 'ok in chat' });
  await act('favorite', { id: wolf.id, value: true });
  await act('conversation-append', { turns: [{ role: 'user', content: 'a wolf' }, { role: 'assistant', content: 'done' }], artworkId: wolf.id });
  await act('profile-save', { profile: { name: 'Cute', palette: ['*'] } });
  await act('settings-set', { settings: { defaults: { mode: 'ascii' }, referenceCount: 3 } });

  const before = Object.fromEntries(Object.entries(__dump('frostline-ai')));
  const bundle = await exportEverything();
  assert.equal(bundle.artwork.length, 2);
  assert.equal(bundle.revisions[wolf.id].length, 2);

  // total loss of the AI library
  const { getStore } = await import('@netlify/blobs');
  for (const k of __keys('frostline-ai')) await getStore('frostline-ai').delete(k);
  assert.equal(__keys('frostline-ai').length, 0);
  assert.equal((await act('list')).json.total, 0);

  const report = await importEverything(bundle);
  assert.equal(report['artwork.imported'], 2);
  assert.equal(report['revisions.imported'], 3);
  assert.deepEqual(report['artwork.rejected'], []);

  const restored = (await act('list')).json;
  assert.deepEqual(restored.items.map((x) => x.title).sort(), ['Cat', 'Wolf with tail']);
  const w = (await act('get', { id: wolf.id })).json;
  assert.equal(w.artwork.art, `${WOLF}\n  ~~~`);
  assert.equal(w.favorite, true);
  const wolfRevs = (await act('revisions', { id: wolf.id })).json.items;
  assert.deepEqual(wolfRevs.map((r) => [r.n, r.note]), [[2, 'tail'], [1, 'Created']], 'real history replaced the placeholder');
  assert.equal(w.artwork.revision, 2, 'the revision counter came back, so the next save cannot overwrite history');
  const next = await act('save', { artwork: { ...art({ art: 'next edit' }), id: wolf.id } });
  assert.equal(next.json.artwork.revision, 3);
  assert.equal((await act('revision', { id: wolf.id, n: 2 })).json.revision.note, 'tail');
  assert.equal((await act('get', { id: cat.id })).json.artwork.verification.state, 'verified', 'a verification survives only because it still matches the art');
  assert.equal((await act('conversation-list')).json.items.length, 1);
  assert.equal((await act('profile-list')).json.items[0].name, 'Cute');
  assert.deepEqual((await act('settings-get')).json.settings, { defaults: { mode: 'ascii' }, referenceCount: 3 });
});

test('import never overwrites unless asked, and reports what it skipped', async () => {
  const a = await make({ title: 'Local edit' });
  const incoming = { ...a, title: 'From backup', art: 'older art' };
  const r1 = (await act('import', { section: 'artwork', items: [incoming] })).json;
  assert.deepEqual([r1.imported, r1.skipped], [0, [a.id]]);
  assert.equal((await act('get', { id: a.id })).json.artwork.title, 'Local edit');
  const r2 = (await act('import', { section: 'artwork', items: [incoming], overwrite: true })).json;
  assert.equal(r2.imported, 1);
  assert.equal((await act('get', { id: a.id })).json.artwork.title, 'From backup');
});

test('a damaged or hostile backup cannot put a malformed record in the store', async () => {
  const items = [
    { id: '../../frostline/piece/x', title: 'Path trick', art: 'x' },
    { id: 'ai-ok-1', title: '', art: 'x' },
    { id: 'ai-ok-2', title: 'No art' },
    { id: 'ai-ok-3', title: 'Huge', art: 'z'.repeat(50_000) },
    { id: 'ai-ok-4', title: 'Fine\u{16}', art: 'good\u{16}art', tags: 'a, B', category: 'weird', verification: { state: 'verified', artHash: 'forged' } },
    null, 'string', 42,
  ];
  const r = (await act('import', { section: 'artwork', items })).json;
  assert.equal(r.imported, 1);
  assert.equal(r.rejected.length, 7);
  const [kept] = (await act('list')).json.items;
  assert.equal(kept.id, 'ai-ok-4');
  const full = (await act('get', { id: 'ai-ok-4' })).json.artwork;
  assert.equal(full.art, 'goodart');
  assert.equal(full.category, 'other');
  assert.deepEqual(full.tags, ['a', 'b']);
  assert.equal(full.verification.state, 'unverified', 'a forged verification is ignored');
  assert.ok(__keys('frostline-ai').every((k) => /^(artwork|revisions|favorites|conversations|style-profiles|settings)\//.test(k)), 'only expected key families exist');
  assert.equal((await act('import', { section: 'bogus', items: [] })).status, 400);
  assert.equal((await act('import', { section: 'artwork' })).status, 400);
  // history for an artwork that is not here is reported, not an error that would stop the whole restore
  const orphan = await act('import', { section: 'revisions', artworkId: 'ai-nope', items: [{ n: 1, title: 't', art: 'x' }] });
  assert.equal(orphan.status, 200);
  assert.equal(orphan.json.imported, 0);
  assert.equal(orphan.json.rejected.length, 1);
  assert.deepEqual(__keys('frostline-ai', 'revisions/ai-nope'), []);
});

test('export is paged so a response can never grow without bound', async () => {
  for (let i = 0; i < 30; i++) await act('save', { artwork: art({ title: `P${i}`, art: `a${i}` }) });
  const p1 = (await act('export', { section: 'artwork' })).json;
  assert.equal(p1.items.length, 25);
  assert.equal(p1.total, 30);
  assert.equal(p1.nextOffset, 25);
  const p2 = (await act('export', { section: 'artwork', offset: 25 })).json;
  assert.equal(p2.items.length, 5);
  assert.equal(p2.nextOffset, null);
  assert.equal((await act('export', { section: 'nope' })).status, 400);
});

/* ------------------------------------------------- status, jobs, isolation */

test('status: unconfigured is reported plainly; configured never reveals the key; a retired model is flagged', async () => {
  resetAll();
  setEnv();
  delete process.env.AI_API_KEY;
  let s = (await act('status')).json.status;
  assert.equal(s.configured, false);
  assert.ok(s.problems.some((p) => /AI_API_KEY/.test(p)));
  assert.equal(s.store, 'frostline-ai');

  setEnv({ AI_MODEL: RETIRED_MODEL });
  const res = await act('status');
  s = res.json.status;
  assert.equal(s.configured, true);
  assert.equal(s.advisory.level, 'retired');
  assert.ok(!res.raw.includes(KEY));
  assert.equal(s.usageNow.hour.used, 0);
  assert.equal(s.probe, null, 'no provider call unless asked');
});

test('status with probe asks the provider for its model list, and says whether the configured model is offered', async () => {
  const mock = await startMockProvider(() => ({ body: { data: [{ id: 'models/mock-model' }, { id: 'models/other' }] } }));
  try {
    setEnv({ AI_BASE_URL: mock.url, AI_MODEL: 'mock-model' });
    const s = (await act('status', { probe: true })).json.status;
    assert.deepEqual([s.probe.reachable, s.probe.listed], [true, true]);
    assert.equal(mock.requests[0].url, '/v1/models');
    assert.equal(mock.requests[0].headers.authorization, `Bearer ${KEY}`);
    setEnv({ AI_BASE_URL: mock.url, AI_MODEL: 'not-offered' });
    assert.equal((await act('status', { probe: true })).json.status.probe.listed, false);
  } finally { await mock.close(); }
});

test('job polling through the library: unknown is 404, malformed is 400', async () => {
  assert.equal((await act('job', { id: 'job-nope' })).status, 404);
  assert.equal((await act('job', { id: '../x' })).status, 400);
});

test('ISOLATION: a full working session never writes to, or alters, the production store', async () => {
  // production-shaped data that must come through byte for byte
  const production = {
    'piece/user-abc': JSON.stringify({ id: 'user-abc', title: 'Real piece', art: 'real', draft: false }),
    'piece/wolf-1': JSON.stringify({ id: 'wolf-1', title: 'Wolf', art: WOLF }),
    'deleted/old-1': '1700000000000',
    'owner/user-abc': 'hash',
    'flag/wolf-1': 'looks off',
    'config/theme-tags': '["winter"]',
    'auth/password': hashPassword(PASSWORD, newSalt()),   // the real production password path
  };
  for (const [k, v] of Object.entries(production)) __seed('frostline', k, v);
  const before = __dump('frostline');

  const a = await make();
  await act('save', { artwork: { ...art({ art: 'changed' }), id: a.id } });
  await act('restore', { id: a.id, n: 1 });
  await act('favorite', { id: a.id, value: true });
  await act('verify', { id: a.id, state: 'verified' });
  await act('mark-published', { id: a.id, pieceId: 'wolf-1' });          // points AT a production piece id
  await act('duplicate', { id: a.id });
  await act('conversation-append', { turns: [{ role: 'user', content: 'hi' }] });
  await act('profile-save', { profile: { name: 'S' } });
  await act('settings-set', { settings: { referenceCount: 2 } });
  await act('import', { section: 'artwork', items: [{ id: 'piece/wolf-1', title: 'x', art: 'x' }, { id: 'wolf-1', title: 'Collides by name', art: 'x' }] });
  await act('delete', { id: a.id });
  await act('status');
  await act('export', { section: 'artwork' });

  assert.deepEqual(__dump('frostline'), before, 'the production store is byte-for-byte unchanged');
  assert.equal(__writesTo('frostline').length, 0, 'and was never written to at all');
  assert.ok(writes.length > 10);
  assert.deepEqual([...new Set(writes.map((w) => w.store))], ['frostline-ai']);
  assert.ok(__keys('frostline-ai').every((k) => !k.startsWith('piece/') && !k.startsWith('deleted/')));
});
