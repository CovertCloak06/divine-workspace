// Pure client logic hardened in review: switching away from a running request, polling, a slow
// regex, restoring a backup page by page, and the reference-feature cache.

import test from 'node:test';
import assert from 'node:assert/strict';
import { createState, bumpEpoch } from '../../ai/state.js';
import { pollJob, interpretCommand } from '../../ai/generator.js';
import { createApi, ApiError, BACKUP_FORMAT } from '../../ai/library.js';
import { pieceFeatures } from '../../ai/reference-engine.js';

const fast = { intervalMs: 1, sleep: async () => {} };

/* ------------------------------------------------------------------ epochs */

test('bumpEpoch stops the request that is being waited for and clears what it leaves behind', () => {
  const S = createState();
  const ctrl = new AbortController();
  Object.assign(S, { abort: ctrl, busy: true, progress: 'Drawing…', results: [{ ok: true }], chosen: 2, sendMode: 'new' });
  const before = S.epoch;
  assert.equal(bumpEpoch(S), before + 1);
  assert.equal(ctrl.signal.aborted, true);
  assert.deepEqual([S.abort, S.busy, S.progress, S.results, S.chosen, S.sendMode], [null, false, '', [], -1, 'refine']);
  // and it is safe when nothing is running
  assert.equal(bumpEpoch(S), before + 2);
});

test('a fresh state starts at epoch 0, changing the drawing on screen', () => {
  const S = createState();
  assert.equal(S.epoch, 0);
  assert.equal(S.sendMode, 'refine');
});

/* ----------------------------------------------------------------- polling */

test('pollJob stops at once when aborted, even while it is waiting between two polls', async () => {
  const ctrl = new AbortController();
  const never = () => new Promise(() => {});                     // a wait that would last forever
  const started = Date.now();
  const p = pollJob({ job: async () => ({ status: 'running' }) }, 'j', { intervalMs: 1, sleep: never, signal: ctrl.signal });
  setTimeout(() => ctrl.abort(), 20);
  await assert.rejects(p, (e) => e.code === 'CANCELLED');
  assert.ok(Date.now() - started < 1000, 'did not wait for the sleep');
});

test('pollJob hands its signal to the request, and ignores an answer that arrives after an abort', async () => {
  const ctrl = new AbortController();
  let seen = null;
  const updates = [];
  const api = { job: async (_id, opts) => { seen = opts && opts.signal; ctrl.abort(); return { status: 'done' }; } };
  await assert.rejects(pollJob(api, 'j', { ...fast, signal: ctrl.signal, onUpdate: (j) => updates.push(j) }), (e) => e.code === 'CANCELLED');
  assert.equal(seen, ctrl.signal, 'the poll itself can be cancelled in flight');
  assert.deepEqual(updates, [], 'nothing was reported after the abort');
});

test('a job that is "not found" just after it was created is waited for; later it is a real error', async () => {
  let n = 0;
  let t = 0;
  const api = { job: async () => { n++; if (n < 4) throw new ApiError('AI_NOT_FOUND', 'That job was not found.', 404); return { status: 'done' }; } };
  const job = await pollJob(api, 'j', { ...fast, now: () => (t += 100) });
  assert.equal(job.status, 'done');
  assert.equal(n, 4);

  let t2 = 0;
  await assert.rejects(
    pollJob({ job: async () => { throw new ApiError('AI_NOT_FOUND', 'gone', 404); } }, 'j', { ...fast, now: () => (t2 += 5_000) }),
    (e) => e.code === 'AI_NOT_FOUND',
    'after the grace period it is believed',
  );
});

test('an expired session is still reported at once', async () => {
  await assert.rejects(pollJob({ job: async () => { throw new ApiError('UNAUTHORIZED', 'x', 401); } }, 'j', fast), (e) => e.code === 'UNAUTHORIZED');
});

/* ------------------------------------------------------------ a slow regex */

test('a chat line with a long run of spaces or punctuation is read in linear time', () => {
  const lines = ['a' + ' '.repeat(200_000) + 'b', 'make it symmetrical' + ' '.repeat(200_000) + 'x', '.'.repeat(200_000), '!?. '.repeat(50_000) + 'q'];
  for (const line of lines) {
    const t = process.hrtime.bigint();
    interpretCommand(line, { hasArt: true });
    const ms = Number(process.hrtime.bigint() - t) / 1e6;
    assert.ok(ms < 250, `${Math.round(ms)} ms for ${line.length} characters`);
  }
  // behaviour is unchanged
  assert.equal(interpretCommand('  Make it symmetrical!!  ', { hasArt: true }).kind, 'local');
  assert.equal(interpretCommand('please   center   it...', { hasArt: true }).kind, 'local');
  assert.equal(interpretCommand('a wolf', { hasArt: true }).kind, 'ai');
});

/* --------------------------------------------------------------- api calls */

function fakeHost(handler) {
  const calls = [];
  return {
    calls,
    version: () => 't',
    post: async (name, body) => { calls.push({ name, body }); return handler(name, body, calls.length); },
  };
}

test('verify and mark-published say which version the editor was looking at', async () => {
  const host = fakeHost(() => ({ status: 200, data: { ok: true, artwork: { id: 'a' } } }));
  const api = createApi(host);
  await api.verify('a', 'verified', 'note', 7);
  await api.markPublished('a', 'piece-1', 8);
  assert.equal(host.calls[0].body.expectedVersion, 7);
  assert.equal(host.calls[1].body.expectedVersion, 8);
});

test('restoring a backup carries on past a page that fails, and says how many items that was', async () => {
  const artwork = Array.from({ length: 60 }, (_, i) => ({ id: `a${i}`, title: `T${i}`, art: 'x' }));
  const host = fakeHost((name, body, n) => (n === 2
    ? { status: 500, data: { ok: false, error: 'AI_UPSTREAM', message: 'boom' } }
    : { status: 200, data: { ok: true, section: body.section, imported: body.items.length, skipped: [], rejected: [] } }));
  const bundle = { format: BACKUP_FORMAT, artwork, revisions: { a0: [{ n: 1, art: 'x' }] }, conversations: [{ id: 'c1' }], profiles: [], favorites: [], settings: {} };
  const progress = [];
  const r = await createApi(host).importBackup(bundle, { onProgress: (m) => progress.push(m) });
  assert.equal(r.failed, 25, 'the second page of artwork could not be sent');
  assert.equal(r.imported, 25 + 10 + 1 + 1, 'every other page went through, history and chats included');
  assert.ok(host.calls.some((c) => c.body.section === 'revisions'), 'the restore went on to the history');
  assert.ok(host.calls.some((c) => c.body.section === 'conversations'));
});

test('restoring stops only when the session is gone, because every later page would fail the same way', async () => {
  const host = fakeHost(() => ({ status: 401, data: { ok: false, error: 'UNAUTHORIZED' } }));
  const bundle = { format: BACKUP_FORMAT, artwork: [{ id: 'a', title: 't', art: 'x' }], revisions: {}, conversations: [] };
  await assert.rejects(createApi(host).importBackup(bundle), (e) => e.code === 'UNAUTHORIZED');
  assert.equal(host.calls.length, 1);
});

/* ------------------------------------------------- reference feature cache */

test('two different pieces that start the same way and have the same length do not share features', () => {
  const head = '(o.o) '.repeat(10);                                  // 60 characters, same for both
  const a = { id: 'same', art: `${head}${'#'.repeat(30)}` };
  const b = { id: 'same', art: `${head}${'\u{2588}'.repeat(30)}` };   // same id, same length, same first 24 characters
  assert.equal(a.art.length, b.art.length);
  assert.equal(a.art.slice(0, 24), b.art.slice(0, 24));
  const fa = pieceFeatures(a);
  const fb = pieceFeatures(b);
  assert.notEqual(fa, fb);
  assert.ok(fb.composition.block > fa.composition.block, 'each got its own measurements');
  assert.equal(pieceFeatures(a), fa, 'and the same piece is still cached');
});
