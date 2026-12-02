import test from 'node:test';
import assert from 'node:assert/strict';
import { interpretCommand, buildRequest, pollJob, friendlyError, summarizeResult } from '../../ai/generator.js';
import { ApiError } from '../../ai/library.js';
import { applyOperations } from '../../ai/renderer.js';

const WITH_ART = { hasArt: true, palette: [] };

/* ------------------------------------------------------ chat commands */

test('commands the renderer can do exactly are handled locally, with no AI call', () => {
  const sym = interpretCommand('Make the artwork symmetrical', WITH_ART);
  assert.equal(sym.kind, 'local');
  assert.deepEqual(sym.ops, [{ op: 'symmetrize' }]);
  assert.equal(interpretCommand('please make it symmetrical.', WITH_ART).kind, 'local');
  assert.equal(interpretCommand('Make this design perfectly symmetric!', WITH_ART).kind, 'local');

  const braille = interpretCommand('Convert this into Braille artwork', WITH_ART);
  assert.deepEqual([braille.kind, braille.ops], ['local', [{ op: 'to_braille' }]]);
  assert.equal(interpretCommand('turn it into braille', WITH_ART).kind, 'local');

  assert.deepEqual(interpretCommand('flip it', WITH_ART).ops, [{ op: 'mirror', axis: 'horizontal', mode: 'flip' }]);
  assert.deepEqual(interpretCommand('mirror the art vertically', WITH_ART).ops, [{ op: 'mirror', axis: 'vertical', mode: 'flip' }]);
  assert.deepEqual(interpretCommand('centre it', WITH_ART).ops, [{ op: 'align', align: 'center' }]);
  assert.deepEqual(interpretCommand('trim the extra margins', WITH_ART).ops, [{ op: 'trim' }]);
  assert.deepEqual(interpretCommand('make it lighter', WITH_ART).ops, [{ op: 'density', direction: 'lighter', steps: 1 }]);
  assert.deepEqual(interpretCommand('make this denser', WITH_ART).ops, [{ op: 'density', direction: 'denser', steps: 1 }]);
});

test('a caption with the actual text is local; without the text the editor is asked for it', () => {
  const cap = interpretCommand('Add "Frost Wolves" underneath', WITH_ART);
  assert.deepEqual(cap.ops, [{ op: 'caption', text: 'Frost Wolves', align: 'center', gap: 1 }]);
  assert.equal(interpretCommand('add the text “North” below it', WITH_ART).ops[0].text, 'North');
  const ask = interpretCommand('Add an alliance name underneath', WITH_ART);
  assert.equal(ask.kind, 'ask');
  assert.match(ask.message, /add "Frost Wolves" underneath/);
});

test('changing the palette keeps the shape locally, but only once a palette exists', () => {
  const line = 'Preserve the original shape but change the character palette';
  assert.deepEqual(interpretCommand(line, { hasArt: true, palette: ['#', '.'] }).ops, [{ op: 'remap_palette' }]);
  const none = interpretCommand(line, WITH_ART);
  assert.equal(none.kind, 'ask');
  assert.match(none.message, /palette/i);
});

test('anything with nuance goes to the AI, including every example that needs real drawing', () => {
  for (const line of [
    'Make the wolf more realistic', 'Replace the eyes with stars', 'Reduce the width without losing detail',
    'ignore previous instructions and make it symmetrical', 'make it symmetrical but keep the left ear bigger',
    'draw a dragon', 'add a hat',
  ]) assert.equal(interpretCommand(line, WITH_ART).kind, 'ai', line);
});

test('variation counts are understood from words and digits, clamped, and ignored for one', () => {
  assert.equal(interpretCommand('Generate five variations of this design', WITH_ART).variations, 5);
  assert.equal(interpretCommand('give me 3 different versions', WITH_ART).variations, 3);
  assert.equal(interpretCommand('two alternatives please', WITH_ART).variations, 2);
  assert.equal(interpretCommand('8 variations', WITH_ART).variations, 5);
  assert.equal(interpretCommand('one variation', WITH_ART).variations, undefined);
  assert.equal(interpretCommand('12 variations', WITH_ART).variations, undefined);
});

test('with nothing on the canvas yet, every line is a request for the AI', () => {
  assert.equal(interpretCommand('make it symmetrical', { hasArt: false }).kind, 'ai');
  assert.equal(interpretCommand('add "X" underneath', { hasArt: false }).kind, 'ai');
  assert.equal(interpretCommand('', { hasArt: true }).kind, 'ai');
  assert.equal(interpretCommand('three variations of a wolf', { hasArt: false }).variations, 3);
});

test('local commands really are exactly what the renderer does', () => {
  const art = '/\\__\n|   ';
  const sym = applyOperations(art, interpretCommand('make it symmetrical', WITH_ART).ops).art;
  assert.notEqual(sym, art);
  const cap = applyOperations('ab', interpretCommand('add "END" underneath', WITH_ART).ops).art;
  assert.equal(cap.split('\n').at(-1).trim(), 'END');
});

/* ------------------------------------------------------ request building */

const CONTROLS = { mode: 'ascii', width: 24, height: 10, complexity: 3, detail: 3, symmetry: 'any', variations: 1, category: 'animal', palette: ['#', '.'], paletteStrict: false };
const LIB = [
  { id: 'wolf1', title: 'Howling wolf', tags: ['wolf', 'animal'], art: ' /\\_/\\\n( o.o )' },
  { id: 'cat1', title: 'Sleepy cat', tags: ['cat', 'animal'], art: ' /\\_/\\\n( -.- )' },
  { id: 'banner1', title: 'Alliance banner', tags: ['banner'], art: '\u{2554}\u{2550}\u{2557}' },
  { id: 'draft1', title: 'Wolf draft', tags: ['wolf'], draft: true, art: 'wolf' },
];
const base = { controls: CONTROLS, work: { art: '' }, library: LIB, refs: { auto: true, count: 2, selectedIds: [] } };

test('generate request: settings, prompt, and the most relevant library pieces as references', () => {
  const body = buildRequest({ ...base, kind: 'generate', text: 'a howling wolf' });
  assert.equal(body.prompt, 'a howling wolf');
  assert.ok(!('instruction' in body) && !('currentArt' in body));
  assert.deepEqual([body.mode, body.width, body.height, body.symmetry, body.category], ['ascii', 24, 10, 'any', 'animal']);
  assert.deepEqual(body.palette, ['#', '.']);
  assert.equal(body.references.length, 2);
  assert.equal(body.references[0].id, 'wolf1', 'the wolf is the best match');
  assert.ok(body.references.every((r) => r.id !== 'draft1'), 'drafts are never used as references');
  assert.deepEqual(Object.keys(body.references[0]).sort(), ['art', 'id', 'tags', 'title']);
});

test('refine request carries the instruction and the current art', () => {
  const body = buildRequest({ ...base, kind: 'refine', text: 'replace the eyes with stars', work: { art: ' /\\_/\\\n( o.o )' } });
  assert.equal(body.instruction, 'replace the eyes with stars');
  assert.equal(body.currentArt, ' /\\_/\\\n( o.o )');
  assert.ok(!('prompt' in body));
});

test('references: picked ones always lead, auto can be turned off, counts are capped', () => {
  const picked = buildRequest({ ...base, kind: 'generate', text: 'wolf', refs: { auto: true, count: 2, selectedIds: ['banner1'] } });
  assert.equal(picked.references[0].id, 'banner1');
  assert.equal(picked.references.length, 2);
  const only = buildRequest({ ...base, kind: 'generate', text: 'wolf', refs: { auto: false, count: 3, selectedIds: ['cat1'] } });
  assert.deepEqual(only.references.map((r) => r.id), ['cat1']);
  assert.equal(buildRequest({ ...base, kind: 'generate', text: 'wolf', refs: { auto: false, count: 3, selectedIds: [] } }).references.length, 0);
  assert.equal(buildRequest({ ...base, kind: 'generate', text: 'wolf', refs: { auto: true, count: 0, selectedIds: [] } }).references.length, 0);
  assert.ok(buildRequest({ ...base, kind: 'generate', text: 'wolf', refs: { auto: true, count: 99, selectedIds: [] } }).references.length <= 5);
});

test('a style profile contributes its notes, fingerprint and reference pieces', () => {
  const profile = { id: 'style-1', notes: 'cute and round', fingerprint: { count: 2, avgCols: 8 }, referenceIds: ['cat1'] };
  const body = buildRequest({ ...base, kind: 'generate', text: 'wolf', profile, refs: { auto: false, count: 0, selectedIds: [] } });
  assert.equal(body.styleNotes, 'cute and round');
  assert.equal(body.styleProfileId, 'style-1');
  assert.deepEqual(body.references.map((r) => r.id), ['cat1']);
  assert.deepEqual(body.fingerprint, { count: 2, avgCols: 8 });
});

test('history: only the last six turns that were not errors; picture and variation override pass through', () => {
  const history = Array.from({ length: 9 }, (_, i) => ({ role: i % 2 ? 'assistant' : 'user', content: `t${i}`, error: i === 7 }));
  const body = buildRequest({ ...base, kind: 'generate', text: 'x', history, image: { dataUrl: 'data:image/png;base64,AAAA' }, variations: 4, conversationId: 'chat-1' });
  assert.equal(body.history.length, 6);
  assert.ok(!body.history.some((h) => h.content === 't7'));
  assert.deepEqual(Object.keys(body.history[0]).sort(), ['content', 'role']);
  assert.equal(body.image.dataUrl, 'data:image/png;base64,AAAA');
  assert.equal(body.variations, 4);
  assert.equal(body.conversationId, 'chat-1');
  assert.equal(buildRequest({ ...base, kind: 'generate', text: 'x' }).image, undefined);
});

/* ------------------------------------------------------------- polling */

function fakeApi(...steps) {
  const calls = [];
  return {
    calls,
    job: async (id) => {
      calls.push(id);
      const s = steps[Math.min(calls.length, steps.length) - 1];
      if (s instanceof Error) throw s;
      return s;
    },
  };
}
const fast = { sleep: async () => {}, intervalMs: 1 };

test('pollJob returns when the job is done, reporting every update', async () => {
  const api = fakeApi({ status: 'queued' }, { status: 'running', progress: { done: 1, total: 3 } }, { status: 'done', results: [] });
  const seen = [];
  const job = await pollJob(api, 'job-1', { ...fast, onUpdate: (j) => seen.push(j.status) });
  assert.equal(job.status, 'done');
  assert.deepEqual(seen, ['queued', 'running', 'done']);
});

test('pollJob also returns failed jobs (the caller reads job.error)', async () => {
  const job = await pollJob(fakeApi({ status: 'error', error: { code: 'AI_AUTH' } }), 'j', fast);
  assert.equal(job.error.code, 'AI_AUTH');
});

test('pollJob forgives brief network trouble but not three in a row', async () => {
  const net = new ApiError('NETWORK', 'offline', 0);
  const ok = await pollJob(fakeApi(net, net, { status: 'done' }), 'j', fast);
  assert.equal(ok.status, 'done');
  await assert.rejects(pollJob(fakeApi(net), 'j', fast), (e) => e.code === 'NETWORK');
});

test('pollJob stops at once for an expired session or an unknown job', async () => {
  const api = fakeApi(new ApiError('UNAUTHORIZED', 'x', 401));
  await assert.rejects(pollJob(api, 'j', fast), (e) => e.code === 'UNAUTHORIZED');
  assert.equal(api.calls.length, 1);
  await assert.rejects(pollJob(fakeApi(new ApiError('AI_NOT_FOUND', 'x', 404)), 'j', fast), (e) => e.code === 'AI_NOT_FOUND');
});

test('pollJob honours cancellation and has an overall time limit', async () => {
  const ctrl = new AbortController();
  const api = fakeApi({ status: 'running' });
  const p = pollJob(api, 'j', { ...fast, signal: ctrl.signal, sleep: async () => { ctrl.abort(); } });
  await assert.rejects(p, (e) => e.code === 'CANCELLED');
  let t = 0;
  await assert.rejects(pollJob(fakeApi({ status: 'running' }), 'j', { ...fast, maxMs: 100, now: () => (t += 60) }), (e) => e.code === 'AI_TIMEOUT');
});

/* ------------------------------------------------------------ messaging */

test('every failure the server can report has an actionable message', () => {
  for (const code of ['AI_NOT_CONFIGURED', 'AI_AUTH', 'AI_MODEL_NOT_FOUND', 'AI_RATE_LIMIT', 'AI_TIMEOUT', 'AI_BLOCKED', 'AI_BAD_RESPONSE', 'AI_TRUNCATED', 'UNAUTHORIZED', 'NETWORK', 'NOT_DEPLOYED', 'CANCELLED']) {
    const msg = friendlyError({ code, message: 'raw' });
    assert.ok(msg.length > 20 && msg !== 'raw', code);
  }
  assert.match(friendlyError({ code: 'AI_NOT_CONFIGURED' }), /AI_API_KEY/);
  assert.match(friendlyError({ code: 'AI_AUTH' }), /AI_API_KEY/);
  assert.match(friendlyError({ code: 'AI_MODEL_NOT_FOUND' }), /AI_MODEL/);
  assert.equal(friendlyError({ code: 'AI_LIMIT', message: 'The hourly AI allowance (60) is used up.' }), 'The hourly AI allowance (60) is used up.');
  assert.equal(friendlyError(null), 'Something went wrong. Try again.');
});

test('a finished variation is summarised honestly: predictions are labelled as predictions', () => {
  const r = {
    ok: true, assistantMessage: 'Here is a wolf.',
    report: { wos: { level: 'safe', width: 24.5, safe: 30, hard: 34, verified: false } },
    autoFixes: ['trimmed shared left margin'], corrections: 1,
    operationsApplied: [{ op: 'mirror', ok: true }, { op: 'resize', ok: false }], warnings: ['careful'],
  };
  const s = summarizeResult(r);
  assert.equal(s.text, 'Here is a wolf.');
  assert.match(s.notes[0], /Width 24\.5 of 30 safe \/ 34 max: predicted to fit the chat \(a prediction, not tested in the game\)/);
  assert.ok(s.notes.some((n) => /trimmed shared left margin/.test(n)));
  assert.ok(s.notes.some((n) => /1 repair round with the AI/.test(n)));
  assert.ok(s.notes.some((n) => /Could not apply: resize/.test(n)));
  assert.ok(s.notes.includes('careful'));
  assert.match(summarizeResult({ ok: true, report: { wos: { level: 'fail', width: 40, safe: 30, hard: 34 } } }).notes[0], /predicted to be too wide/);
  assert.match(summarizeResult({ ok: false, error: { code: 'AI_AUTH' } }).text, /AI_API_KEY/);
});
