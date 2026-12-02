import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createState, blankWork, isDirty, workSignature, pushUndo, setArt, undo, redo, loadWork,
  settingsFromState, applySettings, applyProfile, buildPalette, MAX_UNDO, DEFAULT_CONTROLS,
} from '../../ai/state.js';
import { segmentGraphemes } from '../../ai/graphemes.js';

test('a brand new empty piece is not "unsaved"; typing makes it so', () => {
  const S = createState();
  assert.equal(isDirty(S.work), false);
  S.work.art = 'x';
  assert.equal(isDirty(S.work), true);
});

test('a loaded saved piece is clean until its content changes; metadata that is not content does not count', () => {
  const S = createState();
  loadWork(S, { id: 'ai-1', version: 3, title: 'Wolf', art: 'ab', tags: ['a'], category: 'animal', favorite: true });
  assert.equal(isDirty(S.work), false);
  assert.equal(S.work.version, 3);
  S.work.favorite = false;
  S.work.verification = { state: 'verified' };
  assert.equal(isDirty(S.work), false);
  S.work.title = 'Wolf 2';
  assert.equal(isDirty(S.work), true);
  S.work.title = 'Wolf';
  assert.equal(isDirty(S.work), false, 'putting it back is not a change');
  S.work.tags = ['a', 'b'];
  assert.equal(isDirty(S.work), true);
});

test('undo and redo walk the history; a new change clears redo; history is bounded', () => {
  const S = createState();
  S.work.art = 'one';
  assert.equal(setArt(S, 'two'), true);
  assert.equal(setArt(S, 'three'), true);
  assert.equal(setArt(S, 'three'), false, 'no-op changes record nothing');
  assert.equal(S.undo.length, 2);
  assert.equal(undo(S), true);
  assert.equal(S.work.art, 'two');
  assert.equal(undo(S), true);
  assert.equal(S.work.art, 'one');
  assert.equal(undo(S), false);
  assert.equal(redo(S), true);
  assert.equal(S.work.art, 'two');
  setArt(S, 'branch');
  assert.equal(S.redo.length, 0);
  assert.equal(redo(S), false);

  const T = createState();
  for (let i = 0; i < MAX_UNDO + 20; i++) setArt(T, `v${i}`);
  assert.equal(T.undo.length, MAX_UNDO);
});

test('typing can group many keystrokes into one undo step', () => {
  const S = createState();
  S.work.art = 'a';
  pushUndo(S);
  for (const c of ['ab', 'abc', 'abcd']) setArt(S, c, { track: false });
  assert.equal(S.undo.length, 1);
  undo(S);
  assert.equal(S.work.art, 'a');
});

test('loading a different piece resets history unless asked to keep it', () => {
  const S = createState();
  S.work.art = 'x';
  setArt(S, 'y');
  loadWork(S, { id: 'ai-2', title: 'T', art: 'z' });
  assert.deepEqual([S.undo.length, S.redo.length], [0, 0]);
  S.work.art = 'z2';
  loadWork(S, { title: 'Variation', art: 'v' }, { keepHistory: true });
  assert.equal(S.undo.at(-1), 'z2', 'the previous art can be brought back with Undo');
  assert.equal(S.work.id, null, 'a fresh result has no library id yet');
  assert.equal(isDirty(S.work), true, 'and counts as unsaved');
});

test('settings round trip through the server whitelist shape', () => {
  const S = createState();
  S.controls.mode = 'braille';
  S.controls.width = 20;
  S.controls.palette = ['#', '.'];
  S.refs.count = 2;
  S.refs.auto = false;
  const s = settingsFromState(S);
  assert.deepEqual(s.defaults, { mode: 'braille', width: 20, height: DEFAULT_CONTROLS.height, complexity: 3, detail: 3, symmetry: 'any' });
  const T = createState();
  applySettings(T, s);
  assert.deepEqual([T.controls.mode, T.controls.width, T.controls.palette, T.refs.count, T.refs.auto], ['braille', 20, ['#', '.'], 2, false]);
  applySettings(T, null);
  applySettings(T, { defaults: { width: 'x'.length }, palette: 'nope' });
  assert.deepEqual(T.controls.palette, ['#', '.']);
});

test('a style profile can bring its own defaults and palette; none clears the selection', () => {
  const S = createState();
  applyProfile(S, { id: 'style-1', defaults: { mode: 'unicode', symmetry: 'symmetrical', variations: 3 }, palette: ['*'] });
  assert.deepEqual([S.controls.mode, S.controls.symmetry, S.controls.variations, S.controls.palette], ['unicode', 'symmetrical', 3, ['*']]);
  assert.equal(S.profile.id, 'style-1');
  applyProfile(S, null);
  assert.equal(S.profile, null);
  applyProfile(S, { id: 'style-2', defaults: {}, palette: [] });
  assert.deepEqual(S.controls.palette, ['*'], 'an empty profile palette does not wipe the editor\'s own');
});

test('buildPalette: chosen groups plus typed extras, de-duplicated, whitespace ignored, bounded', () => {
  const groups = [{ label: 'Lines', chars: ['-', '|', '+'] }, { label: 'Dots', chars: ['.', ':', '-'] }, { label: 'Stars', chars: ['*'] }];
  assert.deepEqual(buildPalette(groups, new Set(['Lines', 'Dots']), '', segmentGraphemes), ['-', '|', '+', '.', ':']);
  assert.deepEqual(buildPalette(groups, new Set(['Stars']), ' *#\u{1F43A} ', segmentGraphemes), ['*', '#', '\u{1F43A}']);
  assert.deepEqual(buildPalette(groups, new Set(), '', segmentGraphemes), []);
  const big = [{ label: 'Big', chars: Array.from({ length: 900 }, (_, i) => String.fromCodePoint(0x4e00 + i)) }];
  assert.equal(buildPalette(big, new Set(['Big']), '', segmentGraphemes).length, 400);
});

test('events: listeners fire, can unsubscribe, and one failing listener does not stop the others', () => {
  const S = createState();
  const seen = [];
  const off = S.on('work', (p) => seen.push(`a${p}`));
  S.on('work', () => { throw new Error('boom'); });
  S.on('work', (p) => seen.push(`c${p}`));
  const log = console.error;
  console.error = () => {};
  try { S.emit('work', 1); off(); S.emit('work', 2); } finally { console.error = log; }
  assert.deepEqual(seen, ['a1', 'c1', 'c2']);
  assert.equal(workSignature(blankWork()), workSignature(blankWork()));
});
