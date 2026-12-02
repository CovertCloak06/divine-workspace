import test from 'node:test';
import assert from 'node:assert/strict';
import { compareCompositions, keepsComposition } from '../../ai/composition.js';

const FACE = ['    /\\___/\\', '   /  o o  \\', '  (   =^=   )', '   \\  ~~~  /', '    \\_____/'].join('\n');
// the same face drawn a little narrower (what a width repair looks like)
const FACE_SLIM = ['   /\\___/\\', '  / o o \\', ' (  =^=  )', '  \\ ~~~ /', '   \\___/'].join('\n');
const BANNER = ['\u{2554}\u{2550}\u{2550}\u{2550}\u{2550}\u{2550}\u{2550}\u{2557}', '\u{2551} ALLY \u{2551}', '\u{255A}\u{2550}\u{2550}\u{2550}\u{2550}\u{2550}\u{2550}\u{255D}'].join('\n');
const TREE = ['    *', '   ***', '  *****', ' *******', '    |'].join('\n');

test('identical art, and the same art with a different indent, are the same drawing', () => {
  assert.equal(compareCompositions(FACE, FACE).score, 1);
  const moved = FACE.split('\n').map((l) => `      ${l}`).join('\n');
  assert.equal(compareCompositions(FACE, moved).score, 1);
});

test('a narrower redraw of the same picture still counts as the same drawing', () => {
  const c = compareCompositions(FACE, FACE_SLIM);
  assert.ok(c.score >= 0.85, `slim face scored ${c.score}`);
  assert.equal(keepsComposition(FACE, FACE_SLIM).ok, true);
});

test('a different picture does not: banner and tree are rejected as replacements for a face', () => {
  assert.ok(compareCompositions(FACE, BANNER).score < 0.65);
  assert.ok(compareCompositions(FACE, TREE).score < 0.65);
  assert.equal(keepsComposition(FACE, BANNER).ok, false);
  assert.equal(keepsComposition(FACE, TREE).ok, false);
});

test('losing most of the rows or most of the ink fails the structural bounds', () => {
  const half = FACE.split('\n').slice(0, 2).join('\n');
  assert.equal(keepsComposition(FACE, half).ok, false);
  const outlineOnly = FACE.replace(/[o=^~]/g, ' ');
  assert.ok(keepsComposition(FACE, outlineOnly).ink < 1);
  assert.equal(keepsComposition(FACE, '.').ok, false);
});

test('adding a short caption below keeps the drawing', () => {
  const captioned = `${FACE}\n\n    WOLVES`;
  assert.equal(keepsComposition(FACE, captioned).ok, true);
});

test('empty art is handled without throwing', () => {
  assert.equal(compareCompositions('', '   \n  ').score, 1);
  assert.equal(compareCompositions(FACE, '').score, 0);
  assert.equal(compareCompositions('', FACE).score, 0);
  assert.equal(keepsComposition('', FACE).ok, false);
});

test('the score is symmetric in its arguments', () => {
  assert.equal(compareCompositions(FACE, TREE).score, compareCompositions(TREE, FACE).score);
});
