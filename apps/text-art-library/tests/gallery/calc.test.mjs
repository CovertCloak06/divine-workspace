// Wave 4 step 3 — the Speedup calculator's maths (tools/calc.js), no browser:
//   * the worked example from docs/chat-wave4-research.md ("Speedups and training maths")
//   * rounding (waits up, troops down), zero and empty inputs, overshoot is lost
//   * the suggested item mix, typed vs General speedups per tab, the "add a buff" formula
//   * what is remembered on the phone, checked field by field
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/calc.test.mjs

import assert from 'node:assert/strict';
import { test } from 'node:test';
import path from 'node:path';
import { APP_ROOT } from './harness.mjs';

const C = await import(path.join(APP_ROOT, 'tools/calc.js'));
const { toCount, toPercent, toSec, fmtDur, fmtNum, itemsFor, totalSec, suggestMix, leftOver, listText, training, speedup, withBuff, trainingWithBuff, emptyState, cleanState, MAX } = C;

const H = 3600;
const M = 60;
const T = (size, count) => ({ kind: 'training', size, count });
const G = (size, count) => ({ kind: 'general', size, count });
const B = (size, count) => ({ kind: 'building', size, count });
const sorted = (stacks) => [...stacks].sort((a, b) => a.kind.localeCompare(b.kind) || b.size - a.size);
/** The research example's speedups: 3×1h Training + 2×1h General + 10×5m Training. */
function exampleInv() {
  const s = emptyState();
  s.inv.training.h1 = 3;
  s.inv.training.m5 = 10;
  s.inv.general.h1 = 2;
  return s.inv;
}

test('the worked example: 1h 40m for 400, 2,000 wanted, 5h 50m of speedups → 2h 30m still to wait, enough for 1,400 troops', () => {
  const items = itemsFor(exampleInv(), 'training');
  assert.equal(totalSec(items), 5 * H + 50 * M);
  const r = training({ batchSec: toSec({ h: '1', m: '40' }), perBatch: 400, want: 2000, items });
  assert.equal(r.ok, true);
  assert.equal(r.perTroop, 15, '15 s per troop');
  assert.equal(r.batches, 5);
  assert.equal(r.total, 8 * H + 20 * M);
  assert.equal(fmtDur(r.total), '8h 20m');
  assert.equal(r.wait, 2 * H + 30 * M);
  assert.equal(fmtDur(r.wait), '2h 30m');
  assert.equal(r.canFinish, 1400);
  assert.equal(fmtNum(r.canFinish), '1,400');
  // not enough: every speedup is used, none is wasted, none is left
  assert.equal(r.mix.all, true);
  assert.equal(r.mix.waste, 0);
  assert.equal(r.mix.short, r.wait);
  assert.deepEqual(r.left, []);
  assert.equal(listText(r.mix.use), '3× 1h Training · 10× 5m Training · 2× 1h General');
});

test('one batch of the example: the speedups are enough; the mix is 1h + 8×5m Training, nothing wasted, the rest left over', () => {
  const items = itemsFor(exampleInv(), 'training');
  const r = training({ batchSec: 100 * M, perBatch: 400, want: 400, items });
  assert.equal(r.wait, 0);
  assert.equal(r.batches, 1);
  assert.equal(r.canFinish, 1400, 'what the speedups could finish is not capped at the troops wanted');
  assert.equal(listText(r.mix.use), '1× 1h Training · 8× 5m Training');
  assert.equal(r.mix.waste, 0);
  assert.equal(listText(r.left), '2× 1h Training · 2× 5m Training · 2× 1h General');
  assert.equal(totalSec(r.left), 4 * H + 10 * M);
});

test('rounding: a part batch takes its share, waits round up, troops round down, times show as d h m', () => {
  // 450 troops at 15 s each = 1h 52m 30s → shown as 1h 53m (a wait is never shown shorter)
  const r = training({ batchSec: 6000, perBatch: 400, want: 450, items: [] });
  assert.equal(r.batches, 2);
  assert.equal(r.total, 6750);
  assert.equal(fmtDur(r.total), '1h 53m');
  assert.equal(r.wait, 6750);
  // a time per troop that is not whole: 100 s for 3 troops, 10 troops → 333.33 s → 334 s
  assert.equal(training({ batchSec: 100, perBatch: 3, want: 10, items: [] }).total, 334);
  // 59 s of speedups at 15 s a troop: 3 troops, not 4
  assert.equal(training({ batchSec: 6000, perBatch: 400, want: 400, items: [G(59, 1)] }).canFinish, 3);
  assert.equal(training({ batchSec: 6000, perBatch: 400, want: 400, items: [G(60, 1)] }).canFinish, 4);
  assert.equal(fmtDur(0), '0m');
  assert.equal(fmtDur(-5), '0m');
  assert.equal(fmtDur(45), '45s');
  assert.equal(fmtDur(59), '59s');
  assert.equal(fmtDur(59.2), '1m', 'rounded up to 60 s: shown as a minute, never "60s"');
  assert.equal(fmtDur(59.6, { down: true }), '59s');
  assert.equal(fmtDur(60), '1m');
  assert.equal(fmtDur(61), '2m');
  assert.equal(fmtDur(3599), '1h');
  assert.equal(fmtDur(3599, { down: true }), '59m');
  assert.equal(fmtDur(0.5, { down: true }), '0m');
  assert.equal(fmtDur(2 * 86400 + 7 * H + 15 * M), '2d 7h 15m');
  assert.equal(fmtDur(86400 + 5 * M), '1d 5m', 'no "0h" in the middle');
  assert.equal(fmtDur(86400), '1d');
  assert.equal(toSec({ d: '1', h: '2', m: '90', s: '5' }), 86400 + 2 * H + 90 * M + 5, '90 minutes is fine');
  assert.equal(fmtNum(9999999), '9,999,999');
  assert.equal(fmtNum(-3), '0');
});

test('zero and empty inputs: hints instead of nonsense, never a crash', () => {
  assert.deepEqual(training({ batchSec: 0, perBatch: 400, want: 2000, items: [] }), { ok: false, need: 'batch', have: 0 });
  assert.deepEqual(training({ batchSec: 6000, perBatch: 0, want: 2000, items: [G(H, 1)] }), { ok: false, need: 'batch', have: H });
  assert.deepEqual(training({ batchSec: 6000, perBatch: 400, want: 0, items: [G(H, 1)] }), { ok: false, need: 'want', have: H, canFinish: 240 });
  assert.deepEqual(training({}), { ok: false, need: 'batch', have: 0 });
  assert.deepEqual(speedup({ leftSec: 0, items: [G(H, 1)] }), { ok: false, need: 'left', have: H });
  assert.deepEqual(speedup({}), { ok: false, need: 'left', have: 0 });
  // no speedups at all: the whole time is still to wait
  const none = training({ batchSec: 6000, perBatch: 400, want: 2000, items: [] });
  assert.equal(none.wait, 30000);
  assert.equal(none.canFinish, 0);
  assert.deepEqual(none.mix.use, []);
  const timer = speedup({ leftSec: 25 * M, items: [] });
  assert.equal(timer.enough, false);
  assert.equal(timer.after, 25 * M);
  assert.deepEqual(suggestMix(0, [G(H, 1)]), { use: [], used: 0, waste: 0, short: 0, all: false });
  assert.deepEqual(suggestMix(H, [G(H, 0), G(0, 4)]).use, [], 'empty stacks are ignored');
  // what was typed
  assert.equal(toCount(''), 0);
  assert.equal(toCount(undefined), 0);
  assert.equal(toCount('abc'), 0);
  assert.equal(toCount('007'), 7);
  assert.equal(toCount('1,400'), 1400);
  assert.equal(toCount('1 400'), 1400);
  assert.equal(toCount('123456789'), 99999, 'counts are capped');
  assert.equal(toCount('9'.repeat(40), 500), 500);
  assert.equal(toPercent(''), 0);
  assert.equal(toPercent('12,5'), 12.5);
  assert.equal(toPercent('+30%'), 30);
  assert.equal(toPercent('-20'), 0, 'nothing negative');
  assert.equal(toCount('-4'), 0);
  assert.equal(toSec({}), 0);
  assert.equal(toSec(null), 0);
  assert.equal(toSec({ h: 'x', m: '' }), 0);
});

test('overshoot is lost: a timer\'s waste is only what the best mix runs over, and "Enough" needs the whole timer covered', () => {
  // 50m left, only a 1h Building speedup: enough, 10m wasted
  const a = speedup({ leftSec: 50 * M, items: [B(H, 1)] });
  assert.deepEqual([a.enough, a.after, a.waste], [true, 0, 10 * M]);
  // 2h left, a 3h General: 1h wasted
  const b = speedup({ leftSec: 2 * H, items: [G(3 * H, 1)] });
  assert.equal(b.waste, H);
  assert.deepEqual(b.left, []);
  // plenty of speedups: only what is needed is used, nothing over the end
  const c = speedup({ leftSec: 2 * H + 5 * M, items: [G(H, 5), G(5 * M, 3)] });
  assert.equal(c.waste, 0);
  assert.equal(listText(c.mix.use), '2× 1h General · 1× 5m General');
  assert.equal(listText(c.left), '3× 1h General · 2× 5m General');
  // a few seconds short is not "Enough"
  const d = speedup({ leftSec: H + 30, items: [G(H, 1)] });
  assert.deepEqual([d.enough, d.after, d.waste], [false, 30, 0]);
  assert.equal(fmtDur(d.after), '30s');
  // exactly enough
  const e = speedup({ leftSec: 2 * H, items: [G(H, 2)] });
  assert.deepEqual([e.enough, e.after, e.waste], [true, 0, 0]);
});

test('the item mix: largest first while it fits, then the smallest item that covers the rest, then put back what is not needed', () => {
  // largest first while it fits: 1h, then 5m × 8
  assert.deepEqual(sorted(suggestMix(100 * M, [T(H, 3), T(5 * M, 10)]).use), [T(H, 1), T(5 * M, 8)]);
  // the smallest item that covers the rest: 1h 3m with 1h and 5m items → 1h + 5m, 2m wasted
  const cover = suggestMix(63 * M, [T(H, 2), T(5 * M, 4)]);
  assert.deepEqual(sorted(cover.use), [T(H, 1), T(5 * M, 1)]);
  assert.equal(cover.waste, 2 * M);
  // the 5m items would not cover 30m, so the 1h is used alone (not 1h + all the 5m)
  const putBack = suggestMix(30 * M, [T(H, 1), T(5 * M, 3)]);
  assert.deepEqual(sorted(putBack.use), [T(H, 1)]);
  assert.equal(putBack.waste, 30 * M);
  // 8h is not 3 × 3h: for 9h, three 3h items waste nothing (an 8h + a 3h would waste 2h)
  const nine = suggestMix(9 * H, [G(8 * H, 1), G(3 * H, 3)]);
  assert.deepEqual(nine.use, [G(3 * H, 3)]);
  assert.equal(nine.waste, 0);
  // more than enough of everything: exact, and the fewest items
  const lots = suggestMix(8 * H, [G(8 * H, 2), G(H, 20), G(M, 600)]);
  assert.deepEqual(lots.use, [G(8 * H, 1)]);
  assert.equal(lots.used, 8 * H);
  // not enough: all of them, nothing wasted, the rest still to wait
  const short = suggestMix(10 * H, [G(H, 2), T(5 * M, 3)]);
  assert.deepEqual([short.all, short.waste, short.short, short.used], [true, 0, 10 * H - 2 * H - 15 * M, 2 * H + 15 * M]);
  // what is left over
  assert.deepEqual(leftOver([G(H, 3), T(M, 2)], [G(H, 1)]), [G(H, 2), T(M, 2)]);
  assert.deepEqual(leftOver([G(H, 1)], [G(H, 1)]), []);
  assert.equal(listText([]), '');
  assert.equal(listText([G(M, 1200), T(5 * M, 1)]), '1× 5m Training · 1,200× 1m General', 'the queue\'s own kind first');
});

test('typed and General: a queue uses its own kind first and keeps General ones when that wastes little', () => {
  // the same size: the Training one is used, the General one kept
  assert.deepEqual(suggestMix(H, [G(H, 1), T(H, 1)]).use, [T(H, 1)]);
  // 55m: a 1h Training (5m wasted) rather than 11 × 5m General
  const a = suggestMix(55 * M, [T(H, 1), G(5 * M, 11)]);
  assert.deepEqual(a.use, [T(H, 1)]);
  assert.equal(a.waste, 5 * M);
  // 5m: a 5m General rather than throwing 55m of a 1h Training away
  assert.deepEqual(suggestMix(5 * M, [T(H, 1), G(5 * M, 1)]).use, [G(5 * M, 1)]);
  // the Training ones go first and General fills the gap
  assert.deepEqual(sorted(suggestMix(100 * M, [T(5 * M, 10), G(H, 1), G(M, 10)]).use), [G(H, 1), T(5 * M, 8)]);
});

test('a tie in cost goes to the mix that wastes less: 30m from a 1h Training or 6 × 5m General → the 5m ones, nothing wasted', () => {
  // both "cost" 60 (General counts double): the 1h would throw 30m away
  const a = suggestMix(30 * M, [T(H, 1), G(5 * M, 6)]);
  assert.deepEqual(a.use, [G(5 * M, 6)]);
  assert.equal(a.waste, 0);
  // 31m: 7 × 5m General would cost 70 against the 1h Training's 60, so the 1h stays the pick
  const b = suggestMix(31 * M, [T(H, 1), G(5 * M, 7)]);
  assert.deepEqual(b.use, [T(H, 1)]);
  assert.equal(b.waste, 29 * M);
  // and the same tie on a timer
  const c = speedup({ leftSec: 30 * M, items: [T(H, 1), G(5 * M, 6)] });
  assert.deepEqual([c.enough, c.waste, listText(c.mix.use), listText(c.left)], [true, 0, '6× 5m General', '1× 1h Training']);
});

test('reading what was typed: the leading whole number, thousands separators, decimals and minus signs', () => {
  assert.equal(toCount('1.5'), 1, 'not 15');
  assert.equal(toCount('1e3'), 1, 'not 13');
  assert.equal(toCount('1e21'), 1);
  assert.equal(toCount(1e21), 99999, 'a stored 1e21 is capped, not 121');
  assert.equal(toCount(1e21, MAX.troops), 9999999);
  assert.equal(toCount(12.7), 12);
  assert.equal(toCount(-4), 0);
  assert.equal(toCount(NaN), 0);
  assert.equal(toCount(Infinity), 0);
  assert.equal(toCount('1,400'), 1400);
  assert.equal(toCount('1 400'), 1400);
  assert.equal(toCount('1\u00a0400'), 1400);
  assert.equal(toCount("1'400"), 1400);
  assert.equal(toCount('12,345,678', 99999999), 12345678);
  assert.equal(toCount('12,345,678', MAX.troops), MAX.troops);
  assert.equal(toCount('1,400.5'), 1400);
  assert.equal(toCount('12,34'), 12, 'not a thousands group');
  assert.equal(toCount(' +5 '), 5);
  assert.equal(toCount('5 troops'), 5);
  assert.equal(toCount('troops 5'), 0, 'only a leading number');
  assert.equal(toCount('−5'), 0, 'a Unicode minus is a minus');
  assert.equal(toCount('－5'), 0);
  assert.equal(toCount(' -5'), 0);
  assert.equal(toSec({ h: '1.5' }), H, 'whole hours only: 1.5 is read as 1');
  assert.equal(toSec({ m: '1e3' }), M);
  assert.equal(toPercent('.5'), 0.5);
  assert.equal(toPercent('0,5'), 0.5);
  assert.equal(toPercent('12.5%'), 12.5);
  assert.equal(toPercent('−5'), 0);
  assert.equal(toPercent('1e3'), 1);
  assert.equal(toPercent(12.5), 12.5);
  assert.equal(toPercent(1e21), 10000);
  assert.equal(toPercent(-3), 0);
});

test('which speedups each tab counts: Training uses Training + General; the Speedups tab uses the picked type + General', () => {
  const s = emptyState();
  s.inv.training.h1 = 3;
  s.inv.building.h1 = 4;
  s.inv.research.m5 = 2;
  s.inv.healing.m1 = 7;
  s.inv.general.h3 = 1;
  s.inv.general.h8 = 1;
  s.inv.general.o = { d: '1', h: '', m: '', n: 2 };
  s.inv.training.o = { d: '', h: '1', m: '', n: 2 };        // the same size as the 1h: one stack
  assert.deepEqual(sorted(itemsFor(s.inv, 'training')), [G(86400, 2), G(8 * H, 1), G(3 * H, 1), T(H, 5)]);
  assert.deepEqual(sorted(itemsFor(s.inv, 'building')), [B(H, 4), G(86400, 2), G(8 * H, 1), G(3 * H, 1)]);
  assert.deepEqual(itemsFor(s.inv, 'research').filter((x) => x.kind !== 'general'), [{ kind: 'research', size: 5 * M, count: 2 }]);
  assert.deepEqual(itemsFor(s.inv, 'healing').filter((x) => x.kind !== 'general'), [{ kind: 'healing', size: M, count: 7 }]);
  assert.deepEqual(itemsFor(s.inv, 'nonsense').map((x) => x.kind), ['general', 'general', 'general'], 'an unknown type: General only');
  // typed rows have no 3h / 8h: a stray value there is not counted
  s.inv.building.h8 = 5;
  assert.equal(itemsFor(s.inv, 'building').some((x) => x.kind === 'building' && x.size === 8 * H), false);
  // an "Other" with no size, or none of them, counts nothing
  s.inv.general.o = { d: '', h: '', m: '', n: 9 };
  s.inv.training.o = { d: '2', h: '', m: '', n: 0 };
  assert.equal(totalSec(itemsFor(s.inv, 'training')), 3 * H + 3 * H + 8 * H);
  // a Building timer does not use Training speedups, and the Training tab does not use Building ones
  const inv = emptyState().inv;
  inv.training.h1 = 2;
  inv.building.h1 = 1;
  assert.equal(speedup({ leftSec: 2 * H, items: itemsFor(inv, 'building') }).after, H);
  assert.equal(speedup({ leftSec: 2 * H, items: itemsFor(inv, 'training') }).enough, true);
  assert.equal(training({ batchSec: 2 * H, perBatch: 100, want: 100, items: itemsFor(inv, 'training') }).wait, 0);
  inv.training.h1 = 0;
  assert.equal(training({ batchSec: 2 * H, perBatch: 100, want: 100, items: itemsFor(inv, 'training') }).wait, 2 * H);
});

test('"what if I add a buff" (about): shown time × (100 + b) ÷ (100 + b + extra)', () => {
  assert.equal(withBuff(6000, 0, 50), 4000);
  assert.equal(withBuff(6000, 20, 30), 4800);
  assert.equal(withBuff(6000, 100, 100), 4000);
  assert.equal(withBuff(6000, 20, 0), 6000);
  assert.equal(withBuff(6000, '', ''), 6000, 'empty is 0');
  assert.equal(withBuff(6000, -50, -10), 6000, 'nothing negative');
  // the example with +50%: 1h 6m 40s per batch, 5h 33m 20s in all: the 5h 50m of speedups cover it
  const r = trainingWithBuff({ batchSec: 6000, perBatch: 400, want: 2000, have: 21000, now: 0, extra: 50 });
  assert.deepEqual(r, { batch: 4000, total: 20000, wait: 0 });
  assert.equal(fmtDur(r.batch), '1h 7m');
  // with a training speed already at +20% and +30% more: 1h 20m per batch, 6h 40m in all, 50m to wait
  const s = trainingWithBuff({ batchSec: 6000, perBatch: 400, want: 2000, have: 21000, now: 20, extra: 30 });
  assert.deepEqual(s, { batch: 4800, total: 24000, wait: 3000 });
  assert.equal(trainingWithBuff({ batchSec: 6000, perBatch: 400, want: 2000, have: 0, now: 0, extra: 0 }), null, 'no buff typed: nothing to show');
  assert.equal(trainingWithBuff({ batchSec: 0, perBatch: 400, want: 2000, have: 0, now: 0, extra: 10 }), null);
  // an exact total is not pushed up a second by rounding on the way (3m for 250, 700 wanted, +40%: 6m)
  const t = trainingWithBuff({ batchSec: 180, perBatch: 250, want: 700, have: 0, now: 0, extra: 40 });
  assert.equal(t.total, 360);
  assert.equal(fmtDur(t.total), '6m');
  const u = trainingWithBuff({ batchSec: 180, perBatch: 1, want: 700, have: 0, now: 20, extra: 5 });
  assert.equal(u.total, 120960);
  assert.equal(fmtDur(u.total), '1d 9h 36m');
});

test('huge numbers (99,999 × 8h, 9,999,999 troops, the biggest times): plain text, never NaN, Infinity or 1e+21', () => {
  const plain = (t, what) => assert.doesNotMatch(String(t), /NaN|Infinity|\de[+-]?\d|undefined|null/, `${what}: ${t}`);
  const inv = emptyState().inv;
  for (const kind of Object.keys(inv)) {
    for (const key of Object.keys(inv[kind])) if (key !== 'o') inv[kind][key] = toCount('999999');
    inv[kind].o = { d: '999', h: '99999', m: '99999', n: 99999 };
  }
  assert.equal(inv.general.h8, 99999);
  const items = itemsFor(inv, 'training');
  const have = totalSec(items);
  assert.ok(Number.isSafeInteger(have), `${have}`);
  plain(fmtDur(have), 'have');
  plain(listText(items), 'items');
  const eight = totalSec([G(8 * H, 99999)]);
  assert.equal(eight, 2879971200);
  assert.equal(fmtDur(eight), '33333d');
  const big = { d: '999', h: '99999', m: '99999', s: '99999' };
  for (const [batchSec, perBatch] of [[toSec(big), 1], [1, MAX.perBatch], [toSec(big), MAX.perBatch]]) {
    const r = training({ batchSec, perBatch, want: toCount('9,999,999', MAX.troops), items });
    assert.equal(r.ok, true);
    for (const [k, v] of Object.entries({ wait: r.wait, total: r.total, can: r.canFinish, batches: r.batches })) {
      assert.ok(Number.isFinite(v) && v >= 0, `${k} = ${v}`);
    }
    plain(fmtDur(r.wait), 'wait');
    plain(fmtDur(r.total), 'total');
    plain(fmtNum(r.canFinish), 'can finish');
    plain(fmtNum(r.batches), 'batches');
    plain(listText(r.mix.use), 'mix');
    plain(listText(r.left), 'left');
    plain(fmtDur(r.mix.waste), 'waste');
    const b = trainingWithBuff({ batchSec, perBatch, want: 9999999, have, now: 10000, extra: 10000 });
    plain(fmtDur(b.batch) + fmtDur(b.total) + fmtDur(b.wait), 'buff');
  }
  const timer = speedup({ leftSec: toSec(big), items });
  assert.equal(timer.ok, true);
  plain(`${fmtDur(timer.after)} ${fmtDur(timer.waste)} ${listText(timer.mix.use)} ${listText(timer.left)}`, 'timer');
  // the biggest timer with only a few speedups
  const few = speedup({ leftSec: toSec(big), items: [G(M, 1)] });
  plain(fmtDur(few.after), 'few');
});

test('remembered numbers are checked field by field; anything odd gives the fresh value', () => {
  const fresh = emptyState();
  assert.equal(fresh.tab, 'train');
  assert.equal(fresh.type, 'building');
  assert.deepEqual(fresh.inv.general, { m1: 0, m5: 0, h1: 0, h3: 0, h8: 0, o: { d: '', h: '', m: '', n: 1 } });
  assert.deepEqual(fresh.inv.training, { m1: 0, m5: 0, h1: 0, o: { d: '', h: '', m: '', n: 1 } });
  for (const junk of [null, undefined, 'text', 42, [], [1, 2]]) assert.deepEqual(cleanState(junk), fresh);
  const s = cleanState({
    tab: 'speed', type: 'healing', batch: { d: '0', h: '1', m: '40', s: '<b>' }, per: '400', want: '2,000', left: { h: 2 },
    now: '12.5', extra: '+30%', inv: { training: { h1: '3', m5: 1e9, m1: -4, h8: 7, o: { d: '1', n: '2' } }, general: 'nope', bogus: { m1: 1 } },
  });
  assert.equal(s.tab, 'speed');
  assert.equal(s.type, 'healing');
  assert.deepEqual(s.batch, { d: '0', h: '1', m: '40', s: '' });
  assert.equal(s.want, '2,000');
  assert.deepEqual(s.left, { d: '', h: '2', m: '', s: '' });
  assert.equal(s.now, '12.5');
  assert.equal(s.extra, '+30', 'up to the first character a number box would not hold');
  assert.deepEqual(s.inv.training, { m1: 0, m5: 99999, h1: 3, o: { d: '1', h: '', m: '', n: 2 } }, 'counts are whole numbers ≥ 0, capped; no 8h for a typed kind');
  assert.deepEqual(s.inv.general, fresh.inv.general);
  assert.equal(s.inv.bogus, undefined);
  assert.equal(cleanState({ tab: 'other', type: 'general' }).tab, 'train');
  assert.equal(cleanState({ type: 'general' }).type, 'building', 'General is not a timer type');
  // round trip through JSON
  assert.deepEqual(cleanState(JSON.parse(JSON.stringify(s))), s);
  // stored numbers stay numbers (never "1e+21" read as 121); text keeps what it was read as
  const n = cleanState({ per: 1e21, want: '1e21', batch: { h: -3, m: 1e-7, s: 12.5 }, now: 1e21, extra: '1.5e3', inv: { general: { h1: 1e21, m1: -2 } } });
  assert.equal(n.per, '1000000000');
  assert.equal(toCount(n.per, MAX.perBatch), MAX.perBatch);
  assert.equal(n.want, '1');
  assert.deepEqual(n.batch, { d: '', h: '', m: '0', s: '12.5' });
  assert.equal(n.now, '10000000', 'cut to 8 characters');
  assert.equal(n.extra, '1.5');
  assert.equal(n.inv.general.h1, 99999);
  assert.equal(n.inv.general.m1, 0);
});
