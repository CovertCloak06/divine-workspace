// Frostline — the Speedup calculator's maths (tools/speedup-calc.js shows it). Pure code:
// no page, no storage, no network, no game data — players type the times and counts their
// own game shows. Times are whole seconds. The rules (docs/chat-wave4-research.md,
// "Speedups and training maths"):
//   * a speedup takes exactly its time off one running timer; time over the end is lost
//   * General speedups work on any queue; a typed one (Building, Research, Training,
//     Healing) only on its own, so a queue can use its own kind + General
//   * the camp's timer already includes every buff, so time per troop = batch time ÷ troops

export const SIZES = { m1: 60, m5: 300, h1: 3600, h3: 10800, h8: 28800 };
/** The item sizes players can hold (check in game): General has two more than the typed kinds. */
export const GENERAL_SIZES = ['m1', 'm5', 'h1', 'h3', 'h8'];
export const TYPED_SIZES = ['m1', 'm5', 'h1'];
export const TYPES = ['building', 'research', 'training', 'healing'];
export const KINDS = [...TYPES, 'general'];
export const KIND_LABEL = { building: 'Building', research: 'Research', training: 'Training', healing: 'Healing', general: 'General' };
/** A General minute counts double when choosing a mix, so a queue's own speedups go first. */
const GENERAL_WEIGHT = 2;
export const MAX = { count: 99999, troops: 9999999, perBatch: 999999, days: 999, field: 99999, percent: 10000 };

/* ------------------------------------------------------------ reading what was typed */
/** A leading minus: "-", the Unicode minus "−", dashes and full-width minus signs. */
const negative = (v) => /^\s*[-\u2212\u2010-\u2015\ufe63\uff0d]/.test(String(v ?? ''));
/** The leading whole number, with thousands separators ("1,400", "1 400", "1'400"). */
const LEADING = /^\s*\+?(\d{1,3}(?:[,'\u00a0\u202f ]\d{3})+(?!\d)|\d+)/;
/**
 * A whole number as typed: "1,400" or "1 400" → 1400; only the leading whole number counts
 * ("1.5" → 1, "1e3" → 1); empty, negative or nonsense → 0; capped. A number (as stored) is
 * read as a number: 1e21 → the cap.
 */
export function toCount(v, max = MAX.count) {
  if (typeof v === 'number') return Number.isFinite(v) && v > 0 ? Math.min(max, Math.floor(v)) : 0;
  if (negative(v)) return 0;
  const m = LEADING.exec(String(v ?? ''));
  return m ? Math.min(max, Number(m[1].replace(/\D/g, ''))) : 0;
}
/** A percentage as typed: "12.5", "12,5", ".5" or "+30%" → a number; empty or negative → 0; capped. */
export function toPercent(v) {
  if (typeof v === 'number') return Number.isFinite(v) && v > 0 ? Math.min(MAX.percent, v) : 0;
  if (negative(v)) return 0;
  const m = /\d*[.,]?\d+/.exec(String(v ?? ''));
  return m ? Math.min(MAX.percent, Number(m[0].replace(',', '.'))) : 0;
}
/** { d, h, m, s } as typed → whole seconds. Hours and minutes over 23/59 are fine ("90m"). */
export const toSec = (t = {}) => toCount(t?.d, MAX.days) * 86400 + toCount(t?.h, MAX.field) * 3600
  + toCount(t?.m, MAX.field) * 60 + toCount(t?.s, MAX.field);

/* ------------------------------------------------------------ showing numbers */
/**
 * A length of time as d h m: "2d 7h 15m", "8h 20m", "1h". Under a minute: "45s".
 * Rounded up to the minute (a wait is never shown shorter than it is); down: true rounds
 * down (for what is left over). Nothing → "0m".
 */
export function fmtDur(sec, { down = false } = {}) {
  const s = Number(sec);
  if (!(s > 0)) return '0m';
  if (s < 60) {
    const w = down ? Math.floor(s) : Math.ceil(s);
    if (w < 60) return w ? `${w}s` : '0m';                        // (59.2 s rounds up to 1m)
  }
  const m = down ? Math.floor(s / 60) : Math.ceil(s / 60);
  const d = Math.floor(m / 1440);
  const h = Math.floor((m % 1440) / 60);
  const mm = m % 60;
  return [d && `${d}d`, h && `${h}h`, mm && `${mm}m`].filter(Boolean).join(' ');
}
/** 1400 → "1,400". */
export const fmtNum = (n) => Math.max(0, Math.floor(Number(n) || 0)).toLocaleString('en-US');

/* ------------------------------------------------------------ the speedups you hold */
/** The size of an "Other" item, from its d h m. */
export const otherSize = (o = {}) => toCount(o?.d, MAX.days) * 86400 + toCount(o?.h, MAX.field) * 3600 + toCount(o?.m, MAX.field) * 60;

/**
 * The speedups one queue can use: its own kind and General, as stacks
 * [{ kind, size (s), count }]. Empty sizes are left out; an "Other" item the same size as a
 * listed one joins that stack. inv: { general: { m1, m5, h1, h3, h8, o: { d, h, m, n } }, training: { m1, m5, h1, o }, … }
 */
export function itemsFor(inv, type) {
  const out = [];
  const add = (kind, size, count) => {
    if (!(size > 0) || !(count > 0)) return;
    const same = out.find((x) => x.kind === kind && x.size === size);
    if (same) same.count += count; else out.push({ kind, size, count });
  };
  for (const kind of TYPES.includes(type) ? [type, 'general'] : ['general']) {
    const k = inv?.[kind] || {};
    for (const key of kind === 'general' ? GENERAL_SIZES : TYPED_SIZES) add(kind, SIZES[key], toCount(k[key]));
    add(kind, otherSize(k.o), toCount(k.o?.n));
  }
  return out;
}
export const totalSec = (stacks) => stacks.reduce((a, x) => a + x.size * x.count, 0);
const cost = (stacks) => stacks.reduce((a, x) => a + x.size * x.count * (x.kind === 'general' ? GENERAL_WEIGHT : 1), 0);
const pieces = (stacks) => stacks.reduce((a, x) => a + x.count, 0);
/** [a, b, c] before [d, e, f], compared in order. */
const better = (s, t) => { for (let i = 0; i < s.length; i++) if (s[i] !== t[i]) return s[i] < t[i]; return false; };

/** One try: fill largest first while it fits (sizes up to `cap`; the queue's own kind
 *  first, then General unless fillGeneral is false), then the smallest item that covers the
 *  rest, then put back anything no longer needed — the biggest first, and at one size a
 *  General item before a typed one, so General ones are kept. */
function tryMix(need, items, cap, fillGeneral) {
  const st = items.map((x) => ({ ...x, use: 0 }));
  const bigFirst = (a, b) => b.size - a.size;
  const typed = st.filter((x) => x.kind !== 'general').sort(bigFirst);
  const general = st.filter((x) => x.kind === 'general').sort(bigFirst);
  let r = need;
  for (const x of fillGeneral ? [...typed, ...general] : typed) {
    if (x.size > cap) continue;
    const n = Math.min(x.count, Math.floor(r / x.size));
    x.use += n;
    r -= n * x.size;
  }
  if (r > 0) {
    let pick = null;
    for (const x of [...typed, ...general]) if (x.use < x.count && x.size >= r && (!pick || x.size < pick.size)) pick = x;
    if (!pick) return null;
    pick.use += 1;
    r -= pick.size;
  }
  let over = -r;
  for (const x of [...general, ...typed].sort(bigFirst)) {         // biggest first; a stable sort keeps General before typed at one size
    const n = Math.min(x.use, Math.floor(over / x.size));
    x.use -= n;
    over -= n * x.size;
  }
  return st.filter((x) => x.use > 0).map((x) => ({ kind: x.kind, size: x.size, count: x.use }));
}

/**
 * Which speedups to use on `need` seconds: largest first while it fits, then the smallest
 * item that covers the rest; anything over the end is wasted. Several tries (starting from
 * each size, with and without General in the fill) and the best is kept: the least time
 * used (a General minute counting double), then the least wasted, then the fewest items.
 * → { use: stacks, used, waste, short, all }. short: what the speedups cannot cover (then
 * they are all used and nothing is wasted).
 */
export function suggestMix(need, items) {
  const stacks = (items || []).filter((x) => x.size > 0 && x.count > 0).map((x) => ({ kind: x.kind, size: x.size, count: x.count }));
  const have = totalSec(stacks);
  if (!(need > 0)) return { use: [], used: 0, waste: 0, short: 0, all: false };
  if (have <= need) return { use: stacks, used: have, waste: 0, short: need - have, all: true };
  let best = null;
  const caps = [...new Set(stacks.map((x) => x.size))];
  for (const cap of caps) {
    for (const fillGeneral of [true, false]) {
      const use = tryMix(need, stacks, cap, fillGeneral);
      if (!use) continue;
      const score = [cost(use), totalSec(use) - need, pieces(use)];
      if (!best || better(score, best.score)) best = { use, score };
    }
  }
  const used = totalSec(best.use);
  return { use: best.use, used, waste: used - need, short: 0, all: false };
}

/** What is left after using `use` from `items`. */
export function leftOver(items, use) {
  return (items || []).map((x) => {
    const u = (use || []).find((y) => y.kind === x.kind && y.size === x.size);
    return { kind: x.kind, size: x.size, count: x.count - (u ? u.count : 0) };
  }).filter((x) => x.count > 0);
}

/** "3× 1h Training · 10× 5m Training · 2× 1h General" — the queue's own kind first, the
 *  biggest first. */
export function listText(stacks) {
  return [...(stacks || [])]
    .sort((a, b) => (a.kind === 'general') - (b.kind === 'general') || b.size - a.size)
    .map((x) => `${fmtNum(x.count)}× ${fmtDur(x.size)} ${KIND_LABEL[x.kind] || ''}`.trim())
    .join(' · ');
}

/* ------------------------------------------------------------ the two tabs */
/**
 * Training: batchSec = the time the camp shows for one batch, perBatch = troops in it,
 * want = troops wanted, items = the Training + General speedups (itemsFor(inv, 'training')).
 * Not enough typed yet → { ok: false, need: 'batch' | 'want' }.
 */
export function training({ batchSec, perBatch, want, items }) {
  const stacks = items || [];
  const have = totalSec(stacks);
  if (!(batchSec > 0) || !(perBatch > 0)) return { ok: false, need: 'batch', have };
  const canFinish = Math.floor((have * perBatch) / batchSec);
  if (!(want > 0)) return { ok: false, need: 'want', have, canFinish };
  const batches = Math.ceil(want / perBatch);
  const total = Math.ceil((want * batchSec) / perBatch);      // a part batch takes its share
  const mix = suggestMix(total, stacks);
  return {
    ok: true, have, canFinish, batches, total,
    perTroop: batchSec / perBatch,
    wait: Math.max(0, total - have),
    mix,
    left: leftOver(stacks, mix.use),
  };
}

/** Speedups: leftSec = the time left on the timer, items = that queue's speedups + General.
 *  → after: time still left once they are used (0 = enough), waste: time over the end. */
export function speedup({ leftSec, items }) {
  const stacks = items || [];
  const have = totalSec(stacks);
  if (!(leftSec > 0)) return { ok: false, need: 'left', have };
  const mix = suggestMix(leftSec, stacks);
  return { ok: true, have, after: mix.short, enough: mix.short === 0, waste: mix.waste, mix, left: leftOver(stacks, mix.use) };
}

/**
 * "What if I add a buff" (about: the fan-tool convention, not an official formula):
 * new time = shown time × (100 + now) ÷ (100 + now + extra), now = the training speed % the
 * shown time already has.
 */
export function withBuff(sec, now, extra) {
  const b = Math.max(0, Number(now) || 0);
  const x = Math.max(0, Number(extra) || 0);
  return (sec * (100 + b)) / (100 + b + x);
}
/** The Training tab again with a buff: per batch, in all, and still to wait (same speedups). */
export function trainingWithBuff({ batchSec, perBatch, want, have, now, extra }) {
  if (!(batchSec > 0) || !(perBatch > 0) || !(want > 0) || !(Number(extra) > 0)) return null;
  const b = Math.max(0, Number(now) || 0);
  const x = Math.max(0, Number(extra) || 0);
  const batch = withBuff(batchSec, b, x);
  // in one step, so an exact total is not pushed up a second by rounding on the way
  const total = Math.ceil((want * batchSec * (100 + b)) / (perBatch * (100 + b + x)));
  return { batch, total, wait: Math.max(0, total - (have || 0)) };
}

/* ------------------------------------------------------------ remembered numbers */
/** A remembered box: a number as plain digits (never "1e+21"); text only up to the first
 *  character a number box would not hold (so "1e3" stays 1, as it was read). */
const keep = (v, len = 12) => {
  if (typeof v === 'number') return Number.isFinite(v) && v >= 0 ? String(Math.round(Math.min(v, 1e9) * 1000) / 1000).slice(0, len) : '';
  return typeof v === 'string' ? /^[\s\d,.'+\u00a0\u202f]*/.exec(v)[0].slice(0, len) : '';
};
const time = (t, withSec) => {
  const o = { d: keep(t?.d), h: keep(t?.h), m: keep(t?.m) };
  if (withSec) o.s = keep(t?.s);
  return o;
};
/** A fresh screen: nothing typed, Training tab, Building picked on the Speedups tab. */
export function emptyState() {
  const inv = {};
  for (const kind of KINDS) {
    inv[kind] = {};
    for (const key of kind === 'general' ? GENERAL_SIZES : TYPED_SIZES) inv[kind][key] = 0;
    inv[kind].o = { d: '', h: '', m: '', n: 1 };
  }
  return { tab: 'train', type: 'building', batch: time({}, true), per: '', want: '', left: time({}, true), now: '', extra: '', inv };
}
/** What was remembered, checked field by field (anything odd → the fresh value). */
export function cleanState(raw) {
  const s = emptyState();
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return s;
  if (raw.tab === 'speed') s.tab = 'speed';
  if (TYPES.includes(raw.type)) s.type = raw.type;
  s.batch = time(raw.batch, true);
  s.left = time(raw.left, true);
  s.per = keep(raw.per);
  s.want = keep(raw.want);
  s.now = keep(raw.now, 8);
  s.extra = keep(raw.extra, 8);
  for (const kind of KINDS) {
    const k = raw.inv?.[kind];
    if (!k || typeof k !== 'object') continue;
    for (const key of Object.keys(s.inv[kind])) if (key !== 'o') s.inv[kind][key] = toCount(k[key]);
    const o = k.o && typeof k.o === 'object' ? k.o : {};
    s.inv[kind].o = { d: keep(o.d), h: keep(o.h), m: keep(o.m), n: o.n === undefined ? 1 : toCount(o.n) };
  }
  return s;
}
