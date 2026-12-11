// Frostline — the "Speedup calculator" tool (☰ › Game tools). No account, no database, no
// game data: players type the times and counts their own game shows, and the maths in
// calc.js does the rest. Two tabs: Training (a camp's batches) and Speedups (one timer).
// The last numbers stay on this phone (localStorage; every read and write in try/catch).
// Pure page code: it never loads chat or Supabase.
import { el } from './wos-ui.js';
import {
  GENERAL_SIZES, TYPED_SIZES, TYPES, KIND_LABEL, MAX,
  toCount, toSec, toPercent, otherSize, fmtDur, fmtNum, itemsFor, totalSec, listText,
  training, speedup, trainingWithBuff, emptyState, cleanState,
} from './calc.js';

const KEY = 'frostline:speedup-calc';
const readState = () => {
  try { const raw = localStorage.getItem(KEY); return cleanState(raw ? JSON.parse(raw) : null); } catch { return emptyState(); }
};
const writeState = (s) => { try { localStorage.setItem(KEY, JSON.stringify(s)); } catch { /* blocked: fine */ } };

// This screen's own styles come with its code (the shared card and chip looks are in
// tools.css); the screen is drawn once they are in, so it never flashes unstyled.
await new Promise((done) => {
  const boot = document.querySelector('script[src*="tools/tools-boot.js"]')?.getAttribute('src') || '';
  const v = (/[?&]v=([\w-]+)/.exec(boot) || [])[1];
  const link = document.createElement('link');
  link.rel = 'stylesheet';
  link.href = new URL('./speedup-calc.css', import.meta.url).pathname + (v ? `?v=${v}` : '');
  link.addEventListener('load', done);
  link.addEventListener('error', done);
  setTimeout(done, 3000);
  document.head.append(link);
});

const SIZE_LABEL = { m1: '1m', m5: '5m', h1: '1h', h3: '3h', h8: '8h' };
/** The result is read out once typing has paused this long (not at every key). */
const ANNOUNCE_MS = 400;
/** Arrow keys (and Home/End) in a row of tabs or radios → the index to move to, or null.
 *  upDown: the up/down arrows count too (radios). */
function arrowTo(e, i, n, upDown) {
  const keys = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: n - 1, ...(upDown ? { ArrowDown: i + 1, ArrowUp: i - 1 } : {}) };
  if (!(e.key in keys) || e.altKey || e.ctrlKey || e.metaKey) return null;
  e.preventDefault();
  return (keys[e.key] + n) % n;
}
const plural = (n, w) => `${fmtNum(n)} ${w}${n === 1 ? '' : 's'}`;
const numIn = (props) => el('input', {
  class: 'sc-in', type: 'text', inputmode: 'numeric', pattern: '[0-9]*', autocomplete: 'off', enterkeyhint: 'done', placeholder: '0', ...props,
});

export function mount(body) {
  const state = readState();
  const paints = [];                                   // run after every change
  const changed = () => { writeState(state); for (const f of paints) f(); };
  const card = (title, ...kids) => el('section', { class: 'wt-card' }, title ? el('h3', { class: 'wt-h', text: title }) : null, ...kids);

  /* ---- small pieces ---- */
  /** d h m (s) boxes for a time; get() gives the object they write into. */
  function timeBoxes(get, label, { seconds = true } = {}) {
    const units = [['d', 'days'], ['h', 'hours'], ['m', 'minutes'], ...(seconds ? [['s', 'seconds']] : [])];
    const boxes = {};
    const wrap = el('div', { class: 'sc-time', role: 'group', 'aria-label': label });
    for (const [u, word] of units) {
      const box = numIn({ maxlength: u === 'd' ? '3' : '5', 'aria-label': `${label}: ${word}` });
      box.addEventListener('input', () => { get()[u] = box.value; changed(); });
      boxes[u] = box;
      wrap.append(el('label', { class: 'sc-unit' }, box, el('span', { class: 'sc-u', 'aria-hidden': 'true', text: u })));
    }
    const sync = () => { for (const [u] of units) boxes[u].value = get()[u] || ''; };
    sync();
    return { node: wrap, sync };
  }
  /** − [count] + ; get()/set(n) read and write the count. */
  function stepper(get, set, label) {
    const box = numIn({ class: 'sc-in sc-count', maxlength: '6', 'aria-label': label });
    const show = () => { const n = get(); box.value = n ? String(n) : ''; };
    box.addEventListener('input', () => { set(toCount(box.value)); changed(); });
    box.addEventListener('change', show);              // tidy "1,400" → 1400 on leaving the box
    const step = (d) => { set(Math.max(0, Math.min(MAX.count, get() + d))); show(); changed(); };
    const minus = el('button', { class: 'sc-step', type: 'button', text: '−', 'aria-label': `One fewer: ${label}`, onclick: () => step(-1) });
    const plus = el('button', { class: 'sc-step', type: 'button', text: '+', 'aria-label': `One more: ${label}`, onclick: () => step(1) });
    show();
    return el('div', { class: 'sc-stepper' }, minus, box, plus);
  }
  /** A "show more" link that opens a part of the card. */
  function opener(text, part, open) {
    const b = el('button', { class: 'sc-link', type: 'button', 'aria-expanded': String(open), text });
    part.hidden = !open;
    b.addEventListener('click', () => {
      part.hidden = !part.hidden;
      b.setAttribute('aria-expanded', String(!part.hidden));
      if (!part.hidden) part.querySelector('input')?.focus();
    });
    return b;
  }
  const field = (label, box) => el('label', { class: 'sc-field' }, el('span', { class: 'sc-label', text: label }), box);
  const textBox = (key, label, max = '9') => {
    const box = numIn({ maxlength: max, 'aria-label': label, value: state[key] });
    box.addEventListener('input', () => { state[key] = box.value; changed(); });
    return box;
  };

  /** The speedups one queue can use: rows by size, its own kind next to General, "Other"
   *  behind a link, and the total. */
  function speedupsCard(kind) {
    const inv = state.inv;
    const own = KIND_LABEL[kind];
    const grid = el('div', { class: 'sc-grid', role: 'group', 'aria-label': `${own} and General speedups` },
      el('span', { 'aria-hidden': 'true' }), el('span', { class: 'sc-col', text: own }), el('span', { class: 'sc-col', text: 'General' }));
    for (const key of GENERAL_SIZES) {
      grid.append(el('span', { class: 'sc-size', text: SIZE_LABEL[key] }));
      grid.append(TYPED_SIZES.includes(key)
        ? stepper(() => inv[kind][key], (n) => { inv[kind][key] = n; }, `${own} ${SIZE_LABEL[key]} speedups`)
        : el('span', { class: 'sc-none', 'aria-hidden': 'true', text: '—' }));
      grid.append(stepper(() => inv.general[key], (n) => { inv.general[key] = n; }, `General ${SIZE_LABEL[key]} speedups`));
    }
    const other = (k) => el('div', { class: 'sc-other' },
      el('div', { class: 'sc-other-h', text: `Other ${KIND_LABEL[k]} speedups` }),
      el('div', { class: 'sc-other-row' }, el('span', { class: 'sc-k', text: 'Size' }), timeBoxes(() => inv[k].o, `Other ${KIND_LABEL[k]} size`, { seconds: false }).node),
      el('div', { class: 'sc-other-row' }, el('span', { class: 'sc-k', text: 'How many' }),
        stepper(() => inv[k].o.n, (n) => { inv[k].o.n = n; }, `How many other ${KIND_LABEL[k]} speedups`)));
    const others = el('div', { class: 'sc-others' }, other(kind), other('general'));
    const hasOther = otherSize(inv[kind].o) > 0 || otherSize(inv.general.o) > 0;
    const have = el('strong', {});
    const paint = () => { have.textContent = fmtDur(totalSec(itemsFor(inv, kind))); };
    paints.push(paint);
    paint();
    return {
      node: card('Your speedups', grid, opener('＋ Other sizes (d h m)', others, hasOther), others,
        el('div', { class: 'sc-have' }, el('span', { text: `${own} + General in all: ` }), have)),
      paint,
    };
  }
  const big = (label, cls) => {
    const v = el('strong', { class: `sc-v ${cls}` });
    const extra = el('span', { class: 'sc-list' });
    const row = el('div', { class: 'sc-big' }, el('span', { class: 'sc-k', text: label }), v, extra);
    return { row, v, extra };
  };
  const line = (label) => {
    const v = el('span', { class: 'sc-lv' });
    return { row: el('div', { class: 'sc-line' }, el('span', { class: 'sc-k', text: `${label} ` }), v), v };
  };
  const show = (node, on) => { node.hidden = !on; };

  /* ---- the Training tab ---- */
  const tBatch = timeBoxes(() => state.batch, 'Time for one batch');
  const camp = card('Your camp',
    el('div', { class: 'sc-label', text: 'Time the camp shows for one batch' }), tBatch.node,
    field('Troops in one batch', textBox('per', 'Troops in one batch')),
    field('Troops you want', textBox('want', 'Troops you want', '10')));
  /** Each tab's speedups card sits in a slot and is drawn afresh when the tab or the type
   *  changes (both tabs share one set of speedups). */
  const slot = () => ({ node: el('div', { class: 'sc-slot' }), card: null });
  const fill = (s, kind) => {
    if (s.card) paints.splice(paints.indexOf(s.card.paint), 1);
    s.card = speedupsCard(kind);
    s.node.replaceChildren(s.card.node);
  };
  const tSlot = slot();
  const tWait = big('Still to wait', 'sc-v1');
  const tCan = big('Your speedups can finish', 'sc-v2');
  const tLeft = big('Speedups left over', 'sc-v3');
  const tBatches = line('Batches');
  const tTotal = line('Total time');
  const tMix = line('Use');
  const tWaste = line('Wasted');
  const tHint = el('p', { class: 'sc-hint' });
  const tNote = el('p', { class: 'wt-dim', text: 'Training speedups are used first. General ones are kept when that wastes little.' });
  const tSub = el('div', { class: 'sc-sub' }, tBatches.row, tTotal.row, tMix.row, tWaste.row, tNote);
  const tOut = card('Result', tHint, tWait.row, tCan.row, tLeft.row, tSub);
  tOut.classList.add('sc-out');

  const nowBox = textBox('now', 'Your training speed now, in percent', '6');
  const extraBox = textBox('extra', 'Buff to add, in percent', '6');
  for (const b of [nowBox, extraBox]) { b.setAttribute('inputmode', 'decimal'); b.removeAttribute('pattern'); }
  const about = el('p', { class: 'sc-about' });
  const buffPart = el('div', { class: 'sc-buff' },
    field('Your training speed now (%)', nowBox),
    el('p', { class: 'wt-dim', text: 'Put 0 if you don’t know.' }),
    field('Buff to add (%)', extraBox),
    about,
    el('p', { class: 'wt-dim', text: 'About: the game may round a little differently. A buff only helps batches started while it is on.' }));
  const buff = card(null, opener('What if I add a buff? (about)', buffPart, toPercent(state.extra) > 0), buffPart);

  const paintTraining = () => {
    const batchSec = toSec(state.batch);
    const perBatch = toCount(state.per, MAX.perBatch);
    const want = toCount(state.want, MAX.troops);
    const items = itemsFor(state.inv, 'training');
    const r = training({ batchSec, perBatch, want, items });
    show(tHint, !r.ok);
    show(tWait.row, r.ok);
    show(tCan.row, r.ok || r.need === 'want');
    show(tLeft.row, r.ok);
    show(tSub, r.ok);
    if (!r.ok) {
      tHint.textContent = r.need === 'batch' ? 'Type the time the camp shows for one batch and the troops in it.' : 'Type how many troops you want.';
      if (r.need === 'want') tCan.v.textContent = plural(r.canFinish, 'troop');
    } else {
      tWait.v.textContent = r.wait > 0 ? fmtDur(r.wait) : 'Nothing — all done';
      tCan.v.textContent = plural(r.canFinish, 'troop');
      tLeft.v.textContent = r.left.length ? fmtDur(totalSec(r.left), { down: true }) : 'None';
      tLeft.extra.textContent = listText(r.left);
      tBatches.v.textContent = fmtNum(r.batches);
      tTotal.v.textContent = fmtDur(r.total);
      tMix.v.textContent = !r.mix.use.length ? 'no speedups yet' : r.mix.all ? `all of them: ${listText(r.mix.use)}` : listText(r.mix.use);
      tWaste.v.textContent = r.mix.waste > 0 ? fmtDur(r.mix.waste) : 'none';
      show(tNote, r.mix.use.length > 0 && !r.mix.all);
    }
    const b = trainingWithBuff({ batchSec, perBatch, want, have: totalSec(items), now: toPercent(state.now), extra: toPercent(state.extra) });
    about.textContent = !b ? (toPercent(state.extra) > 0 ? 'Fill in the camp above first.' : 'Type a buff to see about how long it takes.')
      : `About ${fmtDur(b.batch)} per batch · about ${fmtDur(b.total)} in all · ${b.wait > 0 ? `about ${fmtDur(b.wait)} still to wait` : 'nothing left to wait'}`;
  };
  paints.push(paintTraining);
  const trainPanel = el('div', { class: 'sc-panel', id: 'sc-panel-train', role: 'tabpanel', 'aria-labelledby': 'sc-tab-train' },
    camp, tSlot.node, tOut, buff);

  /* ---- the Speedups tab ---- */
  const typeBtns = {};
  const types = el('div', { class: 'sc-types', role: 'radiogroup', 'aria-label': 'What are you speeding up?' });
  for (const t of TYPES) {
    typeBtns[t] = el('button', {
      class: 'wt-chip sc-type', type: 'button', role: 'radio', text: KIND_LABEL[t],
      'aria-checked': String(t === state.type), tabindex: t === state.type ? '0' : '-1', onclick: () => pickType(t),
    });
    types.append(typeBtns[t]);
  }
  // one Tab stop for the group; the arrow keys (and Home/End) pick the next type, as radios do
  types.addEventListener('keydown', (e) => {
    const to = arrowTo(e, TYPES.indexOf(state.type), TYPES.length, true);
    if (to === null) return;
    pickType(TYPES[to]);
    typeBtns[TYPES[to]].focus();
  });
  /** Four on one line when the words fit; two rows of two when a word would be cut off. */
  const fitTypes = () => {
    if (speedPanel.hidden || !types.isConnected) return;
    types.classList.remove('sc-two');
    if (Object.values(typeBtns).some((b) => b.scrollWidth > b.clientWidth)) types.classList.add('sc-two');
  };
  const sLeftTime = timeBoxes(() => state.left, 'Time left on the timer');
  const timer = card('Your timer', types,
    el('div', { class: 'sc-label', text: 'Time left on the timer' }), sLeftTime.node);
  const sSlot = slot();
  const sAfter = big('Time left after speedups', 'sc-v1');
  const sMix = line('Use');
  const sLeft = line('Left over');
  const sHint = el('p', { class: 'sc-hint' });
  const sNote = el('p', { class: 'wt-dim' });
  const sSub = el('div', { class: 'sc-sub' }, sMix.row, sLeft.row, sNote);
  const sOut = card('Result', sHint, sAfter.row, sSub);
  sOut.classList.add('sc-out');
  const paintSpeedups = () => {
    const r = speedup({ leftSec: toSec(state.left), items: itemsFor(state.inv, state.type) });
    show(sHint, !r.ok);
    show(sAfter.row, r.ok);
    show(sSub, r.ok);
    sNote.textContent = `${KIND_LABEL[state.type]} speedups are used first. General ones are kept when that wastes little.`;
    if (!r.ok) { sHint.textContent = 'Type the time left on the timer.'; return; }
    sAfter.v.textContent = r.enough ? `Enough — ${r.waste > 0 ? `${fmtDur(r.waste)} wasted` : 'none wasted'}` : fmtDur(r.after);
    sMix.v.textContent = !r.mix.use.length ? 'no speedups yet' : r.mix.all ? `all of them: ${listText(r.mix.use)}` : listText(r.mix.use);
    sLeft.v.textContent = r.left.length ? listText(r.left) : 'none';
    show(sNote, r.mix.use.length > 0 && !r.mix.all);
  };
  function pickType(t) {
    state.type = t;
    for (const [k, b] of Object.entries(typeBtns)) {
      b.setAttribute('aria-checked', String(k === t));
      b.tabIndex = k === t ? 0 : -1;
    }
    fill(sSlot, t);
    changed();
  }
  paints.push(paintSpeedups);
  const speedPanel = el('div', { class: 'sc-panel', id: 'sc-panel-speed', role: 'tabpanel', 'aria-labelledby': 'sc-tab-speed' },
    timer, sSlot.node, sOut);

  /* ---- the tabs ---- */
  const tabs = {
    train: el('button', { class: 'sc-tab', id: 'sc-tab-train', type: 'button', role: 'tab', 'aria-controls': 'sc-panel-train', text: 'Training' }),
    speed: el('button', { class: 'sc-tab', id: 'sc-tab-speed', type: 'button', role: 'tab', 'aria-controls': 'sc-panel-speed', text: 'Speedups' }),
  };
  const panels = { train: trainPanel, speed: speedPanel };
  let built = false;
  function pickTab(name, focus = false) {
    state.tab = name;
    for (const [k, b] of Object.entries(tabs)) {
      b.setAttribute('aria-selected', String(k === name));
      b.tabIndex = k === name ? 0 : -1;
      panels[k].hidden = k !== name;
    }
    // the other tab may have changed the shared speedups: show them fresh
    if (name === 'train') fill(tSlot, 'training');
    else { pickType(state.type); fitTypes(); requestAnimationFrame(fitTypes); }
    if (focus) tabs[name].focus();
    if (built) body.scrollTop = 0;
    changed();
  }
  const tabList = el('div', { class: 'sc-tabs', role: 'tablist', 'aria-label': 'Calculator' }, tabs.train, tabs.speed);
  for (const [k, b] of Object.entries(tabs)) b.addEventListener('click', () => { if (state.tab !== k) pickTab(k); });
  const TABS = ['train', 'speed'];
  tabList.addEventListener('keydown', (e) => {
    const to = arrowTo(e, TABS.indexOf(state.tab), TABS.length, false);
    if (to === null) return;
    if (TABS[to] !== state.tab) pickTab(TABS[to], true); else tabs[TABS[to]].focus();
  });

  /* ---- what a screen reader hears: the main result, once typing pauses ---- */
  const live = el('div', { class: 'wt-sr', role: 'status', 'aria-live': 'polite', 'aria-atomic': 'true' });
  const say = (out) => [...out.querySelectorAll('.sc-hint, .sc-big')].filter((n) => !n.hidden)
    .map((n) => (n.matches('.sc-hint') ? n.textContent : `${n.querySelector('.sc-k').textContent}: ${n.querySelector('.sc-v').textContent}.`)).join(' ');
  const summary = () => (state.tab === 'speed' ? say(sOut)
    : [say(tOut), !buffPart.hidden && toPercent(state.extra) > 0 ? about.textContent : ''].filter(Boolean).join(' '));
  let liveT = 0;
  paints.push(() => {
    clearTimeout(liveT);
    liveT = setTimeout(() => { const text = summary(); if (live.textContent !== text) live.textContent = text; }, ANNOUNCE_MS);
  });

  const onResize = () => fitTypes();
  body.append(el('div', { class: 'wt-wrap sc-wrap' }, tabList, trainPanel, speedPanel,
    el('p', { class: 'wt-dim wt-foot', text: 'Maths from Frostline, not from the game. Check in the game before you use speedups.' }), live));
  pickTab(state.tab);
  clearTimeout(liveT);
  live.textContent = summary();                        // (what is there on opening is not read out)
  built = true;
  window.addEventListener('resize', onResize);
  document.fonts?.addEventListener?.('loadingdone', onResize);
  return {
    destroy() {
      paints.length = 0;
      clearTimeout(liveT);
      window.removeEventListener('resize', onResize);
      document.fonts?.removeEventListener?.('loadingdone', onResize);
    },
  };
}
