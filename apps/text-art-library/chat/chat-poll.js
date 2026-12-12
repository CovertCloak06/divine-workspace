// Frostline chat — polls and time votes as chat cards (Wave 4 step 4). A poll is one chat message
// (its text "📊 " + the question) with card_kind 'poll': this file draws its card — the choices with
// a bar, the count and % each, "X of Y voted", the deadline, my own vote (tick, then Vote / Change
// my vote), ties flagged, and for R5/R4 (a group's owner and leaders) the names per choice (only
// when the database sends them), Close now, and "Use this time" on a closed time vote. The editor
// that starts a poll is chat-poll-edit.js.
// Live updates: the card reads the results again only when its message got a newer change number
// (the database renumbers it at most once a minute per poll) — and at most once a minute here too,
// whatever else renumbers it (reactions). My own vote reads them again at once (right after a read
// already on its way, if there is one), and so does the deadline passing (once: the final counts).
// A closed poll already read is final: only a newer change number or my own doing reads it again.
// At most 3 reads are on their way at once (opening a chat full of cards reads a few at a time).
// A database without polls (PGRST202): cards are drawn as their plain text and 📊 hides itself.
// Everything a member typed goes on the page with textContent; names and answers sit in <bdi>.
import { friendlyError } from './chat-api.js';
import { h, clear, copyText } from './chat-dom.js';
import { sheetHead } from './chat-sheets.js';
import { loadEvents, forgetEvents, eventsMissing } from './chat-event-data.js';
import { eventEditScreen } from './chat-event-edit.js';
import { slotUtc, slotYours, slotLine, fmtLeft, nextStart, whenLine, iconOf, DAY, MIN } from '../tools/wos-time.js';

/** At most one read of a poll's results per this many ms, unless it is my own doing (tests shorten it). */
const gap = () => Number((globalThis.__frostlineChatTimeouts || {}).pollGap ?? 60000);

const store = new Map();          // poll id → { rows, seq, loading, cool, again, wanted, force, error, timer, draft, names, busy, final, demoted }
const cards = new Set();          // the cards on screen: { el, m, app, opts }
let missing = false;              // this database has no poll functions
let ticker = null;
/** At most this many results reads on their way at once. */
const READS_AT_ONCE = 3;
let reading = 0;                  // reads on their way
let waiting = [];                 // reads waiting for their turn (my own doing first)

/** True when this database has no polls (the 📊 button hides, cards are plain text). */
export const pollsMissing = () => missing;
export function markPollsMissing() { missing = true; }
/** Signed out (or tests): forget every poll. */
export function resetPollData() {
  for (const e of store.values()) clearTimeout(e.timer);
  store.clear();
  cards.clear();
  missing = false;
  reading = 0;
  waiting = [];
  clearInterval(ticker);
  ticker = null;
}
const entry = (id) => {
  if (!store.has(id)) store.set(id, { rows: null, seq: -1, loading: false, cool: false, again: false, wanted: -1, force: false, error: null, timer: null, draft: null, names: false, busy: false, final: false, demoted: false });
  return store.get(id);
};

/** The plain words for how people vote. */
export function ruleWords(mode, multi, winners) {
  if (multi) return mode === 'time' ? 'Tick every time you can make' : 'Tick all that fit';
  if (Number(winners) === 2) return mode === 'time' ? 'Choose the 2 best times' : 'Choose the 2 best';
  return 'Pick one';
}

/**
 * The winners and ties of a poll's counts: the `winners` most-picked choices (with at least one
 * vote). When choices with the same count fight for the last place, they are a tie (and the ones
 * above them still win). Returns { win: Set(idx), tie: Set(idx) }.
 */
export function pollOutcome(rows, winners = 1) {
  const sorted = rows.map((r) => ({ idx: Number(r.idx), votes: Number(r.votes) || 0 })).filter((r) => r.votes > 0)
    .sort((a, b) => b.votes - a.votes || a.idx - b.idx);
  if (!sorted.length) return { win: new Set(), tie: new Set() };
  const k = Math.min(Math.max(1, Number(winners) || 1), sorted.length);
  const edge = sorted[k - 1].votes;
  const above = sorted.filter((r) => r.votes > edge).map((r) => r.idx);
  const at = sorted.filter((r) => r.votes === edge).map((r) => r.idx);
  if (above.length + at.length > k) return { win: new Set(above), tie: new Set(at) };
  return { win: new Set([...above, ...at]), tie: new Set() };
}

/* ---------------- reading the results ---------------- */
/** The card wants the results: seq is its message's change number now; force = my own doing. */
function want(app, id, seq, force = false) {
  const e = entry(id);
  const known = seq !== null && seq !== undefined;
  const newer = known && Number(seq) > e.seq;
  if (!force && e.rows && !newer && (known || e.rows[0]?.closed)) return;   // up to date (a closed poll: final)
  if (!force && !e.rows && e.error) return;                                 // (Try again reads it)
  if (e.loading || (e.cool && !force)) {
    e.again = true;
    // forced: right after this read; else after the gap, and only if that change number is still news then
    if (force) e.force = true; else e.wanted = Math.max(e.wanted, known ? Number(seq) : Infinity);
    return;
  }
  read(app, id, force);
}
/** Starts a read, or queues it while READS_AT_ONCE are on their way (my own doing goes first). */
function read(app, id, urgent = false) {
  const e = entry(id);
  e.loading = true;
  const go = () => fetchResults(app, id);
  if (reading < READS_AT_ONCE) { reading += 1; go(); } else if (urgent) waiting.unshift(go); else waiting.push(go);
}
function nextRead() {
  reading = Math.max(0, reading - 1);
  const go = waiting.shift();
  if (go) { reading += 1; go(); }
}
async function fetchResults(app, id) {
  const e = entry(id);
  e.again = false;                // (what is asked from now on needs a read after this one)
  e.wanted = -1;
  e.force = false;
  try {
    const rows = await app.api.pollResults(id);
    e.rows = rows;
    e.seq = rows.length ? Number(rows[0].seq ?? -1) : -1;
    e.error = null;
  } catch (err) {
    if (err?.code === 'PGRST202') missing = true;
    if (!e.rows) e.error = err;
  }
  nextRead();
  e.loading = false;
  e.cool = true;
  clearTimeout(e.timer);
  e.timer = setTimeout(() => { e.cool = false; if (e.again && !e.loading && e.wanted > e.seq) read(app, id); }, gap());
  if (e.force) read(app, id, true);   // my own doing asked while this read was on its way: read again now
  repaint(id);
  if (missing) for (const c of cards) c.opts.onMissing?.();
}

/** Every card of this poll on screen draws itself again. */
function repaint(id) {
  for (const c of [...cards]) {
    if (!c.el.isConnected) { cards.delete(c); continue; }
    if (id === null || c.id === id) paint(c);
  }
}
/** The "Closes in …" lines stay right while cards are on screen. */
function startTicker() {
  if (ticker) return;
  ticker = setInterval(() => {
    for (const c of [...cards]) if (!c.el.isConnected) cards.delete(c);
    if (!cards.size) { clearInterval(ticker); ticker = null; return; }
    if (!document.hidden) repaint(null);
  }, 30000);
}

/* ---------------- the card ---------------- */
/**
 * The card for a poll message, or null when it can only be shown as text (a database without polls).
 * opts: { convoId, isAlliance(), isLeader(), canVote(), onMissing() }
 */
export function pollCard(app, m, opts) {
  if (missing || !m.card_id) return null;
  const id = Number(m.card_id);
  const card = { id, el: h('div', { class: 'pl-card', dataset: { poll: String(id) } }), m, app, opts };
  cards.add(card);
  want(app, id, m.seq);
  paint(card);
  startTicker();
  return card.el;
}

const isOpen = (info, now) => !info.closed && !(info.closes_at && Date.parse(info.closes_at) <= now);
const savedVote = (info) => ({ picks: new Set((info.my_picks || []).map(Number)), cant: !!info.my_cant });
const sameVote = (a, b) => a.cant === b.cant && a.picks.size === b.picks.size && [...a.picks].every((x) => b.picks.has(x));
const hasVote = (v) => v.cant || v.picks.size > 0;
const leadersWord = (opts) => (opts.isAlliance() ? 'R5/R4' : 'the owner and leaders');

function paint(card) {
  const { el, m, app, opts, id } = card;
  const e = entry(id);
  // keep the keyboard where it was when the card draws itself again
  const focusKey = el.contains(document.activeElement) ? document.activeElement.dataset.k : null;
  clear(el);
  el.classList.toggle('is-plain', missing);
  if (missing) { el.append(h('div', { class: 'cm-text', text: m.body || '' })); return; }
  const question = String(m.body || '').replace(/^📊\s*/, '');
  if (!e.rows || !e.rows.length) {
    el.append(h('div', { class: 'pl-head', text: '📊 Poll' }), h('div', { class: 'pl-q' }, h('bdi', { text: question })));
    if (e.error) {
      el.append(h('p', { class: 'chat-error pl-error', text: friendlyError(e.error) }),
        h('button', { class: 'chat-btn small', type: 'button', text: 'Try again', dataset: { k: 'retry' }, onclick: (ev) => { ev.stopPropagation(); e.error = null; want(app, id, null, true); paint(card); } }));
    } else el.append(h('p', { class: 'chat-dim pl-loading', text: 'Loading the poll…' }));
    return;
  }
  const rows = e.rows;
  const info = rows[0];
  const now = Date.now();
  const open = isOpen(info, now);
  // the deadline passed while this copy still says open: read the final counts once (votes inside the
  // last minute were held back), so the result, Copy for WoS and Use this time use them
  if (!info.closed && !open && !e.final) { e.final = true; want(app, id, null, true); }
  // no longer R5/R4 (owner/leader): the names this phone still holds go, and the card reads again once
  if (!opts.isLeader() && rows.some((r) => (r.names ?? null) !== null || (r.cant_names ?? null) !== null)) {
    for (const r of rows) { r.names = null; r.cant_names = null; }
    e.names = false;
    if (!e.demoted) { e.demoted = true; want(app, id, null, true); }
  } else if (opts.isLeader()) e.demoted = false;
  const time = info.mode === 'time';
  const canVote = open && opts.canVote();
  const leader = opts.isLeader() && opts.canVote();
  const saved = savedVote(info);
  const draft = canVote && e.draft ? e.draft : saved;
  const voters = Number(info.voters) || 0;
  const pct = (n) => (voters ? Math.round((Number(n) / voters) * 100) : 0);
  const { win, tie } = pollOutcome(rows, info.winners);
  const single = !info.multi;
  const names = info.names !== null && info.names !== undefined;

  el.classList.toggle('is-closed', !open);
  el.append(h('div', { class: 'pl-head' }, `📊 ${time ? 'Vote for a time' : 'Quick question'}`, h('span', { class: 'pl-rule', text: ` · ${ruleWords(info.mode, info.multi, info.winners)}` })));
  el.append(h('div', { class: 'pl-q' }, h('bdi', { text: info.question || question })));
  if (info.event_title) el.append(h('p', { class: 'pl-event' }, '📅 For ', h('bdi', { text: info.event_title })));

  const pick = (idx) => {
    const d = { picks: new Set(draft.picks), cant: false };
    if (d.picks.has(idx)) d.picks.delete(idx);
    else if (single && Number(info.winners) === 1) { d.picks.clear(); d.picks.add(idx); }
    else if (single && d.picks.size >= Number(info.winners)) { app.toast(`Pick up to ${info.winners} — untick one first`); return; }
    else d.picks.add(idx);
    e.draft = d;
    repaint(id);
  };
  const pickCant = () => { e.draft = { picks: new Set(), cant: !draft.cant }; repaint(id); };

  const list = h('div', { class: 'pl-options', role: canVote ? 'group' : null, 'aria-label': canVote ? ruleWords(info.mode, info.multi, info.winners) : null });
  const optionRow = ({ key, on, labelEl, n, marks, onPick, nameList, radio }) => {
    const inner = [
      h('span', { class: 'pl-tick', 'aria-hidden': 'true', text: radio ? (on ? '●' : '○') : (on ? '☑' : '☐') }),
      h('span', { class: 'pl-label' }, labelEl),
      h('span', { class: 'pl-count', text: `${n} · ${pct(n)}%` }),
      ...marks,
      h('span', { class: 'pl-bar', 'aria-hidden': 'true' }, h('span', { style: `width:${pct(n)}%` })),
    ];
    const row = canVote
      ? h('button', { class: `pl-opt${on ? ' is-on' : ''}`, type: 'button', role: radio ? 'radio' : 'checkbox', 'aria-checked': String(on), dataset: { k: key }, onclick: (ev) => { ev.stopPropagation(); onPick(); } }, inner)
      : h('div', { class: `pl-opt${on ? ' is-on' : ''}` }, inner);
    list.append(row);
    if (names && e.names && nameList) {
      list.append(h('p', { class: 'pl-names' }, nameList.length
        ? nameList.flatMap((nm, i) => [i ? ', ' : '', h('bdi', { text: String(nm) })])
        : h('span', { class: 'chat-dim', text: 'Nobody' })));
    }
  };
  for (const r of rows) {
    const idx = Number(r.idx);
    const labelEl = time
      ? [h('span', { class: 'pl-utc', text: slotUtc(Number(r.utc_min), r.dow) }), ' · ', h('span', { class: 'pl-yours', text: slotYours(Number(r.utc_min), r.dow, now) })]
      : h('bdi', { text: r.label || '' });
    const marks = [];
    if (!open && win.has(idx)) marks.push(h('span', { class: 'pl-win', title: 'Most picked', 'aria-label': 'Most picked', text: '✅' }));
    if (tie.has(idx)) marks.push(h('span', { class: 'pl-tie', text: 'Tie' }));
    optionRow({ key: `o${idx}`, on: draft.picks.has(idx), labelEl, n: r.votes, marks, onPick: () => pick(idx), nameList: r.names, radio: single && Number(info.winners) === 1 });
  }
  if (time) optionRow({ key: 'cant', on: draft.cant, labelEl: h('span', { text: "I can't make any" }), n: info.cant, marks: [], onPick: pickCant, nameList: info.cant_names, radio: false });
  el.append(list);

  const total = Number(info.member_count) || 0;
  const deadline = !open ? 'Closed' : info.closes_at ? `Closes in ${fmtLeft(Date.parse(info.closes_at) - now)}` : 'Open until a leader closes it';
  el.append(h('p', { class: 'pl-foot', text: open ? `${voters} of ${total} voted · ${deadline}` : `${deadline} · ${voters} of ${total} voted` }));
  if (tie.size) el.append(h('p', { class: 'pl-tie-line', text: `It's a tie — ${leadersWord(opts)} decide.` }));
  if (!open && !win.size && !tie.size) el.append(h('p', { class: 'chat-dim pl-none', text: 'Nobody picked anything.' }));
  if (canVote) el.append(h('p', { class: 'chat-dim pl-hint', text: 'You can change your vote until it closes.' }));

  const btns = [];
  const btn = (text, k, fn, cls = '') => h('button', { class: `chat-btn small ${cls}`.trim(), type: 'button', text, dataset: { k }, onclick: (ev) => { ev.stopPropagation(); fn(ev.currentTarget); } });
  if (canVote && !sameVote(draft, saved)) {
    const label = !hasVote(saved) ? 'Vote' : hasVote(draft) ? 'Change my vote' : 'Take back my vote';
    btns.push(btn(label, 'vote', () => sendVote(card, draft), 'primary'), btn('Cancel', 'cancel', () => { e.draft = null; repaint(id); }));
  }
  if (names) btns.push(btn(e.names ? '👥 Hide names' : '👥 Show names', 'names', () => { e.names = !e.names; repaint(id); }));
  if (open && leader) btns.push(btn('Close now', 'close', () => closeNow(card)));
  if (!open) btns.push(btn('📋 Copy for WoS', 'copy', async () => { await copyText(wosResult(info, rows, win, tie)); app.toast('Copied — paste it in WoS'); }));
  if (!open && leader && time && !eventsMissing()) btns.push(btn('📅 Use this time', 'use', () => useThisTime(card, win)));
  if (btns.length) el.append(h('div', { class: 'pl-actions' }, btns));
  if (e.busy) for (const b of el.querySelectorAll('button')) b.disabled = true;
  if (focusKey) el.querySelector(`[data-k="${focusKey}"]`)?.focus({ preventScroll: true });
}

/** "Which time for Bear? → 19:00 UTC" (the winners; a tie says so). Plain text for the game. */
function wosResult(info, rows, win, tie) {
  const q = String(info.question || '').replace(/[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, '');
  const name = (idx) => {
    const r = rows.find((x) => Number(x.idx) === idx);
    return info.mode === 'time' ? slotUtc(Number(r.utc_min), r.dow) : String(r.label || '').replace(/[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, '');
  };
  const byIdx = (a, b) => a - b;
  const parts = [...win].sort(byIdx).map(name);
  if (tie.size) parts.push(`tie: ${[...tie].sort(byIdx).map(name).join(' / ')}`);
  return `${q} → ${parts.length ? parts.join(' + ') : 'no votes'}`;
}

async function sendVote(card, draft) {
  const { app, id } = card;
  const e = entry(id);
  if (e.busy) return;
  e.busy = true;
  repaint(id);
  try {
    await app.api.votePoll(id, [...draft.picks].sort((a, b) => a - b), draft.cant);
    e.draft = null;
    app.toast(hasVote(draft) ? 'Vote saved' : 'Vote taken back');
  } catch (err) { app.toast(friendlyError(err)); }
  e.busy = false;
  want(app, id, null, true);
  repaint(id);
}

async function closeNow(card) {
  const { app, id } = card;
  if (!(await app.confirm('Close this poll now? Nobody can vote after that.', { ok: 'Close poll' }))) return;
  try {
    await app.api.closePoll(id);
    app.toast('Poll closed');
  } catch (err) { app.toast(friendlyError(err)); }
  want(app, id, null, true);
}

/* ---------------- "Use this time" (R5/R4, a closed time vote) ---------------- */
/** The event's next start once its time of day is `utcMin` — as use_poll_time works it out: the
 *  next start of its main series keeps its UTC day, only the time moves (every later one with it). */
export function movedEvent(ev, utcMin, nowMs) {
  const next = nextStart({ ...ev, extra_s: [] }, nowMs);
  if (next === null) return null;
  const first = Math.floor(next / DAY) * DAY + utcMin * MIN;
  return { first, next: nextStart({ ...ev, first_at: first }, nowMs), same: next === first };
}

async function useThisTime(card, win) {
  const { app, id, opts } = card;
  const e = entry(id);
  const rows = e.rows || [];
  const info = rows[0];
  const order = rows.slice().sort((a, b) => (Number(b.votes) - Number(a.votes)) || (Number(a.idx) - Number(b.idx)));
  let chosen = Number((order.find((r) => win.has(Number(r.idx))) || order[0]).idx);
  const choice = () => rows.find((r) => Number(r.idx) === chosen);
  const res = await app.openSheet((done) => {
    const line = h('p', { class: 'pl-use-line' });
    const evBox = h('div', { class: 'chat-sheet-list pl-use-events', text: 'Loading…' });
    const chips = h('div', { class: 'chat-choice-row', role: 'radiogroup', 'aria-label': 'Which time?' });
    const paintChips = () => {
      for (const b of chips.children) {
        const on = Number(b.dataset.idx) === chosen;
        b.classList.toggle('is-on', on);
        b.setAttribute('aria-checked', String(on));
      }
      const r = choice();
      line.textContent = slotLine(Number(r.utc_min), r.dow, Date.now());
      newBtn.textContent = `＋ New event at ${slotUtc(Number(r.utc_min))}`;
    };
    for (const r of order) {
      chips.append(h('button', {
        class: 'chat-choice', type: 'button', role: 'radio', 'aria-checked': 'false', dataset: { idx: String(r.idx) },
        text: `${slotUtc(Number(r.utc_min), r.dow)} (${r.votes})`, onclick: () => { chosen = Number(r.idx); paintChips(); },
      }));
    }
    const newBtn = h('button', { class: 'chat-btn wide', type: 'button', onclick: () => done({ action: 'new' }) });
    loadEvents(app.api, opts.convoId).then((events) => {
      clear(evBox);
      const now = Date.now();
      const live = events.filter((ev) => nextStart({ ...ev, extra_s: [] }, now) !== null)
        .sort((a, b) => (b.id === info.event_id) - (a.id === info.event_id));
      if (!live.length) evBox.append(h('p', { class: 'chat-dim', text: 'No events yet — make a new one with this time.' }));
      for (const ev of live) {
        const next = nextStart({ ...ev, extra_s: [] }, now);
        evBox.append(h('button', { class: 'chat-sheet-item pl-use-event', type: 'button', onclick: () => done({ action: 'event', ev }) },
          h('span', { class: 'chat-sheet-icon', 'aria-hidden': 'true', text: iconOf(ev.kind) }),
          h('span', {}, h('bdi', { text: ev.title }), ` · now ${slotUtc(Math.floor((next % DAY) / MIN))}${ev.id === info.event_id ? ' · this vote’s event' : ''}`)));
      }
    }).catch((err) => { clear(evBox).append(h('p', { class: 'chat-error', text: friendlyError(err) })); });
    paintChips();
    return {
      body: [sheetHead('Use this time', done),
        h('div', { class: 'chat-field-label', text: 'Which time?' }), chips, line,
        h('div', { class: 'chat-field-label', text: 'For which event?' }),
        h('p', { class: 'chat-dim chat-hint', text: 'The event keeps its day and repeat — only the time changes. Reminders follow it.' }),
        evBox, newBtn],
    };
  }, { label: 'Use this time', cls: 'is-tall' });
  if (!res) return;
  const r = choice();
  const utcMin = Number(r.utc_min);
  if (res.action === 'new') {
    const hour = Math.floor(utcMin / 60);
    const minute = utcMin % 60;
    app.go(eventEditScreen, {
      id: opts.convoId,
      preset: { hour, minute, dow: r.dow ?? null, from: slotUtc(utcMin, r.dow) },
      // the new event is that time: the poll remembers it (when the leader kept the time)
      onSaved: async (eventId, minutes) => {
        if (minutes !== utcMin) return;
        try { await app.api.usePollTime(id, chosen, eventId); } catch { /* the event is saved; the link is a nicety */ }
        want(app, id, null, true);
      },
    });
    return;
  }
  const ev = res.ev;
  const moved = movedEvent(ev, utcMin, Date.now());
  // already at that time and this vote is for another event: nothing to change (the vote keeps its event)
  if (moved?.same && info.event_id && info.event_id !== ev.id) { app.toast(`${ev.title} is already at ${slotUtc(utcMin)}`); return; }
  const ask = moved?.same
    ? `“${ev.title}” is already at ${slotUtc(utcMin)}. Link this vote to it?`
    : `Move “${ev.title}” to ${slotUtc(utcMin)}? Its day and repeat stay the same.${moved?.next ? ` Next: ${whenLine(moved.next)}.` : ''}`;
  if (!(await app.confirm(ask, { ok: moved?.same ? 'Link' : 'Move it' }))) return;
  try {
    await app.api.usePollTime(id, chosen, ev.id);
    forgetEvents(opts.convoId);
    app.toast(`${ev.title} is now at ${slotUtc(utcMin)}`);
  } catch (err) { app.toast(friendlyError(err)); }
  want(app, id, null, true);
}
