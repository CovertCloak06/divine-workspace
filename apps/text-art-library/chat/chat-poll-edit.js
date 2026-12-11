// Frostline chat — starting a poll (Wave 4 step 4; R5/R4 in an alliance, a group's owner and
// leaders elsewhere). Two kinds: "Vote for a time" (UTC times with your own time under each; quick
// chips for the usual hours, Foundry's and Canyon's times, "+1 hour" to copy a time an hour later,
// and an optional day) and "Quick question" (short answers). Then how people vote, and when it
// closes. The checks are the database's checks; the database still has the last word and its
// words are shown.
import { friendlyError } from './chat-api.js';
import { h, field } from './chat-dom.js';
import { loadEvents, eventsMissing } from './chat-event-data.js';
import { markPollsMissing } from './chat-poll.js';
import { slotYours, PRESETS, iconOf, HOUR, DAY } from '../tools/wos-time.js';

const p2 = (n) => String(n).padStart(2, '0');
const QUICK = [2, 12, 14, 19, 21];                         // the usual start hours (UTC)
const DAY_CHOICES = [[null, 'Any day'], [1, 'Mon'], [2, 'Tue'], [3, 'Wed'], [4, 'Thu'], [5, 'Fri'], [6, 'Sat'], [0, 'Sun']];
const RULES = {
  time: [['all', 'Tick every time you can make'], ['one', 'Pick one'], ['two', 'Choose the 2 best times']],
  text: [['one', 'Pick one'], ['all', 'Tick all that fit']],
};
const RULE_SHAPE = { all: { multi: true, winners: 1 }, one: { multi: false, winners: 1 }, two: { multi: false, winners: 2 } };
const CLOSES = [['1h', 'In 1 hour', HOUR], ['1d', 'In 1 day', DAY], ['2d', 'In 2 days', 2 * DAY], ['none', 'When I close it', null]];
const MAX = 10;
const DEFAULT_Q = 'Which time works best?';

/** A question or an answer as the database keeps it (chat_poll_text): invisible, direction-changing,
 *  formatting and control characters out — the same list, built from code points — a no-break space
 *  made a space, white space collapsed. '' when nothing is left. */
const STRIP = new RegExp('[' + [
  [0x85, 0x85], [0xad, 0xad], [0x34f, 0x34f], [0x61c, 0x61c], [0x115f, 0x1160], [0x17b4, 0x17b5], [0x180b, 0x180e],
  [0x200b, 0x200f], [0x202a, 0x202e], [0x2060, 0x206f], [0x2800, 0x2800], [0x3164, 0x3164], [0xfe00, 0xfe0f], [0xfeff, 0xfeff],
  [0xffa0, 0xffa0], [0xfff9, 0xfffc], [0x1d173, 0x1d17a], [0xe0000, 0xe007f], [0xe0100, 0xe01ef],
].map(([a, b]) => String.fromCodePoint(a) + (b > a ? '-' + String.fromCodePoint(b) : '')).join('') + ']', 'gu');
const CONTROL = new RegExp('[' + String.fromCodePoint(1) + '-' + String.fromCodePoint(0x1f) + String.fromCodePoint(0x7f) + ']', 'g');
export const pollText = (v) => String(v ?? '').replace(STRIP, '').replaceAll(String.fromCodePoint(0xa0), ' ')
  .replace(/\s+/g, ' ').replace(CONTROL, '').trim();

export function pollEditScreen(app, { id }) {
  const s = { kind: 'poll-edit', title: 'New poll' };
  const convo = () => app.convos.find((c) => c.id === id) || null;
  let key = 0;
  const st = { mode: 'time', question: DEFAULT_Q, touched: false, times: [], answers: ['', ''], rule: 'all', closes: '2d', event: null };
  const snap = () => JSON.stringify([st.mode, st.question, st.times.map((t) => [t.hour, t.minute, t.dow]), st.answers, st.rule, st.closes, st.event]);
  const initial = snap();
  let saving = false;
  let events = [];
  let wrap = null;

  const label = (text) => h('div', { class: 'chat-field-label', text });
  const painters = [];
  /** A row of one-of-many chips (radio buttons). A chip's label is text, or nodes (an event's title in <bdi>). */
  function chips(name, options, isOn, pick) {
    const row = h('div', { class: 'chat-choice-row', role: 'radiogroup', 'aria-label': name });
    const paint = () => {
      row.replaceChildren(...options().map(([v, label]) => {
        const on = isOn(v);
        return h('button', { class: `chat-choice${on ? ' is-on' : ''}`, type: 'button', role: 'radio', 'aria-checked': String(on), onclick: () => { pick(v); refresh(); } }, label);
      }));
    };
    painters.push(paint);
    return row;
  }

  /* ---- the controls ---- */
  const modeRow = chips('Kind of poll', () => [['time', '🕒 Vote for a time'], ['text', '❓ Quick question']], (v) => st.mode === v, (v) => {
    if (v === st.mode) return;
    st.mode = v;
    st.rule = RULES[v][0][0];                     // each kind starts with its own usual rule
    if (!st.touched) st.question = v === 'time' ? (st.event ? questionFor(st.event) : DEFAULT_Q) : '';
  });
  const qInput = h('input', { class: 'chat-input', maxlength: 140, autocomplete: 'off', value: st.question, placeholder: 'Your question' });
  qInput.addEventListener('input', () => { st.question = qInput.value; st.touched = true; refresh(); });

  const eventBox = h('div', { class: 'pl-edit-events', hidden: true });
  const questionFor = (evId) => { const ev = events.find((x) => x.id === evId); return ev ? `Which time for ${ev.title}?` : DEFAULT_Q; };
  const eventRow = chips('For an event', () => [[null, 'No event'], ...events.map((ev) => [ev.id, [`${iconOf(ev.kind)} `, h('bdi', { text: ev.title })]])],
    (v) => st.event === v, (v) => { st.event = v; if (!st.touched) st.question = questionFor(v); });
  eventBox.append(label('For an event (optional)'), eventRow);

  // times
  const timeBox = h('div', { class: 'pl-edit-times' });
  const quickRow = h('div', { class: 'chat-choice-row', 'aria-label': 'Quick add (UTC)' });
  const slotRow = h('div', { class: 'chat-choice-row' });
  const addTimeBtn = h('button', { class: 'chat-btn small', type: 'button', text: '＋ Add a time', onclick: () => { addTime({ hour: null, minute: 0, dow: null }); refresh(); } });
  const timeSection = h('div', { class: 'pl-edit-section' },
    label('Times (UTC)'), h('p', { class: 'chat-dim chat-hint', text: 'Quick add — tap again to take one out' }), quickRow,
    slotRow, timeBox, addTimeBtn,
    h('p', { class: 'chat-dim chat-hint', text: 'Everyone can also tick “I can\'t make any”.' }));
  const findAnyDay = (hour) => st.times.findIndex((t) => t.hour === hour && t.minute === 0 && t.dow === null);
  function addTime(t, at = st.times.length) {
    if (st.times.length >= MAX) { app.toast(`Up to ${MAX} choices`); return false; }
    st.times.splice(at, 0, { ...t, key: ++key });
    return true;
  }
  for (const hr of QUICK) {
    quickRow.append(h('button', {
      class: 'chat-choice', type: 'button', dataset: { hour: String(hr) }, 'aria-pressed': 'false', text: `${p2(hr)}:00`,
      onclick: () => { const i = findAnyDay(hr); if (i >= 0) st.times.splice(i, 1); else addTime({ hour: hr, minute: 0, dow: null }); refresh(); },
    }));
  }
  for (const kind of ['foundry', 'canyon']) {
    const p = PRESETS[kind];
    slotRow.append(h('button', {
      class: 'chat-choice', type: 'button', text: `${p.icon} ${p.label} times`,
      onclick: () => { for (const hr of p.slots) if (findAnyDay(hr) < 0 && !addTime({ hour: hr, minute: 0, dow: null })) break; refresh(); },
    }));
  }
  function timeRowEl(t, i) {
    const n = i + 1;
    const hourSel = h('select', { class: 'chat-input pl-sel', 'aria-label': `Hour (UTC) of time ${n}` },
      h('option', { value: '', text: '--' }), Array.from({ length: 24 }, (_, x) => h('option', { value: String(x), text: p2(x) })));
    hourSel.value = t.hour === null ? '' : String(t.hour);
    hourSel.addEventListener('change', () => { t.hour = hourSel.value === '' ? null : Number(hourSel.value); refresh(); });
    const minSel = h('select', { class: 'chat-input pl-sel', 'aria-label': `Minute (UTC) of time ${n}` },
      Array.from({ length: 12 }, (_, x) => h('option', { value: String(x * 5), text: p2(x * 5) })));
    minSel.value = String(t.minute);
    minSel.addEventListener('change', () => { t.minute = Number(minSel.value); refresh(); });
    const daySel = h('select', { class: 'chat-input pl-sel pl-day', 'aria-label': `Day of time ${n}` },
      DAY_CHOICES.map(([v, text]) => h('option', { value: v === null ? '' : String(v), text })));
    daySel.value = t.dow === null ? '' : String(t.dow);
    daySel.addEventListener('change', () => { t.dow = daySel.value === '' ? null : Number(daySel.value); refresh(); });
    const plus = h('button', {
      class: 'chat-btn small', type: 'button', text: '+1 hour', disabled: t.hour === null, 'aria-label': `Copy time ${n} one hour later`,
      onclick: () => {
        const wrap = t.hour === 23;
        addTime({ hour: (t.hour + 1) % 24, minute: t.minute, dow: wrap && t.dow !== null ? (t.dow + 1) % 7 : t.dow }, i + 1);
        refresh();
      },
    });
    const x = h('button', { class: 'chat-icon-btn pl-x', type: 'button', 'aria-label': `Remove time ${n}`, title: 'Remove', onclick: () => { st.times.splice(i, 1); refresh(); } },
      h('span', { 'aria-hidden': 'true', text: '×' }));
    const live = h('p', { class: 'pl-live', text: t.hour === null ? '' : `= ${slotYours(t.hour * 60 + t.minute, t.dow, Date.now())}` });
    return h('div', { class: 'pl-time', dataset: { key: String(t.key) } },
      h('div', { class: 'pl-time-row' }, hourSel, h('span', { 'aria-hidden': 'true', text: ':' }), minSel, daySel, plus, x), live);
  }

  // answers
  const answerBox = h('div', { class: 'pl-edit-answers' });
  const addAnswerBtn = h('button', { class: 'chat-btn small', type: 'button', text: '＋ Add an answer', onclick: () => { st.answers.push(''); refresh(); [...answerBox.querySelectorAll('input')].pop()?.focus(); } });
  const answerSection = h('div', { class: 'pl-edit-section' }, label('Answers'), answerBox, addAnswerBtn);
  function answerRowEl(text, i) {
    const n = i + 1;
    const input = h('input', { class: 'chat-input', maxlength: 60, autocomplete: 'off', value: text, placeholder: `Answer ${n}`, 'aria-label': `Answer ${n}` });
    input.addEventListener('input', () => { st.answers[i] = input.value; refreshHint(); });
    const x = st.answers.length > 2 ? h('button', { class: 'chat-icon-btn pl-x', type: 'button', 'aria-label': `Remove answer ${n}`, title: 'Remove', onclick: () => { st.answers.splice(i, 1); refresh(); } },
      h('span', { 'aria-hidden': 'true', text: '×' })) : null;
    return h('div', { class: 'pl-answer' }, input, x);
  }

  const ruleRow = chips('How do people vote?', () => RULES[st.mode], (v) => st.rule === v, (v) => { st.rule = v; });
  const ruleHint = h('p', { class: 'chat-dim chat-hint' });
  const closeRow = chips('When does it close?', () => CLOSES.map(([v, text]) => [v, text]), (v) => st.closes === v, (v) => { st.closes = v; });
  const hint = h('p', { class: 'chat-dim chat-hint pl-savehint', role: 'status' });
  const saveBtn = h('button', { class: 'chat-btn primary wide', type: 'button', text: 'Start the poll', onclick: () => save() });

  /* ---- checks (the database's, in its words) ---- */
  function choices() {
    if (st.mode === 'time') return st.times.map((t) => ({ utc_min: t.hour === null ? null : t.hour * 60 + t.minute, ...(t.dow === null ? {} : { dow: t.dow }) }));
    return st.answers.map((a) => ({ label: pollText(a) }));
  }
  function problem() {
    if (!pollText(st.question)) return 'Write the question';
    const list = choices();
    if (st.mode === 'time') {
      if (list.length < 2) return 'Add at least 2 times';
      if (list.some((o) => o.utc_min === null)) return 'Pick a time for every choice';
      if (new Set(list.map((o) => `${o.utc_min}|${o.dow ?? '-'}`)).size < list.length) return 'Each time can only be in the poll once';
    } else {
      if (list.some((o) => !o.label)) return 'Fill in every answer';
      if (new Set(list.map((o) => o.label.toLowerCase())).size < list.length) return 'Each answer can only be in the poll once';
    }
    if (list.length > MAX) return `Up to ${MAX} choices`;
    if (st.rule === 'two' && list.length < 3) return 'Add at least 3 choices to pick the 2 best';
    return null;
  }

  function refreshHint() {
    const bad = problem();
    hint.textContent = bad || '';
    saveBtn.disabled = !!bad || saving;
    saveBtn.setAttribute('aria-disabled', String(!!bad || saving));
  }
  /** What has the keyboard, by its name — the rows and chips are drawn again on every change. */
  const keyOf = (el) => (el ? el.getAttribute('aria-label') || el.textContent : null);
  function refresh() {
    const had = wrap && wrap.contains(document.activeElement) ? keyOf(document.activeElement) : null;
    if (qInput.value !== st.question) qInput.value = st.question;
    for (const p of painters) p();
    const time = st.mode === 'time';
    timeSection.hidden = !time;
    answerSection.hidden = time;
    eventBox.hidden = !time || !events.length;
    if (time) {
      timeBox.replaceChildren(...st.times.map(timeRowEl));
      for (const b of quickRow.children) {
        const on = findAnyDay(Number(b.dataset.hour)) >= 0;
        b.classList.toggle('is-on', on);
        b.setAttribute('aria-pressed', String(on));
      }
      addTimeBtn.disabled = st.times.length >= MAX;
    } else {
      answerBox.replaceChildren(...st.answers.map(answerRowEl));
      addAnswerBtn.disabled = st.answers.length >= MAX;
    }
    ruleHint.textContent = st.rule === 'two' ? 'For two traps or two legions: each person picks up to 2, and the 2 most-picked win.'
      : st.rule === 'all' && time ? 'Ticking every time you can make finds the time that suits most people.' : '';
    ruleHint.hidden = !ruleHint.textContent;
    refreshHint();
    if (had && !wrap.contains(document.activeElement)) {
      [...wrap.querySelectorAll('button, select, input')].find((x) => keyOf(x) === had)?.focus({ preventScroll: true });
    }
  }

  async function save() {
    if (problem() || saving) return;
    saving = true;
    refresh();
    const close = CLOSES.find(([v]) => v === st.closes);
    try {
      await app.api.createPoll(id, {
        mode: st.mode, question: pollText(st.question), options: choices(), ...RULE_SHAPE[st.rule],
        closesAt: close[2] === null ? null : new Date(Date.now() + close[2]).toISOString(),
        eventId: st.mode === 'time' ? st.event : null,
      });
      st.touched = false;
      s.guard = null;                                   // started: leaving needs no question
      app.toast('Poll started');
      app.ifStillOn(s, () => app.back());
    } catch (e) {
      if (e?.code === 'PGRST202') {
        markPollsMissing();
        s.guard = null;
        app.toast('Polls are not ready yet — try again later');
        app.ifStillOn(s, () => app.back());
      } else app.toast(friendlyError(e));
    }
    saving = false;
    refresh();
  }

  const c = convo();
  const who = c?.is_alliance ? 'R5/R4' : 'the owner and leaders';
  wrap = h('div', { class: 'chat-page pl-edit' },
    h('p', { class: 'chat-dim chat-hint', text: `Everyone in the group can vote; ${who} can close it. All times are game time (UTC).` }),
    label('Kind of poll'), modeRow,
    field('Question', qInput),
    eventBox,
    timeSection, answerSection,
    label('How do people vote?'), ruleRow, ruleHint,
    label('Closes'), closeRow,
    h('p', { class: 'chat-dim chat-hint', text: 'People can change their vote until it closes.' }),
    hint, saveBtn);
  s.body = wrap;
  s.focus = qInput;
  s.guard = () => (snap() !== initial ? 'Leave without starting the poll?' : null);
  refresh();
  // the group's events, for "For an event" (none on a database without events)
  if (!eventsMissing()) {
    loadEvents(app.api, id).then((rows) => { events = rows.filter((ev) => ev.next_at !== null); refresh(); }).catch(() => {});
  }
  return s;
}
