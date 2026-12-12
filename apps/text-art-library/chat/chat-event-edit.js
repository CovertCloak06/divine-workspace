// Frostline chat — the event editor (R5/R4, or a group's owner and leaders): pick the type,
// the name, "When is the next one?" (a UTC day and a time in 5-minute steps, with your own
// time live under it), how often it repeats, how long it lasts and a note. The checks are
// the database's checks; the database still has the last word and its words are shown.
// Joe and Canyon have NO repeat chosen for you (the game's own rule is disputed).
// From a time vote ("Use this time" → new event, Wave 4 step 4): the voted time is filled in
// (preset), the leader picks the day (a voted weekday is pre-picked), and onSaved(id, minutes)
// lets the poll remember the event.
import { friendlyError } from './chat-api.js';
import { h, field } from './chat-dom.js';
import { forgetEvents } from './chat-event-data.js';
import {
  PRESETS, PRESET_KINDS, REPEATS, LASTS, nextStart, nextStarts, whenLine, fmtYours, fmtDay, DAY, HOUR, MIN,
} from '../tools/wos-time.js';

const p2 = (n) => String(n).padStart(2, '0');
const AGAIN = 172800;               // Crazy Joe: "and again 2 days later"

export function eventEditScreen(app, { id, event = null, preset = null, onSaved = null }) {
  const api = app.api;
  const editing = !!event;
  const s = { kind: 'event-edit', title: editing ? 'Change event' : 'New event' };
  const today = Math.floor(Date.now() / DAY) * DAY;
  const days = Array.from({ length: 14 }, (_, i) => today + i * DAY);

  /* ---- what is chosen ---- */
  const st = { kind: event?.kind || 'bear1', title: event?.title || '', dayMs: null, hour: null, minute: 0, every: undefined, extra: [], duration: 1800, note: event?.note || '', other: false };
  const applyPreset = (kind, init = false) => {
    const prev = PRESETS[st.kind] || PRESETS.other;
    const p = PRESETS[kind];
    if (init || !st.title.trim() || st.title === prev.label) st.title = kind === 'other' ? '' : p.label;
    st.kind = kind;
    if (!editing) { st.every = p.needsRepeat ? undefined : p.every; st.duration = p.duration; st.extra = []; }
  };
  // Editing: "When is the next one?" shows the next start of the MAIN series only — never an
  // extra start ("and again 2 days later"), which would shift the whole schedule on save.
  // Saved with the time and repeat untouched, the original first time is sent back as it was,
  // so an unchanged save costs nothing and writes no log line.
  let baseStart = null;
  if (editing) {
    const start = nextStart({ ...event, extra_s: [] }, Date.now()) ?? Date.parse(event.first_at);
    baseStart = start;
    const d = new Date(start);
    Object.assign(st, { dayMs: Math.floor(start / DAY) * DAY, hour: d.getUTCHours(), minute: d.getUTCMinutes(), every: event.every_s ?? null, extra: [...(event.extra_s || [])], duration: event.duration_s });
    st.other = !days.includes(st.dayMs);
  } else applyPreset(st.kind, true);
  if (!editing && preset) {
    st.hour = preset.hour;
    st.minute = preset.minute;
    // a voted weekday: its next day (today counts); otherwise the leader picks the day
    if (preset.dow !== null && preset.dow !== undefined) st.dayMs = days.find((d) => new Date(d).getUTCDay() === Number(preset.dow)) ?? null;
  }
  const snap = () => JSON.stringify([st.kind, st.title, st.dayMs, st.hour, st.minute, st.every ?? 'none', st.extra, st.duration, st.note]);
  let initial = snap();
  let saving = false;
  let slotKind = null;

  const firstMs = () => (st.hour === null ? null : (st.dayMs ?? today) + st.hour * HOUR + st.minute * MIN);
  // Time and repeat untouched: the series stays as it was (its own first time is sent back;
  // one older than a year sends its next start instead — the database takes start times
  // within 400 days only, and both give the same times).
  const sameSeries = (f) => editing && f === baseStart && st.every === (event.every_s ?? null)
    && Math.abs(Date.parse(event.first_at) - Date.now()) < 365 * DAY;
  function problem() {
    if (!st.title.trim()) return 'Give the event a name';
    if (st.dayMs === null) return 'Pick the day';
    if (st.hour === null) return 'Pick the time';
    const f = firstMs();
    if (Math.abs(f - Date.now()) > 400 * DAY) return 'Pick a day within a year';
    if (st.every === undefined) return 'Pick how often it repeats';
    if (event?.until_at && Date.parse(event.until_at) <= f) return 'The end must be after the start';
    return null;
  }

  /* ---- controls ---- */
  const painters = [];
  /** A row of one-of-many chips (radio buttons). */
  function chips(label, options, isOn, pick) {
    const row = h('div', { class: 'chat-choice-row', role: 'radiogroup', 'aria-label': label });
    const btns = options.map((o) => h('button', { class: 'chat-choice', type: 'button', role: 'radio', 'aria-checked': 'false', text: o.text, onclick: () => { pick(o.value); refresh(); } }));
    row.append(...btns);
    const paint = () => btns.forEach((b, i) => { const on = isOn(options[i].value); b.classList.toggle('is-on', on); b.setAttribute('aria-checked', String(on)); });
    painters.push(paint);
    return row;
  }
  const label = (text) => h('div', { class: 'chat-field-label', text });

  const presetRow = chips('Type', PRESET_KINDS.map((k) => ({ value: k, text: PRESETS[k].label })), (v) => st.kind === v, (v) => applyPreset(v));
  const nameInput = h('input', { class: 'chat-input', maxlength: 40, autocomplete: 'off', value: st.title, placeholder: 'Name of the event' });
  nameInput.addEventListener('input', () => { st.title = nameInput.value; refresh(); });
  const presetNote = h('p', { class: 'chat-dim chat-hint' });

  const dayRow = chips('Day (UTC)', [...days.map((d, i) => ({ value: d, text: `${i === 0 ? 'Today · ' : ''}${fmtDay(d)}` })), { value: 'other', text: 'Other date' }],
    (v) => (v === 'other' ? st.other : !st.other && st.dayMs === v),
    (v) => { if (v === 'other') { st.other = true; } else { st.other = false; st.dayMs = v; } });
  const iso = (ms) => new Date(ms).toISOString().slice(0, 10);
  const dateInput = h('input', { class: 'chat-input', type: 'date', min: iso(today - 30 * DAY), max: iso(today + 399 * DAY), 'aria-label': 'Other date (UTC)' });
  dateInput.addEventListener('change', () => {
    const t = Date.parse(`${dateInput.value}T00:00:00Z`);
    st.dayMs = Number.isFinite(t) ? t : null;
    refresh();
  });

  const hourSel = h('select', { class: 'chat-input ev-sel', 'aria-label': 'Hour (UTC)' });
  hourSel.append(h('option', { value: '', text: '--' }), ...Array.from({ length: 24 }, (_, i) => h('option', { value: String(i), text: p2(i) })));
  const minSel = h('select', { class: 'chat-input ev-sel', 'aria-label': 'Minute (UTC)' });
  for (let i = 0; i < 60; i += 5) minSel.append(h('option', { value: String(i), text: p2(i) }));
  hourSel.addEventListener('change', () => { st.hour = hourSel.value === '' ? null : Number(hourSel.value); refresh(); });
  minSel.addEventListener('change', () => { st.minute = Number(minSel.value); refresh(); });
  const slotBox = h('div', { class: 'ev-slots' });
  const localLine = h('p', { class: 'ev-live', 'aria-live': 'polite' });

  const repeatRow = chips('Repeats', REPEATS.map(([v, text]) => ({ value: v, text })), (v) => st.every === v,
    (v) => { st.every = v; if (v === null || st.extra.some((x) => x >= v)) st.extra = []; });
  const repeatHint = h('p', { class: 'chat-dim chat-hint', text: 'Check in your game calendar' });
  const againBox = h('input', { type: 'checkbox' });
  againBox.addEventListener('change', () => { st.extra = againBox.checked ? [AGAIN] : []; refresh(); });
  const againLabel = h('label', { class: 'chat-check' }, againBox, ' and again 2 days later');

  const lasts = LASTS.some(([v]) => v === st.duration) ? LASTS : [...LASTS, [st.duration, `${Math.round(st.duration / 60)} min`]].sort((a, b) => a[0] - b[0]);
  const lastRow = chips('Lasts', lasts.map(([v, text]) => ({ value: v, text })), (v) => st.duration === v, (v) => { st.duration = v; });
  const noteInput = h('textarea', { class: 'chat-input', rows: 2, maxlength: 200, value: st.note });
  noteInput.addEventListener('input', () => { st.note = noteInput.value; refresh(); });
  const moves = h('p', { class: 'chat-note', text: 'Changing this moves every future time.', hidden: true });
  const preview = h('div', { class: 'ev-preview' });
  const hint = h('p', { class: 'chat-dim chat-hint ev-savehint', role: 'status' });
  const saveBtn = h('button', { class: 'chat-btn primary wide', type: 'button', text: 'Save', onclick: () => save() });

  function refresh() {
    if (nameInput.value !== st.title) nameInput.value = st.title;
    for (const p of painters) p();
    const pr = PRESETS[st.kind];
    presetNote.textContent = pr.note || '';
    presetNote.hidden = !pr.note;
    dateInput.hidden = !st.other;
    if (st.other && st.dayMs !== null) dateInput.value = iso(st.dayMs);
    hourSel.value = st.hour === null ? '' : String(st.hour);
    minSel.value = String(st.minute);
    if (slotKind !== st.kind) {                       // Foundry and Canyon: the game's start hours
      slotKind = st.kind;
      slotBox.replaceChildren();
      if (pr.slots) {
        const row = h('div', { class: 'chat-choice-row', role: 'radiogroup', 'aria-label': 'Start hour (UTC)' });
        for (const hr of pr.slots) {
          const b = h('button', { class: 'chat-choice', type: 'button', role: 'radio', 'aria-checked': 'false', dataset: { hour: hr }, text: `${p2(hr)}:00`, onclick: () => { st.hour = hr; st.minute = 0; refresh(); } });
          row.append(b);
        }
        slotBox.append(h('div', { class: 'chat-hint chat-dim', text: 'Usual start times (UTC)' }), row);
      }
    }
    for (const b of slotBox.querySelectorAll('button')) {
      const on = st.hour === Number(b.dataset.hour) && st.minute === 0;
      b.classList.toggle('is-on', on);
      b.setAttribute('aria-checked', String(on));
    }
    const f = firstMs();
    localLine.textContent = f === null ? '' : `= ${fmtYours(f)}`;
    repeatHint.hidden = st.every !== undefined;
    const joeish = st.kind === 'joe' || st.extra.length > 0;
    againLabel.hidden = !(joeish && typeof st.every === 'number' && st.every > AGAIN);
    againBox.checked = st.extra.includes(AGAIN);
    moves.hidden = !(editing && typeof st.every === 'number');
    // "Next 3 times"
    preview.replaceChildren();
    if (f !== null && st.dayMs !== null && st.every !== undefined) {
      // the times the saved series will really have, from now (an extra start that comes
      // before the next main one shows first)
      const first = sameSeries(f) ? Date.parse(event.first_at) : f;
      const list = nextStarts({ first_at: first, every_s: st.every, extra_s: st.extra, duration_s: st.duration, until_at: event?.until_at ?? null }, Math.min(f, Date.now()), 3);
      preview.append(h('div', { class: 'chat-field-label', text: 'Next 3 times' }), ...list.map((t) => h('p', { class: 'ev-when', text: whenLine(t) })));
    }
    const bad = problem();
    hint.textContent = bad || '';
    saveBtn.disabled = !!bad || saving;
    saveBtn.setAttribute('aria-disabled', String(!!bad || saving));
  }

  async function save() {
    if (problem() || saving) return;
    saving = true;
    refresh();
    try {
      const f = firstMs();
      const savedId = await api.saveEvent(id, event?.id, {
        kind: st.kind, title: st.title.trim(), first_at: sameSeries(f) ? event.first_at : new Date(f).toISOString(), every_s: st.every,
        extra_s: st.every === null ? [] : st.extra, duration_s: st.duration, until_at: event?.until_at ?? null, note: st.note.trim() || null,
      });
      forgetEvents(id);
      initial = snap();                                  // saved: leaving needs no question
      if (onSaved && savedId) await onSaved(Number(savedId), st.hour * 60 + st.minute);
      app.toast('Saved');
      app.ifStillOn(s, () => app.back());
    } catch (e) { app.toast(friendlyError(e)); }
    saving = false;
    refresh();
  }

  async function remove() {
    if (!(await app.confirm(`Remove “${event.title}”? Members will no longer see it.`, { ok: 'Remove', danger: true }))) return;
    try {
      await api.deleteEvent(event.id);
      forgetEvents(id);
      initial = snap();
      app.toast('Removed');
      app.ifStillOn(s, () => app.back());
    } catch (e) { app.toast(friendlyError(e)); }
  }

  const wrap = h('div', { class: 'chat-page ev-edit' },
    h('p', { class: 'chat-dim chat-hint', text: 'All times are game time (UTC). Times are set by your leaders; check the game.' }),
    preset?.from ? h('p', { class: 'chat-note ev-from-vote', text: `Time from the vote: ${preset.from}. Pick the day.` }) : null,
    label('Type'), presetRow, presetNote,
    field('Name', nameInput),
    label('When is the next one?'), dayRow, dateInput,
    label('Time (UTC)'), h('div', { class: 'ev-time' }, hourSel, h('span', { 'aria-hidden': 'true', text: ':' }), minSel), slotBox, localLine,
    label('Repeats'), repeatRow, repeatHint, againLabel,
    label('Lasts'), lastRow,
    field('Note (optional)', noteInput),
    moves, preview, hint, saveBtn,
    editing ? h('button', { class: 'chat-btn danger wide', type: 'button', text: 'Remove', onclick: remove }) : null);
  s.body = wrap;
  s.focus = nameInput;
  s.guard = () => (snap() !== initial ? 'Leave without saving?' : null);
  refresh();
  return s;
}
