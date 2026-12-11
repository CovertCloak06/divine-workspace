// Frostline — the "Game time & events" tool (☰ › Game tools). No account needed:
// game time (UTC) and your own time, the daily reset and the new game week, a UTC ↔ my
// time converter. Members also see their alliance's events here, with the next one on
// top. Pure page code: it never loads chat or Supabase for a visitor.
import {
  nextStart, fmtUtc, fmtLocal, fmtYours, dayUtc, fmtLeft, tzName, untilDailyReset, untilWeekReset,
  utcToLocal, localToUtc, whenLine, inWords, iconOf, icsFor, REMIND_MINUTES,
} from './wos-time.js';
import { el, bdi, copyPlain, downloadText, alarmChips, CALENDAR_NOTE } from './wos-ui.js';

const p2 = (n) => String(n).padStart(2, '0');
const DIR_KEY = 'frostline:tool-conv';
const readDir = () => { try { return localStorage.getItem(DIR_KEY) === 'local' ? 'local' : 'utc'; } catch { return 'utc'; } };
const saveDir = (d) => { try { localStorage.setItem(DIR_KEY, d); } catch { /* blocked: fine */ } };
const clockText = (t) => { const d = new Date(t); return `${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())}`; };
/** "22:30 UTC", with the UTC day when it is not the person's own day, e.g. "22:30 UTC (Wed)". */
const utcWithDay = (t) => {
  const d = new Date(t);
  const same = d.getFullYear() === d.getUTCFullYear() && d.getMonth() === d.getUTCMonth() && d.getDate() === d.getUTCDate();
  return same ? fmtUtc(t) : `${fmtUtc(t)} (${dayUtc(t)})`;
};

export function mount(body, ctx) {
  const ticks = [];                       // functions run every second (text only)
  const card = (title, ...kids) => el('section', { class: 'wt-card' }, title ? el('h3', { class: 'wt-h', text: title }) : null, ...kids);

  /* ---- the clock ---- */
  const clock = el('div', { class: 'wt-clock', 'aria-hidden': 'true' });
  const clockSr = el('div', { class: 'wt-sr', role: 'timer', 'aria-live': 'off' });
  const mine = el('div', { class: 'wt-line' });
  ticks.push((now) => {
    clock.textContent = clockText(now);
    clockSr.textContent = `Game time ${fmtUtc(now)}`;
    mine.textContent = `Your time: ${fmtLocal(now)}`;
  });
  const clockCard = card('Game time (UTC)', clock, clockSr, mine, el('div', { class: 'wt-dim', text: `Your time zone: ${tzName()}` }));

  /* ---- resets ---- */
  const daily = el('strong', {});
  const week = el('strong', {});
  ticks.push((now) => {
    daily.textContent = fmtLeft(untilDailyReset(now));
    week.textContent = fmtLeft(untilWeekReset(now));
  });
  const resets = card(null,
    el('div', { class: 'wt-reset' }, el('span', { text: 'Daily reset in ' }), daily),
    el('div', { class: 'wt-reset' }, el('span', { text: 'New game week in ' }), week),
    el('div', { class: 'wt-dim', text: 'Alliance Championship and weekly shops' }));

  /* ---- converter ---- */
  let dir = readDir();
  const hour = el('select', { class: 'wt-select', id: 'wt-hour', 'aria-label': 'Hour' });
  const minute = el('select', { class: 'wt-select', id: 'wt-min', 'aria-label': 'Minute' });
  for (let i = 0; i < 24; i++) hour.append(el('option', { value: String(i), text: p2(i) }));
  for (let i = 0; i < 60; i += 5) minute.append(el('option', { value: String(i), text: p2(i) }));
  const start = new Date();
  hour.value = String(start.getUTCHours());
  minute.value = String(Math.floor(start.getUTCMinutes() / 5) * 5);
  const result = el('div', { class: 'wt-result', 'aria-live': 'polite' });
  const copyBtn = el('button', { class: 'wt-btn', type: 'button', text: '📋 Copy UTC time' });
  const dirBtns = {};
  const picked = () => {
    const now = Date.now();
    const h = Number(hour.value);
    const m = Number(minute.value);
    const t = dir === 'utc' ? utcToLocal(h, m, now) : localToUtc(h, m, now);
    return { t, text: dir === 'utc' ? `= ${fmtYours(t)}` : `= ${utcWithDay(t)}` };
  };
  const paintConv = () => {
    result.textContent = picked().text;
    for (const [k, b] of Object.entries(dirBtns)) b.setAttribute('aria-checked', String(k === dir));
    hour.setAttribute('aria-label', dir === 'utc' ? 'Hour (UTC)' : 'Hour (your time)');
    minute.setAttribute('aria-label', dir === 'utc' ? 'Minute (UTC)' : 'Minute (your time)');
  };
  for (const [k, label] of [['utc', 'UTC → my time'], ['local', 'My time → UTC']]) {
    dirBtns[k] = el('button', { class: 'wt-chip', type: 'button', role: 'radio', text: label, onclick: () => { dir = k; saveDir(k); paintConv(); } });
  }
  hour.addEventListener('change', paintConv);
  minute.addEventListener('change', paintConv);
  copyBtn.addEventListener('click', async () => {
    const { t } = picked();
    ctx.toast((await copyPlain(fmtUtc(t))) ? `Copied ${fmtUtc(t)}` : 'Could not copy');
  });
  const converter = card('Convert a time',
    el('div', { class: 'wt-chips', role: 'radiogroup', 'aria-label': 'Direction' }, dirBtns.utc, dirBtns.local),
    el('div', { class: 'wt-pick' }, hour, el('span', { 'aria-hidden': 'true', text: ':' }), minute),
    result, copyBtn);
  paintConv();

  /* ---- a member's events ---- */
  const events = el('div');
  let rows = [];
  const paintEvents = (now) => {
    const list = events.querySelector('.wt-events');
    if (!list) return;
    for (const r of rows) {
      const s = nextStart(r.ev, now);
      if (s === null) continue;
      r.when.textContent = whenLine(s);
      r.left.textContent = inWords(r.ev, s, now);
    }
  };
  async function loadEvents() {
    events.append(card('Your alliance’s events', el('p', { class: 'wt-dim', text: 'Loading…' })));
    let list = [];
    try { list = await (window.FrostlineChat?.myEvents?.() ?? []); } catch { list = null; }
    if (!events.isConnected) return;
    if (!Array.isArray(list)) {                           // could not load: not the same as "none"
      events.textContent = '';
      events.append(card('Your alliance’s events', el('p', { class: 'wt-dim', role: 'status', text: 'Couldn’t load your alliance’s events. Check your connection and open this again.' })));
      return;
    }
    const now = Date.now();
    rows = list.map((ev) => ({ ev, s: nextStart(ev, now) })).filter((r) => r.s !== null).sort((a, b) => a.s - b.s)
      .map((r) => ({ ev: r.ev, when: el('span', { class: 'wt-ev-when' }), left: el('span', { class: 'wt-ev-left' }) }));
    events.textContent = '';
    if (!rows.length) {
      events.append(card('Your alliance’s events', el('p', { class: 'wt-dim', text: 'No events yet — your R5/R4 can add them in the alliance’s info page' })));
      return;
    }
    const ul = el('div', { class: 'wt-events' });
    for (const r of rows) {
      const tag = r.ev.is_alliance && r.ev.alliance_tag ? `[${r.ev.alliance_tag}] ` : '';
      ul.append(el('button', { class: 'wt-event', type: 'button', onclick: () => ctx.openChat('events', r.ev.conversation_id) },
        el('span', { class: 'wt-ev-ico', 'aria-hidden': 'true', text: iconOf(r.ev.kind) }),
        el('span', { class: 'wt-ev-main' },
          el('span', { class: 'wt-ev-title' }, bdi(r.ev.title)),
          el('span', { class: 'wt-ev-group' }, bdi(`${tag}${r.ev.group_name || ''}`)),
          r.when, r.left)));
    }
    events.append(card('Your alliance’s events', ul, calendarAll(), el('p', { class: 'wt-dim', text: 'Tap an event to open it in chat.' })));
    paintEvents(now);
  }
  function calendarAll() {
    // the alarms start as my own reminder picks (10 minutes when I have none)
    const mine = rows.flatMap((r) => (r.ev.my_minutes || []).map(Number)).filter((m) => REMIND_MINUTES.includes(m));
    const chosen = new Set(mine.length ? mine : [10]);
    const panel = el('div', { class: 'wt-cal', hidden: true },
      alarmChips(chosen, { options: REMIND_MINUTES }),
      el('button', { class: 'wt-btn primary', type: 'button', text: 'Download calendar file', onclick: () => {
        downloadText('frostline-events.ics', icsFor(rows.map((r) => r.ev), { alarms: [...chosen], nowMs: Date.now() }));
        ctx.toast('Calendar file ready');
      } }),
      el('p', { class: 'wt-dim', text: CALENDAR_NOTE }));
    const open = el('button', { class: 'wt-btn', type: 'button', 'aria-expanded': 'false', text: '📅 Add all to calendar' });
    open.addEventListener('click', () => {
      panel.hidden = !panel.hidden;
      open.setAttribute('aria-expanded', String(!panel.hidden));
    });
    return el('div', { class: 'wt-calwrap' }, open, panel);
  }

  body.append(el('div', { class: 'wt-wrap' }, clockCard, resets, converter, events,
    el('p', { class: 'wt-dim wt-foot', text: 'Times are from Frostline, not from the game. Check the game if something looks wrong.' })));
  if (window.FrostlineChat?.hasAccount?.()) loadEvents();

  /* ---- the ticker: text only, paused while the page is hidden ---- */
  const tick = () => {
    const now = Date.now();
    for (const f of ticks) f(now);
    paintEvents(now);
  };
  tick();
  const timer = setInterval(() => { if (!document.hidden) tick(); }, 1000);
  const onVis = () => { if (!document.hidden) tick(); };
  document.addEventListener('visibilitychange', onVis);
  return { destroy() { clearInterval(timer); document.removeEventListener('visibilitychange', onVis); } };
}
