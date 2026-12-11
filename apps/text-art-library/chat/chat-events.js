// Frostline chat — a group's events (Wave 4 step 1): the "📅 Events" part of the info page,
// the Events screen (cards: next time in UTC and your own time, Copy for WoS, Add to
// calendar; R5/R4 — a group's owner and leaders — also Change and Remove), and the calendar
// sheet. The editor is in chat-event-edit.js. Every time is "HH:MM UTC · your time"; the
// game's UTC is the truth, so every screen says leaders set the times and to check the game.
// Phone reminders (Wave 4 step 2): "Remind me" chips on each card and a "Reminders are off on
// this phone" banner (chat-reminders.js) — only on a database that has them.
// Titles and names come from members: always textContent, names in <bdi>.
import { friendlyError } from './chat-api.js';
import { h, clear, copyText, rankOf } from './chat-dom.js';
import { sheetHead } from './chat-sheets.js';
import { eventEditScreen } from './chat-event-edit.js';
import { loadEvents, cachedEvents, forgetEvents, eventsMissing } from './chat-event-data.js';
import {
  nextStart, fmtUtc, fmtYours, fmtDay, whenLine, inWords, repeatWords, iconOf, icsFor, icsName, wosLine, tzName, DAY, REMIND_MINUTES,
} from '../tools/wos-time.js';
import { alarmChips, downloadText, CALENDAR_NOTE } from '../tools/wos-ui.js';
import { remindersReady, remindersBanner, reminderChips } from './chat-reminders.js';

const CHIP = { chip: 'chat-choice', row: 'chat-choice-row', label: 'chat-field-label' };

/** The next time as one line for the info page: "🐻 Bear Trap 1 · 19:00 UTC · 20:00 your time · in 4h 55m". */
function nextLine(rows, now) {
  let best = null;
  for (const ev of rows) {
    const s = nextStart(ev, now);
    if (s !== null && (best === null || s < best.s)) best = { ev, s };
  }
  if (!best) return null;
  const sameDay = Math.floor(best.s / DAY) === Math.floor(now / DAY);
  return h('p', { class: 'ev-next-line' },
    `${iconOf(best.ev.kind)} `, h('bdi', { text: best.ev.title }),
    ` · ${sameDay ? '' : `${fmtDay(best.s)} · `}${fmtUtc(best.s)} · ${fmtYours(best.s)} · ${inWords(best.ev, best.s, now)}`);
}

/* ---------------- the info page's Events part ---------------- */
export function eventsSection(app, c) {
  const known = cachedEvents(c.id);
  // (nothing is shown until the events are known: a database without them never flashes a button)
  const box = h('section', { class: 'chat-section ev-section', hidden: eventsMissing() || !known });
  if (eventsMissing()) return box;
  const leader = rankOf(c.my_role) >= 4;
  const paint = (rows) => {
    box.hidden = false;
    clear(box);
    box.append(h('h3', { class: 'chat-section-title', text: 'Events' }));
    if (rows) {
      box.append(nextLine(rows, Date.now()) || h('p', { class: 'chat-dim', text: 'No events yet.' }));
    }
    box.append(h('div', { class: 'chat-info-actions' },
      h('button', { class: 'chat-btn', type: 'button', text: rows ? `📅 Events (${rows.length})` : '📅 Events', onclick: () => app.go(eventsScreen, { id: c.id }) }),
      leader ? h('button', { class: 'chat-btn primary', type: 'button', text: '＋ New event', onclick: () => app.go(eventEditScreen, { id: c.id }) }) : null));
  };
  if (known) paint(known);
  loadEvents(app.api, c.id).then((rows) => { if (box.isConnected || !known) paint(rows); }).catch((e) => {
    if (eventsMissing()) box.hidden = true;     // (an older database: no Events at all)
    else if (!known) paint(null);
  });
  return box;
}

/* ---------------- the calendar sheet ---------------- */
function calendarSheet(app, ev) {
  // the alarms start as my own reminder picks (10 minutes when I have none)
  const mine = (ev.my_minutes || []).map(Number).filter((m) => REMIND_MINUTES.includes(m));
  const chosen = new Set(mine.length ? mine : [10]);
  return app.openSheet((done) => ({
    body: [
      sheetHead('Add to calendar', done),
      h('p', { class: 'chat-sheet-preview' }, h('bdi', { text: ev.title }), ` — ${repeatWords(ev)}`),
      alarmChips(chosen, { ...CHIP, options: REMIND_MINUTES }),
      h('p', { class: 'chat-dim chat-hint', text: CALENDAR_NOTE }),
      h('button', {
        class: 'chat-btn primary wide', type: 'button', text: 'Download calendar file',
        onclick: () => {
          downloadText(icsName(ev.title), icsFor([ev], { alarms: [...chosen], nowMs: Date.now() }));
          done(true);
        },
      }),
    ],
  }), { label: 'Add to calendar' }).then((ok) => { if (ok) app.toast('Calendar file ready — open it to add the event'); });
}

/* ---------------- the Events screen ---------------- */
export function eventsScreen(app, { id, returnTo = null }) {
  const s = { kind: 'events', title: 'Events', returnTo };
  const wrap = h('div', { class: 'chat-page ev-page' });
  let rows = null;
  let error = null;
  let sig = '';
  let timer = null;
  let updaters = [];
  let ask = 0;
  let banner = null;          // "Reminders are off on this phone" (made once per visit)

  const convo = () => app.convos.find((c) => c.id === id) || null;
  const canEdit = () => rankOf(convo()?.my_role) >= 4;

  function card(ev) {
    const now = Date.now();
    const start = nextStart(ev, now);
    const next = h('p', { class: 'ev-when' });
    const paintNext = () => {
      const t = Date.now();
      const st = nextStart(ev, t);
      next.textContent = st === null ? 'This event has finished.' : `Next: ${whenLine(st)} · ${inWords(ev, st, t)}`;
    };
    paintNext();
    updaters.push(paintNext);
    const actions = [
      start === null ? null : h('button', {
        class: 'chat-btn small', type: 'button', text: '📋 Copy for WoS',
        onclick: async () => { await copyText(wosLine(ev, Date.now())); app.toast('Copied — paste it in WoS'); },
      }),
      start === null ? null : h('button', { class: 'chat-btn small', type: 'button', text: '📅 Add to calendar', onclick: () => calendarSheet(app, ev) }),
      canEdit() ? h('button', { class: 'chat-btn small', type: 'button', text: '✎ Change', onclick: () => app.go(eventEditScreen, { id, event: ev }) }) : null,
      canEdit() ? h('button', { class: 'chat-btn small danger', type: 'button', text: '🗑 Remove', onclick: () => remove(ev) }) : null,
    ];
    const remind = start !== null && remindersReady(rows) ? reminderChips(app, ev) : null;
    return h('section', { class: 'ev-card', dataset: { id: ev.id }, 'aria-label': ev.title },
      h('h3', { class: 'ev-title' }, h('span', { 'aria-hidden': 'true', text: iconOf(ev.kind) }), ' ', h('bdi', { text: ev.title })),
      h('p', { class: 'ev-repeat', text: repeatWords(ev) + (ev.duration_s ? ` · lasts ${Math.round(ev.duration_s / 60)} min` : '') }),
      next,
      ev.note ? h('p', { class: 'ev-note' }, h('bdi', { text: ev.note })) : null,
      ev.updated_by_name ? h('p', { class: 'chat-dim chat-hint' }, 'Set by ', h('bdi', { text: ev.updated_by_name })) : null,
      remind,
      h('div', { class: 'ev-actions' }, actions));
  }

  async function remove(ev) {
    if (!(await app.confirm(`Remove “${ev.title}”? Members will no longer see it.`, { ok: 'Remove', danger: true }))) return;
    try {
      await app.api.deleteEvent(ev.id);
      forgetEvents(id);
      app.toast('Removed');
      await load(true);
    } catch (e) { app.toast(friendlyError(e)); }
  }

  function draw() {
    updaters = [];
    clear(wrap);
    const c = convo();
    if (s.returnTo) wrap.append(h('button', { class: 'ev-back', type: 'button', text: '‹ Game time', onclick: () => app.back() }));
    if (c) wrap.append(h('p', { class: 'ev-group' }, h('bdi', { text: app.convoName(c) })));
    wrap.append(h('div', { class: 'ev-info' },
      h('p', { text: 'All times are game time (UTC) and your time.' }),
      h('p', { class: 'chat-dim', text: `Your time zone: ${tzName()}` }),
      h('p', { class: 'chat-dim', text: 'Times are set by your leaders; check the game.' })));
    if (remindersReady(rows) && rows.some((ev) => nextStart(ev, Date.now()) !== null)) {
      if (!banner) banner = remindersBanner(app, () => { banner = null; });
      wrap.append(banner);
    }
    if (canEdit()) wrap.append(h('button', { class: 'chat-btn primary', type: 'button', text: '＋ New event', onclick: () => app.go(eventEditScreen, { id }) }));
    if (error && !rows) {
      wrap.append(h('div', { class: 'chat-center' }, h('p', { class: 'chat-error', text: friendlyError(error) }),
        h('button', { class: 'chat-btn', type: 'button', text: 'Try again', onclick: () => { error = null; draw(); load(true); } })));
    } else if (!rows) wrap.append(h('p', { class: 'chat-dim', text: 'Loading…' }));
    else if (!rows.length) {
      wrap.append(h('p', { class: 'chat-dim ev-empty', text: canEdit() ? 'No events yet. Tap ＋ New event to add the first one.' : 'No events yet — your leaders can add them.' }));
    } else for (const ev of rows) wrap.append(card(ev));
    sig = signature();
  }
  const signature = () => `${canEdit()}|${convo() ? app.convoName(convo()) : ''}|${s.returnTo || ''}|${rows ? rows.length : -1}`;

  async function load(force = false) {
    const n = ++ask;
    try {
      const got = await loadEvents(app.api, id, { force });
      if (n !== ask) return;
      rows = got;
      error = null;
    } catch (e) {
      if (n !== ask) return;
      error = e;
    }
    draw();
  }

  s.onShow = () => {
    if (rows) draw();
    load(!!rows);
    clearInterval(timer);
    timer = setInterval(() => { if (!document.hidden) for (const f of updaters) f(); }, 60000);
  };
  s.onHide = () => { clearInterval(timer); };
  s.destroy = () => { clearInterval(timer); };
  s.onData = (what) => { if (what === 'returnTo' || sig !== signature()) draw(); };
  s.body = wrap;
  draw();
  return s;
}
