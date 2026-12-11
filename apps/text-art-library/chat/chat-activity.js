// Frostline chat — the leaders' "When members read the alliance chat" chart (Wave 4 step 6).
// On a group's info page (ⓘ), R5/R4 of an alliance of 10 or more members get "📈 When members read the
// alliance chat": a sheet with a heat-map of the last 4 full weeks — when members had THE ALLIANCE CHAT open
// (mark_read runs when it is opened or on screen; not the gallery, not other chats, not the game), by UTC
// weekday and UTC hour. The database (alliance_activity, in supabase/migrations/20261217000000_chat_activity.sql)
// decides who may look (and counts only members in for a week), hides every cell of fewer than 5 people and
// rounds the rest to the nearest 5; this file only draws what it gets.
// Layout: the hours run DOWN (24 rows, each labelled "19:00 · 20:00" — UTC, then your own time, with "+1" / "−1"
// when that is on your next or previous day) and the UTC days run ACROSS (Mon … Sun). The chat panel is never
// wider than 460px, so 24 hour columns would leave no room for your own time next to each hour; this way the
// whole chart fits a 320px phone with no sideways scrolling (it scrolls down inside the sheet, the day names
// stay on top).
// The button shows from the chats list alone (R5/R4, an alliance, 10+ members): the database is asked only
// when the sheet opens. Answers are cached for 10 minutes per group and forgotten on sign-out; a failed reload
// keeps the rows it had. A database without the chart (PGRST202) hides the button for the rest of the session.
// Everything goes on the page with textContent.
import { friendlyError } from './chat-api.js';
import { h, clear, rankOf } from './chat-dom.js';
import { sheetHead } from './chat-sheets.js';
import { slotMoment, fmtClock, dayName, HOUR, DAY } from '../tools/wos-time.js';

export const ACTIVITY_TITLE = '📈 When members read the alliance chat';
export const ACTIVITY_NOTE = 'Counts members who opened or had this chat on screen — not game activity. Last 4 full weeks (UTC), one count per person per hour.';
export const ACTIVITY_EMPTY = 'Not enough data yet. Check again in a few days.';
export const ACTIVITY_MISSING = 'This chart is not available yet.';
export const ACTIVITY_BUSY = 'You’ve looked a lot this hour — try again later.';
/** The database's size rule as far as the chats list knows it (its member count): the button never shows in a
 *  smaller alliance. (The database also wants the 10 in for a week; when they are not, the sheet says so.) */
export const ACTIVITY_MIN_MEMBERS = 10;
/** The columns: the UTC days Monday … Sunday (the database's dow: 0 = Sunday). */
export const DAY_ORDER = [1, 2, 3, 4, 5, 6, 0];
/** Hours with at least this share of the busiest hour's people are "top" hours for the peak line. */
export const PEAK_SHARE = 0.8;

/* ---------------- reading (cached 10 minutes per group) ---------------- */
const ttl = () => Number((globalThis.__frostlineChatTimeouts || {}).activityTtl ?? 600000);
const cache = new Map();     // conversation id → { at, rows, promise }
let missing = false;         // this database has no alliance_activity
let gen = 0;                 // bumped on sign-out: an answer for the last account is not kept

/** True when this database has no chart (the button stays hidden). */
export const activityMissing = () => missing;
/** Signed out (or tests): forget every chart. */
export function resetActivityData() { cache.clear(); missing = false; gen += 1; }
const fresh = (e) => { const age = Date.now() - e.at; return age >= 0 && age < ttl(); };
/** The group's chart if it was read in the last 10 minutes (else null). */
export function cachedActivity(id) { const e = cache.get(id); return e && !e.promise && fresh(e) ? e.rows : null; }

/** The group's 168 cells: from the cache when under 10 minutes old (force: ask again). Rejects with the
 *  database's error; a failed read keeps the rows read before (a failed retry does not lose them). */
export function loadActivity(api, id, { force = false } = {}) {
  const hit = cache.get(id);
  if (hit && !force) {
    if (hit.promise) return hit.promise;
    if (fresh(hit)) return Promise.resolve(hit.rows);
  }
  const g = gen;
  const kept = hit?.promise ? hit.kept : (hit?.rows ? hit : null);    // the last good answer, if any
  const promise = api.allianceActivity(id).then((rows) => {
    if (g === gen) cache.set(id, { at: Date.now(), rows, promise: null });
    return rows;
  }, (e) => {
    if (g === gen) {
      if (cache.get(id)?.promise === promise) {
        if (kept) cache.set(id, kept); else cache.delete(id);
      }
      if (e?.code === 'PGRST202') missing = true;
    }
    throw e;
  });
  cache.set(id, { at: 0, rows: null, promise, kept });
  return promise;
}

/** R5/R4 of an alliance with 10 or more members (as the chats list knows it): enough to show the button. The
 *  database also wants 10 members in for a week; the sheet says so when there are not. */
export const canSeeActivity = (c) => !!c && !!c.is_group && !!c.is_alliance && rankOf(c.my_role) >= 4
  && Number(c.member_count) >= ACTIVITY_MIN_MEMBERS;

/* ---------------- the numbers ---------------- */
/** The 168 cells as grid[dow][hour] = { people, hidden } (a cell the answer lacks counts as hidden). */
export function toGrid(rows) {
  const grid = Array.from({ length: 7 }, () => Array.from({ length: 24 }, () => ({ people: null, hidden: true })));
  for (const r of rows || []) {
    const d = Number(r.dow);
    const hr = Number(r.hour);
    if (!(d >= 0 && d < 7 && hr >= 0 && hr < 24)) continue;
    grid[d][hr] = r.hidden || !(Number(r.people) > 0) ? { people: null, hidden: true } : { people: Number(r.people), hidden: false };
  }
  return grid;
}

/**
 * The peak line's hours. Rule: each UTC hour's total over the week (a hidden cell counts 0); the hours with at
 * least 80% of the busiest hour's total are "top" hours; neighbouring top hours merge into one span (also
 * across midnight); the span with the most people wins (a tie: the longer, then the earlier). Returns
 * { start, len } in UTC hours (len 24: about the same all day), or null when nothing is shown.
 */
export function peakSpan(grid) {
  const tot = Array.from({ length: 24 }, (_, hr) => grid.reduce((s, day) => s + (day[hr].hidden ? 0 : day[hr].people), 0));
  const max = Math.max(...tot);
  if (!(max > 0)) return null;
  const top = tot.map((v) => v >= max * PEAK_SHARE);
  if (top.every(Boolean)) return { start: 0, len: 24 };
  const from = top.indexOf(false);           // start after a quiet hour, so a span across midnight stays whole
  const spans = [];
  let cur = null;
  for (let i = 1; i <= 24; i++) {
    const hr = (from + i) % 24;
    if (!top[hr]) { cur = null; continue; }
    if (!cur) { cur = { start: hr, len: 0, sum: 0 }; spans.push(cur); }
    cur.len += 1;
    cur.sum += tot[hr];
  }
  // spans are ranked by their total people; a tie goes to the longer span, then the earlier UTC start
  spans.sort((a, b) => b.sum - a.sum || b.len - a.len || a.start - b.start);
  return { start: spans[0].start, len: spans[0].len };
}

/** A cell's shade, 1 (fewest) … 4 (most), by its rounded count against the busiest shown cell. */
export const shade = (people, max) => Math.min(4, Math.max(1, Math.ceil((people / max) * 4)));

/* ---------------- words ---------------- */
const p2 = (n) => String(n).padStart(2, '0');
/** "19:00" for UTC hour 19 (24 → "00:00"). */
const utcHour = (hr) => `${p2(((hr % 24) + 24) % 24)}:00`;
/** UTC hour `hr` on today's UTC day — THE one moment that both an hour's row and its cells take your clock
 *  from, so the two always agree (also across a clock change) — and how your day differs from the UTC day
 *  then: -1, 0 or +1. Today's offset serves the whole chart (UTC is always right). */
export function hourAt(hr, now = Date.now()) {
  const t = slotMoment(hr * 60, null, now);
  const d = new Date(t);
  const shift = Math.round((Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()) - Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate())) / DAY);
  return { t, shift };
}
const dayMark = (shift) => (shift > 0 ? ' +1' : shift < 0 ? ' −1' : '');
/** Your own time of UTC hour `hr`: "20:00" (or "8:00 PM" on a 12-hour phone), with "+1" / "−1" when it is on
 *  your next / previous day: the row "22:00 · 03:30 +1". */
export const yourHour = (hr, now = Date.now()) => { const { t, shift } = hourAt(hr, now); return fmtClock(t) + dayMark(shift); };

/** "Busiest in the chat: 19:00–22:00 UTC (20:00–23:00 your time)" — or '' with no data. */
export function peakLine(span, now = Date.now()) {
  if (!span) return '';
  if (span.len >= 24) return 'Busiest in the chat: about the same all day';
  const t = slotMoment(span.start * 60, null, now);
  return `Busiest in the chat: ${utcHour(span.start)}–${utcHour(span.start + span.len)} UTC (${fmtClock(t)}–${fmtClock(t + span.len * HOUR)} your time)`;
}
const amount = (c) => (c.hidden ? 'fewer than 5' : `about ${c.people} different members had the chat open`);
/** "Thu 19:00–20:00 UTC · Fri 00:30–01:30 your time · about 10 different members had the chat open": your clock
 *  from the same moment as the hour's row, your weekday the UTC weekday moved by the row's +1 / −1. */
export function cellLine(dow, hr, c, now = Date.now()) {
  const { t, shift } = hourAt(hr, now);
  return `${dayName(dow)} ${utcHour(hr)}–${utcHour(hr + 1)} UTC · ${dayName(Number(dow) + shift)} ${fmtClock(t)}–${fmtClock(t + HOUR)} your time · ${amount(c)}`;
}

/* ---------------- the info page's button ---------------- */
export function activitySection(app, c) {
  // shown from the chats list alone — drawing the info page never asks the database (each look counts
  // towards the 30 an hour); the sheet asks when it opens, and hides this button if the answer says so
  const box = h('section', { class: 'chat-section act-section', hidden: true });
  if (missing || !canSeeActivity(c)) return box;
  box.hidden = false;
  box.append(
    h('div', { class: 'chat-info-actions' },
      h('button', { class: 'chat-btn act-open', type: 'button', text: ACTIVITY_TITLE,
        onclick: () => activitySheet(app, c.id, { onGone: () => { box.hidden = true; } }) })),
    h('p', { class: 'chat-dim chat-hint', text: 'Only R5/R4 see this.' }));
  return box;
}

/* ---------------- the chart sheet ---------------- */
function legend(max) {
  const sw = (cls) => h('span', { class: `act-swatch ${cls}`, 'aria-hidden': 'true' });
  return h('div', { class: 'act-legend' },
    h('span', { class: 'act-key' }, sw('act-hide'), ' fewer than 5'),
    max > 5
      ? h('span', { class: 'act-key' }, '5 ', sw('act-l1'), sw('act-l2'), sw('act-l3'), sw('act-l4'), ` ${max} people`)
      : h('span', { class: 'act-key' }, sw('act-l4'), ' 5 people'));
}

function chart(grid, max, now, pick) {
  const box = h('div', {
    class: 'act-grid', role: 'grid', 'aria-rowcount': '25', 'aria-colcount': '8',
    'aria-label': 'When members read the alliance chat: one row per UTC hour, one column per UTC day',
  });
  box.append(h('div', { class: 'act-row act-head', role: 'row' },
    h('span', { class: 'act-corner', role: 'columnheader' }, h('span', { class: 'act-utc', text: 'UTC' }), ' · ', h('span', { class: 'act-loc', text: 'yours' })),
    DAY_ORDER.map((d) => h('span', { class: 'act-day', role: 'columnheader', text: dayName(d) }))));
  const cells = [];             // cells[hour][column]
  let focusAt = [0, 0];
  let chosen = null;
  const focusCell = (hr, col) => {
    const [fh, fc] = focusAt;
    cells[fh][fc].tabIndex = -1;
    focusAt = [hr, col];
    cells[hr][col].tabIndex = 0;
    cells[hr][col].focus();
  };
  const select = (hr, col) => {
    if (chosen) { chosen.setAttribute('aria-selected', 'false'); chosen.classList.remove('is-on'); }
    chosen = cells[hr][col];
    chosen.setAttribute('aria-selected', 'true');
    chosen.classList.add('is-on');
    const d = DAY_ORDER[col];
    pick.textContent = cellLine(d, hr, grid[d][hr], now);
    focusCell(hr, col);
  };
  for (let hr = 0; hr < 24; hr++) {
    const yours = yourHour(hr, now);              // the cells' lines take your clock from this same moment
    const { t: at, shift } = hourAt(hr, now);
    cells[hr] = DAY_ORDER.map((d, col) => {
      const c = grid[d][hr];
      const el = h('span', {
        class: `act-cell ${c.hidden ? 'act-hide' : `act-l${shade(c.people, max)}`}`,
        role: 'gridcell', tabindex: hr === 0 && col === 0 ? '0' : '-1', 'aria-selected': 'false',
        'aria-label': cellLine(d, hr, c, now), dataset: { dow: d, hour: hr },
      });
      el.addEventListener('click', () => select(hr, col));
      return el;
    });
    box.append(h('div', { class: 'act-row', role: 'row' },
      h('span', { class: 'act-hour', role: 'rowheader',
        'aria-label': `${utcHour(hr)} UTC, ${fmtClock(at)} your time${shift > 0 ? ', the next day' : shift < 0 ? ', the day before' : ''}` },
        h('span', { class: 'act-utc', text: utcHour(hr) }), ' · ', h('span', { class: 'act-loc', text: yours })),
      cells[hr]));
  }
  box.addEventListener('keydown', (e) => {
    const el = e.target.closest?.('.act-cell');
    if (!el) return;
    let hr = Number(el.dataset.hour);
    let col = DAY_ORDER.indexOf(Number(el.dataset.dow));
    switch (e.key) {
      case 'ArrowDown': hr = Math.min(23, hr + 1); break;
      case 'ArrowUp': hr = Math.max(0, hr - 1); break;
      case 'ArrowRight': col = Math.min(6, col + 1); break;
      case 'ArrowLeft': col = Math.max(0, col - 1); break;
      case 'PageDown': hr = Math.min(23, hr + 6); break;
      case 'PageUp': hr = Math.max(0, hr - 6); break;
      case 'Home': col = 0; if (e.ctrlKey) hr = 0; break;
      case 'End': col = 6; if (e.ctrlKey) hr = 23; break;
      case 'Enter': case ' ': e.preventDefault(); select(hr, col); return;
      default: return;
    }
    e.preventDefault();
    focusCell(hr, col);
  });
  return box;
}

/** The chart for group `id` (R5/R4; the database refuses everyone else). The database is asked here, when the
 *  sheet opens (or from the 10-minute cache). onGone: hide the button that opened it (no chart on this database,
 *  or not allowed any more). */
export function activitySheet(app, id, { onGone = () => {} } = {}) {
  return app.openSheet((done) => {
    const c = app.convos.find((x) => x.id === id) || null;
    const body = h('div', { class: 'act-body' });
    let ask = 0;
    const paint = ({ rows = null, error = null } = {}) => {
      clear(body);
      if (error) {
        // no chart on this database; the database's own words (too few members in for a week); the hourly limit:
        // none of them is worth asking again right away. Anything else (no signal…): its words and "Try again".
        const code = error?.code;
        const text = code === 'PGRST202' ? ACTIVITY_MISSING : code === '54000' ? ACTIVITY_BUSY : friendlyError(error);
        body.append(h('p', { class: 'chat-error', text }),
          ['PGRST202', '22023', '54000'].includes(code) ? null : h('button', { class: 'chat-btn', type: 'button', text: 'Try again', onclick: () => load(true) }));
        return;
      }
      if (!rows) { body.append(h('p', { class: 'chat-dim', text: 'Loading…' })); return; }
      const grid = toGrid(rows);
      const shown = grid.flat().filter((x) => !x.hidden);
      if (!shown.length) { body.append(h('p', { class: 'act-empty', text: ACTIVITY_EMPTY })); return; }
      const now = Date.now();
      const max = Math.max(...shown.map((x) => x.people));
      const pick = h('p', { class: 'act-pick', 'aria-live': 'polite', text: 'Tap a square to see that hour.' });
      body.append(
        h('p', { class: 'act-peak', text: peakLine(peakSpan(grid), now) }),
        h('p', { class: 'chat-dim chat-hint act-how', text: 'Days and hours are UTC, with your own time next to each hour (+1 or −1 when that is your next or previous day). Hours with fewer than 5 members are not shown.' }),
        legend(max),
        pick,
        chart(grid, max, now, pick));
    };
    const load = (force) => {
      const n = ++ask;
      paint();
      loadActivity(app.api, id, { force }).then((rows) => { if (n === ask) paint({ rows }); }, (error) => {
        if (n !== ask) return;
        if (error?.code === 'PGRST202') onGone();
        if (error?.code === '42501') {           // not R5/R4 (or not in the chat) any more: close, say why
          onGone();
          done(null);
          app.toast(friendlyError(error));
          return;
        }
        paint({ error });
      });
    };
    load(false);
    return {
      body: [
        sheetHead(ACTIVITY_TITLE, done),
        c ? h('p', { class: 'chat-sheet-preview' }, h('bdi', { text: app.convoName(c) })) : null,
        h('p', { class: 'act-note', text: ACTIVITY_NOTE }),
        body,
      ],
    };
  }, { label: 'When members read the alliance chat', cls: 'is-tall act-sheet' });
}
