// Frostline chat — the leaders' "When members open Frostline" chart (Wave 4 step 6).
// On a group's info page (ⓘ), R5/R4 of an alliance of 10 or more members get "📈 When members open
// Frostline": a sheet with a heat-map of the last 4 weeks — when members OPENED FROSTLINE (not when they
// played the game), by UTC weekday and UTC hour. The database (alliance_activity, in
// supabase/migrations/20261217000000_chat_activity.sql) decides who may look, hides every cell of fewer than
// 5 people and rounds the rest to the nearest 5; this file only draws what it gets.
// Layout: the hours run DOWN (24 rows, each labelled "19:00 · 20:00" — UTC, then your own time) and the UTC
// days run ACROSS (Mon … Sun). The chat panel is never wider than 460px, so 24 hour columns would leave no
// room for your own time next to each hour; this way the whole chart fits a 320px phone with no sideways
// scrolling (it scrolls down inside the sheet, the day names stay on top).
// Reads are cached for 10 minutes per group and forgotten on sign-out. A database without the chart
// (PGRST202) never shows the button. Everything goes on the page with textContent.
import { friendlyError } from './chat-api.js';
import { h, clear, rankOf } from './chat-dom.js';
import { sheetHead } from './chat-sheets.js';
import { slotMoment, fmtClock, dayLocal, dayName, HOUR } from '../tools/wos-time.js';

export const ACTIVITY_TITLE = '📈 When members open Frostline';
export const ACTIVITY_NOTE = 'Based on when members open Frostline, not on the game';
export const ACTIVITY_EMPTY = 'Not enough data yet. Check again in a few days.';
/** The database's size rule, mirrored so the button never shows where it would only be refused. */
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
 *  database's error. */
export function loadActivity(api, id, { force = false } = {}) {
  const hit = cache.get(id);
  if (hit && !force) {
    if (hit.promise) return hit.promise;
    if (fresh(hit)) return Promise.resolve(hit.rows);
  }
  const g = gen;
  const promise = api.allianceActivity(id).then((rows) => {
    if (g === gen) cache.set(id, { at: Date.now(), rows, promise: null });
    return rows;
  }, (e) => {
    if (g === gen) {
      if (cache.get(id)?.promise === promise) cache.delete(id);
      if (e?.code === 'PGRST202') missing = true;
    }
    throw e;
  });
  cache.set(id, { at: 0, rows: null, promise });
  return promise;
}

/** R5/R4 of an alliance with 10 or more members (as the chats list knows it). */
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
  spans.sort((a, b) => b.sum - a.sum || b.len - a.len || a.start - b.start);
  return { start: spans[0].start, len: spans[0].len };
}

/** A cell's shade, 1 (fewest) … 4 (most), by its rounded count against the busiest shown cell. */
export const shade = (people, max) => Math.min(4, Math.max(1, Math.ceil((people / max) * 4)));

/* ---------------- words ---------------- */
const p2 = (n) => String(n).padStart(2, '0');
/** "19:00" for UTC hour 19 (24 → "00:00"). */
const utcHour = (hr) => `${p2(((hr % 24) + 24) % 24)}:00`;
/** Your own time of UTC hour `hr` on today's UTC day: "20:00", or "8:00 PM" on a 12-hour phone. */
export const yourHour = (hr, now = Date.now()) => fmtClock(slotMoment(hr * 60, null, now));

/** "Most online: 19:00–22:00 UTC (20:00–23:00 your time)" — or '' with no data. */
export function peakLine(span, now = Date.now()) {
  if (!span) return '';
  if (span.len >= 24) return 'Most online: about the same all day';
  const t = slotMoment(span.start * 60, null, now);
  return `Most online: ${utcHour(span.start)}–${utcHour(span.start + span.len)} UTC (${fmtClock(t)}–${fmtClock(t + span.len * HOUR)} your time)`;
}
const amount = (c) => (c.hidden ? 'fewer than 5' : `about ${c.people} people`);
/** "Thu 19:00–20:00 UTC · Thu 20:00–21:00 your time · about 10 people" (your day is that weekday's next one). */
export function cellLine(dow, hr, c, now = Date.now()) {
  const t = slotMoment(hr * 60, dow, now);
  return `${dayName(dow)} ${utcHour(hr)}–${utcHour(hr + 1)} UTC · ${dayLocal(t)} ${fmtClock(t)}–${fmtClock(t + HOUR)} your time · ${amount(c)}`;
}

/* ---------------- the info page's button ---------------- */
export function activitySection(app, c) {
  // (nothing shows until the database answered: an older database never flashes a button)
  const box = h('section', { class: 'chat-section act-section', hidden: true });
  if (missing || !canSeeActivity(c)) return box;
  const show = () => {
    clear(box);
    box.hidden = false;
    box.append(
      h('div', { class: 'chat-info-actions' },
        h('button', { class: 'chat-btn act-open', type: 'button', text: ACTIVITY_TITLE, onclick: () => activitySheet(app, c.id) })),
      h('p', { class: 'chat-dim chat-hint', text: 'Only R5/R4 see this.' }));
  };
  if (cachedActivity(c.id)) { show(); return box; }
  loadActivity(app.api, c.id).then(show, (e) => {
    // an older database (no chart) or a refusal (the rank or the size changed meanwhile): no button;
    // anything else (no signal, the hourly limit): the button, and the sheet says what went wrong
    if (missing || e?.code === '42501' || e?.code === '22023') box.hidden = true;
    else show();
  });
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
    'aria-label': 'When members open Frostline: one row per UTC hour, one column per UTC day',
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
    const yours = yourHour(hr, now);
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
      h('span', { class: 'act-hour', role: 'rowheader', 'aria-label': `${utcHour(hr)} UTC, ${yours} your time` },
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

/** The chart for group `id` (R5/R4; the database refuses everyone else). */
export function activitySheet(app, id) {
  return app.openSheet((done) => {
    const c = app.convos.find((x) => x.id === id) || null;
    const body = h('div', { class: 'act-body' });
    let ask = 0;
    const paint = ({ rows = null, error = null } = {}) => {
      clear(body);
      if (error) {
        body.append(h('p', { class: 'chat-error', text: missing ? 'This chart is not available yet.' : friendlyError(error) }),
          missing ? null : h('button', { class: 'chat-btn', type: 'button', text: 'Try again', onclick: () => load(true) }));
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
        h('p', { class: 'chat-dim chat-hint act-how', text: 'The last 4 weeks. Days and hours are UTC, with your own time next to each hour. Hours with fewer than 5 people are not shown.' }),
        legend(max),
        pick,
        chart(grid, max, now, pick));
    };
    const load = (force) => {
      const n = ++ask;
      paint();
      loadActivity(app.api, id, { force }).then((rows) => { if (n === ask) paint({ rows }); }, (error) => { if (n === ask) paint({ error }); });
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
  }, { label: 'When members open Frostline', cls: 'is-tall act-sheet' });
}
