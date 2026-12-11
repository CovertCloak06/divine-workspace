// Frostline — game time maths for the events and the "Game time & events" tool.
// Pure code: no page, no network. The same rules as the database function
// chat_event_next (supabase/migrations/20261213000000_chat_events.sql), in epoch
// milliseconds. Cycle maths adds plain seconds (never "a day"), so a clock change
// never moves a game time. Every time is shown as "HH:MM UTC" (always 24-hour) next
// to the person's own time (which follows their phone's 12/24-hour setting).
// Callers put anything they show inside <bdi> and set it with textContent.

export const SEC = 1000;
export const MIN = 60000;
export const HOUR = 3600000;
export const DAY = 86400000;
const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const p2 = (n) => String(n).padStart(2, '0');
const ms = (v) => (typeof v === 'number' ? v : Date.parse(v));

/* ------------------------------------------------------------ cycles */
/**
 * The earliest start of this event that is still running or coming up at `nowMs`
 * (epoch ms), or null when it is over. startOnly: "the first start after now" (the
 * event's length counts as 0, as chat_event_next with p_duration = 0).
 * ev: { first_at, every_s, extra_s, duration_s, until_at } (times as ISO text or ms).
 */
export function nextStart(ev, nowMs, { startOnly = false } = {}) {
  const first = ms(ev.first_at);
  const dur = startOnly ? 0 : Number(ev.duration_s || 0) * SEC;
  if (!Number.isFinite(first)) return null;
  const every = ev.every_s ? Number(ev.every_s) * SEC : 0;
  // (as chat_event_next: a start at or after now, or one still running)
  if (!every) return first >= nowMs || first + dur > nowMs ? first : null;
  const extra = (ev.extra_s || []).map((x) => Number(x) * SEC);
  const maxExtra = extra.length ? Math.max(...extra) : 0;
  const until = ev.until_at ? ms(ev.until_at) : null;
  const k0 = Math.max(0, Math.floor((nowMs - first - dur - maxExtra) / every));
  let best = null;
  for (let k = k0; k <= k0 + 2; k++) {
    for (const o of [0, ...extra]) {
      const s = first + k * every + o;
      if ((s >= nowMs || s + dur > nowMs) && (until === null || s <= until) && (best === null || s < best)) best = s;
    }
  }
  return best;
}

/** The next `n` starts: the first may be running now, the rest come after it. */
export function nextStarts(ev, nowMs, n = 3) {
  const out = [];
  let s = nextStart(ev, nowMs);
  while (s !== null && out.length < n) {
    out.push(s);
    s = nextStart(ev, s + 1, { startOnly: true });      // (the start after this one)
  }
  return out;
}

/* ------------------------------------------------------------ showing times */
/** "19:00 UTC" — always 24-hour. */
export const fmtUtc = (t) => { const d = new Date(t); return `${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())} UTC`; };

const sameUtcAndLocalDay = (t) => {
  const d = new Date(t);
  return d.getFullYear() === d.getUTCFullYear() && d.getMonth() === d.getUTCMonth() && d.getDate() === d.getUTCDate();
};
/** The person's own clock time in their phone's own hour cycle: "20:05" on a 24-hour
 *  phone (always two digits, like the UTC times), "8:05 PM" on a 12-hour one. */
const localClock = (t) => {
  const f = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' });
  const d = new Date(t);
  const cycle = f.resolvedOptions().hourCycle;
  return cycle === 'h23' || cycle === 'h24' ? `${p2(d.getHours())}:${p2(d.getMinutes())}` : f.format(d);
};

const dayMark = (t) => (sameUtcAndLocalDay(t) ? '' : ` (${DAYS[new Date(t).getDay()]})`);
/** The person's own time on their phone's own hour cycle, "(Thu)" added when their day
 *  is not the UTC day, e.g. "00:30 (Fri)". No forced 12/24-hour. */
export const fmtLocal = (t) => localClock(t) + dayMark(t);
/** "00:30 your time (Fri)" — the same, worded for a line. */
export const fmtYours = (t) => `${localClock(t)} your time${dayMark(t)}`;
/** "Thu 10 Dec" for the UTC day (utc = true) or the person's own day. */
export function fmtDay(t, utc = true) {
  const d = new Date(t);
  return utc ? `${DAYS[d.getUTCDay()]} ${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]}`
    : `${DAYS[d.getDay()]} ${d.getDate()} ${MONTHS[d.getMonth()]}`;
}
/** "Thu" for the UTC day. */
export const dayUtc = (t) => DAYS[new Date(t).getUTCDay()];
/** "2d 7h 15m" / "4h 55m" / "12m" / "less than 1m"; "now" when it is not in the future. */
export function fmtLeft(msLeft) {
  if (!(msLeft > 0)) return 'now';
  const m = Math.floor(msLeft / MIN);
  if (m < 1) return 'less than 1m';
  const d = Math.floor(m / 1440);
  const hh = Math.floor((m % 1440) / 60);
  const mm = m % 60;
  return `${d ? `${d}d ` : ''}${d || hh ? `${hh}h ` : ''}${mm}m`;
}
export const tzName = () => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'your time zone'; } catch { return 'your time zone'; } };

/** Time until the game's daily reset (00:00 UTC), in ms. */
export const untilDailyReset = (nowMs) => (Math.floor(nowMs / DAY) + 1) * DAY - nowMs;
/** Time until the new game week (Monday 00:00 UTC), in ms. */
export function untilWeekReset(nowMs) {
  const day = Math.floor(nowMs / DAY);
  const dow = new Date(day * DAY).getUTCDay();            // 0 = Sunday
  const add = ((8 - dow) % 7) || 7;                       // days to the next Monday
  return (day + add) * DAY - nowMs;
}
/** UTC hour:minute of the UTC day of nowMs, as a moment. */
export const utcToLocal = (h, m, nowMs) => Math.floor(nowMs / DAY) * DAY + h * HOUR + m * MIN;
/** The person's own hour:minute of their own day of nowMs, as a moment. */
export function localToUtc(h, m, nowMs) {
  const d = new Date(nowMs);
  return new Date(d.getFullYear(), d.getMonth(), d.getDate(), h, m, 0, 0).getTime();
}

/** One time on a line: "Thu 10 Dec · 19:00 UTC · 00:00 your time (Fri)". */
export const whenLine = (t) => `${fmtDay(t)} · ${fmtUtc(t)} · ${fmtYours(t)}`;
/** "in 4h 55m", or "now (ends in 20m)" while it is on. */
export function inWords(ev, start, nowMs) {
  if (start <= nowMs) return `now (ends in ${fmtLeft(start + Number(ev.duration_s || 0) * SEC - nowMs)})`;
  return `in ${fmtLeft(start - nowMs)}`;
}

/* ------------------------------------------------------------ words */
const unit = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
/** 172800 → "2 days", 5400 → "1 hour 30 minutes". */
export function spanWords(sec) {
  const d = Math.floor(sec / 86400);
  const hh = Math.floor((sec % 86400) / 3600);
  const mm = Math.floor((sec % 3600) / 60);
  if (d && !hh && !mm && d % 7 === 0) return unit(d / 7, 'week');
  const parts = [d ? unit(d, 'day') : '', hh ? unit(hh, 'hour') : '', mm ? unit(mm, 'minute') : ''].filter(Boolean);
  return parts.join(' ') || '0 minutes';
}
/** "Only once", "Every 2 days", "Every week · and again 2 days later". */
export function repeatWords(ev) {
  if (!ev.every_s) return 'Only once';
  const e = Number(ev.every_s);
  const base = e === 86400 ? 'Every day' : e === 604800 ? 'Every week' : `Every ${spanWords(e)}`;
  const more = (ev.extra_s || []).map((x) => `and again ${spanWords(Number(x))} later`);
  return [base, ...more].join(' · ');
}

/* ------------------------------------------------------------ presets */
/** The event types. needsRepeat: the game's own repeat is disputed, so nothing is chosen
 *  for the leader (the editor says "Check in your game calendar"). */
export const PRESETS = {
  bear1: { label: 'Bear Trap 1', icon: '🐻', every: 172800, duration: 1800, note: 'Usually every 2 days. Leaders can change it.' },
  bear2: { label: 'Bear Trap 2', icon: '🐻', every: 172800, duration: 1800, note: 'Usually every 2 days. Leaders can change it.' },
  joe: { label: 'Crazy Joe', icon: '🃏', every: null, duration: 2400, needsRepeat: true, extraHint: 172800 },
  foundry: { label: 'Foundry', icon: '🏭', every: 1209600, duration: 3600, slots: [2, 12, 14, 19] },
  canyon: { label: 'Canyon Clash', icon: '⚔️', every: null, duration: 3600, needsRepeat: true, slots: [2, 12, 14, 19, 21] },
  mercenary: { label: 'Mercenary', icon: '🗡', every: null, duration: 3600 },
  other: { label: 'Other', icon: '📅', every: null, duration: 1800 },
};
export const PRESET_KINDS = Object.keys(PRESETS);
export const iconOf = (kind) => (PRESETS[kind] || PRESETS.other).icon;
/** The repeat choices in the editor (seconds; null = only once). */
export const REPEATS = [[86400, 'Every day'], [172800, 'Every 2 days'], [604800, 'Every week'], [1209600, 'Every 2 weeks'], [2419200, 'Every 4 weeks'], [null, 'Only once']];
export const LASTS = [[600, '10 min'], [1800, '30 min'], [2400, '40 min'], [3600, '1 hour'], [7200, '2 hours'], [14400, '4 hours']];
/** Phone reminders and calendar alarms: minutes before the start. 0 = "When it starts" — the
 *  owner has not confirmed that choice yet: to drop it, take the 0 out of this one list (the
 *  database accepts it either way). */
export const REMIND_MINUTES = [60, 30, 10, 0];
/** "60 min", or "When it starts" for 0. */
export const remindLabel = (m) => (Number(m) === 0 ? 'When it starts' : `${m} min`);

/* ------------------------------------------------------------ calendar file (.ics) */
const esc = (s) => String(s ?? '').replace(/\\/g, '\\\\').replace(/;/g, '\\;').replace(/,/g, '\\,').replace(/\r?\n/g, '\\n');
const stamp = (t) => { const d = new Date(t); return `${d.getUTCFullYear()}${p2(d.getUTCMonth() + 1)}${p2(d.getUTCDate())}T${p2(d.getUTCHours())}${p2(d.getUTCMinutes())}${p2(d.getUTCSeconds())}Z`; };
const enc = new TextEncoder();
/** A line folded at 75 octets (RFC 5545): the next lines start with one space. */
export function foldLine(line) {
  const out = [];
  let cur = '';
  let used = 0;
  for (const ch of line) {
    const n = enc.encode(ch).length;
    if (used + n > (out.length ? 74 : 75)) { out.push(cur); cur = ''; used = 0; }
    cur += ch;
    used += n;
  }
  out.push(cur);
  return out.map((l, i) => (i ? ` ${l}` : l)).join('\r\n');
}
const rrule = (e, untilMs) => {
  const every = Number(e);
  const r = every % 86400 === 0 ? `FREQ=DAILY;INTERVAL=${every / 86400}` : every % 3600 === 0 ? `FREQ=HOURLY;INTERVAL=${every / 3600}` : `FREQ=MINUTELY;INTERVAL=${every / 60}`;
  return untilMs ? `RRULE:${r};UNTIL=${stamp(untilMs)}` : `RRULE:${r}`;
};
/**
 * A calendar file for these events. One VEVENT for the event and one more for each
 * "again N later" time; only the alarms (minutes before) you give; times in UTC.
 * Calendar copies do not follow later changes: each VEVENT starts at the next time.
 */
export function icsFor(events, { alarms = [10], nowMs = Date.now() } = {}) {
  const lines = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Frostline//Game events//EN', 'CALSCALE:GREGORIAN', 'METHOD:PUBLISH'];
  const minutes = [...new Set(alarms.map(Number).filter((n) => Number.isInteger(n) && n >= 0 && n <= 1440))].sort((a, b) => b - a);
  for (const ev of events) {
    const first = ms(ev.first_at);
    const offsets = [0, ...(ev.every_s ? (ev.extra_s || []).map(Number) : [])];
    offsets.forEach((o, i) => {
      const own = { ...ev, first_at: first + o * SEC, extra_s: [] };
      const start = nextStart(own, nowMs);
      if (start === null) return;
      const end = start + Number(ev.duration_s || 1800) * SEC;
      lines.push('BEGIN:VEVENT',
        `UID:frostline-event-${ev.id ?? 'x'}-${i}@frostline-art.netlify.app`,
        `DTSTAMP:${stamp(nowMs)}`,
        `DTSTART:${stamp(start)}`,
        `DTEND:${stamp(end)}`,
        `SUMMARY:${esc(ev.title)}`,
        `DESCRIPTION:${esc([ev.note, 'Game time is UTC. From Frostline, not from the game. This copy does not change if leaders change the time.'].filter(Boolean).join('\n'))}`);
      if (ev.every_s) lines.push(rrule(ev.every_s, ev.until_at ? ms(ev.until_at) : null));
      for (const m of minutes) lines.push('BEGIN:VALARM', 'ACTION:DISPLAY', `DESCRIPTION:${esc(ev.title)}`, `TRIGGER:-PT${m}M`, 'END:VALARM');
      lines.push('END:VEVENT');
    });
  }
  lines.push('END:VCALENDAR');
  return `${lines.map(foldLine).join('\r\n')}\r\n`;
}
/** frostline-bear-trap-1.ics */
export const icsName = (title) => `frostline-${String(title || 'event').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || 'event'}.ics`;

/* ------------------------------------------------------------ time-vote choices (polls) */
/** A time vote's choice is a UTC time of day (minutes after 00:00 UTC) and maybe a UTC weekday
 *  (0 = Sunday). The moment used to show it in your own time: that time on the UTC day of nowMs —
 *  or, with a weekday, on the next such UTC day (today counts). */
export function slotMoment(utcMin, dow, nowMs) {
  const day = Math.floor(nowMs / DAY) * DAY;
  if (dow === null || dow === undefined) return day + Number(utcMin) * MIN;
  return day + ((Number(dow) - new Date(day).getUTCDay() + 7) % 7) * DAY + Number(utcMin) * MIN;
}
/** "19:00 UTC", or "Thu 19:00 UTC" with a weekday. */
export const slotUtc = (utcMin, dow = null) => `${dow === null || dow === undefined ? '' : `${DAYS[Number(dow)]} `}${p2(Math.floor(utcMin / 60))}:${p2(utcMin % 60)} UTC`;
/** "20:00 your time"; without a weekday a different day of yours says "(next day)" / "(day
 *  before)"; with one, it names your day as fmtYours does: "00:30 your time (Fri)". */
export function slotYours(utcMin, dow, nowMs) {
  const t = slotMoment(utcMin, dow, nowMs);
  if (dow !== null && dow !== undefined) return fmtYours(t);
  const d = new Date(t);
  const shift = Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()) - Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate());
  return `${localClock(t)} your time${shift > 0 ? ' (next day)' : shift < 0 ? ' (day before)' : ''}`;
}
/** "19:00 UTC · 20:00 your time" — how every time-vote choice is shown. */
export const slotLine = (utcMin, dow, nowMs) => `${slotUtc(utcMin, dow)} · ${slotYours(utcMin, dow, nowMs)}`;

/** The words to paste into WoS chat: "Bear Trap 1: Thu 10 Dec, 19:00 UTC, every 2 days". */
export function wosLine(ev, nowMs) {
  const s = nextStart(ev, nowMs);
  const title = String(ev.title || '').replace(/[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, '');
  if (s === null) return `${title}: finished`;
  const rep = ev.every_s ? `, ${repeatWords(ev).replace(/^Every/, 'every').replace(/^Only once$/, 'once')}` : '';
  return `${title}: ${fmtDay(s)}, ${fmtUtc(s)}${rep}`;
}

/* ------------------------------------------------------------ the activity chart (chat, Wave 4 step 6) */
/** Your own clock time only, on your phone's own hour cycle — "20:00" or "8:00 PM" — with no day mark. */
export const fmtClock = (t) => localClock(t);
/** "Thu": your own weekday at the moment t. */
export const dayLocal = (t) => DAYS[new Date(t).getDay()];
/** "Thu" for a UTC weekday number (0 = Sunday … 6 = Saturday, as the app's UTC days). */
export const dayName = (dow) => DAYS[((Number(dow) % 7) + 7) % 7];
