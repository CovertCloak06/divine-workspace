// Wave 4 step 1 — the game-time maths (tools/wos-time.js), no browser:
//   * nextStart agrees with the fake database's own chat_event_next (a second, plain
//     implementation of supabase/migrations/20261213000000_chat_events.sql) over random cycles
//   * cycle maths in plain seconds across a clock change
//   * the calendar file (.ics): CRLF, 75-octet folding, escaped text, only the ticked alarms,
//     one VEVENT per "again N later" time
//   * how times are shown: UTC always 24-hour, your time with the day when it differs
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/wos-time.test.mjs

process.env.TZ = 'Europe/Berlin';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { webcrypto } from 'node:crypto';
import { APP_ROOT } from './harness.mjs';

const W = await import(path.join(APP_ROOT, 'tools/wos-time.js'));
const { nextStart, nextStarts, icsFor, foldLine, fmtUtc, fmtLocal, fmtLeft, untilDailyReset, untilWeekReset, repeatWords, spanWords, icsName, wosLine, whenLine, inWords } = W;

/* the fake database, run outside a page: its own chat_event_next */
const win = { __FAKE_CHAT_SEED__: {}, fetch: () => {}, addEventListener: () => {} };
vm.runInNewContext(fs.readFileSync(path.join(APP_ROOT, 'tests/gallery/_helpers/fake-supabase.js'), 'utf8'), { window: win, crypto: webcrypto, localStorage: {}, sessionStorage: {}, console, setTimeout, clearTimeout, Date, JSON, Math, Map, Set, Promise, Error, Object, Array, Number, String, URL, Response: class {}, Headers: class {} });
const dbNext = (e, after, dur) => win.__fakeChat.eventNext(e, after, dur);

const iso = (ms) => new Date(ms).toISOString();
let seedN = 12345;
const rnd = () => { seedN = (seedN * 1664525 + 1013904223) >>> 0; return seedN / 2 ** 32; };
const pick = (a) => a[Math.floor(rnd() * a.length)];
function randomEvent(now) {
  const every = rnd() < 0.2 ? null : 3600 + 300 * Math.floor(rnd() * ((4838400 - 3600) / 300 + 1));
  const extra = every === null ? [] : [...new Set(Array.from({ length: Math.floor(rnd() * 4) }, () => 300 * (1 + Math.floor(rnd() * Math.max(1, Math.floor(every / 300) - 1)))).filter((x) => x < every))].sort((a, b) => a - b);
  const first = Math.floor((now + (rnd() - 0.5) * 200 * 86400000) / 300000) * 300000;
  return {
    first_at: iso(first), every_s: every, extra_s: extra, duration_s: pick([300, 1800, 2400, 3600, 43200]),
    until_at: rnd() < 0.3 ? iso(first + 300000 * (1 + Math.floor(rnd() * 20000))) : null,
  };
}

test('nextStart agrees with the database function over 3000 random cycles, with and without the length (start only)', () => {
  const now = Date.parse('2026-12-10T14:05:00Z');
  let withNext = 0;
  for (let i = 0; i < 3000; i++) {
    const e = randomEvent(now);
    const after = now + Math.floor((rnd() - 0.5) * 120 * 86400000);
    const want = dbNext(e, after, e.duration_s);
    assert.equal(nextStart(e, after), want, `next: ${JSON.stringify(e)} @ ${iso(after)}`);
    assert.equal(nextStart(e, after, { startOnly: true }), dbNext(e, after, 0), `start only: ${JSON.stringify(e)} @ ${iso(after)}`);
    if (want !== null) withNext += 1;
  }
  assert.ok(withNext > 1500, 'most random events still have a next time (the test is not vacuous)');
});

test('cycles are plain seconds: every 2 days stays exactly 172800 s apart across the clock change (2027-03-28 in Berlin)', () => {
  const e = { first_at: '2027-03-20T19:00:00Z', every_s: 172800, extra_s: [], duration_s: 1800, until_at: null };
  const list = nextStarts(e, Date.parse('2027-03-21T00:00:00Z'), 8);
  assert.equal(list.length, 8);
  for (let i = 1; i < list.length; i++) assert.equal(list[i] - list[i - 1], 172800000);
  assert.ok(list.every((t) => new Date(t).getUTCHours() === 19 && new Date(t).getUTCMinutes() === 0), 'always 19:00 UTC');
  // and your own time moves by an hour when the clocks change — the game time does not
  assert.notEqual(new Date(list[0]).getHours(), new Date(list[7]).getHours());
});

test('one-off, running now, finished, Joe\'s "again 2 days later", until, a future first time, start only', () => {
  const one = { first_at: '2026-12-10T19:00:00Z', every_s: null, extra_s: [], duration_s: 1800, until_at: null };
  assert.equal(nextStart(one, Date.parse('2026-12-10T14:05:00Z')), Date.parse(one.first_at), 'before');
  assert.equal(nextStart(one, Date.parse('2026-12-10T19:20:00Z')), Date.parse(one.first_at), 'running');
  assert.equal(nextStart(one, Date.parse('2026-12-10T19:30:00Z')), null, 'over');
  assert.match(inWords(one, Date.parse(one.first_at), Date.parse('2026-12-10T19:10:00Z')), /^now \(ends in 20m\)$/);
  const joe = { first_at: '2026-12-01T19:00:00Z', every_s: 1209600, extra_s: [172800], duration_s: 2400, until_at: null };
  // 2 days after the Tuesday has gone by: the next one is the Thursday after, never the old Tuesday
  assert.equal(iso(nextStart(joe, Date.parse('2026-12-02T00:00:00Z'))), '2026-12-03T19:00:00.000Z');
  assert.equal(iso(nextStart(joe, Date.parse('2026-12-04T00:00:00Z'))), '2026-12-15T19:00:00.000Z');
  assert.deepEqual(nextStarts(joe, Date.parse('2026-12-04T00:00:00Z'), 3).map(iso), ['2026-12-15T19:00:00.000Z', '2026-12-17T19:00:00.000Z', '2026-12-29T19:00:00.000Z']);
  const capped = { ...joe, until_at: '2026-12-16T00:00:00Z' };
  assert.deepEqual(nextStarts(capped, Date.parse('2026-12-04T00:00:00Z'), 5).map(iso), ['2026-12-15T19:00:00.000Z']);
  // "until" is the last START that counts: a start exactly at that moment is kept, one after it is not
  const edge = { first_at: '2026-12-01T19:00:00Z', every_s: 172800, extra_s: [], duration_s: 1800, until_at: '2026-12-07T19:00:00Z' };
  assert.deepEqual(nextStarts(edge, Date.parse('2026-12-05T20:00:00Z'), 4).map(iso), ['2026-12-07T19:00:00.000Z']);
  assert.equal(nextStart({ ...edge, until_at: '2026-12-07T18:55:00Z' }, Date.parse('2026-12-05T20:00:00Z')), null);
  const future = { first_at: '2027-01-10T12:00:00Z', every_s: 86400, extra_s: [], duration_s: 600, until_at: null };
  assert.equal(nextStart(future, Date.parse('2026-12-10T00:00:00Z')), Date.parse(future.first_at));
  const hourly = { first_at: '2026-12-10T00:00:00Z', every_s: 3600, extra_s: [], duration_s: 300, until_at: null };
  // (as chat_event_next in the database: a start exactly at "now" still counts)
  assert.equal(iso(nextStart(hourly, Date.parse('2026-12-10T08:00:00Z'), { startOnly: true })), '2026-12-10T08:00:00.000Z', 'a start exactly at :00 is the next start');
  assert.equal(iso(nextStart(hourly, Date.parse('2026-12-10T08:00:01Z'), { startOnly: true })), '2026-12-10T09:00:00.000Z', 'a second later: the next hour');
});

test('the calendar file: CRLF everywhere, lines of at most 75 octets, escaped text, UTC times', () => {
  const now = Date.parse('2026-12-10T14:05:00Z');
  const title = 'Bear; Trap, 1 \\ — ' + 'ä'.repeat(60) + '😀'.repeat(10);
  const ev = { id: 7, title, note: 'line one\nline two, with; marks', first_at: '2026-12-10T19:00:00Z', every_s: 172800, extra_s: [], duration_s: 1800, until_at: '2027-01-01T00:00:00Z' };
  const ics = icsFor([ev], { alarms: [10], nowMs: now });
  assert.ok(ics.endsWith('END:VCALENDAR\r\n'));
  assert.equal(ics.replace(/\r\n/g, '').includes('\n'), false, 'no bare line feed');
  assert.equal(ics.replace(/\r\n/g, '').includes('\r'), false);
  for (const line of ics.split('\r\n')) assert.ok(Buffer.byteLength(line) <= 75, `a line of ${Buffer.byteLength(line)} octets: ${line}`);
  const unfolded = ics.replace(/\r\n /g, '');
  assert.ok(unfolded.includes(`SUMMARY:${title.replace(/\\/g, '\\\\').replace(/;/g, '\\;').replace(/,/g, '\\,')}`), 'escaped, and unfolds back to the same words (no cut character)');
  assert.ok(unfolded.includes('DESCRIPTION:line one\\nline two\\, with\\; marks\\nGame time is UTC.'));
  assert.ok(unfolded.includes('DTSTART:20261210T190000Z'));
  assert.ok(unfolded.includes('DTEND:20261210T193000Z'));
  assert.ok(unfolded.includes('RRULE:FREQ=DAILY;INTERVAL=2;UNTIL=20270101T000000Z'));
  assert.equal(foldLine('x'.repeat(200)).split('\r\n').every((l, i) => Buffer.byteLength(l) <= 75 && (i === 0 || l.startsWith(' '))), true);
});

test('only the ticked alarms are written (one VALARM each, per VEVENT); "again 2 days later" is one more VEVENT', () => {
  const now = Date.parse('2026-12-10T14:05:00Z');
  const base = { id: 3, title: 'Crazy Joe', first_at: '2026-12-15T19:00:00Z', every_s: 1209600, extra_s: [], duration_s: 2400 };
  const count = (s, re) => (s.match(re) || []).length;
  const one = icsFor([base], { alarms: [10], nowMs: now });
  assert.equal(count(one, /BEGIN:VEVENT/g), 1);
  assert.equal(count(one, /BEGIN:VALARM/g), 1);
  assert.ok(one.includes('TRIGGER:-PT10M'));
  const two = icsFor([base], { alarms: [60, 10], nowMs: now });
  assert.equal(count(two, /BEGIN:VALARM/g), 2);
  assert.ok(two.includes('TRIGGER:-PT60M') && two.includes('TRIGGER:-PT10M') && !two.includes('TRIGGER:-PT30M'));
  assert.equal(count(icsFor([base], { alarms: [], nowMs: now }), /BEGIN:VALARM/g), 0, 'no alarm ticked: none written');
  const joe = icsFor([{ ...base, extra_s: [172800] }], { alarms: [30], nowMs: now });
  assert.equal(count(joe, /BEGIN:VEVENT/g), 2);
  assert.equal(count(joe, /BEGIN:VALARM/g), 2, 'each VEVENT has the ticked alarm');
  assert.ok(joe.includes('DTSTART:20261215T190000Z') && joe.includes('DTSTART:20261217T190000Z'));
  assert.ok(joe.includes('UID:frostline-event-3-0@') && joe.includes('UID:frostline-event-3-1@'));
  assert.equal(count(icsFor([{ ...base, every_s: null, first_at: '2026-12-01T00:00:00Z' }], { nowMs: now }), /BEGIN:VEVENT/g), 0, 'a finished one-off leaves nothing');
});

test('showing times: UTC is always 24-hour; your time gets the day when it is a different day', () => {
  assert.equal(fmtUtc(Date.parse('2026-12-10T05:07:00Z')), '05:07 UTC');
  const late = fmtLocal(Date.parse('2026-12-10T23:30:00Z'));        // Berlin: 00:30 on Friday
  assert.match(late, /^(00:30|12:30 AM) \(Fri\)$/);
  assert.doesNotMatch(fmtLocal(Date.parse('2026-12-10T19:00:00Z')), /\(/, 'same day: no day mark');
  assert.match(fmtLocal(Date.parse('2026-12-10T22:30:00Z')), /^(23:30|11:30 PM)$/, '23:30 is still Thursday in Berlin: no mark');
  assert.match(whenLine(Date.parse('2026-12-10T19:00:00Z')), /^Thu 10 Dec · 19:00 UTC · (20:00|8:00 PM) your time$/);
});

test('countdowns and the resets', () => {
  assert.equal(fmtLeft(0), 'now');
  assert.equal(fmtLeft(-5), 'now');
  assert.equal(fmtLeft(59000), 'less than 1m');
  assert.equal(fmtLeft(((4 * 60) + 55) * 60000), '4h 55m');
  assert.equal(fmtLeft(((2 * 24 + 7) * 60 + 15) * 60000), '2d 7h 15m');
  assert.equal(fmtLeft(((24 * 60) + 5) * 60000), '1d 0h 5m');
  const thu = Date.parse('2026-12-10T14:05:00Z');
  assert.equal(fmtLeft(untilDailyReset(thu)), '9h 55m');
  assert.equal(fmtLeft(untilWeekReset(thu)), '3d 9h 55m');
  assert.equal(fmtLeft(untilWeekReset(Date.parse('2026-12-14T00:00:00Z'))), '7d 0h 0m', 'on Monday 00:00 the next week starts in 7 days');
  assert.equal(fmtLeft(untilWeekReset(Date.parse('2026-12-13T23:59:00Z'))), '1m', 'Sunday 23:59');
  assert.equal(fmtLeft(untilWeekReset(Date.parse('2026-12-14T00:00:01Z'))), '6d 23h 59m');
});

test('words: repeats, spans, file names, the line for WoS', () => {
  assert.equal(repeatWords({ every_s: null }), 'Only once');
  assert.equal(repeatWords({ every_s: 172800, extra_s: [] }), 'Every 2 days');
  assert.equal(repeatWords({ every_s: 604800, extra_s: [] }), 'Every week');
  assert.equal(repeatWords({ every_s: 1209600, extra_s: [172800] }), 'Every 2 weeks · and again 2 days later');
  assert.equal(spanWords(5400), '1 hour 30 minutes');
  assert.equal(icsName('Bear Trap 1'), 'frostline-bear-trap-1.ics');
  assert.equal(icsName('💥'), 'frostline-event.ics');
  const now = Date.parse('2026-12-10T14:05:00Z');
  assert.equal(wosLine({ title: 'Bear Trap 1', first_at: '2026-12-10T19:00:00Z', every_s: 172800, extra_s: [], duration_s: 1800 }, now), 'Bear Trap 1: Thu 10 Dec, 19:00 UTC, every 2 days');
  assert.equal(wosLine({ title: 'Mercenary\u202e', first_at: '2026-12-10T19:00:00Z', every_s: null, extra_s: [], duration_s: 1800 }, now), 'Mercenary: Thu 10 Dec, 19:00 UTC');
});
