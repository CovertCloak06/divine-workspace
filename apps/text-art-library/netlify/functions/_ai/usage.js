// Frostline AI Studio — spend guard.
//
// Every generation costs money on the owner's provider account, so each job
// reserves "units" (one unit = one variation) against an hourly and a daily
// allowance before any model is called. This protects against a stuck client,
// a loop, or a leaked editor password quietly running up a bill.
//
// The counters are plain read-modify-write on tiny records. Two requests in the
// same instant can both pass, so treat the limits as a guard rail, not an exact
// meter (the provider's own spending cap is the hard stop).

import { PREFIX, getJSON, putJSON, listKeys } from './store.js';

const pad = (n) => String(n).padStart(2, '0');

function stamps(t) {
  const d = new Date(t);
  const day = `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}`;
  return { hour: `usage/h-${day}${pad(d.getUTCHours())}`, day: `usage/d-${day}` };
}

function secondsToNextHour(t) {
  return 3600 - (Math.floor(t / 1000) % 3600);
}
function secondsToNextDay(t) {
  return 86400 - (Math.floor(t / 1000) % 86400);
}

export async function readUsage(store, limits, now = Date.now()) {
  const k = stamps(now);
  const [h, d] = await Promise.all([getJSON(store, k.hour), getJSON(store, k.day)]);
  return {
    hour: { used: (h && h.units) || 0, limit: limits.perHour },
    day: { used: (d && d.units) || 0, limit: limits.perDay },
  };
}

/* -> { ok: true, usage } | { ok: false, scope, limit, used, retryAfterSec } */
export async function reserveUnits(store, limits, units, now = Date.now()) {
  const k = stamps(now);
  const [h, d] = await Promise.all([getJSON(store, k.hour), getJSON(store, k.day)]);
  const hourUsed = (h && h.units) || 0;
  const dayUsed = (d && d.units) || 0;
  if (hourUsed + units > limits.perHour) {
    return { ok: false, scope: 'hour', limit: limits.perHour, used: hourUsed, retryAfterSec: secondsToNextHour(now) };
  }
  if (dayUsed + units > limits.perDay) {
    return { ok: false, scope: 'day', limit: limits.perDay, used: dayUsed, retryAfterSec: secondsToNextDay(now) };
  }
  await Promise.all([
    putJSON(store, k.hour, { units: hourUsed + units, at: now }),
    putJSON(store, k.day, { units: dayUsed + units, at: now }),
  ]);
  if (!d) await pruneOldCounters(store, now);   // first job of a new day: tidy up
  return {
    ok: true,
    usage: {
      hour: { used: hourUsed + units, limit: limits.perHour },
      day: { used: dayUsed + units, limit: limits.perDay },
    },
  };
}

/* Gives units back when a job could not even be started (nothing was spent). `now` is the
 * time they were reserved, so the same hour and day counters are credited. */
export async function releaseUnits(store, units, now = Date.now()) {
  const k = stamps(now);
  for (const key of [k.hour, k.day]) {
    const cur = await getJSON(store, key);
    if (cur && cur.units > 0) await putJSON(store, key, { units: Math.max(0, cur.units - units), at: cur.at });
  }
}

async function pruneOldCounters(store, now) {
  try {
    // keys look like usage/d-YYYYMMDD and usage/h-YYYYMMDDHH: compare the date part
    const cutoff = Number(stamps(now - 3 * 86400_000).day.slice(8));
    for (const key of await listKeys(store, PREFIX.usage)) {
      const stamp = Number(key.slice(8, 16));
      if (Number.isFinite(stamp) && stamp < cutoff) await store.delete(key);
    }
  } catch { /* tidying is best effort */ }
}
