// Frostline chat — a group's events, fetched once and shared by the info page, the Events
// screen and the editor (a short cache, so redrawing the info page costs no request).
// A database without the events update has no such functions (PGRST202): then every
// events control stays hidden and nothing is shown as broken.

const TTL = 20000;
const cache = new Map();        // conversation id → { at, rows, promise }
let missing = false;            // the events functions do not exist on this database

/** True when this database has no events functions (the controls hide themselves). */
export const eventsMissing = () => missing;

/** The group's events: cached for 20 s (force: ask again). Rejects with the database's error. */
export function loadEvents(api, id, { force = false } = {}) {
  const hit = cache.get(id);
  if (hit && !force && (hit.promise || Date.now() - hit.at < TTL)) return hit.promise || Promise.resolve(hit.rows);
  const promise = api.groupEvents(id).then((rows) => {
    cache.set(id, { at: Date.now(), rows, promise: null });
    return rows;
  }).catch((e) => {
    cache.delete(id);
    if (e?.code === 'PGRST202') missing = true;
    throw e;
  });
  cache.set(id, { at: hit?.at || 0, rows: hit?.rows || [], promise });
  return promise;
}

/** What is cached for this group right now (or null). */
export const cachedEvents = (id) => { const h = cache.get(id); return h && !h.promise ? h.rows : null; };
/** Something changed (saved, removed): the next read asks the database. */
export const forgetEvents = (id) => { cache.delete(id); };
/** Tests: start clean. */
export const resetEventData = () => { cache.clear(); missing = false; };
