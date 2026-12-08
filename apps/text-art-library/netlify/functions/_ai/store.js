// Frostline AI Studio — storage helpers for the separate `frostline-ai` Blob store.
//
// ISOLATION: this is the ONLY module that names a store. The AI Studio never
// opens the production `frostline` store itself (the editor password check in
// _auth.js is the one sanctioned read of it). Artwork, tombstones, backups and
// every other production record are out of reach of every ai-* function.
//
// Layout (one record per key, so concurrent edits of different records can
// never overwrite each other, the same approach save-art.js takes):
//   artwork/<id>                 current version of an AI artwork
//   revisions/<artworkId>/<n>    immutable history of that artwork
//   conversations/<id>           chat history
//   style-profiles/<id>          reusable style profiles
//   favorites/<artworkId>        presence = favourite
//   settings/<name>              preferences
//   jobs/<id>, jobs/<id>.image   in-flight generation jobs (short-lived)
//   usage/<h|d>-<stamp>          spend-guard counters

import crypto from 'node:crypto';
import { getStore } from '@netlify/blobs';
import { ID_RE, isValidId } from '../../../ai/sanitize.js';

export const STORE_NAME = 'frostline-ai';
/* The id rule lives in ai/sanitize.js (letters, digits, dot, dash, underscore, never only dots:
 * Blob keys travel in a URL path, where "." and ".." are collapsed, so a key such as
 * artwork/.. would address the store root instead of a record). */
export { ID_RE, isValidId };

export const KEY = Object.freeze({
  artwork: (id) => `artwork/${id}`,
  revision: (id, n) => `revisions/${id}/${String(n).padStart(6, '0')}`,
  revisionPrefix: (id) => `revisions/${id}/`,
  conversation: (id) => `conversations/${id}`,
  profile: (id) => `style-profiles/${id}`,
  favorite: (id) => `favorites/${id}`,
  settings: (name) => `settings/${name}`,
  job: (id) => `jobs/${id}`,
  jobImage: (id) => `jobs/${id}.image`,
});

export const PREFIX = Object.freeze({
  artwork: 'artwork/',
  conversation: 'conversations/',
  profile: 'style-profiles/',
  favorite: 'favorites/',
  job: 'jobs/',
  usage: 'usage/',
});

/* Opened by name only, deliberately. Netlify Blobs reads are eventually consistent (a write can take
 * up to a minute to show up everywhere), and `consistency: 'strong'` would be the cure, but it needs
 * an "uncached" edge URL that connectLambda() does not provide (checked in @netlify/blobs 8.2.0 and
 * 11.1.12): asking for it makes every operation throw BlobsConsistencyError in the Lambda-style
 * functions this app uses. So the code is written to tolerate a late read instead:
 *   - a job claim is only given up on positive evidence of another claimer (jobs.js claimJob);
 *   - the background worker writes whole job records from memory, never read-modify-write (the
 *     worker is the only writer of a running job);
 *   - a write that carries expectedVersion refuses to build on a read that is OLDER than that
 *     version (library.js loadFresh) instead of overwriting newer data or reusing a revision number. */
export function aiStore() {
  return getStore(STORE_NAME);
}

export const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/* `<prefix>-<time base36>-<10 hex>`: sortable by creation time, URL and key safe. */
export function newId(prefix, now = Date.now()) {
  return `${prefix}-${now.toString(36)}-${crypto.randomBytes(5).toString('hex')}`;
}



export async function getJSON(store, key) {
  const raw = await store.get(key);
  if (raw == null) return null;
  try { return JSON.parse(raw); } catch { return null; }
}

export async function putJSON(store, key, value) {
  await store.set(key, JSON.stringify(value));
}

export async function listKeys(store, prefix) {
  const res = await store.list({ prefix });
  return ((res && res.blobs) || []).map((b) => b.key);
}

/* Runs fn over items with at most `limit` in flight; preserves order. */
export async function mapLimit(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  async function lane() {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i], i);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, lane));
  return out;
}
