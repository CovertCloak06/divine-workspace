// Frostline — GET /get-art
// Per-piece storage (concurrency-safe across devices/users):
//   piece/<id>   — one art piece (its own record)
//   deleted/<id> — tombstone (so deletes propagate + redeploys can't resurrect)
// Returns { library: [...], deletedIds: [...] }.
// If no per-piece records exist yet, falls back to the LEGACY aggregate keys
// (art / deletedIds) so the client can migrate them once. 404 when truly empty.

import { connectLambda, getStore } from '@netlify/blobs';

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
};

// wos120: the theme-tab list is stored as { v: 2, tags } by save-tags. A bare
// array is the OLD unversioned list from before wos120; the editor asked for
// those tabs to be erased (start fresh with only "All"), so it reads as an empty
// list instead of bringing them back. The old record stays in storage untouched
// until the editor saves a new list. Missing / unreadable → null.
// The response shape is unchanged (themeTags is an array or null), so an older
// cached client keeps working.
function readThemeTags(raw) {
  if (!raw) return null;
  let v;
  try { v = JSON.parse(raw); } catch { return null; }
  if (Array.isArray(v)) return [];
  if (v && typeof v === 'object' && v.v === 2 && Array.isArray(v.tags)) {
    return v.tags.filter((t) => typeof t === 'string');
  }
  return null;
}

export const handler = async (event) => {
  connectLambda(event);
  if (event.httpMethod === 'OPTIONS') {
    return { statusCode: 204, headers: CORS };
  }
  try {
    const store = getStore('frostline');

    // Per-piece records (+ wos108: the admin-managed theme-tab list)
    const [{ blobs: pieceBlobs }, { blobs: delBlobs }, tagsRaw] = await Promise.all([
      store.list({ prefix: 'piece/' }),
      store.list({ prefix: 'deleted/' }),
      store.get('config/theme-tags'),
    ]);
    const themeTags = readThemeTags(tagsRaw);

    const deletedIds = (delBlobs || []).map((b) => b.key.slice('deleted/'.length));

    if (pieceBlobs && pieceBlobs.length) {
      const library = await Promise.all(
        pieceBlobs.map(async ({ key }) => {
          const raw = await store.get(key);
          try { return JSON.parse(raw); } catch { return null; }
        }),
      );
      return {
        statusCode: 200,
        headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...CORS },
        body: JSON.stringify({ library: library.filter(Boolean), deletedIds, themeTags }),
      };
    }

    // No per-piece records — try legacy aggregate keys for one-time migration.
    const [artRaw, legacyDelRaw] = await Promise.all([
      store.get('art'),
      store.get('deletedIds'),
    ]);
    if (artRaw === null && legacyDelRaw === null && deletedIds.length === 0) {
      return { statusCode: 404, headers: CORS, body: JSON.stringify({ error: 'Not seeded' }) };
    }
    const legacyDeleted = legacyDelRaw ? JSON.parse(legacyDelRaw) : [];
    return {
      statusCode: 200,
      headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...CORS },
      body: JSON.stringify({
        art: artRaw ? JSON.parse(artRaw) : [],
        deletedIds: [...new Set([...deletedIds, ...legacyDeleted])],
        themeTags,
      }),
    };
  } catch (err) {
    return {
      statusCode: 500,
      headers: CORS,
      body: JSON.stringify({ error: 'Blob read failed', detail: String(err) }),
    };
  }
};
