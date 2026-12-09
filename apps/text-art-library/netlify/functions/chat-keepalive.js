// Frostline chat — daily keep-alive (scheduled in netlify.toml, "@daily").
// Supabase pauses a free project after about a week of very little database use.
// Once a day this makes one real database request: the public keepalive() function,
// which only stamps "last ping" (at most once an hour) and returns 'ok'.
// The URL and the PUBLISHABLE key are public (they are in chat/chat-api.js too);
// no secret is involved. Scheduled functions run on the live site only.

export const SUPABASE_URL = 'https://rqfmlniwobkvlenrqfjr.supabase.co';
export const SUPABASE_KEY = 'sb_publishable_Ncfyn2GkHxm8nnQZrA6hhA_Zgq2-ktn';

export async function ping(fetchFn = fetch) {
  const res = await fetchFn(`${SUPABASE_URL}/rest/v1/rpc/keepalive`, {
    method: 'POST',
    headers: { apikey: SUPABASE_KEY, 'Content-Type': 'application/json' },
    body: '{}',
  });
  let body = null;
  try { body = await res.json(); } catch { /* not JSON */ }
  return { ok: res.ok && body === 'ok', status: res.status };
}

export const handler = async () => {
  try {
    const r = await ping();
    if (!r.ok) console.error('chat keep-alive: unexpected answer', r.status);
    return { statusCode: r.ok ? 200 : 502, body: JSON.stringify(r) };
  } catch (e) {
    console.error('chat keep-alive failed:', e instanceof Error ? e.message : e);
    return { statusCode: 502, body: JSON.stringify({ ok: false }) };
  }
};
