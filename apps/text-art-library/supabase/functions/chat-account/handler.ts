// Frostline chat — account actions that need Supabase's secret key, which never
// leaves Supabase (Edge Functions get it in their environment; browsers never see it).
//
//   POST { action: 'signup', invite, username, password, displayName?, join? }
//        Anyone with a valid invite code. Creates '<username>@frostline.invalid'.
//        Alliance join links and "New alliance" codes need join: true (sent only by the
//        app version that has the join screen) and an in-game name.
//   POST { action: 'link_info', code }
//        Public: the alliance a live join link / "New alliance" code is for (name, tag,
//        state, whether R5/R4 let each person in). Anything else: one plain refusal.
//   POST { action: 'reset_password', userId, password }   (admins only)
//   POST { action: 'remove_member', userId }              (admins only)
//        Admin calls carry the admin's own login: Authorization: Bearer <access token>.
//
// The database is the real gate (the invite-only trigger on auth.users and the
// is_admin flag); the checks here give friendly messages and stop bad input early.
// Written as a plain function so it runs under Deno (index.ts) and Node (tests).

type Env = Record<string, string | undefined>;
type FetchFn = typeof fetch;

export const EMAIL_DOMAIN = 'frostline.invalid';
const USERNAME = /^[a-z0-9_]{3,20}$/;
const INVITE = /^[A-Z0-9]{8}$/;
// the database refuses these in new sign-in names too (only Frostline's own staff look official)
const RESERVED = /(admin|frostline|moderator|official|support)/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export const CORS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Max-Age': '86400',
};

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...CORS, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });
}

function fail(status: number, error: string, field?: string): Response {
  return json(status, field ? { error, field } : { error });
}

// The server key: the new secret key when present, else the legacy service_role key.
export function serverKey(env: Env): string {
  const raw = env.SUPABASE_SECRET_KEYS;
  if (raw) {
    try {
      const keys = JSON.parse(raw);
      if (keys && typeof keys.default === 'string' && keys.default) return keys.default;
    } catch { /* fall through to the legacy key */ }
  }
  const legacy = env.SUPABASE_SERVICE_ROLE_KEY;
  if (legacy) return legacy;
  throw new Error('No server key in the environment');
}

// New sb_secret_ keys go on the apikey header only; legacy JWT keys need both headers.
function keyHeaders(key: string): Record<string, string> {
  return key.startsWith('sb_') ? { apikey: key } : { apikey: key, Authorization: `Bearer ${key}` };
}

async function readJson(res: Response): Promise<any> {
  try { return await res.json(); } catch { return null; }
}

/** The caller's address, as Cloudflare (in front of Supabase) saw it — clients can't
 *  set this one. Only ever used hashed. */
export function clientAddress(req: Request): string {
  const cf = req.headers.get('cf-connecting-ip');
  if (cf) return cf.trim();
  const xff = (req.headers.get('x-forwarded-for') ?? '').split(',')[0].trim();
  return xff || 'unknown';
}

/** The part of an address that one household / phone line controls: the whole address for
 *  IPv4, the first 64 bits for IPv6 (one home or phone gets a whole /64, so limiting each
 *  full IPv6 address separately would let one person rotate through billions). */
export function addressKey(ip: string): string {
  const a = ip.trim().toLowerCase();
  if (!a.includes(':')) return a;
  const [head, tail = ''] = a.split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const full = a.includes('::') ? [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t] : h;
  return full.slice(0, 4).map((x) => (x || '0').replace(/^0+(?=.)/, '')).join(':') + '::/64';
}

async function sha256(text: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/** A rate-limit bucket for this address: a hash that changes every day (no address is
 *  ever stored). */
async function addressBucket(prefix: string, req: Request, key: string): Promise<string> {
  const day = new Date().toISOString().slice(0, 10);
  return `${prefix}:${(await sha256(`${key}|${day}|${addressKey(clientAddress(req))}`)).slice(0, 32)}`;
}

/** One hit on a bucket (database function edge_hit, server key only). True = allowed.
 *  If the limit itself can't be checked, the request is allowed (sign-ups keep working). */
async function allowed(base: string, key: string, fetchFn: FetchFn, bucket: string, max: number, seconds: number): Promise<boolean> {
  try {
    const res = await fetchFn(`${base}/rest/v1/rpc/edge_hit`, {
      method: 'POST',
      headers: { ...keyHeaders(key), 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ p_bucket: bucket, p_max: max, p_window: `${seconds} seconds` }),
    });
    if (!res.ok) { console.error('chat-account: rate limit unavailable', res.status); return true; }
    return (await readJson(res)) !== false;
  } catch (e) {
    console.error('chat-account: rate limit unavailable', e instanceof Error ? e.message : e);
    return true;
  }
}

const TOO_MANY = 'Too many tries from this connection — wait a while and try again';
const LINK_GONE = 'This link doesn’t work any more — ask your R5/R4 in the game';

/** The alliance a join link / "New alliance" code is for, or null. */
async function linkInfo(code: string, base: string, key: string, fetchFn: FetchFn): Promise<any | null> {
  const res = await fetchFn(`${base}/rest/v1/rpc/chat_link_info`, {
    method: 'POST',
    headers: { ...keyHeaders(key), 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ p_code: code }),
  });
  if (!res.ok) throw new Error(`link info ${res.status}`);
  const rows = (await readJson(res)) ?? [];
  return rows[0] ?? null;
}

async function linkInfoAction(req: Request, body: any, base: string, key: string, fetchFn: FetchFn): Promise<Response> {
  const code = String(body?.code ?? '').toUpperCase().replace(/[\s-]/g, '');
  if (!INVITE.test(code)) return fail(404, LINK_GONE);
  if (!(await allowed(base, key, fetchFn, await addressBucket('li', req, key), 120, 3600))) return fail(429, TOO_MANY);
  const info = await linkInfo(code, base, key, fetchFn);
  if (!info) return fail(404, LINK_GONE);
  return json(200, { ok: true, kind: info.kind, name: info.name, tag: info.tag ?? null, state: info.state ?? null, approval: !!info.approval });
}

export function passwordProblem(password: string): string | null {
  if (password.length < 8) return 'Passwords need at least 8 characters';
  if (new TextEncoder().encode(password).length > 72) return 'That password is too long (72 bytes at most)';
  return null;
}

async function signup(req: Request, body: any, base: string, key: string, fetchFn: FetchFn): Promise<Response> {
  const invite = String(body?.invite ?? '').toUpperCase().replace(/[\s-]/g, '');
  const username = String(body?.username ?? '').trim().toLowerCase();
  const password = String(body?.password ?? '');
  const displayName = String(body?.displayName ?? '').trim().replace(/\s+/g, ' ').slice(0, 40);

  if (!INVITE.test(invite)) return fail(400, 'Invite codes are 8 letters and numbers', 'invite');
  if (!USERNAME.test(username)) {
    return fail(400, 'Usernames are 3–20 characters: lowercase letters, numbers or _', 'username');
  }
  if (RESERVED.test(username)) return fail(400, 'That username isn’t allowed — pick another', 'username');
  const pw = passwordProblem(password);
  if (pw) return fail(400, pw, 'password');

  // limits first (per connection, and per code), so a pasted code can't be used to make
  // accounts by the hundred or to test which usernames exist
  if (!(await allowed(base, key, fetchFn, await addressBucket('su', req, key), 20, 3600))
      || !(await allowed(base, key, fetchFn, await addressBucket('sd', req, key), 60, 86400))
      || !(await allowed(base, key, fetchFn, `sc:${invite}`, 100, 3600))) {
    return fail(429, TOO_MANY);
  }

  const rest = { headers: { ...keyHeaders(key), Accept: 'application/json' } };
  const invRes = await fetchFn(`${base}/rest/v1/invites?code=eq.${invite}&select=use_count,max_uses,revoked_at,expires_at,kind`, rest);
  if (!invRes.ok) return fail(503, 'Chat sign-up is not available right now — try again soon');
  const inv = (await readJson(invRes)) ?? [];
  const row = inv[0];
  // a code can be for one person or several (max_uses); the database re-checks all of this
  const usedUp = !row || Number(row.use_count ?? 0) >= Number(row.max_uses ?? 1);
  if (usedUp || row.revoked_at || (row.expires_at && Date.parse(row.expires_at) < Date.now())) {
    return fail(400, 'That invite code is not valid — it may be used, expired or cancelled', 'invite');
  }
  const kind = String(row.kind ?? 'invite');
  if (kind !== 'invite') {
    // an alliance link / "New alliance" code: only from the app's join screen
    if (body?.join !== true) return fail(400, 'Open the join link on frostline-art.netlify.app', 'invite');
    if (!(await linkInfo(invite, base, key, fetchFn))) return fail(400, LINK_GONE, 'invite');
    if (!displayName) return fail(400, 'Type your name in WoS', 'displayName');
  }
  const nameRes = await fetchFn(`${base}/rest/v1/profiles?username=eq.${username}&select=id`, rest);
  if (!nameRes.ok) return fail(503, 'Chat sign-up is not available right now — try again soon');
  if (((await readJson(nameRes)) ?? []).length) return fail(409, 'That username is taken', 'username');

  const meta: Record<string, string> = { invite };
  if (displayName) meta.display_name = displayName;
  const res = await fetchFn(`${base}/auth/v1/admin/users`, {
    method: 'POST',
    headers: { ...keyHeaders(key), 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: `${username}@${EMAIL_DOMAIN}`, password, email_confirm: true, user_metadata: meta }),
  });
  if (res.ok) return json(200, { ok: true, username });
  // (an approval link's new account starts out waiting; the app reads that from my_profile)
  const err = (await readJson(res)) ?? {};
  const code = String(err.error_code ?? err.code ?? '');
  const msg = String(err.msg ?? err.message ?? err.error_description ?? '');
  if (code === 'email_exists' || code === 'user_already_exists' || /already (been )?registered|already exists/i.test(msg)) {
    return fail(409, 'That username is taken', 'username');
  }
  if (code === 'weak_password') return fail(400, 'Pick a stronger password', 'password');
  return fail(400, 'The account could not be made — the invite may have just been used up, or its group is full. Ask for a new one.');
}

// Who is calling: their access token is checked by Supabase Auth, then is_admin is read.
async function requireAdmin(req: Request, base: string, key: string, fetchFn: FetchFn): Promise<string | Response> {
  const auth = req.headers.get('Authorization') ?? '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  if (!token || token.startsWith('sb_')) return fail(401, 'Sign in first');
  const userRes = await fetchFn(`${base}/auth/v1/user`, { headers: { apikey: key, Authorization: `Bearer ${token}` } });
  if (!userRes.ok) return fail(401, 'Your sign-in has expired — sign in again');
  const user = await readJson(userRes);
  const id = String(user?.id ?? '');
  if (!UUID.test(id)) return fail(401, 'Sign in first');
  const profRes = await fetchFn(`${base}/rest/v1/profiles?id=eq.${id}&select=is_admin`, {
    headers: { ...keyHeaders(key), Accept: 'application/json' },
  });
  const prof = profRes.ok ? ((await readJson(profRes)) ?? []) : [];
  if (!prof[0]?.is_admin) return fail(403, 'Admins only');
  return id;
}

async function adminAction(action: string, req: Request, body: any, base: string, key: string, fetchFn: FetchFn): Promise<Response> {
  const adminId = await requireAdmin(req, base, key, fetchFn);
  if (adminId instanceof Response) return adminId;
  const userId = String(body?.userId ?? '').toLowerCase();
  if (!UUID.test(userId)) return fail(400, 'Pick a member');
  if (userId === adminId) {
    return fail(400, action === 'remove_member'
      ? 'You can\'t remove yourself'
      : 'Change your own password from your chat settings');
  }
  const memberRes = await fetchFn(`${base}/rest/v1/profiles?id=eq.${userId}&select=id,is_admin`, {
    headers: { ...keyHeaders(key), Accept: 'application/json' },
  });
  const member = memberRes.ok ? ((await readJson(memberRes)) ?? [])[0] : null;
  if (!member) return fail(404, 'No such member');
  // one admin can't take over or delete another: remove their admin rights first
  if (member.is_admin) return fail(400, 'They are an admin — remove their admin rights first');

  if (action === 'reset_password') {
    const password = String(body?.password ?? '');
    const pw = passwordProblem(password);
    if (pw) return fail(400, pw, 'password');
    const res = await fetchFn(`${base}/auth/v1/admin/users/${userId}`, {
      method: 'PUT',
      headers: { ...keyHeaders(key), 'Content-Type': 'application/json' },
      body: JSON.stringify({ password }),
    });
    if (!res.ok) {
      const err = (await readJson(res)) ?? {};
      if (String(err.error_code ?? '') === 'weak_password') return fail(400, 'Pick a stronger password', 'password');
      return fail(502, 'The password could not be changed — try again');
    }
    return json(200, { ok: true });
  }
  // remove_member: deleting the login removes the profile, friendships and chat
  // memberships with it (the database cascades); old messages stay, without a name.
  const res = await fetchFn(`${base}/auth/v1/admin/users/${userId}`, { method: 'DELETE', headers: keyHeaders(key) });
  if (!res.ok) return fail(502, 'The member could not be removed — try again');
  return json(200, { ok: true });
}

export async function handle(req: Request, env: Env, fetchFn: FetchFn = fetch): Promise<Response> {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: CORS });
  if (req.method !== 'POST') return fail(405, 'Use POST');
  const base = String(env.SUPABASE_URL ?? '').replace(/\/+$/, '');
  let key: string;
  try { key = serverKey(env); } catch { return fail(500, 'Chat is not set up yet'); }
  if (!base) return fail(500, 'Chat is not set up yet');
  const MAX = 8192;
  if (Number(req.headers.get('Content-Length') ?? '0') > MAX) return fail(413, 'Too much data');
  let raw: string;
  try { raw = await req.text(); } catch { return fail(400, 'Bad request'); }
  if (raw.length > MAX) return fail(413, 'Too much data');   // also when no length was sent
  let body: any;
  try { body = JSON.parse(raw); } catch { return fail(400, 'Bad request'); }
  if (!body || typeof body !== 'object' || Array.isArray(body)) return fail(400, 'Bad request');
  try {
    const action = String(body.action ?? '');
    if (action === 'signup') return await signup(req, body, base, key, fetchFn);
    if (action === 'link_info') return await linkInfoAction(req, body, base, key, fetchFn);
    if (action === 'reset_password' || action === 'remove_member') {
      return await adminAction(action, req, body, base, key, fetchFn);
    }
    return fail(400, 'Unknown action');
  } catch (e) {
    console.error('chat-account failed:', e instanceof Error ? e.message : e);
    return fail(502, 'Something went wrong — try again');
  }
}
