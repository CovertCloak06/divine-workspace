// Frostline chat — data layer. Talks to the Supabase project (database functions,
// sign-in, live updates) and to the `chat-account` Edge Function (sign-up with an
// invite, admin password reset / remove member). No screen code here.
//
// The key below is the PUBLISHABLE key: it is meant to be in the browser. It can only
// do what the database's own rules allow a signed-out visitor to do — which is nothing
// (every table and function is closed to them). Members act with their own login.

export const SUPABASE_URL = 'https://rqfmlniwobkvlenrqfjr.supabase.co';
export const SUPABASE_KEY = 'sb_publishable_Ncfyn2GkHxm8nnQZrA6hhA_Zgq2-ktn';
export const ACCOUNT_FN = `${SUPABASE_URL}/functions/v1/chat-account`;
/** The phone-reminder sender (Wave 4 step 2); phones only ever GET its public key. */
export const PUSH_FN = `${SUPABASE_URL}/functions/v1/chat-push`;
/** localStorage: this browser turned phone reminders on ({ uid, hash, key, version }). */
export const PUSH_OPT_KEY = 'frostline:push';
/** True when reminders were turned on in this browser (checked without loading anything). */
export function hasPushOptIn() {
  try { return !!localStorage.getItem(PUSH_OPT_KEY); } catch { return false; }
}
export const EMAIL_DOMAIN = 'frostline.invalid';
export const STORAGE_KEY = 'sb-rqfmlniwobkvlenrqfjr-auth-token';
const LIB_URL = new URL('../vendor/supabase-js-2.119.2.min.js', import.meta.url).href;

export const USERNAME_RE = /^[a-z0-9_]{3,20}$/;
export const INVITE_RE = /^[A-Z0-9]{8}$/;
/** The six reactions (the database accepts exactly these). */
export const REACTIONS = ['👍', '❤️', '😂', '😮', '🔥', '🙏'];
/** How long a reply may take before it counts as "no signal" (tests may shorten these). */
const TIMEOUTS = { changes: 15000, send: 20000, ...(globalThis.__frostlineChatTimeouts || {}) };

/** True when this device has a saved chat login (checked without loading anything). */
export function hasSavedSession() {
  try { return !!localStorage.getItem(STORAGE_KEY); } catch { return false; }
}

let libPromise = null;
/** The Supabase browser library, loaded on first use (≈ 220 KB, so never up front). */
export function loadLibrary() {
  if (window.supabase && typeof window.supabase.createClient === 'function') return Promise.resolve(window.supabase);
  if (!libPromise) {
    libPromise = new Promise((resolve, reject) => {
      const s = document.createElement('script');
      s.src = LIB_URL;
      s.async = true;
      s.onload = () => (window.supabase?.createClient
        ? resolve(window.supabase)
        : reject(new Error('Chat could not load — try again')));
      s.onerror = () => { libPromise = null; s.remove(); reject(new Error('Chat could not load — check your connection')); };
      document.head.appendChild(s);
    });
  }
  return libPromise;
}

export const normUsername = (u) => String(u ?? '').trim().replace(/^@/, '').toLowerCase();
export const normInvite = (c) => String(c ?? '').toUpperCase().replace(/[\s-]/g, '');

/** Turn any error into one short, plain sentence for the screen. */
export function friendlyError(err) {
  if (!err) return 'Something went wrong — try again';
  const msg = String(err.message ?? err.error_description ?? err.msg ?? err.error ?? err);
  if (/failed to fetch|networkerror|load failed|network request failed|fetch failed/i.test(msg)) {
    return 'Can’t reach chat — check your connection';
  }
  if (/invalid login credentials/i.test(msg)) return 'Wrong username or password';
  if (/permission denied|jwt|not authenticated|sign in first|refresh token/i.test(msg)) return 'Please sign in again';
  if (/rate limit|too many requests/i.test(msg)) return 'Too many tries — wait a minute and try again';
  if (/same_password|should be different/i.test(msg)) return 'That is already your password';
  if (msg.length > 160 || /^[A-Z0-9]{5}$/.test(msg)) return 'Something went wrong — try again';
  return msg;
}

/** True when the error means "your login is no longer valid". */
export function isAuthError(err) {
  const msg = String(err?.message ?? err ?? '');
  return err?.code === '28000' || /permission denied|jwt|not authenticated|sign in first|refresh token/i.test(msg);
}

export class ChatApi extends EventTarget {
  /**
   * @param {{ lib: { createClient: Function }, fetchImpl?: typeof fetch }} opts
   */
  constructor({ lib, fetchImpl } = {}) {
    super();
    this.fetch = fetchImpl || ((...a) => window.fetch(...a));
    this.sb = lib.createClient(SUPABASE_URL, SUPABASE_KEY, {
      auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: false, storageKey: STORAGE_KEY },
    });
    this.user = null;        // { id }
    this.profile = null;     // { id, username, display_name, is_admin }
    this.live = false;       // live updates connected?
    this.channel = null;
    this.signingOut = false; // a sign-out we asked for (vs. the login being ended for us)
    this.sb.auth.onAuthStateChange((event, session) => {
      if (event === 'SIGNED_OUT' || !session) {
        const was = !!this.user;
        this.user = null;
        this.profile = null;
        this.stopLive();
        // signed out without us asking (the login ran out, or was ended elsewhere): this phone's
        // reminders go too — only on the phone, the login can no longer reach the database
        if (!this.signingOut && (was || hasPushOptIn())) this.forgetPhone();
        if (was && !this.signingOut) this.emit('signed-out');
      } else if (session.user && (!this.user || this.user.id !== session.user.id)) {
        this.user = { id: session.user.id };
      }
    });
  }

  emit(type, detail) { this.dispatchEvent(new CustomEvent(type, { detail })); }

  /** Restore a saved login (if any). Resolves to the profile, or null when signed out. */
  async init() {
    const { data } = await this.sb.auth.getSession();
    if (!data || !data.session) {
      if (hasPushOptIn()) await this.forgetPhone();     // (reminders were on, but nobody is signed in any more)
      return null;
    }
    this.user = { id: data.session.user.id };
    try {
      return await this.loadProfile();
    } catch (e) {
      if (isAuthError(e)) { await this.signOut({ forced: true }); return null; }
      throw e;
    }
  }

  async loadProfile() {
    // my_profile(): your own row, with your admin flag (members can't read anyone's flag)
    const { data, error } = await this.sb.rpc('my_profile');
    if (error) throw error;
    const row = Array.isArray(data) ? data[0] : data;
    if (!row) {                        // the login exists but the member was removed
      await this.signOut({ forced: true });
      throw new Error('This account was removed from Frostline chat');
    }
    this.profile = row;
    this.emit('profile', row);
    return row;
  }

  async signIn(username, password) {
    const u = normUsername(username);
    if (!USERNAME_RE.test(u)) throw new Error('Usernames are 3–20 characters: letters, numbers or _');
    if (!password) throw new Error('Enter your password');
    const { data, error } = await this.sb.auth.signInWithPassword({ email: `${u}@${EMAIL_DOMAIN}`, password });
    if (error) throw error;
    this.user = { id: data.user.id };
    return this.loadProfile();
  }

  /** What a join link / "New alliance" code is for: { kind, name, tag, state, approval },
   *  or null when it doesn't work (one plain answer for every reason). */
  async linkInfo(code) {
    const res = await this.fetch(ACCOUNT_FN, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', apikey: SUPABASE_KEY },
      body: JSON.stringify({ action: 'link_info', code: normInvite(code) }),
    });
    let body = null;
    try { body = await res.json(); } catch { /* not JSON */ }
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(body?.error || 'Chat could not be reached — try again');
    return body;
  }

  /** Join with an invite code, then sign straight in. `join`: an alliance link or "New
   *  alliance" code from the join screen. */
  async signUp({ invite, username, password, displayName, join = false }) {
    const res = await this.fetch(ACCOUNT_FN, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', apikey: SUPABASE_KEY },
      body: JSON.stringify({
        action: 'signup', invite: normInvite(invite), username: normUsername(username),
        password, displayName: String(displayName ?? '').trim(), ...(join ? { join: true } : {}),
      }),
    });
    let body = null;
    try { body = await res.json(); } catch { /* not JSON */ }
    if (!res.ok) {
      const err = new Error(body?.error || 'The account could not be made — try again');
      err.field = body?.field;
      throw err;
    }
    try {
      return await this.signIn(username, password);
    } catch {
      // The account exists now (and the invite is used): say so, so the person signs in
      // instead of trying the invite again.
      const err = new Error('Your account is ready — sign in with your username and password.');
      err.accountCreated = true;
      throw err;
    }
  }

  /** This phone's reminders go, on the phone only (no login to tell the database with). */
  forgetPhone() {
    return import('./chat-push.js').then((m) => m.forgetThisPhone(this, { forced: true })).catch(() => {});
  }

  /** Sign out on THIS device only (other phones/computers stay signed in). Every way of signing
   *  out comes here, so this phone's reminders always go with it. forced: the login was already
   *  refused (an auth error) — the reminders are then only let go of on the phone itself. */
  async signOut({ forced = false } = {}) {
    this.stopLive();
    this.signingOut = true;
    try {
      const push = await import('./chat-push.js');
      await push.forgetThisPhone(this, { forced: forced || !this.user });
    } catch { /* never stands in the way of signing out */ }
    try { await this.sb.auth.signOut({ scope: 'local' }); } catch { /* already gone */ }
    this.signingOut = false;
    this.user = null;
    this.profile = null;
  }

  async changePassword(password) {
    const { error } = await this.sb.auth.updateUser({ password });
    if (error) throw error;
  }

  /** A database function. With `timeoutMs`, a reply that takes longer counts as failed
   *  (so one stuck request can never hold up live updates for good). */
  async rpc(name, args, { timeoutMs = 0 } = {}) {
    let timer = null;
    const call = Promise.resolve(this.sb.rpc(name, args));
    const { data, error } = timeoutMs
      ? await Promise.race([call, new Promise((resolve) => {
        timer = setTimeout(() => resolve({ data: null, error: { message: 'Failed to fetch (timed out)', code: 'timeout' } }), timeoutMs);
      })]).finally(() => clearTimeout(timer))
      : await call;
    if (error) {
      if (isAuthError(error) && this.user) this.emit('auth-problem', error);
      // the account is waiting to be let into an alliance: the app shows the waiting screen
      if (/waiting for an r5\/r4/i.test(String(error.message ?? '')) && this.user) this.emit('waiting', error);
      throw error;
    }
    return data;
  }

  // ---- reads ----
  conversations() { return this.rpc('my_conversations').then((r) => r || []); }
  friends() { return this.rpc('my_friends').then((r) => r || []); }
  blocked() { return this.rpc('my_blocked').then((r) => r || []); }
  people(conversationId) { return this.rpc('conversation_people', { p_conversation: conversationId }).then((r) => r || []); }
  /** Everything new or changed in a chat since change number `afterSeq` (oldest change first). */
  changes(conversationId, afterSeq, limit = 200) {
    return this.rpc('get_message_changes', { p_conversation: conversationId, p_after_seq: afterSeq || 0, p_limit: limit }, { timeoutMs: TIMEOUTS.changes })
      .then((r) => r || []);
  }
  /** The chat's pinned messages (newest pin first). */
  pins(conversationId) { return this.rpc('get_pins', { p_conversation: conversationId }).then((r) => r || []); }
  /** Who reacted to a message, and with what. */
  reactors(messageId) { return this.rpc('message_reactors', { p_message: messageId }).then((r) => r || []); }
  messages(conversationId, { before = null, limit = 50 } = {}) {
    return this.rpc('get_messages', { p_conversation: conversationId, p_before: before, p_limit: limit }).then((r) => r || []);
  }

  // ---- friends ----
  addFriend(username) { return this.rpc('send_friend_request', { p_username: normUsername(username) }); }
  respond(userId, accept) { return this.rpc('respond_friend_request', { p_user: userId, p_accept: !!accept }); }
  removeFriend(userId) { return this.rpc('remove_friend', { p_user: userId }); }
  block(userId) { return this.rpc('block_user', { p_user: userId }); }
  unblock(userId) { return this.rpc('unblock_user', { p_user: userId }); }

  // ---- chats ----
  startDm(userId) { return this.rpc('start_dm', { p_user: userId }); }
  createGroup(name, memberIds) { return this.rpc('create_group', { p_name: name, p_members: memberIds }); }
  addMembers(conversationId, ids) { return this.rpc('add_group_members', { p_conversation: conversationId, p_members: ids }); }
  removeMember(conversationId, userId) { return this.rpc('remove_group_member', { p_conversation: conversationId, p_user: userId }); }
  renameGroup(conversationId, name) { return this.rpc('rename_group', { p_conversation: conversationId, p_name: name }); }
  /** The owner sets someone's rank: 'leader', 'member', or 'owner' (hand the group over). */
  setRole(conversationId, userId, role) { return this.rpc('set_group_role', { p_conversation: conversationId, p_user: userId, p_role: role }); }
  /** The group's log of leader actions (owner, leaders, admins). */
  groupLog(conversationId) { return this.rpc('group_log_list', { p_conversation: conversationId }).then((r) => r || []); }
  leave(conversationId) { return this.rpc('leave_conversation', { p_conversation: conversationId }); }
  /** Send a message. `clientId` (made on the phone) makes re-sending from the outbox
   *  safe: the database hands back the same message instead of making a second one. */
  send(conversationId, body, art = null, { replyTo = null, clientId = null } = {}) {
    return this.rpc('send_message', {
      p_conversation: conversationId,
      p_body: body || null,
      p_art_id: art ? art.id ?? null : null,
      p_art_title: art ? art.title ?? null : null,
      p_art_text: art ? art.art : null,
      p_reply_to: replyTo,
      p_client_id: clientId,
    }, { timeoutMs: TIMEOUTS.send });
  }
  /** Your reaction to a message: one of REACTIONS, or null to take it back. */
  react(messageId, emoji) { return this.rpc('react', { p_message: messageId, p_emoji: emoji || null }); }
  pin(messageId, on = true) { return this.rpc('pin_message', { p_message: messageId, p_on: !!on }); }
  /** R5/R4 of a group: announce a message (on), or take that back (off). */
  announce(messageId, on = true) { return this.rpc('announce_message', { p_message: messageId, p_on: !!on }); }
  /** The chat's announcements, newest first (the 30 newest). */
  announcements(conversationId) { return this.rpc('get_announcements', { p_conversation: conversationId }).then((r) => r || []); }
  /** R5/R4: who has opened the chat since a message was announced (names, never times). */
  announcementSeen(messageId) { return this.rpc('announcement_seen', { p_message: messageId }).then((r) => r || []); }
  // ---- events (Wave 4 step 1) ----
  /** A group's events with their next start (soonest first, up to 20). */
  groupEvents(conversationId) { return this.rpc('group_events', { p_conversation: conversationId }).then((r) => r || []); }
  /** My events in all my groups (soonest first, up to 50). */
  myEvents() { return this.rpc('my_events').then((r) => r || []); }
  /** R5/R4 (a group's owner or leaders): add (id null) or change an event. Resolves its id. */
  saveEvent(conversationId, id, e) {
    return this.rpc('save_event', {
      p_conversation: conversationId, p_id: id || null, p_kind: e.kind, p_title: e.title, p_first_at: e.first_at,
      p_every_s: e.every_s ?? null, p_extra_s: e.extra_s || [], p_duration_s: e.duration_s, p_until_at: e.until_at ?? null, p_note: e.note || null,
    });
  }
  deleteEvent(id) { return this.rpc('delete_event', { p_id: id }); }
  // ---- phone reminders (Wave 4 step 2) ----
  /** Save this phone for reminders. Resolves how many of my older phones were turned off (5 at most). */
  pushSubscribe({ endpoint, p256dh, auth, version = 1, platform = null, old = null }) {
    return this.rpc('push_subscribe', {
      p_endpoint: endpoint, p_p256dh: p256dh, p_auth: auth, p_key_version: version, p_platform: platform, p_old_endpoint: old,
    });
  }
  pushUnsubscribe(endpoint) { return this.rpc('push_unsubscribe', { p_endpoint: endpoint }); }
  /** My phones with reminders: { id, platform, created_at, last_ok_at, key_version, endpoint_hash }. */
  myPushDevices() { return this.rpc('my_push_devices').then((r) => r || []); }
  /** My reminder picks for an event: minutes before ([] = off). */
  setEventReminder(eventId, minutes) { return this.rpc('set_event_reminder', { p_event: eventId, p_minutes: minutes }); }
  /** "Send me a test" to each of my phones (5 an hour). */
  pushTest() { return this.rpc('push_test'); }
  // ---- polls and time votes (Wave 4 step 4) ----
  /** R5/R4 (a group's owner or leaders): start a poll — one chat message with a poll card.
   *  p: { mode: 'time'|'text', question, options: [{ utc_min, dow }] | [{ label }], multi, winners,
   *  closesAt (ISO text or null = until closed), eventId }. Resolves the message's id. */
  createPoll(conversationId, p) {
    return this.rpc('create_poll', {
      p_conversation: conversationId, p_mode: p.mode, p_question: p.question, p_options: p.options,
      p_multi: !!p.multi, p_winners: p.winners, p_closes_at: p.closesAt ?? null, p_event: p.eventId ?? null,
    });
  }
  /** My vote: the choices' numbers (idx), or "I can't make any" (cant). [] and false take it back. */
  votePoll(pollId, picks, cant = false) { return this.rpc('vote_poll', { p_poll: pollId, p_picks: picks, p_cant: !!cant }); }
  /** One row per choice with its count; names only for R5/R4 (the database decides). */
  pollResults(pollId) { return this.rpc('poll_results', { p_poll: pollId }).then((r) => r || []); }
  closePoll(pollId) { return this.rpc('close_poll', { p_poll: pollId }); }
  /** R5/R4: a closed time vote's choice becomes an event's time of day (its day and repeat stay). */
  usePollTime(pollId, idx, eventId = null) { return this.rpc('use_poll_time', { p_poll: pollId, p_idx: idx, p_event: eventId }); }
  // ---- gift codes (Wave 4 step 5) ----
  /** Any member of a group: share a gift code — one chat message with a gift card. p: { code,
   *  endsOn ('YYYY-MM-DD', a UTC day, or null), note }. Resolves the message's id. */
  shareGiftCode(conversationId, p) {
    return this.rpc('share_gift_code', { p_conversation: conversationId, p_code: p.code, p_ends_on: p.endsOn || null, p_note: p.note || null });
  }
  /** My own state of a code: 'got' | 'failed' (reason: 'expired' | 'not_found' | 'limit' | 'had_it' | null) |
   *  'hidden' | 'none' (Not done yet); 'ended' (the poster and leaders) ends it for everyone. */
  markGiftCode(codeId, status, reason = null) { return this.rpc('mark_gift_code', { p_code: codeId, p_status: status, p_reason: reason }); }
  /** The cards' numbers for up to 100 codes; codes of other groups (or gone) are not in the answer. */
  giftStatus(ids) { return this.rpc('gift_code_status', { p_ids: ids }).then((r) => r || []); }
  /** The codes of the last 14 days in all my groups (the ☰ "Gift codes" sheet). */
  myGiftCodes() { return this.rpc('my_gift_codes').then((r) => r || []); }
  // ---- the activity chart (Wave 4 step 6) ----
  /** R5/R4 of an alliance of 10+: all 168 cells of the last 4 weeks, { dow (UTC, 0 = Sunday), hour (UTC),
   *  people (rounded to the nearest 5; null when hidden), hidden (fewer than 5 people) }. */
  allianceActivity(conversationId) { return this.rpc('alliance_activity', { p_conversation: conversationId }).then((r) => r || []); }
  /** The group's owner/R5: everyone may write (false), or only the owner and leaders (true). */
  setWhoCanWrite(conversationId, leadersOnly) {
    return this.rpc('set_who_can_write', { p_conversation: conversationId, p_leaders_only: !!leadersOnly });
  }
  deleteMessage(id) { return this.rpc('delete_message', { p_message: id }); }
  markRead(conversationId) { return this.rpc('mark_read', { p_conversation: conversationId }); }
  report({ messageId = null, userId = null, reason = null }) {
    return this.rpc('report', { p_message: messageId, p_user: userId, p_reason: reason });
  }
  setDisplayName(name) { return this.rpc('set_display_name', { p_name: name }); }

  // ---- alliances: joining ----
  /** Use a join link or "New alliance" code while signed in: { status: 'member'|'waiting'|'owner', conversation_id }. */
  requestJoin(code) { return this.rpc('request_join', { p_code: normInvite(code) }).then((r) => (Array.isArray(r) ? r[0] : r) || null); }
  cancelJoin(conversationId) { return this.rpc('cancel_join_request', { p_conversation: conversationId }); }
  myJoinRequests() { return this.rpc('my_join_requests').then((r) => r || []); }

  // ---- alliances: R5/R4 ----
  joinRequests(conversationId) { return this.rpc('group_join_requests', { p_conversation: conversationId }).then((r) => r || []); }
  /** Approve (accept) or decline; userIds null = everyone waiting. Resolves how many. */
  decideJoin(conversationId, userIds, accept) {
    return this.rpc('decide_join_requests', { p_conversation: conversationId, p_users: userIds, p_accept: !!accept });
  }
  joinLink(conversationId) { return this.rpc('get_join_link', { p_conversation: conversationId }).then((r) => (Array.isArray(r) ? r[0] : r) || null); }
  /** days 0 = until stopped. */
  makeJoinLink(conversationId, people, days, approval = true) {
    return this.rpc('make_join_link', { p_conversation: conversationId, p_people: people, p_days: days, p_approval: !!approval });
  }
  stopJoinLink(conversationId) { return this.rpc('stop_join_link', { p_conversation: conversationId }); }
  setAllianceTag(conversationId, tag, state) {
    return this.rpc('set_alliance_tag', { p_conversation: conversationId, p_tag: tag || null, p_state: state || null });
  }

  // ---- admin ----
  createAlliance(name, tag, state) { return this.rpc('admin_create_alliance', { p_name: name, p_tag: tag || null, p_state: state || null }); }
  alliances() { return this.rpc('admin_list_alliances').then((r) => r || []); }
  setOwner(conversationId, userId) { return this.rpc('admin_set_owner', { p_conversation: conversationId, p_user: userId }); }
  adminRemoveFromGroup(conversationId, userId) { return this.rpc('admin_remove_from_group', { p_conversation: conversationId, p_user: userId }); }
  stopAlliance(conversationId) { return this.rpc('admin_stop_alliance', { p_conversation: conversationId }); }

  createInvite(note, days, maxUses = 1, groupId = null) {
    return this.rpc('admin_create_invite', { p_note: note || null, p_days: days, p_max_uses: maxUses, p_group: groupId });
  }
  /** How much of the free plan is used (admins only). */
  capacity() { return this.rpc('admin_capacity').then((r) => (Array.isArray(r) ? r[0] : r) || null); }
  revokeInvite(code) { return this.rpc('admin_revoke_invite', { p_code: code }); }
  invites() { return this.rpc('admin_list_invites').then((r) => r || []); }
  members() { return this.rpc('admin_list_members').then((r) => r || []); }
  setAdmin(userId, on) { return this.rpc('admin_set_admin', { p_user: userId, p_on: !!on }); }
  reports() { return this.rpc('admin_list_reports').then((r) => r || []); }
  resolveReport(id) { return this.rpc('admin_resolve_report', { p_report: id }); }
  adminDeleteMessage(id) { return this.rpc('admin_delete_message', { p_message: id }); }

  /** Admin actions that need the server key: reset_password / remove_member. */
  async adminAccount(action, body) {
    const { data } = await this.sb.auth.getSession();
    const token = data?.session?.access_token;
    if (!token) throw new Error('Please sign in again');
    const res = await this.fetch(ACCOUNT_FN, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', apikey: SUPABASE_KEY, Authorization: `Bearer ${token}` },
      body: JSON.stringify({ action, ...body }),
    });
    let out = null;
    try { out = await res.json(); } catch { /* not JSON */ }
    if (!res.ok) throw new Error(out?.error || 'That did not work — try again');
    return out;
  }

  // ---- live updates ----
  /** Subscribe to chat change signals and "refresh your lists" events. The database's
   *  read rules decide what arrives, so a member only ever hears about their own chats. */
  startLive() {
    if (this.channel || !this.user) return;
    const uid = this.user.id;
    // wait: SUBSCRIBED only once the database side is really listening; if it can't, the
    // channel reports an error and chat falls back to checking every few seconds
    const ch = this.sb.channel(`frostline-chat-${uid}`, { config: { postgres_changes_options: { wait: true } } });
    const onSignal = (p) => { if (p.new && p.new.conversation_id) this.emit('signal', p.new); };
    // Small "chat X changed (latest change number N)" signals — never whole messages.
    // The phone then fetches only what changed. The database's read rules decide which
    // chats' signals reach whom.
    // (INSERT and UPDATE only: DELETE events skip the read rules, so nobody should get them)
    ch.on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'chat_signals' }, onSignal)
      .on('postgres_changes', { event: 'UPDATE', schema: 'public', table: 'chat_signals' }, onSignal)
      .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'events', filter: `user_id=eq.${uid}` },
        (p) => this.emit('event', p.new))
      .subscribe((status) => {
        const live = status === 'SUBSCRIBED';
        if (live !== this.live) { this.live = live; this.emit('live', live); }
      });
    this.channel = ch;
  }

  stopLive() {
    if (this.channel) {
      try { this.sb.removeChannel(this.channel); } catch { /* already closed */ }
      this.channel = null;
    }
    if (this.live) { this.live = false; this.emit('live', false); }
  }
}
