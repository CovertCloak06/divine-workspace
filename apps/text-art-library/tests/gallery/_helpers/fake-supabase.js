/* A stand-in for Supabase inside the test browser (added with addInitScript, so it is
 * in place before the chat code asks for the library). It mirrors the parts of the
 * real project the chat uses — sign-in, the database functions in
 * supabase/migrations/*_chat.sql (same rules, simplified), live updates, and the
 * chat-account Edge Function — with everything kept in memory. Test-only.
 *
 * Seed it by setting window.__FAKE_CHAT_SEED__ in an EARLIER init script:
 *   { users: [{ id, username, password, display_name, is_admin, pending }], invites: ['CODE...'],
 *     friends: [['alice', 'bob']], live: true,
 *     hang: ['my_profile'],      // rpc names whose replies never come (from the very start)
 *     noAnnounceShape: true,     // the live database before the announcements update: no
 *                                //   leaders_only / new_announcements / last_announced_at in
 *                                //   my_conversations, no announced_at / announced_by on messages,
 *                                //   and announce_message, get_announcements, announcement_seen and
 *                                //   set_who_can_write do not exist (PGRST202)
 *     noEvents: true,            // the live database before the events update: group_events, my_events,
 *                                //   save_event and delete_event do not exist (PGRST202); implies noReminders
 *     noReminders: true,         // the database before the reminders update: push_subscribe, push_unsubscribe,
 *                                //   my_push_devices, set_event_reminder and push_test do not exist (PGRST202),
 *                                //   events have no my_minutes, admin_capacity has no push_* numbers
 *     noPolls: true,             // the database before the polls update (Wave 4 step 4): create_poll, vote_poll,
 *                                //   poll_results, close_poll and use_poll_time do not exist (PGRST202), and
 *                                //   messages have no card_kind / card_id
 *     pushKey: { publicKey, version } | null,  // what chat-push answers to GET (null: 503, not set up);
 *                                //   sessionStorage '__fakePushKey' (JSON) overrides it, so a test can change the
 *                                //   keys across a reload
 * db.fireAuth(event, session) makes Supabase announce an auth event itself (e.g. 'SIGNED_OUT' when a
 * login runs out).
 *     oldConvoShape: true }      // my_conversations as the live database had it before the
 *                                //   alliance update (no is_alliance / alliance_tag / … fields);
 *                                //   implies noAnnounceShape (that database is older still)
 * Then drive "the other people" from the test with window.__fakeChat.as('bob').rpc(...). */
(() => {
  const seed = window.__FAKE_CHAT_SEED__ || {};
  const DOMAIN = '@frostline.invalid';
  // strictly increasing timestamps (the real database's are microseconds apart; two
  // fake writes in the same millisecond must still be ordered)
  let lastT = 0;
  const iso = () => { let t = Date.now(); if (t <= lastT) t = lastT + 1; lastT = t; return new Date(t).toISOString(); };
  const uuid = () => (crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random()}`);
  const fail = (message, code = 'P0001') => Object.assign(new Error(message), { code, details: null, hint: null });

  const db = {
    users: new Map(), profiles: new Map(), invites: new Map(),
    friendships: [], blocks: [], convos: new Map(), members: [], messages: [], reports: [], events: [],
    nextId: 1, nextSeq: 1, live: seed.live !== false, channels: new Set(), clients: new Set(), calls: [],
    revoked: new Set(), failNext: new Map(), delay: {},   // delay: { rpc_name: ms } — a slow reply (answered as of when it was asked)
    out: {}, outPeak: {},                                  // slow replies on their way, now and at most, per rpc name
    hang: new Set(seed.hang || []),                        // rpc names whose replies never come
    cap: seed.cap || 200,                                  // people per group (chat_group_cap)
    loseReply: new Set(),                                  // rpc names that run, but whose reply is lost once (bad signal)
    reactions: [],                                         // { message_id, user_id, emoji, created_at }
    log: [],                                               // the group log: { id, conversation_id, actor, action, target, detail, created_at }
    announceHits: {}, writerHits: {},                      // rate limits: user → times (ms) of announces / "who can write" changes
    chatEvents: [], nextEventId: 1, eventHits: {},         // Wave 4 step 1: the group's events (db.events is something else: live notices)
    pushDevices: [], nextDeviceId: 1, reminders: [], pushQueue: [], nextQueueId: 1, // Wave 4 step 2: phones, picks, the send queue
    pushHits: { sub: {}, reminder: {}, test: {} }, vapidVersion: 1, kicks: 0,
    polls: [], pollHits: { poll: {}, vote: {} },          // Wave 4 step 4: polls (each with its options and votes)
  };
  window.__fakeChat = db;
  // the database before the announcements update (and the one before alliances, older still)
  const noAnnounce = !!(seed.noAnnounceShape || seed.oldConvoShape);
  const ANNOUNCE_FNS = new Set(['announce_message', 'get_announcements', 'announcement_seen', 'set_who_can_write']);
  const EVENT_FNS = new Set(['group_events', 'my_events', 'save_event', 'delete_event']);
  const noReminders = !!(seed.noReminders || seed.noEvents);
  const REMINDER_FNS = new Set(['push_subscribe', 'push_unsubscribe', 'my_push_devices', 'set_event_reminder', 'push_test']);
  const noPolls = !!seed.noPolls;
  const POLL_FNS = new Set(['create_poll', 'vote_poll', 'poll_results', 'close_poll', 'use_poll_time']);
  /** Reminders and waiting pushes whose event is gone go too (the foreign keys cascade). */
  const dropOrphanReminders = () => {
    const live = new Set(db.chatEvents.map((e) => e.id));
    db.reminders = db.reminders.filter((r) => live.has(r.event_id));
    db.pushQueue = db.pushQueue.filter((q) => q.event_id === null || live.has(q.event_id));
  };
  /** rate_limit() in the database: at most `max` in the last `ms` (a refused try is not counted). */
  const hit = (store, uid, max, ms) => {
    const now = Date.now();
    const recent = (store[uid] || []).filter((t) => t > now - ms);
    store[uid] = recent;
    if (recent.length >= max) return false;
    recent.push(now);
    return true;
  };

  /* ---------- helpers mirroring the SQL helpers ---------- */
  const profileByName = (u) => [...db.profiles.values()].find((p) => p.username === u) || null;
  const pair = (a, b) => (a < b ? [a, b] : [b, a]);
  const friendship = (a, b) => { const [x, y] = pair(a, b); return db.friendships.find((f) => f.a === x && f.b === y) || null; };
  const areFriends = (a, b) => friendship(a, b)?.status === 'accepted';
  const blockedBetween = (a, b) => db.blocks.some((k) => (k.blocker === a && k.blocked === b) || (k.blocker === b && k.blocked === a));
  const iBlockedThem = (me, u) => db.blocks.some((k) => k.blocker === me && k.blocked === u);
  /** Deleting a message refreshes the replies that quote it (new change numbers). */
  const touchReplies = (id) => { for (const r of db.messages) if (r.reply_to === id && !r.deleted_at) touch(r, false); };
  const isMember = (cid, uid) => db.members.some((m) => m.conversation_id === cid && m.user_id === uid);
  const membersOf = (cid) => db.members.filter((m) => m.conversation_id === cid);
  const isAdmin = (uid) => !!db.profiles.get(uid)?.is_admin;
  const canSee = (me, id) => id === me || isAdmin(me) || !!friendship(me, id)
    || db.members.some((a) => a.user_id === me && isMember(a.conversation_id, id));
  const requireAccount = (uid) => { if (!uid || !db.profiles.has(uid)) throw fail('Sign in first', '28000'); return uid; };
  const requireMember = (uid) => {
    requireAccount(uid);
    if (db.profiles.get(uid).pending) throw fail('Waiting for an R5/R4 to let you in', '42501');
    return uid;
  };
  const requireAdmin = (uid) => { requireMember(uid); if (!isAdmin(uid)) throw fail('Admins only', '42501'); return uid; };
  const rankIn = (cid, uid) => { const r = db.members.find((m) => m.conversation_id === cid && m.user_id === uid)?.role; return r === 'owner' ? 5 : r === 'leader' ? 4 : r ? 1 : 0; };
  const requireRank = (cid, uid, min) => {
    requireMember(uid);
    if (!db.convos.get(cid)?.is_group || rankIn(cid, uid) < min) {
      throw fail(min >= 5 ? 'Only the group\'s owner can do that' : 'Only the group\'s owner or leaders can do that', '42501');
    }
    return uid;
  };
  db.joinRequests = [];
  const joinReq = (cid, uid, create = false) => {
    let r = db.joinRequests.find((x) => x.conversation_id === cid && x.user_id === uid);
    if (!r && create) { r = { conversation_id: cid, user_id: uid, code: null, status: 'pending', created_at: iso(), decided_at: null, decided_by: null, removed_at: null, removed_by: null }; db.joinRequests.push(r); }
    return r || null;
  };
  const notifyLeaders = (cid) => { for (const m of membersOf(cid)) if (m.role === 'owner' || m.role === 'leader') notify(m.user_id, 'conversations'); };
  const newCode = () => { const abc = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; let c; do { c = Array.from({ length: 8 }, () => abc[Math.floor(Math.random() * abc.length)]).join(''); } while (db.invites.has(c)); return c; };
  /** The one validity check for codes (chat_check_code): the row, or a plain refusal. */
  const checkCode = (raw) => {
    const v = db.invites.get(String(raw || '').toUpperCase().replace(/[\s-]/g, ''));
    const bad = () => fail('That invite code is not valid', '42501');
    if (!v || v.use_count >= v.max_uses || v.revoked_at || (v.expires_at && Date.parse(v.expires_at) < Date.now())) throw bad();
    if (v.kind === 'join') {
      const g = db.convos.get(v.group_id);
      if (!g?.is_alliance) throw bad();
      if (!v.requires_approval && rankIn(v.group_id, v.created_by) < 5) throw bad();
      if (v.requires_approval && db.joinRequests.filter((r) => r.code === v.code && r.status === 'pending').length >= 20) throw fail('The R5/R4 have many people waiting already — try again later', '54000');
    }
    return v;
  };
  const admit = (g, uid, actor) => {
    if (!isMember(g, uid)) {
      if (membersOf(g).length >= db.cap) throw fail(`The alliance is full (${db.cap} people)`, '54000');
      db.profiles.get(uid).pending = false;
      const t = iso();
      db.members.push({ conversation_id: g, user_id: uid, role: 'member', joined_at: t, last_read_at: t });
      db.convos.get(g).people_changed_at = iso();
      notify(uid, 'conversations');
    }
    // (also when already in: the request is done; an earlier "removed" mark clears)
    Object.assign(joinReq(g, uid, true), { status: 'approved', decided_at: iso(), decided_by: actor, removed_at: null, removed_by: null });
  };
  const startAlliance = (v, uid) => {
    if (db.profiles.get(uid).pending) {          // a waiting account stops waiting elsewhere
      db.joinRequests = db.joinRequests.filter((r) => !(r.user_id === uid && r.status === 'pending'));
      db.profiles.get(uid).pending = false;
    }
    // the tag taken meanwhile: start without one (the R5 sets it)
    const taken = v.alliance_tag && [...db.convos.values()].some((x) => x.is_alliance && String(x.alliance_tag || '').toUpperCase() === v.alliance_tag.toUpperCase() && (x.alliance_state || 0) === (v.alliance_state || 0));
    const c = { id: uuid(), is_group: true, is_alliance: true, name: v.alliance_name, alliance_tag: taken ? null : (v.alliance_tag || null), alliance_state: v.alliance_state || null, dm_key: null, created_by: uid, created_at: iso(), last_message_at: null, leaders_only: false };
    db.convos.set(c.id, c);
    const t = iso();
    db.members.push({ conversation_id: c.id, user_id: uid, role: 'owner', joined_at: t, last_read_at: t });
    logAction(c.id, uid, 'start', uid, v.alliance_name);
    notify(uid, 'conversations');
    return c.id;
  };
  db.makeAlliance = (ownerName, { name = 'Wolves', tag = 'iCe', state = 1234 } = {}) => startAlliance({ alliance_name: name, alliance_tag: tag, alliance_state: state }, profileByName(ownerName).id);
  const logAction = (cid, actor, action, target, detail = null) => {
    db.log.push({ id: db.log.length + 1, conversation_id: cid, actor, action, target, detail: detail === null ? null : String(detail).slice(0, 2000), created_at: iso() });
  };
  const dmPartner = (key, me) => { const [x, y] = key.split(':'); return x === me ? y : x; };

  function emit(table, type, row) { for (const ch of db.channels) ch._deliver(table, type, row); }
  /** A message was added or changed: give it a fresh change number and signal its chat
   *  (only the small signal goes out live, never the message itself). */
  function touch(m, listChanged = true) {
    m.seq = db.nextSeq++;
    db.msgSeq = db.msgSeq || {};
    if (listChanged) db.msgSeq[m.conversation_id] = m.seq;
    emit('chat_signals', 'UPDATE', { conversation_id: m.conversation_id, seq: m.seq, msg_seq: db.msgSeq[m.conversation_id] || 0, changed_at: iso() });
  }
  const REACTIONS = ['👍', '❤️', '😂', '😮', '🔥', '🙏'];
  /** A message the way get_messages shows it (chat_decorate in the database): exactly its
   *  columns, in its order — no conversation_id; and on the database before the
   *  announcements update, no announced_at / announced_by at all. */
  function decorate(m, me) {
    const p = db.profiles.get(m.sender_id);
    const r = m.reply_to ? db.messages.find((x) => x.id === m.reply_to) : null;
    const rp = r ? db.profiles.get(r.sender_id) : null;
    const groups = new Map();
    const iBlocked = (u) => db.blocks.some((k) => k.blocker === me && k.blocked === u);
    for (const q of db.reactions.filter((x) => x.message_id === m.id && !iBlocked(x.user_id)).sort((a, b) => a.created_at.localeCompare(b.created_at))) {
      if (!groups.has(q.emoji)) groups.set(q.emoji, { e: q.emoji, n: 0, me: false });
      const g = groups.get(q.emoji);
      g.n += 1;
      if (q.user_id === me) g.me = true;
    }
    const row = {
      id: m.id, seq: m.seq, sender_id: m.sender_id,
      sender_username: p ? p.username : null, sender_display_name: p ? p.display_name : null,
      body: m.body, art_id: m.art_id, art_title: m.art_title, art_text: m.art_text,
      created_at: m.created_at, deleted_at: m.deleted_at || null,
      reply_to: m.reply_to || null,
      reply_sender_id: r ? r.sender_id : null,
      reply_sender_name: rp ? (rp.display_name || rp.username) : null,
      reply_preview: !r || r.deleted_at ? null : r.body !== null ? r.body.slice(0, 140) : `🎨 ${r.art_title || 'Art'}`,
      reply_deleted: !!m.reply_to && (!r || !!r.deleted_at),
      mentions: m.mentions || null,
      pinned_at: m.pinned_at || null,
      pinned_by: m.pinned_by || null,
      reactions: [...groups.values()],
      client_id: m.sender_id === me ? (m.client_id || null) : null,
    };
    if (!noAnnounce) Object.assign(row, { announced_at: m.announced_at || null, announced_by: m.announced_by || null });
    if (!noPolls) Object.assign(row, { card_kind: m.card_kind || null, card_id: m.card_id || null });
    return row;
  }
  const canWrite = (cid, me) => {
    const c = db.convos.get(cid);
    if (!c || !isMember(cid, me)) throw fail('You are not in this chat', '42501');
    if (!c.is_group) {
      const other = dmPartner(c.dm_key, me);
      if (!db.profiles.has(other) || blockedBetween(me, other) || !areFriends(me, other)) throw fail('You can\'t message this member', '42501');
    }
    return c;
  };
  function notify(uid, kind) {
    const ev = { id: db.events.length + 1, user_id: uid, kind, created_at: iso() };
    db.events.push(ev);
    emit('events', 'INSERT', ev);
  }

  function removeMembership(cid, uid) {
    const before = db.members.length;
    const row = db.members.find((m) => m.conversation_id === cid && m.user_id === uid);
    db.members = db.members.filter((m) => !(m.conversation_id === cid && m.user_id === uid));
    if (db.members.length === before) return false;
    // reminders are for members only: that person's picks and waiting pushes for this group go
    const groupEvents = new Set(db.chatEvents.filter((e) => e.conversation_id === cid).map((e) => e.id));
    db.reminders = db.reminders.filter((r) => !(r.user_id === uid && groupEvents.has(r.event_id)));
    db.pushQueue = db.pushQueue.filter((q) => !(q.user_id === uid && groupEvents.has(q.event_id) && ['queued', 'sending'].includes(q.status)));
    // polls are for members only too: that person's votes in this group go, and every open card is
    // marked for a renumber ("X of Y voted" changed) — sent by the tick (db.pollTick)
    for (const pl of db.polls) {
      if (pl.conversation_id !== cid) continue;
      pl.votes = pl.votes.filter((v) => v.user_id !== uid);
      if (!pollClosed(pl)) pl.signal_due = true;
    }
    const left = membersOf(cid);
    if (!left.length) {
      db.convos.delete(cid);
      db.polls = db.polls.filter((pl) => pl.conversation_id !== cid);
      db.messages = db.messages.filter((m) => m.conversation_id !== cid);
      db.chatEvents = db.chatEvents.filter((e) => e.conversation_id !== cid);
      dropOrphanReminders();
    } else if (row.role === 'owner' && !left.some((m) => m.role === 'owner')) {
      left.sort((a, b) => a.joined_at.localeCompare(b.joined_at) || a.user_id.localeCompare(b.user_id))[0].role = 'owner';
    }
    return true;
  }

  function addUser({ id = uuid(), username, password = 'password123', display_name = null, is_admin = null, pending = false }) {
    const first = db.profiles.size === 0;
    db.users.set(id, { id, email: username + DOMAIN, password });
    db.profiles.set(id, { id, username, display_name, is_admin: is_admin === null ? first : !!is_admin, pending: !!pending, created_at: iso() });
    return id;
  }

  /* ---------- the database functions ---------- */
  const RPC = {
    my_profile(me) {
      const p = db.profiles.get(me);
      return p ? [{ id: p.id, username: p.username, display_name: p.display_name, is_admin: p.is_admin, pending: !!p.pending }] : [];
    },
    set_display_name(me, { p_name }) {
      requireAccount(me);
      const v = String(p_name ?? '').trim().slice(0, 40) || null;
      if (v && !isAdmin(me) && /(admin|frostline|moderator|official|support)/i.test(v)) throw fail('That name isn\'t allowed — pick another', '22023');
      db.profiles.get(me).display_name = v;
    },
    my_friends(me) {
      return db.friendships.filter((f) => f.a === me || f.b === me).map((f) => {
        const o = db.profiles.get(f.a === me ? f.b : f.a);
        return { user_id: o.id, username: o.username, display_name: o.display_name, status: f.status, incoming: f.requested_by !== me, since: f.responded_at || f.created_at };
      });
    },
    my_blocked(me) {
      return db.blocks.filter((b) => b.blocker === me).map((b) => { const p = db.profiles.get(b.blocked); return { user_id: p.id, username: p.username, display_name: p.display_name }; });
    },
    send_friend_request(me, { p_username }) {
      requireMember(me);
      db.friendRequests = (db.friendRequests || 0) + 1;
      if (db.friendRequests > 30) throw fail('Too many tries — please wait a while and try again', '54000');
      const them = profileByName(String(p_username ?? '').trim().toLowerCase());
      if (!them) return 'not_found';
      if (them.id === me) return 'self';
      if (blockedBetween(me, them.id)) return 'blocked';
      const f = friendship(me, them.id);
      if (f) {
        if (f.status === 'accepted') return 'already_friends';
        if (f.requested_by === them.id) { f.status = 'accepted'; f.responded_at = iso(); notify(them.id, 'friends'); return 'accepted'; }
        return 'already_requested';
      }
      const [a, b] = pair(me, them.id);
      db.friendships.push({ a, b, requested_by: me, status: 'pending', created_at: iso(), responded_at: null });
      notify(them.id, 'friends');
      return 'requested';
    },
    respond_friend_request(me, { p_user, p_accept }) {
      requireMember(me);
      const f = friendship(me, p_user);
      if (!f || f.status !== 'pending' || f.requested_by !== p_user) { if (p_accept) throw fail('No request to accept', 'P0002'); return; }
      if (p_accept) { f.status = 'accepted'; f.responded_at = iso(); } else db.friendships.splice(db.friendships.indexOf(f), 1);
      notify(p_user, 'friends');
    },
    remove_friend(me, { p_user }) {
      requireMember(me);
      const f = friendship(me, p_user);
      if (f) { db.friendships.splice(db.friendships.indexOf(f), 1); notify(p_user, 'friends'); }
    },
    block_user(me, { p_user }) {
      requireMember(me);
      if (p_user === me) throw fail('That is you', '22023');
      if (!db.profiles.has(p_user)) throw fail('No such member', 'P0002');
      if (!db.blocks.some((b) => b.blocker === me && b.blocked === p_user)) db.blocks.push({ blocker: me, blocked: p_user });
      const f = friendship(me, p_user);
      if (f) { db.friendships.splice(db.friendships.indexOf(f), 1); notify(p_user, 'friends'); }
    },
    unblock_user(me, { p_user }) { requireMember(me); db.blocks = db.blocks.filter((b) => !(b.blocker === me && b.blocked === p_user)); },
    start_dm(me, { p_user }) {
      requireMember(me);
      if (!p_user || p_user === me) throw fail('Pick a friend', '22023');
      if (!areFriends(me, p_user)) throw fail('You can only message friends', '42501');
      if (blockedBetween(me, p_user)) throw fail('You can\'t message this member', '42501');
      const key = pair(me, p_user).join(':');
      let c = [...db.convos.values()].find((x) => x.dm_key === key);
      if (!c) {
        c = { id: uuid(), is_group: false, name: null, dm_key: key, created_by: me, created_at: iso(), last_message_at: null, leaders_only: false };
        db.convos.set(c.id, c);
        const t = iso();
        db.members.push({ conversation_id: c.id, user_id: p_user, role: 'member', joined_at: t, last_read_at: t });
        notify(p_user, 'conversations');
      }
      if (!isMember(c.id, me)) { const t = iso(); db.members.push({ conversation_id: c.id, user_id: me, role: 'member', joined_at: t, last_read_at: t }); }
      return c.id;
    },
    create_group(me, { p_name, p_members }) {
      requireMember(me);
      const name = String(p_name ?? '').trim();
      if (!name || name.length > 40) throw fail('Give the group a name (up to 40 characters)', '22023');
      const people = [...new Set((p_members || []).filter((x) => x && x !== me))];
      if (!people.length) throw fail('Add at least one friend', '22023');
      if (people.length + 1 > 200) throw fail('A group can have up to 200 people', '22023');
      for (const u of people) if (!areFriends(me, u) || blockedBetween(me, u)) throw fail('You can only add your friends', '42501');
      const c = { id: uuid(), is_group: true, name, dm_key: null, created_by: me, created_at: iso(), last_message_at: null, leaders_only: false };
      db.convos.set(c.id, c);
      let t = iso();
      db.members.push({ conversation_id: c.id, user_id: me, role: 'owner', joined_at: t, last_read_at: t });
      for (const u of people) { t = iso(); db.members.push({ conversation_id: c.id, user_id: u, role: 'member', joined_at: t, last_read_at: t }); notify(u, 'conversations'); }
      return c.id;
    },
    add_group_members(me, { p_conversation, p_members }) {
      requireRank(p_conversation, me, 4);
      for (const u of p_members || []) {
        if (!u || u === me || isMember(p_conversation, u)) continue;
        if (!areFriends(me, u) || blockedBetween(me, u)) throw fail('You can only add your friends', '42501');
        const t = iso();
        db.members.push({ conversation_id: p_conversation, user_id: u, role: 'member', joined_at: t, last_read_at: t });
        logAction(p_conversation, me, 'add', u);
        notify(u, 'conversations');
      }
    },
    remove_group_member(me, { p_conversation, p_user }) {
      requireRank(p_conversation, me, 4);
      if (p_user === me) throw fail('Use Leave instead', '22023');
      const row = db.members.find((m) => m.conversation_id === p_conversation && m.user_id === p_user);
      if (!row) return;
      if (row.role !== 'member') throw fail('Take away their leader rank first', '42501');
      if (removeMembership(p_conversation, p_user)) {
        if (db.convos.get(p_conversation)?.is_alliance) {
          const r = joinReq(p_conversation, p_user, true);
          Object.assign(r, { status: 'removed', removed_at: iso(), removed_by: me });
        }
        logAction(p_conversation, me, 'remove', p_user);
        notify(p_user, 'conversations');
      }
    },
    set_group_role(me, { p_conversation, p_user, p_role }) {
      requireMember(me);
      if (!['owner', 'leader', 'member'].includes(p_role)) throw fail('Pick owner, leader or member', '22023');
      if (p_user === me) throw fail('You can\'t change your own rank', '22023');
      if (rankIn(p_conversation, me) !== 5 || !db.convos.get(p_conversation)?.is_group) throw fail('Only the group\'s owner can do that', '42501');
      const row = db.members.find((m) => m.conversation_id === p_conversation && m.user_id === p_user);
      if (!row) throw fail('They are not in this group', 'P0002');
      if (row.role === p_role) return;
      if (p_role === 'owner') {
        db.members.find((m) => m.conversation_id === p_conversation && m.user_id === me).role = 'leader';
        row.role = 'owner';
        logAction(p_conversation, me, 'handover', p_user);
      } else {
        row.role = p_role;
        logAction(p_conversation, me, p_role === 'leader' ? 'promote' : 'demote', p_user);
      }
      notify(p_user, 'conversations');
    },
    request_join(me, { p_code }) {
      requireAccount(me);
      const v = checkCode(p_code);
      if (v.kind === 'invite') throw fail('That code is for making a new account — you already have one', '22023');
      if (v.kind === 'alliance') {
        v.use_count += 1;
        return [{ status: 'owner', conversation_id: startAlliance(v, me) }];
      }
      const g = v.group_id;
      if (isMember(g, me)) return [{ status: 'member', conversation_id: g }];
      const r0 = joinReq(g, me);
      if (r0?.status === 'pending' && v.requires_approval) return [{ status: 'waiting', conversation_id: g }];
      if (r0?.status === 'declined' && Date.parse(r0.decided_at) > Date.now() - 14 * 86400000) throw fail('An R5/R4 of this alliance said no — ask them in the game', '42501');
      if (r0?.removed_at && !v.requires_approval) throw fail('Ask an R5/R4 to let you back in', '42501');
      if (db.profiles.get(me).pending && db.joinRequests.some((r) => r.user_id === me && r.status === 'pending' && r.conversation_id !== g)) throw fail('You are already waiting for another alliance — cancel that first', '22023');
      v.uses = v.uses || new Set();
      if (!v.uses.has(me)) { v.uses.add(me); v.use_count += 1; }
      if (v.requires_approval) {
        Object.assign(joinReq(g, me, true), { status: 'pending', code: v.code, created_at: iso(), decided_at: null, decided_by: null });
        notifyLeaders(g);
        return [{ status: 'waiting', conversation_id: g }];
      }
      admit(g, me, null);
      return [{ status: 'member', conversation_id: g }];
    },
    cancel_join_request(me, { p_conversation }) {
      requireAccount(me);
      db.joinRequests = db.joinRequests.filter((r) => !(r.conversation_id === p_conversation && r.user_id === me && r.status === 'pending'));
    },
    my_join_requests(me) {
      requireAccount(me);
      return db.joinRequests.filter((r) => r.user_id === me && (r.status === 'pending' || (r.status === 'declined' && Date.parse(r.decided_at) > Date.now() - 14 * 86400000)))
        .map((r) => { const c = db.convos.get(r.conversation_id); return { conversation_id: r.conversation_id, name: c?.name, tag: c?.alliance_tag || null, state: c?.alliance_state || null, status: r.status, created_at: r.created_at, decided_at: r.decided_at }; });
    },
    group_join_requests(me, { p_conversation }) {
      requireRank(p_conversation, me, 4);
      const nm = (id) => { const p = db.profiles.get(id); return p ? (p.display_name || p.username) : null; };
      return db.joinRequests.filter((r) => r.conversation_id === p_conversation && (r.status === 'pending' || (r.status === 'declined' && Date.parse(r.decided_at) > Date.now() - 14 * 86400000)))
        .sort((a, b) => (b.status === 'pending') - (a.status === 'pending') || a.created_at.localeCompare(b.created_at))
        .map((r) => {
          const p = db.profiles.get(r.user_id);
          const name = String(p.display_name || p.username).toLowerCase();
          return { user_id: r.user_id, username: p.username, display_name: p.display_name, status: r.status, created_at: r.created_at, decided_at: r.decided_at,
            decided_by_name: nm(r.decided_by), removed_at: r.removed_at || null, removed_by_name: nm(r.removed_by),
            same_name: membersOf(p_conversation).some((m) => m.user_id !== r.user_id && String(db.profiles.get(m.user_id)?.display_name || db.profiles.get(m.user_id)?.username).toLowerCase() === name) };
        });
    },
    decide_join_requests(me, { p_conversation, p_users = null, p_accept }) {
      requireRank(p_conversation, me, 4);
      let n = 0;
      // p_users: the people picked (the app sends the list it showed); null = everyone WAITING —
      // the declined only when picked by name. Full: the ones who fit, the rest keep waiting.
      for (const r of db.joinRequests.filter((x) => x.conversation_id === p_conversation && (!p_users || p_users.includes(x.user_id)) && (x.status === 'pending' || (p_accept && p_users && x.status === 'declined')))) {
        if (p_accept) {
          try { admit(p_conversation, r.user_id, me); } catch (e) { if (e.code === '54000' && n > 0) break; throw e; }
          logAction(p_conversation, me, 'approve', r.user_id);
        }
        else { Object.assign(r, { status: 'declined', decided_at: iso(), decided_by: me }); logAction(p_conversation, me, 'decline', r.user_id); notify(r.user_id, 'conversations'); }
        n += 1;
      }
      return n;
    },
    get_join_link(me, { p_conversation }) {
      requireRank(p_conversation, me, 4);
      const i = [...db.invites.values()].filter((x) => x.group_id === p_conversation && x.kind === 'join' && !x.revoked_at && (!x.expires_at || Date.parse(x.expires_at) > Date.now()) && x.use_count < x.max_uses
        && (x.requires_approval || rankIn(p_conversation, x.created_by) >= 5)).pop();
      if (!i) return [];
      const p = db.profiles.get(i.created_by);
      return [{ code: i.code, people: i.max_uses, used: i.use_count, expires_at: i.expires_at, approval: i.requires_approval, made_by_name: p ? (p.display_name || p.username) : null, created_at: i.created_at,
        waiting: db.joinRequests.filter((r) => r.code === i.code && r.status === 'pending').length }];
    },
    make_join_link(me, { p_conversation, p_people, p_days, p_approval }) {
      requireRank(p_conversation, me, 4);
      if (!db.convos.get(p_conversation)?.is_alliance) throw fail('Only alliances have join links — ask a Frostline admin', '42501');
      if (p_approval) {
        if (!(p_people >= 1 && p_people <= 200)) throw fail('A link is for 1 to 200 people', '22023');
        if (!(p_days >= 0 && p_days <= 30)) throw fail('A link works for up to 30 days, or until you stop it', '22023');
      } else {
        if (rankIn(p_conversation, me) < 5) throw fail('Only the R5 can make a link without approval', '42501');
        if (!(p_people >= 1 && p_people <= 20) || !(p_days >= 1 && p_days <= 2)) throw fail('A link without approval is for at most 20 people and 2 days', '22023');
      }
      for (const x of db.invites.values()) if (x.group_id === p_conversation && x.kind === 'join' && !x.revoked_at) x.revoked_at = iso();
      const code = newCode();
      db.addInvite(code, { kind: 'join', group_id: p_conversation, created_by: me, max_uses: p_people, requires_approval: !!p_approval,
        expires_at: p_days ? new Date(Date.now() + p_days * 86400000).toISOString() : null });
      logAction(p_conversation, me, 'link', null);
      return code;
    },
    stop_join_link(me, { p_conversation }) {
      requireRank(p_conversation, me, 4);
      for (const x of db.invites.values()) if (x.group_id === p_conversation && x.kind === 'join' && !x.revoked_at) x.revoked_at = iso();
      logAction(p_conversation, me, 'link_stop', null);
    },
    set_alliance_tag(me, { p_conversation, p_tag, p_state }) {
      requireRank(p_conversation, me, 5);
      const c = db.convos.get(p_conversation);
      if (!c.is_alliance) throw fail('Only alliances have a tag', '22023');
      if (p_tag && !/^[A-Za-z0-9]{3}$/.test(p_tag)) throw fail('A tag is 3 letters or numbers; a state is a number', '22023');
      Object.assign(c, { alliance_tag: p_tag || null, alliance_state: p_state || null });
    },
    admin_create_alliance(me, { p_name, p_tag = null, p_state = null }) {
      requireAdmin(me);
      if (!String(p_name || '').trim()) throw fail('Give the alliance a name', '22023');
      if (p_tag && !/^[A-Za-z0-9]{3}$/.test(p_tag)) throw fail('A tag is 3 letters or numbers', '22023');
      const code = newCode();
      db.addInvite(code, { kind: 'alliance', created_by: me, max_uses: 1, expires_at: new Date(Date.now() + 30 * 86400000).toISOString(),
        alliance_name: String(p_name).trim(), alliance_tag: p_tag || null, alliance_state: p_state || null, note: `New alliance: ${p_name}` });
      return code;
    },
    admin_list_alliances(me) {
      requireAdmin(me);
      const out = [...db.convos.values()].filter((c) => c.is_alliance).map((c) => {
        const om = membersOf(c.id).find((m) => m.role === 'owner');
        const o = om ? db.profiles.get(om.user_id) : null;
        return { id: c.id, name: c.name, tag: c.alliance_tag || null, state: c.alliance_state || null, owner_id: o?.id || null, owner_username: o?.username || null, owner_name: o?.display_name || null,
          members: membersOf(c.id).length, link_live: [...db.invites.values()].some((i) => i.group_id === c.id && i.kind === 'join' && !i.revoked_at && (i.requires_approval || rankIn(c.id, i.created_by) >= 5)),
          waiting: db.joinRequests.filter((r) => r.conversation_id === c.id && r.status === 'pending').length, owner_changed_auto_at: c.owner_changed_auto_at || null, created_at: c.created_at, start_code: null, start_expires_at: null };
      });
      for (const i of db.invites.values()) {
        if (i.kind === 'alliance' && i.use_count < i.max_uses && !i.revoked_at) out.push({ id: null, name: i.alliance_name, tag: i.alliance_tag, state: i.alliance_state, owner_id: null, owner_username: null, owner_name: null, members: 0, link_live: false, waiting: 0, owner_changed_auto_at: null, created_at: i.created_at, start_code: i.code, start_expires_at: i.expires_at });
      }
      return out;
    },
    admin_set_owner(me, { p_conversation, p_user }) {
      requireAdmin(me);
      if (!db.convos.get(p_conversation)?.is_group) throw fail('That is not a group', '22023');
      if (!isMember(p_conversation, p_user)) throw fail('They are not in this group', 'P0002');
      for (const m of membersOf(p_conversation)) if (m.role === 'owner') m.role = 'leader';
      db.members.find((m) => m.conversation_id === p_conversation && m.user_id === p_user).role = 'owner';
      db.convos.get(p_conversation).owner_changed_auto_at = null;
      logAction(p_conversation, me, 'handover', p_user, 'by a Frostline admin');
      notify(p_user, 'conversations');
    },
    admin_remove_from_group(me, { p_conversation, p_user }) {
      requireAdmin(me);
      if (!db.convos.get(p_conversation)?.is_group) throw fail('That is not a group', '22023');
      if (removeMembership(p_conversation, p_user)) { logAction(p_conversation, me, 'remove', p_user, 'by a Frostline admin'); notify(p_user, 'conversations'); }
    },
    admin_stop_alliance(me, { p_conversation }) {
      requireAdmin(me);
      const c = db.convos.get(p_conversation);
      if (!c?.is_alliance) throw fail('That is not an alliance', '22023');
      c.is_alliance = false;
      for (const x of db.invites.values()) if (x.group_id === p_conversation && x.kind === 'join' && !x.revoked_at) x.revoked_at = iso();
      for (const r of db.joinRequests) if (r.conversation_id === p_conversation && r.status === 'pending') Object.assign(r, { status: 'declined', decided_at: iso(), decided_by: me });
    },
    group_log_list(me, { p_conversation }) {
      requireMember(me);
      if (rankIn(p_conversation, me) < 4 && !isAdmin(me)) throw fail('Only the group\'s owner or leaders can do that', '42501');
      const prof = (id) => (id ? db.profiles.get(id) : null);
      return db.log.filter((x) => x.conversation_id === p_conversation).slice().reverse().slice(0, 100).map((x) => ({
        id: x.id, created_at: x.created_at, action: x.action, actor: x.actor, actor_username: prof(x.actor)?.username ?? null, actor_name: prof(x.actor)?.display_name ?? null,
        target: x.target, target_username: prof(x.target)?.username ?? null, target_name: prof(x.target)?.display_name ?? null, detail: x.detail,
      }));
    },
    rename_group(me, { p_conversation, p_name }) {
      const owner = db.members.find((m) => m.conversation_id === p_conversation && m.user_id === me && m.role === 'owner');
      if (!owner || !db.convos.get(p_conversation)?.is_group) throw fail('Only the group\'s owner can do that', '42501');
      const name = String(p_name ?? '').trim();
      if (!name || name.length > 40) throw fail('Give the group a name (up to 40 characters)', '22023');
      db.convos.get(p_conversation).name = name;
      for (const m of membersOf(p_conversation)) if (m.user_id !== me) notify(m.user_id, 'conversations');
    },
    leave_conversation(me, { p_conversation }) {
      requireMember(me);
      const c = db.convos.get(p_conversation);
      if (c?.is_alliance && rankIn(p_conversation, me) === 5 && membersOf(p_conversation).length > 1) throw fail('Hand the alliance over first — tap someone in the member list', '22023');
      if (removeMembership(p_conversation, me) && c?.is_group) for (const m of membersOf(p_conversation)) notify(m.user_id, 'conversations');
    },
    conversation_people(me, { p_conversation }) {
      if (!isMember(p_conversation, me)) throw fail('You are not in this chat', '42501');
      return membersOf(p_conversation).map((m) => { const p = db.profiles.get(m.user_id); return { user_id: p.id, username: p.username, display_name: p.display_name, role: m.role, joined_at: m.joined_at }; })
        .sort((a, b) => (b.role === 'owner') - (a.role === 'owner') || a.joined_at.localeCompare(b.joined_at));
    },
    my_conversations(me) {
      return db.members.filter((m) => m.user_id === me).map((mine) => {
        const c = db.convos.get(mine.conversation_id);
        const other = c.is_group ? null : db.profiles.get(dmPartner(c.dm_key, me)) || null;
        const msgs = db.messages.filter((x) => x.conversation_id === c.id);
        const last = msgs[msgs.length - 1];
        const unread = msgs.filter((x) => x.created_at > mine.last_read_at && x.sender_id !== me && !x.deleted_at && !iBlockedThem(me, x.sender_id));
        // new announcements: announced after your read position, not sent or announced by
        // you, not from someone you blocked (always none in one-to-one chats)
        const news = c.is_group ? msgs.filter((x) => x.announced_at && x.announced_at > mine.last_read_at && !x.deleted_at
          && x.sender_id !== me && x.announced_by !== me && !iBlockedThem(me, x.sender_id)) : [];
        // for you, in groups: mentions of you and replies to you, plus new announcements — each message once
        const forMe = c.is_group
          ? new Set([...unread.filter((x) => (x.mentions || []).includes(me) || db.messages.some((r) => r.id === x.reply_to && r.sender_id === me && !r.deleted_at)).map((x) => x.id),
            ...news.map((x) => x.id)]).size
          : unread.length;
        const announced = msgs.filter((x) => x.announced_at && !x.deleted_at).map((x) => x.announced_at).sort();
        return {
          id: c.id, is_group: c.is_group, name: c.name,
          other_user: other ? other.id : null, other_username: other ? other.username : null, other_display_name: other ? other.display_name : null,
          member_count: membersOf(c.id).length, last_message_at: c.last_message_at,
          last_preview: last ? (last.deleted_at ? 'Message deleted' : last.body === null ? `Shared art: ${last.art_title || 'untitled'}` : last.body.slice(0, 120)) : null,
          last_sender: last ? last.sender_id : null,
          unread: unread.length,
          my_role: mine.role, created_at: c.created_at,
          for_me: forMe,
          my_last_read_at: mine.last_read_at,
          pin_count: msgs.filter((x) => x.pinned_at && !x.deleted_at).length,
          is_alliance: !!c.is_alliance, alliance_tag: c.alliance_tag || null, alliance_state: c.alliance_state || null,
          people_changed_at: c.people_changed_at || c.created_at,
          pending_requests: ['owner', 'leader'].includes(mine.role) ? db.joinRequests.filter((r) => r.conversation_id === c.id && r.status === 'pending').length : 0,
          leaders_only: !!c.leaders_only,
          new_announcements: news.length,
          last_announced_at: announced.length ? announced[announced.length - 1] : null,
        };
      }).map((row) => {
        if (!noAnnounce) return row;
        const { leaders_only, new_announcements, last_announced_at, ...before } = row;   // eslint-disable-line no-unused-vars
        if (!seed.oldConvoShape) return before;
        const { is_alliance, alliance_tag, alliance_state, people_changed_at, pending_requests, ...old } = before;   // eslint-disable-line no-unused-vars
        return old;
      }).sort((a, b) => (b.last_message_at || b.created_at).localeCompare(a.last_message_at || a.created_at));
    },
    send_message(me, { p_conversation, p_body, p_art_id = null, p_art_title = null, p_art_text = null, p_reply_to = null, p_client_id = null }) {
      requireMember(me);
      if (p_client_id) {
        const again = db.messages.find((x) => x.sender_id === me && x.client_id === p_client_id);
        if (again) return again.id;
      }
      const c = db.convos.get(p_conversation);
      if (!c || !isMember(p_conversation, me)) throw fail('You are not in this chat', '42501');
      let other = null;
      if (!c.is_group) {
        other = dmPartner(c.dm_key, me);
        if (!db.profiles.has(other) || blockedBetween(me, other) || !areFriends(me, other)) throw fail('You can\'t message this member', '42501');
      }
      // leaders-only chats: members can't write; every owner/R5 and leader/R4 message is an announcement
      let announce = false;
      if (c.is_group && c.leaders_only) {
        if (rankIn(p_conversation, me) < 4) throw fail(c.is_alliance ? 'Only R5/R4 can write here' : 'Only the owner and leaders can write here', '42501');
        announce = true;
      }
      const body = String(p_body ?? '').trim() || null;
      const art = p_art_text || null;
      if (!body && !art) throw fail('Write something first', '22023');
      if (body && body.length > 2000) throw fail('Messages can be up to 2000 characters', '22001');
      if (p_reply_to !== null && !db.messages.some((r) => r.id === p_reply_to && r.conversation_id === p_conversation && !r.deleted_at)) {
        throw fail('The message you are replying to is gone', '22023');
      }
      const mentioned = [...new Set([...String(body || '').toLowerCase().matchAll(/@([a-z0-9_]{3,20})/g)]
        .map((x) => profileByName(x[1])?.id).filter((u) => u && u !== me && isMember(p_conversation, u)))];
      const row = { id: db.nextId++, conversation_id: p_conversation, sender_id: me, body, art_id: art ? p_art_id : null, art_title: art ? (p_art_title || null) : null, art_text: art, created_at: iso(), deleted_at: null,
        reply_to: p_reply_to, mentions: mentioned.length ? mentioned : null, pinned_at: null, pinned_by: null, client_id: p_client_id };
      // (the database stamps it a moment later, holding the chat's lock: never before created_at)
      row.announced_at = announce ? iso() : null;
      row.announced_by = announce ? me : null;
      db.messages.push(row);
      c.last_message_at = row.created_at;
      // (sending does not count as reading the chat: only opening it does — mark_read)
      if (other && !isMember(p_conversation, other)) {
        db.members.push({ conversation_id: p_conversation, user_id: other, role: 'member', joined_at: row.created_at, last_read_at: new Date(Date.parse(row.created_at) - 1).toISOString() });
        notify(other, 'conversations');
      }
      touch(row);
      return row.id;
    },
    get_message_changes(me, { p_conversation, p_after_seq = 0, p_limit = 100 }) {
      if (!isMember(p_conversation, me)) throw fail('You are not in this chat', '42501');
      return db.messages.filter((m) => m.conversation_id === p_conversation && m.seq > (p_after_seq || 0))
        .sort((a, b) => a.seq - b.seq).slice(0, Math.max(1, Math.min(p_limit || 100, 200))).map((m) => decorate(m, me));
    },
    get_messages(me, { p_conversation, p_before = null, p_limit = 50 }) {
      if (!isMember(p_conversation, me)) throw fail('You are not in this chat', '42501');
      return db.messages.filter((m) => m.conversation_id === p_conversation && (p_before === null || m.id < p_before))
        .sort((a, b) => b.id - a.id).slice(0, Math.max(1, Math.min(p_limit || 50, 100)))
        .map((m) => decorate(m, me));
    },
    get_pins(me, { p_conversation }) {
      if (!isMember(p_conversation, me)) throw fail('You are not in this chat', '42501');
      return db.messages.filter((m) => m.conversation_id === p_conversation && m.pinned_at && !m.deleted_at)
        .sort((a, b) => b.pinned_at.localeCompare(a.pinned_at)).slice(0, 20).map((m) => decorate(m, me));
    },
    get_announcements(me, { p_conversation }) {
      if (!isMember(p_conversation, me)) throw fail('You are not in this chat', '42501');
      return db.messages.filter((m) => m.conversation_id === p_conversation && m.announced_at && !m.deleted_at)
        .sort((a, b) => b.announced_at.localeCompare(a.announced_at) || b.id - a.id).slice(0, 30).map((m) => decorate(m, me));
    },
    announce_message(me, { p_message, p_on = true }) {
      requireMember(me);
      const m = db.messages.find((x) => x.id === p_message);
      if (!m) throw fail('You are not in this chat', '42501');
      const c = canWrite(m.conversation_id, me);
      if (!c.is_group) throw fail('Announcements are only for groups', '22023');
      if (rankIn(m.conversation_id, me) < 4) throw fail(c.is_alliance ? 'Only R5/R4 can announce' : 'Only the group\'s owner or leaders can announce', '42501');
      if (p_on ?? true) {
        if (m.deleted_at) throw fail('That message was deleted', '22023');
        if (m.announced_at) return;                                   // already: costs nothing
        if (!hit(db.announceHits, me, 10, 86400000)) throw fail('Up to 10 announcements a day — try again later', '54000');
        Object.assign(m, { announced_at: iso(), announced_by: me });
      } else {
        if (!m.announced_at) return;
        // nobody undoes the announcement of an equal or higher rank (one whose announcer left: anyone)
        if (m.announced_by && m.announced_by !== me && rankIn(m.conversation_id, me) <= rankIn(m.conversation_id, m.announced_by)) {
          throw fail('You can only undo your own announcements', '42501');
        }
        Object.assign(m, { announced_at: null, announced_by: null });
      }
      touch(m);                                                       // renumbered; msg_seq moves too
    },
    announcement_seen(me, { p_message }) {
      requireMember(me);
      const m = db.messages.find((x) => x.id === p_message);
      if (!m || !isMember(m.conversation_id, me)) throw fail('You are not in this chat', '42501');
      requireRank(m.conversation_id, me, 4);
      if (!m.announced_at || m.deleted_at) throw fail('That is not an announcement any more', '22023');
      const nameKey = (r) => String(r.display_name || r.username || '').toLowerCase();
      // the sender and the announcer are left out; so is anyone who joined after it was posted
      return membersOf(m.conversation_id)
        .filter((x) => x.user_id !== m.sender_id && x.user_id !== m.announced_by && x.joined_at <= m.announced_at)
        .map((x) => {
          const p = db.profiles.get(x.user_id);
          return { user_id: x.user_id, username: p?.username ?? null, display_name: p?.display_name ?? null, role: x.role,
            seen: x.last_read_at >= m.announced_at && x.last_read_at > x.joined_at };
        })
        .sort((a, b) => (b.seen - a.seen) || nameKey(a).localeCompare(nameKey(b)));
    },
    set_who_can_write(me, { p_conversation, p_leaders_only }) {
      requireRank(p_conversation, me, 5);
      const c = db.convos.get(p_conversation);
      const v = !!p_leaders_only;
      if (!!c.leaders_only === v) return;                             // no change: no log, no notice, no cost
      if (!hit(db.writerHits, me, 10, 3600000)) throw fail('Too many tries — please wait a while and try again', '54000');
      c.leaders_only = v;
      logAction(p_conversation, me, 'writers', null, !v ? 'Everyone can write' : c.is_alliance ? 'Only R5/R4 can write' : 'Only the owner and leaders can write');
      for (const x of membersOf(p_conversation)) if (x.user_id !== me) notify(x.user_id, 'conversations');
    },
    message_reactors(me, { p_message }) {
      const m = db.messages.find((x) => x.id === p_message);
      if (!m || !isMember(m.conversation_id, me)) throw fail('You are not in this chat', '42501');
      return db.reactions.filter((q) => q.message_id === p_message).map((q) => { const p = db.profiles.get(q.user_id); return { emoji: q.emoji, user_id: q.user_id, username: p?.username, display_name: p?.display_name }; });
    },
    react(me, { p_message, p_emoji = null }) {
      requireMember(me);
      const m = db.messages.find((x) => x.id === p_message);
      if (!m) throw fail('You are not in this chat', '42501');
      canWrite(m.conversation_id, me);
      if (m.deleted_at) throw fail('That message was deleted', '22023');
      const v = String(p_emoji ?? '').trim() || null;
      if (v && !REACTIONS.includes(v)) throw fail('Pick one of the reactions', '22023');
      const old = db.reactions.find((q) => q.message_id === p_message && q.user_id === me);
      if (!v) { if (!old) return; db.reactions.splice(db.reactions.indexOf(old), 1); }
      else if (old) { if (old.emoji === v) return; Object.assign(old, { emoji: v, created_at: iso() }); }
      else db.reactions.push({ message_id: p_message, user_id: me, emoji: v, created_at: iso() });
      touch(m, false);
    },
    pin_message(me, { p_message, p_on = true }) {
      requireMember(me);
      const m = db.messages.find((x) => x.id === p_message);
      if (!m) throw fail('You are not in this chat', '42501');
      const c = canWrite(m.conversation_id, me);
      const role = db.members.find((x) => x.conversation_id === m.conversation_id && x.user_id === me)?.role;
      if (c.is_group && role !== 'owner' && role !== 'leader') throw fail('Only the group\'s owner or leaders can pin messages', '42501');
      if (p_on) {
        if (m.deleted_at) throw fail('That message was deleted', '22023');
        if (m.pinned_at) return;
        if (db.messages.filter((x) => x.conversation_id === m.conversation_id && x.pinned_at && !x.deleted_at).length >= 20) throw fail('A chat can have up to 20 pins — unpin one first', '54000');
        Object.assign(m, { pinned_at: iso(), pinned_by: me });
      } else {
        if (!m.pinned_at) return;
        Object.assign(m, { pinned_at: null, pinned_by: null });
      }
      touch(m);
    },
    delete_message(me, { p_message }) {
      requireMember(me);
      const m = db.messages.find((x) => x.id === p_message && !x.deleted_at);
      if (!m) throw fail('You can only delete your own messages', '42501');
      if (m.sender_id !== me) {
        const mine = rankIn(m.conversation_id, me);
        const theirs = m.sender_id ? rankIn(m.conversation_id, m.sender_id) : 0;
        if (!db.convos.get(m.conversation_id)?.is_group || mine < 4 || theirs >= mine) throw fail('You can only delete your own messages', '42501');
        logAction(m.conversation_id, me, 'delete', m.sender_id, (m.body || '') + (m.art_text ? `${m.body ? '\n' : ''}🎨 ${m.art_title || 'Art'}` : ''));
      } else if (m.card_kind === 'poll' && rankIn(m.conversation_id, me) < 4) {
        // (a poll goes with everyone's votes: your own only while you could start one there today)
        throw fail(db.convos.get(m.conversation_id)?.is_alliance ? 'Only R5/R4 can delete polls' : 'Only the group\'s owner or leaders can delete polls', '42501');
      }
      Object.assign(m, { deleted_at: iso(), body: null, art_id: null, art_title: null, art_text: null, mentions: null, pinned_at: null, pinned_by: null, announced_at: null, announced_by: null, card_kind: null, card_id: null });
      db.reactions = db.reactions.filter((q) => q.message_id !== m.id);
      db.polls = db.polls.filter((pl) => pl.message_id !== m.id);
      touch(m);
      touchReplies(m.id);
    },
    mark_read(me, { p_conversation }) {
      requireMember(me);
      const m = db.members.find((x) => x.conversation_id === p_conversation && x.user_id === me);
      if (m) m.last_read_at = iso();
    },
    report(me, { p_message = null, p_user = null, p_reason = null }) {
      requireMember(me);
      if (p_message === null && p_user === null) throw fail('Nothing to report', '22023');
      const msg = p_message !== null ? db.messages.find((m) => m.id === p_message) : null;
      if (p_message !== null && (!msg || !isMember(msg.conversation_id, me))) throw fail('You can only report messages in your chats', '42501');
      db.reports.push({ id: db.reports.length + 1, reporter: me, message_id: p_message, reported_user: p_user || (msg?.sender_id), reason: String(p_reason ?? '').trim() || null, created_at: iso(), resolved_at: null,
        message_body: msg ? msg.body : null, message_art_title: msg ? msg.art_title : null });   // a copy, like the database keeps
    },
    admin_create_invite(me, { p_note = null, p_days = 14, p_max_uses = 1, p_group = null }) {
      requireAdmin(me);
      const abc = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
      let code;
      do { code = Array.from({ length: 8 }, () => abc[Math.floor(Math.random() * abc.length)]).join(''); } while (db.invites.has(code));
      if (!(p_max_uses >= 1 && p_max_uses <= 500)) throw fail('An invite can be used 1 to 500 times', '22023');
      db.invites.set(code, { code, note: p_note || null, created_by: me, created_at: iso(), expires_at: p_days > 0 ? new Date(Date.now() + p_days * 86400000).toISOString() : null, used_by: null, used_at: null, revoked_at: null, max_uses: p_max_uses || 1, use_count: 0, group_id: p_group });
      return code;
    },
    admin_revoke_invite(me, { p_code }) { requireAdmin(me); const i = db.invites.get(String(p_code).toUpperCase()); if (i && i.use_count < i.max_uses && !i.revoked_at) i.revoked_at = iso(); },
    admin_list_invites(me) {
      requireAdmin(me);
      return [...db.invites.values()].filter((i) => (i.kind || 'invite') === 'invite').reverse().map((i) => ({ code: i.code, note: i.note, created_at: i.created_at, expires_at: i.expires_at, used_at: i.used_at, used_by_username: i.used_by ? db.profiles.get(i.used_by)?.username ?? null : null, revoked_at: i.revoked_at, max_uses: i.max_uses, use_count: i.use_count, group_name: i.group_id ? db.convos.get(i.group_id)?.name ?? null : null }));
    },
    admin_capacity(me) {
      requireAdmin(me);
      const sizes = [...db.convos.values()].filter((c) => c.is_group).map((c) => membersOf(c.id).length);
      const recent = db.messages.filter((m) => Date.parse(m.created_at) > Date.now() - 30 * 86400000);
      return [{
        db_bytes: 52 * 1048576 + db.messages.length * 400, db_limit_bytes: 500 * 1048576,
        members: db.profiles.size, groups: sizes.length, chats: db.convos.size, messages_30d: recent.length,
        deliveries_30d: recent.reduce((n, m) => n + membersOf(m.conversation_id).length, 0), deliveries_limit: 2000000,
        largest_group: sizes.length ? Math.max(...sizes) : 0, last_ping: db.lastPing || null,
        ...(noReminders ? {} : {
          push_devices: db.pushDevices.length,
          push_sent_7d: db.pushQueue.filter((q) => q.status === 'sent').length,
          push_failed_7d: db.pushQueue.filter((q) => q.status === 'failed').length,
          push_bad_token_24h: db.pushBadToken || 0,
          push_dropped_7d: new Set(db.pushQueue.filter((q) => q.status === 'dropped').map((q) => `${q.user_id}|${q.event_id}|${q.occurrence_at}|${q.minutes}`)).size,
        }),
      }];
    },
    admin_list_members(me) { requireAdmin(me); return [...db.profiles.values()].map((p) => ({ ...p, pending: !!p.pending })); },
    admin_set_admin(me, { p_user, p_on }) {
      requireAdmin(me);
      if (!p_on && [...db.profiles.values()].filter((p) => p.is_admin && p.id !== p_user).length < 1) throw fail('Frostline chat needs at least one admin', '22023');
      const p = db.profiles.get(p_user);
      if (!p) throw fail('No such member', 'P0002');
      p.is_admin = !!p_on;
    },
    admin_list_reports(me) {
      requireAdmin(me);
      return db.reports.slice().reverse().map((r) => {
        const m = r.message_id !== null ? db.messages.find((x) => x.id === r.message_id) : null;
        return { id: r.id, created_at: r.created_at, reason: r.reason, reporter_username: db.profiles.get(r.reporter)?.username ?? null, reported_user: r.reported_user, reported_username: db.profiles.get(r.reported_user)?.username ?? null, message_id: r.message_id, message_body: r.message_body ?? (m ? m.body : null), message_art_title: r.message_art_title ?? (m ? m.art_title : null), message_deleted: r.message_id !== null && (!m || !!m.deleted_at), resolved_at: r.resolved_at };
      });
    },
    admin_resolve_report(me, { p_report }) { requireAdmin(me); const r = db.reports.find((x) => x.id === p_report); if (r && !r.resolved_at) r.resolved_at = iso(); },
    admin_delete_message(me, { p_message }) {
      requireAdmin(me);
      const m = db.messages.find((x) => x.id === p_message && !x.deleted_at);
      if (m) {
        Object.assign(m, { deleted_at: iso(), body: null, art_id: null, art_title: null, art_text: null, mentions: null, pinned_at: null, pinned_by: null, announced_at: null, announced_by: null, card_kind: null, card_id: null });
        db.reactions = db.reactions.filter((q) => q.message_id !== m.id);
        db.polls = db.polls.filter((pl) => pl.message_id !== m.id);
        touch(m);
        touchReplies(m.id);
      }
    },
  };

  /* ---------- events (Wave 4 step 1: supabase/migrations/20261213000000_chat_events.sql) ---------- */
  const EV_KINDS = ['bear1', 'bear2', 'joe', 'foundry', 'canyon', 'mercenary', 'other'];
  /** chat_event_next, written the slow, plain way (every candidate from the first start on):
   *  the earliest start that is still running or upcoming at `after` (ms); dur 0 = the next start. */
  const eventNext = (e, after, dur = e.duration_s) => {
    const first = Date.parse(e.first_at);
    const end = (s) => s >= after || s + dur * 1000 > after;     // (as the SQL: at or after, or still running)
    if (!e.every_s) return end(first) ? first : null;
    const until = e.until_at ? Date.parse(e.until_at) : Infinity;
    let best = null;
    const last = Math.max(0, Math.ceil((after - first) / (e.every_s * 1000))) + 2;
    for (let k = 0; k <= last; k++) {
      for (const o of [0, ...e.extra_s]) {
        const t = first + (k * e.every_s + o) * 1000;
        if (end(t) && t <= until && (best === null || t < best)) best = t;
      }
    }
    return best;
  };
  const cleanTitle = (v) => {
    const t = String(v ?? '').replace(/[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\u2800\u3164\uFE00-\uFE0F\uFEFF\uFFA0]/g, '')
      .replace(/[\u2611\u2705\u2713\u2714\u2716]/g, '').replace(/\s+/g, ' ').trim();
    return t.slice(0, 40) || null;
  };
  const eventDay = (ms) => new Date(ms).toUTCString().slice(0, 3) + ' ' + new Date(ms).toISOString().slice(11, 16);
  const eventRow = (e, now) => ({ id: e.id, kind: e.kind, title: e.title, first_at: e.first_at, every_s: e.every_s, extra_s: e.extra_s, duration_s: e.duration_s,
    until_at: e.until_at, note: e.note, next_at: ((t) => (t === null ? null : new Date(t).toISOString()))(eventNext(e, now)), updated_at: e.updated_at, updated_by: e.updated_by });
  /** Membership, group and rank for save/delete (same words as the database). */
  const eventRights = (me, cid) => {
    requireMember(me);
    const c = db.convos.get(cid);
    if (!c || !isMember(cid, me)) throw fail('You are not in this chat', '42501');
    if (!c.is_group) throw fail('Events are only for groups', '22023');
    if (rankIn(cid, me) < 4) throw fail(c.is_alliance ? 'Only R5/R4 can set events' : 'Only the group\'s owner or leaders can set events', '42501');
    return c;
  };
  const eventHit = (me) => { if (!hit(db.eventHits, me, 30, 3600000)) throw fail('Up to 30 event changes an hour — try again later', '54000'); };
  const evNames = (e, cid) => {            // the last editor's name — only while they are still a leader here
    const p = e.updated_by ? db.profiles.get(e.updated_by) : null;
    return p && rankIn(cid, p.id) >= 4 ? (p.display_name ?? p.username) : null;
  };
  /** A test helper: put an event straight into a group (no checks, no log). */
  db.addEvent = (cid, e) => {
    const row = { id: db.nextEventId++, conversation_id: cid, kind: 'other', title: 'Event', first_at: new Date(Math.floor(Date.now() / 300000) * 300000 + 3600000).toISOString(), every_s: null, extra_s: [], duration_s: 1800, until_at: null, note: null, created_by: null, updated_by: null, created_at: iso(), updated_at: iso(), ...e };
    db.chatEvents.push(row);
    return row.id;
  };
  Object.assign(RPC, {
    group_events(me, { p_conversation }) {
      requireMember(me);
      const c = db.convos.get(p_conversation);
      if (!c || !isMember(p_conversation, me)) throw fail('You are not in this chat', '42501');
      if (!c.is_group) throw fail('Events are only for groups', '22023');
      const now = Date.now();
      return db.chatEvents.filter((e) => e.conversation_id === p_conversation).map((e) => ({ ...eventRow(e, now), updated_by_name: evNames(e, p_conversation) }))
        .sort((a, b) => (a.next_at === null) - (b.next_at === null) || (a.next_at || '').localeCompare(b.next_at || '') || a.id - b.id).slice(0, 20)
        .map(({ updated_by, ...r }) => ({ id: r.id, kind: r.kind, title: r.title, first_at: r.first_at, every_s: r.every_s, extra_s: r.extra_s, duration_s: r.duration_s, until_at: r.until_at, note: r.note, next_at: r.next_at, updated_at: r.updated_at, updated_by_name: r.updated_by_name, ...myMinutes(me, r.id) }));
    },
    my_events(me) {
      requireMember(me);
      const now = Date.now();
      return db.chatEvents.filter((e) => isMember(e.conversation_id, me)).map((e) => ({ e, r: eventRow(e, now), c: db.convos.get(e.conversation_id) }))
        .filter((x) => x.r.next_at !== null)
        .sort((a, b) => a.r.next_at.localeCompare(b.r.next_at) || a.e.id - b.e.id).slice(0, 50)
        .map(({ r, c }) => ({ id: r.id, conversation_id: c.id, group_name: c.name, is_alliance: !!c.is_alliance, alliance_tag: c.alliance_tag ?? null, kind: r.kind, title: r.title, first_at: r.first_at, every_s: r.every_s, extra_s: r.extra_s, duration_s: r.duration_s, until_at: r.until_at, note: r.note, next_at: r.next_at, ...myMinutes(me, r.id) }));
    },
    save_event(me, { p_conversation, p_id = null, p_kind, p_title, p_first_at, p_every_s = null, p_extra_s = [], p_duration_s, p_until_at = null, p_note = null }) {
      eventRights(me, p_conversation);
      if (!EV_KINDS.includes(p_kind)) throw fail('Unknown event type', '22023');
      const title = cleanTitle(p_title);
      if (!title) throw fail('Give the event a name', '22023');
      const first = p_first_at ? Date.parse(p_first_at) : NaN;
      if (!Number.isFinite(first) || Math.abs(first - Date.now()) > 400 * 86400000) throw fail('Pick a day within a year', '22023');
      if ((first / 1000) % 300 !== 0) throw fail('Times go in 5-minute steps', '22023');
      const every = p_every_s ?? null;
      if (every !== null && !(Number.isInteger(every) && every >= 3600 && every <= 4838400 && every % 300 === 0)) throw fail('Pick how often it repeats', '22023');
      const extra = [...new Set((p_extra_s || []).map(Number))].sort((a, b) => a - b);
      if (every === null ? extra.length > 0 : (extra.length > 6 || extra.some((x) => !Number.isInteger(x) || x <= 0 || x >= every || x % 300 !== 0))) throw fail('Pick when it happens again', '22023');
      const dur = p_duration_s;
      if (!Number.isInteger(dur) || dur < 300 || dur > 43200 || dur % 60 !== 0) throw fail('Pick how long it lasts', '22023');
      const until = p_until_at ?? null;
      if (until !== null && !(Date.parse(until) > first)) throw fail('The end must be after the start', '22023');
      const note = String(p_note ?? '').replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\uFEFF]/g, '').replace(/\s+/g, ' ').trim() || null;
      if (note && note.length > 200) throw fail('Notes can be up to 200 characters', '22001');
      const firstIso = new Date(first).toISOString();
      const row = { kind: p_kind, title, first_at: firstIso, every_s: every, extra_s: extra, duration_s: dur, until_at: until === null ? null : new Date(Date.parse(until)).toISOString(), note };
      const old = p_id ? db.chatEvents.find((e) => e.id === p_id && e.conversation_id === p_conversation) : null;
      if (p_id && !old) throw fail('That event is gone', '22023');
      if (old && ['kind', 'title', 'first_at', 'every_s', 'duration_s', 'until_at', 'note'].every((k) => old[k] === row[k]) && JSON.stringify(old.extra_s) === JSON.stringify(row.extra_s)) return old.id;
      eventHit(me);
      if (db.log.filter((x) => x.conversation_id === p_conversation && x.action === 'event' && Date.parse(x.created_at) > Date.now() - 86400000).length >= 60) {
        throw fail('This group changed its events 60 times today — try again tomorrow', '54000');
      }
      let id;
      if (old) { Object.assign(old, row, { updated_by: me, updated_at: iso() }); id = old.id; }
      else {
        if (db.chatEvents.filter((e) => e.conversation_id === p_conversation).length >= 20) throw fail('Up to 20 events per group', '54000');
        id = db.addEvent(p_conversation, { ...row, created_by: me, updated_by: me });
      }
      logAction(p_conversation, me, 'event', null, `${old ? 'Changed' : 'Added'}: ${title} · ${eventDay(first)} UTC`);
      return id;
    },
    delete_event(me, { p_id }) {
      const e = db.chatEvents.find((x) => x.id === p_id);
      if (!e) return;
      eventRights(me, e.conversation_id);
      eventHit(me);
      db.chatEvents = db.chatEvents.filter((x) => x.id !== p_id);
      dropOrphanReminders();
      for (const pl of db.polls) if (pl.event_id === p_id) pl.event_id = null;
      logAction(e.conversation_id, me, 'event', null, `Removed: ${e.title}`);
    },
  });
  db.eventNext = (e, after, dur) => eventNext(e, after, dur);

  /* ---------- phone reminders (Wave 4 step 2: supabase/migrations/20261214000000_chat_reminders.sql) ---------- */
  /** my_minutes on group_events / my_events (none on the database before the update). */
  function myMinutes(me, eventId) {
    if (noReminders) return {};
    const r = db.reminders.find((x) => x.user_id === me && x.event_id === eventId);
    return { my_minutes: r ? r.minutes.slice() : null };
  }
  /** chat_push_endpoint_ok — the same allow-list, character for character. */
  const PUSH_ENDPOINT = new RegExp('^https://(fcm\\.googleapis\\.com|updates\\.push\\.services\\.mozilla\\.com|([a-z0-9-]+\\.)+push\\.apple\\.com|([a-z0-9-]+\\.)+notify\\.windows\\.com)/[A-Za-z0-9._~%/+=:-]+(\\?[A-Za-z0-9._~%/+=:&-]+)?$');
  db.pushEndpointOk = (e) => typeof e === 'string' && e.length <= 1000 && PUSH_ENDPOINT.test(e);
  /** sha256 as hex, written out (the database's sha256; the fake's functions answer at once). */
  function sha256Hex(text) {
    const K = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
      0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
      0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
      0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
    const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    const msg = new TextEncoder().encode(String(text));
    const total = Math.ceil((msg.length + 9) / 64) * 64;
    const buf = new Uint8Array(total);
    buf.set(msg);
    buf[msg.length] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(total - 4, (msg.length * 8) >>> 0);
    dv.setUint32(total - 8, Math.floor(msg.length / 0x20000000));
    const W = new Uint32Array(64);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    for (let o = 0; o < total; o += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(o + i * 4);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
        const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let i = 0; i < 64; i++) {
        const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + W[i]) >>> 0;
        const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
    }
    return [...H].map((x) => x.toString(16).padStart(8, '0')).join('');
  }
  db.sha256Hex = sha256Hex;
  Object.assign(RPC, {
    push_subscribe(me, { p_endpoint, p_p256dh, p_auth, p_key_version = 1, p_platform = null, p_old_endpoint = null }) {
      requireMember(me);
      if (!db.pushEndpointOk(p_endpoint)) throw fail('Reminders don\'t work in this browser yet — try Chrome', '22023');
      if (!/^[A-Za-z0-9_-]{87}$/.test(p_p256dh || '') || !/^[A-Za-z0-9_-]{22}$/.test(p_auth || '')) throw fail('This phone sent a broken reminder key — turn reminders off and on again', '22023');
      if (!(Number.isInteger(p_key_version) && p_key_version >= 1 && p_key_version <= 32767)) throw fail('This copy of Frostline is out of date — reload the page and try again', '22023');
      if (!hit(db.pushHits.sub, me, 20, 3600000)) throw fail('Too many tries — wait an hour and try again', '54000');
      const platform = ['android', 'ios', 'desktop', 'other'].includes(p_platform) ? p_platform : null;
      if (p_old_endpoint && p_old_endpoint !== p_endpoint) db.pushDevices = db.pushDevices.filter((d) => !(d.endpoint === p_old_endpoint && d.user_id === me));
      const d = db.pushDevices.find((x) => x.endpoint === p_endpoint);
      if (d) {
        if (d.user_id !== me) {
        // the same browser always shows the same keys; anything else is not this phone
        if (d.p256dh !== p_p256dh || d.auth !== p_auth) throw fail('This phone gets reminders for another account — turn them off there first', '42501');
        db.pushQueue = db.pushQueue.filter((q) => q.device_id !== d.id);
        d.created_at = iso();
      }
        Object.assign(d, { user_id: me, p256dh: p_p256dh, auth: p_auth, key_version: p_key_version, platform, fail_count: 0 });
      } else {
        db.pushDevices.push({ id: db.nextDeviceId++, user_id: me, endpoint: p_endpoint, p256dh: p_p256dh, auth: p_auth, key_version: p_key_version, platform, created_at: iso(), last_ok_at: null, fail_count: 0 });
      }
      // at most 5 phones: the ones used least recently go (never the one signing up now)
      const drop = db.pushDevices.filter((x) => x.user_id === me && x.endpoint !== p_endpoint)
        .sort((a, b) => (b.last_ok_at || b.created_at).localeCompare(a.last_ok_at || a.created_at) || b.id - a.id).slice(4);
      db.pushDevices = db.pushDevices.filter((x) => !drop.includes(x));
      db.pushQueue = db.pushQueue.filter((q) => db.pushDevices.some((x) => x.id === q.device_id));
      return drop.length;
    },
    push_unsubscribe(me, { p_endpoint }) {
      requireAccount(me);
      const gone = db.pushDevices.filter((d) => d.endpoint === p_endpoint && d.user_id === me).map((d) => d.id);
      db.pushDevices = db.pushDevices.filter((d) => !gone.includes(d.id));
      db.pushQueue = db.pushQueue.filter((q) => !gone.includes(q.device_id));
    },
    my_push_devices(me) {
      requireMember(me);
      return db.pushDevices.filter((d) => d.user_id === me)
        .sort((a, b) => b.created_at.localeCompare(a.created_at) || b.id - a.id)
        .map((d) => ({ id: d.id, platform: d.platform, created_at: d.created_at, last_ok_at: d.last_ok_at, key_version: d.key_version, endpoint_hash: sha256Hex(d.endpoint) }));
    },
    set_event_reminder(me, { p_event, p_minutes }) {
      requireMember(me);
      const e = db.chatEvents.find((x) => x.id === p_event);
      if (!e) throw fail('That event is gone', '22023');
      if (!isMember(e.conversation_id, me)) throw fail('You are not in this chat', '42501');
      const list = p_minutes || [];
      if (list.some((x) => x === null || ![60, 30, 10, 0].includes(x))) throw fail('Pick when to be reminded', '22023');
      const want = [...new Set(list)].sort((a, b) => b - a);
      const old = db.reminders.find((r) => r.user_id === me && r.event_id === p_event);
      if (JSON.stringify(want) === JSON.stringify(old ? old.minutes : [])) return null;
      if (!hit(db.pushHits.reminder, me, 60, 3600000)) throw fail('Up to 60 reminder changes an hour — try again later', '54000');
      if (!want.length) db.reminders = db.reminders.filter((r) => r !== old);
      else if (old) old.minutes = want;
      else {
        if (db.reminders.filter((r) => r.user_id === me).length >= 100) throw fail('You can have reminders on up to 100 events', '54000');
        db.reminders.push({ user_id: me, event_id: p_event, minutes: want });
      }
      db.pushQueue = db.pushQueue.filter((q) => !(q.user_id === me && q.event_id === p_event && q.status === 'queued' && !want.includes(q.minutes)));
      return null;
    },
    push_test(me) {
      requireMember(me);
      const mine = db.pushDevices.filter((d) => d.user_id === me && d.key_version === db.vapidVersion);
      if (!mine.length) throw fail('Turn on reminders on this phone first', '22023');
      if (!hit(db.pushHits.test, me, 5, 3600000)) throw fail('You can send 5 tests an hour — try again later', '54000');
      for (const d of mine) db.pushQueue.push({ id: db.nextQueueId++, user_id: me, device_id: d.id, kind: 'test', event_id: null, occurrence_at: null, minutes: null, due_at: iso(), status: 'queued', created_at: iso() });
      db.kicks += 1;
      return null;
    },
  });

  /* ---------- polls and time votes (Wave 4 step 4: supabase/migrations/20261215000000_chat_polls.sql) ---------- */
  /** chat_poll_text: invisible / direction-changing / formatting / control characters out (the same
   *  list as the database, built from code points), a no-break space made a space, white space collapsed. */
  const POLL_STRIP = new RegExp('[' + [
    [0x85, 0x85], [0xad, 0xad], [0x34f, 0x34f], [0x61c, 0x61c], [0x115f, 0x1160], [0x17b4, 0x17b5], [0x180b, 0x180e],
    [0x200b, 0x200f], [0x202a, 0x202e], [0x2060, 0x206f], [0x2800, 0x2800], [0x3164, 0x3164], [0xfe00, 0xfe0f], [0xfeff, 0xfeff],
    [0xffa0, 0xffa0], [0xfff9, 0xfffc], [0x1d173, 0x1d17a], [0xe0000, 0xe007f], [0xe0100, 0xe01ef],
  ].map(([a, b]) => String.fromCodePoint(a) + (b > a ? '-' + String.fromCodePoint(b) : '')).join('') + ']', 'gu');
  const POLL_CONTROL = new RegExp('[' + String.fromCodePoint(1) + '-' + String.fromCodePoint(0x1f) + String.fromCodePoint(0x7f) + ']', 'g');
  const pollText = (v) => String(v ?? '').replace(POLL_STRIP, '').replaceAll(String.fromCodePoint(0xa0), ' ')
    .replace(/\s+/g, ' ').replace(POLL_CONTROL, '').trim() || null;
  /** chat_poll_closed: closed by a leader (or the tick), or past its deadline. */
  const pollClosed = (pl) => pl.closed_at !== null || (!!pl.closes_at && Date.parse(pl.closes_at) <= Date.now());
  const pollMsg = (pl) => db.messages.find((m) => m.id === pl.message_id) || null;
  /** chat_poll_signal: the card's message is renumbered at most once a minute per poll; inside that
   *  minute the poll is marked and the tick (db.pollTick) sends it. now: closing (always at once). */
  const pollSignal = (pl, now) => {
    if (now || pl.signal_at === null || pl.signal_at <= Date.now() - 60000) {
      pl.signal_at = Date.now();
      pl.signal_due = false;
      const m = pollMsg(pl);
      if (m) touch(m, false);
    } else pl.signal_due = true;
  };
  const pollOf = (id) => db.polls.find((x) => x.id === id) || null;
  const nameKey = (p) => [String(p.display_name || p.username || '').toLowerCase(), p.username || ''];
  const namesOf = (ids) => ids.map((u) => db.profiles.get(u)).filter(Boolean)
    .sort((a, b) => { const [x, y] = [nameKey(a), nameKey(b)]; return x[0].localeCompare(y[0]) || x[1].localeCompare(y[1]); })
    .map((p) => p.display_name || p.username);
  /** push_tick's polls part: overdue polls are stamped closed at their deadline (one signal each); a
   *  held-back vote signal goes out once its minute is over. */
  db.pollTick = () => {
    const now = Date.now();
    for (const pl of db.polls) {
      const m = pollMsg(pl);
      if (pl.closed_at === null && pl.closes_at && Date.parse(pl.closes_at) <= now) {
        Object.assign(pl, { closed_at: pl.closes_at, signal_due: false, signal_at: now });
        if (m) touch(m, false);
      } else if (pl.signal_due && pl.closed_at === null && (pl.signal_at === null || pl.signal_at <= now - 60000)) {
        Object.assign(pl, { signal_due: false, signal_at: now });
        if (m) touch(m, false);
      }
    }
  };
  Object.assign(RPC, {
    create_poll(me, { p_conversation, p_mode, p_question, p_options, p_multi, p_winners, p_closes_at, p_event = null }) {
      requireMember(me);
      const c = db.convos.get(p_conversation);
      if (!c || !isMember(p_conversation, me)) throw fail('You are not in this chat', '42501');
      if (!c.is_group) throw fail('Polls are only for groups', '22023');
      if (rankIn(p_conversation, me) < 4) throw fail(c.is_alliance ? 'Only R5/R4 can start polls' : 'Only the group\'s owner or leaders can start polls', '42501');
      if (!['time', 'text'].includes(p_mode)) throw fail('Pick the kind of poll', '22023');
      const q = pollText(p_question);
      if (!q) throw fail('Write the question', '22023');
      if ([...q].length > 140) throw fail('Questions can be up to 140 characters', '22001');
      if (!Array.isArray(p_options) || p_options.length < 2 || p_options.length > 10) throw fail('Add 2 to 10 choices', '22023');
      const opts = [];
      for (const o of p_options) {
        const obj = o && typeof o === 'object' && !Array.isArray(o) ? o : null;
        if (p_mode === 'time') {
          const u = obj ? obj.utc_min : undefined;
          const d = obj ? obj.dow : undefined;
          if (!Number.isInteger(u) || u < 0 || u > 1439 || (d !== undefined && d !== null && !(Number.isInteger(d) && d >= 0 && d <= 6))) throw fail('Pick a time for every choice', '22023');
          if (u % 5) throw fail('Times go in 5-minute steps', '22023');
          opts.push({ label: null, utc_min: u, dow: Number.isInteger(d) ? d : null });
        } else {
          const l = pollText(obj && typeof obj.label === 'string' ? obj.label : null);
          if (!l) throw fail('Fill in every answer', '22023');
          if ([...l].length > 60) throw fail('Answers can be up to 60 characters', '22001');
          opts.push({ label: l, utc_min: null, dow: null });
        }
      }
      const keys = opts.map((o) => (p_mode === 'time' ? `${o.utc_min}|${o.dow ?? -1}` : o.label.toLowerCase()));
      if (new Set(keys).size < keys.length) throw fail(p_mode === 'time' ? 'Each time can only be in the poll once' : 'Each answer can only be in the poll once', '22023');
      if (typeof p_multi !== 'boolean' || ![1, 2].includes(p_winners) || (p_multi && p_winners === 2)) throw fail('Pick how people vote', '22023');
      if (p_winners === 2 && opts.length < 3) throw fail('Add at least 3 choices to pick the 2 best', '22023');
      if (p_closes_at !== null && p_closes_at !== undefined) {
        const t = Date.parse(p_closes_at);
        if (!(t > Date.now() + 60000 && t <= Date.now() + 14 * 86400000)) throw fail('Pick when the poll closes', '22023');
      }
      if (p_event !== null && p_event !== undefined) {
        if (p_mode !== 'time') throw fail('Only a time vote can be for an event', '22023');
        if (!db.chatEvents.some((e) => e.id === p_event && e.conversation_id === p_conversation)) throw fail('That event is gone', '22023');
      }
      if (db.polls.filter((x) => x.conversation_id === p_conversation && !pollClosed(x)).length >= 10) throw fail('Up to 10 open polls per group — close one first', '54000');
      if (!hit(db.pollHits.poll, me, 10, 86400000)) throw fail('Up to 10 polls a day — try again tomorrow', '54000');
      const day = (d) => (d === null ? -1 : (d + 6) % 7);                // any day first, then Monday to Sunday
      if (p_mode === 'time') opts.sort((a, b) => day(a.dow) - day(b.dow) || a.utc_min - b.utc_min);
      const pid = db.polls.reduce((n, x) => Math.max(n, x.id), 0) + 1;
      const pl = {
        id: pid, conversation_id: p_conversation, message_id: null, created_by: me, mode: p_mode, question: q, multi: p_multi, winners: p_winners,
        closes_at: p_closes_at ? new Date(Date.parse(p_closes_at)).toISOString() : null, closed_at: null, event_id: p_event ?? null,
        signal_at: null, signal_due: false, created_at: iso(), options: opts.map((o, i) => ({ idx: i, ...o })), votes: [],
      };
      db.polls.push(pl);
      const row = { id: db.nextId++, conversation_id: p_conversation, sender_id: me, body: `📊 ${q}`, art_id: null, art_title: null, art_text: null, created_at: iso(), deleted_at: null,
        reply_to: null, mentions: null, pinned_at: null, pinned_by: null, client_id: null, card_kind: 'poll', card_id: pid };
      row.announced_at = c.leaders_only ? iso() : null;              // a leaders-only chat: an announcement, like everything leaders write there
      row.announced_by = c.leaders_only ? me : null;
      db.messages.push(row);
      pl.message_id = row.id;
      c.last_message_at = row.created_at;
      touch(row);
      return row.id;
    },
    vote_poll(me, { p_poll, p_picks = [], p_cant = false }) {
      requireMember(me);
      const raw = p_picks || [];
      // at most 10 picks, as a plain list: refused before anything is looked up
      if (raw.length > 10 || raw.some(Array.isArray)) throw fail('Pick one of the poll\'s answers', '22023');
      const pl = pollOf(p_poll);
      // a poll that does not exist and one in a group you are not in get the same answer
      if (!pl || !isMember(pl.conversation_id, me)) throw fail('That poll is gone', '22023');
      if (pollClosed(pl)) throw fail('This poll is closed', '22023');
      if (raw.some((x) => x === null || !pl.options.some((o) => o.idx === x))) throw fail('Pick one of the poll\'s answers', '22023');
      const picks = [...new Set(raw)].sort((a, b) => a - b);
      const cant = !!p_cant;
      if (cant && pl.mode !== 'time') throw fail('That is only for time votes', '22023');
      if (cant && picks.length) throw fail('Pick times or “I can\'t make any” — not both', '22023');
      if (!pl.multi && picks.length > pl.winners) throw fail(pl.winners === 1 ? 'Pick just one' : 'Pick up to 2', '22023');
      const old = pl.votes.find((v) => v.user_id === me);
      if ((old && old.cant === cant && JSON.stringify(old.picks) === JSON.stringify(picks)) || (!old && !picks.length && !cant)) return null;
      if (!hit(db.pollHits.vote, me, 60, 3600000)) throw fail('Up to 60 votes an hour — try again later', '54000');
      if (!picks.length && !cant) pl.votes = pl.votes.filter((v) => v !== old);
      else if (old) Object.assign(old, { picks, cant, voted_at: iso() });
      else pl.votes.push({ user_id: me, picks, cant, voted_at: iso() });
      pollSignal(pl, false);
      return null;
    },
    poll_results(me, { p_poll }) {
      requireMember(me);
      const pl = pollOf(p_poll);
      if (!pl || !isMember(pl.conversation_id, me)) throw fail('That poll is gone', '22023');
      const lead = rankIn(pl.conversation_id, me) >= 4;
      const mine = pl.votes.find((v) => v.user_id === me) || null;
      const ev = pl.event_id ? db.chatEvents.find((e) => e.id === pl.event_id) : null;
      const m = pollMsg(pl);
      return pl.options.map((o) => ({
        idx: o.idx, label: o.label, utc_min: o.utc_min, dow: o.dow,
        votes: pl.votes.filter((v) => v.picks.includes(o.idx)).length,
        voters: pl.votes.length, member_count: membersOf(pl.conversation_id).length,
        names: lead ? namesOf(pl.votes.filter((v) => v.picks.includes(o.idx)).map((v) => v.user_id)) : null,
        my_picks: mine ? mine.picks.slice() : null, my_cant: mine ? mine.cant : false,
        closed: pollClosed(pl), closes_at: pl.closes_at,
        mode: pl.mode, question: pl.question, multi: pl.multi, winners: pl.winners,
        cant: pl.votes.filter((v) => v.cant).length,
        cant_names: lead ? namesOf(pl.votes.filter((v) => v.cant).map((v) => v.user_id)) : null,
        event_id: ev ? ev.id : null, event_title: ev ? ev.title : null,
        seq: m ? m.seq : null,
      }));
    },
    close_poll(me, { p_poll }) {
      requireMember(me);
      const pl = pollOf(p_poll);
      if (!pl || !isMember(pl.conversation_id, me)) throw fail('That poll is gone', '22023');
      if (rankIn(pl.conversation_id, me) < 4) throw fail(db.convos.get(pl.conversation_id)?.is_alliance ? 'Only R5/R4 can close polls' : 'Only the group\'s owner or leaders can close polls', '42501');
      if (pollClosed(pl)) return null;
      pl.closed_at = iso();
      pollSignal(pl, true);
      return null;
    },
    use_poll_time(me, { p_poll, p_idx, p_event = null }) {
      requireMember(me);
      const pl = pollOf(p_poll);
      if (!pl || !isMember(pl.conversation_id, me)) throw fail('That poll is gone', '22023');
      eventRights(me, pl.conversation_id);
      if (pl.mode !== 'time') throw fail('Only a time vote can set an event\'s time', '22023');
      if (!pollClosed(pl)) throw fail('Close the poll first', '22023');
      const o = pl.options.find((x) => x.idx === p_idx);
      if (!o) throw fail('Pick one of the poll\'s answers', '22023');
      const evId = p_event ?? pl.event_id;
      if (evId === null || evId === undefined) throw fail('Pick the event to change', '22023');
      const ev = db.chatEvents.find((e) => e.id === evId && e.conversation_id === pl.conversation_id);
      if (!ev) throw fail('That event is gone', '22023');
      const now = Date.now();
      const next = eventNext({ ...ev, extra_s: [] }, now);
      if (next === null) throw fail('That event is over — make a new one instead', '22023');
      if (Math.floor((next % 86400000) / 60000) !== o.utc_min) {
        const first = Math.floor(next / 86400000) * 86400000 + o.utc_min * 60000;
        if (eventNext({ ...ev, first_at: new Date(first).toISOString() }, now) === null) throw fail('That would end the event — change its day in the event editor', '22023');
        RPC.save_event(me, { p_conversation: pl.conversation_id, p_id: ev.id, p_kind: ev.kind, p_title: ev.title, p_first_at: new Date(first).toISOString(),
          p_every_s: ev.every_s, p_extra_s: ev.extra_s, p_duration_s: ev.duration_s, p_until_at: ev.until_at, p_note: ev.note });
        pl.event_id = ev.id;
      } else if (pl.event_id === null) pl.event_id = ev.id;       // already at that time: only a vote for no event takes it on
      return ev.id;
    },
  });

  /* ---------- gift codes (Wave 4 step 5: supabase/migrations/20261216000000_chat_gift_codes.sql) ----------
   * Seed noGifts: true — the database before the gift-code update: share_gift_code, mark_gift_code,
   * gift_code_status and my_gift_codes do not exist (PGRST202) and my_conversations has no gift_pending.
   * Every older database (noPolls, noEvents, noReminders, noAnnounceShape, oldConvoShape) has none either.
   * State: db.giftCodes [{ id, conversation_id, message_id, code, ends_on, ended_at, note, posted_by,
   * posted_at }], db.giftMarks [{ code_id, user_id, status, reason, marked_at }], db.giftHits (the limits).
   * The database's triggers are mirrored by giftSync(): a code goes with its group and its message (a
   * deleted message deletes its code); a mark goes with its code, its account, and its person's
   * membership of the group. It runs after every path that removes people or deletes messages (the RPCs
   * are wrapped here, so this section stays apart from the rest) and before every gift read. */
  const noGifts = !!(seed.noGifts || noPolls || seed.noEvents || noReminders || noAnnounce);
  Object.assign(db, { giftCodes: [], giftMarks: [], giftHits: { share: {}, mark: {} }, nextGiftId: 1 });
  const GIFT_KEEP = '__fakeChatGifts';
  if (seed.persist) {                  // (kept across reloads with the rest, see "seed" below)
    try { const kept = JSON.parse(sessionStorage.getItem(GIFT_KEEP) || 'null'); if (kept) Object.assign(db, kept); } catch { /* none */ }
    window.addEventListener('pagehide', () => {
      sessionStorage.setItem(GIFT_KEEP, JSON.stringify({ giftCodes: db.giftCodes, giftMarks: db.giftMarks, giftHits: db.giftHits, nextGiftId: db.nextGiftId }));
    });
  }
  const GIFT_DAY = 86400000;
  const utcToday = () => new Date().toISOString().slice(0, 10);
  const giftSync = () => {
    db.giftCodes = db.giftCodes.filter((g) => db.convos.has(g.conversation_id)
      && (g.message_id === null || db.messages.some((m) => m.id === g.message_id && !m.deleted_at)));
    const live = new Map(db.giftCodes.map((g) => [g.id, g]));
    db.giftMarks = db.giftMarks.filter((k) => live.has(k.code_id) && db.profiles.has(k.user_id) && isMember(live.get(k.code_id).conversation_id, k.user_id));
  };
  db.giftSync = giftSync;
  /** chat_gift_ended: marked ended, or past its end date (a UTC day; it still works on that day). */
  const giftEnded = (g) => g.ended_at !== null || (!!g.ends_on && g.ends_on < utcToday());
  const giftOf = (id) => db.giftCodes.find((g) => g.id === id) || null;
  /** chat_gift_rows: one code as person `me` sees it. */
  const giftRow = (g, me) => {
    const ks = db.giftMarks.filter((k) => k.code_id === g.id);
    const failed = (r) => ks.filter((k) => k.status === 'failed' && k.reason === r).length;
    const lastGot = ks.filter((k) => k.status === 'got').map((k) => k.marked_at).sort().pop() || null;
    const mk = ks.find((k) => k.user_id === me) || null;
    const m = db.messages.find((x) => x.id === g.message_id);
    return {
      code_id: g.id, conversation_id: g.conversation_id, message_id: g.message_id, code: g.code, ends_on: g.ends_on, ended: giftEnded(g),
      posted_at: g.posted_at, note: g.note, posted_by: g.posted_by,
      got: ks.filter((k) => k.status === 'got').length, failed_expired: failed('expired'), failed_not_found: failed('not_found'),
      failed_limit: failed('limit'), failed_other: failed(null), failed_had_it: failed('had_it'),
      failed_since_got: ks.filter((k) => k.status === 'failed' && k.reason !== 'had_it' && (lastGot === null || k.marked_at > lastGot)).length,
      mine: mk ? mk.status : null, mine_reason: mk ? mk.reason : null,
      can_end: g.posted_by === me || rankIn(g.conversation_id, me) >= 4,
      seq: m ? m.seq : null,
    };
  };
  const STATUS_COLS = ['code_id', 'code', 'ends_on', 'ended', 'posted_at', 'got', 'failed_expired', 'failed_not_found', 'failed_limit', 'mine', 'mine_reason',
    'note', 'failed_other', 'failed_had_it', 'failed_since_got', 'can_end', 'seq'];
  const LIST_COLS = ['code_id', 'conversation_id', 'group_name', 'is_alliance', 'alliance_tag', 'message_id', 'code', 'ends_on', 'ended', 'posted_at', 'note',
    'posted_by_name', 'got', 'failed_expired', 'failed_not_found', 'failed_limit', 'failed_other', 'failed_had_it', 'failed_since_got', 'mine', 'mine_reason',
    'can_end', 'pending'];
  const cols = (row, names) => Object.fromEntries(names.map((k) => [k, row[k]]));
  /** my_conversations.gift_pending: posted here after I joined, under 14 days old, not ended, not marked by
   *  me, not posted by me, not from someone I blocked — at most 9. */
  const giftPending = (me, cid) => {
    const mem = db.members.find((m) => m.conversation_id === cid && m.user_id === me);
    if (!mem) return 0;
    return Math.min(9, db.giftCodes.filter((g) => g.conversation_id === cid && g.posted_at > mem.joined_at && g.posted_by !== me
      && Date.parse(g.posted_at) > Date.now() - 14 * GIFT_DAY && !giftEnded(g)
      && !db.giftMarks.some((k) => k.code_id === g.id && k.user_id === me) && !iBlockedThem(me, g.posted_by)).length);
  };
  if (!noGifts) {
    const convosBefore = RPC.my_conversations;
    RPC.my_conversations = (me, args) => {
      const rows = convosBefore(me, args);
      giftSync();
      return rows.map((row) => ({ ...row, gift_pending: giftPending(me, row.id) }));
    };
    // leaving, removal and bans drop that person's marks; deleting a message deletes its code (the triggers)
    for (const name of ['leave_conversation', 'remove_group_member', 'admin_remove_from_group', 'delete_message', 'admin_delete_message']) {
      const before = RPC[name];
      RPC[name] = (me, args) => { try { return before(me, args); } finally { giftSync(); } };
    }
    Object.assign(RPC, {
      share_gift_code(me, { p_conversation, p_code, p_ends_on = null, p_note = null }) {
        requireMember(me);
        giftSync();
        const c = db.convos.get(p_conversation);
        if (!c || !isMember(p_conversation, me)) throw fail('You are not in this chat', '42501');
        if (!c.is_group) throw fail('Gift codes are only for groups', '22023');
        if (c.leaders_only && rankIn(p_conversation, me) < 4) throw fail(c.is_alliance ? 'Only R5/R4 can write here' : 'Only the owner and leaders can write here', '42501');
        const code = String(p_code ?? '').replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '');
        if (!code) throw fail('Type the gift code', '22023');
        if (!/^[A-Za-z0-9]{4,24}$/.test(code)) throw fail('A gift code is 4 to 24 letters and numbers (no spaces)', '22023');
        if (p_ends_on !== null && p_ends_on !== undefined) {
          if (!/^\d{4}-\d{2}-\d{2}$/.test(String(p_ends_on))) throw fail(`invalid input syntax for type date: "${p_ends_on}"`, '22007');
          if (p_ends_on < utcToday() || p_ends_on > new Date(Date.now() + 60 * GIFT_DAY).toISOString().slice(0, 10)) throw fail('Pick an end date from today to 60 days ahead', '22023');
        }
        const note = pollText(p_note);
        if (note && [...note].length > 140) throw fail('Notes can be up to 140 characters', '22001');
        // the same code without regard to capitals (lower(code)); the code itself is kept as typed
        if (db.giftCodes.some((g) => g.conversation_id === p_conversation && g.code.toLowerCase() === code.toLowerCase() && Date.parse(g.posted_at) > Date.now() - 14 * GIFT_DAY)) {
          throw fail('This code was already shared here', '23505');
        }
        if (!hit(db.giftHits.share, me, 10, GIFT_DAY)) throw fail('Up to 10 gift codes a day — try again tomorrow', '54000');
        const g = { id: db.nextGiftId++, conversation_id: p_conversation, message_id: null, code, ends_on: p_ends_on || null, ended_at: null, note: note || null, posted_by: me, posted_at: iso() };
        db.giftCodes.push(g);
        const row = { id: db.nextId++, conversation_id: p_conversation, sender_id: me, body: `🎁 ${code}${note ? ` — ${note}` : ''}`, art_id: null, art_title: null, art_text: null,
          created_at: iso(), deleted_at: null, reply_to: null, mentions: null, pinned_at: null, pinned_by: null, client_id: null, card_kind: 'gift', card_id: g.id };
        row.announced_at = c.leaders_only ? iso() : null;              // a leaders-only chat: an announcement, like everything leaders write there
        row.announced_by = c.leaders_only ? me : null;
        db.messages.push(row);
        g.message_id = row.id;
        c.last_message_at = row.created_at;
        touch(row);
        return row.id;
      },
      mark_gift_code(me, { p_code, p_status, p_reason = null }) {
        requireMember(me);
        giftSync();
        const g = giftOf(p_code);
        // a missing code and another group's code: the same answer (no telling which ids exist)
        if (!g || !isMember(g.conversation_id, me)) throw fail('That gift code is gone', '22023');
        if (!['got', 'failed', 'hidden', 'none', 'ended'].includes(p_status)) throw fail('Pick what happened with the code', '22023');
        const reason = p_reason ?? null;
        if (reason !== null && p_status !== 'failed') throw fail('A reason only goes with “Didn\'t work”', '22023');
        if (reason !== null && !['expired', 'not_found', 'limit', 'had_it'].includes(reason)) throw fail('Pick one of the reasons', '22023');
        if (p_status === 'ended') {
          if (!(g.posted_by === me || rankIn(g.conversation_id, me) >= 4)) {
            throw fail(db.convos.get(g.conversation_id)?.is_alliance ? 'Only the poster or R5/R4 can mark a code as ended' : 'Only the poster, the owner or leaders can mark a code as ended', '42501');
          }
          if (g.ended_at === null) {
            g.ended_at = iso();
            const m = db.messages.find((x) => x.id === g.message_id);
            if (m) touch(m, false);                                     // once: every phone re-reads that card
          }
          return null;
        }
        const old = db.giftMarks.find((k) => k.code_id === g.id && k.user_id === me) || null;
        if ((old && old.status === p_status && old.reason === reason) || (!old && p_status === 'none')) return null;   // nothing changed: no cost
        if (!hit(db.giftHits.mark, me, 120, 3600000)) throw fail('Up to 120 taps on gift codes an hour — try again later', '54000');
        if (p_status === 'none') db.giftMarks = db.giftMarks.filter((k) => k !== old);
        else if (old) Object.assign(old, { status: p_status, reason, marked_at: iso() });
        else db.giftMarks.push({ code_id: g.id, user_id: me, status: p_status, reason, marked_at: iso() });
        return null;                                                     // (no live signal)
      },
      gift_code_status(me, { p_ids = null }) {
        // the size first, before anything else (cardinality > 200, or a nested array)
        if ((p_ids || []).flat(Infinity).length > 200 || (p_ids || []).some(Array.isArray)) throw fail('Up to 100 codes at a time', '22023');
        requireMember(me);
        giftSync();
        const ids = [...new Set((p_ids || []).filter((x) => x !== null && x !== undefined))];
        if (ids.length > 100) throw fail('Up to 100 codes at a time', '22023');
        return db.giftCodes.filter((g) => ids.includes(g.id) && isMember(g.conversation_id, me)).sort((a, b) => a.id - b.id)
          .map((g) => cols(giftRow(g, me), STATUS_COLS));
      },
      my_gift_codes(me) {
        requireMember(me);
        giftSync();
        // codes still to redeem (pending) first, so the cap of 100 never cuts one off; then newest first
        return db.giftCodes.filter((g) => isMember(g.conversation_id, me) && Date.parse(g.posted_at) > Date.now() - 14 * GIFT_DAY && !iBlockedThem(me, g.posted_by))
          .map((g) => {
            const r = giftRow(g, me);
            const c = db.convos.get(g.conversation_id);
            const mem = db.members.find((m) => m.conversation_id === g.conversation_id && m.user_id === me);
            const p = g.posted_by ? db.profiles.get(g.posted_by) : null;
            return cols({ ...r, group_name: c.name, is_alliance: !!c.is_alliance, alliance_tag: c.alliance_tag || null,
              posted_by_name: p ? (p.display_name || p.username) : null,
              pending: g.posted_at > mem.joined_at && !r.ended && r.mine === null && g.posted_by !== me }, LIST_COLS);
          })
          .sort((a, b) => Number(b.pending) - Number(a.pending) || b.posted_at.localeCompare(a.posted_at) || b.code_id - a.code_id).slice(0, 100);
      },
    });
  }

  /* ---------- the activity chart (Wave 4 step 6: supabase/migrations/20261217000000_chat_activity.sql) ----------
   * Seed noActivity: true — the database before this update: alliance_activity does not exist (PGRST202) and
   * mark_read keeps no hour bits. Every older database (noGifts and older) has none either.
   * State: db.activity [{ conversation_id, user_id, day ('YYYY-MM-DD', a UTC day), mask (bit h = UTC hour h) }],
   * db.activityWrites (how many times mark_read wrote: the database writes only when the hour's bit is new),
   * db.activityHits (the limit). db.seedActivity(groupId, [[username or id, 'YYYY-MM-DD', [hours]], …]) plants
   * rows as they are (also for people outside the group). db.joinedDaysAgo(groupId, days, [usernames] | null)
   * moves joins back (null: everyone) — only members in for a week count, as in the database. Leaving, removal
   * and bans delete that person's rows for the group (the trigger), deleting an account all of theirs; mirrored
   * by activitySync(); alliance_activity counts current members in for a week only, over the 28 complete UTC days
   * before today. */
  const noActivity = !!(seed.noActivity || noGifts);
  Object.assign(db, { activity: [], activityWrites: 0, activityHits: {} });
  const activityDay = (day, add) => new Date(Date.parse(`${day}T00:00:00Z`) + add * GIFT_DAY).toISOString().slice(0, 10);
  // "settled": joined at least 7 days before the start of today (UTC) — a day line, like the database's
  const settled = (m) => Date.parse(m.joined_at) <= Date.parse(`${activityDay(utcToday(), -7)}T00:00:00Z`);
  const settledCount = (cid) => membersOf(cid).filter(settled).length;
  db.joinedDaysAgo = (cid, days, names = null) => {
    const ids = names && new Set(names.map((n) => profileByName(n)?.id || n));
    const t = new Date(Date.now() - days * GIFT_DAY).toISOString();
    for (const m of db.members) if (m.conversation_id === cid && (!ids || ids.has(m.user_id))) m.joined_at = t;
  };
  const activitySync = () => { db.activity = db.activity.filter((a) => db.convos.has(a.conversation_id) && db.profiles.has(a.user_id)); };
  db.seedActivity = (cid, list) => {
    for (const [who, day, hours] of list) {
      const uid = profileByName(who)?.id || who;
      const bits = hours.reduce((m, hr) => m | (1 << hr), 0);
      const row = db.activity.find((a) => a.conversation_id === cid && a.user_id === uid && a.day === day);
      if (row) row.mask |= bits; else db.activity.push({ conversation_id: cid, user_id: uid, day, mask: bits });
    }
  };
  if (!noActivity) {
    // mark_read: its work unchanged, then (a member of an alliance of 10+ members in for a week) this UTC hour's
    // bit, written only when new (the database decides that first, with plain reads, and never fails on it)
    const markReadBefore = RPC.mark_read;
    RPC.mark_read = (me, args) => {
      const out = markReadBefore(me, args);
      const cid = args.p_conversation;
      if (isMember(cid, me) && db.convos.get(cid)?.is_alliance) {
        const now = new Date();
        const day = now.toISOString().slice(0, 10);
        const bit = 1 << now.getUTCHours();
        const row = db.activity.find((a) => a.conversation_id === cid && a.user_id === me && a.day === day);
        if (!(row && (row.mask & bit)) && settledCount(cid) >= 10) {
          if (row) row.mask |= bit; else db.activity.push({ conversation_id: cid, user_id: me, day, mask: bit });
          db.activityWrites += 1;
        }
      }
      return out;
    };
    // leaving, removal and bans delete that person's rows for that group (the trigger)
    for (const name of ['leave_conversation', 'remove_group_member', 'admin_remove_from_group']) {
      const before = RPC[name];
      RPC[name] = (me, args) => {
        const gone = new Set(db.members.map((m) => `${m.conversation_id}|${m.user_id}`));
        try { return before(me, args); } finally {
          for (const m of db.members) gone.delete(`${m.conversation_id}|${m.user_id}`);
          db.activity = db.activity.filter((a) => !gone.has(`${a.conversation_id}|${a.user_id}`));
        }
      };
    }
    Object.assign(RPC, {
      alliance_activity(me, { p_conversation }) {
        requireMember(me);
        activitySync();
        const c = db.convos.get(p_conversation);
        if (!c || !isMember(p_conversation, me)) throw fail('You are not in this chat', '42501');
        if (!c.is_alliance) throw fail('This chart is only for alliances', '22023');
        if (rankIn(p_conversation, me) < 4) throw fail('Only R5/R4 can see when members read the chat', '42501');
        if (settledCount(p_conversation) < 10) throw fail('The chart is for alliances of 10 or more members who joined at least a week ago', '22023');
        if (!hit(db.activityHits, me, 30, 3600000)) throw fail('Up to 30 looks an hour — try again later', '54000');
        const today = utcToday();
        const first = activityDay(today, -28);                 // the 28 complete UTC days before today
        const counted = new Set(membersOf(p_conversation).filter(settled).map((m) => m.user_id));
        const people = Array.from({ length: 168 }, () => new Set());
        for (const a of db.activity) {
          if (a.conversation_id !== p_conversation || a.day < first || a.day >= today || !counted.has(a.user_id)) continue;
          const dow = new Date(`${a.day}T00:00:00Z`).getUTCDay();
          for (let hr = 0; hr < 24; hr++) if (a.mask & (1 << hr)) people[dow * 24 + hr].add(a.user_id);
        }
        return people.map((s, i) => ({ dow: Math.floor(i / 24), hour: i % 24, people: s.size < 5 ? null : Math.round(s.size / 5) * 5, hidden: s.size < 5 }));
      },
    });
  }

  function runOrError(fn) {
    try { return { data: fn() ?? null, error: null }; } catch (e) { return { data: null, error: { message: e.message, code: e.code, details: null, hint: null } }; }
  }

  function runRpc(uid, name, args) {
    db.calls.push({ uid, name, args });
    const injected = db.failNext.get(name);
    if (injected) { db.failNext.delete(name); throw fail(injected.message, injected.code || 'P0001'); }
    const fn = (noAnnounce && ANNOUNCE_FNS.has(name)) || (seed.noEvents && EVENT_FNS.has(name)) || (noReminders && REMINDER_FNS.has(name))
      || (noPolls && POLL_FNS.has(name)) ? null : RPC[name];
    if (!fn) throw fail(`Could not find the function public.${name}`, 'PGRST202');
    if (!uid) throw fail(`permission denied for function ${name}`, '42501');
    return fn(uid, args || {});
  }

  /** Act as another member (the test's "other people"). */
  db.as = (username) => {
    const p = profileByName(username);
    if (!p) throw new Error(`no fake user ${username}`);
    return { id: p.id, rpc: (name, args) => runRpc(p.id, name, args) };
  };
  db.addUser = addUser;
  db.addInvite = (code, extra = {}) => db.invites.set(code, { code, note: null, created_by: null, created_at: iso(), expires_at: null, used_by: null, used_at: null, revoked_at: null, max_uses: 1, use_count: 0, group_id: null, kind: 'invite', requires_approval: false, ...extra });
  db.befriend = (u1, u2) => { const a = db.as(u1); const b = db.as(u2); a.rpc('send_friend_request', { p_username: u2 }); b.rpc('respond_friend_request', { p_user: a.id, p_accept: true }); };
  db.setLive = (on) => { db.live = !!on; for (const ch of db.channels) ch._status(); };
  db.idOf = (username) => profileByName(username)?.id ?? null;
  db.fireAuth = (event, session = null) => { for (const f of db.authFires || []) f(event, session); };

  /* ---------- the client (the parts of supabase-js the chat uses) ---------- */
  function createClient(_url, _key, opts = {}) {
    const storageKey = opts.auth?.storageKey || 'sb-fake-auth-token';
    const listeners = new Set();
    const readSession = () => { try { return JSON.parse(localStorage.getItem(storageKey) || 'null'); } catch { return null; } };
    const fire = (event, session) => { for (const cb of listeners) { try { cb(event, session); } catch (e) { console.error(e); } } };
    (db.authFires = db.authFires || new Set()).add((event, session) => {
      if (event === 'SIGNED_OUT') localStorage.removeItem(storageKey);   // (as supabase-js does when a login runs out)
      fire(event, session);
    });
    const currentUid = () => {
      const s = readSession();
      if (!s || db.revoked.has(s.access_token) || !db.users.has(s.user.id)) return null;
      return s.user.id;
    };
    const ok = (data) => Promise.resolve({ data, error: null });
    const bad = (error) => Promise.resolve({ data: null, error: { message: error.message, code: error.code, details: null, hint: null, status: error.status } });
    const client = {
      auth: {
        getSession: () => { const s = readSession(); return ok({ session: s && db.users.has(s.user.id) ? s : null }); },
        onAuthStateChange: (cb) => { listeners.add(cb); return { data: { subscription: { unsubscribe: () => listeners.delete(cb) } } }; },
        signInWithPassword: async ({ email, password }) => {
          db.calls.push({ name: 'auth.signIn', email });
          if (db.failNext.has('auth.signIn')) {
            db.failNext.delete('auth.signIn');
            return { data: { user: null, session: null }, error: { message: 'Failed to fetch', status: 0 } };
          }
          const u = [...db.users.values()].find((x) => x.email === email && x.password === password);
          if (!u) return { data: { user: null, session: null }, error: { message: 'Invalid login credentials', status: 400, code: 'invalid_credentials' } };
          const session = { access_token: `tok-${uuid()}`, refresh_token: `ref-${uuid()}`, user: { id: u.id, email: u.email } };
          localStorage.setItem(storageKey, JSON.stringify(session));
          fire('SIGNED_IN', session);
          return { data: { user: session.user, session }, error: null };
        },
        signOut: async (o) => {
          db.calls.push({ name: 'auth.signOut', scope: o?.scope || 'global' });   // supabase-js default: every device
          localStorage.removeItem(storageKey);
          fire('SIGNED_OUT', null);
          return { error: null };
        },
        updateUser: async ({ password }) => {
          const uid = currentUid();
          if (!uid) return { data: null, error: { message: 'Auth session missing!', status: 401 } };
          if (password.length < 6) return { data: null, error: { message: 'Password should be at least 6 characters.', status: 422, code: 'weak_password' } };
          db.users.get(uid).password = password;
          return { data: { user: { id: uid } }, error: null };
        },
        refreshSession: async () => (currentUid() ? { data: { session: readSession() }, error: null } : { data: null, error: { message: 'Invalid Refresh Token', status: 400 } }),
      },
      rpc: (name, args) => {
        const run = () => { try { return ok(runRpc(currentUid(), name, args)); } catch (e) { return bad(e); } };
        if (db.hang.has(name)) { db.calls.push({ name, args, hung: true }); return new Promise(() => {}); }
        if (db.loseReply.has(name)) {
          db.loseReply.delete(name);
          run();                                           // it reached the database…
          return bad(fail('Failed to fetch'));             // …but the answer never made it back
        }
        const wait = db.delay[name];
        if (!wait) return run();
        // like the real database: the answer is as of the moment it was asked, it just arrives late
        const answer = JSON.parse(JSON.stringify(runOrError(() => runRpc(currentUid(), name, args))));
        db.out[name] = (db.out[name] || 0) + 1;
        db.outPeak[name] = Math.max(db.outPeak[name] || 0, db.out[name]);
        return new Promise((r) => setTimeout(() => {
          db.out[name] -= 1;
          r(answer.error ? { data: null, error: answer.error } : { data: answer.data, error: null });
        }, wait));
      },
      from: (table) => {
        const q = { filters: [] };
        const chain = {
          select: () => chain,
          eq: (col, val) => { q.filters.push([col, val]); return chain; },
          maybeSingle: () => {
            const uid = currentUid();
            if (table !== 'profiles') return bad(fail(`fake: table ${table} not supported`));
            if (!uid) return bad(fail('permission denied for table profiles', '42501'));
            const rows = [...db.profiles.values()].filter((p) => canSee(uid, p.id) && q.filters.every(([c, v]) => p[c] === v));
            return ok(rows[0] ? { ...rows[0] } : null);
          },
        };
        return chain;
      },
      channel: (name) => {
        const handlers = [];
        let statusCb = null;
        let subscribed = false;
        const ch = {
          name,
          on: (_kind, filter, cb) => { handlers.push({ filter, cb }); return ch; },
          subscribe: (cb) => { statusCb = cb; subscribed = true; db.channels.add(ch); ch._status(); return ch; },
          _status: () => { if (subscribed && statusCb) setTimeout(() => statusCb(db.live ? 'SUBSCRIBED' : 'CHANNEL_ERROR'), 0); },
          _deliver: (table, type, row) => {
            const uid = currentUid();
            if (!subscribed || !db.live || !uid) return;
            if (table === 'chat_signals' && !isMember(row.conversation_id, uid)) return;   // the read rules
            if (table === 'events' && row.user_id !== uid) return;
            for (const h of handlers) {
              if (h.filter.table !== table || (h.filter.event !== '*' && h.filter.event !== type)) continue;
              setTimeout(() => h.cb({ eventType: type, new: { ...row }, old: {} }), 0);
            }
          },
          _close: () => { subscribed = false; db.channels.delete(ch); },
        };
        return ch;
      },
      removeChannel: (ch) => { ch._close(); return Promise.resolve('ok'); },
    };
    db.clients.add(client);
    return client;
  }
  window.supabase = { createClient, __fake: true };

  /* ---------- the chat-account Edge Function ---------- */
  const realFetch = window.fetch.bind(window);
  window.fetch = async (input, init = {}) => {
    const url = typeof input === 'string' ? input : input.url;
    if (/\/functions\/v1\/chat-push$/.test(url)) {
      // the phone-reminder sender: phones only GET its public key
      db.calls.push({ name: 'fn.push-key', method: init.method || 'GET', cache: init.cache || 'default' });
      let override = null;
      try { override = JSON.parse(sessionStorage.getItem('__fakePushKey') || 'null'); } catch { override = null; }
      const key = override || ('pushKey' in seed ? seed.pushKey : { publicKey: `B${'A'.repeat(86)}`, version: 1 });
      if (!key) return new Response(JSON.stringify({ error: 'Reminders are not set up yet' }), { status: 503, headers: { 'Content-Type': 'application/json' } });
      return new Response(JSON.stringify(key), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    if (!/\/functions\/v1\/chat-account$/.test(url)) return realFetch(input, init);
    const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
    const body = JSON.parse(init.body || '{}');
    db.calls.push({ name: `fn.${body.action}`, body: { ...body, password: body.password ? '***' : undefined } });
    if (db.failNext.has('fn')) { const f = db.failNext.get('fn'); db.failNext.delete('fn'); return reply(f.status || 500, { error: f.message }); }
    if (body.action === 'link_info') {
      let v = null;
      try { v = checkCode(body.code); } catch { v = null; }
      if (!v || v.kind === 'invite') return reply(404, { error: 'This link doesn’t work any more — ask your R5/R4 in the game' });
      if (v.kind === 'alliance') return reply(200, { ok: true, kind: 'alliance', name: v.alliance_name, tag: v.alliance_tag || null, state: v.alliance_state || null, approval: false });
      const g = db.convos.get(v.group_id);
      return reply(200, { ok: true, kind: 'join', name: g.name, tag: g.alliance_tag || null, state: g.alliance_state || null, approval: !!v.requires_approval });
    }
    if (body.action === 'signup') {
      const invite = String(body.invite || '').toUpperCase().replace(/[\s-]/g, '');
      const username = String(body.username || '').trim().toLowerCase();
      if (!/^[A-Z0-9]{8}$/.test(invite)) return reply(400, { error: 'Invite codes are 8 letters and numbers', field: 'invite' });
      if (!/^[a-z0-9_]{3,20}$/.test(username)) return reply(400, { error: 'Usernames are 3–20 characters: lowercase letters, numbers or _', field: 'username' });
      if (/(admin|frostline|moderator|official|support)/.test(username)) return reply(400, { error: 'That username isn’t allowed — pick another', field: 'username' });
      if (String(body.password || '').length < 8) return reply(400, { error: 'Passwords need at least 8 characters', field: 'password' });
      const inv = db.invites.get(invite);
      if (!inv || inv.use_count >= inv.max_uses || inv.revoked_at || (inv.expires_at && Date.parse(inv.expires_at) < Date.now())) return reply(400, { error: 'That invite code is not valid — it may be used, expired or cancelled', field: 'invite' });
      const kind = inv.kind || 'invite';
      if (kind !== 'invite') {
        if (body.join !== true) return reply(400, { error: 'Open the join link on frostline-art.netlify.app', field: 'invite' });
        try { checkCode(invite); } catch (e) { return reply(400, { error: 'This link doesn’t work any more — ask your R5/R4 in the game', field: 'invite' }); }
        if (!String(body.displayName || '').trim()) return reply(400, { error: 'Type your name in WoS', field: 'displayName' });
      }
      if (profileByName(username)) return reply(409, { error: 'That username is taken', field: 'username' });
      const id = addUser({ username, password: body.password, display_name: String(body.displayName || '').trim() || null });
      Object.assign(inv, { used_by: id, used_at: iso(), use_count: inv.use_count + 1 });
      if (kind === 'alliance') { startAlliance(inv, id); return reply(200, { ok: true, username }); }
      if (kind === 'join') {
        if (inv.requires_approval) {
          db.profiles.get(id).pending = true;
          Object.assign(joinReq(inv.group_id, id, true), { status: 'pending', code: inv.code, created_at: iso() });
          notifyLeaders(inv.group_id);
        } else admit(inv.group_id, id, null);
        return reply(200, { ok: true, username });
      }
      if (inv.group_id && db.convos.get(inv.group_id)?.is_group && !isMember(inv.group_id, id)) {
        const t = iso();
        db.members.push({ conversation_id: inv.group_id, user_id: id, role: 'member', joined_at: t, last_read_at: t });
      }
      return reply(200, { ok: true, username });
    }
    const token = String(init.headers?.Authorization || '').replace('Bearer ', '');
    let session = null;
    try { session = JSON.parse(localStorage.getItem('sb-rqfmlniwobkvlenrqfjr-auth-token') || 'null'); } catch { /* none */ }
    if (!session || session.access_token !== token || !db.users.has(session.user.id)) return reply(401, { error: 'Sign in first' });
    if (!isAdmin(session.user.id)) return reply(403, { error: 'Admins only' });
    const target = String(body.userId || '');
    if (target === session.user.id) return reply(400, { error: 'Not on yourself' });
    if (!db.profiles.has(target)) return reply(404, { error: 'No such member' });
    if (db.profiles.get(target).is_admin) return reply(400, { error: 'They are an admin — remove their admin rights first' });
    if (body.action === 'reset_password') {
      if (String(body.password || '').length < 8) return reply(400, { error: 'Passwords need at least 8 characters', field: 'password' });
      db.users.get(target).password = body.password;
      return reply(200, { ok: true });
    }
    if (body.action === 'remove_member') {
      for (const m of db.members.filter((x) => x.user_id === target)) removeMembership(m.conversation_id, target);
      db.pushDevices = db.pushDevices.filter((d) => d.user_id !== target);
      db.reminders = db.reminders.filter((r) => r.user_id !== target);
      db.pushQueue = db.pushQueue.filter((q) => q.user_id !== target);
      db.friendships = db.friendships.filter((f) => f.a !== target && f.b !== target);
      db.blocks = db.blocks.filter((b) => b.blocker !== target && b.blocked !== target);
      // like the foreign keys (on delete set null): nothing is renumbered, no signal goes out
      for (const m of db.messages) {
        if (m.sender_id === target) m.sender_id = null;
        if (m.pinned_by === target) m.pinned_by = null;
        if (m.announced_by === target) m.announced_by = null;
      }
      db.activity = db.activity.filter((a) => a.user_id !== target);     // (the activity rows' foreign key)
      db.profiles.delete(target);
      db.users.delete(target);
      return reply(200, { ok: true });
    }
    return reply(400, { error: 'Unknown action' });
  };

  /* ---------- seed ---------- */
  // seed.persist: keep the backend across page reloads in this tab ("the phone closed the app")
  const PERSIST = '__fakeChatDb';
  const MAPS = ['users', 'profiles', 'invites', 'convos'];
  const LISTS = ['friendships', 'blocks', 'members', 'messages', 'reports', 'events', 'reactions', 'log', 'joinRequests', 'chatEvents', 'pushDevices', 'reminders', 'pushQueue', 'polls'];
  let saved = null;
  if (seed.persist) {
    try { saved = JSON.parse(sessionStorage.getItem(PERSIST) || 'null'); } catch { saved = null; }
    window.addEventListener('pagehide', () => {
      const snap = { nextId: db.nextId, nextSeq: db.nextSeq };
      for (const k of MAPS) snap[k] = [...db[k]];
      for (const k of LISTS) snap[k] = db[k];
      sessionStorage.setItem(PERSIST, JSON.stringify(snap));
    });
  }
  if (saved) {
    for (const k of MAPS) db[k] = new Map(saved[k]);
    for (const k of LISTS) db[k] = saved[k];
    db.nextId = saved.nextId;
    db.nextSeq = saved.nextSeq;
  } else {
    for (const u of seed.users || []) addUser(u);
    for (const code of seed.invites || []) db.addInvite(code);
    for (const [a, b] of seed.friends || []) db.befriend(a, b);
  }
})();
