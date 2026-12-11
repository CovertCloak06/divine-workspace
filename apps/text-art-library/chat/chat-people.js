// Frostline chat — friends, starting chats and groups, settings, the admin screen,
// and sending a gallery piece to a friend.
import { friendlyError, normUsername, USERNAME_RE } from './chat-api.js';
import { h, clear, add, avatar, nameOf, shortTime, field, busy, copyText } from './chat-dom.js';
import { conversationScreen } from './chat-convo.js';
import { artLabel } from './chat-message.js';
import { allianceTitle, joinUrl, joinMessage, groupLogSheet } from './chat-alliance.js';
import { remindersSection } from './chat-reminders.js';

function personMain(p, sub) {
  return h('span', { class: 'chat-person-main' },
    h('span', { class: 'chat-person-name', text: nameOf(p) }),
    h('span', { class: 'chat-person-sub', text: sub ?? `@${p.username}` }));
}

/* ---------------- friends ---------------- */
export function friendsScreen(app) {
  const api = app.api;
  const s = { kind: 'friends', title: 'Friends' };
  const wrap = h('div', { class: 'chat-page' });
  const input = h('input', { class: 'chat-input', placeholder: 'their username', autocomplete: 'off', autocapitalize: 'none', autocorrect: 'off', spellcheck: 'false', maxlength: 21, 'aria-label': 'Friend’s username' });
  const addBtn = h('button', { class: 'chat-btn primary', type: 'submit', text: 'Add' });
  const err = h('div', { class: 'chat-error', role: 'alert' });
  const form = h('form', { class: 'chat-addfriend', novalidate: true }, input, addBtn);
  const lists = h('div');
  s.focus = input;
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    err.textContent = '';
    const u = normUsername(input.value);
    if (!USERNAME_RE.test(u)) { err.textContent = 'Type their username (3–20 letters, numbers or _)'; input.focus(); return; }
    busy(addBtn, async () => {
      try {
        const r = await api.addFriend(u);
        const problem = {
          not_found: 'No member with that username',
          self: 'That’s you! Type a friend’s username.',
          blocked: 'You can’t add this member',
        }[r];
        if (problem) { err.textContent = problem; input.select(); return; }
        input.value = '';
        app.toast({
          requested: `Friend request sent to @${u}`,
          accepted: `You and @${u} are now friends`,
          already_friends: `You’re already friends with @${u}`,
          already_requested: `You already asked @${u} — waiting for them`,
        }[r] || 'Done');
        await app.refreshFriends();
      } catch (e2) { err.textContent = friendlyError(e2); }
    });
  });

  function section(title, rows) {
    if (!rows.length) return null;
    return h('section', { class: 'chat-section' }, h('h3', { class: 'chat-section-title', text: title }), h('div', { class: 'chat-people' }, rows));
  }

  async function act(fn, msg) {
    try { await fn(); if (msg) app.toast(msg); } catch (e) { app.toast(friendlyError(e)); }
    await app.refreshFriends();
  }

  function draw() {
    clear(lists);
    if (!app.loaded.friends) { lists.append(app.loadingNote('friends')); return; }
    const incoming = app.friends.filter((f) => f.status === 'pending' && f.incoming);
    const outgoing = app.friends.filter((f) => f.status === 'pending' && !f.incoming);
    const friends = app.friends.filter((f) => f.status === 'accepted');
    add(lists,
      section('Friend requests', incoming.map((f) => h('div', { class: 'chat-person' }, avatar(f.user_id, nameOf(f), { size: 36 }), personMain(f),
        h('span', { class: 'chat-person-actions' },
          h('button', { class: 'chat-btn small primary', type: 'button', text: 'Accept', onclick: (e) => busy(e.currentTarget, () => act(() => api.respond(f.user_id, true), `You and ${nameOf(f)} are now friends`)) }),
          h('button', { class: 'chat-btn small', type: 'button', text: 'Decline', onclick: (e) => busy(e.currentTarget, () => act(() => api.respond(f.user_id, false))) }))))),
      section('Friends', friends.map((f) => h('div', { class: 'chat-person' }, avatar(f.user_id, nameOf(f), { size: 36 }), personMain(f),
        h('span', { class: 'chat-person-actions' },
          h('button', {
            class: 'chat-btn small primary', type: 'button', text: 'Message',
            onclick: (e) => busy(e.currentTarget, async () => {
              try { const cid = await api.startDm(f.user_id); await app.refreshConvos(); app.ifStillOn(s, () => app.go(conversationScreen, { id: cid })); } catch (err2) { app.toast(friendlyError(err2)); }
            }),
          }),
          h('button', {
            class: 'chat-btn small', type: 'button', 'aria-label': `More for ${nameOf(f)}`, text: '⋯',
            onclick: () => friendMenu(f),
          }))))),
      section('Waiting for them to accept', outgoing.map((f) => h('div', { class: 'chat-person' }, avatar(f.user_id, nameOf(f), { size: 36 }), personMain(f, `@${f.username} · request sent`),
        h('span', { class: 'chat-person-actions' },
          h('button', { class: 'chat-btn small', type: 'button', text: 'Cancel', onclick: (e) => busy(e.currentTarget, () => act(() => api.removeFriend(f.user_id), 'Request cancelled')) }))))),
      section('Blocked', app.blocked.map((b) => h('div', { class: 'chat-person' }, avatar(b.user_id, nameOf(b), { size: 36 }), personMain(b),
        h('span', { class: 'chat-person-actions' },
          h('button', { class: 'chat-btn small', type: 'button', text: 'Unblock', onclick: (e) => busy(e.currentTarget, () => act(() => api.unblock(b.user_id), `${nameOf(b)} is unblocked`)) }))))));
    if (!incoming.length && !outgoing.length && !friends.length && !app.blocked.length) {
      lists.append(h('p', { class: 'chat-dim', text: 'No friends yet. Ask a friend for their Frostline chat username and add it above.' }));
    }
  }

  async function friendMenu(f) {
    const choice = await app.openDialog((done) => ({
      body: [h('p', { class: 'chat-dialog-msg', text: nameOf(f) })],
      buttons: [
        h('button', { class: 'chat-btn', type: 'button', text: 'Remove friend', onclick: () => done('remove') }),
        h('button', { class: 'chat-btn danger', type: 'button', text: 'Block', onclick: () => done('block') }),
        h('button', { class: 'chat-btn', type: 'button', text: 'Cancel', onclick: () => done(null) }),
      ],
      cancelValue: null,
    }));
    if (choice === 'remove') {
      if (await app.confirm(`Remove ${nameOf(f)} from your friends?`, { ok: 'Remove', danger: true })) await act(() => api.removeFriend(f.user_id), 'Removed from friends');
    } else if (choice === 'block') {
      if (await app.confirm(`Block ${nameOf(f)}? They won’t be able to message you or add you.`, { ok: 'Block', danger: true })) await act(() => api.block(f.user_id), `${nameOf(f)} is blocked`);
    }
  }

  wrap.append(
    h('section', { class: 'chat-section' },
      h('h3', { class: 'chat-section-title', text: 'Add a friend' }),
      form, err,
      app.me ? h('p', { class: 'chat-dim chat-small', text: `Your username is @${app.me.username} — share it so friends can add you.` }) : null),
    lists);
  s.body = wrap;
  s.onData = (what) => { if (what === 'friends' || what === 'friends-error') draw(); };
  s.onShow = () => { draw(); app.refreshFriends(); };
  draw();
  return s;
}

/* ---------------- new chat ---------------- */
export function newChatScreen(app) {
  const api = app.api;
  const s = { kind: 'new-chat', title: 'New chat' };
  const wrap = h('div', { class: 'chat-page' });
  function draw() {
    clear(wrap);
    const friends = app.friends.filter((f) => f.status === 'accepted');
    wrap.append(h('button', { class: 'chat-btn primary wide', type: 'button', text: '👥 New group', onclick: () => app.replace(newGroupScreen) }));
    if (!app.loaded.friends) { wrap.append(app.loadingNote('friends')); return; }
    if (!friends.length) {
      wrap.append(h('p', { class: 'chat-dim', text: 'You need a friend to chat with first.' }),
        h('button', { class: 'chat-btn', type: 'button', text: 'Add a friend', onclick: () => app.replace(friendsScreen) }));
      return;
    }
    wrap.append(h('h3', { class: 'chat-section-title', text: 'Message a friend' }));
    const listEl = h('div', { class: 'chat-people' });
    for (const f of friends) {
      listEl.append(h('button', {
        class: 'chat-person chat-pick', type: 'button',
        onclick: (e) => busy(e.currentTarget, async () => {
          try { const cid = await api.startDm(f.user_id); await app.refreshConvos(); app.ifStillOn(s, () => app.replace(conversationScreen, { id: cid })); } catch (err) { app.toast(friendlyError(err)); }
        }),
      }, avatar(f.user_id, nameOf(f), { size: 36 }), personMain(f)));
    }
    wrap.append(listEl);
  }
  s.body = wrap;
  s.onData = (what) => { if (what === 'friends' || what === 'friends-error') draw(); };
  s.onShow = () => { draw(); if (!app.loaded.friends) app.refreshFriends(); };
  draw();
  return s;
}

/* ---------------- new group ---------------- */
export function newGroupScreen(app) {
  const api = app.api;
  const s = { kind: 'new-group', title: 'New group' };
  const chosen = new Set();
  const name = h('input', { class: 'chat-input', maxlength: 40, placeholder: 'e.g. Family', autocomplete: 'off' });
  const createBtn = h('button', { class: 'chat-btn primary wide', type: 'button', text: 'Create group' });
  const err = h('div', { class: 'chat-error', role: 'alert' });
  const listEl = h('div', { class: 'chat-people' });
  s.focus = name;
  function draw() {
    clear(listEl);
    const friends = app.friends.filter((f) => f.status === 'accepted');
    if (!app.loaded.friends) { listEl.append(app.loadingNote('friends')); return; }
    if (!friends.length) { listEl.append(h('p', { class: 'chat-dim', text: 'Add some friends first — groups are made from your friends.' })); return; }
    for (const f of friends) {
      const cb = h('input', { type: 'checkbox', checked: chosen.has(f.user_id), onchange: (e) => { if (e.target.checked) chosen.add(f.user_id); else chosen.delete(f.user_id); } });
      listEl.append(h('label', { class: 'chat-person chat-pick' }, cb, avatar(f.user_id, nameOf(f), { size: 36 }), personMain(f)));
    }
  }
  createBtn.addEventListener('click', () => {
    err.textContent = '';
    if (!name.value.trim()) { err.textContent = 'Give the group a name'; name.focus(); return; }
    if (!chosen.size) { err.textContent = 'Pick at least one friend'; return; }
    busy(createBtn, async () => {
      try {
        const cid = await api.createGroup(name.value.trim(), [...chosen]);
        await app.refreshConvos();
        app.ifStillOn(s, () => app.replace(conversationScreen, { id: cid }));
      } catch (e) { err.textContent = friendlyError(e); }
    });
  });
  s.body = h('div', { class: 'chat-page' }, field('Group name', name), h('h3', { class: 'chat-section-title', text: 'Who’s in it?' }), listEl, err, createBtn);
  s.onData = (what) => { if (what === 'friends' || what === 'friends-error') draw(); };
  s.onShow = () => { draw(); if (!app.loaded.friends) app.refreshFriends(); };
  draw();
  return s;
}

/* ---------------- settings ---------------- */
export function settingsScreen(app) {
  const api = app.api;
  const s = { kind: 'settings', title: 'Settings' };
  const me = app.me;
  const disp = h('input', { class: 'chat-input', maxlength: 40, value: me.display_name || '', placeholder: me.username, autocomplete: 'nickname' });
  const saveName = h('button', { class: 'chat-btn primary', type: 'button', text: 'Save name' });
  saveName.addEventListener('click', () => busy(saveName, async () => {
    try { await api.setDisplayName(disp.value); await api.loadProfile(); app.toast('Name saved'); } catch (e) { app.toast(friendlyError(e)); }
  }));
  const pw1 = h('input', { class: 'chat-input', type: 'password', autocomplete: 'new-password', minlength: 8 });
  const pw2 = h('input', { class: 'chat-input', type: 'password', autocomplete: 'new-password', minlength: 8 });
  const pwErr = h('div', { class: 'chat-error', role: 'alert' });
  const savePw = h('button', { class: 'chat-btn primary', type: 'button', text: 'Change password' });
  savePw.addEventListener('click', () => {
    pwErr.textContent = '';
    if (pw1.value.length < 8) { pwErr.textContent = 'Passwords need at least 8 characters'; pw1.focus(); return; }
    if (new TextEncoder().encode(pw1.value).length > 72) { pwErr.textContent = 'That password is too long'; return; }
    if (pw1.value !== pw2.value) { pwErr.textContent = 'The two passwords don’t match'; pw2.focus(); return; }
    busy(savePw, async () => {
      try { await api.changePassword(pw1.value); pw1.value = ''; pw2.value = ''; app.toast('Password changed'); } catch (e) { pwErr.textContent = friendlyError(e); }
    });
  });
  const signOut = h('button', {
    class: 'chat-btn danger wide', type: 'button', text: 'Sign out of chat',
    onclick: async () => {
      if (!(await app.confirm('Sign out of chat on this device?', { ok: 'Sign out' }))) return;
      const uid = app.me?.id;
      await api.signOut();
      app.onSignedOut({ deliberate: true, uid });
      app.toast('Signed out');
    },
  });
  s.body = h('div', { class: 'chat-page' },
    h('section', { class: 'chat-section' },
      h('h3', { class: 'chat-section-title', text: 'You' }),
      h('p', { class: 'chat-dim', text: `Username: @${me.username}` }),
      field('Name shown in chats', disp), saveName),
    remindersSection(app),
    h('section', { class: 'chat-section' },
      h('h3', { class: 'chat-section-title', text: 'Password' }),
      field('New password', pw1, 'At least 8 characters.'), field('Type it again', pw2), pwErr, savePw),
    me.is_admin ? h('section', { class: 'chat-section' },
      h('h3', { class: 'chat-section-title', text: 'Admin' }),
      h('p', { class: 'chat-dim', text: 'Make invite codes, help members with passwords, and handle reports.' }),
      h('button', { class: 'chat-btn primary', type: 'button', text: '🛡 Open admin', onclick: () => app.go(adminScreen) })) : null,
    h('section', { class: 'chat-section' }, signOut));
  return s;
}

/* ---------------- admin ---------------- */
const INVITE_DAYS = [[1, '1 day'], [7, '7 days'], [14, '14 days'], [30, '30 days'], [0, 'Never']];
const INVITE_USES = [[1, '1 person'], [5, 'up to 5 people'], [25, 'up to 25 people'], [100, 'up to 100 people']];
const prettyCode = (c) => `${c.slice(0, 4)}-${c.slice(4)}`;

export function inviteMessage(code) {
  return `You're invited to Frostline chat! Open https://frostline-art.netlify.app, open the menu (☰ top left), tap "I have a code" and enter this code: ${prettyCode(code)}`;
}

export function adminScreen(app, { tab = 'invites' } = {}) {
  const api = app.api;
  const s = { kind: 'admin', title: 'Admin' };
  const tabs = h('div', { class: 'chat-seg', role: 'tablist' });
  const pane = h('div', { class: 'chat-admin-pane' });

  const tabBtn = (id, label) => h('button', { class: 'chat-seg-btn', type: 'button', role: 'tab', 'aria-selected': String(tab === id), text: label, onclick: () => { tab = id; draw(); } });

  let ticket = 0;
  /** Paint the pane only if this is still the newest request for the tab on screen. */
  const paint = (t, ...nodes) => { if (t === ticket) clear(pane).append(...nodes.filter(Boolean)); };
  function draw() {
    const t = ++ticket;
    clear(tabs).append(tabBtn('invites', 'Invites'), tabBtn('alliances', 'Alliances'), tabBtn('members', 'Members'), tabBtn('reports', 'Reports'), tabBtn('room', 'Room'));
    clear(pane).append(h('p', { class: 'chat-dim', text: 'Loading…' }));
    ({ invites: drawInvites, alliances: drawAlliances, members: drawMembers, reports: drawReports, room: drawRoom })[tab](t).catch((e) => {
      paint(t, h('p', { class: 'chat-error', text: friendlyError(e) }));
    });
  }

  async function drawInvites(t) {
    const note = h('input', { class: 'chat-input', maxlength: 80, placeholder: 'Who is it for? (optional)' });
    const days = h('select', { class: 'chat-input', 'aria-label': 'Expires' }, INVITE_DAYS.map(([d, l]) => h('option', { value: String(d), text: `Expires: ${l}`, selected: d === 14 })));
    const uses = h('select', { class: 'chat-input', 'aria-label': 'Who can use it' }, INVITE_USES.map(([n, l]) => h('option', { value: String(n), text: `For ${l}`, selected: n === 1 })));
    const make = h('button', { class: 'chat-btn primary wide', type: 'button', text: 'Make an invite code' });
    const result = h('div');
    make.addEventListener('click', () => busy(make, async () => {
      try {
        const n = Number(uses.value);
        const code = await api.createInvite(note.value.trim(), Number(days.value), n);
        note.value = '';
        const copyBtn = h('button', { class: 'chat-btn primary', type: 'button', text: 'Copy invite message' });
        copyBtn.addEventListener('click', async () => { await copyText(inviteMessage(code)); app.toast('Invite copied — paste it to your friend'); });
        clear(result).append(h('div', { class: 'chat-invite-card' },
          h('div', { class: 'chat-dim', text: n === 1 ? 'New invite code (works once):' : `New invite code (works for up to ${n} people):` }),
          h('div', { class: 'chat-invite-code', text: prettyCode(code) }),
          copyBtn));
        await listInvites();
      } catch (e) { app.toast(friendlyError(e)); }
    }));
    const listEl = h('div', { class: 'chat-people' });
    async function listInvites() {
      const rows = await api.invites();
      clear(listEl);
      if (!rows.length) { listEl.append(h('p', { class: 'chat-dim', text: 'No invites yet.' })); return; }
      const now = Date.now();
      for (const r of rows) {
        const expired = r.expires_at && Date.parse(r.expires_at) < now;
        const max = Number(r.max_uses || 1);
        const used = Number(r.use_count || 0);
        const usedUp = used >= max;
        const usage = max === 1
          ? (usedUp ? `used by @${r.used_by_username || 'removed member'}` : 'unused')
          : `used ${used} of ${max}${usedUp ? ' (full)' : ''}`;
        const status = r.revoked_at ? `cancelled · ${usage}` : expired ? `expired · ${usage}`
          : usedUp ? usage
            : r.expires_at ? `${usage} · expires ${shortTime(r.expires_at)}` : `${usage} · never expires`;
        const open = !usedUp && !r.revoked_at && !expired;
        listEl.append(h('div', { class: 'chat-person' },
          h('span', { class: 'chat-person-main' },
            h('span', { class: 'chat-person-name chat-mono', text: prettyCode(r.code) }),
            h('span', { class: 'chat-person-sub', text: `${status}${r.note ? ` · ${r.note}` : ''}` })),
          open ? h('span', { class: 'chat-person-actions' },
            h('button', { class: 'chat-btn small', type: 'button', text: 'Copy', onclick: async () => { await copyText(inviteMessage(r.code)); app.toast('Invite copied'); } }),
            h('button', {
              class: 'chat-btn small danger', type: 'button', text: 'Cancel',
              onclick: async () => {
                if (!(await app.confirm(`Cancel invite ${prettyCode(r.code)}? It will stop working.`, { ok: 'Cancel invite', cancel: 'Keep', danger: true }))) return;
                try { await api.revokeInvite(r.code); await listInvites(); } catch (e) { app.toast(friendlyError(e)); }
              },
            })) : null));
      }
    }
    await listInvites();
    paint(t,
      h('section', { class: 'chat-section' }, h('h3', { class: 'chat-section-title', text: 'Invite someone' }), field('Note', note), days, uses, make, result),
      h('section', { class: 'chat-section' }, h('h3', { class: 'chat-section-title', text: 'Invite codes' }), listEl));
  }

  /** How much of the free Supabase plan is used, in plain words. */
  async function drawRoom(t) {
    const c = await api.capacity();
    if (!c) { paint(t, h('p', { class: 'chat-dim', text: 'No numbers yet.' })); return; }
    const mb = (b) => Math.round(Number(b) / 1048576);
    const pct = (a, b) => Math.min(100, Math.round((Number(a) / Math.max(1, Number(b))) * 100));
    const meter = (label, used, limit, words) => {
      const p = pct(used, limit);
      return h('div', { class: 'chat-meter' },
        h('div', { class: 'chat-meter-head' }, h('span', { text: label }), h('span', { class: p >= 80 ? 'chat-meter-hot' : 'chat-dim', text: `${p}%` })),
        h('div', { class: 'chat-meter-bar', role: 'meter', 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': String(p), 'aria-label': label },
          h('span', { style: `width:${Math.max(2, p)}%`, class: p >= 80 ? 'is-hot' : '' })),
        h('div', { class: 'chat-hint', text: words }));
    };
    const CONNECTIONS = 200;   // the free plan: phones getting instant updates at the same moment
    const db = pct(c.db_bytes, c.db_limit_bytes);
    const conn = pct(c.members, CONNECTIONS);
    // the live-updates figure is a worst case (everyone online all the time), so it does
    // not drive the verdict; storage and "everyone online at once" do
    const worst = Math.max(db, conn);
    const verdict = worst < 50 ? 'Plenty of room. The free plan is comfortable.'
      : worst < 80 ? 'Getting fuller — fine for now, keep an eye on it.'
        : 'Close to the free plan’s limit. Ask Claude about options before adding another alliance.';
    const ping = c.last_ping ? shortTime(c.last_ping) : 'not yet (starts once the site is live)';
    paint(t,
      h('section', { class: 'chat-section' },
        h('h3', { class: 'chat-section-title', text: 'Room left on the free plan' }),
        h('p', { class: worst >= 80 ? 'chat-error' : 'chat-note', text: verdict }),
        meter('Storage', c.db_bytes, c.db_limit_bytes, `${mb(c.db_bytes)} MB of ${mb(c.db_limit_bytes)} MB (about 50 MB of it is Supabase's own setup)`),
        meter('Phones online at once (if every member opened chat together)', c.members, CONNECTIONS,
          `${c.members} members; up to ${CONNECTIONS} phones get instant updates at the same moment — any more still get their messages, checked every few seconds. Phones in the background let go after a couple of minutes.`),
        meter('Live updates (worst case, last 30 days)', c.deliveries_30d, c.deliveries_limit,
          `${Number(c.deliveries_30d).toLocaleString()} of ${Number(c.deliveries_limit).toLocaleString()} a month if every member were online all the time (new messages only). The real count is in Supabase → Usage → Realtime messages.`)),
      h('section', { class: 'chat-section' },
        h('h3', { class: 'chat-section-title', text: 'Chat in numbers' }),
        h('p', { text: `${c.members} members · ${c.groups} groups · ${c.chats} chats in all · biggest group ${c.largest_group} people` }),
        h('p', { class: 'chat-dim', text: `${Number(c.messages_30d).toLocaleString()} messages in the last 30 days.` }),
        h('p', { class: 'chat-dim', text: `Daily keep-awake check (stops the free plan pausing): last ${ping}.` })),
      // (a database before the reminders update has no such numbers)
      c.push_devices === undefined || c.push_devices === null ? null : h('section', { class: 'chat-section rm-room' },
        h('h3', { class: 'chat-section-title', text: 'Phone reminders' }),
        h('p', { text: `${Number(c.push_devices)} ${Number(c.push_devices) === 1 ? 'phone has' : 'phones have'} reminders on.` }),
        h('p', { class: 'chat-dim', text: `Last 7 days: ${Number(c.push_sent_7d).toLocaleString()} sent, ${Number(c.push_failed_7d).toLocaleString()} could not be delivered.` }),
        Number(c.push_dropped_7d) > 0
          ? h('p', { class: 'chat-dim', text: `${Number(c.push_dropped_7d).toLocaleString()} reminders were skipped in the last 7 days: one person had more than 40 in the same hour.` })
          : null,
        Number(c.push_bad_token_24h) > 0
          ? h('p', { class: 'chat-error', text: `${Number(c.push_bad_token_24h)} calls to the reminder sender with a wrong key in the last day. If this keeps growing, ask Claude to check it.` })
          : null));
  }

  async function drawMembers(t) {
    const rows = await api.members();
    const me = app.me.id;
    const admins = rows.filter((r) => r.is_admin).length;
    const listEl = h('div', { class: 'chat-people' });
    for (const m of rows) {
      const self = m.id === me;
      const actions = h('span', { class: 'chat-person-actions' });
      if (!self) {
        actions.append(h('button', {
          class: 'chat-btn small', type: 'button', text: 'Password',
          onclick: async () => {
            const pw = await app.prompt(`Give @${m.username} a new password. They’ll be signed out and can change it in their settings.`, {
              ok: 'Set password', type: 'text', placeholder: 'At least 8 characters', maxlength: 72, autocomplete: 'new-password',
              validate: (v) => (v.length < 8 ? 'At least 8 characters' : null),
            });
            if (pw === null) return;
            try { await api.adminAccount('reset_password', { userId: m.id, password: pw }); app.toast(`Done — tell @${m.username} their new password`); } catch (e) { app.toast(friendlyError(e)); }
          },
        }));
      }
      if (!(self && m.is_admin && admins <= 1)) actions.append(h('button', {   // the last admin stays
        class: 'chat-btn small', type: 'button', text: m.is_admin ? 'Remove admin' : 'Make admin',
        onclick: async () => {
          const ok = await app.confirm(m.is_admin ? `Remove admin rights from @${m.username}?` : `Make @${m.username} an admin? Admins can make invites, reset passwords and remove members.`, { ok: m.is_admin ? 'Remove admin' : 'Make admin' });
          if (!ok) return;
          try { await api.setAdmin(m.id, !m.is_admin); if (self) await api.loadProfile(); draw(); } catch (e) { app.toast(friendlyError(e)); }
        },
      }));
      if (!self) {
        actions.append(h('button', {
          class: 'chat-btn small danger', type: 'button', text: 'Remove',
          onclick: async () => {
            if (!(await app.confirm(`Remove @${m.username} from Frostline chat? Their login stops working, they leave every chat, and their old messages stay without a name.`, { ok: 'Remove member', danger: true }))) return;
            try { await api.adminAccount('remove_member', { userId: m.id }); app.toast(`@${m.username} was removed`); draw(); } catch (e) { app.toast(friendlyError(e)); }
          },
        }));
      }
      listEl.append(h('div', { class: 'chat-person chat-person-wrap' }, avatar(m.id, nameOf(m), { size: 36 }),
        personMain(m, `@${m.username}${m.is_admin ? ' · admin' : ''}${m.pending ? ' · waiting to be let into an alliance' : ''}${self ? ' · you' : ''}`), actions));
    }
    paint(t, h('section', { class: 'chat-section' }, h('h3', { class: 'chat-section-title', text: `Members (${rows.length})` }), listEl));
  }

  /* Alliances: start one (a one-use code for its R5 — you never join it), see them all,
     and fix the rare problem (set the R5, read the log, stop being an alliance). */
  async function drawAlliances(t) {
    const nameIn = h('input', { class: 'chat-input', maxlength: 40, placeholder: 'Alliance name (as in WoS)', 'aria-label': 'Alliance name' });
    const tagIn = h('input', { class: 'chat-input chat-tag-input', maxlength: 3, placeholder: 'Tag', 'aria-label': 'Alliance tag (3 letters or numbers)', autocapitalize: 'off', spellcheck: 'false' });
    const stateIn = h('input', { class: 'chat-input chat-tag-input', maxlength: 5, placeholder: 'State #', inputmode: 'numeric', 'aria-label': 'State number' });
    const make = h('button', { class: 'chat-btn primary wide', type: 'button', text: 'Make a code for its R5' });
    const result = h('div');
    const codeCard = (code, info, lead) => {
      const card = h('div', { class: 'chat-invite-card' },
        h('div', { class: 'chat-dim', text: lead }),
        h('div', { class: 'chat-invite-code', text: `${code.slice(0, 4)}-${code.slice(4)}` }),
        h('div', { class: 'chat-info-actions' },
          h('button', { class: 'chat-btn primary', type: 'button', text: '📋 Copy message', onclick: async () => { await copyText(joinMessage(code, info).replace(/^Join/, 'Start')); app.toast('Copied — send it to the R5'); } }),
          h('button', { class: 'chat-btn', type: 'button', text: 'Copy link', onclick: async () => { await copyText(joinUrl(code)); app.toast('Link copied'); } })));
      return card;
    };
    make.addEventListener('click', () => busy(make, async () => {
      const name = nameIn.value.trim();
      const tag = tagIn.value.trim();
      const st = stateIn.value.trim();
      if (!name) { app.toast('Give the alliance a name'); nameIn.focus(); return; }
      if (tag && !/^[A-Za-z0-9]{3}$/.test(tag)) { app.toast('A tag is 3 letters or numbers'); tagIn.focus(); return; }
      if (st && !/^\d{1,5}$/.test(st)) { app.toast('A state is a number'); stateIn.focus(); return; }
      try {
        const code = await api.createAlliance(name, tag, st ? Number(st) : null);
        nameIn.value = ''; tagIn.value = ''; stateIn.value = '';
        clear(result).append(codeCard(code, { name, tag }, 'Send this to the alliance’s R5 (works once, for 30 days). Whoever uses it becomes R5:'));
        await listAlliances();
      } catch (e) { app.toast(friendlyError(e)); }
    }));
    const listEl = h('div', { class: 'chat-people' });
    let members = null;
    async function memberByUsername(u) {
      if (!members) members = await api.members();
      return members.find((m) => m.username === normUsername(u)) || null;
    }
    async function listAlliances() {
      const rows = await api.alliances();
      clear(listEl);
      if (!rows.length) { listEl.append(h('p', { class: 'chat-dim', text: 'No alliances yet.' })); return; }
      for (const a of rows) {
        if (a.start_code) {
          listEl.append(h('div', { class: 'chat-person chat-person-wrap' },
            personMain({ display_name: allianceTitle(a), username: '' }, `waiting for its R5 · code ${a.start_code.slice(0, 4)}-${a.start_code.slice(4)} · until ${shortTime(a.start_expires_at)}`),
            h('span', { class: 'chat-person-actions' },
              h('button', { class: 'chat-btn small', type: 'button', text: 'Copy', onclick: async () => { await copyText(joinMessage(a.start_code, a).replace(/^Join/, 'Start')); app.toast('Copied'); } }),
              h('button', { class: 'chat-btn small danger', type: 'button', text: 'Cancel', onclick: async () => { try { await api.revokeInvite(a.start_code); await listAlliances(); } catch (e) { app.toast(friendlyError(e)); } } }))));
          continue;
        }
        const facts = [`R5 ${a.owner_name || a.owner_username || '—'}${a.owner_username ? ` (@${a.owner_username})` : ''}`, `${a.members} people`,
          a.link_live ? 'join link on' : 'no join link', a.waiting ? `${a.waiting} waiting` : null].filter(Boolean).join(' · ');
        listEl.append(h('div', { class: 'chat-person chat-person-wrap chat-alliance-row' },
          personMain({ display_name: allianceTitle(a), username: '' }, facts),
          a.owner_changed_auto_at ? h('span', { class: 'chat-flag', text: `⚠ R5 changed automatically on ${shortTime(a.owner_changed_auto_at)} (the old R5’s account was removed)` }) : null,
          h('span', { class: 'chat-person-actions' },
            h('button', {
              class: 'chat-btn small', type: 'button', text: 'Set R5',
              onclick: async () => {
                const u = await app.prompt(`Who should be R5 of ${allianceTitle(a)}? Type their sign-in name (they must be in the alliance). The old R5 becomes an R4.`, { ok: 'Set R5', placeholder: 'sign-in name', maxlength: 21 });
                if (u === null) return;
                try {
                  const m = await memberByUsername(u);
                  if (!m) { app.toast('No member with that sign-in name'); return; }
                  await api.setOwner(a.id, m.id);
                  app.toast(`@${m.username} is now R5`);
                  await listAlliances();
                } catch (e) { app.toast(friendlyError(e)); }
              },
            }),
            h('button', { class: 'chat-btn small', type: 'button', text: 'Log', onclick: () => groupLogSheet(app, a.id) }),
            h('button', {
              class: 'chat-btn small danger', type: 'button', text: 'Stop',
              onclick: async () => {
                if (!(await app.confirm(`Stop ${allianceTitle(a)} being an alliance? The group stays, but its join link stops and nobody is left waiting.`, { ok: 'Stop', danger: true }))) return;
                try { await api.stopAlliance(a.id); await listAlliances(); } catch (e) { app.toast(friendlyError(e)); }
              },
            }))));
      }
    }
    await listAlliances();
    paint(t,
      h('section', { class: 'chat-section' },
        h('h3', { class: 'chat-section-title', text: 'Start an alliance' }),
        h('p', { class: 'chat-dim', text: 'You make one code for its R5. They (or an existing member) use it and become R5 — you don’t join. After that, its R5/R4 run it: join link, letting people in, ranks.' }),
        nameIn, h('div', { class: 'chat-tag-row' }, tagIn, stateIn), make, result),
      h('section', { class: 'chat-section' }, h('h3', { class: 'chat-section-title', text: 'Alliances' }), listEl));
  }

  async function drawReports(t) {
    const rows = await api.reports();
    const listEl = h('div', { class: 'chat-reports' });
    if (!rows.length) listEl.append(h('p', { class: 'chat-dim', text: 'No reports. 🎉' }));
    for (const r of rows) {
      const actions = h('div', { class: 'chat-person-actions' });
      if (r.message_id && !r.message_deleted && (r.message_body || r.message_art_title)) {
        actions.append(h('button', {
          class: 'chat-btn small danger', type: 'button', text: 'Delete message',
          onclick: async () => {
            if (!(await app.confirm('Delete the reported message for everyone?', { ok: 'Delete', danger: true }))) return;
            try { await api.adminDeleteMessage(r.message_id); draw(); } catch (e) { app.toast(friendlyError(e)); }
          },
        }));
      }
      if (!r.resolved_at) {
        actions.append(h('button', { class: 'chat-btn small', type: 'button', text: 'Mark done', onclick: async () => { try { await api.resolveReport(r.id); draw(); } catch (e) { app.toast(friendlyError(e)); } } }));
      }
      // wos135: a report keeps only the art's title — no art to check against the gallery — so
      // until this device has confirmed the 18+ check it is just "🎨 Art"
      const what = r.message_id
        ? (r.message_deleted ? '(message deleted)' : r.message_body || (r.message_art_title ? artLabel({ art_title: r.message_art_title }, !app.adultOk()) : '(message gone)'))
        : '(about the member)';
      listEl.append(h('div', { class: `chat-report${r.resolved_at ? ' is-done' : ''}` },
        h('div', { class: 'chat-report-head', text: `@${r.reporter_username || 'someone'} reported @${r.reported_username || 'a removed member'} · ${shortTime(r.created_at)}${r.resolved_at ? ' · done' : ''}` }),
        r.reason ? h('div', { class: 'chat-report-reason', text: `“${r.reason}”` }) : null,
        h('div', { class: 'chat-report-msg', text: what }),
        actions));
    }
    paint(t, listEl);
  }

  s.body = h('div', { class: 'chat-page' }, tabs, pane);
  s.onShow = draw;        // also runs when the screen first opens
  return s;
}

/* ---------------- send a gallery piece ---------------- */
export function shareScreen(app, { art }) {
  const api = app.api;
  const s = { kind: 'share', title: 'Send art' };
  const listEl = h('div', { class: 'chat-people' });
  const preview = h('pre', { class: 'cm-art-pre chat-share-pre', text: art.art });

  async function sendTo(getConvoId, btn) {
    await busy(btn, async () => {
      try {
        const cid = await getConvoId();
        await api.send(cid, null, { id: art.id, title: art.title, art: art.art });
        app.rememberArt(art.id);
        await app.refreshConvos();
        app.ifStillOn(s, () => app.replace(conversationScreen, { id: cid }));
        app.toast('Sent!');
      } catch (e) { app.toast(friendlyError(e)); }
    });
  }

  function draw() {
    clear(listEl);
    if (!app.loaded.convos) { listEl.append(app.loadingNote('convos')); return; }
    if (!app.loaded.friends) { listEl.append(app.loadingNote('friends')); return; }
    const dmWith = new Set(app.convos.filter((c) => !c.is_group && c.other_user).map((c) => c.other_user));
    // (not a group where only the owner/R5 and leaders/R4 write, when you are a member there)
    const chats = app.convos.filter((c) => app.mayWrite(c));
    const friendsNoChat = app.friends.filter((f) => f.status === 'accepted' && !dmWith.has(f.user_id));
    if (!chats.length && !friendsNoChat.length) {
      listEl.append(h('p', { class: 'chat-dim', text: 'Add a friend first, then you can send them art.' }),
        h('button', { class: 'chat-btn primary', type: 'button', text: 'Add a friend', onclick: () => app.replace(friendsScreen) }));
      return;
    }
    for (const c of chats) {
      const name = app.convoName(c);
      listEl.append(h('button', { class: 'chat-person chat-pick', type: 'button', onclick: (e) => sendTo(async () => c.id, e.currentTarget) },
        avatar(c.is_group ? c.id : c.other_user, name, { group: c.is_group, size: 36 }),
        h('span', { class: 'chat-person-main' }, h('span', { class: 'chat-person-name', text: name }), h('span', { class: 'chat-person-sub', text: c.is_group ? `Group · ${c.member_count} people` : `@${c.other_username}` })),
        h('span', { class: 'chat-send-hint', 'aria-hidden': 'true', text: 'Send ➤' })));
    }
    for (const f of friendsNoChat) {
      listEl.append(h('button', { class: 'chat-person chat-pick', type: 'button', onclick: (e) => sendTo(() => api.startDm(f.user_id), e.currentTarget) },
        avatar(f.user_id, nameOf(f), { size: 36 }), personMain(f), h('span', { class: 'chat-send-hint', 'aria-hidden': 'true', text: 'Send ➤' })));
    }
  }
  s.body = h('div', { class: 'chat-page' },
    h('div', { class: 'chat-share-head' }, h('div', { class: 'chat-share-title', text: `🎨 ${art.title || 'Art'}` }), preview),
    h('h3', { class: 'chat-section-title', text: 'Send to…' }),
    listEl);
  s.onData = () => draw();
  s.onShow = () => { draw(); app.refreshAll(); };
  draw();
  return s;
}

