// Frostline chat — one conversation (messages + composer), its info page, and adding
// people to a group.
import { friendlyError } from './chat-api.js';
import { h, clear, avatar, nameOf, messageTime, busy, copyText } from './chat-dom.js';
import { iconBtn, homeScreen } from './chat-ui.js';

const PAGE = 50;
const isCoarse = () => !!(window.matchMedia?.('(pointer: coarse)').matches);

function dayLabel(iso) {
  const d = new Date(iso);
  const now = new Date();
  const y = new Date(now); y.setDate(now.getDate() - 1);
  const same = (a, b) => a.toDateString() === b.toDateString();
  if (same(d, now)) return 'Today';
  if (same(d, y)) return 'Yesterday';
  return d.toLocaleDateString([], { weekday: 'long', month: 'short', day: 'numeric', ...(d.getFullYear() !== now.getFullYear() ? { year: 'numeric' } : {}) });
}

export function conversationScreen(app, { id }) {
  const api = app.api;
  const me = app.me.id;
  const s = { kind: 'conversation', convoId: id, title: app.convoName(app.convos.find((c) => c.id === id)) };
  let people = new Map();
  let msgs = [];                 // oldest → newest
  let hasMore = false;
  let gone = false;              // removed from this chat
  let openActions = null;
  let loaded = false;
  let savedScroll = null;        // where you were when you left this screen
  let lastSeq = 0;               // every change up to this change number is on screen
  let polling = false;
  let pollAgain = false;

  const convo = () => app.convos.find((c) => c.id === id) || null;
  const list = h('div', { class: 'cm-list' });
  const olderBtn = h('button', { class: 'chat-btn small cm-older', type: 'button', text: 'Show earlier messages', hidden: true, onclick: () => loadOlder() });
  const scroller = h('div', { class: 'cm-scroll', role: 'log', 'aria-label': 'Messages' }, olderBtn, list);
  const notice = h('div', { class: 'cm-notice', hidden: true });
  const input = h('textarea', { class: 'cm-input', rows: 1, maxlength: 2000, placeholder: 'Message', 'aria-label': 'Message', enterkeyhint: isCoarse() ? 'enter' : 'send' });
  const sendBtn = h('button', { class: 'cm-send', type: 'submit', 'aria-label': 'Send', title: 'Send' }, h('span', { 'aria-hidden': 'true', text: '➤' }));
  // keep the keyboard open on phones: tapping Send must not take focus from the box
  sendBtn.addEventListener('pointerdown', (e) => e.preventDefault());
  const composer = h('form', { class: 'cm-composer' }, input, sendBtn);
  composer.addEventListener('submit', (e) => { e.preventDefault(); send(); });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && !isCoarse()) { e.preventDefault(); send(); }
  });
  input.addEventListener('input', autosize);
  s.focus = input;
  s.actions = [iconBtn('ⓘ', 'Chat info', () => app.go(conversationInfoScreen, { id }), { cls: 'cm-info-btn' })];
  s.body = h('div', { class: 'cm-wrap' }, scroller, notice, composer);

  function autosize() {
    input.style.height = 'auto';
    input.style.height = `${Math.min(input.scrollHeight, 132)}px`;
  }
  const nearBottom = () => scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < 80;
  const toBottom = () => { scroller.scrollTop = scroller.scrollHeight; };

  function setPeople(rows) {
    people = new Map(rows.map((p) => [p.user_id, p]));
  }

  const seqOf = (m) => (m.seq === undefined || m.seq === null ? -1 : Number(m.seq));

  /** Merge rows (any order) into msgs; true when anything visible changed. A row with a
   *  higher change number replaces the one shown. With `changesOnly`, older history that
   *  is not on screen yet is ignored (it loads with "Show earlier messages"). */
  function merge(rows, { changesOnly = false } = {}) {
    let changed = false;
    const byId = new Map(msgs.map((m) => [m.id, m]));
    const oldest = msgs.length ? msgs[0].id : Number.POSITIVE_INFINITY;
    for (const r of rows) {
      const row = { ...r, id: Number(r.id) };
      if (seqOf(row) > lastSeq) lastSeq = seqOf(row);
      const old = byId.get(row.id);
      if (!old) {
        if (changesOnly && row.id < oldest && hasMore) continue;
        byId.set(row.id, row);
        changed = true;
        continue;
      }
      if (seqOf(row) > seqOf(old) || !!old.deleted_at !== !!row.deleted_at) {
        byId.set(row.id, { ...old, ...row, sender_username: row.sender_username ?? old.sender_username, sender_display_name: row.sender_display_name ?? old.sender_display_name });
        changed = true;
      }
    }
    if (changed) msgs = [...byId.values()].sort((a, b) => a.id - b.id);
    return changed;
  }

  function senderOf(m) {
    return people.get(m.sender_id) || (m.sender_username ? { username: m.sender_username, display_name: m.sender_display_name } : null);
  }

  function artBlock(m) {
    const copyBtn = h('button', { class: 'chat-btn small cm-art-copy', type: 'button', text: '📋 Copy art' });
    copyBtn.addEventListener('click', (e) => { e.stopPropagation(); app.copyArt(m.art_text, copyBtn); });
    const canOpen = m.art_id && typeof app.host.hasPiece === 'function' && app.host.hasPiece(m.art_id);
    return h('div', { class: 'cm-art' },
      h('div', { class: 'cm-art-title', text: `🎨 ${m.art_title || 'Art'}` }),
      h('pre', { class: 'cm-art-pre', text: m.art_text }),
      h('div', { class: 'cm-art-actions' }, copyBtn,
        canOpen ? h('button', { class: 'chat-btn small', type: 'button', text: 'Open in gallery', onclick: (e) => { e.stopPropagation(); app.close(); app.host.openPiece(m.art_id); } }) : null));
  }

  function actionsFor(m, el) {
    const mine = m.sender_id === me;
    const row = h('div', { class: 'cm-actions' });
    if (m.body) {
      row.append(h('button', { class: 'chat-btn small', type: 'button', text: 'Copy text', onclick: async (e) => { e.stopPropagation(); await copyText(m.body); app.toast('Copied'); closeActions(); } }));
    }
    if (mine) {
      row.append(h('button', {
        class: 'chat-btn small danger', type: 'button', text: 'Delete',
        onclick: async (e) => {
          e.stopPropagation();
          if (!(await app.confirm('Delete this message for everyone?', { ok: 'Delete', danger: true }))) return;
          try { await api.deleteMessage(m.id); merge([{ ...m, deleted_at: new Date().toISOString(), body: null, art_text: null, art_title: null, art_id: null }]); draw(); }
          catch (err) { app.toast(friendlyError(err)); }
        },
      }));
    } else {
      row.append(h('button', {
        class: 'chat-btn small', type: 'button', text: 'Report',
        onclick: async (e) => {
          e.stopPropagation();
          const reason = await app.prompt('Report this message to the admins? Add a short reason if you like.', { ok: 'Report', placeholder: 'Reason (optional)', maxlength: 300 });
          if (reason === null) return;
          try { await api.report({ messageId: m.id, reason }); app.toast('Reported — thank you'); closeActions(); }
          catch (err) { app.toast(friendlyError(err)); }
        },
      }));
    }
    el.append(row);
    return row;
  }

  function closeActions() {
    if (openActions) { openActions.remove(); openActions = null; }
  }

  function msgEl(m, prev) {
    const mine = m.sender_id === me;
    const blocked = !mine && m.sender_id && app.blockedIds.has(m.sender_id);
    const c = convo();
    const gap = prev ? (new Date(m.created_at) - new Date(prev.created_at)) / 60000 : Number.POSITIVE_INFINITY;
    const showName = c?.is_group && !mine && (!prev || prev.sender_id !== m.sender_id || gap > 10);
    const bubble = h('div', { class: 'cm-bubble' });
    if (m.deleted_at) bubble.append(h('span', { class: 'cm-deleted', text: 'Message deleted' }));
    else if (blocked) bubble.append(h('span', { class: 'cm-deleted', text: 'Message from someone you blocked' }));
    else {
      if (m.body) bubble.append(h('div', { class: 'cm-text', text: m.body }));
      if (m.art_text) bubble.append(artBlock(m));
    }
    const el = h('div', { class: `cm-msg ${mine ? 'mine' : 'theirs'}${m.art_text && !m.deleted_at && !blocked ? ' has-art' : ''}`, dataset: { id: String(m.id) } },
      showName ? h('div', { class: 'cm-sender', text: nameOf(senderOf(m)) }) : null,
      bubble,
      h('div', { class: 'cm-meta', text: messageTime(m.created_at) }));
    if (!m.deleted_at && !blocked) {
      bubble.setAttribute('tabindex', '0');
      bubble.setAttribute('role', 'button');
      bubble.setAttribute('aria-label', mine ? 'Your message — options' : `Message from ${nameOf(senderOf(m))} — options`);
      const toggle = () => {
        const wasOpen = openActions && openActions.parentElement === el;
        closeActions();
        if (!wasOpen) openActions = actionsFor(m, el);
      };
      bubble.addEventListener('click', toggle);
      bubble.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); } });
    }
    return el;
  }

  function draw() {
    closeActions();
    clear(list);
    if (!loaded) { list.append(h('div', { class: 'chat-center chat-dim', text: 'Loading messages…' })); return; }
    if (!msgs.length) {
      list.append(h('div', { class: 'chat-center chat-dim cm-empty', text: gone ? '' : 'No messages yet — say hello! 👋' }));
    }
    let prev = null;
    for (const m of msgs) {
      if (!prev || new Date(prev.created_at).toDateString() !== new Date(m.created_at).toDateString()) {
        list.append(h('div', { class: 'cm-day', text: dayLabel(m.created_at) }));
      }
      list.append(msgEl(m, prev));
      prev = m;
    }
    olderBtn.hidden = !hasMore;
  }

  /** Who can't be written to (removed / unfriended / blocked), shown above the composer. */
  function updateNotice() {
    const c = convo();
    let text = '';
    if (gone) text = 'You are no longer in this chat.';
    else if (c && !c.is_group) {
      const other = c.other_user;
      const name = app.convoName(c);
      if (!other) text = 'This member is no longer in Frostline chat.';
      else if (app.blockedIds.has(other)) text = `You blocked ${name}. Unblock them in Friends to chat again.`;
      else if (app.loaded.friends && app.friendStatus(other) !== 'friend') text = `You and ${name} aren’t friends right now. Add them again to keep chatting.`;
    }
    notice.textContent = text;
    notice.hidden = !text;
    composer.hidden = !!text;
  }

  async function markRead() {
    if (document.hidden || !app.isOpen() || app.top() !== s) return;
    try {
      await api.markRead(id);
      const c = convo();                 // the list may have been refreshed meanwhile
      if (c?.unread) { c.unread = 0; app.updateBadge(); }
    } catch { /* next time */ }
  }

  async function load() {
    try {
      const [p, rows] = await Promise.all([api.people(id), api.messages(id, { limit: PAGE })]);
      setPeople(p);
      loaded = true;
      merge(rows);
      hasMore = rows.length === PAGE;
      draw();
      toBottom();
      markRead();
    } catch (e) {
      loaded = true;
      if (/not in this chat/i.test(String(e.message))) { gone = true; draw(); updateNotice(); return; }
      clear(list).append(h('div', { class: 'chat-center' },
        h('p', { class: 'chat-error', text: friendlyError(e) }),
        h('button', { class: 'chat-btn', type: 'button', text: 'Try again', onclick: () => { loaded = false; draw(); load(); } })));
    }
  }

  async function loadOlder() {
    if (!msgs.length) return;
    await busy(olderBtn, async () => {
      try {
        const before = scroller.scrollHeight;
        const rows = await api.messages(id, { before: msgs[0].id, limit: PAGE });
        hasMore = rows.length === PAGE;
        merge(rows);
        draw();
        scroller.scrollTop = scroller.scrollHeight - before;
      } catch (e) { app.toast(friendlyError(e)); }
    });
  }

  async function send() {
    const raw = input.value;
    const text = raw.trim();
    if (!text) { input.focus(); return; }
    if (text.length > 2000) { app.toast('Messages can be up to 2000 characters'); return; }
    await busy(sendBtn, async () => {
      try {
        const newId = await api.send(id, text);
        // keep anything typed while the message was on its way
        input.value = input.value.startsWith(raw) ? input.value.slice(raw.length).replace(/^\s+/, '') : input.value;
        autosize();
        merge([{ id: newId, sender_id: me, body: text, created_at: new Date().toISOString(), deleted_at: null }]);
        draw();
        toBottom();
        app.debounce('convos', () => app.refreshConvos(), 300);
      } catch (e) {
        app.toast(friendlyError(e));
        if (/can.t message|not in this chat/i.test(String(e.message))) { await app.refreshFriends(); updateNotice(); }
      }
    });
  }

  /** Live signal: this chat changed up to change number `seq`. */
  s.onSignal = (seq) => { if (!(seq <= lastSeq)) s.poll(); };

  const CHANGE_PAGE = 200;
  /** Catch up: fetch only what is new or changed since the last change number on screen.
   *  Used for live signals, the polling fallback and coming back to the chat. Very far
   *  behind (more than ~1,000 changes), it starts fresh from the newest page instead. */
  s.poll = async () => {
    if (!loaded) return;
    if (polling) { pollAgain = true; return; }
    polling = true;
    try {
      let rows = [];
      let after = lastSeq;
      let restart = false;
      for (let pages = 0; ; pages++) {
        const batch = await api.changes(id, after, CHANGE_PAGE);
        rows = rows.concat(batch);
        if (batch.length < CHANGE_PAGE) break;
        after = Number(batch[batch.length - 1].seq);
        if (pages >= 4) { restart = true; break; }
      }
      if (gone) { gone = false; updateNotice(); }            // added back to the chat
      if (restart) {
        const fresh = await api.messages(id, { limit: PAGE });
        msgs = [];
        hasMore = fresh.length === PAGE;
        for (const r of rows) if (seqOf(r) > lastSeq) lastSeq = seqOf(r);
        merge(fresh);
        draw();
        toBottom();
        markRead();
        return;
      }
      if (rows.some((r) => r.sender_id && !people.has(r.sender_id))) {
        api.people(id).then((p) => { setPeople(p); draw(); }).catch(() => {});
      }
      const wasNear = nearBottom();
      const before = msgs.length;
      if (merge(rows, { changesOnly: true })) {
        draw();
        if (wasNear || (msgs.length > before && msgs[msgs.length - 1].sender_id === me)) toBottom();
        if (msgs.length > before && msgs[msgs.length - 1].sender_id !== me) markRead();
      }
    } catch (e) {
      if (/not in this chat/i.test(String(e.message))) { gone = true; updateNotice(); }
    } finally {
      polling = false;
      if (pollAgain) { pollAgain = false; s.poll(); }
    }
  };

  s.onData = (what) => {
    if (what === 'convos') {
      const c = convo();
      if (c) app.setTitle(s, app.convoName(c));
    }
    // blocking / unblocking changes what is shown; other friend updates leave the list alone
    if (what === 'friends' && loaded && app.blockedChanged) draw();
    updateNotice();
  };
  s.onHide = () => { savedScroll = { top: scroller.scrollTop, atBottom: nearBottom() }; };
  s.onShow = () => {
    const c = convo();
    if (c) app.setTitle(s, app.convoName(c));
    updateNotice();
    if (loaded) {
      draw();
      if (!savedScroll || savedScroll.atBottom) toBottom(); else scroller.scrollTop = savedScroll.top;
      s.poll();
      markRead();
    }
  };
  /** Back in the tab: catch up, and count what is on screen as read. */
  s.onVisible = () => { if (loaded) { s.poll(); markRead(); } };

  draw();
  updateNotice();
  if (!app.loaded.friends) app.refreshFriends();
  if (!convo()) app.refreshConvos();
  load();
  return s;
}

/* ---------------- chat info ---------------- */
export function conversationInfoScreen(app, { id }) {
  const api = app.api;
  const me = app.me.id;
  const s = { kind: 'convo-info', title: 'Chat info' };
  const wrap = h('div', { class: 'chat-page' });
  let people = [];

  const convo = () => app.convos.find((c) => c.id === id) || null;

  async function leaveToHome(msg) {
    await app.refreshConvos();
    app.reset(homeScreen);
    if (msg) app.toast(msg);
  }

  function personRow(p, extra) {
    return h('div', { class: 'chat-person' },
      avatar(p.user_id, nameOf(p), { size: 36 }),
      h('span', { class: 'chat-person-main' },
        h('span', { class: 'chat-person-name', text: nameOf(p) + (p.user_id === me ? ' (you)' : '') }),
        h('span', { class: 'chat-person-sub', text: `@${p.username}${p.role === 'owner' ? ' · owner' : ''}` })),
      extra || null);
  }

  function draw() {
    const c = convo();
    clear(wrap);
    if (!c) { wrap.append(h('p', { class: 'chat-dim', text: 'This chat is no longer available.' })); return; }
    const name = app.convoName(c);
    app.setTitle(s, c.is_group ? 'Group info' : 'Chat info');
    wrap.append(h('div', { class: 'chat-info-head' },
      avatar(c.is_group ? c.id : c.other_user, name, { group: c.is_group, size: 64 }),
      h('div', { class: 'chat-info-name', text: name }),
      !c.is_group && c.other_username ? h('div', { class: 'chat-dim', text: `@${c.other_username}` }) : null));

    if (c.is_group) {
      const owner = c.my_role === 'owner';
      if (owner) {
        wrap.append(h('button', {
          class: 'chat-btn', type: 'button', text: 'Rename group',
          onclick: async () => {
            const v = await app.prompt('New name for the group', { value: c.name || '', ok: 'Rename', maxlength: 40, validate: (x) => (x.trim() ? null : 'Give the group a name') });
            if (v === null) return;
            try { await api.renameGroup(id, v.trim()); await app.refreshConvos(); draw(); app.toast('Renamed'); } catch (e) { app.toast(friendlyError(e)); }
          },
        }));
      }
      wrap.append(h('h3', { class: 'chat-section-title', text: `People (${people.length || c.member_count})` }));
      const listEl = h('div', { class: 'chat-people' });
      for (const p of people) {
        const canRemove = owner && p.user_id !== me;
        listEl.append(personRow(p, canRemove ? h('button', {
          class: 'chat-btn small', type: 'button', text: 'Remove',
          onclick: async () => {
            if (!(await app.confirm(`Remove ${nameOf(p)} from “${c.name}”?`, { ok: 'Remove', danger: true }))) return;
            try { await api.removeMember(id, p.user_id); await loadPeople(); app.refreshConvos(); app.toast('Removed'); } catch (e) { app.toast(friendlyError(e)); }
          },
        }) : null));
      }
      wrap.append(listEl);
      if (owner) wrap.append(h('button', { class: 'chat-btn primary', type: 'button', text: '＋ Add people', onclick: () => app.go(addMembersScreen, { id }) }));
      wrap.append(h('button', {
        class: 'chat-btn danger wide', type: 'button', text: 'Leave group',
        onclick: async () => {
          if (!(await app.confirm(`Leave “${c.name}”? You’ll stop getting its messages.`, { ok: 'Leave', danger: true }))) return;
          try { await api.leave(id); await leaveToHome('You left the group'); } catch (e) { app.toast(friendlyError(e)); }
        },
      }));
      return;
    }

    // one-to-one
    const other = c.other_user;
    const status = other ? app.friendStatus(other) : null;
    if (other && status === 'friend') {
      wrap.append(h('button', {
        class: 'chat-btn', type: 'button', text: 'Remove friend',
        onclick: async () => {
          if (!(await app.confirm(`Remove ${name} from your friends? You won’t be able to message each other until one of you adds the other again.`, { ok: 'Remove', danger: true }))) return;
          try { await api.removeFriend(other); await app.refreshFriends(); draw(); app.toast('Removed from friends'); } catch (e) { app.toast(friendlyError(e)); }
        },
      }));
    }
    if (other && status !== 'blocked') {
      wrap.append(h('button', {
        class: 'chat-btn', type: 'button', text: 'Block',
        onclick: async () => {
          if (!(await app.confirm(`Block ${name}? They won’t be able to message you or add you as a friend. You can unblock them in Friends.`, { ok: 'Block', danger: true }))) return;
          try { await api.block(other); await app.refreshFriends(); draw(); app.toast(`${name} is blocked`); } catch (e) { app.toast(friendlyError(e)); }
        },
      }));
    }
    if (other) {
      wrap.append(h('button', {
        class: 'chat-btn', type: 'button', text: 'Report to admins',
        onclick: async () => {
          const reason = await app.prompt(`Report ${name} to the admins? Say briefly what happened.`, { ok: 'Report', placeholder: 'Reason', maxlength: 300 });
          if (reason === null) return;
          try { await api.report({ userId: other, reason }); app.toast('Reported — thank you'); } catch (e) { app.toast(friendlyError(e)); }
        },
      }));
    }
    wrap.append(h('button', {
      class: 'chat-btn danger wide', type: 'button', text: 'Remove chat from my list',
      onclick: async () => {
        if (!(await app.confirm('Remove this chat from your list? It comes back if they write to you again.', { ok: 'Remove', danger: true }))) return;
        try { await api.leave(id); await leaveToHome('Chat removed'); } catch (e) { app.toast(friendlyError(e)); }
      },
    }));
  }

  async function loadPeople() {
    try { people = await api.people(id); } catch { people = []; }
    draw();
  }

  s.body = wrap;
  s.onShow = () => { loadPeople(); };
  s.onData = () => draw();
  draw();
  return s;
}

/* ---------------- add people to a group ---------------- */
export function addMembersScreen(app, { id }) {
  const api = app.api;
  const s = { kind: 'add-members', title: 'Add people' };
  const wrap = h('div', { class: 'chat-page' });
  const chosen = new Set();
  let inGroup = new Set();
  const addBtn = h('button', { class: 'chat-btn primary wide', type: 'button', text: 'Add', disabled: true });

  let peopleLoaded = false;
  function draw() {
    clear(wrap);
    if (!peopleLoaded || !app.loaded.friends) { wrap.append(app.loadingNote('friends')); return; }
    const friends = app.friends.filter((f) => f.status === 'accepted' && !inGroup.has(f.user_id));
    if (!friends.length) {
      wrap.append(h('p', { class: 'chat-dim', text: 'All your friends are already in this group. Add more friends first, then come back.' }));
      return;
    }
    const listEl = h('div', { class: 'chat-people' });
    for (const f of friends) {
      const cb = h('input', { type: 'checkbox', checked: chosen.has(f.user_id), onchange: (e) => { if (e.target.checked) chosen.add(f.user_id); else chosen.delete(f.user_id); addBtn.disabled = !chosen.size; } });
      listEl.append(h('label', { class: 'chat-person chat-pick' }, cb, avatar(f.user_id, nameOf(f), { size: 36 }),
        h('span', { class: 'chat-person-main' }, h('span', { class: 'chat-person-name', text: nameOf(f) }), h('span', { class: 'chat-person-sub', text: `@${f.username}` }))));
    }
    wrap.append(listEl, addBtn);
  }
  addBtn.addEventListener('click', () => busy(addBtn, async () => {
    const adding = [...chosen].filter((u) => !inGroup.has(u));
    try {
      await api.addMembers(id, adding);
      await app.refreshConvos();
      app.ifStillOn(s, () => app.back());
      app.toast(adding.length === 1 ? 'Added' : `Added ${adding.length} people`);
    } catch (e) { app.toast(friendlyError(e)); }
  }));
  s.body = wrap;
  s.onShow = async () => {
    try { inGroup = new Set((await api.people(id)).map((p) => p.user_id)); } catch { /* show all friends */ }
    peopleLoaded = true;
    if (!app.loaded.friends) await app.refreshFriends();
    draw();
  };
  s.onData = (what) => { if (what === 'friends' || what === 'friends-error') draw(); };
  draw();
  return s;
}
