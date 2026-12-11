// Frostline chat — one conversation: the messages (with replies, reactions, @mentions,
// pins, announcements, art and 📊 poll cards), the "new messages" line and "3 new ↓" pill,
// and the message box with its outbox (messages show at once and wait for signal by
// themselves). The chat's info page and "add people" live in chat-convo-info.js; the top
// bar, the 📣/📌 sheet and "Seen by" in chat-board.js; poll cards in chat-poll.js and the
// poll editor in chat-poll-edit.js; 🎁 gift-code cards in chat-gift.js and their editor in
// chat-gift-edit.js.
import { friendlyError } from './chat-api.js';
import { h, clear, nameOf, copyText, rankOf } from './chat-dom.js';
import { iconBtn } from './chat-ui.js';
import { messageEl, pendingEl, previewOf } from './chat-message.js';
import { createComposer } from './chat-composer.js';
import { messageSheet, reactorsSheet, artDrawer } from './chat-sheets.js';
import { createTopBar, boardSheet, seenSheet } from './chat-board.js';
import { conversationInfoScreen } from './chat-convo-info.js';
import { pollCard, pollsMissing } from './chat-poll.js';
import { pollEditScreen } from './chat-poll-edit.js';
import { giftCard, giftsMissing, guessCode, giftCodeOf, COPIED, COPY_FAILED } from './chat-gift.js';
import { giftEditSheet } from './chat-gift-edit.js';

export { conversationInfoScreen, addMembersScreen } from './chat-convo-info.js';

const PAGE = 50;
const CHANGE_PAGE = 200;

function dayLabel(iso) {
  const d = new Date(iso);
  const now = new Date();
  const y = new Date(now); y.setDate(now.getDate() - 1);
  const same = (a, b) => a.toDateString() === b.toDateString();
  if (same(d, now)) return 'Today';
  if (same(d, y)) return 'Yesterday';
  return d.toLocaleDateString([], { weekday: 'long', month: 'short', day: 'numeric', ...(d.getFullYear() !== now.getFullYear() ? { year: 'numeric' } : {}) });
}

/** Your reaction set to `emoji` (or taken back with null), as the counts would then be. */
function withMyReaction(list, emoji) {
  const out = [];
  for (const r of list || []) {
    const n = r.me ? r.n - 1 : r.n;
    if (n > 0) out.push({ ...r, n, me: false });
  }
  if (emoji) {
    const hit = out.find((r) => r.e === emoji);
    if (hit) { hit.n += 1; hit.me = true; } else out.push({ e: emoji, n: 1, me: true });
  }
  return out;
}

export function conversationScreen(app, { id }) {
  const api = app.api;
  const me = app.me.id;
  const myUsername = app.me.username;
  const s = { kind: 'conversation', convoId: id, title: app.convoName(app.convos.find((c) => c.id === id)) };
  let people = new Map();
  let msgs = [];                 // oldest → newest, as the chat has them
  let hasMore = false;
  let gone = false;              // removed from this chat
  let loaded = false;            // something is on screen (or an error is)
  let ready = false;             // the first page arrived: catching up by change number is possible
  let loading = false;
  let savedScroll = null;        // where you were when you left this screen
  let lastSeq = 0;               // every change up to this change number is on screen
  let polling = false;
  let pollAgain = false;
  let firstUnreadId = null;      // where the "New messages" line goes
  let newCount = 0;              // arrived while you were scrolled up
  let olderChanges = new Map();  // changes to history not on screen yet (applied when it loads)
  let cardShape = null;          // the database's messages carry card_kind (true) / do not (false) / not known yet
  const unsubs = [];

  const convo = () => app.convos.find((c) => c.id === id) || null;
  const isGroup = () => !!convo()?.is_group;
  const at0 = convo();
  const unreadAtOpen = at0?.unread || 0;
  const lastReadAtOpen = at0?.my_last_read_at ? Date.parse(at0.my_last_read_at) : null;

  const list = h('div', { class: 'cm-list' });
  const olderBtn = h('button', { class: 'chat-btn small cm-older', type: 'button', text: 'Show earlier messages', hidden: true, onclick: () => loadOlderClick() });
  const scroller = h('div', { class: 'cm-scroll', role: 'log', 'aria-label': 'Messages' }, olderBtn, list);
  // the one top bar: a new announcement, else the latest pin, else "📣 Announcements"
  const board = createTopBar(app, { me, convo, msgs: () => msgs, readAtOpen: lastReadAtOpen, onOpen: (tab) => openBoard(tab) });
  // R5/R4 of an alliance: people waiting to be let in
  const askBar = h('button', { class: 'cm-askbar', type: 'button', hidden: true, onclick: () => app.go(conversationInfoScreen, { id }) });
  const pill = h('button', { class: 'cm-new-pill', type: 'button', hidden: true, onclick: () => { toBottom(true); hidePill(); } });
  const notice = h('div', { class: 'cm-notice', hidden: true });
  const composer = createComposer(app, {
    uid: me,
    convoId: id,
    isGroup,
    people: () => people,
    onSend: ({ text, reply }) => queue({ body: text, reply }),
    onArt: () => openArtDrawer(),
    canArt: () => typeof app.host.listArt === 'function',
    onPoll: () => { if (canPoll()) app.go(pollEditScreen, { id }); },
    canPoll: () => canPoll(),
    onGift: () => { if (canGift()) openGiftEditor(''); },
    canGift: () => canGift(),
  });
  composer.refreshArt();
  s.focus = composer.input;
  s.actions = [iconBtn('ⓘ', 'Chat info', () => app.go(conversationInfoScreen, { id }), { cls: 'cm-info-btn' })];
  s.body = h('div', { class: 'cm-wrap' }, askBar, board.el, h('div', { class: 'cm-scroll-wrap' }, scroller, pill), notice, composer.el);

  const nearBottom = () => scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < 80;
  const toBottom = (smooth = false) => {
    if (smooth && scroller.scrollTo) scroller.scrollTo({ top: scroller.scrollHeight, behavior: 'smooth' });
    else scroller.scrollTop = scroller.scrollHeight;
  };
  function hidePill() { newCount = 0; pill.hidden = true; }
  function updatePill() {
    if (nearBottom()) { hidePill(); return; }
    const far = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight > scroller.clientHeight;
    if (newCount > 0) {
      pill.textContent = `${newCount} new ↓`;
      pill.setAttribute('aria-label', `${newCount} new message${newCount === 1 ? '' : 's'} — go to the newest`);
      pill.hidden = false;
    } else if (far) {
      pill.textContent = '↓';
      pill.setAttribute('aria-label', 'Go to the newest message');
      pill.hidden = false;
    } else pill.hidden = true;
  }
  scroller.addEventListener('scroll', () => updatePill(), { passive: true });

  function setPeople(rows) { people = new Map(rows.map((p) => [p.user_id, p])); }
  const usernames = () => new Set([...people.values()].map((p) => String(p.username || '').toLowerCase()).filter(Boolean));
  const seqOf = (m) => (m.seq === undefined || m.seq === null ? -1 : Number(m.seq));

  /** Merge rows into msgs; true when anything visible changed. Only a row with a higher
   *  change number replaces the one shown (an older copy that arrives late never undoes
   *  a newer one). `advance`: these rows came from a full snapshot or the change feed, so
   *  their change numbers move "caught up to" forward (an older page must not: it may be
   *  newer than changes not fetched yet). `changesOnly`: skip history not on screen yet. */
  function merge(rows, { changesOnly = false, advance = true } = {}) {
    board.note(rows);            // the top bar keeps every announcement it hears of (also history not on screen)
    let changed = false;
    const byId = new Map(msgs.map((m) => [m.id, m]));
    const oldest = msgs.length ? msgs[0].id : Number.POSITIVE_INFINITY;
    for (const r of rows) {
      const row = { ...r, id: Number(r.id) };
      if (seqOf(row) >= 0) cardShape = 'card_kind' in row;   // (the shown-at-once copies don't say)
      if (advance && seqOf(row) > lastSeq) lastSeq = seqOf(row);
      const old = byId.get(row.id);
      if (!old) {
        if (changesOnly && row.id < oldest && hasMore) {
          // not on screen yet: keep the change, so an older copy loading later can't undo it
          const kept = olderChanges.get(row.id);
          if (!kept || seqOf(row) > seqOf(kept)) olderChanges.set(row.id, row);
          if (olderChanges.size > 500) olderChanges.delete(olderChanges.keys().next().value);
          continue;
        }
        byId.set(row.id, row);
        changed = true;
        continue;
      }
      if (seqOf(row) > seqOf(old)) {
        byId.set(row.id, { ...old, ...row, sender_username: row.sender_username ?? old.sender_username, sender_display_name: row.sender_display_name ?? old.sender_display_name });
        changed = true;
      }
    }
    if (changed) msgs = [...byId.values()].sort((a, b) => a.id - b.id);
    return changed;
  }

  /** Change one message on screen right away (it is confirmed or undone by the next catch-up). */
  function patch(mid, fn) {
    const i = msgs.findIndex((m) => m.id === mid);
    if (i < 0) return null;
    const before = msgs[i];
    msgs = msgs.slice();
    msgs[i] = { ...before, ...fn(before) };
    return before;
  }
  function unpatch(before) {
    const i = msgs.findIndex((m) => m.id === before.id);
    if (i >= 0 && seqOf(msgs[i]) === seqOf(before)) { msgs = msgs.slice(); msgs[i] = before; }
  }

  function senderOf(m) {
    return people.get(m.sender_id) || (m.sender_username ? { username: m.sender_username, display_name: m.sender_display_name } : null);
  }
  const nameFor = (m) => (m.sender_id === me ? 'You' : nameOf(senderOf(m)));

  const myRank = () => rankOf(convo()?.my_role);
  /** Why you can't write here at all (removed; one-to-one: unfriended, blocked, gone), or ''. */
  function writeBlock() {
    const c = convo();
    if (gone) return 'You are no longer in this chat.';
    if (c && !c.is_group) {
      const other = c.other_user;
      const name = app.convoName(c);
      if (!other) return 'This member is no longer in Frostline chat.';
      if (app.blockedIds.has(other)) return `You blocked ${name}. Unblock them in Friends to chat again.`;
      if (app.loaded.friends && app.friendStatus(other) !== 'friend') return `You and ${name} aren’t friends right now. Add them again to keep chatting.`;
    }
    return '';
  }
  /** React, pin, announce. */
  const canWrite = () => !gone && !writeBlock();
  /** A member of a group where only the owner/R5 and leaders/R4 write: read, react, report. */
  const readOnly = () => isGroup() && !!convo()?.leaders_only && myRank() < 4;
  /** The message box, Reply and swipe-to-reply. */
  const canSend = () => canWrite() && !readOnly();
  const canPin = () => {
    const c = convo();
    return canWrite() && (!c?.is_group || c.my_role === 'owner' || c.my_role === 'leader');
  };
  /** The database has announcements (an older one has no announce at all). */
  const hasAnnounceDb = () => !!convo() && 'leaders_only' in convo();
  const canAnnounce = () => isGroup() && hasAnnounceDb() && canWrite() && myRank() >= 4;
  /** Nobody undoes the announcement of an equal or higher rank (the R5 undoes any; an R4
   *  their own, or one whose announcer left or lost rank). */
  const canUndo = (m) => canAnnounce() && !!m.announced_at
    && (m.announced_by === me || !m.announced_by || myRank() > rankOf(people.get(m.announced_by)?.role));
  const canSeeSeen = (m) => canAnnounce() && !!m.announced_at && !m.deleted_at;
  /** 📊 for R5/R4 (a group's owner and leaders) where they can write — not on a database without
   *  polls (its messages have no card_kind; or create_poll said it does not exist). */
  const canPoll = () => isGroup() && canSend() && myRank() >= 4 && !pollsMissing() && cardShape !== false;
  /** 🎁 for every member of a group who can write there — only on a database with gift codes (the chats
   *  list carries gift_pending; its messages carry cards; share_gift_code / gift_code_status exist). */
  const canGift = () => isGroup() && canSend() && !giftsMissing() && cardShape !== false && !!convo() && 'gift_pending' in convo();
  const nameOfId = (uid) => (uid === me ? 'You' : people.has(uid) ? nameOf(people.get(uid)) : null);

  // what each message needs to draw itself (isGroup / leadersOnly / usernames / blockedIds refreshed per draw)
  const ctx = {
    me, myUsername, isGroup: false, leadersOnly: false, usernames: new Set(), blockedIds: new Set(),
    senderOf,
    roleOf: (uid) => (isGroup() && uid ? people.get(uid)?.role || null : null),
    nameOfId,
    onOpen: (m) => openMessage(m),
    onReact: (m, emoji) => react(m, emoji),
    onReactors: (m) => reactorsSheet(app, m),
    onQuote: (mid) => jumpTo(mid),
    onReply: (m) => { if (canSend()) startReply(m); },
    copyArt: (m, btn) => app.copyArtForWos(m, btn),
    copyForWos: (m, btn) => app.copyForWos(m, btn),
    canSeeSeen,
    onSeen: (m) => openSeen(m),
    cardFor: (m) => (m.card_kind === 'poll' ? pollCard(app, m, {
      convoId: id, isAlliance: () => !!convo()?.is_alliance, isLeader: () => myRank() >= 4,
      canVote: () => canWrite(), onMissing: () => { updateNotice(); draw(); },
    }) : m.card_kind === 'gift' ? giftCard(app, m, {
      canMark: () => canWrite(), onMissing: () => { updateNotice(); draw(); },
    }) : null),
    canOpenPiece: (pid) => typeof app.host.hasPiece === 'function' && app.host.hasPiece(pid),
    artHidden: (m) => app.artHidden(m),   // wos135: 18+ art stays covered until the age check
    askAge: () => app.askAge(),
    adultOk: () => app.adultOk(),
    messageById: (mid) => msgs.find((x) => Number(x.id) === mid) || null,   // (a quoted message, if loaded)
    openInGallery: (pid) => { app.close(); app.host.openPiece(pid); },
    retry: (item) => app.outbox.retry(item.client_id),
    discard: async (item) => {
      if (await app.confirm('Delete this unsent message?', { ok: 'Delete', danger: true })) app.outbox.remove(item.client_id);
    },
  };

  function startReply(m) {
    composer.setReply({ id: m.id, name: nameFor(m), preview: previewOf(m, ctx.artHidden) });
  }

  function pendingItems() {
    const arrived = new Set(msgs.filter((m) => m.client_id).map((m) => m.client_id));
    return app.outbox.forConvo(id).filter((x) => !arrived.has(x.client_id));
  }

  function draw() {
    clear(list);
    if (!loaded) { list.append(h('div', { class: 'chat-center chat-dim', text: 'Loading messages…' })); return; }
    ctx.isGroup = isGroup();
    ctx.isAlliance = !!convo()?.is_alliance;
    ctx.leadersOnly = isGroup() && !!convo()?.leaders_only;
    ctx.usernames = usernames();
    ctx.blockedIds = app.blockedIds;
    const pend = pendingItems();
    if (!msgs.length && !pend.length) {
      list.append(h('div', { class: 'chat-center chat-dim cm-empty', text: gone ? '' : 'No messages yet — say hello! 👋' }));
    }
    let prev = null;
    for (const m of msgs) {
      if (!prev || new Date(prev.created_at).toDateString() !== new Date(m.created_at).toDateString()) {
        list.append(h('div', { class: 'cm-day', text: dayLabel(m.created_at) }));
      }
      if (m.id === firstUnreadId) list.append(h('div', { class: 'cm-new-divider', role: 'separator', text: 'New messages' }));
      list.append(messageEl(m, prev, ctx));
      prev = m;
    }
    for (const item of pend) list.append(pendingEl(item, ctx));
    olderBtn.hidden = !hasMore;
    updateAskBar();
    board.update(gone);
  }

  function updateAskBar() {
    const n = Number(convo()?.pending_requests || 0);
    askBar.hidden = !n;
    askBar.textContent = n ? `🛡 ${n} want${n === 1 ? 's' : ''} to join · Review` : '';
  }

  /** Above the message box: why you can't write here (removed / unfriended / blocked), or —
   *  calmly — that only the owner/R5 and leaders/R4 write in this group. */
  function updateNotice() {
    const c = convo();
    const block = writeBlock();
    const info = !block && readOnly();
    const text = block || (info ? `${c.is_alliance ? 'Only R5/R4' : 'Only the owner and leaders'} can write here. You can still read, react, and report a message to the admins.` : '');
    notice.textContent = text;
    notice.hidden = !text;
    notice.classList.toggle('is-info', info);
    composer.hidden = !canSend();
    composer.refreshPoll();
    composer.refreshGift();
    const label = isGroup() && !!c?.leaders_only && myRank() >= 4 ? 'Write an announcement' : 'Message';
    composer.input.placeholder = label;
    composer.input.setAttribute('aria-label', label);
  }

  let readThrough = null;         // the newest announcement known when the chat was last marked read
  let resumed = false;            // chat was closed with this screen on top: opening again is a new visit
  async function markRead() {
    if (document.hidden || !app.isOpen() || app.top() !== s) return;
    const known = board.newestKnown();
    try {
      await api.markRead(id);
      if (known !== null) readThrough = Math.max(readThrough ?? known, known);
      const c = convo();                 // the list may have been refreshed meanwhile
      if (c && (c.unread || c.for_me || c.new_announcements)) { c.unread = 0; c.for_me = 0; c.new_announcements = 0; app.updateBadge(); }
      // a list refresh asked before this read would bring the old counts back: drop it
      app.gen.convos += 1;
      app.debounce('convos', () => app.refreshConvos(), 300);
    } catch { /* next time */ }
  }

  /** The first message that arrived since you last read this chat. */
  function findFirstUnread() {
    if (!unreadAtOpen || !lastReadAtOpen) return null;
    return msgs.find((m) => m.sender_id !== me && !m.deleted_at && Date.parse(m.created_at) > lastReadAtOpen) || null;
  }

  async function load() {
    if (loading) return;
    loading = true;
    try {
      // announcements only when something new is waiting (the top bar shows the newest;
      // without them it falls back to the pin, so they never stop the chat from opening)
      const [p, rows, news] = await Promise.all([api.people(id), api.messages(id, { limit: PAGE }),
        Number(at0?.new_announcements) > 0 ? api.announcements(id).catch(() => []) : []]);
      setPeople(p);
      msgs = [];
      olderChanges = new Map();
      lastSeq = 0;
      merge(rows);
      board.note(news);
      hasMore = rows.length === PAGE;
      // open at your first unread message: fetch a little further back if it is older
      let first = findFirstUnread();
      for (let pages = 0; unreadAtOpen && hasMore && pages < 3
        && msgs.filter((m) => m.sender_id !== me && !m.deleted_at && Date.parse(m.created_at) > lastReadAtOpen).length < unreadAtOpen; pages++) {
        await loadOlder();
        first = findFirstUnread();
      }
      firstUnreadId = first ? first.id : null;
      loaded = true;
      ready = true;
      gone = false;
      updateNotice();
      draw();
      const divider = firstUnreadId && list.querySelector('.cm-new-divider');
      if (divider && divider.offsetTop > scroller.clientHeight * 0.5) scroller.scrollTop = Math.max(0, divider.offsetTop - 12);
      else toBottom();
      updatePill();
      markRead();
    } catch (e) {
      loaded = true;
      if (/not in this chat/i.test(String(e.message))) { gone = true; draw(); updateNotice(); return; }
      clear(list).append(h('div', { class: 'chat-center' },
        h('p', { class: 'chat-error', text: friendlyError(e) }),
        h('button', { class: 'chat-btn', type: 'button', text: 'Try again', onclick: () => { loaded = false; draw(); load(); } })));
    } finally {
      loading = false;
      if (pollAgain && ready) { pollAgain = false; s.poll(); }
    }
  }

  /** One more page of history (no screen changes). False when there was nothing more. */
  async function loadOlder() {
    if (!msgs.length || !hasMore) return false;
    const rows = await api.messages(id, { before: msgs[0].id, limit: PAGE });
    hasMore = rows.length === PAGE;
    merge(rows, { advance: false });
    // changes that happened to these messages while they were on their way win
    const from = msgs.length ? msgs[0].id : 0;
    const due = [...olderChanges.values()].filter((r) => Number(r.id) >= from || !hasMore);
    for (const r of due) olderChanges.delete(Number(r.id));
    if (due.length) merge(due, { advance: false });
    return rows.length > 0;
  }

  async function loadOlderClick() {
    if (olderBtn.disabled) return;
    olderBtn.disabled = true;
    try {
      const before = scroller.scrollHeight - scroller.scrollTop;
      await loadOlder();
      draw();
      scroller.scrollTop = scroller.scrollHeight - before;
    } catch (e) { app.toast(friendlyError(e)); }
    finally { olderBtn.disabled = false; }
  }

  function flash(el) {
    el.classList.remove('is-flash');
    void el.offsetWidth;   // restart the animation
    el.classList.add('is-flash');
  }

  /** Scroll to a message (fetching older history if needed), and make it glow briefly. */
  async function jumpTo(mid) {
    let el = list.querySelector(`.cm-msg[data-id="${mid}"]`);
    try {
      for (let pages = 0; !el && hasMore && msgs.length && msgs[0].id > mid && pages < 10; pages++) {
        await loadOlder();
        draw();
        el = list.querySelector(`.cm-msg[data-id="${mid}"]`);
      }
    } catch (e) { app.toast(friendlyError(e)); return; }
    if (!el) { app.toast('That message is too far back to show'); return; }
    el.scrollIntoView({ block: 'center' });
    flash(el);
    updatePill();
  }

  /* ---- sending (through the outbox) ---- */
  function queue({ body = null, art = null, reply = null }) {
    try {
      app.outbox.add({
        convo: id, body, art,
        replyTo: reply ? reply.id : null, replyPreview: reply ? reply.preview : null, replyName: reply ? reply.name : null,
      });
    } catch (e) { app.toast(friendlyError(e)); return; }
    draw();
    toBottom();
    hidePill();
  }

  function onOutboxSent(e) {
    const { item, id: newId } = e.detail;
    if (item.convo !== id) return;
    const auto = isGroup() && !!convo()?.leaders_only && myRank() >= 4;
    // shown at once; the real row (with its change number) replaces it on the next catch-up
    merge([{
      id: newId, seq: -1, sender_id: me, body: item.body, art_id: item.art?.id ?? null, art_title: item.art?.title ?? null,
      art_text: item.art?.art ?? null, created_at: item.created_at, deleted_at: null, reply_to: item.reply_to,
      reply_sender_id: null, reply_sender_name: item.reply_name, reply_preview: item.reply_preview, reply_deleted: false,
      mentions: null, pinned_at: null, reactions: [], client_id: item.client_id,
      // in a leaders-only chat every R5/R4 message is an announcement (the server stamps it so too)
      announced_at: auto ? item.created_at : null, announced_by: auto ? me : null,
    }], { advance: false });
    const wasNear = nearBottom();
    draw();
    if (wasNear) toBottom();
    app.debounce('convos', () => app.refreshConvos(), 300);
    s.poll();
  }
  function onOutboxChange() {
    if (!loaded || !ready) return;          // (an error with "Try again" stays on screen)
    const wasNear = nearBottom();
    draw();
    if (wasNear) toBottom();
  }
  app.outbox.addEventListener('sent', onOutboxSent);
  app.outbox.addEventListener('change', onOutboxChange);
  unsubs.push(() => app.outbox.removeEventListener('sent', onOutboxSent), () => app.outbox.removeEventListener('change', onOutboxChange));
  // wos135: the age check was confirmed (or 18+ art hidden again) — art cards follow at once
  const onAge = () => {
    if (!loaded) return;
    const wasNear = nearBottom();
    draw();
    if (wasNear) toBottom();
  };
  window.addEventListener('frostline:age', onAge);
  // …and when the gallery's library arrives or changes: a card is shown only once the gallery
  // knows it as All-ages art, so cards drawn before the library loaded look again
  window.addEventListener('frostline:library', onAge);
  unsubs.push(() => window.removeEventListener('frostline:age', onAge), () => window.removeEventListener('frostline:library', onAge));

  async function openArtDrawer() {
    const piece = await artDrawer(app);
    if (!piece || app.top() !== s) return;
    queue({ art: { id: piece.id, title: piece.title, art: piece.art } });
    app.rememberArt(piece.id);
  }

  /* ---- reactions, pins and the message menu ---- */
  async function react(m, emoji) {
    if (!canWrite()) return;
    const before = patch(m.id, (x) => ({ reactions: withMyReaction(x.reactions, emoji) }));
    if (!before) return;
    draw();
    try {
      await api.react(m.id, emoji);
      s.poll();
    } catch (e) {
      unpatch(before);
      draw();
      app.toast(friendlyError(e));
    }
  }

  async function setPin(m, on) {
    const before = patch(m.id, () => ({ pinned_at: on ? new Date().toISOString() : null }));
    const c = convo();
    if (c) c.pin_count = Math.max(0, Number(c.pin_count || 0) + (on ? 1 : -1));
    draw();
    try {
      await api.pin(m.id, on);
      app.toast(on ? 'Pinned to the top of the chat' : 'Unpinned');
    } catch (e) {
      if (before) unpatch(before);
      app.toast(friendlyError(e));
    }
    await app.refreshConvos();
    s.poll();
  }

  /** 📣 Announce (or take it back), shown at once and confirmed by the next catch-up. */
  async function setAnnounce(m, on) {
    const before = patch(m.id, () => ({ announced_at: on ? new Date().toISOString() : null, announced_by: on ? me : null }));
    draw();
    try {
      await api.announce(m.id, on);
      app.toast(on ? 'Announced — everyone sees it at the top of the chat' : 'No longer an announcement');
    } catch (e) {
      if (before) unpatch(before);
      draw();
      app.toast(friendlyError(e));
    }
    await app.refreshConvos();
    s.poll();
  }

  /** The 📣 / 📌 sheet (one-to-one chats: pins only). */
  async function openBoard(tab) {
    const res = await boardSheet(app, {
      convoId: id, tab, isGroup: isGroup(), isAlliance: !!convo()?.is_alliance, announcements: hasAnnounceDb(), canPin: canPin(),
      canUndo, canSeeSeen, senderName: nameFor, nameOfId,
    });
    if (!res) return;
    if (res.action === 'goto') jumpTo(res.id);
    if (res.action === 'unpin') {
      try { await api.pin(res.id, false); app.toast('Unpinned'); } catch (e) { app.toast(friendlyError(e)); }
      await app.refreshConvos();
      s.poll();
    }
    if (res.action === 'unannounce') setAnnounce(msgs.find((x) => x.id === res.id) || { id: res.id }, false);
    if (res.action === 'seen') openSeen(res.m);
  }

  const openSeen = (m) => seenSheet(app, m, { isAlliance: !!convo()?.is_alliance });

  /** The 🎁 editor (from the message box, or a message of mine with a code in it); once shared, the
   *  new card is fetched at once. */
  async function openGiftEditor(prefill) {
    const res = await giftEditSheet(app, { convoId: id, prefill });
    if (res?.shared) { s.poll()?.catch?.(() => {}); toBottom(true); }
    updateNotice();
  }

  /** A leader may delete messages of lower ranks in a group (never equal or higher). */
  function canModDelete(m) {
    if (!isGroup() || m.sender_id === me || gone) return false;
    const mine = rankOf(convo()?.my_role);
    const theirs = m.sender_id ? rankOf(people.get(m.sender_id)?.role) : 0;
    return mine >= 4 && theirs < mine;
  }

  async function openMessage(m) {
    const mine = m.sender_id === me;
    const res = await messageSheet(app, m, {
      mine, canPin: canPin(), canWrite: canWrite(), canReply: canSend(), canModDelete: canModDelete(m),
      // your own poll (it goes with everyone's votes): only while you could start one here
      canDeleteOwn: !(m.card_kind === 'poll' && (!isGroup() || myRank() < 4)),
      canAnnounce: canAnnounce() && !m.deleted_at && !m.announced_at, canUndoAnnounce: canUndo(m), canSeeSeen: canSeeSeen(m),
      canGift: mine && !!m.body && !m.card_kind && !m.deleted_at && canGift(),
    });
    if (!res) return;
    const cur = msgs.find((x) => x.id === m.id) || m;
    switch (res.action) {
      case 'react': react(cur, res.emoji); break;
      case 'reply': startReply(cur); break;
      case 'copy': await copyText(cur.body || ''); app.toast('Copied'); break;
      case 'copyCode': app.toast((await copyText(giftCodeOf(cur))) ? COPIED : COPY_FAILED); break;
      case 'copyArt': app.copyArtForWos(cur, null); break;
      case 'askAge': app.askAge(); break;   // wos135: covered 18+ art — the birth-year check
      case 'pin': setPin(cur, true); break;
      case 'unpin': setPin(cur, false); break;
      case 'announce':
        if (!(await app.confirm('Announce this message? Everyone sees it at the top of the chat, and it counts as new for them until they open the chat. You can undo it. Up to 10 a day.', { ok: 'Announce' }))) return;
        setAnnounce(cur, true);
        break;
      case 'unannounce': setAnnounce(cur, false); break;
      case 'seen': openSeen(cur); break;
      case 'reactors': reactorsSheet(app, cur); break;
      case 'gift': openGiftEditor(guessCode(cur.body)); break;
      case 'delete': {
        const poll = cur.card_kind === 'poll';
        const ask = mine ? (poll ? 'Delete this poll for everyone? Its votes go too.' : 'Delete this message for everyone?')
          : `Delete this ${poll ? 'poll' : 'message'} from ${nameFor(cur)} for everyone? A copy stays in the group log.`;
        // a gift code: the code and everyone's marks go with the message
        const giftAsk = cur.card_kind !== 'gift' ? null : mine ? "Delete this gift code for everyone? Everyone's ✓/✗ marks go too."
          : `Delete this gift code from ${nameFor(cur)} for everyone? Everyone's ✓/✗ marks go too. A copy stays in the group log.`;
        if (!(await app.confirm(giftAsk || ask, { ok: 'Delete', danger: true }))) return;
        try {
          await api.deleteMessage(cur.id);
          patch(cur.id, () => ({ deleted_at: new Date().toISOString(), body: null, art_text: null, art_title: null, art_id: null, pinned_at: null, reactions: [], mentions: null, card_kind: null, card_id: null }));
          draw();
          s.poll();
        } catch (err) { app.toast(friendlyError(err)); }
        break;
      }
      case 'report': {
        const reason = await app.prompt('Report this message to the admins? Add a short reason if you like.', { ok: 'Report', placeholder: 'Reason (optional)', maxlength: 300 });
        if (reason === null) return;
        try { await api.report({ messageId: cur.id, reason }); app.toast('Reported — thank you'); } catch (err) { app.toast(friendlyError(err)); }
        break;
      }
      default: break;
    }
  }

  /* ---- live signals and catching up ---- */
  /** Live signal: this chat changed up to change number `seq`. */
  s.onSignal = (seq) => { if (!(seq <= lastSeq)) s.poll(); };

  /** Catch up: fetch only what is new or changed since the last change number on screen.
   *  Used for live signals, the polling fallback and coming back to the chat. Very far
   *  behind (more than ~1,000 changes), it starts fresh from the newest page instead.
   *  Before the first page has arrived it waits for it (or tries it again). */
  s.poll = async () => {
    if (!ready) {
      if (loading) pollAgain = true;
      else if (loaded) load();          // the first load failed (or you were not in the chat): try it again
      return;
    }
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
      // announcements made meanwhile — also of older messages not on screen
      const gained = board.note(rows);
      if (gone) { gone = false; updateNotice(); }            // added back to the chat
      if (restart) {
        // far behind: start again from the newest page — and rebuild the top bar from the
        // announcements that are live now (an undo in the skipped changes must not linger)
        const [fresh, live] = await Promise.all([
          api.messages(id, { limit: PAGE }),
          hasAnnounceDb() ? api.announcements(id).catch(() => null) : null,
        ]);
        if (live) { board.reset(); board.note(live); }
        msgs = [];
        olderChanges = new Map();
        hasMore = fresh.length === PAGE;
        firstUnreadId = null;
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
      const before = new Set(msgs.map((m) => m.id));
      // an announcement that arrives while you look at the chat counts as read
      let read = gained > 0;
      if (merge(rows, { changesOnly: true })) {
        const arrived = msgs.filter((m) => !before.has(m.id) && m.sender_id !== me && !m.deleted_at);
        const mineArrived = msgs.some((m) => !before.has(m.id) && m.sender_id === me);
        draw();
        if (wasNear || (mineArrived && !arrived.length)) toBottom();
        else if (arrived.length) { newCount += arrived.length; updatePill(); }
        if (arrived.length) read = true;
      }
      board.update(gone);         // (an undo of history not on screen clears the bar too)
      if (read) markRead();
    } catch (e) {
      if (/not in this chat/i.test(String(e.message))) { gone = true; updateNotice(); }
    } finally {
      polling = false;
      if (pollAgain) { pollAgain = false; s.poll(); }
    }
  };

  let seenPeople = at0 ? `${at0.people_changed_at || ''}|${at0.my_role}|${at0.member_count}` : '';
  s.onData = (what) => {
    if (what === 'convos') {
      const c = convo();
      if (c) app.setTitle(s, app.convoName(c));
      updateAskBar();
      board.update(gone);
      // someone's rank or the member list changed: names and chips catch up
      const now = c ? `${c.people_changed_at || ''}|${c.my_role}|${c.member_count}` : '';
      if (c && ready && now !== seenPeople) {
        seenPeople = now;
        api.people(id).then((p) => { setPeople(p); draw(); }).catch(() => {});
      }
    }
    // blocking / unblocking changes what is shown; other friend updates leave the list alone
    if (what === 'friends' && loaded && app.blockedChanged) draw();
    updateNotice();
  };
  s.onHide = ({ closing = false } = {}) => {
    savedScroll = { top: scroller.scrollTop, atBottom: nearBottom() };
    composer.saveDraft();
    if (closing) resumed = true;
  };
  s.onShow = () => {
    if (resumed) {               // a new visit: what you read before is no longer "new"
      resumed = false;
      firstUnreadId = null;
      board.newVisit(readThrough);
    }
    const c = convo();
    if (c) app.setTitle(s, app.convoName(c));
    updateNotice();
    composer.refreshArt();
    if (loaded) {
      draw();
      if (!savedScroll || savedScroll.atBottom) toBottom(); else scroller.scrollTop = savedScroll.top;
      s.poll();
      markRead();
      // ranks or people may have changed while you were away (e.g. on the info page)
      if (ready) api.people(id).then((p) => { setPeople(p); if (app.top() === s) draw(); }).catch(() => {});
    }
  };
  /** Back in the tab: catch up, and count what is on screen as read. */
  s.onVisible = () => { if (loaded) { s.poll(); markRead(); } };
  s.onHidden = () => composer.saveDraft();
  s.destroy = () => { composer.saveDraft(); for (const u of unsubs) u(); };

  draw();
  updateNotice();
  if (!app.loaded.friends) app.refreshFriends();
  if (!convo()) app.refreshConvos();
  load();
  return s;
}
