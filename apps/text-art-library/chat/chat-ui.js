// Frostline chat — the chat panel: shell, navigation, sign-in / join screens, the chats
// list, live updates + a polling fallback, and the unread badge on the header button.
// Conversation screens live in chat-convo.js; friends, settings, admin and sharing art
// live in chat-people.js.
import { ChatApi, loadLibrary, friendlyError, isAuthError, normInvite, USERNAME_RE, hasSavedSession } from './chat-api.js';
import { h, clear, add, avatar, nameOf, shortTime, field, busy, rankOf, copyText } from './chat-dom.js';
import { conversationScreen, conversationInfoScreen } from './chat-convo.js';
import { eventsScreen } from './chat-events.js';
import { resetEventData } from './chat-event-data.js';
import { resetPollData } from './chat-poll.js';
import { resetGiftData, giftSheet } from './chat-gift.js';
import { resetActivityData } from './chat-activity.js';
import { friendsScreen, newChatScreen, settingsScreen, shareScreen, adminScreen } from './chat-people.js';
import { Outbox, drafts, recentArt } from './chat-store.js';
import { joinScreen, joinConfirmScreen, waitingScreen, extractCode, allianceTitle } from './chat-alliance.js';

let instance = null;
/** A join link's code waits in this tab's sessionStorage (index.html / boot.js) while its
 *  screens are up, so a reload in the middle keeps it; anything else lets it go. */
const JOIN_KEY = 'frostline:join';
const JOIN_SCREENS = new Set(['join', 'join-confirm', 'loading', 'auth', 'problem']);
function forgetJoinCode() { try { sessionStorage.removeItem(JOIN_KEY); } catch { /* blocked */ } }
/** Chat screens the menu (☰) can open directly (chat/boot.js data-chat-go). */
const MENU_SCREENS = new Set(['new', 'friends', 'code', 'settings', 'admin', 'alliance', 'alliance-info', 'events', 'gifts']);
/** The one chat controller for this page. */
export function ensureChat() {
  if (!instance) instance = new ChatApp();
  return instance;
}

/** A small round icon button for the top bar. */
export function iconBtn(symbol, label, onclick, { badge = false, cls = '' } = {}) {
  return h('button', { class: `chat-icon-btn ${cls}`.trim(), type: 'button', 'aria-label': label, title: label, onclick },
    h('span', { 'aria-hidden': 'true', text: symbol }),
    badge ? h('span', { class: 'chat-dot', hidden: true }) : null);
}

export class ChatApp {
  constructor() {
    this.api = null;
    this.apiPromise = null;
    this.ready = false;           // saved login restored (or found absent)
    this.stack = [];
    this.convos = [];
    this.friends = [];
    this.blocked = [];
    this.blockedIds = new Set();
    this.loaded = { convos: false, friends: false };
    this.errors = { convos: null, friends: null };   // why a first load failed (for "Try again")
    this.gen = { convos: 0, friends: 0 };            // newer refreshes win over older ones
    this.pendingShare = null;
    this.timers = {};
    this.tick = 0;
    this.el = null;
    this.dialog = null;
    this.historyPushed = false;
    this.host = window.FrostlineHost || {};
    this.outbox = new Outbox(this);
    this.pendingJoin = null;      // a join link waiting for sign-in
    this.pendingScreen = null;    // a chat screen picked in the menu (☰), shown once signed in
    this.stateSig = '';           // what the menu was last told (see publishState)
    this.msgSeq = {};             // per chat: the last "list can have changed" number seen
    // screens other modules open (no import cycles)
    this.authScreen = authScreen;
    this.homeScreen = homeScreen;
    document.addEventListener('visibilitychange', () => this.onVisibility());
    window.addEventListener('popstate', () => this.onPopState());
  }

  /** My events in all my groups, soonest first: [] when signed out, waiting, or the database
   *  has no events yet; null when they could not be loaded (the Game time tool says so). */
  async myEvents() {
    try {
      const api = await this.getApi();
      if (!this.ready) { await api.init(); this.ready = true; this.publishState(); }
      if (!this.me || this.me.pending) return [];
      return await api.myEvents();
    } catch (e) { return e?.code === 'PGRST202' ? [] : null; }
  }

  /** Phone reminders: once per page load for each member, quietly check this phone is still
   *  signed up (chat-push.js; it never asks the person anything). */
  reconcilePush() {
    const uid = this.me?.id;
    if (!uid || this.me.pending || this.pushChecked === uid) return;
    this.pushChecked = uid;
    import('./chat-push.js').then((m) => m.reconcile(this)).catch(() => {});
  }

  /* ---------- the Supabase connection ---------- */
  getApi() {
    if (this.api) return Promise.resolve(this.api);
    if (!this.apiPromise) {
      this.apiPromise = loadLibrary().then((lib) => {
        const api = new ChatApi({ lib });
        api.addEventListener('signal', (e) => this.onSignal(e.detail));
        api.addEventListener('event', (e) => this.onLiveEvent(e.detail));
        api.addEventListener('live', (e) => {
          // (re)connected: anything sent while the connection was being set up is fetched now
          if (e.detail && this.me) {
            const s = this.isOpen() ? this.top() : null;
            s?.poll?.()?.catch?.(() => {});
            this.debounce('convos', () => this.refreshConvos(), 0);
          }
          this.schedulePolls();
        });
        api.addEventListener('signed-out', () => this.onSignedOut({ note: 'You were signed out. Sign in again to keep chatting.' }));
        api.addEventListener('auth-problem', () => this.onAuthProblem());
        api.addEventListener('waiting', () => { if (this.isOpen() && this.top()?.kind !== 'waiting') this.reset(waitingScreen); });
        api.addEventListener('profile', () => this.publishState());   // a new name, admin flag, waiting
        this.api = api;
        return api;
      }).catch((e) => { this.apiPromise = null; throw e; });
    }
    return this.apiPromise;
  }

  get me() { return this.api?.profile; }

  /* ---------- open / close ---------- */
  async open(opts = {}) {
    this.buildShell();
    if (opts.share) this.pendingShare = opts.share;
    // (returnTo: 'tool:time' — opened from a Game tool; Back there goes back to the tool)
    this.pendingScreen = MENU_SCREENS.has(opts.screen) ? { screen: opts.screen, id: opts.id || null, returnTo: opts.returnTo || null } : null;
    this.show({ fromMenu: !!opts.fromMenu, fromTool: !!opts.fromTool });
    if (opts.join) { this.pendingScreen = null; await this.openJoin(opts.join); return; }
    if (this.me && this.ready) {
      if (this.me.pending) { this.pendingScreen = null; this.reset(waitingScreen); return; }
      this.outbox.load(this.me.id);
      if (this.pendingShare) this.startShare();
      else if (this.pendingScreen) this.runPendingScreen();
      else if (!this.stack.length || this.top().kind === 'auth') this.reset(homeScreen);
      else this.top().onShow?.();          // the screen you left catches up (new messages, read)
      this.refreshAll();
      this.schedulePolls();
      return;
    }
    this.reset(loadingScreen);
    try {
      const api = await this.getApi();
      if (!this.ready) { await api.init(); this.ready = true; }
    } catch (e) {
      this.reset(problemScreen, { message: friendlyError(e), retry: () => this.open() });
      return;
    }
    if (!this.me) {
      this.publishState();
      // "I have a code" from the menu: straight to the code tab. Anything else: sign in
      // first, then the screen picked in the menu.
      if (this.pendingScreen?.screen === 'code') { this.pendingScreen = null; this.reset(authScreen, { mode: 'join' }); return; }
      this.reset(authScreen, { mode: 'signin' });
      return;
    }
    this.afterSignIn();
  }

  /** The chat screen picked in the menu (☰). Chats is always underneath, so Back goes to
   *  Chats (not out of chat). */
  runPendingScreen() {
    const p = this.pendingScreen;
    this.pendingScreen = null;
    if (!p || !this.me) return;
    if (this.top()?.kind !== 'home' || this.stack.length !== 1) this.reset(homeScreen);
    switch (p.screen) {
      case 'new': this.go(newChatScreen); break;
      case 'friends': this.go(friendsScreen); break;
      case 'settings': this.go(settingsScreen); break;
      case 'admin': if (this.me.is_admin) this.go(adminScreen); break;
      case 'alliance': if (p.id) this.go(conversationScreen, { id: p.id }); break;
      case 'alliance-info': if (p.id) this.go(conversationInfoScreen, { id: p.id }); break;
      case 'events': if (p.id) this.go(eventsScreen, { id: p.id, returnTo: p.returnTo }); break;
      case 'code': this.askJoinCode(); break;
      case 'gifts': giftSheet(this); break;       // the ☰ "🎁 N codes to redeem" row: over Chats
      default: break;
    }
  }

  /** A signed-in member pastes an alliance's join link (or "New alliance" code). */
  async askJoinCode() {
    const v = await this.prompt('Paste your alliance’s join link or code', {
      label: 'Join link or code', ok: 'Next', placeholder: 'ABCD-2345 or a join link', maxlength: 400,
      validate: (x) => (extractCode(x) ? null : 'That doesn’t look like a join link or code'),
    });
    if (v !== null && v !== undefined && extractCode(v)) this.openJoin(extractCode(v));
  }


  /** An alliance join link (or "New alliance" code): show who it's for, then the join
   *  screen (new account), the one-tap confirm (signed in), or why it doesn't work. */
  async openJoin(code) {
    this.reset(loadingScreen);
    let info = null;
    try {
      const api = await this.getApi();
      if (!this.ready) { await api.init(); this.ready = true; }
      info = await api.linkInfo(code);
    } catch (e) {
      this.reset(problemScreen, { message: friendlyError(e), retry: () => this.open({ join: code }) });
      return;
    }
    if (!info) {
      forgetJoinCode();
      this.reset(problemScreen, {
        message: 'This link doesn’t work any more — ask your R5/R4 in the game for the new one.',
        retry: () => (this.me ? this.reset(this.me.pending ? waitingScreen : homeScreen) : this.reset(authScreen, { mode: 'signin' })),
        retryLabel: 'Go to chat',
      });
      return;
    }
    if (this.me && !this.me.pending) {
      // Chats underneath, so Back goes there (not out of chat)
      this.reset(homeScreen);
      this.go(joinConfirmScreen, { code, info });
      if (!this.loaded.convos) this.refreshConvos();
    } else if (this.me) this.reset(joinConfirmScreen, { code, info });
    else this.reset(joinScreen, { code, info });
  }

  /** After joining: straight into that chat. */
  openConversation(id) {
    this.reset(homeScreen);
    if (id) this.go(conversationScreen, { id });
  }

  /** For members who are signed in: fill the unread badge without opening anything. */
  async startBackground() {
    try {
      const api = await this.getApi();
      if (!this.ready) { await api.init(); this.ready = true; }
      this.publishState();                         // the menu: signed in as …, waiting, or signed out
      if (!this.me || this.me.pending) return;     // a waiting account holds no live connection
      this.outbox.load(this.me.id);
      api.startLive();
      this.reconcilePush();
      await this.refreshAll();
      this.schedulePolls();
    } catch {
      // the badge is a nicety: stay quiet. (A login that turned out to be gone: the menu
      // goes back to what a visitor sees; offline: it keeps "signed in on this device".)
      if (!hasSavedSession()) this.publishState({ force: true });
    }
  }

  afterSignIn({ joinedCode = null } = {}) {
    this.publishState();
    if (this.me?.pending) {                 // waiting to be let into an alliance
      this.pendingScreen = null;
      this.api.stopLive();
      this.reset(waitingScreen);
      return;
    }
    if (this.pendingJoin && !joinedCode) {  // signed in from a join link's screen: finish joining
      const code = this.pendingJoin;
      this.pendingJoin = null;
      this.pendingScreen = null;
      this.outbox.load(this.me.id);
      this.api.startLive();
      this.refreshAll();
      this.openJoin(code);
      return;
    }
    this.outbox.load(this.me.id);
    this.api.startLive();
    this.reconcilePush();
    this.loaded = { convos: false, friends: false };
    this.errors = { convos: null, friends: null };
    this.reset(homeScreen);
    this.refreshAll();
    if (this.pendingShare) this.startShare();
    else if (this.pendingScreen) this.runPendingScreen();
    this.schedulePolls();
  }

  startShare() {
    const art = this.pendingShare;
    this.pendingShare = null;
    if (!this.stack.length || this.top().kind === 'auth' || this.top().kind === 'loading') this.reset(homeScreen);
    this.go(shareScreen, { art });
  }

  isOpen() { return !!this.el && !this.el.hidden; }

  buildShell() {
    if (this.el) return;
    this.backBtn = h('button', { class: 'chat-icon-btn chat-back', type: 'button', 'aria-label': 'Back', title: 'Back', onclick: () => this.back() },
      h('span', { 'aria-hidden': 'true', text: '‹' }));
    this.titleEl = h('h2', { class: 'chat-title', id: 'chat-title', text: 'Chat' });
    this.actionsEl = h('div', { class: 'chat-top-actions' });
    this.closeBtn = h('button', { class: 'chat-icon-btn chat-close', type: 'button', 'aria-label': 'Close chat', title: 'Close chat', onclick: () => this.close() },
      h('span', { 'aria-hidden': 'true', text: '×' }));
    this.bodyEl = h('div', { class: 'chat-body' });
    this.toastEl = h('div', { class: 'chat-toast', role: 'status', 'aria-live': 'polite' });
    this.panel = h('div', { class: 'chat-panel', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'chat-title' },
      h('div', { class: 'chat-top' }, this.backBtn, this.titleEl, this.actionsEl, this.closeBtn),
      this.bodyEl,
      this.toastEl);
    this.el = h('div', { class: 'chat-overlay', id: 'chat-overlay', hidden: true }, this.panel);
    this.el.addEventListener('click', (e) => { if (e.target === this.el) this.close(); });
    document.body.append(this.el);
    // Esc goes back one screen (capture phase, so the gallery's own Esc handling —
    // e.g. closing the picture view underneath — does not fire as well).
    document.addEventListener('keydown', (e) => {
      if (e.key !== 'Escape' || !this.isOpen()) return;
      if (e.isComposing) return;   // the keyboard's own composing comes first
      // the message box closes its @mention suggestions itself (and stops the key there)
      if (e.target?.closest?.('.cm-compose-wrap')?.querySelector('.cm-mentions:not([hidden])')) return;
      e.stopImmediatePropagation();
      e.preventDefault();
      if (this.dialog) this.dialog.cancel();
      else this.back();
    }, true);
  }

  show({ fromMenu = false, fromTool = false } = {}) {
    if (this.isOpen()) return;
    this.lastFocus = document.activeElement;
    if (fromTool) this.lastFocus = document.getElementById('hamburger');
    // opened from the menu, which closes (perhaps before chat finished loading): give
    // focus back to the menu button afterwards
    if (fromMenu || this.lastFocus?.closest?.('#themes-drawer')) this.lastFocus = document.getElementById('hamburger');
    this.el.hidden = false;
    document.documentElement.classList.add('chat-open');
    requestAnimationFrame(() => this.el.classList.add('open'));
    if (!this.historyPushed) {
      // (from a Game tool: its history entry becomes chat's, so Back does not stack up)
      try { history[fromTool ? 'replaceState' : 'pushState']({ frostlineChat: true }, ''); this.historyPushed = true; } catch { /* no history API */ }
    }
    const btn = document.getElementById('btn-chat');
    if (btn) btn.setAttribute('aria-expanded', 'true');
  }

  close({ fromHistory = false } = {}) {
    if (!this.isOpen()) return;
    if (this.dialog) this.dialog.cancel();
    this.pendingShare = null;
    this.pendingScreen = null;
    forgetJoinCode();
    this.top()?.onHide?.({ closing: true });     // (the screen stays; opening chat again shows it)
    const topS = this.top();
    if (topS?.returnTo) { topS.returnTo = null; topS.onData?.('returnTo'); }   // no "‹ Game time" after a plain close
    this.el.classList.remove('open');
    this.el.hidden = true;
    document.documentElement.classList.remove('chat-open');
    const btn = document.getElementById('btn-chat');
    if (btn) btn.setAttribute('aria-expanded', 'false');
    if (!fromHistory && this.historyPushed) {
      this.historyPushed = false;
      try { history.back(); } catch { /* ignore */ }
    }
    try { this.lastFocus?.focus?.({ preventScroll: true }); } catch { /* element gone */ }
    this.schedulePolls();
  }

  // The phone's Back button: one chat screen back, then close chat (instead of leaving the site).
  onPopState() {
    if (!this.isOpen() || !this.historyPushed) return;
    this.historyPushed = false;
    if (this.dialog) { this.dialog.cancel(); this.repush(); return; }
    if (this.top()?.returnTo && this.leaveForTool({ popped: true })) return;
    if (this.stack.length > 1) { this.back(); this.repush(); return; }
    this.close({ fromHistory: true });
  }

  repush() {
    try { history.pushState({ frostlineChat: true }, ''); this.historyPushed = true; } catch { /* ignore */ }
  }

  /* ---------- screens ---------- */
  top() { return this.stack[this.stack.length - 1] || null; }

  go(factory, params = {}) {
    this.top()?.onHide?.();
    const s = factory(this, params);
    this.stack.push(s);
    this.render();
    s.onShow?.();
    this.schedulePolls();
    return s;
  }

  /** Opened from a Game tool ('tool:time'): chat closes and the tool opens again. popped:
   *  the phone's Back already took chat's history entry; otherwise the tool reuses it. */
  leaveForTool({ popped = false } = {}) {
    const name = /^tool:([a-z]+)$/.exec(this.top()?.returnTo || '')?.[1];
    const tools = window.FrostlineTools;
    if (!name || !tools) return false;
    const reuse = this.historyPushed && !popped;
    const s = this.stack.pop();
    s.onHide?.();
    s.destroy?.();
    this.render();
    this.historyPushed = false;
    this.close({ fromHistory: true });
    tools.open(name, { reuseEntry: reuse });
    return true;
  }

  back() {
    if (this.dialog) { this.dialog.cancel(); return; }
    if (this.top()?.returnTo && this.leaveForTool()) return;
    // a screen with unsaved work (the event editor) asks before it lets you go
    const ask = this.top()?.guard?.();
    if (ask) {
      const here = this.top();
      this.confirm(ask, { ok: 'Leave', cancel: 'Keep editing', danger: true }).then((ok) => { if (ok && this.top() === here) { here.guard = null; this.back(); } });
      return;
    }
    if (this.stack.length <= 1) { this.close(); return; }
    const s = this.stack.pop();
    s.onHide?.();
    s.destroy?.();
    this.render();
    this.top().onShow?.();
    this.schedulePolls();
  }

  /** Swap the top screen for another (e.g. "new chat" → the chat it opened). */
  replace(factory, params = {}) {
    const s = this.stack.pop();
    s?.onHide?.();
    s?.destroy?.();
    return this.go(factory, params);
  }

  reset(factory, params = {}) {
    for (const s of this.stack) { s.onHide?.(); s.destroy?.(); }
    this.stack = [];
    return this.go(factory, params);
  }

  render() {
    const s = this.top();
    if (!s || !this.el) return;
    this.titleEl.textContent = s.title || 'Chat';
    this.backBtn.hidden = this.stack.length <= 1;
    clear(this.actionsEl).append(...(s.actions || []));
    clear(this.bodyEl).append(s.body);
    this.panel.dataset.screen = s.kind || '';
    if (!JOIN_SCREENS.has(s.kind)) forgetJoinCode();     // joined, waiting, or went elsewhere
    this.bodyEl.scrollTop = 0;
    this.updateBadge();
    requestAnimationFrame(() => {
      if (s !== this.top()) return;
      const first = s.focus || this.bodyEl.querySelector('[autofocus]');
      if (first && window.matchMedia && !window.matchMedia('(pointer: coarse)').matches) first.focus({ preventScroll: true });
    });
  }

  setTitle(screen, text) {
    screen.title = text;
    if (screen === this.top() && this.titleEl) this.titleEl.textContent = text;
  }

  /* ---------- data ---------- */
  async refreshAll() {
    await Promise.allSettled([this.refreshConvos(), this.refreshFriends()]);
  }

  /** True when a reply that started as `uid` / generation `n` is still the newest, for the same member. */
  current(kind, n, uid) { return n === this.gen[kind] && !!this.me && this.me.id === uid; }

  async refreshConvos() {
    if (!this.me) return;
    const n = ++this.gen.convos;
    const uid = this.me.id;
    try {
      const rows = await this.api.conversations();
      if (!this.current('convos', n, uid)) return;
      this.convos = rows;
      this.loaded.convos = true;
      this.errors.convos = null;
      this.updateBadge();
      this.top()?.onData?.('convos');
    } catch (e) {
      if (!this.current('convos', n, uid)) return;
      if (!this.loaded.convos) { this.errors.convos = e; this.top()?.onData?.('convos-error', e); }
    }
  }

  async refreshFriends() {
    if (!this.me) return;
    const n = ++this.gen.friends;
    const uid = this.me.id;
    try {
      const [friends, blocked] = await Promise.all([this.api.friends(), this.api.blocked()]);
      if (!this.current('friends', n, uid)) return;
      const blockedSig = blocked.map((b) => b.user_id).sort().join(',');
      this.blockedChanged = blockedSig !== this.blockedSig;
      this.blockedSig = blockedSig;
      this.friends = friends;
      this.blocked = blocked;
      this.blockedIds = new Set(blocked.map((b) => b.user_id));
      this.loaded.friends = true;
      this.errors.friends = null;
      this.updateBadge();
      this.top()?.onData?.('friends');
    } catch (e) {
      if (!this.current('friends', n, uid)) return;
      if (!this.loaded.friends) { this.errors.friends = e; this.top()?.onData?.('friends-error', e); }
    }
  }

  /** "Loading…", or what went wrong with a Try again button, while a list has never loaded. */
  loadingNote(kind) {
    const err = this.errors[kind];
    if (!err) return h('p', { class: 'chat-dim', text: 'Loading…' });
    return h('div', { class: 'chat-center' },
      h('p', { class: 'chat-error', text: friendlyError(err) }),
      h('button', { class: 'chat-btn', type: 'button', text: 'Try again',
        onclick: () => { this.errors[kind] = null; this.top()?.onData?.(kind); (kind === 'friends' ? this.refreshFriends() : this.refreshConvos()); } }));
  }

  /** Run `fn` only if `screen` is still the one on top (a slow reply must not move you). */
  ifStillOn(screen, fn) {
    if (this.top() === screen && this.isOpen()) return fn();
    return undefined;
  }

  friendStatus(userId) {
    const f = this.friends.find((x) => x.user_id === userId);
    if (!f) return this.blockedIds.has(userId) ? 'blocked' : null;
    if (f.status === 'accepted') return 'friend';
    return f.incoming ? 'incoming' : 'outgoing';
  }

  convoName(c) {
    if (!c) return 'Chat';
    if (c.is_group && c.is_alliance) return allianceTitle({ name: c.name, tag: c.alliance_tag });
    if (c.is_group) return c.name || 'Group';
    if (!c.other_user) return 'Removed member';
    return nameOf({ display_name: c.other_display_name, username: c.other_username });
  }

  incomingCount() { return this.friends.filter((f) => f.status === 'pending' && f.incoming).length; }
  /** What is meant for you: everything in one-to-one chats; in groups @mentions of you,
   *  replies to you and new announcements (the database counts each message once, in
   *  for_me); group chatter alone never adds to the count. */
  forMeCount() { return this.convos.reduce((n, c) => n + Number(c.for_me ?? c.unread ?? 0) + Number(c.pending_requests || 0), 0); }
  /** Group chatter that is not for you (no mention, reply or new announcement): a quiet dot. */
  quietUnread() { return this.convos.some((c) => c.unread && !Number(c.for_me ?? c.unread)); }

  /** May I write in this chat? One-to-one: only while friends. A group: yes, unless only
   *  the owner/R5 and leaders/R4 write there and I am a member. */
  mayWrite(c) {
    if (!c) return false;
    if (!c.is_group) return !!c.other_user && this.friendStatus(c.other_user) === 'friend';
    return !(c.leaders_only && rankOf(c.my_role) < 4);
  }

  /** The calm badge: the menu button (☰) and Chat inside the menu count only what is
   *  meant for you. Group chatter shows as a quiet dot on Chat inside the menu, nowhere else. */
  updateBadge() {
    const total = this.me ? this.forMeCount() + this.incomingCount() : 0;
    const quiet = !!this.me && !total && this.quietUnread();
    for (const badge of document.querySelectorAll('[data-chat-badge]')) {
      const dot = quiet && !badge.classList.contains('chat-badge-burger');
      badge.textContent = dot ? '' : total > 99 ? '99+' : String(total);
      badge.classList.toggle('is-dot', dot);
      badge.hidden = total === 0 && !dot;
    }
    const btn = document.getElementById('btn-chat');
    if (btn) btn.setAttribute('aria-label', total ? `Open chat — ${total} new for you` : quiet ? 'Open chat — new group messages' : 'Open chat');
    const burger = document.getElementById('hamburger');
    if (burger) burger.setAttribute('aria-label', total ? `Open menu — ${total} new for you in chat` : 'Open menu');
    const friendsDot = this.actionsEl?.querySelector('.chat-friends-btn .chat-dot');
    if (friendsDot) friendsDot.hidden = this.incomingCount() === 0;
    this.publishState();
  }

  /** Tell the menu (☰, chat/boot.js) who is signed in and what is waiting for them:
   *  name, admin, friend requests, alliances (new announcements; R5/R4: requests waiting). Sent only when
   *  something changed. Alliance rows only when the chats list really has alliance
   *  details (an older database doesn't). */
  publishState({ force = false } = {}) {
    if (!this.ready && !force) return;
    const me = this.me;
    const state = !me ? 'visitor' : me.pending ? 'waiting' : 'member';
    const member = state === 'member';
    const alliances = member && this.loaded.convos
      ? this.convos.filter((c) => c.is_group && c.is_alliance === true).map((c) => ({
        id: c.id,
        title: this.convoName(c),
        tag: typeof c.alliance_tag === 'string' ? c.alliance_tag : '',
        forMe: Number(c.for_me ?? c.unread ?? 0) || 0,
        announce: Number(c.new_announcements) || 0,          // "📣 New announcement" on its row
        pending: Number.isFinite(Number(c.pending_requests)) ? Number(c.pending_requests) : 0,
        leader: rankOf(c.my_role) >= 4,
      })).slice(0, 2)
      : [];
    const detail = {
      state,
      name: me ? nameOf(me) : '',
      isAdmin: member && !!me.is_admin,
      friendRequests: member ? this.incomingCount() : 0,
      // (no chats yet: nothing to tell from — the live database has alliances, so offer it)
      allianceReady: member && this.loaded.convos && (!this.convos.length || this.convos.some((c) => 'is_alliance' in c)),
      alliances,
      // the ☰ "🎁 N codes to redeem" row: the chats list's gift_pending, all groups together (0 on a
      // database without gift codes)
      gifts: member && this.loaded.convos ? this.convos.reduce((n, c) => n + (Number(c.gift_pending) || 0), 0) : 0,
    };
    const sig = JSON.stringify(detail);
    if (sig === this.stateSig) return;
    this.stateSig = sig;
    window.dispatchEvent(new CustomEvent('frostline:chat-state', { detail }));
  }

  debounce(key, fn, ms) {
    clearTimeout(this.timers[key]);
    this.timers[key] = setTimeout(fn, ms);
  }

  /** Run fn at most once per `ms` (later calls in the window ride along with the first). */
  throttle(key, fn, ms) {
    if (this.timers[key]) return;
    this.timers[key] = setTimeout(() => { this.timers[key] = null; fn(); }, ms);
  }

  /* ---------- live updates + polling fallback ---------- */
  /** A chat changed (new, deleted or edited messages): the open conversation fetches just
   *  the changes; the chats list refreshes shortly after. */
  onSignal(sig) {
    if (!sig || !this.me) return;
    // a reaction (or other in-message change) moves seq but not msg_seq: the open chat
    // fetches it, but the chats list has nothing new to show
    const cid = sig.conversation_id;
    const ms = Number(sig.msg_seq || 0);
    const listChanged = !ms || ms > (this.msgSeq[cid] || 0);
    if (ms) this.msgSeq[cid] = Math.max(ms, this.msgSeq[cid] || 0);
    const s = this.isOpen() && !document.hidden ? this.top() : null;
    if (s && s.convoId === sig.conversation_id && s.onSignal) {
      // the open chat fetches just its changes; the chats list catches up when you go back
      s.onSignal(Number(sig.seq));
      this.convosStale = true;
      return;
    }
    if (!listChanged) return;
    // the list (and the badge) catch up shortly — at most once every 2 s while chat is
    // closed, so a busy chat doesn't refetch it on every message (and never starves it)
    if (this.isOpen()) this.debounce('convos', () => this.refreshConvos(), 600);
    else this.throttle('convos-bg', () => this.refreshConvos(), 2000);
  }

  onLiveEvent(ev) {
    if (!ev || !this.me) return;
    if (ev.kind === 'friends') this.debounce('friends', () => this.refreshFriends(), 300);
    else this.debounce('convos', () => this.refreshConvos(), 300);
  }

  /** Instant updates arrive over a live connection when the network allows it; this
   *  polling keeps chat working (a little slower) whenever it does not. */
  schedulePolls() {
    clearTimeout(this.timers.poll);
    if (!this.me || document.hidden) return;
    const s = this.isOpen() ? this.top() : null;
    const inChat = !!(s?.poll);
    let ms;
    if (this.api.live) ms = inChat ? 20000 : this.isOpen() ? 30000 : 120000;
    else ms = inChat ? 4000 : this.isOpen() ? 12000 : 60000;
    this.timers.poll = setTimeout(() => this.pollTick(), ms);
  }

  async pollTick() {
    this.tick += 1;
    try {
      const s = this.isOpen() ? this.top() : null;
      if (s?.poll) {
        await s.poll();
        if (this.tick % 3 === 0) await this.refreshAll();
      } else {
        await this.refreshAll();
      }
    } catch { /* keep going */ }
    this.schedulePolls();
  }

  onVisibility() {
    if (!this.me) return;
    if (document.hidden) {
      clearTimeout(this.timers.poll);
      if (this.isOpen()) this.top()?.onHidden?.();
      // in the background for a while (playing the game): let go of the live connection —
      // the free plan allows 200 at once, and it saves battery. Back on screen, it reconnects.
      clearTimeout(this.timers.idle);
      this.timers.idle = setTimeout(() => { if (document.hidden && this.api) this.api.stopLive(); }, 120000);
      return;
    }
    clearTimeout(this.timers.idle);
    if (this.api && !this.api.channel) this.api.startLive();
    this.outbox.kick(true);
    const s = this.isOpen() ? this.top() : null;
    if (s?.onVisible) s.onVisible();
    else if (s?.poll) s.poll().catch(() => {});
    this.refreshAll();
    this.schedulePolls();
  }

  /** note: shown on the sign-in screen when the login was ended for us (not a deliberate sign-out). */
  onSignedOut({ note = '', deliberate = false, uid = null } = {}) {
    if (deliberate && uid) { this.outbox.clear(uid); drafts.clear(uid); recentArt.clear(uid); }
    this.pendingScreen = null;
    this.convos = [];
    this.friends = [];
    this.blocked = [];
    this.blockedIds = new Set();
    this.loaded = { convos: false, friends: false };
    this.errors = { convos: null, friends: null };
    this.gen.convos += 1;                    // anything still in flight is now stale
    this.gen.friends += 1;
    this.blockedSig = '';
    resetEventData();                        // the next account sees only its own groups' events
    resetPollData();                         // … and polls
    resetGiftData();                         // … and gift codes (cards, marks, the ☰ sheet's data)
    resetActivityData();                     // … and the leaders' activity charts
    clearTimeout(this.timers.poll);
    this.updateBadge();
    if (this.isOpen()) this.reset(authScreen, { mode: 'signin', note });
    else this.stack = [];
  }

  async onAuthProblem() {
    if (this.authFixing) return;
    this.authFixing = true;
    try {
      const { error } = await this.api.sb.auth.refreshSession();
      if (error) throw error;
      await this.api.loadProfile();
    } catch {
      await this.api.signOut({ forced: true });
      this.onSignedOut({ note: 'You were signed out. Sign in again to keep chatting.' });
    } finally {
      this.authFixing = false;
    }
  }

  /* ---------- small UI services for the screens ---------- */
  toast(msg, ms = 2600) {
    if (!this.isOpen()) { (this.host.toast || (() => {}))(msg, ms); return; }
    this.toastEl.textContent = msg;
    this.toastEl.classList.add('show');
    clearTimeout(this.timers.toast);
    this.timers.toast = setTimeout(() => this.toastEl.classList.remove('show'), ms);
  }

  /** Copy art the way the gallery does (spaces become game-safe spaces). */
  async copyArt(text, btn) {
    if (typeof this.host.copyArt === 'function') { await this.host.copyArt(text, btn); return; }
    await copyText(text);
    this.toast('Copied');
  }

  /** wos135: has this device confirmed the gallery's 18+ check? */
  adultOk() {
    return typeof this.host.adultOk === 'function' && !!this.host.adultOk();
  }

  /** wos135: shared art stays covered — no title, no art, no copy — unless this device confirmed
   *  the 18+ check, or the card is exactly an All-ages piece as the gallery has it now: its id is
   *  marked All ages AND its text and title match that piece's current art and title. The server
   *  keeps whatever text and title the sender sent with an id (and a message keeps the copy it was
   *  sent with), so the id alone proves nothing. Art the gallery does not know (deleted, not
   *  loaded, no id) counts as 18+. Takes a message (art_id / art_text / art_title) or an unsent
   *  outbox item ({ art: { id, art, title } }). */
  artHidden(m) {
    if (this.adultOk()) return false;
    const host = this.host;
    const id = m?.art_id ?? m?.art?.id ?? null;
    const text = m?.art_text ?? m?.art?.art ?? null;
    const title = m?.art_title ?? m?.art?.title ?? null;
    return !(id && typeof text === 'string' && typeof host.isAllAgesArt === 'function' && host.isAllAgesArt(id, text, title));
  }

  /** The gallery's birth-year check (resolves true once confirmed). */
  askAge() {
    return typeof this.host.askAge === 'function' ? this.host.askAge() : Promise.resolve(false);
  }

  /** Copy shared art for the game (spaces become game-safe spaces) and say where to paste. */
  async copyArtForWos(m, btn) {
    if (this.artHidden(m)) { this.askAge(); return; }   // wos135: 18+ art — the check first
    const text = m.art_text || m.art?.art || '';
    if (!text) return;
    if (btn && typeof this.host.copyArt === 'function') await this.host.copyArt(text, btn);
    else if (typeof this.host.copyArt === 'function') await this.host.copyArt(text, document.createElement('button'));
    else await copyText(text);
    if (m.art_id) this.rememberArt(m.art_id);
    this.toast('Copied — paste it in WoS chat');
  }

  /** An announcement for WoS: its text exactly as written (plain spaces, so it still wraps
   *  in the game) — no 📣 header, no "Announced by". Art alone is copied the art way. */
  async copyForWos(m, btn) {
    if (!m.body) { await this.copyArtForWos(m, btn); return; }
    await copyText(m.body);
    this.toast('Copied — paste it in WoS');
  }

  /** Art you sent or copied here shows first under Recent in the art drawer. */
  rememberArt(id) { if (this.me) recentArt.add(this.me.id, id); }

  /** A sheet that slides up from the bottom of the chat. build(done) → { body, focus };
   *  resolves what done() was given (null when closed). Esc / Back close it. */
  openSheet(build, { label = '', cls = '' } = {}) {
    if (this.dialog) this.dialog.cancel();
    return new Promise((resolve) => {
      let finished = false;
      const back = document.activeElement;
      const inerted = [];
      const done = (v) => {
        if (finished) return;
        finished = true;
        wrap.remove();
        for (const el of inerted) el.inert = false;
        this.dialog = null;
        resolve(v ?? null);
        try {
          if (back && document.contains(back) && back !== document.body) back.focus({ preventScroll: true });
          else this.top()?.focus?.focus?.({ preventScroll: true });
        } catch { /* gone */ }
      };
      const spec = build(done);
      const sheet = h('div', { class: `chat-sheet ${cls}`.trim(), role: 'dialog', 'aria-modal': 'true', 'aria-label': label },
        h('div', { class: 'chat-sheet-grip', 'aria-hidden': 'true' }), ...(spec.body || []).filter(Boolean));
      const wrap = h('div', { class: 'chat-sheet-wrap' }, sheet);
      wrap.addEventListener('click', (e) => { if (e.target === wrap) done(null); });
      this.panel.append(wrap);
      // only the sheet can be reached while it is open (the toast stays readable)
      for (const el of this.panel.children) {
        if (el !== wrap && el !== this.toastEl && !el.inert) { el.inert = true; inerted.push(el); }
      }
      this.dialog = { cancel: () => done(null) };
      requestAnimationFrame(() => {
        wrap.classList.add('open');
        const f = spec.focus || sheet.querySelector('button:not(.chat-sheet-close)') || sheet.querySelector('button');
        const typing = f && f.matches('input, textarea');
        if (f && !(typing && window.matchMedia?.('(pointer: coarse)').matches)) f.focus({ preventScroll: true });
      });
    });
  }

  /** In-panel confirm: resolves true / false. */
  confirm(message, { ok = 'OK', cancel = 'Cancel', danger = false } = {}) {
    return this.openDialog((done) => {
      const okBtn = h('button', { class: `chat-btn ${danger ? 'danger' : 'primary'}`, type: 'button', text: ok, onclick: () => done(true) });
      return { body: [h('p', { class: 'chat-dialog-msg', text: message })], buttons: [h('button', { class: 'chat-btn', type: 'button', text: cancel, onclick: () => done(false) }), okBtn], focus: okBtn, cancelValue: false };
    });
  }

  /** In-panel prompt: resolves the text, or null when cancelled. */
  prompt(message, { label = '', value = '', ok = 'OK', type = 'text', placeholder = '', maxlength = 300, validate = null, autocomplete = 'off' } = {}) {
    return this.openDialog((done) => {
      const input = h('input', { class: 'chat-input', type, value, placeholder, maxlength, autocomplete, autocapitalize: 'off', spellcheck: 'false' });
      const err = h('div', { class: 'chat-error', role: 'alert' });
      const submit = () => {
        const v = input.value;
        const problem = validate ? validate(v) : null;
        if (problem) { err.textContent = problem; input.focus(); return; }
        done(v);
      };
      input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); submit(); } });
      return {
        body: [h('p', { class: 'chat-dialog-msg', text: message }), label ? field(label, input) : input, err],
        buttons: [h('button', { class: 'chat-btn', type: 'button', text: 'Cancel', onclick: () => done(null) }),
          h('button', { class: 'chat-btn primary', type: 'button', text: ok, onclick: submit })],
        focus: input,
        cancelValue: null,
      };
    });
  }

  openDialog(build) {
    if (this.dialog) this.dialog.cancel();
    return new Promise((resolve) => {
      let finished = false;
      const done = (v) => {
        if (finished) return;
        finished = true;
        wrap.remove();
        this.dialog = null;
        resolve(v);
      };
      const spec = build(done);
      const box = h('div', { class: 'chat-dialog', role: 'alertdialog', 'aria-modal': 'true' },
        ...spec.body, h('div', { class: 'chat-dialog-buttons' }, ...spec.buttons));
      const wrap = h('div', { class: 'chat-dialog-wrap' }, box);
      wrap.addEventListener('click', (e) => { if (e.target === wrap) done(spec.cancelValue); });
      this.panel.append(wrap);
      this.dialog = { cancel: () => done(spec.cancelValue) };
      requestAnimationFrame(() => spec.focus?.focus());
    });
  }
}

/* ======================= screens ======================= */

function loadingScreen() {
  return { kind: 'loading', title: 'Chat', body: h('div', { class: 'chat-center' }, h('div', { class: 'chat-spinner', 'aria-hidden': 'true' }), h('p', { text: 'Opening chat…' })) };
}

function problemScreen(_app, { message, retry, retryLabel = 'Try again' }) {
  return {
    kind: 'problem',
    title: 'Chat',
    body: h('div', { class: 'chat-center' },
      h('p', { class: 'chat-error', text: message }),
      h('button', { class: 'chat-btn primary', type: 'button', text: retryLabel, onclick: retry })),
  };
}

/** Sign in, or join with an invite code. */
export function authScreen(app, { mode = 'signin', note = '', username = '' } = {}) {
  const s = { kind: 'auth', title: 'Frostline Chat' };
  const wrap = h('div', { class: 'chat-auth' });
  const tabs = h('div', { class: 'chat-seg', role: 'tablist' });
  const formHolder = h('div');
  const share = app.pendingShare;
  const banner = h('p', { class: 'chat-note', role: 'status', hidden: true });
  let prefillUser = username || '';
  add(wrap,
    h('div', { class: 'chat-auth-hero' },
      h('div', { class: 'chat-auth-icon', 'aria-hidden': 'true', text: '💬' }),
      h('p', { text: 'Chat with friends and send them art from the gallery.' }),
      h('p', { class: 'chat-dim', text: 'Invite only — an admin gives each new member a code.' })),
    note ? h('p', { class: 'chat-note', text: note }) : null,
    share ? h('p', { class: 'chat-note', text: `Sign in to send “${share.title || 'this art'}”.` }) : null,
    banner,
    tabs,
    formHolder);
  const tabBtn = (id, label) => h('button', {
    class: 'chat-seg-btn', type: 'button', role: 'tab', 'aria-selected': String(mode === id),
    text: label, onclick: () => { mode = id; draw(); },
  });

  function signInForm() {
    const user = h('input', { class: 'chat-input', name: 'username', autocomplete: 'username', autocapitalize: 'none', autocorrect: 'off', spellcheck: 'false', maxlength: 21, required: true, autofocus: true, value: prefillUser });
    const pass = h('input', { class: 'chat-input', name: 'password', type: 'password', autocomplete: 'current-password', required: true });
    const err = h('div', { class: 'chat-error', role: 'alert' });
    const submit = h('button', { class: 'chat-btn primary wide', type: 'submit', text: 'Sign in' });
    const form = h('form', { class: 'chat-form', novalidate: true },
      field('Username', user), field('Password', pass, null), showToggle(pass), err, submit);
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      err.textContent = '';
      busy(submit, async () => {
        try {
          await (await app.getApi()).signIn(user.value, pass.value);
          app.afterSignIn();
        } catch (e2) {
          err.textContent = friendlyError(e2);
          pass.select();
        }
      });
    });
    s.focus = user;
    return form;
  }

  function joinForm() {
    const code = h('input', { class: 'chat-input chat-code', name: 'invite', autocomplete: 'off', autocapitalize: 'characters', autocorrect: 'off', spellcheck: 'false', maxlength: 400, placeholder: 'ABCD-2345 or a join link', required: true, autofocus: true });
    // a pasted join link or a whole WoS message: keep just the code
    code.addEventListener('change', () => { const c = extractCode(code.value); if (c) code.value = `${c.slice(0, 4)}-${c.slice(4)}`; });
    const user = h('input', { class: 'chat-input', name: 'username', autocomplete: 'username', autocapitalize: 'none', autocorrect: 'off', spellcheck: 'false', maxlength: 20, required: true });
    const disp = h('input', { class: 'chat-input', name: 'display', autocomplete: 'nickname', maxlength: 40 });
    const pass = h('input', { class: 'chat-input', name: 'new-password', type: 'password', autocomplete: 'new-password', required: true, minlength: 8 });
    const err = h('div', { class: 'chat-error', role: 'alert' });
    const submit = h('button', { class: 'chat-btn primary wide', type: 'submit', text: 'Join Frostline chat' });
    const fields = { invite: code, username: user, password: pass };
    const form = h('form', { class: 'chat-form', novalidate: true },
      field('Invite code or join link', code),
      field('Pick a username', user, '3–20 lowercase letters, numbers or _ — friends add you by this name.'),
      field('Your name in WoS (optional)', disp, 'Shown in chats. You can change it later.'),
      field('Pick a password', pass, 'At least 8 characters.'),
      showToggle(pass), err, submit);
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      err.textContent = '';
      for (const f of Object.values(fields)) f.classList.remove('invalid');
      const typed = extractCode(code.value) || normInvite(code.value);
      const problem = !/^[A-Z0-9]{8}$/.test(typed) ? ['invite', 'Invite codes are 8 letters and numbers']
        : !USERNAME_RE.test(user.value.trim().toLowerCase()) ? ['username', 'Usernames are 3–20 lowercase letters, numbers or _']
          : pass.value.length < 8 ? ['password', 'Passwords need at least 8 characters'] : null;
      if (problem) {
        err.textContent = problem[1];
        fields[problem[0]].classList.add('invalid');
        fields[problem[0]].focus();
        return;
      }
      busy(submit, async () => {
        try {
          // an alliance link's code: the alliance's own join screen instead
          const info = await (await app.getApi()).linkInfo(typed).catch(() => null);
          if (info) { app.reset(joinScreen, { code: typed, info }); return; }
          await (await app.getApi()).signUp({ invite: typed, username: user.value, password: pass.value, displayName: disp.value });
          app.afterSignIn();
          app.toast('Welcome to Frostline chat!');
        } catch (e2) {
          if (e2.accountCreated) {
            // the account exists — don't let them burn another invite: go to Sign in
            prefillUser = user.value.trim().toLowerCase();
            banner.textContent = e2.message;
            banner.hidden = false;
            mode = 'signin';
            draw();
            return;
          }
          err.textContent = friendlyError(e2);
          if (e2.field && fields[e2.field]) { fields[e2.field].classList.add('invalid'); fields[e2.field].focus(); }
        }
      });
    });
    s.focus = code;
    return form;
  }

  function draw() {
    clear(tabs).append(tabBtn('signin', 'Sign in'), tabBtn('join', 'I have a code'));
    clear(formHolder).append(mode === 'join' ? joinForm() : signInForm());
    if (s === app.top()) requestAnimationFrame(() => s.focus && !window.matchMedia('(pointer: coarse)').matches && s.focus.focus());
  }
  draw();
  s.body = wrap;
  return s;
}

function showToggle(input) {
  const cb = h('input', { type: 'checkbox', onchange: (e) => { input.type = e.target.checked ? 'text' : 'password'; } });
  return h('label', { class: 'chat-check' }, cb, ' Show password');
}

/** The chats list. */
export function homeScreen(app) {
  const s = { kind: 'home', title: 'Chats' };
  const list = h('div', { class: 'chat-list' });
  const friendsBtn = iconBtn('👥', 'Friends', () => app.go(friendsScreen), { badge: true, cls: 'chat-friends-btn' });
  s.actions = [
    iconBtn('✎', 'New chat', () => app.go(newChatScreen), { cls: 'chat-new-btn' }),
    friendsBtn,
    iconBtn('⚙', 'Settings', () => app.go(settingsScreen), { cls: 'chat-settings-btn' }),
  ];
  const me = () => app.me?.id;

  function row(c) {
    const name = app.convoName(c);
    const mine = c.last_sender && c.last_sender === me();
    const preview = c.last_preview ? `${mine ? 'You: ' : ''}${c.last_preview}` : (c.is_group ? `${c.member_count} people` : 'No messages yet');
    const forMe = Number(c.for_me ?? c.unread ?? 0);
    const quiet = !forMe && c.unread > 0;
    const n = forMe > 99 ? '99+' : forMe;
    const count = forMe && Number(c.new_announcements) > 0
      ? h('span', { class: 'chat-unread is-announce', text: `📣${n}`, 'aria-label': `${forMe} for you — new announcement` })
      : forMe
        ? h('span', { class: `chat-unread${c.is_group ? ' is-mention' : ''}`, text: `${c.is_group ? '@' : ''}${n}`, 'aria-label': c.is_group ? `${forMe} for you` : `${forMe} unread` })
        : quiet ? h('span', { class: 'chat-unread-dot', 'aria-label': 'New messages' }) : null;
    return h('button', { class: `chat-row${forMe ? ' has-unread' : ''}${quiet ? ' is-quiet' : ''}`, type: 'button', dataset: { id: c.id }, onclick: () => app.go(conversationScreen, { id: c.id }) },
      avatar(c.is_group ? c.id : c.other_user, name, { group: c.is_group }),
      h('span', { class: 'chat-row-main' },
        h('span', { class: 'chat-row-name', text: name }),
        h('span', { class: 'chat-row-preview', text: preview })),
      h('span', { class: 'chat-row-side' },
        h('span', { class: 'chat-row-time', text: shortTime(c.last_message_at || c.created_at) }),
        count));
  }

  function draw(what, err) {
    if (what === 'friends') { app.updateBadge(); return; }
    clear(list);
    if (what === 'convos-error' && !app.loaded.convos) {
      list.append(h('div', { class: 'chat-center' },
        h('p', { class: 'chat-error', text: friendlyError(err) }),
        h('button', { class: 'chat-btn', type: 'button', text: 'Try again', onclick: () => app.refreshConvos() })));
      return;
    }
    if (!app.loaded.convos) { list.append(h('div', { class: 'chat-center chat-dim', text: 'Loading chats…' })); return; }
    if (!app.convos.length) {
      const hasFriends = app.friends.some((f) => f.status === 'accepted');
      list.append(h('div', { class: 'chat-empty' },
        h('div', { class: 'chat-empty-icon', 'aria-hidden': 'true', text: '❄' }),
        h('p', { text: hasFriends ? 'No chats yet — start one with a friend.' : 'No chats yet. Add a friend by their username to start chatting.' }),
        h('button', { class: 'chat-btn primary', type: 'button', text: hasFriends ? 'Start a chat' : 'Add a friend', onclick: () => app.go(hasFriends ? newChatScreen : friendsScreen) })));
      return;
    }
    for (const c of app.convos) list.append(row(c));
  }
  s.onData = draw;
  s.onShow = () => {
    draw();
    app.updateBadge();
    if (app.convosStale) { app.convosStale = false; app.refreshConvos(); }
  };
  s.body = h('div', { class: 'chat-home' }, list);
  draw();
  return s;
}
