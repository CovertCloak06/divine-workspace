// Frostline chat — the tiny part that loads with the gallery. It wires Chat in the menu
// (☰) — the card, and the chat rows under it — and "Send to a friend" in the picture view.
// The chat itself and the Supabase library load only when someone opens chat — or quietly
// in the background for a member already signed in on this device, so the counts can show.
import { hasSavedSession, hasPushOptIn } from './chat-api.js';

const btn = document.getElementById('btn-chat');
let uiPromise = null;

function loadUi() {
  if (!uiPromise) {
    uiPromise = import('./chat-ui.js')
      .then((m) => m.ensureChat())
      .catch((e) => { uiPromise = null; throw e; });
  }
  return uiPromise;
}

async function open(opts, el = null) {
  const spinners = [btn, el].filter(Boolean);
  for (const s of spinners) s.classList.add('is-loading');
  try {
    const chat = await loadUi();
    await chat.open(opts);
  } catch {
    const toast = window.FrostlineHost?.toast;
    if (toast) toast('Chat could not load — check your connection');
  } finally {
    for (const s of spinners) s.classList.remove('is-loading');
  }
}

/* ---------- the menu (☰): what the chat part shows, for who ----------
 * One writer: paintMenu(). At page load it knows only whether this device has a saved
 * chat login; after that it follows the 'frostline:chat-state' event that chat-ui.js
 * sends once it knows more (signed in as …, waiting, admin, alliances with their counts
 * for you — new announcements included — "a new announcement" and requests waiting). */
const SCREENS = new Set(['new', 'friends', 'code', 'settings', 'admin', 'alliance', 'alliance-info', 'events', 'gifts']);
const rowOf = (go) => document.querySelector(`#drawer-sections [data-chat-go="${go}"]`);
const count = (n) => (n > 99 ? '99+' : String(n));
const num = (n) => (typeof n === 'number' && Number.isFinite(n) && n > 0 ? n : 0);

function menuRow({ go, id, ico, isTag = false, label, sub, badge = 0 }) {
  const b = document.createElement('button');
  b.type = 'button';
  b.className = 'drawer-row';
  b.dataset.chatGo = go;
  b.dataset.id = id;
  const i = document.createElement('span');
  i.className = `drawer-row-ico${isTag ? ' is-tag' : ''}`;
  i.setAttribute('aria-hidden', 'true');
  i.textContent = ico;
  const t = document.createElement('span');
  t.className = 'drawer-row-text';
  const l = document.createElement('span');
  l.className = 'drawer-row-label';
  const lb = document.createElement('bdi');           // names can be written right-to-left
  lb.textContent = label;
  l.append(lb);
  t.append(l);
  if (sub) {
    const sl = document.createElement('span');
    sl.className = 'drawer-row-sub';
    const sb = document.createElement('bdi');
    sb.textContent = sub;
    sl.append(sb);
    t.append(sl);
  }
  b.append(i, t);
  if (badge) {
    const c = document.createElement('span');
    c.className = 'chat-badge drawer-row-badge';
    c.textContent = count(badge);
    b.append(c);
  }
  return b;
}

let painted = '';
function paintMenu(d = {}) {
  const state = ['visitor', 'saved', 'waiting', 'member'].includes(d.state) ? d.state : 'visitor';
  const sig = JSON.stringify({ ...d, state });
  if (sig === painted) return;
  painted = sig;
  const root = document.documentElement;
  root.dataset.chat = state;
  root.dataset.chatAdmin = state === 'member' && d.isAdmin ? '1' : '';
  const member = state === 'member';
  const known = state === 'saved' || member;
  const alliances = member && Array.isArray(d.alliances) ? d.alliances.slice(0, 2) : [];

  const sub = document.getElementById('drawer-chat-sub');
  if (sub) {
    sub.textContent = '';
    if (member && d.name) {
      const name = document.createElement('bdi');
      name.textContent = String(d.name);
      sub.append('Signed in as ', name);
    } else {
      sub.textContent = state === 'waiting' ? 'Waiting for your R5/R4 to let you in'
        : state === 'saved' ? 'Signed in on this device'
          : 'Invite-only · for alliances and friends';
    }
  }
  const show = (go, on) => { const r = rowOf(go); if (r) r.hidden = !on; };
  show('new', known);
  show('friends', known);
  show('settings', known);
  show('admin', member && !!d.isAdmin);
  show('code', state === 'visitor' || (member && !!d.allianceReady && !alliances.length));
  const fr = rowOf('friends')?.querySelector('.drawer-row-badge');
  if (fr) {
    const n = member ? num(d.friendRequests) : 0;
    fr.textContent = count(n);
    fr.hidden = !n;
  }

  // 🎁 gift codes still to redeem (Wave 4 step 5): a quiet grey row with a grey count — never a red
  // badge — "9+" from 9 (the database counts at most 9 per group)
  const gifts = rowOf('gifts');
  if (gifts) {
    const n = member ? num(d.gifts) : 0;
    gifts.hidden = !n;
    const c = gifts.querySelector('.drawer-row-count');
    if (c) c.textContent = n >= 9 ? '9+' : String(n);
    const w = gifts.querySelector('[data-gift-words]');
    if (w) w.textContent = n === 1 ? ' code to redeem' : ' codes to redeem';
    gifts.setAttribute('aria-label', n ? `Gift codes: ${n >= 9 ? '9 or more' : n} to redeem` : 'Gift codes');
  }

  const box = document.getElementById('drawer-chat-alliances');
  if (box) {
    box.textContent = '';
    for (const a of alliances) {
      if (!a || typeof a.id !== 'string') continue;
      const tag = typeof a.tag === 'string' ? a.tag.slice(0, 3) : '';
      const title = String(a.title || 'Alliance');
      box.append(menuRow({ go: 'alliance', id: a.id, ico: tag || '🛡', isTag: !!tag, label: title, sub: num(a.announce) ? '📣 New announcement' : 'Alliance chat', badge: num(a.forMe) }));
      if (a.leader) {
        box.append(menuRow({ go: 'alliance-info', id: a.id, ico: '📋', label: 'Requests & join link', sub: title, badge: num(a.pending) }));
      }
    }
  }
}

paintMenu({ state: hasSavedSession() ? 'saved' : 'visitor' });
window.addEventListener('frostline:chat-state', (e) => paintMenu(e.detail || {}));

// One listener for every chat row (the card has its own, below).
document.getElementById('drawer-sections')?.addEventListener('click', (e) => {
  const el = e.target.closest?.('[data-chat-go]');
  if (!el || !SCREENS.has(el.dataset.chatGo)) return;
  window.FrostlineHost?.closeMenu?.();
  open({ screen: el.dataset.chatGo, id: el.dataset.id || null, fromMenu: true }, el);
});

window.FrostlineChat = {
  open: () => open({}),
  /** One chat screen straight from the menu: new, friends, code, settings, admin,
   *  alliance (id), alliance-info (id), events (id). Anything else opens Chats. */
  openTo: (screen, id, extra = {}) => open({
    screen: SCREENS.has(screen) ? screen : null, id: id || null,
    // from a Game tool (tools/tools-boot.js): Back there goes back to the tool
    ...(/^tool:[a-z]{1,12}$/.test(extra?.returnTo || '') ? { returnTo: extra.returnTo, fromTool: !!extra.fromTool } : {}),
  }),
  /** This device has a saved chat login (the Game time tool shows "Your alliance's events"). */
  hasAccount: () => hasSavedSession(),
  /** My events in all my groups, soonest first; [] when signed out, null when they could not be loaded. */
  myEvents: () => (hasSavedSession() ? loadUi().then((c) => c.myEvents()).catch(() => null) : Promise.resolve([])),
  /** An alliance join link / code: the join screen (or one tap, when signed in). */
  join: (code) => open({ join: code }),
  /** art: { id, title, art } — opens chat on "Send to…" for that piece. */
  shareArt: (art) => open({ share: art }),
};

if (btn) {
  btn.addEventListener('click', () => {
    window.FrostlineHost?.closeMenu?.();   // the menu slides away, chat opens over the gallery
    open({ fromMenu: true });
  });
}

// Opened from an alliance join link: index.html already took the code out of the address
// bar (before anything could log it) and left it in this tab's sessionStorage. It stays
// there until the join is done or chat is closed (chat-ui.js clears it), so a reload in
// between — a first visit reloads once when the offline cache takes over — keeps it.
let joinCode = null;
try { joinCode = sessionStorage.getItem('frostline:join'); } catch { /* blocked */ }
if (joinCode && /^[A-Z0-9]{8}$/.test(joinCode)) open({ join: joinCode });

// A phone reminder that was tapped opens Frostline at #chat-events=<group> (sw.js builds that
// address itself). Read it when the page loads AND when the site was already open: take it out
// of the address bar, keep it in this tab until chat has opened, then show that group's Events
// (after signing in, if this phone is signed out).
const EVENTS_KEY = 'frostline:open-events';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
function takeEventsHash() {
  const m = /(?:^#|[#&])chat-events=([0-9a-f-]{36})(?:&|$)/.exec(location.hash || '');
  if (!m) return null;
  try { history.replaceState(history.state, '', location.pathname + location.search); } catch { /* old browser */ }
  if (!UUID.test(m[1])) return null;
  try { sessionStorage.setItem(EVENTS_KEY, m[1]); } catch { /* blocked */ }
  return m[1];
}
function openEvents(id) {
  if (!UUID.test(id || '')) return;
  open({ screen: 'events', id }).finally(() => { try { sessionStorage.removeItem(EVENTS_KEY); } catch { /* blocked */ } });
}
let eventsId = takeEventsHash();
if (!eventsId) { try { eventsId = sessionStorage.getItem(EVENTS_KEY); } catch { /* blocked */ } }
if (eventsId && !joinCode) openEvents(eventsId);

// A join link opened while the site is already open in this tab only changes the #…:
// take the code out of the address bar the same way, then open it.
window.addEventListener('hashchange', () => {
  const ev = takeEventsHash();
  if (ev) { openEvents(ev); return; }
  const m = /(?:^#|[#&])join=([A-Za-z0-9-]{8,9})/.exec(location.hash || '');
  if (!m) return;
  try { history.replaceState(history.state, '', location.pathname + location.search); } catch { /* old browser */ }
  const code = m[1].replace('-', '').toUpperCase();
  if (!/^[A-Z0-9]{8}$/.test(code)) return;
  try { sessionStorage.setItem('frostline:join', code); } catch { /* blocked */ }
  open({ join: code });
});

// The service worker (sw.js) talks to an open Frostline: a reminder arrived while it was on
// screen (it came without a sound; show it here), or a reminder was tapped (open its Events).
// Only the fields it checks are used, and only as text.
if (navigator.serviceWorker?.addEventListener) {
  navigator.serviceWorker.addEventListener('message', (e) => {
    const d = e.data;
    if (!d || typeof d !== 'object') return;
    if (d.type === 'frostline-open-events') { if (UUID.test(d.c || '')) openEvents(d.c); return; }
    if (d.type === 'frostline-reminder' && typeof d.title === 'string' && typeof d.body === 'string') {
      const msg = `🔔 ${d.title.slice(0, 120)} — ${d.body.slice(0, 60)}`;
      if (uiPromise) uiPromise.then((c) => c.toast(msg, 6000)).catch(() => {});
      else window.FrostlineHost?.toast?.(msg, 6000);
    }
  });
  try { navigator.serviceWorker.startMessages?.(); } catch { /* not needed there */ }
}

// Reminders were turned on in this browser, but nobody is signed in any more (the login ran out
// while Frostline was closed): this phone stops getting them, without loading chat.
if (!hasSavedSession() && hasPushOptIn()) {
  import('./chat-push.js').then((m) => m.forgetThisPhone(null, { forced: true })).catch(() => {});
}

if (hasSavedSession()) {
  const start = () => loadUi().then((chat) => chat.startBackground()).catch(() => {});
  if ('requestIdleCallback' in window) window.requestIdleCallback(start, { timeout: 5000 });
  else setTimeout(start, 2500);
}
