// Frostline chat — how one message looks: the bubble, the message it replies to,
// @mentions, reactions, pins, announcements (📣 cards), shared art drawn like the WoS chat
// bubble, and cards (📊 polls, drawn by chat-poll.js through ctx.cardFor). Everything a member
// typed goes on the page with textContent (never as HTML).
import { h, nameOf, nameColor, messageTime, rankChip } from './chat-dom.js';

const MENTION_RE = /@([A-Za-z0-9_]{3,20})/g;

/** wos135: what a shared art card is called in a one-line preview — its title, or just
 *  "🎨 Art" while the card itself would be covered (18+ art on a device that has not confirmed). */
export function artLabel(m, hidden) {
  return hidden ? '🎨 Art' : `🎨 ${m.art_title || 'Art'}`;
}

/** A short line for "replying to …", the top bar and the 📣/📌 sheet. `artHidden(m)` says whether
 *  the message's art card is covered on this device (wos135); without it, art is never named. */
export function previewOf(m, artHidden = () => true) {
  if (m.deleted_at) return 'Message deleted';
  if (m.body) return m.body.length > 90 ? `${m.body.slice(0, 90)}…` : m.body;
  return artLabel(m, !!artHidden(m));
}

/** wos135: the quoted line of a reply. The server builds it as "🎨 " + the quoted art's title, so
 *  when the quoted message is art that is covered here, the title is replaced: by the quoted
 *  message itself when it is loaded, and — when it is not — by "🎨 Art" for any art preview on a
 *  device that has not confirmed the 18+ check. */
export function quotePreview(text, replyTo, ctx) {
  const quoted = replyTo != null && ctx.messageById ? ctx.messageById(Number(replyTo)) : null;
  if (quoted) {
    if (!quoted.deleted_at && !quoted.body && quoted.art_text && ctx.artHidden && ctx.artHidden(quoted)) return '🎨 Art';
    return text;
  }
  if (typeof text === 'string' && text.startsWith('🎨 ') && !(ctx.adultOk && ctx.adultOk())) return '🎨 Art';
  return text;
}

/** Message text with "@username" of people in this chat picked out (yours stands out). */
export function bodyText(text, { usernames, myUsername }) {
  const out = h('div', { class: 'cm-text' });
  let last = 0;
  for (const m of String(text).matchAll(MENTION_RE)) {
    const u = m[1].toLowerCase();
    if (!usernames.has(u)) continue;
    if (m.index > last) out.append(document.createTextNode(text.slice(last, m.index)));
    out.append(h('span', { class: `cm-mention${u === myUsername ? ' is-me' : ''}`, text: m[0] }));
    last = m.index + m[0].length;
  }
  if (last < text.length) out.append(document.createTextNode(text.slice(last)));
  return out;
}

/** Art exactly the way WoS chat shows it: the game's bubble colour, font and line width
 *  (17½ characters, wrapping like the game does). */
export function wosArt(text, { big = false } = {}) {
  return h('div', { class: `cm-wos${big ? ' is-big' : ''}` }, h('pre', { class: 'cm-wos-pre', text }));
}

function quoteEl(m, ctx) {
  const blocked = m.reply_sender_id && ctx.blockedIds.has(m.reply_sender_id);
  const who = m.reply_sender_id === ctx.me ? 'You' : (m.reply_sender_name || 'Removed member');
  const text = m.reply_deleted ? 'Message deleted'
    : blocked ? 'Message from someone you blocked'
      : (quotePreview(m.reply_preview, m.reply_to, ctx) || '…');
  const q = h('button', { class: `cm-quote${m.reply_deleted || blocked ? ' is-gone' : ''}`, type: 'button', 'aria-label': `Replying to ${who}: ${text}. Show that message` },
    h('span', { class: 'cm-quote-name', text: who, style: m.reply_sender_id ? `color:${nameColor(m.reply_sender_id)}` : null }),
    h('span', { class: 'cm-quote-text', text }));
  q.addEventListener('click', (e) => { e.stopPropagation(); if (m.reply_to) ctx.onQuote(Number(m.reply_to)); });
  return q;
}

function reactionsEl(m, ctx) {
  const list = Array.isArray(m.reactions) ? m.reactions : [];
  if (!list.length) return null;
  const row = h('div', { class: 'cm-reactions' });
  for (const r of list) {
    const chip = h('button', {
      class: `cm-react-chip${r.me ? ' is-mine' : ''}`, type: 'button',
      'aria-pressed': String(!!r.me), 'aria-label': `${r.e} ${r.n}${r.me ? ', including you' : ''}. ${r.me ? 'Tap to take yours back' : 'Tap to react the same'}`,
    }, h('span', { 'aria-hidden': 'true', text: r.e }), h('span', { class: 'cm-react-n', text: String(r.n) }));
    chip.addEventListener('click', (e) => { e.stopPropagation(); ctx.onReact(m, r.me ? null : r.e); });
    chip.addEventListener('contextmenu', (e) => { e.preventDefault(); e.stopPropagation(); ctx.onReactors(m); });
    longPress(chip, () => ctx.onReactors(m));
    row.append(chip);
  }
  return row;
}

/** After a long-press or a swipe the browser may still send a click when the finger lifts,
 *  and it lands on whatever is under the finger then (often the sheet that just opened).
 *  Eat that one click; if none comes, the next finger-down disarms it. */
let eating = null;
function eatNextClick() {
  if (eating) eating();
  const eat = (e) => { e.stopImmediatePropagation(); e.preventDefault(); done(); };
  const done = () => {
    document.removeEventListener('click', eat, true);
    document.removeEventListener('contextmenu', eat, true);
    document.removeEventListener('pointerdown', later, true);
    eating = null;
  };
  // the finger that is still down lifts first; a NEW finger-down means no click came
  const later = (e) => { if (e.isPrimary) setTimeout(done, 0); };
  document.addEventListener('click', eat, true);
  document.addEventListener('contextmenu', eat, true);
  setTimeout(() => document.addEventListener('pointerdown', later, true), 0);
  eating = done;
}

/** Hold a finger down (about half a second) — the phone's own long-press. */
export function longPress(el, fn) {
  let timer = null;
  let start = null;
  const cancel = () => { clearTimeout(timer); timer = null; };
  el.addEventListener('pointerdown', (e) => {
    if (e.pointerType === 'mouse') return;
    start = { x: e.clientX, y: e.clientY };
    cancel();
    timer = setTimeout(() => { timer = null; eatNextClick(); fn(); }, 450);
  });
  el.addEventListener('pointermove', (e) => {
    if (timer && start && Math.hypot(e.clientX - start.x, e.clientY - start.y) > 10) cancel();
  });
  el.addEventListener('pointerup', cancel);
  el.addEventListener('pointercancel', cancel);
}

/** Swipe a message to the right to reply to it (like most chat apps). */
function swipeToReply(row, bubble, fn) {
  let start = null;
  let dx = 0;
  bubble.addEventListener('pointerdown', (e) => {
    if (e.pointerType === 'mouse') return;
    start = { x: e.clientX, y: e.clientY, id: e.pointerId };
    dx = 0;
  });
  bubble.addEventListener('pointermove', (e) => {
    if (!start || e.pointerId !== start.id) return;
    const x = e.clientX - start.x;
    const y = e.clientY - start.y;
    if (Math.abs(y) > 24 && Math.abs(y) > Math.abs(x)) { start = null; row.style.transform = ''; return; }
    dx = Math.max(0, Math.min(x, 80));
    if (dx > 6) row.style.transform = `translateX(${dx}px)`;
    row.classList.toggle('is-swiping', dx > 56);
  });
  const end = () => {
    if (!start) return;
    start = null;
    row.style.transform = '';
    row.classList.remove('is-swiping');
    if (dx > 56) { eatNextClick(); fn(); }   // and swallow the click that follows
    dx = 0;
  };
  bubble.addEventListener('pointerup', end);
  bubble.addEventListener('pointercancel', () => { start = null; row.style.transform = ''; row.classList.remove('is-swiping'); });
}

/**
 * wos135: 18+ art in chat. For a viewer who has not confirmed the gallery's age check, a card
 * whose piece is not marked All ages is drawn as this cover: no title, no art and no copy
 * button in the page. Tapping it opens the birth-year check (askAge → true once confirmed);
 * then `show()` builds the real card in its place (an open conversation also redraws itself
 * on the 'frostline:age' event).
 */
export function coveredArt(askAge, show, key = null) {
  const btn = h('button', { class: 'cm-art-cover', type: 'button', text: '🔞 18+ art — tap to confirm your age' });
  const wrap = h('div', { class: 'cm-art is-covered', dataset: key != null ? { artFor: String(key) } : {} }, btn);
  btn.addEventListener('click', async (e) => {
    e.stopPropagation();
    const ok = typeof askAge === 'function' ? await askAge() : false;
    if (!ok) return;
    let real = null;
    if (wrap.isConnected && show) {
      real = show();
      wrap.replaceWith(real);
    } else if (key != null) {
      // the conversation redrew itself on confirming: the same card, now shown
      real = document.querySelector(`.cm-art[data-art-for="${CSS.escape(String(key))}"]`);
    }
    // focus lands on the card that replaced the cover (its Copy button), not on the page
    const scope = real && (real.closest('.chat-pin, .cm-bubble') || real);
    const target = scope && (scope.querySelector('.cm-art-copy') || real.querySelector('button'));
    try { target?.focus({ preventScroll: true }); } catch { /* gone */ }
  });
  return wrap;
}

/** The art block inside a message: title, the WoS bubble, Copy for WoS / Open in gallery. */
function artBlock(m, ctx) {
  if (ctx.artHidden && ctx.artHidden(m)) return coveredArt(ctx.askAge, () => artBlock(m, ctx), m.id);   // wos135
  const copyBtn = h('button', { class: 'chat-btn small cm-art-copy', type: 'button', text: '📋 Copy for WoS' });
  copyBtn.addEventListener('click', (e) => { e.stopPropagation(); ctx.copyArt(m, copyBtn); });
  const canOpen = m.art_id && ctx.canOpenPiece(m.art_id);
  return h('div', { class: 'cm-art', dataset: { artFor: String(m.id) } },
    h('div', { class: 'cm-art-title', text: `🎨 ${m.art_title || 'Art'}` }),
    wosArt(m.art_text),
    h('div', { class: 'cm-art-actions' }, copyBtn,
      canOpen ? h('button', { class: 'chat-btn small', type: 'button', text: 'Open in gallery', onclick: (e) => { e.stopPropagation(); ctx.openInGallery(m.art_id); } }) : null));
}

/** "📣 Announcement", or "📣 Announced by NAME" when someone else announced it and is
 *  still in the chat (an announcer who left, or whose account is gone, is not named). */
function announceHead(m, ctx) {
  const by = m.announced_by && m.announced_by !== m.sender_id && ctx.nameOfId ? ctx.nameOfId(m.announced_by) : null;
  return h('div', { class: 'cm-announce-head' }, by ? ['📣 Announced by ', h('bdi', { text: by })] : '📣 Announcement');
}

/** Under an announcement: 📋 Copy for WoS (its exact text) and, for R5/R4, 👁 Seen by…. */
function announceActions(m, ctx) {
  const btns = [];
  if (m.body && ctx.copyForWos) {
    const copy = h('button', { class: 'chat-btn small cm-announce-copy', type: 'button', text: m.art_text ? '📋 Copy text' : '📋 Copy for WoS' });
    copy.addEventListener('click', (e) => { e.stopPropagation(); ctx.copyForWos(m, copy); });
    btns.push(copy);
  }
  if (ctx.canSeeSeen && ctx.canSeeSeen(m)) {
    btns.push(h('button', { class: 'chat-btn small cm-announce-seen', type: 'button', text: '👁 Seen by…', onclick: (e) => { e.stopPropagation(); ctx.onSeen(m); } }));
  }
  return btns.length ? h('div', { class: 'cm-announce-actions' }, btns) : null;
}

/**
 * One message. ctx: { me, myUsername, isGroup, isAlliance, leadersOnly, usernames:Set,
 *   blockedIds:Set, senderOf(m), roleOf(uid), nameOfId(uid) → name|null (members only),
 *   onOpen(m), onReact(m, emoji|null), onReactors(m), onQuote(id), onReply(m),
 *   copyArt(m, btn), copyForWos(m, btn), canSeeSeen(m), onSeen(m),
 *   canOpenPiece(id), openInGallery(id), cardFor(m) → element|null }
 * leadersOnly: every leader message is an announcement there, so cards skip the 📣 head.
 * cardFor: a message with a card (card_kind, card_id) is drawn as that card; with no card
 * element (an older database, or none for this kind) its text is shown as usual.
 */
export function messageEl(m, prev, ctx) {
  const mine = m.sender_id === ctx.me;
  const blocked = !mine && m.sender_id && ctx.blockedIds.has(m.sender_id);
  const gap = prev ? (new Date(m.created_at) - new Date(prev.created_at)) / 60000 : Number.POSITIVE_INFINITY;
  const sameRun = prev && prev.sender_id === m.sender_id && gap <= 10 && !prev.pending;
  const showName = ctx.isGroup && !mine && !sameRun;
  const forMe = !mine && !m.deleted_at && !blocked
    && ((Array.isArray(m.mentions) && m.mentions.includes(ctx.me)) || (m.reply_sender_id === ctx.me && !m.reply_deleted));
  const bubble = h('div', { class: 'cm-bubble' });
  const live = !m.deleted_at && !blocked;
  const ann = live && !!m.announced_at;
  const card = live && m.card_kind && m.card_id && ctx.cardFor ? ctx.cardFor(m) : null;
  if (m.deleted_at) bubble.append(h('span', { class: 'cm-deleted', text: 'Message deleted' }));
  else if (blocked) bubble.append(h('span', { class: 'cm-deleted', text: 'Message from someone you blocked' }));
  else {
    if (ann && !ctx.leadersOnly) bubble.append(announceHead(m, ctx));
    if (m.reply_to || m.reply_deleted) bubble.append(quoteEl(m, ctx));
    if (card) bubble.append(card);
    else if (m.body) bubble.append(bodyText(m.body, ctx));
    if (m.art_text) bubble.append(artBlock(m, ctx));
    const actions = ann ? announceActions(m, ctx) : null;
    if (actions) bubble.append(actions);
  }
  const sender = ctx.senderOf(m);
  const meta = h('div', { class: 'cm-meta' },
    live && m.pinned_at ? h('span', { class: 'cm-pin-mark', title: 'Pinned', 'aria-label': 'Pinned', text: '📌 ' }) : null,
    messageTime(m.created_at));
  const el = h('div', {
    class: `cm-msg ${mine ? 'mine' : 'theirs'}${m.art_text && live ? ' has-art' : ''}${card ? ' has-card' : ''}${ann ? ' is-announce' : ''}${forMe ? ' for-me' : ''}${sameRun ? ' same-run' : ''}`,
    dataset: { id: String(m.id) },
  },
  showName ? h('div', { class: 'cm-sender', style: m.sender_id ? `color:${nameColor(m.sender_id)}` : null },
    h('bdi', { text: nameOf(sender) }), rankChip(ctx.roleOf ? ctx.roleOf(m.sender_id) : null, { alliance: !!ctx.isAlliance })) : null,
  bubble,
  live ? reactionsEl(m, ctx) : null,
  meta);
  if (live) {
    // a group, so screen readers read the message itself; Enter on it opens the menu
    bubble.setAttribute('tabindex', '0');
    bubble.setAttribute('role', 'group');
    bubble.setAttribute('aria-roledescription', 'message');
    const who = mine ? 'You' : nameOf(sender);
    bubble.setAttribute('aria-label', `${ann ? `Announcement from ${who}` : who} — press Enter to react, reply and more`);
    const open = () => ctx.onOpen(m);
    bubble.addEventListener('click', open);
    bubble.addEventListener('contextmenu', (e) => { e.preventDefault(); open(); });
    bubble.addEventListener('keydown', (e) => {
      if (e.target !== bubble) return;            // the quote and art buttons inside do their own thing
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); open(); }
    });
    longPress(bubble, open);
    swipeToReply(el, bubble, () => ctx.onReply(m));
  }
  return el;
}

const STATE_TEXT = {
  sending: 'Sending…',
  waiting: 'Waiting for signal — it will send by itself',
  failed: 'Not sent',
};

/** A message still in the outbox (yours, not in the chat yet). */
export function pendingEl(item, ctx) {
  const bubble = h('div', { class: 'cm-bubble' });
  if (item.reply_to) {
    bubble.append(h('div', { class: 'cm-quote is-static' },
      h('span', { class: 'cm-quote-name', text: item.reply_name || '' }),
      h('span', { class: 'cm-quote-text', text: quotePreview(item.reply_preview, item.reply_to, ctx) || '…' })));
  }
  if (item.body) bubble.append(bodyText(item.body, ctx));
  if (item.art) {
    const art = () => h('div', { class: 'cm-art' },
      h('div', { class: 'cm-art-title', text: `🎨 ${item.art.title || 'Art'}` }),
      wosArt(item.art.art));
    // wos135: covered too while 18+ art is hidden on this device (e.g. hidden again after sending)
    bubble.append(ctx.artHidden && ctx.artHidden({ art_id: item.art.id ?? null, art_text: item.art.art ?? null, art_title: item.art.title ?? null })
      ? coveredArt(ctx.askAge, art) : art());
  }
  const meta = h('div', { class: 'cm-meta cm-pending-meta', role: item.state === 'failed' ? 'alert' : null },
    h('span', { text: item.state === 'failed' && item.error ? `Not sent: ${item.error}`
      : item.state === 'waiting' && item.error ? `Waiting — ${item.error}` : STATE_TEXT[item.state] || STATE_TEXT.sending }));
  if (item.state === 'failed') {
    meta.append(
      h('button', { class: 'cm-link-btn', type: 'button', text: 'Try again', onclick: () => ctx.retry(item) }),
      h('button', { class: 'cm-link-btn', type: 'button', text: 'Delete', onclick: () => ctx.discard(item) }));
  } else if (item.state === 'waiting') {
    meta.append(h('button', { class: 'cm-link-btn', type: 'button', text: 'Try now', onclick: () => ctx.retry(item) }));
  }
  return h('div', { class: `cm-msg mine is-pending is-${item.state}${item.art ? ' has-art' : ''}`, dataset: { clientId: item.client_id } }, bubble, meta);
}
