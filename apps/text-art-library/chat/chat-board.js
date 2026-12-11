// Frostline chat — announcements and pins at the top of a chat: the one top bar (the
// newest announcement you haven't seen, else the latest pin, else a link to the
// announcements), the 📣/📌 sheet, and "Seen by" for R5/R4 (names, never times).
// Everything a member typed goes on the page with textContent (never as HTML).
import { friendlyError } from './chat-api.js';
import { h, clear, nameOf, nameColor, messageTime, rankChip, avatar } from './chat-dom.js';
import { wosArt, previewOf, coveredArt } from './chat-message.js';
import { sheetHead } from './chat-sheets.js';

const seqOf = (r) => (r.seq === undefined || r.seq === null ? -1 : Number(r.seq));
const timeOf = (iso) => (iso ? Date.parse(iso) : Number.NaN);

/**
 * The one bar at the top of a chat. opts: { me, convo(), msgs(), readAtOpen, onOpen(tab) }
 * (readAtOpen: your read position when the chat opened, in ms, or null when unknown).
 * It shows, in this order:
 *  a) the newest announcement after that read position — not sent or announced by you,
 *     not from someone you blocked — until you tap it ("New" / "3 new"). The read
 *     position is frozen for the visit, so the bar stays when the chat is marked read;
 *  b) else the latest pin (as the pin bar always did);
 *  c) else "📣 Announcements · See all" when the chat has any;
 *  d) else nothing.
 * Returns { el, note(rows) → how many rows became new and unseen, update(gone),
 *   newestKnown() → the newest announcement time it knows (ms) or null,
 *   newVisit(readThrough) → a new visit (chat closed and opened again): what was read
 *     before stops being new, reset() → forget everything (then note the live set) }.
 */
export function createTopBar(app, { me, convo, msgs, readAtOpen, onOpen }) {
  const known = new Map();       // id → the newest copy of each live announcement this screen has seen
  let seenUpTo = readAtOpen;     // moves only when you tap the bar
  let mode = null;               // 'announce' | 'pins' | 'link'
  let current = null;
  let wasGone = false;
  const el = h('button', { class: 'cm-pinbar cm-topbar', type: 'button', hidden: true, onclick: () => click() });
  // wos135: a covered 18+ art card is "🎨 Art" here, never its title
  const hiddenArt = (m) => app.artHidden(m);

  const unseen = (row) => readAtOpen != null && timeOf(row.announced_at) > seenUpTo
    && row.sender_id !== me && row.announced_by !== me && !(row.sender_id && app.blockedIds.has(row.sender_id));

  /** Rows from pages, the change feed (also history not on screen) or get_announcements. */
  function note(rows) {
    let gained = 0;
    for (const r of rows || []) {
      const seq = seqOf(r);
      if (seq < 0) continue;                              // shown-at-once placeholders
      const id = Number(r.id);
      const old = known.get(id);
      if (old && seq < seqOf(old)) continue;              // an older copy never undoes a newer one
      const was = !!old && unseen(old);
      if (r.announced_at && !r.deleted_at) {
        const row = { ...r, id };
        known.set(id, row);
        if (!was && unseen(row)) gained += 1;
      } else known.delete(id);
    }
    return gained;
  }

  const parts = (icon, text, side) => [
    h('span', { class: 'cm-pinbar-icon', 'aria-hidden': 'true', text: icon }),
    h('span', { class: 'cm-pinbar-text', text }),
    h('span', { class: 'cm-pinbar-n', text: side })];

  function update(gone = wasGone) {
    wasGone = !!gone;
    const c = convo();
    mode = null;
    current = null;
    el.classList.remove('is-announce');
    if (gone || !c) { el.hidden = true; return; }
    const fresh = [...known.values()].filter(unseen)
      .sort((a, b) => timeOf(b.announced_at) - timeOf(a.announced_at) || b.id - a.id);
    if (fresh.length) {
      mode = 'announce';
      current = fresh[0];
      const text = previewOf(current, hiddenArt);
      el.classList.add('is-announce');
      clear(el).append(...parts('📣', text, fresh.length === 1 ? 'New' : `${fresh.length} new`));
      el.setAttribute('aria-label', `New announcement: ${text} — show it`);
      el.hidden = false;
      return;
    }
    const n = Number(c.pin_count || 0);
    if (n) {
      mode = 'pins';
      const hidden = (m) => m.sender_id && m.sender_id !== me && app.blockedIds.has(m.sender_id);
      const latest = msgs().filter((m) => m.pinned_at && !m.deleted_at && !hidden(m)).sort((a, b) => Date.parse(b.pinned_at) - Date.parse(a.pinned_at))[0];
      clear(el).append(...parts('📌', latest ? previewOf(latest, hiddenArt) : (c.is_group ? 'Pinned messages and art' : 'Pinned messages'), n === 1 ? '1 pinned' : `${n} pinned`));
      el.setAttribute('aria-label', `${n} pinned — show them`);
      el.hidden = false;
      return;
    }
    if (c.last_announced_at) {
      mode = 'link';
      clear(el).append(...parts('📣', 'Announcements', 'See all'));
      el.setAttribute('aria-label', 'Announcements — show them');
      el.hidden = false;
      return;
    }
    el.hidden = true;
  }

  function click() {
    if (mode === 'announce' && current) {
      seenUpTo = timeOf(current.announced_at);     // seen: the bar falls back to the pin
      update();
      onOpen('announce');
    } else if (mode === 'pins') onOpen('pins');
    else if (mode === 'link') onOpen('announce');
  }

  /** The newest announcement time this screen knows of (whoever made it). */
  function newestKnown() {
    let t = null;
    for (const r of known.values()) { const v = timeOf(r.announced_at); if (!Number.isNaN(v) && (t === null || v > t)) t = v; }
    return t;
  }
  /** Chat closed and opened again: everything read up to `readThrough` is no longer new. */
  function newVisit(readThrough) {
    if (readThrough != null && !Number.isNaN(readThrough)) seenUpTo = Math.max(seenUpTo ?? readThrough, readThrough);
    update();
  }
  return { el, note, update, newestKnown, newVisit, reset: () => known.clear() };
}

/**
 * The chat's 📣 announcements and 📌 pins in one sheet (a one-to-one chat — or a database
 * without announcements yet — its pins only, as before). Pinned art is the group's "art
 * kit": copy it for WoS right here. Resolves { action: 'goto'|'unpin'|'unannounce'|'seen', id, m? } or null.
 * opts: { convoId, tab: 'announce'|'pins', isGroup, isAlliance, announcements (false: an
 *   older database), canPin, canUndo(m), canSeeSeen(m), senderName(m), nameOfId(uid) → name|null }
 */
export function boardSheet(app, { convoId, tab = 'announce', isGroup, isAlliance, announcements = true, canPin, canUndo, canSeeSeen, senderName, nameOfId }) {
  const blockedSender = (m) => m.sender_id && m.sender_id !== app.me.id && app.blockedIds.has(m.sender_id);
  return app.openSheet((done) => {
    const go = (action, m) => done({ action, id: Number(m.id), ...(action === 'seen' ? { m } : {}) });
    const btn = (text, onclick, cls = '') => h('button', { class: `chat-btn small ${cls}`.trim(), type: 'button', text, onclick });
    const artCopy = (m) => {
      const b = m.art_text ? btn('📋 Copy for WoS', null, 'cm-art-copy') : null;
      b?.addEventListener('click', () => app.copyArtForWos(m, b));
      return b;
    };
    // wos135: pinned / announced art — its title and the art (and "Copy for WoS" in the row under
    // it), or, for 18+ art on a device that has not confirmed the age check, the cover in their
    // place and no Copy button. Confirming from the cover puts both in.
    const withArt = (m, actions, before = null) => {
      if (!m.art_text) return null;
      const real = () => h('div', { class: 'cm-art' },
        h('div', { class: 'cm-art-title', text: `🎨 ${m.art_title || 'Art'}` }), wosArt(m.art_text));
      const putCopy = () => {
        const b = artCopy(m);
        if (before) before.after(b); else actions.prepend(b);
      };
      if (!app.artHidden(m)) { putCopy(); return real(); }
      return coveredArt(() => app.askAge(), () => { putCopy(); return real(); });
    };

    function pinItem(m) {
      if (blockedSender(m)) return h('div', { class: 'chat-pin' }, h('span', { class: 'cm-deleted', text: 'Pinned message from someone you blocked' }));
      const actions = h('div', { class: 'cm-art-actions' },
        btn('Show in chat', () => go('goto', m)),
        canPin ? btn('Unpin', () => go('unpin', m)) : null);
      return h('div', { class: 'chat-pin' },
        h('div', { class: 'chat-pin-head' },
          h('span', { class: 'chat-pin-who', text: senderName(m), style: m.sender_id ? `color:${nameColor(m.sender_id)}` : null }),
          h('span', { class: 'chat-dim', text: ` · ${messageTime(m.created_at)}` })),
        m.body ? h('div', { class: 'chat-pin-text', text: m.body }) : null,
        withArt(m, actions),
        actions);
    }

    function announceItem(m) {
      if (blockedSender(m)) return h('div', { class: 'chat-pin is-announce' }, h('span', { class: 'cm-deleted', text: 'Announcement from someone you blocked' }));
      const by = m.announced_by && m.announced_by !== m.sender_id ? nameOfId(m.announced_by) : null;
      const textCopy = m.body ? btn(m.art_text ? '📋 Copy text' : '📋 Copy for WoS', null, 'cm-announce-copy') : null;
      textCopy?.addEventListener('click', () => app.copyForWos(m, textCopy));
      const actions = h('div', { class: 'cm-art-actions' },
        textCopy,
        btn('Show in chat', () => go('goto', m)),
        canSeeSeen(m) ? btn('👁 Seen by…', () => go('seen', m)) : null,
        canUndo(m) ? btn('Undo announcement', () => go('unannounce', m)) : null);
      return h('div', { class: 'chat-pin is-announce' },
        h('div', { class: 'chat-pin-head' },
          h('span', { class: 'chat-pin-who', style: m.sender_id ? `color:${nameColor(m.sender_id)}` : null }, h('bdi', { text: senderName(m) })),
          by ? h('span', { class: 'chat-dim' }, ' · announced by ', h('bdi', { text: by })) : null,
          h('span', { class: 'chat-dim', text: ` · ${messageTime(m.announced_at)}` })),
        m.body ? h('div', { class: 'chat-pin-text', text: m.body }) : null,
        withArt(m, actions, textCopy),
        actions);
    }

    /** A list that fills itself once its rows arrive. */
    function list(load, item, empty) {
      const el = h('div', { class: 'chat-pins', text: 'Loading…' });
      load().then((rows) => {
        clear(el);
        if (!rows.length) { el.append(h('p', { class: 'chat-dim', text: empty })); return; }
        for (const m of rows) el.append(item(m));
      }).catch((e) => { clear(el).append(h('p', { class: 'chat-error', text: friendlyError(e) })); });
      return el;
    }
    const pinsList = () => list(() => app.api.pins(convoId), pinItem, 'Nothing is pinned any more.');
    const kitHint = () => h('p', { class: 'chat-dim chat-pins-hint', text: 'Pinned art is your group’s art kit — copy it for WoS any time.' });

    if (!isGroup || !announcements) return { body: [sheetHead('📌 Pinned', done), isGroup ? kitHint() : null, pinsList()] };

    const titles = { announce: '📣 Announcements', pins: '📌 Pinned' };
    const empty = isAlliance ? 'No announcements yet. R5/R4 can announce a message from its menu.'
      : 'No announcements yet. The owner and leaders can announce a message from its menu.';
    let cur = tab === 'pins' ? 'pins' : 'announce';
    const head = sheetHead(titles[cur], done);
    const tabs = h('div', { class: 'chat-seg chat-board-tabs', role: 'tablist', 'aria-label': 'Announcements and pins' });
    // the two tab buttons are made once (only their state changes), so the one you just
    // pressed keeps the keyboard / screen-reader focus
    const tabBtn = Object.fromEntries(['announce', 'pins'].map((k) => [k, h('button', {
      class: 'chat-seg-btn', type: 'button', role: 'tab', 'aria-selected': 'false', text: titles[k],
      onclick: () => { if (k !== cur) show(k); },
    })]));
    tabs.append(tabBtn.announce, tabBtn.pins);
    const holder = h('div', { class: 'chat-board-body' });
    const panes = {};            // each tab loads once, the first time it is shown
    const pane = (t) => {
      if (!panes[t]) {
        panes[t] = t === 'pins'
          ? h('div', { class: 'chat-board-pane' }, kitHint(), pinsList())
          : h('div', { class: 'chat-board-pane' }, list(() => app.api.announcements(convoId), announceItem, empty));
      }
      return panes[t];
    };
    function show(t) {
      cur = t;
      head.querySelector('.chat-sheet-title').textContent = titles[t];
      for (const [k, b] of Object.entries(tabBtn)) b.setAttribute('aria-selected', String(k === t));
      clear(holder).append(pane(t));      // only the open tab's list is on the page
    }
    show(cur);
    return { body: [head, tabs, holder] };
  }, { label: isGroup && announcements ? 'Announcements and pins' : 'Pinned messages', cls: 'is-tall' });
}

/** R5/R4: who has opened the chat since a message was announced — names only, never
 *  times; a snapshot (nothing changes while it is open). Callers check the rank. */
export function seenSheet(app, m, { isAlliance = false } = {}) {
  return app.openSheet((done) => {
    const head = sheetHead('Seen by…', done);
    const body = h('div', { class: 'chat-seen', text: 'Loading…' });
    const label = (p) => (p.user_id === app.me.id ? 'You' : nameOf(p));
    const row = (p) => h('div', { class: 'chat-person' },
      avatar(p.user_id, nameOf(p), { size: 32 }),
      h('span', { class: 'chat-person-main' },
        h('span', { class: 'chat-person-name' }, h('bdi', { text: label(p) }), rankChip(p.role, { alliance: isAlliance })),
        p.username ? h('span', { class: 'chat-person-sub', text: `@${p.username}` }) : null));
    const byName = (a, b) => label(a).toLowerCase().localeCompare(label(b).toLowerCase());
    const section = (title, people) => [
      h('h3', { class: 'chat-section-title chat-seen-section', text: `${title} (${people.length})` }),
      people.length ? h('div', { class: 'chat-people chat-seen-list' }, people.sort(byName).map(row)) : null];
    app.api.announcementSeen(m.id).then((rows) => {
      clear(body);
      const seen = rows.filter((r) => r.seen);
      const notYet = rows.filter((r) => !r.seen);
      head.querySelector('.chat-sheet-title').textContent = `Seen by ${seen.length} of ${rows.length}`;
      if (!rows.length) { body.append(h('p', { class: 'chat-dim', text: 'Nobody else was in the group when this was announced.' })); return; }
      body.append(...[...section('Seen', seen), ...section('Not opened the chat yet', notYet)].filter(Boolean));
    }).catch((e) => { clear(body).append(h('p', { class: 'chat-error', text: friendlyError(e) })); });
    return {
      body: [head, h('p', { class: 'chat-dim chat-seen-hint', text: 'Seen = opened this chat after it was announced. It does not prove they read it.' }), body],
    };
  }, { label: 'Seen by', cls: 'is-tall' });
}
