// Frostline chat — the sheets that slide up over a conversation: what you can do with a
// message (react, reply, copy, pin, announce…), who reacted, and the 🎨 art drawer for
// sending gallery art without leaving the chat. (The 📣/📌 sheet and "Seen by" live in
// chat-board.js.)
import { REACTIONS, friendlyError } from './chat-api.js';
import { h, clear, nameOf } from './chat-dom.js';
import { recentArt } from './chat-store.js';
import { artLabel } from './chat-message.js';

/** A sheet's title row with its × button. */
export function sheetHead(title, done) {
  return h('div', { class: 'chat-sheet-head' },
    h('h3', { class: 'chat-sheet-title', text: title }),
    h('button', { class: 'chat-icon-btn chat-sheet-close', type: 'button', 'aria-label': 'Close', title: 'Close', onclick: () => done(null) },
      h('span', { 'aria-hidden': 'true', text: '×' })));
}

/**
 * The message menu. Resolves { action, emoji? } or null.
 * opts: { mine, canPin, canWrite (react), canReply (defaults to canWrite; false for members
 *   of a leaders-only chat), canModDelete, canAnnounce, canUndoAnnounce, canSeeSeen,
 *   canDeleteOwn (default true; false for your own poll once you can no longer start polls there)
 *   canGift ("Share a gift code" — my own text message, in a group with gift codes) }
 * A gift-code card offers "Copy code" (just the code) in place of "Copy text".
 */
export function messageSheet(app, m, { mine, canPin, canWrite, canReply, canModDelete = false, canAnnounce = false, canUndoAnnounce = false, canSeeSeen = false, canDeleteOwn = true, canGift = false }) {
  return app.openSheet((done) => {
    const myEmoji = (m.reactions || []).find((r) => r.me)?.e || null;
    const bar = h('div', { class: 'cm-react-bar', role: 'group', 'aria-label': 'React' },
      REACTIONS.map((e) => h('button', {
        class: `cm-react-pick${e === myEmoji ? ' is-mine' : ''}`, type: 'button',
        'aria-pressed': String(e === myEmoji), 'aria-label': e === myEmoji ? `${e} (yours — tap to take it back)` : `React ${e}`,
        onclick: () => done({ action: 'react', emoji: e === myEmoji ? null : e }),
      }, e)));
    const item = (icon, label, action, cls = '') => h('button', { class: `chat-sheet-item ${cls}`.trim(), type: 'button', onclick: () => done({ action }) },
      h('span', { class: 'chat-sheet-icon', 'aria-hidden': 'true', text: icon }), h('span', { text: label }));
    const has = (m.reactions || []).length > 0;
    const items = [
      (canReply ?? canWrite) ? item('↩', 'Reply', 'reply') : null,
      // wos135: covered 18+ art offers the age check, never a copy
      m.art_text ? (app.artHidden(m) ? item('🔞', 'Show 18+ art', 'askAge') : item('📋', 'Copy for WoS', 'copyArt')) : null,
      m.card_kind === 'gift' && m.body ? item('📋', 'Copy code', 'copyCode') : m.body ? item('📄', 'Copy text', 'copy') : null,
      canGift ? item('🎁', 'Share a gift code', 'gift') : null,
      canPin ? item('📌', m.pinned_at ? 'Unpin' : 'Pin to the top of the chat', m.pinned_at ? 'unpin' : 'pin') : null,
      canAnnounce ? item('📣', 'Announce', 'announce') : null,
      canUndoAnnounce ? item('📣', 'Undo announcement', 'unannounce') : null,
      canSeeSeen ? item('👁', 'Seen by…', 'seen') : null,
      has ? item('👀', 'See who reacted', 'reactors') : null,
      mine && canDeleteOwn ? item('🗑', 'Delete for everyone', 'delete', 'danger') : null,
      !mine && canModDelete ? item('🗑', 'Delete (as leader)', 'delete', 'danger') : null,
      !mine ? item('⚑', 'Report to the admins', 'report') : null,
    ];
    // wos135: covered 18+ art is "🎨 Art" here, never its title
    const preview = m.body ? m.body : (m.art_title ? artLabel(m, app.artHidden(m)) : '');
    return {
      body: [
        preview ? h('p', { class: 'chat-sheet-preview', text: preview.length > 140 ? `${preview.slice(0, 140)}…` : preview }) : null,
        canWrite ? bar : null,
        h('div', { class: 'chat-sheet-list' }, items),
      ],
      focus: canWrite ? bar.querySelector('button') : null,
    };
  }, { label: 'Message options' });
}

/** Who reacted, grouped by reaction. */
export function reactorsSheet(app, m) {
  return app.openSheet((done) => {
    const list = h('div', { class: 'chat-sheet-list', text: 'Loading…' });
    app.api.reactors(m.id).then((rows) => {
      clear(list);
      if (!rows.length) { list.append(h('p', { class: 'chat-dim', text: 'No reactions any more.' })); return; }
      const by = new Map();
      for (const r of rows) { if (!by.has(r.emoji)) by.set(r.emoji, []); by.get(r.emoji).push(r); }
      for (const [emoji, people] of by) {
        list.append(h('div', { class: 'chat-reactors-row' },
          h('span', { class: 'chat-reactors-emoji', 'aria-hidden': 'true', text: emoji }),
          h('span', { class: 'chat-reactors-names', text: `${people.map((p) => (p.user_id === app.me.id ? 'You' : nameOf(p))).join(', ')}` }),
          h('span', { class: 'chat-reactors-n', text: String(people.length) })));
      }
    }).catch((e) => { clear(list).append(h('p', { class: 'chat-error', text: friendlyError(e) })); });
    return { body: [sheetHead('Reactions', done), list] };
  }, { label: 'Who reacted' });
}

const PAGE = 40;

/**
 * The 🎨 art drawer: Favorites, Recent, All and the gallery's tabs, plus search. Tap a
 * piece, then Send. Resolves the chosen piece { id, title, art } or null.
 */
export function artDrawer(app) {
  const host = app.host;
  // wos135: host.listArt() holds only what this device may see — 18+ art once the age check is
  // confirmed. While some is hidden, one quiet row offers the check; confirming refills the lists.
  let all = [];
  let favs = [];
  let recent = [];
  function fill() {
    all = typeof host.listArt === 'function' ? host.listArt() : [];
    const byId = new Map(all.map((p) => [p.id, p]));
    favs = (typeof host.favoriteIds === 'function' ? host.favoriteIds() : []).map((id) => byId.get(id)).filter(Boolean);
    recent = recentArt.ids(app.me.id).map((id) => byId.get(id)).filter(Boolean);
  }
  fill();
  const hiddenCount = () => (typeof host.hiddenArtCount === 'function' ? host.hiddenArtCount() : 0);
  const tabs = typeof host.artTabs === 'function' ? host.artTabs() : [];
  return app.openSheet((done) => {
    let tab = favs.length ? '__favs' : recent.length ? '__recent' : '__all';
    let query = '';
    let shown = PAGE;
    let chosen = null;
    const search = h('input', { class: 'chat-input cm-drawer-search', type: 'search', placeholder: 'Search art', 'aria-label': 'Search art', autocomplete: 'off', enterkeyhint: 'search' });
    const chips = h('div', { class: 'cm-drawer-tabs', role: 'tablist', 'aria-label': 'Art groups' });
    const grid = h('div', { class: 'cm-drawer-grid' });
    const sendBtn = h('button', { class: 'chat-btn primary wide', type: 'button', text: 'Pick a piece to send', disabled: true, onclick: () => chosen && done(chosen) });
    const ageRow = h('div', { class: 'cm-drawer-age' },
      h('span', { text: '🔞 18+ art is hidden' }), ' — ',
      h('button', {
        class: 'cm-link-btn cm-drawer-age-btn', type: 'button', text: 'Show 18+ art',
        onclick: async () => {
          if (!(await app.askAge())) return;
          fill();
          buildTabList();
          draw();
        },
      }));
    let tabList = [];
    function buildTabList() {
      tabList = [
        favs.length ? ['__favs', `⭐ Favorites (${favs.length})`] : null,
        recent.length ? ['__recent', '🕘 Recent'] : null,
        ['__all', 'All'],
        ...tabs.map((t) => [t, t]),
      ].filter(Boolean);
    }
    buildTabList();

    function pieces() {
      const q = query.trim().toLowerCase();
      if (q) {
        return all.filter((p) => `${p.title || ''} ${(p.tags || []).join(' ')} ${(p.tabs || []).join(' ')}`.toLowerCase().includes(q));
      }
      if (tab === '__favs') return favs;
      if (tab === '__recent') return recent;
      if (tab === '__all') return all;
      return all.filter((p) => (p.tabs || []).some((t) => String(t).trim().toLowerCase() === tab));
    }

    function drawTabs() {
      clear(chips);
      for (const [id, label] of tabList) {
        const on = !query.trim() && id === tab;
        chips.append(h('button', {
          class: `cm-drawer-tab${on ? ' is-on' : ''}`, type: 'button', role: 'tab', 'aria-selected': String(on), text: label,
          onclick: () => { tab = id; query = ''; search.value = ''; shown = PAGE; draw(); },
        }));
      }
    }

    function draw() {
      ageRow.hidden = hiddenCount() === 0;
      drawTabs();
      clear(grid);
      const list = pieces();
      if (!all.length) {
        grid.append(h('p', { class: 'chat-dim', text: hiddenCount() ? 'All the art here is 18+ for now. Tap Show 18+ art to see it.' : 'The gallery is still loading — try again in a moment.' }));
        return;
      }
      if (!list.length) {
        grid.append(h('p', { class: 'chat-dim', text: query.trim() ? 'No art matches that.' : tab === '__favs' ? 'Tap 👍 on art in the gallery to keep it here.' : 'Nothing here yet.' }));
        return;
      }
      for (const p of list.slice(0, shown)) {
        const on = chosen && chosen.id === p.id;
        grid.append(h('button', {
          class: `cm-drawer-tile${on ? ' is-on' : ''}`, type: 'button', 'aria-pressed': String(!!on), 'aria-label': p.title || 'Art',
          onclick: (e) => {
            const tile = e.currentTarget;
            const was = chosen && chosen.id === p.id;
            chosen = was ? null : p;
            for (const t of grid.querySelectorAll('.cm-drawer-tile.is-on')) { t.classList.remove('is-on'); t.setAttribute('aria-pressed', 'false'); }
            if (!was) { tile.classList.add('is-on'); tile.setAttribute('aria-pressed', 'true'); }
            sendBtn.disabled = !chosen;
            sendBtn.textContent = chosen ? `Send “${chosen.title || 'Art'}”` : 'Pick a piece to send';
          },
        }, h('pre', { class: 'cm-drawer-pre', 'aria-hidden': 'true', text: p.art }), h('span', { class: 'cm-drawer-name', text: p.title || 'Art' })));
      }
      if (list.length > shown) {
        grid.append(h('button', { class: 'chat-btn small cm-drawer-more', type: 'button', text: `Show more (${list.length - shown})`, onclick: () => { shown += PAGE; draw(); } }));
      }
    }
    search.addEventListener('input', () => { query = search.value; shown = PAGE; draw(); });
    draw();
    return { body: [sheetHead('🎨 Send art', done), search, chips, ageRow, grid, h('div', { class: 'cm-drawer-foot' }, sendBtn)], focus: null };
  }, { label: 'Send art', cls: 'is-tall cm-drawer' });
}
