/* Frostline AI Studio — the Library tab: the AI library, chat history, and its own backup. */

import { h, clear, debounce, plural, timeAgo, downloadText, readFileText } from './dom.js';
import { artThumb, badge, confirmDialog, openDialog } from './widgets.js';
import { bumpEpoch } from './state.js';
import { friendlyError } from './generator.js';
import { CATEGORIES } from './schema.js';
import { nextId } from './pickers.js';

const FILTERS = [['all', 'All'], ['favorite', '★ Favourites'], ['verified', '✓ Tested'], ['published', '↑ Published']];

export function createLibraryView(ctx) {
  const { S, host, api } = ctx;
  const root = h('section', { class: 'ais-panel', id: 'ais-panel-library', role: 'tabpanel', 'aria-labelledby': 'ais-tab-library', hidden: true });
  const q = { text: '', filter: 'all', category: '', chats: false };
  let items = [];
  let total = 0;
  let loading = false;
  let error = '';
  let stale = true;
  let loadSeq = 0;      // only the newest request may paint: a slow answer to an older one is ignored

  const search = h('input', { type: 'search', placeholder: 'Search your AI library…', 'aria-label': 'Search your AI library', autocomplete: 'off' });
  const filtersEl = h('div', { class: 'ais-filters', role: 'group', 'aria-label': 'Filter' });
  const catSel = h('select', { 'aria-label': 'Category' }, h('option', { value: '' }, 'All categories'), CATEGORIES.map((c) => h('option', { value: c }, c)));
  const gridEl = h('div', { class: 'ais-grid' });
  const msgEl = h('div');
  const backupMsg = h('p', { class: 'ais-hint', role: 'status', 'aria-live': 'polite' });
  const fileInput = h('input', { type: 'file', accept: 'application/json,.json', hidden: true });

  root.append(
    h('div', { class: 'ais-toolbar' }, search, catSel, h('button', { type: 'button', class: 'ais-btn ghost small', id: 'ais-chats-toggle', onClick: toggleChats }, 'Chats')),
    filtersEl, msgEl, gridEl,
    h('div', { class: 'ais-card', style: { marginTop: '16px' } },
      h('h3', null, 'Backup of your AI library'),
      h('p', { class: 'ais-note' }, 'This is separate from the Frostline gallery and its backups. It holds your AI artwork, version history, chats and saved styles. Keep a copy somewhere safe.'),
      h('div', { class: 'ais-row' },
        h('button', { type: 'button', class: 'ais-btn', id: 'ais-backup', onClick: downloadBackup }, '⬇ Download backup'),
        h('button', { type: 'button', class: 'ais-btn ghost', id: 'ais-restore', onClick: () => fileInput.click() }, '⬆ Restore from a backup file…'), fileInput),
      backupMsg));

  /* ------------------------------------------------------------------ list */
  function filterBar() {
    clear(filtersEl);
    for (const [v, label] of FILTERS) {
      filtersEl.append(h('button', {
        type: 'button', class: 'ais-qchip', 'aria-pressed': String(q.filter === v),
        onClick: () => { q.filter = v; q.chats = false; renderChrome(); load(); },
      }, label));
    }
  }
  function renderChrome() {
    filterBar();
    filtersEl.hidden = q.chats;
    catSel.hidden = q.chats;
    search.hidden = q.chats;
    root.querySelector('#ais-chats-toggle').textContent = q.chats ? '← Artwork' : 'Chats';
  }

  /* quiet: refresh in the background without blanking what is on screen. */
  async function load(quiet = false) {
    if (q.chats) return loadChats();
    if (!quiet) {
      loading = true;
      error = '';
      renderGrid();
    }
    const mine = ++loadSeq;
    try {
      const query = { q: q.text, category: q.category || undefined, limit: 60 };
      if (q.filter === 'favorite') query.favorite = true;
      if (q.filter === 'verified') query.verified = true;
      if (q.filter === 'published') query.published = true;
      const r = await api.list(query);
      if (mine !== loadSeq) return;
      items = r.items;
      total = r.total;
      stale = false;
    } catch (err) {
      if (mine !== loadSeq) return;
      items = [];
      error = friendlyError(err);
    }
    loading = false;
    renderGrid();
  }

  function renderGrid() {
    clear(gridEl);
    clear(msgEl);
    if (q.chats) return;
    if (loading) { msgEl.append(h('p', { class: 'ais-empty', role: 'status' }, 'Loading…')); return; }
    if (error) { msgEl.append(h('p', { class: 'ais-empty' }, error)); return; }
    if (!items.length) {
      msgEl.append(h('p', { class: 'ais-empty' }, q.text || q.filter !== 'all' || q.category
        ? 'Nothing matches. Try a different search or filter.'
        : 'Nothing saved yet. Make something in Create and tap “Save to AI library”. Nothing is added to the Frostline gallery unless you publish it.'));
      return;
    }
    if (total > items.length) msgEl.append(h('p', { class: 'ais-note' }, `Showing the newest ${items.length} of ${total}. Search to narrow it down.`));
    for (const it of items) gridEl.append(card(it));
  }

  function card(it) {
    const th = artThumb(host, it.preview);
    requestAnimationFrame(th.fit);
    return h('article', { class: 'ais-item', 'aria-label': it.title },
      th.el,
      h('h4', { title: it.title }, it.title),
      h('p', { class: 'ais-note' }, `${it.width}×${it.height} · ${it.category} · ${timeAgo(it.updatedAt)}`),
      h('div', { class: 'ais-badges' },
        it.favorite ? badge('★', 'warn', 'Favourite') : null,
        it.verification.state === 'verified' ? badge('✓ Tested', 'good', 'You marked this as tested in the game') : null,
        it.published ? badge(it.published.current ? '↑ Published' : '↑ Older version published', it.published.current ? 'good' : 'warn') : null,
        it.wos.level !== 'safe' ? badge(it.wos.level === 'fail' ? 'Too wide' : 'Near limit', it.wos.level === 'fail' ? 'bad' : 'warn') : null),
      h('div', { class: 'ais-row' },
        h('button', { type: 'button', class: 'ais-btn small', onClick: () => ctx.openArtwork(it.id) }, 'Open'),
        h('button', { type: 'button', class: 'ais-btn ghost small', 'aria-label': it.favorite ? 'Remove from favourites' : 'Add to favourites', onClick: () => fav(it) }, it.favorite ? '★' : '☆'),
        h('button', { type: 'button', class: 'ais-btn ghost small', 'aria-label': `Copy ${it.title}`, onClick: (e) => copyOne(it, e.currentTarget) }, '📋'),
        h('button', { type: 'button', class: 'ais-btn ghost small', 'aria-label': `Duplicate ${it.title}`, onClick: () => dup(it) }, '⧉'),
        h('button', { type: 'button', class: 'ais-btn danger small', 'aria-label': `Delete ${it.title}`, onClick: () => del(it) }, '🗑')));
  }

  async function fav(it) {
    try { await api.favorite(it.id, !it.favorite); if (S.work.id === it.id) S.work.favorite = !it.favorite; await load(); S.emit('work'); } catch (err) { host.toast(friendlyError(err), 3000); }
  }
  function copyOne(it, btn) {
    // The text is fetched after the tap, so hand the clipboard a promise (browsers refuse a copy that
    // starts after an await).
    host.copyLater(api.get(it.id).then((r) => r.artwork.art), btn).catch((err) => host.toast(friendlyError(err), 3000));
  }
  async function dup(it) {
    try { await api.duplicate(it.id); host.toast('Made a copy.'); await load(); } catch (err) { host.toast(friendlyError(err), 3000); }
  }
  async function del(it) {
    const ok = await confirmDialog({
      title: `Delete “${it.title}”?`,
      body: ['This deletes this one artwork and its version history from your AI library. It cannot be undone.', 'The Frostline gallery is not touched, even if you published it.'],
      confirmLabel: 'Delete it', danger: true,
    });
    if (!ok) return;
    try {
      await api.remove(it.id);
      if (S.work.id === it.id) { S.work.id = null; S.work.version = null; S.work.saved = ''; S.emit('work'); }
      host.toast('Deleted.');
      await load();
    } catch (err) { host.toast(friendlyError(err), 3000); }
  }

  /* ----------------------------------------------------------------- chats */
  function toggleChats() { q.chats = !q.chats; renderChrome(); if (q.chats) loadChats(); else load(); }

  async function loadChats() {
    clear(gridEl);
    clear(msgEl);
    msgEl.append(h('p', { class: 'ais-empty', role: 'status' }, 'Loading…'));
    const mine = ++loadSeq;
    try {
      const chats = await api.conversations();
      if (mine !== loadSeq || !q.chats) return;
      clear(msgEl);
      if (!chats.length) { msgEl.append(h('p', { class: 'ais-empty' }, 'No saved chats yet. Your conversations with the AI appear here.')); return; }
      for (const c of chats) {
        gridEl.append(h('article', { class: 'ais-item' },
          h('h4', { title: c.title }, c.title),
          h('p', { class: 'ais-note' }, `${plural(c.turns, 'message')} · ${timeAgo(c.updatedAt)}`),
          h('div', { class: 'ais-row' },
            h('button', { type: 'button', class: 'ais-btn small', onClick: () => openChat(c.id) }, 'Open'),
            h('button', { type: 'button', class: 'ais-btn danger small', 'aria-label': `Delete chat ${c.title}`, onClick: () => delChat(c) }, '🗑'))));
      }
    } catch (err) {
      if (mine !== loadSeq) return;
      clear(msgEl);
      msgEl.append(h('p', { class: 'ais-empty' }, friendlyError(err)));
    }
  }
  async function openChat(id) {
    if (!(await ctx.guardBusy())) return;
    try {
      const c = await api.conversation(id);
      await ctx.flushTurns();
      bumpEpoch(S);
      S.chat = c.turns.map((t) => ({ role: t.role, content: t.content, at: t.at }));
      S.conversationId = c.id;
      host.toast('Chat opened. Carry on from here.');
      ctx.go('create');
      ctx.refreshCreate();
    } catch (err) { host.toast(friendlyError(err), 3000); }
  }
  async function delChat(c) {
    if (!(await confirmDialog({ title: `Delete the chat “${c.title}”?`, body: 'Only the conversation is deleted. Any artwork you saved stays in your library.', confirmLabel: 'Delete chat', danger: true }))) return;
    try {
      await api.deleteConversation(c.id);
      if (S.conversationId === c.id) { S.conversationId = null; }
      await loadChats();
    } catch (err) { host.toast(friendlyError(err), 3000); }
  }

  /* ---------------------------------------------------------------- backup */
  async function downloadBackup() {
    const btn = root.querySelector('#ais-backup');
    btn.disabled = true;
    backupMsg.textContent = 'Preparing your backup…';
    try {
      const bundle = await api.exportBackup((m) => { backupMsg.textContent = m; });
      const day = new Date().toISOString().slice(0, 10);
      downloadText(`frostline-ai-backup-${day}.json`, JSON.stringify(bundle));
      backupMsg.textContent = `Saved ${plural(bundle.artwork.length, 'artwork')}, ${plural(bundle.conversations.length, 'chat')} and ${plural(bundle.profiles.length, 'style')} to a file.`;
    } catch (err) { backupMsg.textContent = friendlyError(err); }
    btn.disabled = false;
  }

  fileInput.addEventListener('change', async () => {
    const file = fileInput.files && fileInput.files[0];
    fileInput.value = '';
    if (!file) return;
    let bundle;
    try { bundle = JSON.parse(await readFileText(file)); } catch { backupMsg.textContent = 'That file could not be read as a backup.'; return; }
    if (!bundle || bundle.format !== 'frostline-ai-backup' || !Array.isArray(bundle.artwork)) {
      backupMsg.textContent = 'That is not a Frostline AI Studio backup file.';
      return;
    }
    const over = h('input', { id: nextId('ais-ow'), type: 'checkbox' });
    const go = await new Promise((resolve) => {
      let ans = false;
      openDialog({
        title: 'Restore this backup?',
        content: [
          h('p', null, `It contains ${plural(bundle.artwork.length, 'artwork')}, ${plural((bundle.conversations || []).length, 'chat')} and ${plural((bundle.profiles || []).length, 'style')}.`),
          h('p', { class: 'ais-hint' }, 'Anything already in your library is kept as it is unless you tick the box below. The Frostline gallery is not touched.'),
          h('div', { class: 'ais-check' }, over, h('label', { for: over.id }, 'Replace items that already exist')),
        ],
        actions: [{ label: 'Cancel', kind: 'ghost' }, { label: 'Restore', kind: 'primary', onClick: () => { ans = true; } }],
        onClose: () => resolve(ans),
      });
    });
    if (!go) return;
    backupMsg.textContent = 'Restoring…';
    try {
      const r = await api.importBackup(bundle, { overwrite: over.checked, onProgress: (m) => { backupMsg.textContent = m; } });
      backupMsg.textContent = `Restored ${r.imported}, skipped ${r.skipped} that already existed${r.rejected ? `, ${r.rejected} could not be used` : ''}${r.failed ? `. ${r.failed} could not be sent to the server, so run the restore again to retry them` : ''}.`;
      stale = true;
      load();
    } catch (err) { backupMsg.textContent = friendlyError(err); }
  });

  /* ----------------------------------------------------------------- wiring */
  search.addEventListener('input', debounce(() => { q.text = search.value; load(); }, 250));
  catSel.addEventListener('change', () => { q.category = catSel.value; load(); });
  renderChrome();

  return {
    el: root,
    // Always refresh on show: another phone may have added or deleted something.
    show() { if (stale || !items.length) load(); else { renderGrid(); load(true); } },
    markStale() { stale = true; if (!root.hidden) load(); },
  };
}
