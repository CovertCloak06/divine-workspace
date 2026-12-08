/* Frostline AI Studio — the shell. Loaded on demand by ai/host.js.
 *
 * Owns the overlay, the three tabs (Create, Library, Styles), the status chip
 * and the preference round trip. Everything else lives in the views. The Studio
 * is a full-screen layer above the gallery (z-index 90, below the editor), so the
 * existing editor opens on top of it for "Open in editor" and "Publish".
 */

import { h, debounce } from './dom.js';
import { createState, applySettings, settingsFromState, loadWork, isDirty, bumpEpoch } from './state.js';
import { createApi } from './library.js';
import { createCreateView } from './create-view.js';
import { createLibraryView } from './library-view.js';
import { createStylesView } from './styles-view.js';
import { setDialogHost, setErrorReporter, openDialog, confirmDialog } from './widgets.js';
import { friendlyError } from './generator.js';

const TABS = [['create', 'Create'], ['library', 'Library'], ['styles', 'Styles']];

let instance = null;

export async function open(host) {
  if (!instance) instance = build(host);
  await instance.open();
}

export function close() {
  if (instance) instance.close();
}

/* The stylesheet loads once, the first time the Studio opens. */
function loadStyles(version) {
  return new Promise((resolve) => {
    if (document.getElementById('ais-css')) { resolve(); return; }
    const link = h('link', { id: 'ais-css', rel: 'stylesheet', href: `/ai/studio.css?v=${encodeURIComponent(version)}` });
    const done = () => resolve();
    link.addEventListener('load', done, { once: true });
    link.addEventListener('error', done, { once: true });
    setTimeout(done, 3000);
    document.head.append(link);
  });
}

function build(host) {
  const S = createState();
  const api = createApi(host);

  const root = h('div', { class: 'ais', id: 'ais-root', role: 'dialog', 'aria-modal': 'false', 'aria-label': 'AI Studio', hidden: true });
  const chip = h('button', { type: 'button', class: 'ais-chip', id: 'ais-status', 'aria-label': 'AI status' }, 'Checking…');
  const tabsEl = h('div', { class: 'ais-tabs', role: 'tablist', 'aria-label': 'Studio sections' });
  const main = h('main', { class: 'ais-main' });
  root.append(
    h('header', { class: 'ais-head' },
      h('h2', { class: 'ais-title' }, '✨ AI Studio'),
      chip,
      h('button', { type: 'button', class: 'ais-x', id: 'ais-close', 'aria-label': 'Close the AI Studio', onClick: close }, '×')),
    tabsEl, main);
  setDialogHost(root);
  setErrorReporter((err) => host.toast(friendlyError(err), 3500));
  document.body.append(root);

  /* ---- shared context handed to every view ---- */
  const persistSettings = debounce(() => { api.saveSettings(settingsFromState(S)).catch(() => {}); }, 900);
  const ctx = {
    S, host, api,
    persistSettings,
    go,
    refreshStatus,
    openStatus,
    refreshCreate: () => create.refresh(),
    libraryChanged: () => library.markStale(),
    flushTurns: () => create.flushTurns(),
    /* Moving to something else stops waiting for a drawing that is still being made. Ask first. */
    async guardBusy() {
      if (!S.busy) return true;
      return confirmDialog({
        title: 'The AI is still drawing',
        body: 'Switching now stops waiting for it. The request may still be counted against your allowance.',
        confirmLabel: 'Stop and switch', danger: true,
      });
    },
    async openArtwork(id) {
      if (!(await ctx.guardBusy())) return;
      // Reloading replaces what is on screen, even when it is the same artwork.
      if (isDirty(S.work)) {
        if (!(await confirmDialog({ title: 'Switch artwork?', body: 'You have unsaved changes on screen. Opening this piece replaces them.', confirmLabel: 'Open it', danger: true }))) return;
      }
      try {
        const r = await api.get(id);
        await create.flushTurns();
        bumpEpoch(S);
        loadWork(S, { ...r.artwork, favorite: r.favorite, published: r.artwork.publishedPieceId ? { pieceId: r.artwork.publishedPieceId, current: r.artwork.publishedArtHash === r.artwork.artHash } : null });
        S.chat = [];
        S.conversationId = null;
        S.editing = false;
        S.chat.push({ role: 'assistant', content: `Opened “${r.artwork.title}”. Ask for changes, or use the tools above it.`, at: Date.now() });
        go('create');
        create.refresh();
      } catch (err) { host.toast(friendlyError(err), 3500); }
    },
  };

  const create = createCreateView(ctx);
  const library = createLibraryView(ctx);
  const styles = createStylesView(ctx);
  const views = { create, library, styles };
  main.append(create.el, library.el, styles.el);
  S.on('work', () => create.refresh());

  /* ---- tabs ---- */
  for (const [id, label] of TABS) {
    tabsEl.append(h('button', {
      type: 'button', class: 'ais-tab', role: 'tab', id: `ais-tab-${id}`, 'aria-controls': `ais-panel-${id}`,
      'aria-selected': String(id === S.tab), tabIndex: id === S.tab ? 0 : -1, onClick: () => go(id),
    }, label));
  }
  tabsEl.addEventListener('keydown', (e) => {
    const i = TABS.findIndex(([id]) => id === S.tab);
    if (e.key === 'ArrowRight') go(TABS[(i + 1) % TABS.length][0], true);
    else if (e.key === 'ArrowLeft') go(TABS[(i + TABS.length - 1) % TABS.length][0], true);
  });

  function go(tab, focus = false) {
    S.tab = tab;
    for (const [id] of TABS) {
      const t = tabsEl.querySelector(`#ais-tab-${id}`);
      t.setAttribute('aria-selected', String(id === tab));
      t.tabIndex = id === tab ? 0 : -1;
      views[id].el.hidden = id !== tab;
      if (id === tab && focus) t.focus();
    }
    if (tab !== 'create' && views[tab].show) views[tab].show();
    main.scrollTop = 0;
  }

  /* ---- status ---- */
  function paintChip() {
    chip.classList.remove('ok', 'bad');
    if (S.checking) { chip.textContent = 'Checking…'; return; }
    if (S.status && S.status.configured) { chip.classList.add('ok'); chip.textContent = 'AI ready'; }
    else { chip.classList.add('bad'); chip.textContent = 'AI not set up'; }
  }

  async function refreshStatus(probe) {
    S.checking = true;
    paintChip();
    try {
      S.status = await api.status(probe === true);
      S.statusError = '';
    } catch (err) {
      S.status = null;
      S.statusError = friendlyError(err);
    }
    S.checking = false;
    paintChip();
    create.refresh();
    return S.status;
  }

  function openStatus() {
    const st = S.status;
    const body = h('div');
    const probeOut = h('p', { class: 'ais-hint', role: 'status' });
    const rows = [];
    const row = (k, v) => rows.push(h('dt', null, k), h('dd', null, v));
    if (st) {
      row('AI drawing', st.configured ? 'Ready' : 'Not set up yet');
      row('Service', st.baseHost || 'not set');
      row('Model', st.model ? `${st.model}${st.modelSource === 'default' ? ' (default)' : ''}` : 'not set');
      if (st.usageNow) {
        row('Used this hour', `${st.usageNow.hour.used} of ${st.usageNow.hour.limit}`);
        row('Used today', `${st.usageNow.day.used} of ${st.usageNow.day.limit}`);
      }
      row('Limits', `up to ${st.limits.maxVariations} variations, ${st.limits.maxWidth}×${st.limits.maxHeight} characters`);
      row('Storage', `${st.store} (separate from the gallery)`);
    } else {
      row('AI drawing', S.statusError || 'Unknown');
    }
    row('Studio build', String(host.version()));
    body.append(h('dl', { class: 'ais-kv' }, rows));
    if (st && st.problems && st.problems.length) {
      body.append(h('p', { style: { marginTop: '10px' } }, 'To switch it on:'), h('ul', null, st.problems.map((p) => h('li', null, p))),
        h('p', { class: 'ais-hint' }, 'Add them in Netlify under Site settings, Environment variables, then redeploy. The key is only ever stored on the server.'));
    }
    if (st && st.advisory) body.append(h('p', { class: 'ais-card' }, st.advisory.message));
    body.append(probeOut);
    const actions = [{ label: 'Close', kind: 'ghost' }];
    if (st && st.configured) {
      actions.unshift({
        label: 'Check the connection', kind: 'primary',
        onClick: async () => {
          probeOut.textContent = 'Asking the AI service…';
          const s = await refreshStatus(true);
          const p = s && s.probe;
          if (!p) probeOut.textContent = 'Could not check right now.';
          else if (p.error) probeOut.textContent = `The service answered, but: ${p.error.message}`;
          else if (!p.reachable) probeOut.textContent = 'Could not reach the AI service.';
          else if (p.listed === true) probeOut.textContent = 'Connected. The key works and the model is offered. (This check does not use up any drawing allowance.)';
          else if (p.listed === false) probeOut.textContent = `Connected, but the service does not list the model “${s.model}”. Check AI_MODEL in Netlify.`;
          else probeOut.textContent = p.note || 'Connected, but the service gives no model list to check against.';
          return false;
        },
      });
    }
    openDialog({ title: 'AI Studio status', content: body, actions });
  }
  chip.addEventListener('click', openStatus);

  /* ---- open / close ---- */
  const anyDialogOpen = () => Boolean(root.querySelector('.ais-scrim'));
  const editorOpen = () => Boolean(document.querySelector('#edit.open'));
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !root.hidden && !anyDialogOpen() && !editorOpen()) { e.preventDefault(); close(); }
  });
  window.addEventListener('beforeunload', (e) => {
    if (isDirty(S.work)) { e.preventDefault(); e.returnValue = ''; }
  });

  let booted = false;
  async function boot() {
    booted = true;
    const [settings, profiles] = await Promise.all([api.settings().catch(() => ({})), api.profiles().catch(() => [])]);
    S.profiles = profiles;
    applySettings(S, settings);
    if (settings && settings.lastProfileId) {
      const p = profiles.find((x) => x.id === settings.lastProfileId);
      if (p) S.profile = p;
    }
    create.refresh();
  }

  return {
    async open() {
      await loadStyles(host.version());
      root.hidden = false;
      document.documentElement.classList.add('ais-open');
      document.body.classList.add('ais-open');
      go(S.tab);
      create.refresh();
      refreshStatus();
      if (!booted) boot();
      if (S.tab === 'create') create.focusPrompt();
    },
    close() {
      root.hidden = true;
      document.documentElement.classList.remove('ais-open');
      document.body.classList.remove('ais-open');
    },
    state: S,
  };
}
