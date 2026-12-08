/* Frostline AI Studio — host bridge and entry point.
 *
 * A CLASSIC script, loaded right after app.js. It is the ONLY place the AI
 * Studio touches the existing app, and it touches it read-only plus through the
 * app's own public-style functions (openAdd, copyArt, artFrozenPreview...). It
 * does not change app.js behaviour, wrap its functions, or write to its state.
 *
 *   - Everything is looked up lazily, by name, so loading this file can never
 *     break the page, and a renamed function shows up in contract() instead of
 *     as a crash.
 *   - The editor password stays inside this closure. The Studio modules call
 *     host.post(), never see the password.
 *   - The Studio itself (ai/studio.js and friends) is NOT loaded here. It is
 *     fetched the first time an editor taps "AI Studio", so visitors and editors
 *     who never open it download nothing extra.
 *
 * To remove the AI Studio: delete the ai/ folder, the netlify/functions/ai-* and
 * _ai files, the #drawer-ai-btn button and this script tag from index.html.
 */
(function () {
  'use strict';

  /* Each entry reads one app.js global without throwing if it is missing. */
  const APP = {
    state: () => (typeof state !== 'undefined' ? state : undefined),
    els: () => (typeof els !== 'undefined' ? els : undefined),
    version: () => (typeof APP_VERSION !== 'undefined' ? APP_VERSION : undefined),
    safe: () => (typeof WOS_SAFE_WIDTH !== 'undefined' ? WOS_SAFE_WIDTH : undefined),
    hard: () => (typeof WOS_HARD_LIMIT !== 'undefined' ? WOS_HARD_LIMIT : undefined),
    classify: () => (typeof wosClassifyWidth === 'function' ? wosClassifyWidth : undefined),
    audit: () => (typeof auditArt === 'function' ? auditArt : undefined),
    toNbsp: () => (typeof spacesToNbsp === 'function' ? spacesToNbsp : undefined),
    copyArt: () => (typeof copyArt === 'function' ? copyArt : undefined),
    freeze: () => (typeof artFrozenPreview === 'function' ? artFrozenPreview : undefined),
    fitFrozen: () => (typeof fitFrozen === 'function' ? fitFrozen : undefined),
    fnUrl: () => (typeof fnUrl === 'function' ? fnUrl : undefined),
    toast: () => (typeof showToast === 'function' ? showToast : undefined),
    openAdd: () => (typeof openAdd === 'function' ? openAdd : undefined),
    syncStatus: () => (typeof syncStatusToggle === 'function' ? syncStatusToggle : undefined),
    resetHistory: () => (typeof resetEditHistory === 'function' ? resetEditHistory : undefined),
    runAudit: () => (typeof runAudit === 'function' ? runAudit : undefined),
    renderSketch: () => (typeof renderSketch === 'function' ? renderSketch : undefined),
    loadDrafts: () => (typeof loadDrafts === 'function' ? loadDrafts : undefined),
    closeDrawer: () => (typeof closeDrawer === 'function' ? closeDrawer : undefined),
    palette: () => (typeof LIVE_PALETTE_GROUPS !== 'undefined' ? LIVE_PALETTE_GROUPS : undefined),
  };
  const need = (name) => APP[name]();

  /* What the Studio needs from the app. Checked by the tests and by the status
   * line in the Studio, so a future refactor of app.js that renames one of these
   * fails loudly and specifically. */
  function contract() {
    const missing = Object.keys(APP).filter((k) => need(k) === undefined);
    return { ok: missing.length === 0, missing };
  }

  function isEditor() {
    const s = need('state');
    return Boolean(s && s.editor && s.password);
  }

  /* The pieces the editor can see (published and draft), as the app holds them. */
  function library() {
    const s = need('state');
    return s && Array.isArray(s.library) ? s.library.slice() : [];
  }

  /* The editor's character palette groups, including admin customisations. */
  function paletteGroups() {
    const groups = need('palette') || [];
    return groups.map((g) => ({ label: String(g.label), wide: Boolean(g.wide), chars: Array.isArray(g.chars) ? g.chars.slice() : [] }));
  }

  /* ---- compatibility: always the app's own functions, never a copy ---------- */
  const toGameText = (art) => need('toNbsp')(String(art == null ? '' : art));
  const classifyWidth = (art) => need('classify')(toGameText(art));
  const audit = (art) => need('audit')(toGameText(art));

  /* A frozen preview node, exactly as the gallery and editor draw it. mode is
   * 'flat' (rigid rows) or 'wrap' (the Whiteout Survival chat bubble). The text
   * is converted the way a copy would be, so what you see is what pastes. */
  function previewNode(art, mode) {
    return need('freeze')({ art: toGameText(art) }, mode === 'wrap' ? 'wrap' : 'flat');
  }
  const fit = (node) => need('fitFrozen')(node);
  const copy = (text, button) => need('copyArt')(String(text), button, false, null);

  /* Copies text that is still being fetched. Browsers only allow a copy straight after a tap, and
   * after an await the tap no longer counts (Safari refuses). A clipboard item built from a
   * PROMISE is accepted at tap time and filled in when the text arrives. Falls back to an ordinary
   * copy where that is not supported. */
  function copyLater(textPromise, button) {
    const canDefer = typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.write === 'function'
      && typeof window.ClipboardItem === 'function';
    if (!canDefer) return textPromise.then((t) => copy(t, button));
    const item = new window.ClipboardItem({ 'text/plain': textPromise.then((t) => new Blob([toGameText(t)], { type: 'text/plain' })) });
    return navigator.clipboard.write([item]).then(() => {
      toast('Copied.');
      if (button && button.isConnected) {
        const was = button.textContent;
        button.textContent = '✓';
        setTimeout(() => { button.textContent = was; }, 1200);
      }
    }, async () => { copy(await textPromise, button); });
  }
  const toast = (msg, ms) => { const t = need('toast'); if (t) t(msg, ms); };

  /* Only the Studio's own endpoints may be called with the editor password. */
  const ENDPOINTS = new Set(['ai-library', 'ai-generate', 'ai-refine']);

  /* Authenticated POST to one of the Studio's functions. Resolves with
   * { status, data } and never throws for HTTP errors (only for network ones). */
  async function post(name, body, opts) {
    const s = need('state');
    if (!ENDPOINTS.has(name)) return { status: 400, data: { ok: false, error: 'AI_BAD_REQUEST', message: 'Unknown endpoint.' } };
    if (!s || !s.password) return { status: 401, data: { ok: false, error: 'UNAUTHORIZED', message: 'Unlock the editor first.' } };
    const url = await need('fnUrl')(name);
    const res = await fetch(url, {
      method: 'POST',
      headers: { Authorization: `Bearer ${s.password}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(body || {}),
      signal: opts && opts.signal,
    });
    let data = {};
    try { data = await res.json(); } catch { /* empty or non-JSON body */ }
    return { status: res.status, data };
  }

  /* Opens Frostline's normal editor with this artwork filled in, as a new piece.
   * Nothing is published: the editor's own Save button does that, through the
   * app's established path (spaces to NBSP, trailing-row trim, ids, server
   * write). Resolves when the editor closes with { saved, piece }, where piece is
   * the newly added library entry if the editor saved one. */
  function openInEditor({ title, tags, art, draft }) {
    const s = need('state');
    const e = need('els');
    const drafts = need('loadDrafts');
    if (drafts && drafts().new && !window.confirm('The editor has an unfinished new piece. Replace it with this artwork?')) {
      return Promise.resolve({ saved: false, piece: null, cancelled: true });
    }
    const before = new Set(s.library.map((p) => p.id));
    const closed = new Promise((resolve) => {
      const mo = new MutationObserver(() => {
        if (e.edit.classList.contains('open')) return;
        mo.disconnect();
        const added = s.library.filter((p) => !before.has(p.id));
        resolve({ saved: added.length > 0, piece: added[added.length - 1] || null });
      });
      mo.observe(e.edit, { attributes: true, attributeFilter: ['class'] });
    });
    need('openAdd')();
    e.editTitleInput.value = title || '';
    e.editTagsInput.value = (tags || []).join(', ');
    e.editArtInput.value = art;
    if (e.editDraftInput) e.editDraftInput.checked = draft !== false;
    need('syncStatus')();
    need('resetHistory')(art);
    need('runAudit')();
    need('renderSketch')();
    return closed;
  }

  /* ---- loading the Studio on demand ----------------------------------------- */
  let loading = null;
  async function openStudio() {
    if (!isEditor()) { toast('AI Studio is for editors. Unlock the editor first.'); return; }
    const c = contract();
    if (!c.ok) { toast('AI Studio cannot start: the app changed (' + c.missing.join(', ') + ').', 4000); return; }
    const close = need('closeDrawer');
    if (close) close();
    try {
      loading = loading || import('/ai/studio.js?v=' + encodeURIComponent(need('version')));
      const studio = await loading;
      studio.open(window.FrostlineHost);
    } catch (err) {
      loading = null;
      console.error('AI Studio failed to load', err);
      toast('Could not load AI Studio. Check your connection and try again.', 3500);
    }
  }

  window.FrostlineHost = Object.freeze({
    version: () => need('version'),
    contract,
    isEditor,
    library,
    paletteGroups,
    limits: () => ({ safe: need('safe'), hard: need('hard') }),
    toGameText,
    classifyWidth,
    audit,
    previewNode,
    fit,
    copy,
    copyLater,
    toast,
    post,
    openInEditor,
    openStudio,
  });

  /* ---- the drawer entry: visible to editors only ------------------------------ */
  const btn = document.getElementById('drawer-ai-btn');
  if (btn) {
    const sync = () => { btn.hidden = !document.body.classList.contains('editor'); };
    sync();
    new MutationObserver(sync).observe(document.body, { attributes: true, attributeFilter: ['class'] });
    btn.addEventListener('click', openStudio);
  }
})();
