/* Frostline AI Studio — what the Create tab DOES: ask the AI, keep results straight, save, publish. */

import { h, timeAgo } from './dom.js';
import { buildRequest, friendlyError, interpretCommand, pollJob, summarizeResult } from './generator.js';
import { ApiError } from './library.js';
import { applyOperations } from './renderer.js';
import { blankWork, bumpEpoch, isDirty, loadWork, pushUndo, setArt, workSignature } from './state.js';
import { artThumb, confirmDialog, openDialog, promptDialog } from './widgets.js';

/* The tools run in the browser on the editor's own request, so they share the resize dialog's limits. */
export const LOCAL_LIMITS = { maxWidth: 120, maxHeight: 80, maxChars: 12000 };

/* ui: the Create view's own drawing functions and elements, so the flows can repaint without
 * knowing how it paints. Returns the actions the view wires to its buttons. */
export function createFlows(ctx, ui) {
  const { S, host, api } = ctx;
  const { hasArt, hasHumanWork, toast, scheduleRender, renderAll, renderChat, renderProgress, renderComposer, renderTools, renderBadges, renderActions, promptField, sendBtn } = ui;
  let saving = null;               // the save in flight (a promise), so a second tap joins it instead of starting another

  /* ------------------------------------------------------------- generation */
  function addChat(role, content, extra) {
    const m = { role, content, at: Date.now(), ...(extra || {}) };
    S.chat.push(m);
    renderChat();
    return m;
  }

  /* Chat turns are saved one request at a time, in order: two at once would each find "no
   * conversation yet" and create one apiece. The conversation id is read when a turn is written,
   * not when it was queued, so the second one lands in the conversation the first one created. */
  let persistChain = Promise.resolve();
  function persistTurns(turns) {
    const artworkId = S.work.id || undefined;
    const payload = turns.map((t) => ({ role: t.role, content: t.content, at: t.at, artworkId }));
    persistChain = persistChain.then(async () => {
      try {
        const c = await api.appendTurns(S.conversationId, payload, { artworkId });
        S.conversationId = c.id;
      } catch { /* the chat still works; it is just not saved this time */ }
    });
    return persistChain;
  }
  const flushTurns = () => persistChain;

  async function send(text, overrides = {}) {
    text = String(text || '').trim();
    if (!text || S.busy) return;
    const forceNew = hasArt() && S.sendMode === 'new';
    const cmd = interpretCommand(text, { hasArt: hasArt() && !forceNew, palette: S.controls.palette });

    // A new drawing replaces what is on screen: ask first when that would lose unsaved work, before
    // anything is spent or added to the chat.
    if (cmd.kind === 'ai' && forceNew && hasHumanWork()) {
      const ok = await confirmDialog({
        title: 'Start a new drawing?',
        body: 'You have unsaved changes. The new drawing replaces them on screen (Undo brings them back).',
        confirmLabel: 'Start new', danger: true,
      });
      if (!ok || S.busy) return;
    }

    const user = addChat('user', text);
    promptField.value = '';

    if (cmd.kind === 'ask') {
      const a = addChat('assistant', cmd.message);
      persistTurns([user, a]);
      return;
    }
    if (cmd.kind === 'local') {
      const before = S.work.art;
      const r = applyOperations(before, cmd.ops, { palette: S.controls.palette, ...LOCAL_LIMITS });
      const failed = r.applied.find((x) => !x.ok);
      if (failed) { addChat('assistant', `I could not do that: ${failed.message || failed.op}`, { error: true }); return; }
      if (r.art !== before) setArt(S, r.art);
      const a = addChat('assistant', r.art === before ? 'That already looks the way you asked, so nothing changed.' : cmd.label, { local: true });
      persistTurns([user, a]);
      scheduleRender();
      return;
    }

    if (!S.status || !S.status.configured) {
      addChat('assistant', friendlyError({ code: 'AI_NOT_CONFIGURED' }), { error: true });
      return;
    }

    const refining = hasArt() && !forceNew;
    const kind = refining ? 'refine' : 'generate';
    const controls = { ...S.controls, ...(overrides.width ? { width: overrides.width } : {}) };
    const body = buildRequest({
      kind, text, controls, work: S.work, library: host.library(), refs: S.refs, profile: S.profile,
      history: S.chat.slice(0, -1), image: S.image, conversationId: S.conversationId, variations: cmd.variations,
    });

    // What this request was made FOR. The answer takes a while; if the editor has moved on by then
    // (another artwork, another chat, New) it is dropped, and if they only changed the drawing it
    // is offered instead of being written over their edits.
    const epoch = S.epoch;
    const target = S.work;
    const baseArt = S.work.art;                  // the drawing as it was when this was sent (empty for a first drawing)
    S.busy = true;
    S.abort = new AbortController();
    const { signal } = S.abort;
    S.progress = 'Starting…';
    S.lastPrompt = text;
    renderProgress();
    renderComposer();
    renderTools();
    try {
      const sub = await api.submit(kind, body, { signal });
      const job = await pollJob(api, sub.jobId, {
        signal,
        onUpdate: (j) => {
          if (epoch !== S.epoch) return;
          S.progress = j.status === 'queued' ? 'Waiting for the AI to start…'
            : `Drawing${j.progress && j.progress.total > 1 ? ` ${Math.min(j.progress.done + 1, j.progress.total)} of ${j.progress.total}` : ''}…`;
          renderProgress();
        },
      });
      if (epoch !== S.epoch) return;
      S.image = null;
      const unchanged = S.work === target && S.work.art === baseArt;
      handleJob(job, { kind, body, user, text, fresh: !refining, apply: unchanged });
      if (forceNew) S.sendMode = 'refine';
    } catch (err) {
      if (epoch !== S.epoch) return;             // the Studio moved on: say nothing in the new context
      if (err && err.name === 'AbortError') err = new ApiError('CANCELLED', 'Stopped.', 0);
      const a = addChat('assistant', friendlyError(err), { error: true });
      if (err && err.code === 'AI_NOT_CONFIGURED') ctx.refreshStatus();
      persistTurns([user, a]);
    } finally {
      if (epoch === S.epoch) {
        S.busy = false;
        S.abort = null;
        S.progress = '';
        renderAll();
      }
    }
  }

  function handleJob(job, { kind, body, user, text, fresh, apply }) {
    const results = job.results || [];
    S.results = results;
    const ok = results.filter((r) => r.ok);
    if (!ok.length) {
      const err = job.error || (results.find((r) => !r.ok) || {}).error || { code: 'AI_BAD_RESPONSE' };
      const a = addChat('assistant', friendlyError(err), { error: true, detail: err.message });
      if (err.message && err.code === 'AI_LIMIT') a.content = err.message;
      persistTurns([user, a]);
      return;
    }
    S.lastRefIds = (body.references || []).map((r) => r.id).filter(Boolean);
    S.lastKind = kind;
    S.lastJob = job;
    const first = ok[0];
    if (apply) applyResult(first, { fresh, job });
    else S.chosen = -1;                           // held back: shown above, nothing replaced
    const s = summarizeResult(first);
    const more = ok.length > 1 ? ` I made ${ok.length} variations: tap one above to switch.` : '';
    const held = apply ? '' : ' You changed the drawing while I worked, so I did not replace it. Tap the result above to use it.';
    const failedNote = results.length > ok.length ? [`${results.length - ok.length} variation(s) could not be made.`] : [];
    const a = addChat('assistant', `${s.text}${more}${held}`, { notes: [...s.notes, ...failedNote] });
    persistTurns([user, a]);
  }

  function applyResult(r, { fresh, job }) {
    if (fresh) {
      const was = S.work;
      S.work = blankWork();
      S.undo = was.art ? [was.art] : [];
      S.redo = [];
    } else {
      pushUndo(S);
    }
    const w = S.work;
    w.art = r.art;
    w.aiArt = r.art;                              // what the AI last put on this drawing (see hasHumanWork)
    if (fresh || !w.title) w.title = r.title;
    if (fresh || !w.description) w.description = r.description;
    // What the editor chose for a piece they are changing stays: only a new drawing (or an empty
    // field) takes the model's category and tags.
    if (fresh || !w.category) w.category = r.category || w.category;
    if (r.tags && r.tags.length && (fresh || !w.tags.length)) w.tags = r.tags;
    w.source = {
      kind: S.lastKind || 'generate', prompt: S.lastPrompt || '', jobId: job ? job.id : null, variation: r.index,
      conversationId: S.conversationId, styleProfileId: S.profile ? S.profile.id : null, referenceIds: S.lastRefIds || [], model: job ? job.model : '',
    };
    S.chosen = r.index;
  }

  async function chooseVariant(r) {
    if (S.chosen === r.index) return;
    // A result that was held back replaces whatever is on screen now: ask if that is unsaved work.
    if (S.chosen === -1 && hasArt() && hasHumanWork()) {
      const ok = await confirmDialog({ title: 'Use this result?', body: 'It replaces the drawing on screen, which has unsaved changes. Undo brings your version back.', confirmLabel: 'Use it' });
      if (!ok) return;
    }
    applyResult(r, { fresh: false, job: S.lastJob });
    scheduleRender();
  }

  async function sendFromField() {
    const t = promptField.value;
    if (t.trim()) await send(t);
  }
  sendBtn.addEventListener('click', sendFromField);
  promptField.addEventListener('keydown', (e) => {
    const desktop = matchMedia('(pointer: fine)').matches;
    if (e.key === 'Enter' && !e.shiftKey && (desktop || e.metaKey || e.ctrlKey)) { e.preventDefault(); sendFromField(); }
  });

  /* --------------------------------------------------------- library actions */
  async function ensureTitle() {
    if (S.work.title.trim()) return true;
    const t = await promptDialog({ title: 'Name this artwork', label: 'Title', placeholder: 'Howling wolf', confirmLabel: 'Save', maxLength: 80 });
    if (!t || !t.trim()) return false;
    S.work.title = t.trim();
    return true;
  }

  /* One save at a time: a second tap (or Publish) while one is in flight joins it. */
  function saveWork() {
    if (saving) return saving;
    saving = doSave().finally(() => { saving = null; renderActions(); });
    renderActions();
    return saving;
  }

  async function doSave() {
    if (!hasArt() || !(await ensureTitle())) return false;
    const w = S.work;
    // What is sent is what becomes "saved". Anything typed while the request is in flight is still unsaved.
    const sent = { title: w.title, description: w.description, category: w.category, tags: w.tags.slice(), art: w.art };
    const artwork = {
      id: w.id || undefined, title: w.title, description: w.description, category: w.category || 'other', tags: w.tags,
      art: w.art, mode: S.controls.mode, source: w.source,
    };
    try {
      const rec = await api.save(artwork, w.id ? w.version : undefined, w.id ? 'Edited in the Studio' : 'Saved from the Studio');
      applySaved(w, rec, sent);
      toast('Saved to your AI library.');
      ctx.libraryChanged();
      return true;
    } catch (err) {
      if (err instanceof ApiError && (err.code === 'AI_CONFLICT' || err.code === 'AI_NOT_FOUND') && w.id) {
        const gone = err.code === 'AI_NOT_FOUND';
        const copy = await confirmDialog({
          title: gone ? 'This artwork is no longer in the library' : 'Changed somewhere else',
          body: gone
            ? 'It was deleted on another device. Save what is on screen as a new artwork instead?'
            : 'This artwork was changed on another device since you opened it. Save your version as a new copy instead?',
          confirmLabel: gone ? 'Save as new' : 'Save as copy',
        });
        if (copy) { w.id = null; w.version = null; return doSave(); }
        return false;
      }
      toast(friendlyError(err), 3500);
      return false;
    }
  }

  function applySaved(w, rec, sent) {
    w.id = rec.id;
    w.version = rec.version;
    w.verification = rec.verification;
    w.published = rec.publishedPieceId ? { pieceId: rec.publishedPieceId, current: rec.publishedArtHash === rec.artHash } : null;
    // The server may have tidied the text. Keep its version only if nothing was typed since.
    let savedArt = sent.art;
    if (rec.art !== sent.art && w.art === sent.art) { w.art = rec.art; savedArt = rec.art; }
    w.saved = workSignature({ ...sent, art: savedArt });
    if (S.work === w) renderAll();
  }

  /* After verify / mark-published: only the marks and the version change. The text, title and the
   * "unsaved" state are the editor's and stay exactly as they are. */
  function applyMeta(w, rec) {
    w.version = rec.version;
    w.verification = rec.verification;
    w.published = rec.publishedPieceId ? { pieceId: rec.publishedPieceId, current: rec.publishedArtHash === rec.artHash } : null;
    if (S.work === w) { renderBadges(); renderActions(); }
  }

  async function toggleFavorite() {
    try {
      const value = !S.work.favorite;
      await api.favorite(S.work.id, value);
      S.work.favorite = value;
      renderBadges();
      renderActions();
      ctx.libraryChanged();
    } catch (err) { toast(friendlyError(err), 3000); }
  }

  async function toggleVerified() {
    const w = S.work;
    const verified = w.verification && w.verification.state === 'verified';
    if (!verified) {
      const ok = await confirmDialog({
        title: 'Mark as tested in the game?',
        body: ['Only do this after you pasted it into Whiteout Survival chat and it looked right.', 'If you change the art afterwards, this mark is removed automatically, because it only vouches for this exact text.'],
        confirmLabel: 'Yes, I tested it',
      });
      if (!ok) return;
    }
    try {
      applyMeta(w, await api.verify(w.id, verified ? 'unverified' : 'verified', verified ? '' : 'Pasted into game chat', w.version));
      toast(verified ? 'Removed the tested mark.' : 'Marked as tested in the game.');
      ctx.libraryChanged();
    } catch (err) { toast(friendlyError(err), 3500); }
  }

  async function duplicateWork() {
    // A copy is made from what is SAVED. Say so when the drawing on screen has changes that are not.
    if (isDirty(S.work)) {
      const ok = await confirmDialog({
        title: 'Copy the saved version?',
        body: 'The copy is made from the last saved version. Your unsaved changes on screen are not in it.',
        confirmLabel: 'Copy saved version',
      });
      if (!ok) return;
    }
    try {
      const rec = await api.duplicate(S.work.id);
      toast('Made a copy in your AI library.');
      ctx.libraryChanged();
      ctx.openArtwork(rec.id);
    } catch (err) { toast(friendlyError(err), 3000); }
  }

  async function showHistory() {
    let items;
    try { items = await api.revisions(S.work.id); } catch (err) { toast(friendlyError(err), 3000); return; }
    const list = h('div');
    for (const r of items) {
      const th = artThumb(host, r.preview);
      list.append(h('div', { class: 'ais-pick' }, th.el,
        h('span', { class: 'ais-grow' }, h('b', null, `Version ${r.n}`), h('span', { class: 'ais-note' }, `${r.note || ''} · ${timeAgo(r.at)}`)),
        h('button', {
          type: 'button', class: 'ais-btn ghost small',
          onClick: async () => {
            if (isDirty(S.work) && !(await confirmDialog({ title: 'Discard unsaved changes?', body: 'Restoring replaces what is on screen. Your older versions are kept.', confirmLabel: 'Restore', danger: true }))) return;
            try {
              const rec = await api.restore(S.work.id, r.n, S.work.version);
              loadWork(S, { ...rec, published: rec.publishedPieceId ? { pieceId: rec.publishedPieceId, current: rec.publishedArtHash === rec.artHash } : null, favorite: S.work.favorite });
              dlg.close();
              toast(`Restored version ${r.n} as a new version.`);
              ctx.libraryChanged();
              renderAll();
            } catch (err) { toast(friendlyError(err), 3000); }
          },
        }, 'Restore')));
      requestAnimationFrame(th.fit);
    }
    const dlg = openDialog({ title: 'Version history', content: items.length ? list : h('p', { class: 'ais-empty' }, 'No history yet.'), actions: [{ label: 'Close', kind: 'ghost' }] });
  }

  async function newWork() {
    if (!(await ctx.guardBusy())) return;
    if (isDirty(S.work) && !(await confirmDialog({ title: 'Start over?', body: 'You have unsaved changes. Unsaved artwork is lost, but you can still Undo until you close the Studio.', confirmLabel: 'Start over', danger: true }))) return;
    await flushTurns();                 // the old chat finishes saving before the new one begins
    bumpEpoch(S);                       // anything still being waited for belongs to the old drawing
    S.undo = hasArt() ? [S.work.art] : [];
    S.redo = [];
    S.work = blankWork();
    S.editing = false;
    S.conversationId = null;
    S.chat = [];
    renderAll();
  }

  /* ------------------------------------------------- the main library hand-off */
  async function openInEditor() {
    if (!hasArt()) return;
    const r = await host.openInEditor({ title: S.work.title || 'Untitled', tags: S.work.tags, art: S.work.art, draft: true });
    if (r.cancelled) return;
    toast(r.saved ? 'Saved in the Frostline editor.' : 'Closed the editor without saving.');
  }

  async function publish() {
    if (!hasArt() || saving) return;
    const ok = await confirmDialog({
      title: 'Publish to the Frostline gallery?',
      body: [
        'This keeps a copy in your AI library, then opens Frostline’s normal editor with the artwork filled in.',
        'Nothing is public until you press Save there, and it starts as a Draft. You stay in control of the final step.',
      ],
      confirmLabel: 'Open the editor',
    });
    if (!ok) return;
    const w = S.work;
    // The editor must be handed exactly what the AI library holds, so save first, and stop if that fails.
    if (!w.id || isDirty(w)) {
      if (!(await saveWork())) return;
    }
    if (S.work !== w) return;           // the Studio moved on while the dialogs were open
    const r = await host.openInEditor({ title: w.title, tags: w.tags, art: w.art, draft: true });
    if (r.cancelled) return;
    if (!r.saved || !r.piece) { toast('Not published. The editor was closed without saving.'); return; }
    try {
      applyMeta(w, await api.markPublished(w.id, r.piece.id, w.version));
      toast('Saved to the Frostline library (check its Draft switch).', 3500);
      ctx.libraryChanged();
    } catch (err) { toast('Published, but the AI library could not note it. ' + friendlyError(err), 4000); }
  }

  return {
    send, sendFromField, flushTurns, saveWork, chooseVariant, toggleFavorite, toggleVerified, duplicateWork, showHistory, newWork, openInEditor, publish,
    isSaving: () => Boolean(saving),
  };
}
