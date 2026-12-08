/* Frostline AI Studio — the Studio's single state object.
 *
 * Pure data and small pure helpers (no DOM), so the rules that matter, such as
 * "what counts as unsaved changes" and "undo", are unit tested. The views read
 * and write this object and call S.emit() so other views can refresh.
 */

export const DEFAULT_CONTROLS = Object.freeze({
  mode: 'mixed',
  width: 28,
  height: 12,
  complexity: 3,
  detail: 3,
  symmetry: 'any',
  variations: 1,
  category: '',
  palette: [],
  paletteStrict: false,
});

export const MAX_UNDO = 60;

export function blankWork() {
  return {
    id: null,            // AI-library id once saved
    version: null,       // record version at last save/load (for conflict detection)
    title: '',
    description: '',
    category: '',
    tags: [],
    art: '',
    source: { kind: 'manual' },
    saved: '',           // signature of the content at last save/load
    verification: { state: 'unverified' },
    published: null,     // { pieceId, current }
    favorite: false,
  };
}

export function workSignature(w) {
  return JSON.stringify([w.title, w.description, w.category, w.tags, w.art]);
}

/* A new, never-saved piece with any art is "unsaved"; a saved piece is unsaved
 * only when its content differs from what was last saved. */
export function isDirty(w) {
  if (!w.art.trim() && !w.title.trim()) return false;
  return workSignature(w) !== w.saved;
}

export function createState() {
  const listeners = new Map();
  const S = {
    tab: 'create',
    status: null,
    statusError: null,
    checking: true,
    controls: { ...DEFAULT_CONTROLS, palette: [] },
    refs: { auto: true, count: 3, selectedIds: [] },
    profile: null,
    profiles: [],
    work: blankWork(),
    undo: [],
    redo: [],
    results: [],
    chosen: -1,
    chat: [],
    conversationId: null,
    epoch: 0,            // bumped whenever the Studio moves to something else (see bumpEpoch)
    sendMode: 'refine',  // what the next message does: change the art on screen, or start a new drawing
    busy: false,
    progress: '',
    abort: null,
    image: null,
    view: 'game',
    editing: false,
    on(evt, fn) {
      if (!listeners.has(evt)) listeners.set(evt, new Set());
      listeners.get(evt).add(fn);
      return () => listeners.get(evt).delete(fn);
    },
    emit(evt, payload) {
      for (const fn of listeners.get(evt) || []) {
        try { fn(payload); } catch (err) { console.error('AI Studio listener failed', err); }
      }
    },
  };
  return S;
}

/* Called whenever the Studio moves on to something else: New, another artwork, another chat.
 * Whatever is still being waited for belongs to the old context. The epoch tells that pending
 * request so (it checks it before writing anything), the abort stops its polling, and the state
 * a request leaves behind (busy, progress, offered results) is cleared. Returns the new epoch. */
export function bumpEpoch(S) {
  S.epoch += 1;
  if (S.abort) { try { S.abort.abort(); } catch { /* already stopped */ } }
  S.abort = null;
  S.busy = false;
  S.progress = '';
  S.results = [];
  S.chosen = -1;
  S.sendMode = 'refine';
  return S.epoch;
}

/* ------------------------------------------------------------------ history */

export function pushUndo(S) {
  const cur = S.work.art;
  if (S.undo[S.undo.length - 1] !== cur) S.undo.push(cur);
  if (S.undo.length > MAX_UNDO) S.undo.shift();
  S.redo.length = 0;
}

/* Replaces the working art. track:false skips the undo entry (used while typing,
 * where the caller records one entry per burst instead of one per keystroke). */
export function setArt(S, art, { track = true } = {}) {
  if (art === S.work.art) return false;
  if (track) pushUndo(S);
  S.work.art = art;
  return true;
}

export function undo(S) {
  if (!S.undo.length) return false;
  S.redo.push(S.work.art);
  S.work.art = S.undo.pop();
  return true;
}

export function redo(S) {
  if (!S.redo.length) return false;
  S.undo.push(S.work.art);
  S.work.art = S.redo.pop();
  return true;
}

/* Loads a saved artwork (or a fresh generation result) as the working piece. */
export function loadWork(S, record, { keepHistory = false } = {}) {
  const w = blankWork();
  Object.assign(w, {
    id: record.id || null,
    version: record.version == null ? null : record.version,
    title: record.title || '',
    description: record.description || '',
    category: record.category || '',
    tags: Array.isArray(record.tags) ? record.tags.slice() : [],
    art: record.art || '',
    source: record.source || { kind: 'manual' },
    verification: record.verification || { state: 'unverified' },
    published: record.published || null,
    favorite: Boolean(record.favorite),
  });
  w.saved = record.id ? workSignature(w) : '';
  if (keepHistory) pushUndo(S);
  else { S.undo = []; S.redo = []; }
  S.work = w;
}

/* ----------------------------------------------------------------- settings */

/* What is worth remembering between sessions (the server whitelists the same keys). */
export function settingsFromState(S) {
  const c = S.controls;
  return {
    defaults: { mode: c.mode, width: c.width, height: c.height, complexity: c.complexity, detail: c.detail, symmetry: c.symmetry },
    palette: c.palette,
    paletteStrict: c.paletteStrict,
    autoReferences: S.refs.auto,
    referenceCount: S.refs.count,
    lastProfileId: S.profile ? S.profile.id : null,
  };
}

export function applySettings(S, settings) {
  if (!settings || typeof settings !== 'object') return;
  const d = settings.defaults || {};
  for (const k of ['mode', 'width', 'height', 'complexity', 'detail', 'symmetry']) {
    if (d[k] !== undefined) S.controls[k] = d[k];
  }
  if (Array.isArray(settings.palette)) S.controls.palette = settings.palette.slice();
  if (typeof settings.paletteStrict === 'boolean') S.controls.paletteStrict = settings.paletteStrict;
  if (typeof settings.autoReferences === 'boolean') S.refs.auto = settings.autoReferences;
  if (Number.isInteger(settings.referenceCount)) S.refs.count = settings.referenceCount;
}

/* A style profile can carry defaults and a palette of its own. */
export function applyProfile(S, profile) {
  S.profile = profile || null;
  if (!profile) return;
  const d = profile.defaults || {};
  for (const k of ['mode', 'width', 'height', 'complexity', 'detail', 'symmetry', 'variations']) {
    if (d[k] !== undefined) S.controls[k] = d[k];
  }
  if (Array.isArray(profile.palette) && profile.palette.length) S.controls.palette = profile.palette.slice();
}

/* The palette the editor picked in the dialog: chosen groups plus extra characters. */
export function buildPalette(groups, selectedLabels, extras, segment) {
  const seen = new Set();
  const out = [];
  const add = (tok) => {
    if (!tok || seen.has(tok)) return;
    seen.add(tok);
    out.push(tok);
  };
  for (const g of groups) if (selectedLabels.has(g.label)) g.chars.forEach(add);
  for (const g of segment(String(extras || ''))) if (g.trim()) add(g);
  return out.slice(0, 400);
}
