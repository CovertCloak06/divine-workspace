/**
 * Frostline — app.js
 * Client-side logic for the text-art library.
 *
 * Talks to Netlify Functions when deployed; falls back to localStorage for
 * local preview. The dev fallback password is "frostline".
 *
 * Sections:
 *   01  Constants & DOM refs
 *   02  Utilities (graphemes, NBSP, audit, escaping)
 *   03  API layer (functions + localStorage fallback)
 *   04  State + boot
 *   05  Rendering — tag strip, grid, cards
 *   06  Filtering + search
 *   07  Lightbox
 *   08  Copy with NBSP conversion
 *   09  Share bar
 *   10  Auth (7-tap snowflake unlock)
 *   11  Add/Edit modal — text mode + audit
 *   12  Add/Edit modal — draw mode
 *   13  Save / delete / flag / verified
 *   14  Export art.js
 *   15  Init
 */

/* ============ 01  Constants & DOM refs ============ */
// wos108: the theme list is admin-managed (Blob config/theme-tags via
// save-tags; delivered to every visitor on get-art).
// wos120: there is NO built-in list any more — the gallery starts with just the
// "All" tab and the editor builds the rest. The last list this device saw is
// remembered locally so the tabs paint right away (and work offline) instead of
// flashing while get-art loads.
const THEMES_KEY = 'frostline:themes:v2';
const THEMES_PENDING_MS = 120000;   // Blobs reads can trail a write by up to ~60s
let TAGS = ['all'];
let sheetTabs = [];   // wos121: the tabs chosen in the save sheet for the piece being edited
let pendingThemes = null;           // { tags, at } — a list THIS device just saved
(() => {
  try {
    const c = JSON.parse(localStorage.getItem(THEMES_KEY) || 'null');
    if (c && Array.isArray(c.tags)) {
      TAGS = ['all', ...c.tags.filter((t) => typeof t === 'string' && t && t !== 'all')];
      if (c.pendingAt && Date.now() - c.pendingAt < THEMES_PENDING_MS) {
        pendingThemes = { tags: TAGS.slice(1), at: c.pendingAt };
      }
    }
  } catch { /* private mode / bad JSON — just start with "All" */ }
})();
function storeThemes() {
  try {
    localStorage.setItem(THEMES_KEY, JSON.stringify({
      tags: TAGS.slice(1),
      pendingAt: pendingThemes ? pendingThemes.at : 0,
    }));
  } catch { /* ignore */ }
}
const sameList = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
const SPECIAL_TABS = ['all', '__flagged', '__favs', '__mine', '__drafts'];
function applyThemeTags(list) {
  const next = list.filter((t) => typeof t === 'string' && t && t !== 'all');
  const changed = !sameList(next, TAGS.slice(1));
  TAGS = ['all', ...next];
  storeThemes();
  // A tab that no longer exists can't stay selected (the grid would be empty
  // with nothing highlighted).
  if (!SPECIAL_TABS.includes(state.activeTag) && !TAGS.includes(state.activeTag)) {
    state.activeTag = 'all';
  }
  // The strips are built once at boot (before get-art resolves) — rebuild them
  // whenever the list changes so the tabs actually reflect it.
  if (changed) buildTagStrip();
}
// The list the SERVER holds. Blobs reads can lag a write, so for a couple of
// minutes after THIS device saved a list a different server answer is the old
// list arriving late — never let it undo what the editor just did.
function adoptServerThemes(list) {
  if (pendingThemes) {
    // Inside the window the list THIS device saved stands, even after the server
    // has answered with it once: a later read can still come from a node that
    // hasn't caught up and would bring the old list back. (A change made on
    // another device shows up once the window is over.)
    if (Date.now() - pendingThemes.at < THEMES_PENDING_MS) return;
    pendingThemes = null;
  }
  applyThemeTags(list);
}
// Lowercase / trim / single spaces — the one place that decides whether a
// piece's tag "is" a tab. Tabs are saved in this form, and so are piece tags.
function normTag(t) {
  return String(t == null ? '' : t).trim().toLowerCase().replace(/\s+/g, ' ');
}
// wos121: which tab(s) a piece is in is ITS OWN list, p.tabs — set only by the editor
// (the 🏷 picker and the tab chips in the save sheet). Every piece starts in no tab.
// The old free-text labels (p.tags — now only search words) and anything a visitor
// types never put art in a tab: the editor decides the names AND what goes where.
const pieceInTab = (p, tab) => Array.isArray(p.tabs) && p.tabs.some((t) => normTag(t) === tab);
// "love, Symbols ,love" → ['love', 'symbols'] — what the Tags field saves.
function parseTags(text) {
  const out = [];
  for (const part of String(text || '').split(',')) {
    const t = normTag(part);
    if (t && !out.includes(t)) out.push(t);
  }
  return out;
}
/* WoS chat rendering spec (v1.0):
 *  - WoS uses a PROPORTIONAL font, so raw char count is meaningless.
 *  - Effective hard wrap ≈ 34 VISUAL columns.
 *  - Safe target = 30 VISUAL columns.
 *  - Visual width is a weighted sum:  narrow=0.5, medium=1.0, wide=1.5
 * These constants drive the audit zones AND the editor canvas size. */
const WOS_SAFE_WIDTH   = 30;   // <= 30 visual cols  -> safe
const WOS_HARD_LIMIT   = 34;   // 31..34 -> warn, > 34 -> fail
const WOS_DEFAULT_COLS = 30;   // default canvas char-grid width (cols)
const WOS_DEFAULT_ROWS = 12;   // default canvas rows
const DEV_FALLBACK_PASSWORD = '0022';


// wos112: the character-whitelist apparatus (SAFE_RANGES / isSafeCode /
// offender scans / publish gates) is GONE. It was heuristic, it blocked a
// real user from publishing art known to work in the game, and policing
// content was never this app's job — the gallery is governed by curation
// and 🚩 bug reports. Only the WIDTH model below remains (it powers the
// editor's canvas meter, a design aid — never a gate).

const $ = (id) => document.getElementById(id);

const els = {
  snowflake: $('snowflake'),
  shareBar: $('share-bar'),
  search: $('search'),
  tagStrip: $('tag-strip'),
  stripLeft: $('strip-left'),
  stripRight: $('strip-right'),
  btnAdd: $('btn-add'),
  grid: $('grid'),
  btnExport: $('btn-export'),

  lightbox: $('lightbox'),
  lbTitle: $('lb-title'),
  lbClose: $('lb-close'),
  lbPre: $('lb-pre'),
  lbDim: $('lb-dim'),
  lbPills: $('lb-pills'),
  lbCopy: $('lb-copy'),
  lbSend: $('lb-send'),   // wos123: send this art to a friend in chat

  auth: $('auth'),
  authClose: $('auth-close'),
  authPassword: $('auth-password'),
  authError: $('auth-error'),
  authSubmit: $('auth-submit'),
  authRemember: $('auth-remember'),
  btnLock: $('btn-lock'),
  hamburger: $('hamburger'),
  drawer: $('themes-drawer'),
  drawerScrim: $('drawer-scrim'),
  drawerClose: $('drawer-close'),
  themeTabs: $('theme-tabs'),
  btnFavorites: $('btn-favorites'),   // wos120
  activeThemeRow: $('active-theme-row'),
  activeThemeChip: $('active-theme-chip'),
  activeThemeLabel: $('active-theme-label'),

  edit: $('edit'),
  editTitle: $('edit-title'),
  editClose: $('edit-close'),
  editTitleInput: $('edit-title-input'),
  editTagsInput: $('edit-tags-input'),
  editDraftInput: $('edit-draft-input'),
  editArtInput: $('edit-art-input'),
  editPreview: $('edit-preview'),
  editAudit: $('edit-audit'),
  widthMeter: $('wos-width-meter'),
  widthVal: $('wos-width-val'),
  widthHint: $('wos-width-hint'),
  editCancel: $('edit-cancel'),
  editSave: $('edit-save'),

  favoritesBar: $('favorites-bar'),
  charPalette: $('char-palette'),

  sketchView: $('sketch-view'),
  sketchActiveChar: $('sketch-active-char'),
  sketchUndo: $('sketch-undo'),
  sketchRedo: $('sketch-redo'),
  sketchEraser: $('sketch-eraser'),
  sketchClear: $('sketch-clear'),
  sketchSelect: $('sketch-select'),
};

/* ============ 02  Utilities ============ */
const segmenter =
  typeof Intl !== 'undefined' && Intl.Segmenter
    ? new Intl.Segmenter(undefined, { granularity: 'grapheme' })
    : null;

function graphemes(s) {
  if (!s) return [];
  return segmenter ? [...segmenter.segment(s)].map((x) => x.segment) : [...s];
}
function graphemeCount(s) {
  return graphemes(s).length;
}

function measure(art) {
  const lines = art.split('\n');
  let width = 0;
  for (const line of lines) width = Math.max(width, graphemeCount(line));
  return { width, height: lines.length };
}

// Does this art wrap inside the WoS chat bubble? WoS uses a proportional font,
// so a character count can't predict wrapping \u2014 we measure the REAL render in a
// hidden .art-render element (same font/width/wrap as the game).
/* WoS visual-width model (per rendering spec v1.0).
 *  narrow chars contribute 0.5, wide chars 1.5, everything else 1.0.
 *  Single source of truth for both the audit zones and the warn-line UI. */
const WOS_NARROW_CHARS = new Set(['.', ',', ':', ';', "'", '`', '|', '!', 'i', 'l']);
const WOS_WIDE_CHARS   = new Set(['M', 'W', '@', '#', '%', '&']);
function wosCharWidth(ch) {
  if (WOS_NARROW_CHARS.has(ch)) return 0.5;
  if (WOS_WIDE_CHARS.has(ch))   return 1.5;
  return 1.0;
}
function wosVisualWidth(line) {
  let w = 0;
  for (const ch of line) w += wosCharWidth(ch);
  return w;
}
function wosWidestVisualLine(art) {
  if (!art) return 0;
  let max = 0;
  for (const line of art.split('\n')) {
    const w = wosVisualWidth(line);
    if (w > max) max = w;
  }
  return max;
}
/* Returns one of: { level: 'safe' | 'warn' | 'fail', width: <number> } */
function wosClassifyWidth(art) {
  const w = wosWidestVisualLine(art);
  if (w > WOS_HARD_LIMIT) return { level: 'fail', width: w };
  if (w > WOS_SAFE_WIDTH) return { level: 'warn', width: w };
  return { level: 'safe', width: w };
}

function spacesToNbsp(s) {
  return s.replace(/ /g, '\u00A0');
}

/* Strip trailing rows that are entirely whitespace (space, tab, NBSP).
 * Used by commitSave() before persisting \u2014 Draw mode primes the canvas
 * as a tall NBSP grid, and rows the user never painted into would
 * otherwise ship as a dead vertical void below the art. Returns the
 * input unchanged if no trailing blanks are found. Does not strip
 * leading or inner blank rows (they can carry intentional positioning)
 * and does not trim per-row trailing whitespace (it can carry alignment
 * padding for centered renders). */
function trimTrailingBlankRows(s) {
  const lines = s.split('\n');
  const blank = (row) => {
    for (let i = 0; i < row.length; i++) {
      const c = row[i];
      if (c !== ' ' && c !== '\t' && c !== '\u00A0') return false;
    }
    return true;
  };
  while (lines.length > 0 && blank(lines[lines.length - 1])) lines.pop();
  return lines.join('\n');
}

/* Render-time normalizer: returns art with trailing all-blank rows
 * stripped, so old pieces saved before the save-time trim (wos24) also
 * display without their dead NBSP void. Both the card grid and the
 * lightbox route through this. Editor textarea loads the raw value
 * directly \u2014 Draw mode needs the canvas headroom, and trim happens
 * again at save. */
function displayArt(raw) {
  return trimTrailingBlankRows(raw || '');
}

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

function auditArt(text) {
  const issues = [];
  if (/ /.test(text)) {
    issues.push({
      level: 'warn',
      msg: 'Contains regular spaces — auto-converted on save. Copy from the gallery, not the text editor, to get the WoS-safe version.',
    });
  }
  // Width audit per WoS rendering spec v1.0.
  // WoS uses a proportional font with effective wrap ~34 visual columns.
  // We measure visual width via the weighted model (narrow 0.5 / med 1.0 / wide 1.5)
  // and report against the safe (30) and hard (34) thresholds.
  const widthCheck = wosClassifyWidth(text);
  if (widthCheck.level === 'fail') {
    issues.push({
      level: 'error',
      msg: `Artwork exceeds supported chat width (${widthCheck.width.toFixed(1)} of max ${WOS_HARD_LIMIT} visual columns). It will wrap or misalign in chat — trim wide rows.`,
    });
  } else if (widthCheck.level === 'warn') {
    issues.push({
      level: 'warn',
      msg: `Artwork is approaching the chat wrap limit (${widthCheck.width.toFixed(1)} of safe ${WOS_SAFE_WIDTH} visual columns; hard cap ${WOS_HARD_LIMIT}).`,
    });
  }
  // wos112: the character-whitelist error ("Unverified in WoS … test in
  // chat") is gone — it was heuristic and wrong, and testing is not the
  // user's job. Width notes above are informational only, never blocking.
  return issues;
}

function debounce(fn, wait) {
  let t;
  return (...a) => {
    clearTimeout(t);
    t = setTimeout(() => fn(...a), wait);
  };
}

/* ============ 03  API layer ============ */
// Resolve function URL prefix once at boot. Tries Netlify Functions first,
// falls back to Cloudflare Pages Functions at /api/*.
let fnPrefix = null;
async function getFnPrefix() {
  if (fnPrefix !== null) return fnPrefix;
  try {
    const r = await fetch('/.netlify/functions/get-art', { method: 'GET' });
    if (r.status !== 404 && r.status < 500) { fnPrefix = '/.netlify/functions'; return fnPrefix; }
  } catch { /* ignore */ }
  fnPrefix = '/api';
  return fnPrefix;
}
async function fnUrl(name) {
  const prefix = await getFnPrefix();
  return `${prefix}/${name}`;
}

/* ---- Anonymous usage counters (feeds the admin-only analytics panel) ----
 * Fire-and-forget: never blocks the UI, silently no-ops when the backend is
 * unreachable, and sends only an aggregate event + (for copies) the piece id —
 * no identifiers or personal data. */
function trackEvent(kind, id, extra) {
  try {
    fnUrl('track').then((url) => {
      const payload = { event: kind, ...(id ? { id } : {}), ...(extra || {}) };
      fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        keepalive: true,
      }).catch(() => {});
    }).catch(() => {});
  } catch { /* ignore */ }
}
/* wos98: anonymous per-device analytics. Each browser gets ONE random opaque
 * id (no fingerprinting, no PII — just a coin-flip string in localStorage) so
 * the admin panel can answer "how many times does a device come back?" and
 * "how many brand-new devices today?". Clearing site data mints a new id,
 * which then correctly counts as a new device. */
const DEVICE_ID_KEY = 'frostline:device-id';
function deviceId() {
  try {
    let id = localStorage.getItem(DEVICE_ID_KEY);
    if (id && /^d[a-f0-9]{16,32}$/.test(id)) return id;
    let hex = '';
    try {
      const buf = new Uint8Array(12);
      crypto.getRandomValues(buf);
      hex = Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
    } catch {
      hex = (Math.random().toString(16).slice(2) + Math.random().toString(16).slice(2)).slice(0, 24);
    }
    id = 'd' + hex;
    localStorage.setItem(DEVICE_ID_KEY, id);
    return id;
  } catch { return null; }  // no storage — visit still counts, just deviceless
}
// wos98: a "visit" is one app-open (per-tab session), not one per day — so the
// per-device counts reflect how many TIMES someone comes back. sessionStorage
// guards reloads within the same tab from inflating the numbers.
function trackVisit() {
  try {
    if (sessionStorage.getItem('frostline:visited')) return;
    sessionStorage.setItem('frostline:visited', '1');
  } catch { /* no storage — just count it */ }
  const dev = deviceId();
  trackEvent('visit', null, dev ? { device: dev } : null);
  // Housekeeping: drop the retired one-key-per-day markers from pre-wos98.
  try {
    const stale = [];
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (k && k.startsWith('frostline:tracked:')) stale.push(k);
    }
    stale.forEach((k) => localStorage.removeItem(k));
  } catch { /* ignore */ }
}

// localStorage is a last-known-good CACHE only (never a competing store), so an
// unreachable backend shows your real library instead of the bundled seed.
const CACHE_KEY = 'frostline:cache:v2';
const LEGACY_KEY = 'frostline:art';

function readCache() {
  try {
    const raw = localStorage.getItem(CACHE_KEY);
    if (raw) return JSON.parse(raw);
  } catch { /* ignore */ }
  // Migration path: the old fallback stored only user pieces + deletedIds.
  try {
    const raw = localStorage.getItem(LEGACY_KEY);
    if (raw) {
      const o = JSON.parse(raw);
      return { legacy: true, art: o.art || [], deletedIds: o.deletedIds || [] };
    }
  } catch { /* ignore */ }
  return null;
}

function writeCache(library, deletedIds) {
  const payload = JSON.stringify({ library, deletedIds, ts: Date.now() });
  try { localStorage.setItem(CACHE_KEY, payload); }
  catch { /* quota hit (large art) — server stays source of truth */ }
}

const API = {
  // Returns the raw server payload: { library?, art?, deletedIds? } when online,
  // { empty: true } on 404, or { offline: true } when unreachable. resolveLibrary
  // decides what becomes authoritative (server > legacy-migrate > cache > bundle).
  async getArt() {
    try {
      const res = await fetch(await fnUrl('get-art'), { cache: 'no-store' });
      if (res.ok) return await res.json();
      if (res.status === 404) return { empty: true };
    } catch { /* offline / unreachable */ }
    return { offline: true };
  },
  async _post(payload, password, timeoutMs) {
    // wos120: an optional timeout, so a request that hangs on a bad connection ends (as
    // "could not reach the server") instead of waiting forever.
    const ctl = timeoutMs ? new AbortController() : null;
    const timer = ctl ? setTimeout(() => ctl.abort(), timeoutMs) : null;
    try {
      const res = await fetch(await fnUrl('save-art'), {
        method: 'POST',
        headers: { 'Authorization': 'Bearer ' + password, 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: ctl ? ctl.signal : undefined,
      });
      if (res.ok) return { ok: true };
      const err = await res.json().catch(() => ({}));
      if (res.status === 404) throw new Error('not deployed');
      return { ok: false, error: err.error || `HTTP ${res.status}`, status: res.status };
    } finally {
      if (timer) clearTimeout(timer);
    }
  },
  // Per-piece writes: two devices saving different pieces never overwrite each
  // other (only the same piece edited at once is last-write-wins).
  async savePiece(piece, password, opts) {
    try { return await this._post({ piece }, password, opts && opts.timeoutMs); }
    catch { return { ok: true, local: true }; }
  },
  async deletePiece(id, password) {
    try { return await this._post({ deleteId: id }, password); }
    catch { return { ok: true, local: true }; }
  },
  async savePieces(pieces, deletedIds, password) {
    try { return await this._post({ pieces, deletedIds }, password); }
    catch { return { ok: true, local: true }; }
  },
  async getFlags() {
    try {
      const res = await fetch(await fnUrl('get-flags'));
      if (res.ok) return (await res.json()).flags || {};
    } catch { /* fall through */ }
    const stored = localStorage.getItem('frostline:flags');
    return stored ? JSON.parse(stored) : {};
  },
  async saveFlag(id, action, note) {
    try {
      const res = await fetch(await fnUrl('save-flags'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id, action, note: note || '' }),
      });
      if (res.ok) return await res.json();
      if (res.status === 404) throw new Error('not deployed');
    } catch {
      const flags = JSON.parse(localStorage.getItem('frostline:flags') || '{}');
      if (action === 'toggle') {
        if (id in flags) delete flags[id];
        else flags[id] = '';
      } else {
        flags[id] = note || '';
      }
      localStorage.setItem('frostline:flags', JSON.stringify(flags));
      return { ok: true, flagged: id in flags, note: flags[id] || '' };
    }
  },
  // wos108: persist the admin-managed theme-tab list.
  async saveTags(tags, password) {
    try {
      const res = await fetch(await fnUrl('save-tags'), {
        method: 'POST',
        headers: { 'Authorization': 'Bearer ' + password, 'Content-Type': 'application/json' },
        body: JSON.stringify({ tags }),
      });
      if (res.ok) return await res.json();
      const e = await res.json().catch(() => ({}));
      return { ok: false, error: e.error || `HTTP ${res.status}` };
    } catch { return { ok: false, error: 'offline' }; }
  },
  /* wos94 — user submissions (DIRECT PUBLISH, no review queue). All ownership
   * checks are SERVER-side (submit-art.js verifies sha256(ownerToken) against
   * the piece's stored owner hash); these wrappers just carry the credentials. */
  async submitArt(payload) {
    try {
      const res = await fetch(await fnUrl('submit-art'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const body = await res.json().catch(() => ({}));
      if (res.ok) return body;
      return { ok: false, error: body.error || `HTTP ${res.status}`, status: res.status };
    } catch {
      return { ok: false, error: 'Network error — try again' };
    }
  },
  /* wos96 — admin bug inbox (reports written by the public submit-bug form). */
  async bugsInbox(action, id, password) {
    try {
      const res = await fetch(await fnUrl('bugs-inbox'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + password },
        body: JSON.stringify(id ? { action, id } : { action }),
      });
      const body = await res.json().catch(() => ({}));
      if (res.ok) return body;
      return { ok: false, error: body.error || `HTTP ${res.status}` };
    } catch {
      return { ok: false, error: 'Network error — try again' };
    }
  },
  /* wos97 — public most-copied ids for the 🔥 Popular discovery rail. */
  async getPopular() {
    try {
      const res = await fetch(await fnUrl('get-popular'));
      if (res.ok) {
        const d = await res.json();
        return Array.isArray(d.topCopied) ? d.topCopied : [];
      }
    } catch { /* offline — rail just stays hidden */ }
    return [];
  },
  async getMine(token) {
    try {
      const res = await fetch(await fnUrl('get-mine'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ownerToken: token }),
      });
      if (res.ok) return await res.json();
    } catch { /* offline — treat as none */ }
    return { liveIds: [] };
  },
  async authenticate(password) {
    try {
      const res = await fetch(await fnUrl('auth'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password }),
      });
      if (res.ok) return { ok: true };
      if (res.status === 401) return { ok: false, error: 'Wrong password' };
      // wos135: too many wrong passwords from here lately — not a verdict on this one
      if (res.status === 429) return { ok: false, limited: true, error: 'Too many wrong passwords — wait 15 minutes and try again' };
      if (res.status === 404) throw new Error('not deployed');
      return { ok: false, error: 'Server error' };
    } catch {
      return password === DEV_FALLBACK_PASSWORD
        ? { ok: true, fallback: true }
        : { ok: false, error: 'Wrong password' };
    }
  },
  /* wos46: POST /change-password. Verifies currentPassword server-side
   * and rotates the editor password into Netlify Blob storage. */
  async changePassword(currentPassword, newPassword) {
    try {
      const res = await fetch(await fnUrl('change-password'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ currentPassword, newPassword }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.ok) return { ok: true };
      return { ok: false, status: res.status, error: data.error || 'Server error' };
    } catch (err) {
      return { ok: false, error: 'Network error' };
    }
  },
};

/* ============ 03.5  Session + persistent auth ============ */
// All client-only — no secrets leave the browser. The password is held in
// localStorage so the user can refresh / leave & return without re-entering
// it. Use the "Lock editor" button to drop it.
const SESSION_KEY = 'frostline:session';      // { query, activeTag, scrollY, lightboxId }
const REMEMBER_KEY = 'frostline:remember';    // password string when "stay unlocked" is on
// wos111: '1' once this device has EVER unlocked the editor. Drives the
// locked-admin recovery hint in the save sheet (never shown to true public).
const HAS_UNLOCKED_KEY = 'frostline:hasUnlocked';

function loadSession() {
  try {
    const raw = localStorage.getItem(SESSION_KEY);
    return raw ? JSON.parse(raw) : {};
  } catch { return {}; }
}
const _saveSession = () => {
  try {
    localStorage.setItem(SESSION_KEY, JSON.stringify({
      query: state.query || '',
      activeTag: state.activeTag || 'all',
      scrollY: Math.round(window.scrollY || 0),
      lightboxId: (els.lightbox && els.lightbox.classList.contains('open'))
        ? (els.lightbox.dataset.openId || null)
        : null,
    }));
  } catch { /* quota etc. — ignore */ }
};
const saveSession = debounce(_saveSession, 250);
// Persist immediately when the user leaves the page — debounce may not flush.
window.addEventListener('pagehide', _saveSession);
window.addEventListener('beforeunload', _saveSession);
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'hidden') _saveSession();
});
window.addEventListener('scroll', saveSession, { passive: true });

function showToast(msg, ms = 2200) {
  let t = document.getElementById('session-toast');
  if (!t) {
    t = document.createElement('div');
    t.id = 'session-toast';
    t.className = 'session-toast';
    document.body.appendChild(t);
  }
  t.textContent = msg;
  // force reflow so the transition replays on repeat toasts
  void t.offsetWidth;
  t.classList.add('show');
  clearTimeout(t._hideTimer);
  t._hideTimer = setTimeout(() => t.classList.remove('show'), ms);
}

/* ============ wos119: favorites (thumbs-up) ============
 * A visitor taps the thumbs-up on any card to save that art to their own
 * Favorites (wos120: opened from its own header button — not a tab).
 * Stored per DEVICE in localStorage (there are no accounts —
 * same model as "my art"), as an ordered id list, oldest → newest.
 *
 * NOT to be confused with 'frostline:favorites' further down: that key is the
 * EDITOR's favorite *characters* for the draw brush. This one is favorite *art*.
 * The two never touch each other's storage.
 *
 * Safety properties:
 *  - Ids are never pruned automatically. If the library fails to load (or a
 *    piece is briefly missing) a prune would silently erase someone's
 *    favorites; unknown ids are simply not rendered.
 *  - Every toggle is read-modify-write against localStorage, never a write of
 *    an in-memory copy, so two open tabs can't overwrite each other's likes. */
const LIKED_KEY = 'frostline:liked-art';
const LIKED_HINT_KEY = 'frostline:liked-hint';
const LIKED_MAX = 1000;
const LIKE_SVG = '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true" focusable="false">'
  + '<path class="o" d="M9 21h9c.83 0 1.54-.5 1.84-1.22l3.02-7.05c.09-.23.14-.47.14-.73v-2c0-1.1-.9-2-2-2h-6.31l.95-4.57.03-.32c0-.41-.17-.79-.44-1.06L14.17 1 7.59 7.59C7.22 7.95 7 8.45 7 9v10c0 1.1.9 2 2 2zM9 9l4.34-4.34L12 10h9v2l-3 7H9V9zM1 9h4v12H1z"/>'
  + '<path class="f" d="M1 21h4V9H1v12zm22-11c0-1.1-.9-2-2-2h-6.31l.95-4.57.03-.32c0-.41-.17-.79-.44-1.06L14.17 1 7.59 7.59C7.22 7.95 7 8.45 7 9v10c0 1.1.9 2 2 2h9c.83 0 1.54-.5 1.84-1.22l3.02-7.05c.09-.23.14-.47.14-.73v-2z"/>'
  + '</svg>';
const FLAG_SVG = '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true" focusable="false">'
  + '<path class="o" d="M14.4 6L14 4H5v17h2v-7h5.6l.4 2h7V6h-5.6zm3.6 8h-4l-.4-2H7V6h5l.4 2H18v6z"/>'
  + '<path class="f" d="M14.4 6L14 4H5v17h2v-7h5.6l.4 2h7V6z"/>'
  + '</svg>';

let likedCache = null;   // string[] — refreshed from storage on toggle / cross-tab change

function readLiked() {
  try {
    const arr = JSON.parse(localStorage.getItem(LIKED_KEY) || '[]');
    return Array.isArray(arr) ? arr.filter((x) => typeof x === 'string') : [];
  } catch { return []; }
}
function likedIds() {
  if (likedCache === null) likedCache = readLiked();
  return likedCache;
}
function isLiked(id) { return likedIds().includes(id); }

/* Add or remove one id. Returns false if the browser refused the write
 * (blocked/full storage) so the caller can leave the button unchanged. */
function setLiked(id, on) {
  const cur = readLiked().filter((x) => x !== id);   // fresh read: no lost updates
  if (on) cur.push(id);                              // newest last
  const next = cur.length > LIKED_MAX ? cur.slice(cur.length - LIKED_MAX) : cur;
  try { localStorage.setItem(LIKED_KEY, JSON.stringify(next)); }
  catch { return false; }
  likedCache = next;
  return true;
}

/* Count of favorites that still exist in the live library (a deleted piece's
 * id stays stored but must not inflate the badge). Before the library has
 * loaded, show the stored count rather than flashing 0. */
function liveLikedCount() {
  const lib = state.merged || [];
  const ids = likedIds();
  if (!lib.length) return ids.length;
  const set = new Set(ids);
  let n = 0;
  // wos135: count what the Favorites view can show on this device (18+ only once confirmed)
  for (const p of lib) if (p && !p.draft && set.has(p.id) && showable(p)) n++;
  return n;
}

/* One wording for the header button AND the active-theme pill: bare at zero,
 * counted after. */
function favoritesLabel() {
  const n = liveLikedCount();
  return n ? `favorites (${n})` : 'favorites';
}

function paintLike(btn, on) {
  btn.setAttribute('aria-pressed', on ? 'true' : 'false');
  const msg = on ? 'Remove from favorites' : 'Add to favorites';
  btn.setAttribute('aria-label', msg);
  btn.title = msg;
  const label = btn.querySelector('.act-label');
  // wos122: the caption names the feature it feeds — Favorites (the filled, glowing
  // thumbs-up and the button's spoken name tell whether this one is saved).
  if (label) label.textContent = 'favorite';
}

function onLikeClick(p, btn) {
  const wasLiked = isLiked(p.id);
  if (!setLiked(p.id, !wasLiked)) {
    showToast('Could not save — this browser is blocking storage');
    return;
  }
  paintLike(btn, !wasLiked);
  if (!wasLiked) {
    btn.classList.remove('pop');
    void btn.offsetWidth;              // restart the animation on rapid re-likes
    btn.classList.add('pop');
    // One quiet pointer to the Favorites button, the first time ever — then silence.
    try {
      if (!localStorage.getItem(LIKED_HINT_KEY)) {
        localStorage.setItem(LIKED_HINT_KEY, '1');
        showToast('Saved to Favorites', 2400);
      }
    } catch { /* storage blocked — the button state already shows it worked */ }
  }
  // In the Favorites view an un-like leaves the card where it is (so an
  // accidental tap can be undone) — it drops out the next time the view renders.
  syncFavoritesButton();
  syncActiveThemeChip();
}

/* wos120/wos122: Favorites is its OWN BUTTON — at the bottom of the search panel,
 * with its thumbs-up and its name — not a tab in the theme strip. Always present so
 * the feature is discoverable; a small count badge appears once something is saved.
 * Tapping it opens the favorites section; tapping it again (or the ✕ on the
 * active pill) goes back to All. Called from render() via syncFlaggedTab(),
 * from setActiveTag(), and whenever a like changes. */
function syncFavoritesButton() {
  const btn = els.btnFavorites;
  if (!btn) return;
  const n = liveLikedCount();
  const on = state.activeTag === '__favs';
  btn.classList.toggle('active', on);
  btn.setAttribute('aria-pressed', on ? 'true' : 'false');
  const badge = btn.querySelector('.favs-count');
  if (badge) {
    badge.textContent = n > 99 ? '99+' : String(n);
    badge.hidden = n === 0;
  }
  const msg = on ? 'Favorites — tap to go back to all art'
    : (n ? `Open your favorites (${n})` : 'Open your favorites');
  btn.setAttribute('aria-label', msg);
  btn.title = msg;
  // wos127: the same, on the Favorites row in the menu (☰)
  const row = document.getElementById('drawer-fav-btn');
  if (row) {
    row.classList.toggle('active', on);
    row.setAttribute('aria-pressed', on ? 'true' : 'false');
    const c = row.querySelector('.drawer-row-count');
    if (c) { c.textContent = n > 99 ? '99+' : String(n); c.hidden = n === 0; }
  }
}
els.btnFavorites?.addEventListener('click', () => {
  // the gallery is right under the panel this button sits in — no scrolling needed
  setActiveTag(state.activeTag === '__favs' ? 'all' : '__favs');
});

// Another open tab of the app changed the list — pick it up.
window.addEventListener('storage', (e) => {
  if (e.key !== LIKED_KEY) return;
  likedCache = null;
  syncFavoritesButton();
  for (const b of document.querySelectorAll('.like-btn[data-id]')) {
    paintLike(b, isLiked(b.dataset.id));
  }
  if (state.activeTag === '__favs') render();
});
/* ============ end wos119 favorites ============ */

/* ============ 04  State + boot ============ */
const state = {
  bundled: [],           // copy of ART (seed/backup only — never overrides runtime)
  library: [],           // authoritative full list (from Netlify Blobs)
  deletedIds: new Set(), // tombstones — stop bundle adds from resurrecting deletes
  flags: {},             // { pieceId: noteText }
  merged: [],            // computed display list
  activeTag: 'all',
  query: '',
  editor: false,
  password: null,
  booted: false,
  // wos94 — user submissions (direct publish)
  myLiveIds: [],          // live ids owned by this device (server-matched)
};

async function boot() {
  state.bundled = (window.ART || []).slice();

  // --- Restore session state before first render so the tag strip / search
  //     box reflect where the user left off.
  const sess = loadSession();
  if (sess.query) {
    state.query = sess.query;
    els.search.value = sess.query;
  }
  if (sess.activeTag && (TAGS.includes(sess.activeTag) || sess.activeTag === '__flagged'
      || sess.activeTag === '__favs')) {
    state.activeTag = sess.activeTag;
  }

  buildTagStrip();
  // wos110: warm, reassuring boot message (never "no art" while loading).
  renderEmpty('❄ Gathering the gallery — one snowflake at a time…');

  // --- Auto-unlock if the user previously chose "stay unlocked". We don't
  //     await this — boot can render the gallery while auth happens.
  const remembered = (() => {
    try { return localStorage.getItem(REMEMBER_KEY); } catch { return null; }
  })();
  if (remembered) {
    API.authenticate(remembered).then((r) => {
      if (r.ok) {
        state.editor = true;
        state.password = remembered;
        document.body.classList.add('editor');
        els.btnExport.disabled = false;
        adoptEditorSessionAfterUnlock();   // wos111
        render();
        showToast('Editor mode restored');
        loadBugInbox();   // wos96: badge the inbox count for the session
      } else if (!r.limited) {
        // password no longer valid — drop it silently (wos135: but not while the server is
        // only turning tries away for a while — the remembered one may be right)
        try { localStorage.removeItem(REMEMBER_KEY); } catch {}
      }
    }).catch(() => { /* offline / 404 — try again next load */ });
  }

  const [artData, flags] = await Promise.all([API.getArt(), API.getFlags()]);
  state.flags = flags || {};
  resolveLibrary(artData);
  // wos108: admin-managed theme tabs ride along on get-art. wos120: an empty
  // or missing list is a real answer ("only All") — but an offline / 404
  // response says nothing about tabs, so the remembered list stays.
  if (artData && (Array.isArray(artData.library) || Array.isArray(artData.art))) {
    adoptServerThemes(Array.isArray(artData.themeTags) ? artData.themeTags : []);
  }
  state.booted = true;
  recomputeMerged();
  render();
  libraryArrived();   // wos135: chat art cards drawn before the library loaded look again

  // Count this visit (anonymous, deduped per tab-session) for the admin panel.
  trackVisit();

  // wos94: load this device's own published pieces (no-op without a token).
  refreshMyArt();

  // wos97: load the most-copied ids for the 🔥 Popular rail (non-blocking).
  API.getPopular().then((ids) => { popularIds = ids; renderDiscovery(); });

  // --- Restore scroll position + reopen the lightbox the user was viewing.
  if (typeof sess.scrollY === 'number' && sess.scrollY > 0) {
    // Two RAFs: one for layout, one for the grid's per-card fitPreview pass.
    requestAnimationFrame(() => requestAnimationFrame(() => {
      window.scrollTo(0, sess.scrollY);
    }));
  }
  if (sess.lightboxId) {
    const piece = state.merged.find((p) => p.id === sess.lightboxId);
    if (piece) openLightbox(piece);
  }
}

function bundleSeed() {
  return state.bundled.map((p) => ({ ...p }));
}

// One-time merge when migrating legacy data (user pieces + deletedIds layered
// over the bundle) into the flat library.
function migrateMerge(bundled, userPieces, deletedSet) {
  const out = [];
  const userById = new Map((userPieces || []).map((p) => [p.id, p]));
  for (const p of bundled) {
    if (deletedSet.has(p.id)) continue;
    const overlay = userById.get(p.id);
    if (overlay) { out.push({ ...p, ...overlay }); userById.delete(p.id); }
    else out.push({ ...p });
  }
  for (const p of userById.values()) {
    if (deletedSet.has(p.id)) continue;
    out.push({ ...p });
  }
  return out;
}

// Decide the authoritative library, in priority order: the server's flat
// `library`, an OLD server payload to migrate, the local cache, then the bundle.
// The bundle can only ADD genuinely-new ids — it never overrides or resurrects.
function resolveLibrary(data) {
  let library = null;
  let deletedIds = [];
  let needsPersist = false;

  if (data && Array.isArray(data.library)) {
    library = data.library.map((p) => ({ ...p }));
    deletedIds = data.deletedIds || [];
  } else if (data && !data.offline && (Array.isArray(data.art) || Array.isArray(data.deletedIds))) {
    deletedIds = data.deletedIds || [];
    library = migrateMerge(state.bundled, data.art || [], new Set(deletedIds));
    needsPersist = true; // fold legacy server format into the new library
  } else {
    // offline / empty / 404 → cache, then bundle seed. Never the bare bundle
    // if we have a cached real library.
    const cache = readCache();
    if (cache && Array.isArray(cache.library)) {
      library = cache.library.map((p) => ({ ...p }));
      deletedIds = cache.deletedIds || [];
    } else if (cache && cache.legacy) {
      deletedIds = cache.deletedIds || [];
      library = migrateMerge(state.bundled, cache.art || [], new Set(deletedIds));
    } else {
      library = bundleSeed();
    }
  }

  // Tombstones are STICKY: union the server's list with any we already hold in
  // memory. Netlify Blobs list() is eventually consistent, so the refresh() we
  // fire right after a delete usually reads a stale list that doesn't yet show
  // the tombstone (or still shows the piece). Without this union the bundle-seed
  // fold-in below would resurrect the just-deleted piece — the "disappears then
  // reappears" bug. A full page reload starts from an empty set and re-reads the
  // (by then consistent) server state, so this never permanently hides anything.
  const tomb = new Set(deletedIds);
  if (state.deletedIds) for (const id of state.deletedIds) tomb.add(id);
  // Also fold in tombstones recorded in the LOCAL CACHE. A delete that didn't
  // reach the server (offline, a transient failure, or Blobs list() lag) writes
  // its tombstone to the cache but not the server. On the NEXT page reload the
  // server returns a fresh `library` that lacks the tombstone, and (before this)
  // the cache tombstones were only read in the offline branch — so the deleted
  // piece came back ("I deleted it but it reappeared"). Unioning them here keeps
  // the delete sticky across reloads; needsPersist re-sends it so the tombstone
  // eventually reaches the server and the piece is deleted everywhere.
  const cached = readCache();
  if (cached && Array.isArray(cached.deletedIds)) {
    for (const id of cached.deletedIds) {
      if (!tomb.has(id)) { tomb.add(id); needsPersist = true; }
    }
  }
  state.deletedIds = tomb;

  // The piece-list may also lag our delete — drop anything tombstoned so a stale
  // server read can't leave the deleted piece sitting in the library.
  library = library.filter((p) => !tomb.has(p.id));

  // Fold in genuinely-new bundled pieces (curated art added in a later deploy)
  // without resurrecting anything the editor deleted.
  const known = new Set(library.map((p) => p.id));
  for (const p of state.bundled) {
    if (!known.has(p.id) && !tomb.has(p.id)) {
      library.push({ ...p });
      needsPersist = true;
    }
  }

  // wos94: re-add pieces THIS session just published (direct-publish flow) —
  // Blobs list() lags writes by ~10-30s, so a refresh() in that window would
  // otherwise blink a just-published piece out of the gallery until the
  // server's list catches up. recentSubs entries expire after 90s.
  pruneRecent();
  for (const [id, v] of recentSubs) {
    if (!tomb.has(id) && !library.some((p) => p.id === id)) library.push({ ...v.rec });
  }
  // wos120: …and keep this editor's own just-saved edits over a late server copy.
  for (const [id, v] of recentEdits) {
    if (tomb.has(id)) continue;
    const i = library.findIndex((p) => p.id === id);
    if (i >= 0) library[i] = { ...v.rec };
    else library.push({ ...v.rec });
  }

  state.library = library;
  writeCache(state.library, [...state.deletedIds]);

  // Persist migrations / new-bundle fold-ins, but only with write access.
  if (needsPersist && state.editor && state.password) {
    API.savePieces(state.library, [...state.deletedIds], state.password);
  }
}

/* wos98: the gallery shuffles on every page load so returning visitors see a
 * fresh mix instead of the same first screen. Seeded hash sort, NOT a live
 * random sort: the seed is fixed per page load, so the order is stable WITHIN
 * a visit — background refresh() and re-renders never make cards jump — and
 * different on the next reload. state.library keeps its canonical order
 * (cache/export/save paths untouched); only the display list is shuffled.
 * The 🆕/🔥 rails sort their own copies, so they're unaffected. */
const SHUFFLE_SEED = Math.floor(Math.random() * 0xffffffff);
function shuffleRank(id) {
  let h = (0x811c9dc5 ^ SHUFFLE_SEED) >>> 0;          // FNV-1a over seed+id
  const s = String(id);
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

function recomputeMerged() {
  // The library is authoritative; the tombstone filter is belt-and-suspenders.
  state.merged = state.library
    .filter((p) => !state.deletedIds.has(p.id))
    .sort((a, b) => shuffleRank(a.id) - shuffleRank(b.id)
      || String(a.id).localeCompare(String(b.id)));
}

function cacheNow() {
  writeCache(state.library, [...state.deletedIds]);
}

/* wos135: the library arrived (or was refreshed). Chat art cards are covered until the gallery
 * knows their piece is All ages, so a chat opened before the library loaded (a join or events
 * link) redraws its cards now. */
function libraryArrived() {
  window.dispatchEvent(new CustomEvent('frostline:library'));
}

// Pull the authoritative library from the shared store so this device converges
// with edits made elsewhere. Safe to call any time after boot.
let _refreshing = false;
async function refresh() {
  if (!state.booted || _refreshing) return;
  _refreshing = true;
  try {
    const data = await API.getArt();
    if (data && (Array.isArray(data.library) || Array.isArray(data.art))) {
      resolveLibrary(data);
      adoptServerThemes(Array.isArray(data.themeTags) ? data.themeTags : []); // wos108 / wos120
      recomputeMerged();
      render();
      libraryArrived();
    }
  } finally {
    _refreshing = false;
  }
}

/* ============ wos135: 18+ only where it's needed ============
 * Nothing is gated on load any more. Each piece carries its own marker, `adult`:
 *   false   → All ages (only a curator — the unlocked editor — sets this; server-checked)
 *   true    → 18+ (the curator, or a submitter for their own art)
 *   missing → not sorted yet, which COUNTS AS 18+ (every piece from before wos135 and
 *             every new submission, until the curator decides — submissions are not reviewed)
 * A device that has not confirmed its age sees only All-ages art: every gallery view,
 * search, favorites and the New/Popular rails leave 18+ pieces out (one quiet row says so),
 * the picture view covers them, Copy asks first, and the chat covers 18+ art cards
 * (chat/chat-message.js, through FrostlineHost below). Confirming is the SAME self-declared
 * birth-year check as before (#content-gate in index.html; the boundary year is refused),
 * remembered per device under the same key, 'frostline:age18' — anyone who confirmed under
 * wos93 is not asked again. This is NOT server-side age verification: 18+ pieces are still in
 * the public get-art data (and art.js); hiding them is the app's job (README › 18+ art). */
const AGE_KEY = 'frostline:age18';
// Confirmed in THIS page only because the browser would not store it (storage blocked or full).
// It is set ONLY when writing the key failed: whenever storage works, the key is the one truth,
// so "Hide 18+ art" in another tab (or clearing site data) re-covers this page too.
let ageOkHere = false;
function adultOk() {
  try { if (localStorage.getItem(AGE_KEY)) return true; } catch { /* storage blocked */ }
  return ageOkHere;
}
const isAllAges = (p) => !!p && p.adult === false;
/** May this device see this piece? All-ages art always; 18+ (and not-yet-sorted) art once confirmed. */
const canSee = (p) => isAllAges(p) || adultOk();
/** …in the gallery itself: also the device owner's OWN pieces (My art, their cards, the picture
 *  view) — they made it and its text is already on this device, so nothing leaks. Chat and the
 *  analytics use the stricter canSee. */
const showable = (p) => canSee(p) || (!!p && isMine(p.id));
const isSorted = (p) => !!p && typeof p.adult === 'boolean';

/* wos135: the chat's art cards. A card counts as All ages only when it IS an All-ages piece as the
 * gallery has it NOW: its id is marked All ages AND its text — normalised the way the app saves art
 * (NFC, spaces → NBSP, no trailing blank rows) — and its title match that piece's current art and
 * title. The chat server stores whatever text and title a member sent alongside an id, and a message
 * keeps the text it was sent with — so a card with an All-ages id but other text (forged, or an
 * old copy from before the piece changed) stays covered. The art drawer sends the piece as it is,
 * so ordinary cards uncover. */
const normArtText = (s) => trimTrailingBlankRows(spacesToNbsp(String(s ?? '').normalize('NFC')));
// the chat stores titles trimmed and cut to 80 characters (send_message: left(btrim(title), 80))
const normArtTitle = (s) => [...String(s ?? '').normalize('NFC').trim()].slice(0, 80).join('').trim();
function isAllAgesArt(id, text, title) {
  if (!id || typeof text !== 'string') return false;
  const p = (state.merged || []).find((x) => x && x.id === id);
  if (!isAllAges(p) || typeof p.art !== 'string') return false;
  return normArtText(text) === normArtText(p.art) && normArtTitle(title) === normArtTitle(p.title);
}

function setAdultOk(on) {
  ageOkHere = false;
  try {
    if (on) localStorage.setItem(AGE_KEY, '1');
    else localStorage.removeItem(AGE_KEY);
  } catch {
    if (on) ageOkHere = true;   // storage blocked — this page remembers it until it is closed
  }
  onAgeChange();
}
/* Everything that depends on the answer follows it at once: the gallery, the menu row, an
 * open picture (covered ↔ shown) and — through the 'frostline:age' event — the chat. */
function onAgeChange() {
  if (state.booted) render();
  syncAgeMenu();
  if (els.lightbox.classList.contains('open')) {
    const p = state.merged.find((x) => x && x.id === els.lightbox.dataset.openId);
    if (p) openLightbox(p);
  }
  if (!adultOk() && sortIsOpen()) closeSortArt();
  if (analyticsStats && document.getElementById('analytics-content')?.childElementCount) renderAnalytics(analyticsStats);
  window.dispatchEvent(new CustomEvent('frostline:age', { detail: { ok: adultOk() } }));
}
// Another open tab of the app confirmed (or hid) 18+ art, or site data was cleared — follow it.
window.addEventListener('storage', (e) => {
  if (e.key !== AGE_KEY && e.key !== null) return;
  let stored = false;
  try { stored = !!localStorage.getItem(AGE_KEY); } catch { /* blocked */ }
  if (!stored) ageOkHere = false;   // the confirmation is gone: this page forgets it too
  onAgeChange();
});

/* ---- the check itself (#content-gate) ---- */
const ageGate = {
  el: document.getElementById('content-gate'),
  year: document.getElementById('cg-year'),
  err: document.getElementById('cg-error'),
  enter: document.getElementById('cg-enter'),
  leave: document.getElementById('cg-leave'),
};
let agePending = null;    // { promise, resolve } while the check is open
let ageBack = null;       // the thing that opened the check (focus goes back to it if it is still there)
let ageBackHost = null;   // the open window it was in (chat, the picture view, a dialog) — the fallback
let ageInerted = [];      // what the open check put out of reach
let ageTimer = null;

/* Focus helpers (wos135): can this element take focus right now, and focus it without scrolling. */
function focusable(el) {
  // (aria-hidden: a closing menu is still sliding away for a moment, but it is already gone)
  return !!el && el.isConnected && el !== document.body && !el.disabled
    && !el.closest('[hidden], [inert], [aria-hidden="true"]') && el.getClientRects().length > 0;
}
function focusQuietly(el) {
  if (!el) return false;
  try { el.focus({ preventScroll: true }); } catch { return false; }
  return document.activeElement === el;
}
const FOCUSABLE = 'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
/** After the check closes: back to what opened it if it is still there; else (a cover the art has
 *  replaced, the "18+ art is hidden" row that went away) into the window it was in, else the
 *  gallery — never left on <body>. */
function ageReturnFocus(back, host) {
  if (focusable(back) && focusQuietly(back)) return;
  if (host && host.isConnected && host.classList.contains('open') && !host.closest('[hidden], [inert]')) {
    const first = [...host.querySelectorAll(FOCUSABLE)].find(focusable);
    if (first && focusQuietly(first)) return;
  }
  const grid = els.grid;
  if (!grid) return;
  if (!grid.hasAttribute('tabindex')) grid.setAttribute('tabindex', '-1');   // a place to land, not a tab stop
  focusQuietly(grid);
}

function setAgeBusy(busy) {
  if (ageGate.year) ageGate.year.disabled = busy;
  if (ageGate.enter) ageGate.enter.disabled = busy;
}
/** Open the birth-year check. Resolves true once this device has confirmed 18+, false when
 *  the person closes it (or is under 18). Already confirmed → true at once. */
function askAge() {
  if (adultOk()) return Promise.resolve(true);
  if (agePending) return agePending.promise;
  const g = ageGate;
  if (!g.el || !g.year) return Promise.resolve(false);
  let resolve;
  const promise = new Promise((r) => { resolve = r; });
  agePending = { promise, resolve };
  ageBack = document.activeElement;
  ageBackHost = ageBack && ageBack.closest ? ageBack.closest('#chat-overlay, #lightbox, .modal-overlay') : null;
  g.year.value = '';
  g.year.max = String(new Date().getFullYear());
  g.err.textContent = '';
  g.err.hidden = true;
  setAgeBusy(false);
  g.el.hidden = false;
  document.documentElement.classList.add('gate-open');   // locks page scroll
  // A real modal: the gallery, an open chat or tool are out of reach until it closes.
  ageInerted = [];
  for (const el of document.body.children) {
    if (el === g.el || el.id === 'session-toast' || el.tagName === 'SCRIPT' || el.inert) continue;
    el.inert = true;
    ageInerted.push(el);
  }
  requestAnimationFrame(() => { try { g.year.focus({ preventScroll: true }); } catch { /* gone */ } });
  return promise;
}
function closeAge(ok) {
  if (!agePending) return;
  clearTimeout(ageTimer);
  const { resolve } = agePending;
  agePending = null;
  ageGate.el.hidden = true;
  document.documentElement.classList.remove('gate-open');
  for (const el of ageInerted) el.inert = false;
  ageInerted = [];
  if (ok) setAdultOk(true);
  ageReturnFocus(ageBack, ageBackHost);
  ageBack = null;
  ageBackHost = null;
  resolve(!!ok);
}
function ageRefuse(msg) {
  ageGate.err.textContent = msg;
  ageGate.err.hidden = false;
}
function ageSubmit() {
  if (!agePending) return;
  const raw = (ageGate.year.value || '').trim();
  const year = parseInt(raw, 10);
  const nowYear = new Date().getFullYear();
  if (!raw || isNaN(year) || year < 1900 || year > nowYear) {
    ageRefuse('Please enter your 4-digit birth year to continue.');
    return;
  }
  // Age from the year alone: someone born in (nowYear - 18) may still be 17 if their
  // birthday hasn't happened yet — so the BOUNDARY YEAR IS REFUSED (wos93's rule, unchanged).
  // Only birth years strictly more than 18 back are accepted.
  if (nowYear - year <= 18) {
    ageRefuse('You must be 18 or older to see 18+ art.');
    setAgeBusy(true);
    // focus stays inside the check (the year box and the "Show" button are disabled now)
    focusQuietly(ageGate.leave);
    // shown, then the check closes — 18+ art stays hidden (nobody is sent away from the site)
    ageTimer = setTimeout(() => closeAge(false), 1600);
    return;
  }
  closeAge(true);
}
ageGate.enter?.addEventListener('click', ageSubmit);
ageGate.leave?.addEventListener('click', () => closeAge(false));
ageGate.year?.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') { e.preventDefault(); ageSubmit(); }
});
// Esc closes the check (before chat's or the gallery's own Esc handling); Tab stays inside it.
window.addEventListener('keydown', (e) => {
  if (!agePending) return;
  if (e.key === 'Escape') {
    e.stopImmediatePropagation();
    e.preventDefault();
    closeAge(false);
    return;
  }
  if (e.key !== 'Tab') return;
  const items = [ageGate.year, ageGate.leave, ageGate.enter].filter((x) => x && !x.disabled);
  if (!items.length) return;
  const i = items.indexOf(document.activeElement);
  const next = e.shiftKey ? (i <= 0 ? items.length - 1 : i - 1) : (i < 0 || i === items.length - 1 ? 0 : i + 1);
  e.preventDefault();
  items[next].focus();
}, true);

/* ---- the quiet row above the gallery, the picture cover, and ☰ › Show / Hide 18+ art ---- */
/** How many pieces the gallery leaves out on this device right now (0 once confirmed). */
function hiddenAdultCount() {
  if (adultOk()) return 0;
  let n = 0;
  for (const p of state.merged) if (p && (!p.draft || state.editor) && !showable(p)) n++;
  return n;
}
function syncAgeRow() {
  const row = document.getElementById('age-row');
  if (row) row.hidden = !state.booted || hiddenAdultCount() === 0;
}
function syncAgeMenu() {
  const label = document.querySelector('#drawer-age-btn .drawer-row-label');
  if (label) label.textContent = adultOk() ? 'Hide 18+ art on this device' : 'Show 18+ art';
}
document.getElementById('age-row-btn')?.addEventListener('click', () => askAge());
document.getElementById('lb-cover-btn')?.addEventListener('click', () => askAge());
document.getElementById('drawer-age-btn')?.addEventListener('click', () => {
  closeDrawer();
  if (adultOk()) {
    setAdultOk(false);
    showToast('18+ art is hidden on this device');
  } else {
    askAge();
  }
});
syncAgeMenu();
/* ============ end wos135 (the check) ============ */

/* ============ 05  Rendering ============ */
function buildTagStrip() {
  els.tagStrip.innerHTML = '';
  for (const tag of TAGS) {
    const b = document.createElement('button');
    b.className = 'tag';
    b.textContent = tag;
    b.dataset.tag = tag;
    if (tag === state.activeTag) b.classList.add('active');
    b.addEventListener('click', () => setActiveTag(tag === state.activeTag ? 'all' : tag));
    els.tagStrip.appendChild(b);
  }
  buildThemeTabs();
  syncFlaggedTab();
  syncActiveThemeChip();
}

/* wos40: themes render as a horizontal tab strip above the search bar.
   Replaces the previous drawer Themes section entirely. */
function buildThemeTabs() {
  if (!els.themeTabs) return;
  els.themeTabs.innerHTML = '';
  for (const tag of TAGS) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'theme-tab';
    b.textContent = tag;
    b.dataset.tag = tag;
    b.setAttribute('role', 'tab');
    if (tag === state.activeTag) {
      b.classList.add('active');
      b.setAttribute('aria-selected', 'true');
    }
    b.addEventListener('click', () => {
      const next = tag === state.activeTag ? 'all' : tag;
      setActiveTag(next);
    });
    els.themeTabs.appendChild(b);
  }
  // wos108: admin-only "manage themes" tab — visibility gated by body.editor
  // CSS, so the button costs nothing for public visitors.
  const manage = document.createElement('button');
  manage.type = 'button';
  manage.className = 'theme-tab manage-tab';
  manage.textContent = '✎ edit';
  manage.title = 'Add, rename, or remove theme tabs';
  manage.addEventListener('click', openTagsManager);
  els.themeTabs.appendChild(manage);
  attachThemeTabsScroll();
}

/* ============ wos108: admin theme-tag manager ============
 * Add / rename / delete the theme tabs. Renames bulk-rewrite the tag on every
 * library piece (one admin save), so filtering keeps working; deleting a tab
 * never touches art — pieces simply keep a tag with no tab. */
const TAG_INPUT_RE = /^[a-z0-9][a-z0-9 &_-]{0,23}$/; // LOCKSTEP: save-tags.js

// How many PUBLISHED pieces a tab holds right now (what a visitor would see).
function tabCount(tag) {
  let n = 0;
  for (const p of state.library) if (p && !p.draft && pieceInTab(p, tag)) n++;
  return n;
}

function tagmRow(tag, isNew) {
  const row = document.createElement('div');
  row.className = 'tagm-row';
  const input = document.createElement('input');
  input.className = 'auth-input';
  input.type = 'text';
  input.maxLength = 24;
  input.value = tag;
  input.dataset.orig = isNew ? '' : tag;
  input.setAttribute('aria-label', 'Tab name');
  const count = document.createElement('span');
  count.className = 'tagm-count';
  const n = tabCount(tag);
  count.textContent = String(n);
  count.title = n === 1 ? '1 piece is in this tab' : `${n} pieces are in this tab`;
  const del = document.createElement('button');
  del.type = 'button';
  del.className = 'tagm-del';
  del.textContent = '×';
  del.title = 'Remove this tab (the art keeps its labels)';
  del.addEventListener('click', () => { row.remove(); syncTagmEmpty(); });
  row.appendChild(input);
  row.appendChild(count);
  row.appendChild(del);
  return row;
}

// wos120: with no tabs at all the list is empty — say so instead of showing a hole.
function syncTagmEmpty() {
  const list = document.getElementById('tagm-list');
  const note = document.getElementById('tagm-empty');
  if (list && note) note.hidden = list.querySelector('.tagm-row') !== null;
}

function openTagsManager() {
  if (!state.editor) return;
  const list = document.getElementById('tagm-list');
  if (!list) return;
  list.innerHTML = '';
  for (const t of TAGS) { if (t !== 'all') list.appendChild(tagmRow(t, false)); }
  syncTagmEmpty();
  const err = document.getElementById('tags-error');
  if (err) err.textContent = '';
  const inp = document.getElementById('tagm-new');
  if (inp) inp.value = '';
  document.getElementById('tags-modal').classList.add('open');
}
function closeTagsManager() {
  document.getElementById('tags-modal')?.classList.remove('open');
}

// Adds whatever is typed in the "new tab" box as a row. Returns false only when
// the typed name is not usable (the reason is shown); an empty box is fine.
function tagmAdd() {
  const inp = document.getElementById('tagm-new');
  const err = document.getElementById('tags-error');
  const v = normTag(inp.value);
  if (!v) return true;
  if (v === 'all') { err.textContent = '“all” is built in.'; return false; }
  if (!TAG_INPUT_RE.test(v)) { err.textContent = 'Lowercase letters/numbers, spaces, & _ - (max 24).'; return false; }
  const existing = [...document.querySelectorAll('#tagm-list .tagm-row input')]
    .map((i) => normTag(i.value));
  if (existing.includes(v)) { err.textContent = `“${v}” is already a tab.`; return false; }
  document.getElementById('tagm-list').appendChild(tagmRow(v, true));
  syncTagmEmpty();
  err.textContent = '';
  inp.value = '';
  inp.focus();
  return true;
}

async function saveTagsManager() {
  const err = document.getElementById('tags-error');
  // A name typed in the "new tab" box but never added with "+ Add" still counts —
  // dropping it silently looked like "the tab didn't save".
  if (!tagmAdd()) return;
  const rows = [...document.querySelectorAll('#tagm-list .tagm-row input')];
  const tags = [];
  const renames = {};
  for (const input of rows) {
    const v = normTag(input.value);
    if (!v) continue; // emptied row = delete
    if (v === 'all') { err.textContent = '“all” is built in.'; return; }
    if (!TAG_INPUT_RE.test(v)) { err.textContent = `Invalid tab name “${v}” — lowercase letters/numbers, spaces, & _ - (max 24).`; return; }
    if (tags.includes(v)) { err.textContent = `Duplicate tab “${v}”.`; return; }
    tags.push(v);
    const orig = input.dataset.orig;
    if (orig && orig !== v) renames[orig] = v;
  }
  // wos120: zero tabs is allowed — the gallery then shows only "All".

  const saveBtn = document.getElementById('tags-save');
  saveBtn.disabled = true;
  saveBtn.textContent = 'Saving…';
  const done = () => { saveBtn.disabled = false; saveBtn.textContent = 'Save tabs'; };

  // 1. The art FIRST. A renamed tab keeps its art (the pieces get the new name); a REMOVED
  //    tab lets its art go (the pieces leave it — so making a tab with that name again
  //    starts empty: nothing is ever pre-selected). Only the pieces involved are sent
  //    (never the whole library — that would overwrite what other devices saved
  //    meanwhile), the answer is checked, and if it fails nothing else changes.
  const kept = new Set();
  for (const input of rows) if (input.dataset.orig && normTag(input.value)) kept.add(input.dataset.orig);
  const removed = new Set(TAGS.slice(1).filter((t) => !kept.has(t)));
  const moved = [];
  for (const p of (Object.keys(renames).length || removed.size ? state.library : [])) {
    if (!p || !Array.isArray(p.tabs) || !p.tabs.length) continue;
    let hit = false;
    const next = [];
    for (const t of p.tabs) {
      const n = normTag(t);
      if (removed.has(n)) { hit = true; continue; }
      const to = renames[n];
      if (to) { hit = true; next.push(to); } else next.push(t);
    }
    if (hit) moved.push({ ...p, tabs: [...new Set(next)] });
  }
  if (moved.length) {
    const r = await API.savePieces(moved, [], state.password);
    if (!r || !r.ok || r.local) {
      done();
      err.textContent = `Could not update the art for this change (${(r && r.error) || 'the server could not be reached'}) — nothing was changed.`;
      return;
    }
    const byId = new Map(moved.map((m) => [m.id, m]));
    state.library = state.library.map((p) => (p && byId.has(p.id) ? byId.get(p.id) : p));
    for (const m of moved) {
      rememberEdit(m, { persist: false });   // survive a late get-art read (even across a reload)…
      syncDraftTabs(m.id, m.tabs);           // …and an old autosaved editor draft
    }
    persistRecentEdits();                    // once for the whole batch
  }

  // 2. The tab list itself.
  const r = await API.saveTags(tags, state.password);
  if (!r || !r.ok) {
    done();
    err.textContent = 'Save failed: ' + ((r && r.error) || 'unknown');
    if (moved.length) { cacheNow(); recomputeMerged(); render(); }   // the art already moved: show it as it is
    return;
  }
  if (renames[state.activeTag]) state.activeTag = renames[state.activeTag];

  // Remember what THIS device saved: a get-art read that trails the write by a
  // few seconds must not put the old list back (see adoptServerThemes).
  pendingThemes = { tags: tags.slice(), at: Date.now() };
  applyThemeTags(tags);   // also drops the active tab if it was deleted → All
  storeThemes();
  done();
  closeTagsManager();
  cacheNow();
  recomputeMerged();
  render();
  showToast(tags.length ? 'Tabs saved' : 'Tabs cleared — only “All” is left');
}

(() => {
  const overlay = document.getElementById('tags-modal');
  if (!overlay) return;
  document.getElementById('tags-close')?.addEventListener('click', closeTagsManager);
  overlay.addEventListener('click', (e) => { if (e.target === overlay) closeTagsManager(); });
  document.getElementById('tagm-add-btn')?.addEventListener('click', tagmAdd);
  document.getElementById('tagm-new')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); tagmAdd(); }
  });
  document.getElementById('tags-save')?.addEventListener('click', saveTagsManager);
})();

/* ============ wos120: put art in tabs ============
 * A tab shows every published piece whose tags include the tab's name. There
 * are two ways to set that, and both write the SAME piece.tags:
 *   • the tab chips in the save sheet (while editing / adding a piece)
 *   • the 🏷 button on every card (editor only) — a quick picker that saves
 *     instantly, so a whole library can be sorted without opening the editor.
 * Drafts never show in tabs (they live in the Drafts view until published), so
 * both places say so and offer a way to publish. */
let catId = null;        // piece open in the card picker
let catDirty = false;    // did anything change since it opened?

// Apply `mutate` to the library copy of piece `id`, show it at once, and save.
// Saves for one piece go one at a time: `base` is the last copy the server is KNOWN
// to have, taps made while a save is in flight are folded into the next save (so
// quick taps can't land out of order), and if the server refuses, `base` goes back
// — never a half-way copy — so the screen never claims what the server doesn't have.
const editBursts = new Map();   // id -> { base, baseOverlay, saving, again }
function editPieceNow(id, mutate) {
  const idx = state.library.findIndex((x) => x && x.id === id);
  if (idx < 0) return;
  const before = state.library[idx];
  const piece = mutate({ ...before });
  const lib = state.library.slice();
  lib[idx] = piece;
  state.library = lib;
  let burst = editBursts.get(id);
  if (!burst) {
    // What the server is known to have, and the "just saved" note for it — both are put
    // back if a later save in this burst is refused.
    const prev = recentEdits.get(id);
    burst = { base: before, baseOverlay: prev && prev.ok ? prev : null, saving: false, again: false };
    editBursts.set(id, burst);
  }
  rememberEdit(piece, { confirmed: false, persist: false });   // shown at once; written down once the server confirms
  syncDraftTabs(id, piece.tabs);
  recomputeMerged();
  cacheNow();
  catDirty = true;
  if (burst.saving) { burst.again = true; return; }
  flushEdits(id, burst);
}
async function flushEdits(id, burst) {
  burst.saving = true;
  let failed = null;
  try {
    do {
      burst.again = false;
      const entry = recentEdits.get(id);
      const cur = entry ? entry.rec : state.library.find((x) => x && x.id === id);
      if (!cur) break;                                    // deleted meanwhile — nothing to save
      const r = await API.savePiece(cur, state.password, { timeoutMs: 20000 });
      // A tab tap is cheap to redo, so a server that cannot be reached counts as refused:
      // "saved on this device only" would vanish again once the window passes.
      if (!r.ok || r.local) { failed = r.local ? 'the server could not be reached' : (r.error || 'try again'); break; }
      burst.base = cur;
      burst.baseOverlay = { rec: cur, ts: Date.now(), ok: true };
      if (entry && recentEdits.get(id) === entry) { entry.ok = true; entry.ts = Date.now(); persistRecentEdits(); }   // the server has this copy
    } while (burst.again);
  } catch { failed = 'try again'; }
  editBursts.delete(id);
  if (failed) revertEdit(id, burst, failed);
}
function revertEdit(id, burst, why) {
  const i = state.library.findIndex((x) => x && x.id === id);
  if (i >= 0) {
    const back = state.library.slice();
    back[i] = burst.base;
    state.library = back;
    // earlier saves of this burst that the server DID accept stay protected from a lagging read
    if (burst.baseOverlay) { recentEdits.set(id, burst.baseOverlay); persistRecentEdits(); }
    else forgetEdit(id);
    syncDraftTabs(id, burst.base.tabs);
    recomputeMerged();
    cacheNow();
    try { paintCatPicker(); if (sortIsOpen()) paintSort(); render(); } catch { /* the message below still tells the truth */ }
  }
  showToast('Couldn’t save that — ' + why);
}
// An autosaved editor draft remembers the tabs it was opened with. If the picker (or a
// tab rename / removal) changes the piece's tabs afterwards, that draft would put the
// OLD ones back the next time the piece is edited — keep it in step.
function syncDraftTabs(id, tabs) {
  try {
    const all = loadDrafts();
    const d = all['edit:' + id];
    if (!d) return;
    d.tabs = Array.isArray(tabs) ? tabs.slice() : [];
    try { localStorage.setItem(DRAFT_KEY, JSON.stringify(all)); }
    catch {
      // storage full: better to drop this one stale draft than to leave old tags behind
      delete all['edit:' + id];
      localStorage.setItem(DRAFT_KEY, JSON.stringify(all));
    }
  } catch { /* storage unavailable */ }
}

function paintCatPicker() {
  const box = document.getElementById('cat-chips');
  const p = state.library.find((x) => x && x.id === catId);
  if (!box || !p) return;
  const title = document.getElementById('cat-title');
  if (title) title.textContent = p.title || 'Untitled';
  const none = document.getElementById('cat-none');
  if (none) none.hidden = TAGS.length > 1;
  const draftNote = document.getElementById('cat-draft');
  if (draftNote) draftNote.hidden = !p.draft;
  box.innerHTML = '';
  for (const t of TAGS.slice(1)) {
    const on = pieceInTab(p, t);
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'cat-chip' + (on ? ' on' : '');
    b.dataset.tab = t;
    b.textContent = t;
    b.setAttribute('aria-pressed', String(on));
    b.addEventListener('click', () => {
      editPieceNow(catId, (q) => {
        const cur = Array.isArray(q.tabs) ? q.tabs : [];
        q.tabs = pieceInTab(q, t) ? cur.filter((x) => normTag(x) !== t) : [...cur, t];
        return q;
      });
      paintCatPicker();
    });
    box.appendChild(b);
  }
}

function openCatPicker(p) {
  if (!state.editor) return;
  catId = p.id;
  catDirty = false;
  paintCatPicker();
  document.getElementById('cat-modal')?.classList.add('open');
}
function closeCatPicker() {
  document.getElementById('cat-modal')?.classList.remove('open');
  const changed = catDirty;
  catId = null;
  catDirty = false;
  if (changed) render();   // a piece taken out of the open tab leaves it now
}

(() => {
  const overlay = document.getElementById('cat-modal');
  if (!overlay) return;
  document.getElementById('cat-close')?.addEventListener('click', closeCatPicker);
  document.getElementById('cat-done')?.addEventListener('click', closeCatPicker);
  overlay.addEventListener('click', (e) => { if (e.target === overlay) closeCatPicker(); });
  document.getElementById('cat-edit-tabs')?.addEventListener('click', () => {
    closeCatPicker();
    openTagsManager();
  });
  document.getElementById('cat-publish')?.addEventListener('click', () => {
    editPieceNow(catId, (q) => { q.draft = false; return q; });
    paintCatPicker();
    showToast('Published — it now shows in its tabs');
  });
})();

// ---- the tab chips in the save sheet ----
// wos121: they hold the piece's OWN tabs (sheetTabs, saved as piece.tabs) — separate
// from the "search words" box, so typing a word there never puts art in a tab.
function syncSheetCats() {
  const field = document.getElementById('edit-cats-field');
  const box = document.getElementById('edit-cats');
  if (!field || !box) return;
  const tabs = TAGS.slice(1);
  field.hidden = !state.editor || tabs.length === 0;
  if (field.hidden) return;
  box.innerHTML = '';
  for (const t of tabs) {
    const on = sheetTabs.includes(t);
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'cat-chip' + (on ? ' on' : '');
    b.dataset.tab = t;
    b.textContent = t;
    b.setAttribute('aria-pressed', String(on));
    b.addEventListener('click', () => {
      sheetTabs = sheetTabs.includes(t) ? sheetTabs.filter((x) => x !== t) : [...sheetTabs, t];
      syncSheetCats();
      debouncedAutosave();   // the draft remembers the choice too
    });
    box.appendChild(b);
  }
  const note = document.getElementById('edit-cats-draft');
  if (note) note.hidden = !(els.editDraftInput && els.editDraftInput.checked);
}

/* ============ wos135: curator tools — All ages / 18+ ============
 * Only the unlocked editor (the curator) gets these, and save-art refuses anyone without the
 * editor password, so a visitor's browser can never mark art All ages. Three places:
 *   • the "All ages / 18+" chip on every card (saves at once, like 🏷 tabs)
 *   • "Who can see it" in the save sheet
 *   • ☰ › Sort art for all ages: one piece at a time — All ages / 18+ / Skip — and "N left"
 * Nothing ships pre-marked: every piece starts not sorted (18+) until the curator decides.
 * Saves go through editPieceNow (one at a time per piece; a refused save puts the old copy back). */
function paintAgeChip(chip, p) {
  const all = isAllAges(p);
  const sorted = isSorted(p);
  chip.textContent = all ? 'All ages' : '18+';
  chip.classList.toggle('is-all', all);
  chip.classList.toggle('is-unsorted', !sorted);
  chip.setAttribute('aria-pressed', String(all));
  const msg = all ? 'All ages — tap to mark it 18+'
    : sorted ? '18+ — tap to mark it All ages'
      : 'Not sorted yet, so it shows as 18+ — tap to mark it All ages';
  chip.title = msg;
  chip.setAttribute('aria-label', msg);
}
function ageChip(p) {
  const chip = document.createElement('button');
  chip.type = 'button';
  chip.className = 'chip chip-age';
  chip.dataset.id = p.id;
  paintAgeChip(chip, p);
  chip.addEventListener('click', (e) => {
    e.stopPropagation();
    if (!state.editor) return;
    editPieceNow(p.id, (q) => { q.adult = isAllAges(q); return q; });   // All ages → 18+ (true); 18+ / not sorted → All ages (false)
    const cur = state.library.find((x) => x && x.id === p.id);
    if (cur) paintAgeChip(chip, cur);
    if (cur && !canSee(cur)) render();   // marked 18+ on a device that has not confirmed: it leaves the view
    else { syncAgeRow(); syncSortCount(); }
  });
  return chip;
}

/* ---- "Who can see it" in the save sheet ---- */
let sheetAge = null;   // the editor's choice: 'all' | 'adult' | null (not sorted — shows as 18+)
function sheetAgeOf(p) {
  return p && p.adult === false ? 'all' : p && p.adult === true ? 'adult' : null;
}
function syncSheetAge() {
  const editorBox = document.getElementById('edit-age-editor');
  const own = document.getElementById('edit-age-own');
  const note = document.getElementById('edit-age-note');
  if (!editorBox || !own || !note) return;
  const curator = state.editor && !submitMode;
  editorBox.hidden = !curator;
  own.hidden = curator;
  for (const b of editorBox.querySelectorAll('.age-opt')) {
    const on = b.dataset.age === sheetAge;
    b.classList.toggle('active', on);
    b.setAttribute('aria-pressed', String(on));
  }
  if (curator) {
    note.textContent = sheetAge === 'all' ? 'Everyone sees it.'
      : sheetAge === 'adult' ? 'Only people who confirmed they are 18+ see it.'
        : 'Not sorted yet — it shows as 18+ until you pick.';
  } else {
    note.textContent = ownerSheetNote(!!editingSubmission);
  }
}
/* wos135: what a submitter is told — plainly, without curator words. Every save of their own art
 * goes live at once and is not sorted (18+) until the site owner has looked at it, so people who
 * have not confirmed they're 18+ do not see it (the owner always sees their own). */
const OWNER_WAIT = "People who haven't confirmed they're 18+ won't see it until the site owner has looked at it.";
function ownerLiveNote(updated, markedAdult) {
  if (markedAdult) return `${updated ? 'Your art was updated' : 'Your art is live'}. You marked it 18+, so only people who have confirmed they're 18+ will see it.`;
  return `${updated ? 'Your art was updated' : 'Your art is live'}. ${OWNER_WAIT}`;
}
function ownerSheetNote(updating) {
  return `${updating ? 'Your changes go live at once' : 'Your art goes live at once'}. ${OWNER_WAIT}`;
}
for (const b of document.querySelectorAll('#edit-age-editor .age-opt')) {
  b.addEventListener('click', () => { sheetAge = b.dataset.age; syncSheetAge(); });
}

/* ---- ☰ › Sort art for all ages ----
 * One piece at a time. A tap decides and moves on; taps in the next ~400 ms are ignored (a
 * double tap must never decide the NEXT piece too). "↩ Undo last" puts the previous piece back
 * the way it was, through the same save (editPieceNow), and shows it again. A refused save puts
 * that piece back (revertEdit, with a toast) but never moves the screen off the piece on it.
 * Focus stays inside while it is open and goes back where it was when it closes. */
const SORT_TAP_GAP_MS = 400;
let sortSkipped = new Set();   // skipped in this round (still not sorted, so still 18+)
let sortCurId = null;          // the piece on screen
let sortHistory = [];          // [{ id, kind: 'decide' | 'skip', had }] — newest last, for ↩ Undo last
let sortQuietUntil = 0;        // taps before this time are ignored
let sortQuietTimer = null;
let sortBack = null;           // where focus goes back to
const sortModalEl = () => document.getElementById('sort-modal');
function sortIsOpen() { return !!sortModalEl()?.classList.contains('open'); }
/** Every piece not sorted yet, in gallery order — published art first, drafts last. */
function unsortedPieces() {
  const list = (state.merged || []).filter((p) => p && !isSorted(p));
  return [...list.filter((p) => !p.draft), ...list.filter((p) => p.draft)];
}
function syncSortCount() {
  const c = document.querySelector('#drawer-sort-btn .drawer-row-count');
  if (!c) return;
  const n = state.editor ? unsortedPieces().length : 0;
  c.textContent = n > 999 ? '999+' : String(n);
  c.hidden = n === 0;
}
/** True (and starts the quiet time) when a tap may act now; false during the quiet time. */
function sortTapOk() {
  const now = Date.now();
  if (now < sortQuietUntil) return false;
  sortQuietUntil = now + SORT_TAP_GAP_MS;
  const m = sortModalEl();
  m?.classList.add('is-busy');
  clearTimeout(sortQuietTimer);
  sortQuietTimer = setTimeout(() => m?.classList.remove('is-busy'), SORT_TAP_GAP_MS);
  return true;
}
function paintSort() {
  const all = unsortedPieces();
  const skipped = all.filter((p) => sortSkipped.has(p.id)).length;
  const left = all.length - skipped;
  // the piece on screen stays while it still needs a decision (a refused save of ANOTHER piece,
  // a refresh): only a decision, Skip or Undo moves the screen
  const here = sortCurId ? all.find((p) => p.id === sortCurId && !sortSkipped.has(p.id)) : null;
  const next = here || all.find((p) => !sortSkipped.has(p.id)) || null;
  sortCurId = next ? next.id : null;
  document.getElementById('sort-count').textContent = `${left} left` + (skipped ? ` · ${skipped} skipped` : '');
  document.getElementById('sort-piece').hidden = !next;
  document.getElementById('sort-done').hidden = !!next;
  const undo = document.getElementById('sort-undo');
  if (undo) undo.hidden = !sortHistory.length;
  syncSortCount();
  if (!next) {
    document.getElementById('sort-done-text').textContent = skipped
      ? `You skipped ${skipped === 1 ? '1 piece' : `${skipped} pieces`} — still 18+ until sorted.`
      : 'All sorted ✓ Every piece is marked All ages or 18+.';
    document.getElementById('sort-again').hidden = !skipped;
    return;
  }
  const name = document.getElementById('sort-name');
  name.textContent = next.title || 'Untitled';
  if (next.draft) {
    const pill = document.createElement('span');
    pill.className = 'draft-pill';
    pill.textContent = 'DRAFT';
    name.appendChild(pill);
  }
  const box = document.getElementById('sort-art');
  box.textContent = '';
  const frozen = artFrozenPreview(next, 'flat');
  box.appendChild(frozen);
  fitFrozen(frozen);
}
/** The first button that can take focus in the review screen (a decision, or "Go through…"). */
function sortFirstButton() {
  return [...document.querySelectorAll('#sort-modal .sort-btn, #sort-modal #sort-again, #sort-modal #sort-undo, #sort-modal #sort-close')].find(focusable) || null;
}
async function openSortArt() {
  if (!state.editor) return;
  sortBack = document.activeElement;
  // 18+ art stays behind the same check — the curator confirms their age like everyone else.
  if (!(await askAge())) return;
  if (!state.editor) return;
  sortSkipped = new Set();
  sortHistory = [];
  sortCurId = null;
  sortQuietUntil = 0;
  sortModalEl()?.classList.add('open');
  paintSort();
  requestAnimationFrame(() => focusQuietly(sortFirstButton()));
}
function closeSortArt() {
  if (!sortIsOpen()) return;
  sortModalEl().classList.remove('open', 'is-busy');
  sortCurId = null;
  sortHistory = [];
  render();   // the cards show their new All ages / 18+ chips
  const back = sortBack;
  sortBack = null;
  // back where it was; the menu row that opened it is gone with the menu, so then the ☰ button
  if (!(focusable(back) && focusQuietly(back))) focusQuietly(els.hamburger);
}
/** Keep the focus on the buttons the screen still shows (a decision hides nothing, but the last
 *  one swaps the buttons for "All sorted"). */
function sortKeepFocus() {
  if (!sortIsOpen()) return;
  const m = sortModalEl();
  if (!m.contains(document.activeElement) || !focusable(document.activeElement)) focusQuietly(sortFirstButton());
}
function sortDecide(adult) {
  if (!sortCurId || !state.editor || !sortTapOk()) return;
  const id = sortCurId;
  const was = state.library.find((x) => x && x.id === id);
  sortHistory.push({ id, kind: 'decide', had: was ? was.adult : undefined });
  editPieceNow(id, (q) => { q.adult = adult; return q; });
  sortCurId = null;
  paintSort();
  sortKeepFocus();
}
function sortSkip() {
  if (!sortCurId || !sortTapOk()) return;
  sortHistory.push({ id: sortCurId, kind: 'skip' });
  sortSkipped.add(sortCurId);
  sortCurId = null;
  paintSort();
  sortKeepFocus();
}
/** ↩ Undo last: the previous piece goes back to how it was (saved the same way) and is shown again. */
function sortUndo() {
  if (!sortHistory.length || !state.editor || !sortTapOk()) return;
  const last = sortHistory.pop();
  if (last.kind === 'skip') sortSkipped.delete(last.id);
  else {
    const cur = state.library.find((x) => x && x.id === last.id);
    if (cur && cur.adult !== last.had) {
      editPieceNow(last.id, (q) => {
        if (last.had === undefined) delete q.adult; else q.adult = last.had;
        return q;
      });
    }
  }
  sortSkipped.delete(last.id);
  sortCurId = last.id;
  paintSort();
  sortKeepFocus();
}
(() => {
  const m = sortModalEl();
  if (!m) return;
  document.getElementById('sort-close')?.addEventListener('click', closeSortArt);
  m.addEventListener('click', (e) => { if (e.target === m) closeSortArt(); });
  document.getElementById('sort-all')?.addEventListener('click', () => sortDecide(false));
  document.getElementById('sort-adult')?.addEventListener('click', () => sortDecide(true));
  document.getElementById('sort-skip')?.addEventListener('click', sortSkip);
  document.getElementById('sort-undo')?.addEventListener('click', sortUndo);
  document.getElementById('sort-again')?.addEventListener('click', () => {
    sortSkipped = new Set();
    sortCurId = null;
    paintSort();
    sortKeepFocus();
  });
  document.getElementById('drawer-sort-btn')?.addEventListener('click', () => { closeDrawer(); openSortArt(); });
  // Tab and Shift+Tab go round the screen's own buttons only (wherever focus happens to be)
  window.addEventListener('keydown', (e) => {
    if (e.key !== 'Tab' || !sortIsOpen() || agePending) return;
    const items = [...m.querySelectorAll(FOCUSABLE)].filter(focusable);
    if (!items.length) return;
    const i = items.indexOf(document.activeElement);
    const to = e.shiftKey ? (i <= 0 ? items.length - 1 : i - 1) : (i < 0 || i === items.length - 1 ? 0 : i + 1);
    e.preventDefault();
    focusQuietly(items[to]);
  }, true);
})();
/* ============ end wos135 curator tools ============ */

/* wos51: scroll a horizontal strip via click-drag, arrow buttons, mouse
   wheel, or touch swipe — no visible scrollbar (per user). Injects a wrapper
   around the strip and prepends/appends ice-arrow buttons that only show
   when there is overflow on that side.
   wos109: generalized from the theme tabs — the New/Popular rails use the
   SAME scroller (same .theme-tab-arrow ice buttons) instead of scrollbars. */
function attachArrowScroller(strip, wrapClass, label) {
  if (!strip) return;

  // Ensure wrapper exists. Wrap the strip lazily on first run.
  let wrap = strip.parentElement && strip.parentElement.classList.contains(wrapClass)
    ? strip.parentElement
    : null;
  if (!wrap) {
    wrap = document.createElement('div');
    wrap.className = wrapClass;
    strip.parentNode.insertBefore(wrap, strip);
    wrap.appendChild(strip);
  }

  // Ensure arrow buttons exist (idempotent).
  let leftBtn = wrap.querySelector('.theme-tab-arrow.left');
  let rightBtn = wrap.querySelector('.theme-tab-arrow.right');
  if (!leftBtn) {
    leftBtn = document.createElement('button');
    leftBtn.type = 'button';
    leftBtn.className = 'theme-tab-arrow left';
    leftBtn.setAttribute('aria-label', `Scroll ${label} left`);
    /* wos106: the glossy ice arrow is the button's CSS background — no glyph. */
    wrap.insertBefore(leftBtn, strip);
  }
  if (!rightBtn) {
    rightBtn = document.createElement('button');
    rightBtn.type = 'button';
    rightBtn.className = 'theme-tab-arrow right';
    rightBtn.setAttribute('aria-label', `Scroll ${label} right`);
    wrap.appendChild(rightBtn);
  }

  // Wire scroll behaviors once per element.
  if (strip._scrollWired) return;
  strip._scrollWired = true;

  // -- Click-drag scroll --
  let drag = null;
  let dragStartedMoving = false;
  const onPointerDown = (e) => {
    if (e.button !== 0 && e.pointerType === 'mouse') return; // only left mouse
    if (e.target.closest('.theme-tab-arrow')) return;
    drag = { x: e.clientX, scrollLeft: strip.scrollLeft, pointerId: e.pointerId };
    dragStartedMoving = false;
  };
  const onPointerMove = (e) => {
    if (!drag || e.pointerId !== drag.pointerId) return;
    const dx = e.clientX - drag.x;
    if (!dragStartedMoving && Math.abs(dx) > 4) {
      dragStartedMoving = true;
      strip.classList.add('dragging');
      try { strip.setPointerCapture(drag.pointerId); } catch (_) {}
    }
    if (dragStartedMoving) {
      strip.scrollLeft = drag.scrollLeft - dx;
      e.preventDefault();
    }
  };
  const onPointerUp = (e) => {
    if (!drag) return;
    const moved = dragStartedMoving;
    strip.classList.remove('dragging');
    try { strip.releasePointerCapture(drag.pointerId); } catch (_) {}
    drag = null;
    // If we dragged the strip, swallow the click so the tab under the
    // pointer doesn't get activated as a click.
    if (moved) {
      const swallow = (ev) => { ev.stopPropagation(); ev.preventDefault(); };
      strip.addEventListener('click', swallow, { capture: true, once: true });
    }
  };

  // -- Mouse wheel → horizontal --
  const onWheel = (e) => {
    if (strip.scrollWidth <= strip.clientWidth) return;
    if (e.shiftKey) return;
    if (Math.abs(e.deltaX) > Math.abs(e.deltaY)) return;
    e.preventDefault();
    strip.scrollLeft += e.deltaY;
  };

  // -- Arrow buttons (one-screen step per click) --
  const stepBy = (dir) => {
    const step = Math.max(120, strip.clientWidth * 0.7);
    strip.scrollTo({ left: strip.scrollLeft + dir * step, behavior: 'smooth' });
  };
  leftBtn.addEventListener('click', () => stepBy(-1));
  rightBtn.addEventListener('click', () => stepBy(1));

  // -- Position state + arrow visibility --
  const onScroll = () => {
    const max = strip.scrollWidth - strip.clientWidth;
    if (max <= 1) {
      strip.dataset.scroll = 'none';
      leftBtn.hidden = rightBtn.hidden = true;
      return;
    }
    if (strip.scrollLeft <= 1) strip.dataset.scroll = 'start';
    else if (strip.scrollLeft >= max - 1) strip.dataset.scroll = 'end';
    else strip.dataset.scroll = 'mid';
    leftBtn.hidden  = strip.scrollLeft <= 1;
    rightBtn.hidden = strip.scrollLeft >= max - 1;
  };

  strip.addEventListener('pointerdown', onPointerDown);
  strip.addEventListener('pointermove', onPointerMove);
  strip.addEventListener('pointerup', onPointerUp);
  strip.addEventListener('pointercancel', onPointerUp);
  strip.addEventListener('wheel', onWheel, { passive: false });
  strip.addEventListener('scroll', onScroll, { passive: true });
  window.addEventListener('resize', onScroll);
  // Content changes (re-render, unhide) need an end-state recompute.
  strip._arrowsRecompute = onScroll;

  // Initial state — wait for layout.
  requestAnimationFrame(onScroll);
}

function attachThemeTabsScroll() {
  attachArrowScroller(els.themeTabs, 'theme-tabs-wrap', 'themes');
}

function syncActiveThemeChip() {
  if (!els.activeThemeRow) return;
  const t = state.activeTag;
  /* wos38: hide the active-tag chip while viewing the Drafts destination —
   * the dedicated banner above the gallery already labels the section, and
   * showing the raw "__drafts" string in a topical-tag-style chip implied
   * drafts was a tag in the strip (it isn't). */
  const isDefault = !t || t === 'all' || t === '__drafts';
  if (isDefault) {
    els.activeThemeRow.hidden = true;
    return;
  }
  els.activeThemeRow.hidden = false;
  const flagged = t === '__flagged';
  els.activeThemeChip.classList.toggle('flagged', flagged);
  const flagCount = liveFlagCount();
  // wos93: human labels for the submission destinations (not raw __ tags).
  const label = t === '__mine' ? 'my art'
    : t === '__favs' ? favoritesLabel()
    : flagged ? `flagged (${flagCount})` : t;
  els.activeThemeLabel.textContent = label;
}

/* Returns the number of flags whose piece still exists in the live library.
 * Counting Object.keys(state.flags).length is wrong because flags persist
 * across art deletions — a piece can be removed from state.merged but its
 * flag stays in state.flags until explicitly cleared. Using that raw count
 * for UI labels produces a "flagged (39)" badge that doesn't match the 6
 * cards the user actually sees in the flagged view. This helper intersects
 * flags with the actual rendered library so the label matches reality. */
function liveFlagCount({ visible = false } = {}) {
  const flags = state.flags || {};
  const library = state.merged || [];
  if (library.length === 0) return 0;
  let n = 0;
  // wos135: visible → what the flagged view shows on this device (published, and 18+ only once confirmed)
  for (const p of library) if (p && p.id in flags && (!visible || (!p.draft && showable(p)))) n++;
  return n;
}

function syncFlaggedTab() {
  let existing = els.tagStrip.querySelector('.tag.flagged-tab');
  // wos135: the tab is there while anything is flagged; its number is what it can show here
  const flagCount = liveFlagCount({ visible: true });
  const shouldShow = state.editor && liveFlagCount() > 0;
  if (shouldShow) {
    if (!existing) {
      existing = document.createElement('button');
      existing.className = 'tag flagged-tab';
      existing.dataset.tag = '__flagged';
      existing.addEventListener('click', () =>
        setActiveTag(state.activeTag === '__flagged' ? 'all' : '__flagged'),
      );
      els.tagStrip.appendChild(existing);
    }
    existing.textContent = `flagged (${flagCount})`;
    existing.classList.toggle('active', state.activeTag === '__flagged');
  } else if (existing) {
    existing.remove();
    if (state.activeTag === '__flagged') state.activeTag = 'all';
  }

  // wos40: mirror the flagged tag into the theme-tabs strip.
  if (els.themeTabs) {
    let tabFlagged = els.themeTabs.querySelector('.theme-tab.flagged-tab');
    if (shouldShow) {
      if (!tabFlagged) {
        tabFlagged = document.createElement('button');
        tabFlagged.type = 'button';
        tabFlagged.className = 'theme-tab flagged-tab';
        tabFlagged.dataset.tag = '__flagged';
        tabFlagged.setAttribute('role', 'tab');
        tabFlagged.addEventListener('click', () => {
          setActiveTag(state.activeTag === '__flagged' ? 'all' : '__flagged');
        });
        els.themeTabs.appendChild(tabFlagged);
      }
      tabFlagged.textContent = `flagged (${flagCount})`;
      tabFlagged.classList.toggle('active', state.activeTag === '__flagged');
    } else if (tabFlagged) {
      tabFlagged.remove();
    }
  }
  syncFavoritesButton();   // wos119 / wos120
  syncActiveThemeChip();
}

/* wos35: admin-only "Drafts" tab. Mirror of syncFlaggedTab but for in-progress
 * art. Counts non-deleted pieces with .draft truthy. */
function liveDraftCount({ visible = false } = {}) {
  const library = state.merged || [];
  let n = 0;
  for (const p of library) if (p && p.draft && (!visible || showable(p))) n++;   // wos135: visible → 18+ only once confirmed
  return n;
}
/* wos38: Drafts is its own ADMIN DESTINATION, not a tag in the tag strip.
 * The strip is for topical filters of the published library (hearts,
 * animals, etc); drafts are work-in-progress and live in a separate place
 * accessed only from the admin drawer. This syncs:
 *   - the drawer's dedicated Drafts button (creates/removes/updates count)
 *   - a banner shown ABOVE the gallery while __drafts is active so the user
 *     knows they're in a separate WIP section (with a Back-to-library link).
 * Anything that used to push Drafts into the tag strip is removed. */
function syncDraftsTab() {
  // wos135: the row is there while any draft exists; its number is what the Drafts view shows here
  const count = liveDraftCount({ visible: true });
  const shouldShow = state.editor && liveDraftCount() > 0;

  // Remove any stale tag-strip entry (this used to live here in wos35).
  if (els.tagStrip) {
    const stale = els.tagStrip.querySelector('.tag.drafts-tab');
    if (stale) stale.remove();
  }

  // Dedicated drawer entry (separate "destination").
  const drawerBtn = document.getElementById('drawer-drafts-btn');
  if (drawerBtn) {
    drawerBtn.hidden = !shouldShow;
    setRowCount(drawerBtn, count, `📝 Drafts (${count})`);
    drawerBtn.classList.toggle('active', state.activeTag === '__drafts');
    drawerBtn.setAttribute('aria-pressed', state.activeTag === '__drafts' ? 'true' : 'false');
  }

  // If the active view IS drafts but admin lost access or count dropped to 0,
  // bounce back to the published library so the user is never stranded.
  if (state.activeTag === '__drafts' && !shouldShow) state.activeTag = 'all';

  // Banner above the gallery while we're in the drafts destination.
  const banner = document.getElementById('drafts-banner');
  if (banner) {
    const isDrafts = state.editor && state.activeTag === '__drafts';
    banner.hidden = !isDrafts;
  }
}

function setActiveTag(tag) {
  state.activeTag = tag;
  for (const b of els.tagStrip.querySelectorAll('.tag')) {
    b.classList.toggle('active', b.dataset.tag === tag);
  }
  if (els.themeTabs) {
    for (const b of els.themeTabs.querySelectorAll('.theme-tab')) {
      const on = b.dataset.tag === tag;
      b.classList.toggle('active', on);
      if (on) b.setAttribute('aria-selected', 'true');
      else b.removeAttribute('aria-selected');
    }
  }
  syncActiveThemeChip();
  syncFavoritesButton();   // wos120: the header button lights up while Favorites is open
  render();
  saveSession();
  setTimeout(updateStripArrows, 0);
}

function renderEmpty(msg) {
  els.grid.innerHTML = `<div class="grid-empty">${escapeHtml(msg)}</div>`;
}

/* wos135: what the current view shows on THIS device. Every view (all tabs, search, Favorites,
 * My art, Drafts, flagged) leaves out art that is not All ages until the age check is confirmed;
 * viewHidden says how many it left out, for the empty-gallery message. */
let viewHidden = 0;
function filtered() {
  const list = viewList();
  if (adultOk()) { viewHidden = 0; return list; }
  const shown = list.filter(showable);   // All ages, and this device's own art (My art, YOURS cards)
  viewHidden = list.length - shown.length;
  return shown;
}

function viewList() {
  let list = state.merged;
  // wos35: drafts are private WIPs — never shown to non-admins, hidden by
  // default in admin view too. Visible only in the admin-only "__drafts" tab.
  if (state.activeTag === '__drafts') {
    if (!state.editor) {
      list = [];               // public has no access to the drafts view
    } else {
      list = list.filter((p) => p && p.draft);
    }
  } else if (state.activeTag === '__mine') {
    // wos94: this device's own published pieces (server-matched ownership,
    // plus anything just published this session while the list catches up).
    return state.merged.filter((p) => p && !p.draft && isMine(p.id));
  } else {
    list = list.filter((p) => p && !p.draft);
    if (state.activeTag === '__flagged') {
      list = list.filter((p) => p.id in state.flags);
    } else if (state.activeTag === '__favs') {
      // wos119: this device's favorites, most recently liked first.
      const rank = new Map(likedIds().map((id, i) => [id, i]));
      list = list.filter((p) => rank.has(p.id)).sort((a, b) => rank.get(b.id) - rank.get(a.id));
    } else if (state.activeTag !== 'all') {
      // wos120: a tab holds every published piece tagged with its name (compared
      // lowercase / trimmed, the same way tabs and piece tags are saved).
      list = list.filter((p) => pieceInTab(p, state.activeTag));
    }
  }
  const q = state.query.trim().toLowerCase();
  if (q) {
    list = list.filter((p) => {
      const hay = (p.title + ' ' + (p.tags || []).join(' ') + ' ' + (p.tabs || []).join(' ')).toLowerCase();
      return hay.includes(q);
    });
  }
  // wos93: Safe Mode is gone for good. wos135: 18+ art is left out in filtered() above (by the
  // per-piece `adult` marker, not by flags). Flags remain purely REPORTS for admin review.
  return list;
}

/* ============ wos97: discovery rails (🆕 New / 🔥 Popular) ============
 * Prominent on launch (default view only: All tab, no search). New = newest
 * user- pieces by the timestamp embedded in their ids (newId() encodes
 * Date.now().toString(36)); Popular = most-copied ids from the public
 * get-popular endpoint resolved against the live library. Each rail hides
 * itself when empty; tiles use their own .rail-* classes (NEVER .card/.preview
 * — the ice-frame border-image and phone !important overrides key on those). */
let popularIds = [];   // [{id,n}] fetched once at boot

function newestPieces(limit = 10) {
  return state.merged
    .filter((p) => p && !p.draft && /^user-/.test(p.id) && showable(p))   // wos135: no 18+ before the check (your own art shows)
    .map((p) => ({ p, ts: parseInt(String(p.id).split('-')[1], 36) || 0 }))
    .filter((x) => x.ts > 0)
    .sort((a, b) => b.ts - a.ts)
    .slice(0, limit)
    .map((x) => x.p);
}
function popularPieces(limit = 10) {
  const out = [];
  for (const { id } of popularIds) {
    const p = state.merged.find((q) => q && q.id === id && !q.draft);
    if (p && showable(p)) out.push(p); // deleted/unknown ids skipped silently; wos135: 18+ too, until the check
    if (out.length >= limit) break;
  }
  return out;
}
function renderRailCard(p, badge) {
  const tile = document.createElement('button');
  tile.type = 'button';
  tile.className = 'rail-card';
  tile.dataset.id = p.id;
  const prev = document.createElement('div');
  prev.className = 'rail-preview';
  const frozen = artFrozenPreview(p, 'flat');   // wos114: frozen preview
  prev.appendChild(frozen);
  tile.appendChild(prev);
  fitFrozen(frozen);
  const name = document.createElement('div');
  name.className = 'rail-name';
  name.textContent = (badge ? badge + ' ' : '') + (p.title || 'Untitled');
  tile.appendChild(name);
  tile.addEventListener('click', () => openLightbox(p));
  return tile;
}
function renderDiscovery() {
  const wrap = document.getElementById('discovery');
  if (!wrap) return;
  const isDefault = state.activeTag === 'all' && !state.query.trim();
  if (!isDefault) { wrap.hidden = true; return; }
  const popList = popularPieces(10);
  const popIds = new Set(popList.map((p) => p.id));
  // Dedupe: a piece already featured in Popular is skipped from New.
  const newList = newestPieces(10 + popIds.size).filter((p) => !popIds.has(p.id)).slice(0, 10);
  const railNew = document.getElementById('rail-new');
  const railPop = document.getElementById('rail-popular');
  const newScroll = document.getElementById('rail-new-scroll');
  const popScroll = document.getElementById('rail-popular-scroll');
  if (newScroll) {
    newScroll.innerHTML = '';
    for (const p of newList) newScroll.appendChild(renderRailCard(p, ''));
  }
  if (popScroll) {
    popScroll.innerHTML = '';
    for (const p of popList) popScroll.appendChild(renderRailCard(p, ''));
  }
  if (railNew) railNew.hidden = !newList.length;
  if (railPop) railPop.hidden = !popList.length;
  wrap.hidden = !newList.length && !popList.length;
  // wos109: rails scroll with the SAME ice arrows as the theme tabs (no
  // scrollbar). The wrapper + arrows live OUTSIDE the .rail-scroll element,
  // so the innerHTML re-render above never destroys them; after each
  // populate, recompute the end-state so arrows show/hide correctly.
  for (const rail of [newScroll, popScroll]) {
    if (!rail) continue;
    attachArrowScroller(rail, 'rail-scroll-wrap', 'rail');
    if (rail._arrowsRecompute) requestAnimationFrame(rail._arrowsRecompute);
  }
}
/* ============ end wos97 discovery rails ============ */

function render() {
  renderDiscovery();   // wos97 — must run before the empty-grid early return
  syncFlaggedTab();
  syncDraftsTab();
  syncMineTab();      // wos94
  syncAgeRow();       // wos135: the quiet "18+ art is hidden" row
  syncSortCount();    // wos135: ☰ › Sort art for all ages (editor)
  const list = filtered();
  if (!list.length) {
    // wos110: while the library is still loading, stay warm and reassuring —
    // never claim the gallery is empty before the data has arrived.
    renderEmpty(!state.booted
      ? '❄ Gathering the gallery — one snowflake at a time…'
      : viewHidden > 0
      ? 'All the art here is 18+ for now. Tap Show 18+ art to see it.'   // wos135: the row above offers it
      : (state.activeTag === '__favs' && !state.query.trim()
        ? 'No favorites yet — tap the thumbs-up on any art to save it here. ❄'
        : (!state.query.trim() && state.editor && TAGS.includes(state.activeTag) && state.activeTag !== 'all'
          ? `Nothing in “${state.activeTag}” yet — tap the 🏷 on any art to put it here. ❄`
          : (state.query || state.activeTag !== 'all'
            ? 'No art matches.'
            : 'Fresh snow! Be the first to submit some art. ❄'))));
    return;
  }
  els.grid.innerHTML = '';
  for (const p of list) els.grid.appendChild(renderCard(p));
}


function renderCard(p) {
  const card = document.createElement('article');
  card.className = 'card';
  card.dataset.id = p.id;
  if (p.id in state.flags) card.classList.add('flagged');

  // head
  const head = document.createElement('div');
  head.className = 'card-head';
  const title = document.createElement('div');
  title.className = 'card-title';
  title.textContent = p.title || 'Untitled';
  if (p.draft) {
    const draftPill = document.createElement('span');
    draftPill.className = 'draft-pill';
    draftPill.textContent = 'DRAFT';
    title.appendChild(draftPill);
  }
  // wos94: the owner sees a small YOURS pill on their own pieces so they can
  // spot (and manage) their art anywhere in the gallery.
  if (!state.editor && typeof isMine === 'function' && isMine(p.id)) {
    const minePill = document.createElement('span');
    minePill.className = 'draft-pill mine-pill';
    minePill.textContent = 'YOURS';
    title.appendChild(minePill);
  }
  head.appendChild(title);

  // wos107: NO risk badge on cards (per request — a card is either flagged
  // via bug report, or it's not). The WoS-risk verdict surfaces only in the
  // lightbox game view, the copy toast, and the submit gates.

  const EDIT_SVG = '<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><path fill="#ffffff" d="M3 17.25V21h3.75L17.81 9.94l-3.75-3.75L3 17.25zm17.71-9.96a1 1 0 0 0 0-1.41l-2.59-2.59a1 1 0 0 0-1.41 0L14.13 5.87l3.75 3.75 2.83-2.83z"/></svg>';
  const DEL_SVG = '<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><path fill="#ffffff" d="M6 19a2 2 0 0 0 2 2h8a2 2 0 0 0 2-2V7H6v12zm2.46-7.12 1.41-1.41L12 12.59l2.12-2.12 1.41 1.41L13.41 14l2.12 2.12-1.41 1.41L12 15.41l-2.12 2.12-1.41-1.41L10.59 14l-2.13-2.12zM15.5 4l-1-1h-5l-1 1H5v2h14V4z"/></svg>';
  // wos94: whose actions go on this card?
  //   admin → edit/delete everywhere.
  //   owner → edit/delete on THEIR OWN cards (any view). This is UX only — the
  //           server re-verifies the owner token on every update/delete, so it
  //           cannot be used on someone else's art.
  const ownsThis = !state.editor && isMine(p.id);
  if (state.editor) {
    const actions = document.createElement('div');
    actions.className = 'card-actions';
    const edit = document.createElement('button');
    edit.className = 'icon-btn';
    edit.title = 'Edit';
    edit.innerHTML = EDIT_SVG;
    edit.addEventListener('click', (e) => { e.stopPropagation(); openEdit(p); });
    const del = document.createElement('button');
    del.className = 'icon-btn danger';
    del.title = 'Delete';
    del.innerHTML = DEL_SVG;
    del.addEventListener('click', (e) => { e.stopPropagation(); deletePiece(p); });
    actions.appendChild(edit);
    actions.appendChild(del);
    head.appendChild(actions);
  } else if (ownsThis) {
    const actions = document.createElement('div');
    actions.className = 'card-actions owner-actions';
    const edit = document.createElement('button');
    edit.className = 'icon-btn';
    edit.title = 'Edit your art (resubmits for review)';
    edit.innerHTML = EDIT_SVG;
    edit.addEventListener('click', (e) => { e.stopPropagation(); openSubmitEdit(p); });
    const del = document.createElement('button');
    del.className = 'icon-btn danger';
    del.title = 'Delete your art';
    del.innerHTML = DEL_SVG;
    del.addEventListener('click', (e) => { e.stopPropagation(); deleteSubmission(p); });
    actions.appendChild(edit);
    actions.appendChild(del);
    head.appendChild(actions);
  }
  card.appendChild(head);

  // preview — wos114: the editor's own rendering, frozen at 20px and scaled
  // as a picture (raster transform — characters can never re-flow).
  const prev = document.createElement('div');
  prev.className = 'preview';
  const frozen = artFrozenPreview(p, 'flat');
  prev.appendChild(frozen);
  card.appendChild(prev);
  fitFrozen(frozen);

  // chips
  // wos120: the editor gets a "🏷 tabs" pill FIRST in the row (the row clips on
  // the right, so the pill is always visible) — tap it to put this art in tabs.
  // It lives here rather than beside edit/delete so the title keeps its room.
  // wos121: the row shows the CATEGORIES this art is in (its tabs) — never the old
  // labels, which are now only invisible search words.
  const cats = Array.isArray(p.tabs) ? p.tabs.filter((t) => typeof t === 'string' && t.trim()) : [];
  if (cats.length || state.editor) {
    const chips = document.createElement('div');
    chips.className = 'chips';
    if (state.editor) {
      const add = document.createElement('button');
      add.type = 'button';
      add.className = 'chip chip-add';
      add.textContent = '🏷 tabs';
      add.title = 'Put this art in tabs';
      add.setAttribute('aria-label', 'Put this art in tabs');
      add.addEventListener('click', (e) => { e.stopPropagation(); openCatPicker(p); });
      chips.appendChild(add);
      chips.appendChild(ageChip(p));   // wos135: All ages / 18+ — tap to switch (saves at once)
    }
    for (const t of cats) {
      const c = document.createElement('span');
      c.className = 'chip';
      c.textContent = t;
      chips.appendChild(c);
    }
    card.appendChild(chips);
  }

  // flag note (textarea) — only when flagged
  const note = document.createElement('textarea');
  note.className = 'flag-note';
  note.placeholder = 'Why is this flagged?';
  note.value = state.flags[p.id] || '';
  const saveNote = debounce(() => {
    if (p.id in state.flags) {
      state.flags[p.id] = note.value;
      API.saveFlag(p.id, 'note', note.value);
    }
  }, 900);
  note.addEventListener('input', saveNote);
  note.addEventListener('blur', () => {
    if (p.id in state.flags) {
      state.flags[p.id] = note.value;
      API.saveFlag(p.id, 'note', note.value);
    }
  });
  note.addEventListener('click', (e) => e.stopPropagation());
  card.appendChild(note);

  // wos35: footer is one flex row anchored at the bottom of the card. Before,
  // Copy was in normal flow while WoS + flag were position:absolute, so the
  // gap between Copy and the bottom row varied with chip count / flag state
  // (the "random spacing" the user noticed).
  const footer = document.createElement('div');
  footer.className = 'card-footer';

  // wos105: the WoS verification badge is gone from cards (removed per
  // request). toggleVerified() and p.wosVerified stay for data/export
  // compatibility. (wos107: no card risk badge either — the verdict lives in
  // the lightbox game view and the copy toast.)

  // wos122: the footer is the Copy PILL on top (centred), then the thumbs-up in the
  // bottom-LEFT corner and the flag in the bottom-RIGHT corner. DOM order == visual
  // order (Copy, thumbs-up, flag), so keyboard Tab goes the way the eye does. Each
  // control sits in its own cell (style.css: the Copy cell takes a whole row).
  const fcell = (kind, el) => {
    const c = document.createElement('div');
    c.className = 'fcell fcell-' + kind;
    c.appendChild(el);
    footer.appendChild(c);
  };

  // copy — the pill on top. Text-only so the glyph can't change the footer height.
  const copy = document.createElement('button');
  copy.className = 'copy-btn';
  copy.textContent = 'Copy';
  copy.addEventListener('click', (e) => {
    e.stopPropagation();
    copyArt(p.art, copy, false, p.id);
  });
  fcell('copy', copy);

  // wos119: thumbs-up (bottom-left corner) — saves this art to the visitor's Favorites.
  const like = document.createElement('button');
  like.type = 'button';
  like.className = 'like-btn card-act';
  like.dataset.id = p.id;
  like.innerHTML = LIKE_SVG + '<span class="act-label"></span>';
  paintLike(like, isLiked(p.id));
  like.addEventListener('click', (e) => {
    e.stopPropagation();           // don't open the lightbox
    onLikeClick(p, like);
  });
  fcell('like', like);

  // flag corner (right)
  const flag = document.createElement('span');
  flag.className = 'flag-corner card-act';
  // wos119: a real flag icon + visible caption. The old bare yellow square had
  // its label hidden on phones, so nobody could tell what it was. The .box
  // below stays in the DOM (toggleFlag/applyFlagDom/quickReportArt write to
  // it) but CSS hides it — the icon's look follows the card's .flagged class.
  flag.setAttribute('role', 'button');
  flag.tabIndex = 0;
  flag.title = 'Flag this art as broken';
  flag.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); flag.click(); }
  });
  const flagIco = document.createElement('span');
  flagIco.className = 'flag-ico';
  flagIco.innerHTML = FLAG_SVG;
  flag.appendChild(flagIco);
  const box = document.createElement('span');
  box.className = 'box';
  box.textContent = (p.id in state.flags) ? '🚩' : '';
  flag.appendChild(box);
  const flagLabel = document.createElement('span');
  flagLabel.className = 'flag-label';
  flagLabel.textContent = ' ' + ((p.id in state.flags) ? 'flagged' : 'flag');
  flag.appendChild(flagLabel);
  flag.addEventListener('click', (e) => {
    e.stopPropagation();
    // wos97 behavior matrix:
    //   admin  → the original quick toggle (unchanged power tool)
    //   public + already flagged → informational toast (no public unflag —
    //            prevents griefing where a troll clears legitimate reports)
    //   public + unflagged → the report dialog (files a bug report with the
    //            piece attached AND flags it in one gesture)
    if (state.editor) { toggleFlag(p, card, box, flag, note); return; }
    if (p.id in state.flags) { showToast('Already reported — thank you'); return; }
    quickReportArt(p);   // wos113: one tap = instant flag + auto bug report
  });
  fcell('flag', flag);

  card.appendChild(footer);

  // open lightbox on card body click
  card.addEventListener('click', () => openLightbox(p));

  return card;
}

// One renderer for ALL art surfaces (card, lightbox, editor preview). Uniform
// font-size scaling — never transform: scale(), which crunches subpixels and
// visibly drifts alignment. Combined with the shared .art-render class, the
// same art aligns identically in every surface.
function fitArt(container, pre, base, { height = false } = {}) {
  pre.style.transform = '';
  pre.style.fontSize = base + 'px';
  const cs = getComputedStyle(container);
  const cw = container.clientWidth - (parseFloat(cs.paddingLeft) + parseFloat(cs.paddingRight));
  const pw = pre.scrollWidth;
  if (pw <= 0 || cw <= 0) return;
  let scale = cw / pw;
  if (height) {
    const ch = container.clientHeight - (parseFloat(cs.paddingTop) + parseFloat(cs.paddingBottom));
    const ph = pre.scrollHeight;
    if (ch > 0 && ph > 0) scale = Math.min(scale, ch / ph);
  }
  scale = Math.min(1, scale);
  if (scale < 1) pre.style.fontSize = (base * scale).toFixed(2) + 'px';
}

/* ============ wos114: FROZEN previews ============
 * wos113 drew previews with canvas fillText — but canvas resolves some glyph
 * advances (emoji runs, wide spacers) slightly differently than real page
 * layout, so bitmaps could still drift from the editor. Now a preview is the
 * EDITOR'S OWN RENDERING, scaled as a picture: the art is laid out ONCE by
 * the page layout engine at the same fixed reference metrics as the editor
 * (.art-render @ 20px — never a fractional font size), and the laid-out
 * block is then shrunk with a raster transform (transform: scale). Scaling
 * a rasterized layer cannot re-flow or re-round characters, and the SAME
 * engine paints editor and preview — they cannot differ, on any device.
 *   mode 'flat' — rigid lines (white-space: pre), like the editor preview
 *   mode 'wrap' — the 17.5em game-bubble wrap, like the editor input
 * Each wrapper carries _fit() (measure once at 20px → scale to its box);
 * refitAllArt re-runs fits on resize and when the webfonts finish loading. */
const ART_FREEZE_REF = 20;   // reference font px — fixed, never fractional

function artFrozenPreview(p, mode) {
  const wrap = document.createElement('div');
  wrap.className = 'art-freeze';
  const pre = document.createElement('pre');
  pre.className = 'art-render art-freeze-pre' + (mode === 'wrap' ? ' art-freeze-wrapmode' : '');
  pre.style.fontSize = ART_FREEZE_REF + 'px';
  pre.textContent = displayArt(p.art || '');
  wrap.appendChild(pre);
  wrap._fit = () => {
    const host = wrap.parentElement;
    if (!host || !wrap.isConnected) return;
    // Neutralize our own footprint FIRST: a shrink-wrapping host (the
    // lightbox #lb-pre) takes its size from this wrapper, so a refit that
    // measured the host with the previous fit still applied could only
    // ever shrink (Codex P2 on PR #55 — rotate-to-landscape never grew
    // the preview back). With the wrapper collapsed, shrink-wrap hosts
    // read 0 and the climb below finds the REAL container fresh.
    wrap.style.width = '';
    wrap.style.height = '';
    pre.style.transform = 'none';
    // Width comes from the nearest SIZED ancestor: shrink-wrapping hosts
    // collapse to 0 — climb to the first ancestor with real width.
    let box = host;
    while (box && box.clientWidth <= 0) box = box.parentElement;
    if (!box) return;
    const bcs = getComputedStyle(box);
    const bw = box.clientWidth - (parseFloat(bcs.paddingLeft) + parseFloat(bcs.paddingRight));
    // Height constrains only when the DIRECT host is a fixed-size tile
    // (card/rail/thumb boxes); shrink-wrapping hosts grow with the art.
    const hcs = getComputedStyle(host);
    const bh = host.clientHeight - (parseFloat(hcs.paddingTop) + parseFloat(hcs.paddingBottom));
    // natural size at the fixed reference metrics (transform already reset)
    const nw = pre.scrollWidth || pre.offsetWidth;
    const nh = pre.scrollHeight || pre.offsetHeight;
    if (nw <= 0 || nh <= 0 || bw <= 0) return;
    let k = Math.min(1, bw / nw);
    if (bh > 0) k = Math.min(k, bh / nh);
    pre.style.transformOrigin = 'top left';
    pre.style.transform = k < 1 ? 'scale(' + k + ')' : 'none';
    wrap.style.width = Math.ceil(nw * k) + 'px';
    wrap.style.height = Math.ceil(nh * k) + 'px';
  };
  return wrap;
}

function fitFrozen(wrap) {
  if (wrap && wrap._fit) requestAnimationFrame(wrap._fit);
}

// wos86: re-fit every rigid art block when its container can change size — the
// grid reflows columns on viewport resize / orientation change, and a rigid
// (non-wrapping) block must be re-scaled to keep fitting. Debounced so a drag-
// resize doesn't thrash. Also re-fits the open lightbox.
function refitAllArt() {
  // wos114: every preview is a frozen wrapper — re-measure + re-scale each
  // (container sizes change on resize; glyph metrics change on fonts.ready).
  document.querySelectorAll('.art-freeze').forEach((w) => { if (w._fit) w._fit(); });
}

// wos106: size the lightbox game view. The bubble is a FIXED 17.5em column
// (.wos-preview pre width) — pick the largest font that fits the modal.
// Wrap points are scale-invariant (line width and bubble width share the em),
// so this never changes WHERE a line wraps; the render stays game-true.
function sizeLightboxGameView() {
  if (!els.lbPre) return;
  const frozen = els.lbPre.querySelector('.art-freeze');
  if (frozen && frozen._fit) frozen._fit();
}
let _refitTimer = null;
window.addEventListener('resize', () => {
  clearTimeout(_refitTimer);
  _refitTimer = setTimeout(refitAllArt, 120);
});
// wos86: the art fits at render time using whatever fonts are loaded then. When
// the web fonts (Roboto / Noto Sans / Noto Color Emoji) finish loading, glyph
// widths change — re-fit so the rigid block re-scales to the real metrics
// instead of staying sized for the fallback font (avoids a slightly-off scale
// on first paint / cold cache).
if (document.fonts && document.fonts.ready) {
  // wos114: the frozen previews are live DOM — when the webfonts land, the
  // layout engine re-shapes them automatically; we only re-measure the fits.
  document.fonts.ready.then(() => { try { refitAllArt(); } catch {} });
}

/* ============ 06  Filtering + search ============ */
els.search.addEventListener('input', () => {
  state.query = els.search.value;
  render();
  saveSession();
});
els.stripLeft.addEventListener('click', () => els.tagStrip.scrollBy({ left: -160, behavior: 'smooth' }));
els.stripRight.addEventListener('click', () => els.tagStrip.scrollBy({ left: 160, behavior: 'smooth' }));

/* Drawer (hamburger menu) — open/close + outside-click + escape */
function openDrawer() {
  if (!els.drawer) return;
  els.drawer.hidden = false;
  els.drawerScrim.hidden = false;
  // next frame so the transition actually animates
  requestAnimationFrame(() => {
    els.drawer.classList.add('open');
    els.drawerScrim.classList.add('open');
  });
  els.drawer.setAttribute('aria-hidden', 'false');
  els.hamburger.setAttribute('aria-expanded', 'true');
}
function closeDrawer() {
  if (!els.drawer) return;
  els.drawer.classList.remove('open');
  els.drawerScrim.classList.remove('open');
  els.drawer.setAttribute('aria-hidden', 'true');
  els.hamburger.setAttribute('aria-expanded', 'false');
  // Hide after transition so it's removed from the a11y tree
  setTimeout(() => {
    if (!els.drawer.classList.contains('open')) {
      els.drawer.hidden = true;
      els.drawerScrim.hidden = true;
    }
  }, 280);
}
if (els.hamburger) {
  els.hamburger.addEventListener('click', () => {
    const open = els.hamburger.getAttribute('aria-expanded') === 'true';
    if (open) closeDrawer(); else openDrawer();
  });
}
if (els.drawerClose) els.drawerClose.addEventListener('click', closeDrawer);
if (els.drawerScrim) els.drawerScrim.addEventListener('click', closeDrawer);
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && els.drawer && els.drawer.classList.contains('open')) closeDrawer();
});

/* wos127: a menu row's count goes in its own small pill, so the row keeps its icon and
 * name. (fallback: an old-style button with no pill gets the whole text, as before) */
function setRowCount(btn, n, fallbackText) {
  const c = btn.querySelector('.drawer-row-count');
  if (c) c.textContent = n > 99 ? '99+' : String(n);
  else btn.textContent = fallbackText;
}
// wos127: Art rows in the menu — Favorites, and Share Frostline (Submit art is wired in
// setupSubmissions). None of them needs any sign-in.
document.getElementById('drawer-fav-btn')?.addEventListener('click', () => {
  closeDrawer();
  setActiveTag(state.activeTag === '__favs' ? 'all' : '__favs');
  // the gallery sits under the search panel: bring it into view if we scrolled past it
  const controls = document.querySelector('.controls');
  if (controls && controls.getBoundingClientRect().top < 0) {
    try { controls.scrollIntoView({ block: 'start', behavior: 'smooth' }); } catch { controls.scrollIntoView(); }
  }
});
document.getElementById('drawer-share-btn')?.addEventListener('click', async () => {
  const ok = await copySiteLink();
  closeDrawer();
  showToast(ok ? 'Link copied — paste it in WoS chat' : `Copy this link: ${SITE_URL}`, ok ? 2200 : 4000);
});

// wos38: drawer "📝 Drafts" CTA — switches the gallery to the Drafts
// destination (admin only) and closes the drawer.
const draftsCta = document.getElementById('drawer-drafts-btn');
if (draftsCta) draftsCta.addEventListener('click', () => {
  if (!state.editor) return;
  setActiveTag(state.activeTag === '__drafts' ? 'all' : '__drafts');
  closeDrawer();
});
// "← Back to library" inside the drafts banner returns to the published view.
const draftsBack = document.getElementById('drafts-banner-back');
if (draftsBack) draftsBack.addEventListener('click', () => setActiveTag('all'));
/* Settings accordion — tap a section head to expand/collapse its body. Only
   one section is open by default (Themes); future sections (Character
   Management, Chat) will hang off the same pattern. */
const drawerSectionsRoot = document.getElementById('drawer-sections');
if (drawerSectionsRoot) {
  drawerSectionsRoot.addEventListener('click', (e) => {
    const head = e.target.closest('.drawer-section-head');
    if (!head) return;
    const section = head.closest('.drawer-section');
    if (!section) return;
    const willOpen = !section.classList.contains('is-open');
    section.classList.toggle('is-open', willOpen);
    head.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
    if (willOpen && section.dataset.section === 'analytics') loadAnalytics();
    if (willOpen && section.dataset.section === 'bugs') loadBugInbox();   // wos96
  });
}

/* === Admin analytics panel ===================================================
 * Fetches /get-stats (Bearer = editor password) and renders visits-per-day +
 * most-copied art. Editor-only (the drawer section is hidden unless unlocked,
 * and the server rejects the request without a valid password). */
/* === wos96: ADMIN bug-report inbox ==========================================
 * Read/manage side of the feedback pipeline (submit-bug.js writes the reports).
 * Lists reports open-first with AI-triage severity chips; the admin can mark
 * resolved / reopen / delete. Server-gated by the editor password. */
let bugReports = [];
function timeAgo(ts) {
  if (!ts) return '';
  const s = Math.max(0, (Date.now() - ts) / 1000);
  if (s < 90) return 'just now';
  if (s < 3600) return Math.round(s / 60) + 'm ago';
  if (s < 86400) return Math.round(s / 3600) + 'h ago';
  return Math.round(s / 86400) + 'd ago';
}
function syncBugTitle() {
  const t = document.getElementById('bugs-inbox-title');
  if (!t) return;
  const open = bugReports.filter((r) => r.status !== 'resolved').length;
  t.textContent = open ? `🐛 Bug Inbox (${open})` : '🐛 Bug Inbox';
}
async function loadBugInbox() {
  const statusEl = document.getElementById('bugs-status');
  const listEl = document.getElementById('bugs-list');
  if (!statusEl || !listEl) return;
  if (!state.editor || !state.password) {
    statusEl.hidden = false;
    statusEl.textContent = 'Unlock the editor to view reports.';
    listEl.hidden = true;
    return;
  }
  statusEl.hidden = false;
  statusEl.textContent = 'Loading…';
  const r = await API.bugsInbox('list', null, state.password);
  if (!Array.isArray(r.reports)) {
    statusEl.textContent = r.error === 'HTTP 404' ? 'Inbox not deployed yet.' : ('Could not load: ' + (r.error || 'unknown'));
    return;
  }
  bugReports = r.reports;
  syncBugTitle();
  if (!bugReports.length) {
    statusEl.textContent = 'No bug reports — inbox zero 🎉';
    listEl.hidden = true;
    return;
  }
  statusEl.hidden = true;
  listEl.hidden = false;
  renderBugInbox(listEl);
}
function renderBugInbox(listEl) {
  listEl.innerHTML = '';
  for (const r of bugReports) {
    const row = document.createElement('div');
    row.className = 'bug-row' + (r.status === 'resolved' ? ' resolved' : '');

    const head = document.createElement('div');
    head.className = 'bug-head';
    const sev = document.createElement('span');
    const sevName = (r.triage && r.triage.severity) || 'new';
    sev.className = 'bug-sev sev-' + sevName.toLowerCase();
    sev.textContent = sevName;
    head.appendChild(sev);
    const summary = document.createElement('span');
    summary.className = 'bug-summary';
    summary.textContent = (r.triage && r.triage.summary) || (r.description || '').slice(0, 90);
    head.appendChild(summary);
    row.appendChild(head);

    const meta = document.createElement('div');
    meta.className = 'bug-meta';
    meta.textContent = [
      r.artId ? '🎨 “' + (r.artTitle || r.artId) + '”' : null,   // wos97: reported piece
      r.triage && r.triage.area,
      r.reporter ? 'from ' + r.reporter : 'anonymous',
      timeAgo(r.createdAt),
      r.context && r.context.appVersion,
    ].filter(Boolean).join(' · ');
    row.appendChild(meta);

    const desc = document.createElement('div');
    desc.className = 'bug-desc';
    desc.textContent = r.description || '';
    row.appendChild(desc);

    if (r.triage && (r.triage.likely_cause || r.triage.suggested_fix)) {
      const tri = document.createElement('div');
      tri.className = 'bug-triage';
      tri.textContent = [
        r.triage.likely_cause ? 'Likely: ' + r.triage.likely_cause : null,
        r.triage.suggested_fix ? 'Fix: ' + r.triage.suggested_fix : null,
      ].filter(Boolean).join('  —  ');
      row.appendChild(tri);
    }

    const actions = document.createElement('div');
    actions.className = 'bug-actions';
    const toggle = document.createElement('button');
    toggle.className = 'bug-btn ' + (r.status === 'resolved' ? 'reopen' : 'resolve');
    toggle.textContent = r.status === 'resolved' ? '↩ Reopen' : '✔ Resolve';
    toggle.addEventListener('click', async () => {
      toggle.disabled = true;
      const res = await API.bugsInbox(r.status === 'resolved' ? 'reopen' : 'resolve', r.id, state.password);
      toggle.disabled = false;
      if (!res.ok) { alert('Failed: ' + (res.error || 'unknown')); return; }
      r.status = res.status;
      bugReports.sort((a, b) =>
        (a.status === 'resolved' ? 1 : 0) - (b.status === 'resolved' ? 1 : 0)
        || (b.createdAt || 0) - (a.createdAt || 0));
      syncBugTitle();
      renderBugInbox(listEl);
    });
    actions.appendChild(toggle);
    if (r.issueUrl) {
      const gh = document.createElement('a');
      gh.className = 'bug-btn ghost';
      gh.href = r.issueUrl;
      gh.target = '_blank';
      gh.rel = 'noopener';
      gh.textContent = 'GitHub ↗';
      actions.appendChild(gh);
    }
    // wos97: reports filed from a card's Flag dialog carry the piece id —
    // give the admin a direct jump to the reported art, and an Unflag action
    // (with confirmation) for clearing worked items without leaving the inbox.
    if (r.artId) {
      const view = document.createElement('button');
      view.className = 'bug-btn ghost';
      view.textContent = '🎨 View art';
      view.addEventListener('click', () => {
        const piece = state.merged.find((q) => q && q.id === r.artId);
        if (!piece) { showToast('That art no longer exists'); return; }
        // closeDrawer FIRST — the drawer (z-index 190) stacks above the
        // lightbox overlay (z-index 100); opened underneath it'd be invisible.
        closeDrawer();
        openLightbox(piece);
      });
      actions.appendChild(view);
      if (r.artId in state.flags) {
        const unflag = document.createElement('button');
        unflag.className = 'bug-btn reopen';
        unflag.textContent = '🚩 Unflag art';
        unflag.addEventListener('click', async () => {
          // Re-check live state: toggle on an unflagged id would CREATE a flag.
          if (!(r.artId in state.flags)) { renderBugInbox(listEl); return; }
          if (!confirm(`Unflag "${r.artTitle || r.artId}"? It will be removed from the flagged review list.`)) return;
          unflag.disabled = true;
          const res = await API.saveFlag(r.artId, 'toggle');
          unflag.disabled = false;
          if (res && res.flagged === true) {
            // Client/server drift (someone else unflagged first): the toggle
            // just re-CREATED the flag — undo immediately.
            await API.saveFlag(r.artId, 'toggle');
          } else if (!res || res.flagged !== false) {
            showToast('Could not unflag — try again');
            return;
          }
          delete state.flags[r.artId];
          syncFlaggedTab();
          render();                 // gallery card sheds its 🚩/flagged chrome
          renderBugInbox(listEl);   // this row re-renders without the button
          showToast('Flag removed');
        });
        actions.appendChild(unflag);
      }
    }
    const del = document.createElement('button');
    del.className = 'bug-btn danger';
    del.textContent = '🗑 Delete';
    del.addEventListener('click', async () => {
      if (!confirm('Delete this report permanently?')) return;
      del.disabled = true;
      const res = await API.bugsInbox('delete', r.id, state.password);
      del.disabled = false;
      if (!res.ok) { alert('Failed: ' + (res.error || 'unknown')); return; }
      bugReports = bugReports.filter((q) => q.id !== r.id);
      syncBugTitle();
      if (!bugReports.length) {
        const st = document.getElementById('bugs-status');
        if (st) { st.hidden = false; st.textContent = 'No bug reports — inbox zero 🎉'; }
        listEl.hidden = true;
      } else renderBugInbox(listEl);
    });
    actions.appendChild(del);
    row.appendChild(actions);

    listEl.appendChild(row);
  }
}
const bugsRefreshBtn = document.getElementById('bugs-refresh');
if (bugsRefreshBtn) bugsRefreshBtn.addEventListener('click', loadBugInbox);
/* === end wos96 bug inbox === */

async function loadAnalytics() {
  const statusEl = document.getElementById('analytics-status');
  const contentEl = document.getElementById('analytics-content');
  if (!statusEl || !contentEl) return;
  if (!state.editor || !state.password) {
    statusEl.hidden = false;
    statusEl.textContent = 'Unlock the editor to view analytics.';
    contentEl.hidden = true;
    return;
  }
  statusEl.hidden = false;
  statusEl.textContent = 'Loading…';
  contentEl.hidden = true;
  try {
    const res = await fetch(await fnUrl('get-stats'), {
      headers: { 'Authorization': 'Bearer ' + state.password },
      cache: 'no-store',
    });
    if (res.status === 404) { statusEl.textContent = 'Analytics not deployed yet.'; return; }
    if (res.status === 401) { statusEl.textContent = 'Not authorized.'; return; }
    if (!res.ok) { statusEl.textContent = 'Could not load stats.'; return; }
    renderAnalytics(await res.json());
    statusEl.hidden = true;
    contentEl.hidden = false;
  } catch {
    statusEl.textContent = 'Offline — analytics need the network.';
  }
}

// Last 14 days of {date: n}, rendered as the little bar chart. Shared by the
// visits chart and the wos98 new-devices chart.
function buildDayBars(byDay) {
  const days = [];
  const today = new Date();
  for (let i = 13; i >= 0; i--) {
    const d = new Date(today.getTime() - i * 86400000).toISOString().slice(0, 10);
    days.push({ d, n: byDay[d] || 0 });
  }
  const maxN = Math.max(1, ...days.map((x) => x.n));
  return days.map((x) => {
    const h = Math.round((x.n / maxN) * 46);
    const label = x.d.slice(5); // MM-DD
    // wos104: each bar is a drill-down target (date lives in data-date).
    return `<div class="an-bar" role="button" tabindex="0" data-date="${x.d}" title="${x.d}: ${x.n}"><span class="an-bar-fill" style="height:${h}px"></span><span class="an-bar-n">${x.n || ''}</span><span class="an-bar-d">${label}</span></div>`;
  }).join('');
}

// wos104: cumulative unique devices through each of the last 14 days, derived
// from the new-devices-per-day series (ISO date strings sort lexically, so
// `k <= dstr` is a valid "on or before" test). No new server data needed.
function cumulativeUniquesByDay(newByDay) {
  const out = {};
  const today = new Date();
  for (let i = 13; i >= 0; i--) {
    const dstr = new Date(today.getTime() - i * 86400000).toISOString().slice(0, 10);
    let sum = 0;
    for (const k in newByDay) { if (k <= dstr) sum += newByDay[k] || 0; }
    out[dstr] = sum;
  }
  return out;
}

// wos104: retained so the inline drill-down can read the last-loaded stats.
let analyticsStats = null;

function renderAnalytics(stats) {
  const contentEl = document.getElementById('analytics-content');
  if (!contentEl) return;
  analyticsStats = stats; // wos104
  const bars = buildDayBars(stats.visitsByDay || {});
  const newDevBars = buildDayBars(stats.newDevicesByDay || {});
  const cumBars = buildDayBars(cumulativeUniquesByDay(stats.newDevicesByDay || {})); // wos104
  const copyBars = buildDayBars(stats.copiesByDay || {}); // wos104

  // Resolve titles for the most-copied pieces from the loaded library.
  const lib = (state.merged && state.merged.length ? state.merged : state.library) || [];
  // wos135: an 18+ piece on a device that has not confirmed the age check shows as "🔞 18+ art"
  // with a plain placeholder thumbnail — never its title or its art.
  const titleFor = (id) => {
    const p = lib.find((q) => q && q.id === id);
    if (p && !canSee(p)) return '🔞 18+ art';
    return p ? (p.title || id) : id;
  };
  // wos106: each row is a drill-down target and carries a tiny true-render
  // preview (filled in after innerHTML below, so fitArt gets live elements).
  const top = (stats.topCopied || []).slice(0, 10);
  const rows = top.length
    ? top.map((c, i) => `<li data-piece-id="${escapeHtml(String(c.id))}" role="button" tabindex="0"><span class="an-rank">${i + 1}</span><span class="an-thumb" data-thumb="${escapeHtml(String(c.id))}"></span><span class="an-title">${escapeHtml(titleFor(c.id))}</span><span class="an-count">${c.n}</span></li>`).join('')
    : '<li class="an-empty">No copies recorded yet.</li>';

  // wos98: top returning devices. Ids are opaque random strings — show a short
  // recognizable prefix. This device is starred so the admin can spot herself.
  // wos104: each row is a drill-down target; the star is a separate badge so
  // it can never be clipped by the title's ellipsis.
  const myDev = (() => { try { return localStorage.getItem(DEVICE_ID_KEY); } catch { return null; } })();
  const devs = (stats.topDevices || []).slice(0, 10);
  const devRows = devs.length
    ? devs.map((d, i) => {
        const mine = myDev && d.id === myDev;
        const label = 'Device ' + String(d.id).slice(1, 7);
        return `<li data-device-id="${escapeHtml(String(d.id))}" role="button" tabindex="0"><span class="an-rank">${i + 1}</span><span class="an-title" title="${escapeHtml(label)}">${escapeHtml(label)}</span>${mine ? '<span class="an-badge">★ this device</span>' : ''}<span class="an-count">${d.n} visit${d.n === 1 ? '' : 's'}</span></li>`;
      }).join('')
    : '<li class="an-empty">No device visits recorded yet.</li>';

  contentEl.innerHTML = `
    <div class="an-totals">
      <div class="an-total"><span class="an-total-n">${stats.visitsTotal || 0}</span><span class="an-total-l">total visits</span></div>
      <div class="an-total"><span class="an-total-n">${stats.copyTotal || 0}</span><span class="an-total-l">total copies</span></div>
      <div class="an-total"><span class="an-total-n">${stats.devicesTotal || 0}</span><span class="an-total-l">unique devices</span></div>
    </div>
    <div class="an-hint">Tip: tap any day or device below for a breakdown.</div>
    <div class="an-section-label">Visits · last 14 days</div>
    <div class="an-chart">${bars}</div>
    <div class="an-section-label">Unique devices · cumulative</div>
    <div class="an-chart">${cumBars}</div>
    <div class="an-section-label">New devices · last 14 days</div>
    <div class="an-chart">${newDevBars}</div>
    <div class="an-section-label">Copies · last 14 days</div>
    <div class="an-chart">${copyBars}</div>
    <div id="an-drill" class="an-drill" hidden></div>
    <div class="an-section-label">Top returning devices</div>
    <ol class="an-top">${devRows}</ol>
    <div class="an-section-label">Most-copied art</div>
    <ol class="an-top">${rows}</ol>`;

  // wos106: fill the most-copied thumbnails with true renders of the art.
  contentEl.querySelectorAll('.an-thumb[data-thumb]').forEach((box) => {
    const p = lib.find((q) => q && q.id === box.getAttribute('data-thumb'));
    if (p && !canSee(p)) { box.textContent = '🔞'; box.classList.add('is-hidden-art'); return; }   // wos135
    if (!p || !p.art) { box.textContent = '?'; return; }
    const frozen = artFrozenPreview(p, 'flat');   // wos114: frozen thumb
    box.appendChild(frozen);
    fitFrozen(frozen);
  });

  wireAnalyticsDrill(); // wos104 (idempotent — wires the delegated listener once)
}

// wos104: inline drill-down. One delegated listener on the (persistent)
// #analytics-content element; the #an-drill block is rebuilt with each render.
function wireAnalyticsDrill() {
  const contentEl = document.getElementById('analytics-content');
  if (!contentEl || contentEl._drillWired) return;
  contentEl._drillWired = true;
  const handler = (e) => {
    if (e.type === 'keydown' && e.key !== 'Enter' && e.key !== ' ') return;
    const bar = e.target.closest('[data-date]');
    const dev = e.target.closest('[data-device-id]');
    const pc = e.target.closest('[data-piece-id]'); // wos106
    if (!bar && !dev && !pc) return;
    if (e.type === 'keydown') e.preventDefault();
    if (bar) showDateDrill(bar.getAttribute('data-date'));
    else if (dev) showDeviceDrill(dev.getAttribute('data-device-id'));
    else showPieceDrill(pc.getAttribute('data-piece-id'));
  };
  contentEl.addEventListener('click', handler);
  contentEl.addEventListener('keydown', handler);
}

function anDrillRow(k, v) {
  return `<div class="an-drill-row"><span>${escapeHtml(String(k))}</span><span>${escapeHtml(String(v))}</span></div>`;
}

function showDateDrill(date) {
  const drill = document.getElementById('an-drill');
  if (!drill || !analyticsStats || !date) return;
  if (drill.dataset.key === 'date:' + date && !drill.hidden) { drill.hidden = true; drill.dataset.key = ''; return; }
  const s = analyticsStats;
  const visits = (s.visitsByDay || {})[date] || 0;
  const newDev = (s.newDevicesByDay || {})[date] || 0;
  const copies = (s.copiesByDay || {})[date] || 0;
  let cum = 0;
  const nbd = s.newDevicesByDay || {};
  for (const k in nbd) { if (k <= date) cum += nbd[k] || 0; }
  drill.innerHTML = `<div class="an-drill-h">${escapeHtml(date)}</div>`
    + anDrillRow('Visits', visits)
    + anDrillRow('New devices', newDev)
    + anDrillRow('Copies', copies)
    + anDrillRow('Unique devices through this day', cum);
  drill.dataset.key = 'date:' + date;
  drill.hidden = false;
  drill.scrollIntoView({ block: 'nearest' });
}

function showDeviceDrill(id) {
  const drill = document.getElementById('an-drill');
  if (!drill || !analyticsStats || !id) return;
  if (drill.dataset.key === 'dev:' + id && !drill.hidden) { drill.hidden = true; drill.dataset.key = ''; return; }
  const d = (analyticsStats.topDevices || []).find((x) => x.id === id);
  if (!d) return;
  let myDev = null; try { myDev = localStorage.getItem(DEVICE_ID_KEY); } catch { myDev = null; }
  const label = 'Device ' + String(id).slice(1, 7) + (myDev && id === myDev ? ' ★' : '');
  let body = anDrillRow('Total visits', d.n);
  if (d.first) body += anDrillRow('First seen', d.first);
  if (d.last) body += anDrillRow('Last seen', d.last);
  if (d.first && d.last) {
    const span = Math.round((Date.parse(d.last) - Date.parse(d.first)) / 86400000) + 1;
    if (Number.isFinite(span) && span > 0) body += anDrillRow('Activity window', span + ' day' + (span === 1 ? '' : 's'));
  }
  if (!d.first && !d.last) body += anDrillRow('Activity window', 'not recorded (seen before this was tracked)');
  drill.innerHTML = `<div class="an-drill-h">${escapeHtml(label)}</div>` + body;
  drill.dataset.key = 'dev:' + id;
  drill.hidden = false;
  drill.scrollIntoView({ block: 'nearest' });
}

// wos106: drill-down for a most-copied piece — copy stats + a larger
// true-render preview of the art itself.
function showPieceDrill(id) {
  const drill = document.getElementById('an-drill');
  if (!drill || !analyticsStats || !id) return;
  if (drill.dataset.key === 'piece:' + id && !drill.hidden) { drill.hidden = true; drill.dataset.key = ''; return; }
  const list = analyticsStats.topCopied || [];
  const entry = list.find((c) => c.id === id);
  if (!entry) return;
  const rank = list.indexOf(entry) + 1;
  const lib = (state.merged && state.merged.length ? state.merged : state.library) || [];
  const p = lib.find((q) => q && q.id === id);
  const total = analyticsStats.copyTotal || 0;
  let body = anDrillRow('Copies', entry.n) + anDrillRow('Rank', '#' + rank + ' most copied');
  if (total > 0) body += anDrillRow('Share of all copies', ((entry.n / total) * 100).toFixed(1) + '%');
  if (p && !canSee(p)) {
    body += anDrillRow('Art', '🔞 18+ — hidden on this device until the age check is confirmed');   // wos135
  } else if (p) {
    const artText = displayArt(p.art || '');
    const lines = artText ? artText.split('\n').length : 0;
    body += anDrillRow('Size', lines + ' line' + (lines === 1 ? '' : 's') + (p.width ? ' × ' + p.width + ' wide' : ''));
    if (p.tabs && p.tabs.length) body += anDrillRow('Tabs', p.tabs.join(', '));
    if (p.tags && p.tags.length) body += anDrillRow('Search words', p.tags.join(', '));
    body += '<div class="an-drill-prev"><pre class="art-render"></pre></div>';
  } else {
    body += anDrillRow('Note', 'not in the current library (deleted or draft)');
  }
  drill.innerHTML = `<div class="an-drill-h">${escapeHtml(p && canSee(p) ? (p.title || id) : id)}</div>` + body;
  if (p && canSee(p)) {
    const box = drill.querySelector('.an-drill-prev');
    box.textContent = '';
    const dFrozen = artFrozenPreview(p, 'flat');   // wos114: frozen preview
    box.appendChild(dFrozen);
    fitFrozen(dFrozen);
  }
  drill.dataset.key = 'piece:' + id;
  drill.hidden = false;
  drill.scrollIntoView({ block: 'nearest' });
}

const analyticsRefreshBtn = document.getElementById('analytics-refresh');
if (analyticsRefreshBtn) analyticsRefreshBtn.addEventListener('click', loadAnalytics);

/* === Feedback form ===========================================================
 * Public bug-feedback form in the Settings drawer. POSTs to /api/submit-bug,
 * which fans out to Anthropic (triage) -> Netlify Blobs (storage) -> GitHub
 * Issue (tracking) -> Discord webhook (push to phone). Each downstream
 * integration is optional on the server side; on the client we just render
 * whatever the function returns.
 */
const APP_VERSION = 'wos135';

function captureFeedbackContext() {
  let editorState = 'locked';
  if (typeof state !== 'undefined') {
    if (state.editor) editorState = 'unlocked';
  }
  const ctx = {
    appVersion: APP_VERSION,
    url: location.pathname + location.search,
    userAgent: navigator.userAgent.slice(0, 200),
    viewport: { w: window.innerWidth, h: window.innerHeight, dpr: window.devicePixelRatio || 1 },
    activeTag: (typeof state !== 'undefined' && state.activeTag) || null,
    editorState,
    drawing: !!document.getElementById('edit')?.classList.contains('drawing'),
    timestamp: new Date().toISOString(),
  };
  try {
    const theme = document.body.className.match(/\bfx-shape-(\w+)/);
    if (theme) ctx.cardShape = theme[1];
  } catch {}
  return ctx;
}

function renderTriageStatus(triage, issue) {
  if (!triage || triage.skipped || triage.error) {
    const note = triage?.skipped
      ? ' (AI triage not configured on this deploy)'
      : triage?.error
      ? ` (triage error: ${triage.error})`
      : '';
    return `Report sent.${note}${issue ? ` Tracked as <a href="${issue.url}" target="_blank" rel="noopener">issue #${issue.number}</a>.` : ''}`;
  }
  const sev = triage.severity || 'untriaged';
  const sevClass = `sev-${sev}`;
  const safeSummary = (triage.summary || '').replace(/[<>&]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;' }[c]));
  const safeArea = (triage.area || '').replace(/[<>&]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;' }[c]));
  let html = `<strong>Report sent.</strong> Claude pre-read it:`;
  html += `<div class="triage-row"><span class="sev-badge ${sevClass}">${sev}</span>${safeArea ? `<span>${safeArea}</span>` : ''}</div>`;
  if (safeSummary) html += `<div style="margin-top:6px;">${safeSummary}</div>`;
  if (issue) html += `<div style="margin-top:8px;font-size:12px;color:rgba(255,255,255,0.7);">Tracked as <a href="${issue.url}" target="_blank" rel="noopener" style="color:#9bd1ff;">issue #${issue.number}</a></div>`;
  return html;
}

/* wos46: in-app password rotation. Verifies the current password
 * server-side, hashes the new one (PBKDF2-SHA256) into Netlify Blob.
 * On success, updates state.password + remembered password so the user
 * stays logged in seamlessly. */
(function wireChangePasswordForm() {
  const form = document.getElementById('change-pw-form');
  if (!form) return;
  const curEl = document.getElementById('change-pw-current');
  const newEl = document.getElementById('change-pw-new');
  const confEl = document.getElementById('change-pw-confirm');
  const status = document.getElementById('change-pw-status');
  const submit = document.getElementById('change-pw-submit');

  const setStatus = (msg, kind) => {
    status.textContent = msg || '';
    status.className = 'change-pw-status' + (kind ? ' ' + kind : '');
  };

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    setStatus('', '');
    const current = curEl.value;
    const next = newEl.value;
    const confirm = confEl.value;
    if (!current || !next || !confirm) {
      setStatus('All fields required.', 'err'); return;
    }
    if (next.length < 4 || next.length > 128) {
      setStatus('New password must be 4–128 characters.', 'err'); return;
    }
    if (next !== confirm) {
      setStatus('New password and confirmation do not match.', 'err'); return;
    }
    if (next === current) {
      setStatus('New password must differ from current.', 'err'); return;
    }

    submit.disabled = true;
    setStatus('Updating…', '');
    const result = await API.changePassword(current, next);
    submit.disabled = false;

    if (!result.ok) {
      setStatus(result.error || 'Failed to change password.', 'err');
      return;
    }

    // Success: rotate the password the client uses for subsequent writes.
    state.password = next;
    // If the user previously chose "stay unlocked", update the remembered
    // value so they don't get bounced to the lock screen on next visit.
    try {
      if (localStorage.getItem(REMEMBER_KEY)) {
        localStorage.setItem(REMEMBER_KEY, next);
      }
    } catch {}

    curEl.value = newEl.value = confEl.value = '';
    setStatus('Password changed. The old password no longer works.', 'ok');
  });
})();

(function wireFeedbackForm() {
  const form = document.getElementById('feedback-form');
  if (!form) return;
  const descEl = document.getElementById('feedback-description');
  const reporterEl = document.getElementById('feedback-reporter');
  const submitBtn = document.getElementById('feedback-submit');
  const statusEl = document.getElementById('feedback-status');

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const description = (descEl.value || '').trim();
    if (!description) {
      statusEl.className = 'feedback-status is-error';
      statusEl.textContent = 'A short description is required.';
      descEl.focus();
      return;
    }

    submitBtn.disabled = true;
    statusEl.className = 'feedback-status';
    statusEl.textContent = 'Sending…';

    try {
      const url = await fnUrl('submit-bug');
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          description,
          reporter: (reporterEl.value || '').trim() || null,
          context: captureFeedbackContext(),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        statusEl.className = 'feedback-status is-error';
        statusEl.textContent = data.error || `Server returned ${res.status}.`;
        submitBtn.disabled = false;
        return;
      }
      statusEl.className = 'feedback-status is-success';
      statusEl.innerHTML = renderTriageStatus(data.triage, data.issue);
      descEl.value = '';
      submitBtn.disabled = false;
    } catch (err) {
      statusEl.className = 'feedback-status is-error';
      statusEl.textContent = 'Could not reach the server. Check your connection and try again.';
      submitBtn.disabled = false;
    }
  });
})();
// Active-theme chip — tap to clear the filter back to "all"
if (els.activeThemeChip) {
  els.activeThemeChip.addEventListener('click', () => setActiveTag('all'));
}

function updateStripArrows() {
  const el = els.tagStrip;
  const maxScroll = el.scrollWidth - el.clientWidth;
  const atLeft = el.scrollLeft <= 1;
  const atRight = el.scrollLeft >= maxScroll - 1 || maxScroll <= 0;
  els.stripLeft.style.visibility = atLeft ? 'hidden' : 'visible';
  els.stripRight.style.visibility = atRight ? 'hidden' : 'visible';
}
els.tagStrip.addEventListener('scroll', updateStripArrows, { passive: true });
window.addEventListener('resize', updateStripArrows);
// run after initial render (tags populate on boot)
setTimeout(updateStripArrows, 50);
setTimeout(updateStripArrows, 500);

/* ============ 07  Lightbox ============ */
function openLightbox(p) {
  els.lightbox.dataset.openId = p.id;
  // wos135: an 18+ piece on a device that has not confirmed its age (a remembered picture, a
  // chat "Open in gallery", an admin "View art"…) shows a cover — the art, its title, its size and
  // the Copy / Send buttons never reach the page until the check is confirmed (onAgeChange
  // re-opens it then).
  const covered = !showable(p);   // (the owner's own piece always opens: it is theirs)
  const modalBox = els.lightbox.querySelector('.modal');
  if (modalBox) modalBox.classList.toggle('is-covered', covered);
  const cover = document.getElementById('lb-cover');
  if (cover) cover.hidden = !covered;
  const wosBox = els.lbPre.closest('.wos-preview');
  if (wosBox) wosBox.hidden = covered;
  const meta = els.lbDim.closest('.modal-meta');
  if (meta) meta.hidden = covered;
  els.lbCopy.hidden = covered;
  if (els.lbSend) els.lbSend.hidden = covered;
  if (covered) {
    els.lbTitle.textContent = '🔞 18+ art';
    els.lbPre.textContent = '';
    els.lbPills.innerHTML = '';
    els.lbDim.textContent = '';
    els.lbCopy.onclick = null;
    if (els.lbSend) els.lbSend.onclick = null;
    els.lightbox.classList.add('open');
    saveSession();
    return;
  }
  els.lbTitle.textContent = p.title || 'Untitled';
  // wos106 GAME VIEW: render exactly like the WoS message box instead of
  // shrinking to fit — the bubble is a fixed 17.5em column (--wos-cols,
  // sampled in-game) and lines wider than it WRAP at glyph level (pre-wrap +
  // overflow-wrap:anywhere), just like the game.
  // wos109: no warning chrome — gallery art is curated/ready-to-go; the 🚩
  // bug-report flow covers anything that misbehaves in game.
  const artText = displayArt(p.art);
  // wos114: the game view is the editor's own wrap rendering at reference
  // metrics, scaled as a picture — identical layout at any size.
  els.lbPre.textContent = '';
  els.lbPre.classList.add('has-bmp');
  const lbFrozen = artFrozenPreview(p, 'wrap');
  els.lbPre.appendChild(lbFrozen);
  fitFrozen(lbFrozen);
  const m = measure(artText);
  els.lbDim.textContent = `${m.width} × ${m.height} graphemes`;
  els.lbPills.innerHTML = '';
  for (const t of (Array.isArray(p.tabs) ? p.tabs : [])) {   // wos121: categories, not old labels
    const c = document.createElement('span');
    c.className = 'chip';
    c.textContent = t;
    els.lbPills.appendChild(c);
  }
  els.lbCopy.classList.remove('copied');
  els.lbCopy.textContent = '📋 Copy to Clipboard';
  els.lbCopy.onclick = () => copyArt(p.art, els.lbCopy, true, p.id);
  // wos123: hand the piece to chat (chat/boot.js) — it signs in first if needed.
  if (els.lbSend) {
    els.lbSend.onclick = () => {
      if (window.FrostlineChat) window.FrostlineChat.shareArt({ id: p.id, title: p.title, art: p.art });
      else showToast('Chat is still loading — try again in a moment');
    };
  }
  // Size the type so the FIXED 17.5em bubble fits the modal. Wrap behavior is
  // scale-invariant (line width and bubble width share the em), so shrinking
  // the font never changes WHERE a line wraps — the render stays game-true.
  requestAnimationFrame(sizeLightboxGameView);
  els.lightbox.classList.add('open');
  saveSession();
}
function closeLightbox() {
  els.lightbox.classList.remove('open');
  delete els.lightbox.dataset.openId;
  saveSession();
}
els.lbClose.addEventListener('click', closeLightbox);
els.lightbox.addEventListener('click', (e) => { if (e.target === els.lightbox) closeLightbox(); });

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    if (els.lightbox.classList.contains('open')) closeLightbox();
    else if (sortIsOpen()) closeSortArt();                                                          // wos135
    else if (document.getElementById('cat-modal')?.classList.contains('open')) closeCatPicker();    // wos120
    else if (document.getElementById('tags-modal')?.classList.contains('open')) closeTagsManager();  // wos108
    else if (els.edit.classList.contains('open')) closeEdit();
    // auth modal is intentionally NOT closeable via Esc — only via X or correct password
  }
});

/* ============ wos113: one-tap flag-and-report (dialog removed) ============
 * One tap on the card 🚩 (public, unflagged): the card is marked flagged
 * INSTANTLY (optimistic) and the bug report files automatically through the
 * same submit-bug pipeline (piece id/title attached so the admin inbox can
 * jump to it), then save-flags action:'note' persists the flag. If the
 * report fails to send, the optimistic flag ROLLS BACK — preserving the
 * wos97 invariant that a flag never exists without a matching inbox entry. */
const QUICK_REPORT_REASON = 'Flagged by user';

// Update a card's flag chrome by data-id lookup — NOT captured node refs: a
// background refresh() can rebuild the grid mid-flight, which would leave
// captured refs pointing at detached nodes.
function applyFlagDom(id, noteText, flagged = true) {
  const card = els.grid.querySelector(`.card[data-id="${CSS.escape(id)}"]`);
  if (!card) return;
  card.classList.toggle('flagged', flagged);
  const box = card.querySelector('.flag-corner .box');
  const label = card.querySelector('.flag-corner .flag-label');
  const note = card.querySelector('.flag-note');
  if (box) box.textContent = flagged ? '🚩' : '';
  if (label) label.textContent = flagged ? ' flagged' : ' flag';
  if (note) note.value = flagged ? noteText : '';
}

async function quickReportArt(p) {
  // 1. Instant optimistic mark — the user's tap takes effect immediately.
  state.flags[p.id] = QUICK_REPORT_REASON;
  applyFlagDom(p.id, QUICK_REPORT_REASON);
  syncFlaggedTab();
  showToast('Reported — thank you');

  // 2. File the bug report automatically (same pipeline the dialog used).
  const artTitle = (p.title || 'Untitled').slice(0, 80);
  const description = '[Art report] ' + QUICK_REPORT_REASON + ' — “' + artTitle + '” (' + p.id + ')';
  const ctx = captureFeedbackContext();
  ctx.artId = p.id;
  ctx.artTitle = artTitle;
  ctx.reason = QUICK_REPORT_REASON;
  let filed = false;
  try {
    const res = await fetch(await fnUrl('submit-bug'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ description, reporter: null, context: ctx, artId: p.id, artTitle }),
    });
    filed = res.ok;
  } catch { filed = false; }

  if (filed) {
    // 3. Persist the flag (single 'note' call creates flag/<id>; never rejects).
    API.saveFlag(p.id, 'note', QUICK_REPORT_REASON);
  } else {
    // Roll the optimistic flag back — no flag without a matching inbox entry.
    delete state.flags[p.id];
    applyFlagDom(p.id, '', false);
    syncFlaggedTab();
    showToast('Could not send the report — try again');
  }
}
/* ============ end wos113 one-tap flag ============ */

/* ============ 08  Copy with NBSP ============ */
async function copyArt(text, btn, isLightbox, id) {
  // wos135: no copying 18+ art before the age check (the check opens instead)
  if (id) {
    const piece = state.merged.find((x) => x && x.id === id);
    if (piece && !showable(piece)) { askAge(); return; }
  }
  if (id) trackEvent('copy', id);   // anonymous most-copied counter (admin stats)
  const normalized = spacesToNbsp(text);
  try {
    await navigator.clipboard.writeText(normalized);
  } catch {
    // fallback
    const ta = document.createElement('textarea');
    ta.value = normalized;
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch {}
    ta.remove();
  }
  // wos120: a card footer is one tight row (Copy · thumbs-up · flag). The button
  // used to come back as "📋 Copy" (wider than the card's plain "Copy") and say
  // "✓ Copied!" in between (much wider) — either could push the flag onto a second
  // row on a phone. So: remember the button's REAL label the first time and put
  // exactly that back, and on a card keep the button the same width while it shows
  // "copied" (just the check mark; it is also green). The big lightbox button has
  // the room, so it still says "✓ Copied!".
  if (btn.dataset.label === undefined) btn.dataset.label = btn.textContent;
  clearTimeout(btn._copiedTimer);
  if (!isLightbox && !btn.classList.contains('copied')) {
    btn.style.minWidth = btn.getBoundingClientRect().width + 'px';
  }
  btn.classList.add('copied');
  btn.textContent = isLightbox ? '✓︎ Copied!' : '✓︎';
  if (!isLightbox) btn.setAttribute('aria-label', 'Copied');
  btn._copiedTimer = setTimeout(() => {
    btn.classList.remove('copied');
    btn.textContent = btn.dataset.label;
    btn.style.minWidth = '';
    btn.removeAttribute('aria-label');
  }, 1400);
}

/* wos123: the small set of gallery helpers the chat (chat/*.js) may use. */
window.FrostlineHost = {
  toast: (msg, ms) => showToast(msg, ms),
  closeMenu: () => closeDrawer(),       // chat opens from the menu (☰), which then closes
  copyArt: (text, btn) => copyArt(text, btn, true),
  hasPiece: (id) => state.merged.some((p) => p.id === id && !p.draft),
  openPiece: (id) => {
    const p = state.merged.find((x) => x.id === id && !x.draft);
    if (p) openLightbox(p);
    return !!p;
  },
  // wos124: the chat's 🎨 art drawer — published art (gallery order), the theme tabs
  // and this device's Favorites (newest first). Plain copies: the chat never edits art.
  // wos135: only what this device may see (18+ art once the age check is confirmed).
  listArt: () => (state.merged || [])
    .filter((p) => p && !p.draft && typeof p.art === 'string' && p.art && canSee(p))
    .map((p) => ({ id: p.id, title: p.title || '', art: p.art, tags: [...(p.tags || [])], tabs: (p.tabs || []).map(normTag) })),
  artTabs: () => TAGS.filter((t) => t !== 'all'),
  favoriteIds: () => likedIds().slice().reverse(),
  // wos135: 18+ art in chat. A chat art card stays covered unless this device has confirmed the
  // age check, or the card is exactly an All-ages piece as the gallery has it now — its id, its
  // text and its title (isAllAgesArt). Unknown art counts as 18+. The chat redraws on the
  // 'frostline:age' and 'frostline:library' events.
  adultOk: () => adultOk(),
  isAllAgesArt: (id, text, title) => isAllAgesArt(id, text, title),
  askAge: () => askAge(),
  hiddenArtCount: () => (adultOk() ? 0 : (state.merged || []).filter((p) => p && !p.draft && !canSee(p)).length),
};

/* ============ 09  Share bar ============ */
const SITE_URL = 'https://frostline-art.netlify.app';
/** wos127: copy the site's link (the header's share bar and Share Frostline in the menu). */
async function copySiteLink() {
  try { await navigator.clipboard.writeText(SITE_URL); return true; } catch { return false; }
}
els.shareBar.addEventListener('click', async () => {
  await copySiteLink();
  els.shareBar.classList.add('copied');
  const cta = els.shareBar.querySelector('.cta');
  const prev = cta.textContent;
  cta.textContent = '✓︎ Copied!';
  setTimeout(() => { cta.textContent = prev; els.shareBar.classList.remove('copied'); }, 1400);
});

/* ============ 10  Auth (7-tap unlock) ============ */
// The emblem gives NO visual feedback on tap (no spin, no cursor change) so it
// doesn't read as a button — a casual user can't tell the admin editor exists.
// Seven taps within 3s silently opens the password prompt.
let tapTimes = [];
els.snowflake.addEventListener('click', () => {
  const now = Date.now();
  tapTimes = tapTimes.filter((t) => now - t < 3000);
  tapTimes.push(now);
  if (tapTimes.length >= 7) {
    tapTimes = [];
    openAuth();
  }
});

function openAuth() {
  els.authError.textContent = '';
  els.authPassword.value = '';
  // Default the checkbox to ON — most users will want to stay unlocked, and
  // the lock button makes signing out a single tap.
  if (els.authRemember) {
    const remembered = (() => {
      try { return !!localStorage.getItem(REMEMBER_KEY); } catch { return false; }
    })();
    els.authRemember.checked = remembered || true;
  }
  els.auth.classList.add('open');
  setTimeout(() => els.authPassword.focus(), 50);
}
function closeAuth() { els.auth.classList.remove('open'); }
els.authClose.addEventListener('click', closeAuth);
// auth modal is intentionally NOT closeable by clicking the backdrop
els.authSubmit.addEventListener('click', submitAuth);
els.authPassword.addEventListener('keydown', (e) => { if (e.key === 'Enter') submitAuth(); });

async function submitAuth() {
  els.authError.textContent = '';
  const pw = els.authPassword.value;
  if (!pw) { els.authError.textContent = 'Enter the password'; return; }
  els.authSubmit.disabled = true;
  els.authSubmit.textContent = 'Unlocking…';
  const r = await API.authenticate(pw);
  els.authSubmit.disabled = false;
  els.authSubmit.textContent = 'Unlock';
  if (r.ok) {
    state.editor = true;
    state.password = pw;
    document.body.classList.add('editor');
    els.btnExport.disabled = false;
    // Persist the password if the user opted in.
    const remember = !!(els.authRemember && els.authRemember.checked);
    try {
      if (remember) localStorage.setItem(REMEMBER_KEY, pw);
      else localStorage.removeItem(REMEMBER_KEY);
    } catch { /* ignore quota errors */ }
    closeAuth();
    adoptEditorSessionAfterUnlock();   // wos111
    render();
    loadBugInbox();   // wos96: badge the inbox count for the session
  } else {
    els.authError.textContent = r.error || 'Wrong password';
  }
}

// Lock editor — drops the remembered password and returns to read-only mode
// without a page reload, so session state (scroll, search, etc.) is kept.
function lockEditor() {
  state.editor = false;
  state.password = null;
  document.body.classList.remove('editor');
  els.btnExport.disabled = true;
  try { localStorage.removeItem(REMEMBER_KEY); } catch {}
  // Re-render so per-card edit/delete buttons + flagged tab disappear.
  if (state.activeTag === '__flagged') state.activeTag = 'all';
  if (sortIsOpen()) sortModalEl().classList.remove('open');   // wos135: the review screen is the editor's
  render();
  showToast('Editor locked');
}
if (els.btnLock) {
  els.btnLock.addEventListener('click', () => {
    if (!state.editor) return;
    lockEditor();
  });
}

/* ============ 11  Add/Edit modal ============ */
let editing = null; // null = adding new

function openAdd() {
  editing = null;
  sheetAge = null;   // wos135: new art starts not sorted (shows as 18+) — set before setSubmitMode repaints
  const ownAge = document.getElementById('edit-age-own-input');
  if (ownAge) ownAge.checked = false;
  setSubmitMode(false);   // wos93: admin path unless openSubmit() flips it on
  els.editTitle.textContent = 'Add new art';
  els.editTitleInput.value = '';
  els.editTagsInput.value = '';
  sheetTabs = [];   // wos121: new art starts in no tab
  // wos35: new art defaults to Draft so the library only shows finished work
  // by default. Admin can untick to publish straight away.
  if (els.editDraftInput) els.editDraftInput.checked = true;
  syncStatusToggle();
  // Auto-prepare a blank canvas so the cursor / sketch view both work immediately.
  // wos92: start from EMPTY lines (not an NBSP-filled grid) so keyboard INSERT
  // typing doesn't widen the canvas per keystroke; the paint grid still shows
  // via display padding, and tap/drag pad cells on demand.
  const rows = WOS_DEFAULT_ROWS;
  els.editArtInput.value = Array(rows).fill('').join('\n');
  resetEditHistory(els.editArtInput.value);
  closeSaveSheet();
  resetBrushState();          // fresh canvas: nothing armed (safe). Toggling keeps it after.
  toggleDraw(true); // new art opens straight into the draw canvas (primary feature)
  runAudit();
  renderSketch();
  els.edit.classList.add('open');
  // After the modal is open, see if a draft is waiting for this target.
  tryRestoreDraft();
  // Modal just became visible; refresh the dynamic group label with real rects.
  requestAnimationFrame(refreshGroupLabel);
}
/* wos42: status toggle (Draft / Published) in the save sheet.
   The buttons drive the hidden #edit-draft-input checkbox, which the
   save handler already reads — so this is purely UI. */
function syncStatusToggle() {
  const isDraft = els.editDraftInput ? !!els.editDraftInput.checked : false;
  const opts = document.querySelectorAll('.status-opt');
  for (const o of opts) {
    const on = (o.dataset.status === 'draft') === isDraft;
    o.classList.toggle('active', on);
    o.setAttribute('aria-pressed', String(on));
  }
  syncSheetCats();   // wos120: the "drafts don't show in tabs" note follows the status
}
for (const opt of document.querySelectorAll('.status-opt')) {
  opt.addEventListener('click', () => {
    if (!els.editDraftInput) return;
    els.editDraftInput.checked = (opt.dataset.status === 'draft');
    syncStatusToggle();
  });
}

function openEdit(p) {
  editing = p;
  sheetAge = sheetAgeOf(p);   // wos135: its All ages / 18+ marker (none = not sorted)
  const ownAge = document.getElementById('edit-age-own-input');
  if (ownAge) ownAge.checked = p.adult === true;
  setSubmitMode(false);   // wos93: admin path unless openSubmitEdit() flips it on
  els.editTitle.textContent = 'Edit art';
  els.editTitleInput.value = p.title || '';
  els.editTagsInput.value = (p.tags || []).join(', ');
  sheetTabs = Array.isArray(p.tabs) ? [...new Set(p.tabs.map(normTag).filter(Boolean))] : [];   // wos121
  if (els.editDraftInput) els.editDraftInput.checked = !!p.draft;
  syncStatusToggle();
  els.editArtInput.value = p.art || '';
  resetEditHistory(p.art || '');
  closeSaveSheet();
  resetBrushState();
  toggleDraw(true); // wos45: existing art also opens straight into Draw mode
  runAudit();
  renderSketch();
  els.edit.classList.add('open');
  tryRestoreDraft();
  requestAnimationFrame(refreshGroupLabel);
}
function closeEdit() {
  els.edit.classList.remove('open');
  els.edit.classList.remove('drawing');
  els.edit.classList.remove('typing');
  setSubmitMode(false);   // wos93
  closeSaveSheet();
}
els.editClose.addEventListener('click', () => closeEdit());
els.editCancel.addEventListener('click', () => closeEdit());

/* ===== Autosave drafts =====================================================
 * The editor writes the in-progress piece to localStorage on every edit so a
 * pull-to-refresh, accidental close, or device kill never loses Codi's work.
 * Drafts are keyed by piece id (or "new" for a brand-new piece). On open, if a
 * draft exists for the target, we silently restore it and show a small
 * "Restored draft" indicator with a Discard action. Saving successfully or
 * confirming a discard clears the draft.
 */
const DRAFT_KEY = 'frostline:drafts:v1';
function loadDrafts() {
  try { return JSON.parse(localStorage.getItem(DRAFT_KEY) || '{}'); }
  catch { return {}; }
}
function saveDrafts(d) {
  try { localStorage.setItem(DRAFT_KEY, JSON.stringify(d)); } catch {}
}
function draftKey() {
  // editing.id when editing existing, "new" when adding
  return editing && editing.id ? `edit:${editing.id}` : 'new';
}
function readDraft() {
  return loadDrafts()[draftKey()] || null;
}
function writeDraft() {
  if (!els.edit.classList.contains('open')) return;
  const d = loadDrafts();
  d[draftKey()] = {
    title: els.editTitleInput.value,
    tags: els.editTagsInput.value,
    tabs: sheetTabs.slice(),   // wos121
    art: els.editArtInput.value,
    ts: Date.now(),
  };
  saveDrafts(d);
  showSavedIndicator();
}
function clearDraft() {
  const d = loadDrafts();
  delete d[draftKey()];
  saveDrafts(d);
}
const debouncedAutosave = debounce(writeDraft, 400);

let _indicatorTimer = null;
function showSavedIndicator() {
  const ind = document.getElementById('autosave-indicator');
  if (!ind) return;
  ind.textContent = 'Draft saved';
  ind.classList.add('show');
  clearTimeout(_indicatorTimer);
  _indicatorTimer = setTimeout(() => ind.classList.remove('show'), 1400);
}
function showRestoredIndicator() {
  const ind = document.getElementById('autosave-indicator');
  if (!ind) return;
  ind.innerHTML = 'Restored draft · <button type="button" class="draft-discard-btn">Discard</button>';
  ind.classList.add('show');
  const btn = ind.querySelector('.draft-discard-btn');
  if (btn) btn.addEventListener('click', () => {
    if (!confirm('Discard the restored draft and start fresh?')) return;
    clearDraft();
    // re-open with the original target
    if (editing) openEdit(editing); else openAdd();
    ind.classList.remove('show');
  });
  clearTimeout(_indicatorTimer);
  _indicatorTimer = setTimeout(() => ind.classList.remove('show'), 6000);
}

// Apply draft (if any) to the open editor; returns true if applied.
function tryRestoreDraft() {
  const d = readDraft();
  if (!d) return false;
  // Don't restore if the draft is identical to what's already loaded. (A draft saved
  // before wos121 has no `tabs`: it then leaves the tab choice as it is.)
  const draftTabs = Array.isArray(d.tabs) ? d.tabs : sheetTabs;
  if (d.title === els.editTitleInput.value &&
      d.tags === els.editTagsInput.value &&
      sameList(draftTabs, sheetTabs) &&
      d.art === els.editArtInput.value) return false;
  els.editTitleInput.value = d.title || '';
  els.editTagsInput.value = d.tags || '';
  sheetTabs = draftTabs.slice();
  els.editArtInput.value = d.art || '';
  resetEditHistory(d.art || '');
  runAudit();
  renderSketch();
  showRestoredIndicator();
  return true;
}

// Wire autosave to every input the editor exposes.
['editTitleInput', 'editTagsInput', 'editArtInput'].forEach((k) => {
  const el = els[k];
  if (el) el.addEventListener('input', debouncedAutosave);
});
// Save once more on the way out (covers pagehide / visibilitychange too).
window.addEventListener('pagehide', () => { if (els.edit.classList.contains('open')) writeDraft(); });
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'hidden' && els.edit.classList.contains('open')) writeDraft();
});
els.edit.addEventListener('click', (e) => {
  // Intentionally NOT closing on backdrop click — prevents accidental exit.
});
els.btnAdd.addEventListener('click', openAdd);

// Draw toggle — flips the canvas between type and paint without leaving the view
const drawToggleBtn = document.getElementById('draw-toggle');
if (drawToggleBtn) drawToggleBtn.addEventListener('click', () => toggleDraw(!isSketchMode()));
function ensureBlankCanvas() {
  // Make sure the textarea has a paintable 27×12 NBSP grid for sketch mode.
  // Called when entering Sketch mode with an empty textarea.
  if (els.editArtInput.value && els.editArtInput.value.trim()) return;
  // wos92: start from EMPTY lines (not an NBSP-filled grid) so keyboard INSERT
  // typing doesn't widen the canvas per keystroke; the paint grid still shows
  // via display padding, and tap/drag pad cells on demand.
  const rows = WOS_DEFAULT_ROWS;
  els.editArtInput.value = Array(rows).fill('').join('\n');
  lastEditSnapshot = els.editArtInput.value;
  resetEditHistory(els.editArtInput.value);
  runAudit();
}

/* wos30: the editor is ALWAYS in the unified `.drawing` workspace layout;
 * this only switches the INPUT sub-mode. on=true -> draw-input (paint the
 * canvas). on=false -> type-input (`.typing`: keyboard into the text box).
 * Brush state is NOT reset here (resetBrushState handles that once per open),
 * so flipping Type<->Draw keeps whatever you had selected. */
function toggleDraw(on) {
  const drawing = !!on;
  els.edit.classList.add('drawing');
  els.edit.classList.toggle('typing', !drawing);
  const btn = document.getElementById('draw-toggle');
  if (btn) {
    btn.classList.toggle('active', drawing);
    btn.setAttribute('aria-checked', drawing ? 'true' : 'false');
  }
  const txt = document.getElementById('draw-toggle-text');
  if (txt) txt.textContent = drawing ? '✏ Draw' : '⌨ Type';
  if (drawing) {
    ensureBlankCanvas();
    renderSketch(true);
    updateBrushChip();
    // wos82 typeable canvas: seat the text cursor at the top-left and hand focus
    // to the hidden keyboard proxy so you can type on the canvas immediately —
    // no separate "Type" mode to switch into.
    placeCursorAt(0, 0);
    focusTypeProxy();
  } else if (els.editArtInput) {
    // entering type-input: hand focus to the text box for keyboard entry, with
    // the caret at the very start (row 0, col 0) and scrolled to the top. The
    // blank canvas is a full 12-row × 30-NBSP block, so the textarea's default
    // end-caret would otherwise land in the bottom-right cell and scroll the
    // view to the bottom — the "cursor starts at the bottom" bug.
    setTimeout(() => {
      try {
        els.editArtInput.focus();
        els.editArtInput.setSelectionRange(0, 0);
        els.editArtInput.scrollTop = 0;
        els.editArtInput.scrollLeft = 0;
      } catch {}
    }, 0);
  }
}

/* Reset the paint brush to a clean, safe state. Called once per editor open
 * (NOT on every toggle) so a fresh canvas starts with nothing armed, while
 * flipping Type<->Draw preserves whatever brush you had selected. */
function resetBrushState() {
  activeBrush = null;
  eraserOn = false;
  canvasMode = true;
  selectMode = false;     // wos36: leave Select mode on a fresh open
  clearSelection();
  if (els.sketchSelect) updateSelectChip();
  if (els.sketchEraser) els.sketchEraser.classList.remove('active');
  if (els.charPalette) els.charPalette.querySelectorAll('.palette-btn.brush-active').forEach((b) => b.classList.remove('brush-active'));
  if (els.favoritesBar) els.favoritesBar.querySelectorAll('.fav-slot.brush-active').forEach((b) => b.classList.remove('brush-active'));
  updateBrushChip();
}

function updateWidthMeter(text) {
  if (!els.widthMeter) return;
  const m = els.widthMeter;
  m.hidden = false;
  const r = wosClassifyWidth(text);
  m.classList.remove('safe', 'warn', 'fail');
  m.classList.add(r.level);
  if (els.widthVal) els.widthVal.textContent = r.width.toFixed(1);
  if (els.widthHint) {
    els.widthHint.textContent =
      r.level === 'fail' ? `⛔ exceeds ${WOS_HARD_LIMIT}-col cap` :
      r.level === 'warn' ? `⚠ warn zone (cap ${WOS_HARD_LIMIT})` :
      '';
  }
}

const runAudit = () => {
  const text = els.editArtInput.value;
  if (els.editPreview) {
    els.editPreview.textContent = text;
    requestAnimationFrame(() => fitArt(els.editPreview.parentElement, els.editPreview, 16));
  }
  updateWidthMeter(text);
  const issues = auditArt(text);
  if (!issues.length) {
    els.editAudit.innerHTML = '';
    return;
  }
  els.editAudit.innerHTML = issues.map((i) =>
    `<div class="audit-line ${i.level}">
       <span class="glyph">${i.level === 'warn' ? '!' : '×'}</span>
       <span>${i.msg}</span>
     </div>`,
  ).join('');
};
els.editArtInput.addEventListener('input', runAudit);

/* ============ 12  Character palette + favorites ============ */
const FAVORITES_KEY = 'frostline:favorites';

function loadFavorites() {
  try {
    const arr = JSON.parse(localStorage.getItem(FAVORITES_KEY) || '[]');
    return Array.isArray(arr) ? arr.slice(0, 10) : [];
  } catch { return []; }
}
function saveFavorites(arr) {
  localStorage.setItem(FAVORITES_KEY, JSON.stringify(arr.slice(0, 10)));
}

function insertAtCursor(ch) {
  const ta = els.editArtInput;
  ta.focus();
  const start = ta.selectionStart;
  const end = ta.selectionEnd;
  const before = ta.value.slice(0, start);
  const after = ta.value.slice(end);
  ta.value = before + ch + after;
  const pos = start + ch.length;
  ta.setSelectionRange(pos, pos);
  runAudit();
  renderSketch();
}

/* ============ 12.5  Sketch view ============ */
let activeBrush = null;   // wos27: no default brush — user must pick one to paint
let eraserOn = false;
let canvasMode = true;    // wos27: true = Canvas mode (taps don't paint); false = Drawing/Input
const editHistory = [];      // wos49: stack of POST-edit art-string snapshots (top = current state)
const redoHistory = [];      // stack of states popped by undo (redo)
const EDIT_HISTORY_MAX = 200;
let editHistorySuspend = false;
let lastEditSnapshot = '';
let strokeStartSnapshot = null; // captured at pointerdown / touchstart
let grabStartSnapshot = null;   // captured at grab start
let lastTouchAt = 0;            // ms timestamp of most recent touch event

// wos49: free-form canvas caps — generous so users almost never hit them, but
// finite so a runaway gesture can't create a 100,000-row canvas.
const FREEFORM_MAX_ROWS = 50;
const FREEFORM_MAX_COLS = 80;

function syncHistoryButtons() {
  if (els.sketchUndo) els.sketchUndo.disabled = editHistory.length < 2;
  if (els.sketchRedo) els.sketchRedo.disabled = redoHistory.length < 1;
}
// wos49: push the CURRENT (post-edit) value onto history. Undo pops the top
// to revert to the previous edit's snapshot. This makes undo granular per
// keystroke (input event) and per paint stroke (pointerdown..pointerup).
function pushEditHistory() {
  if (editHistorySuspend) return;
  const v = els.editArtInput.value;
  if (editHistory.length && editHistory[editHistory.length - 1] === v) return;
  editHistory.push(v);
  if (editHistory.length > EDIT_HISTORY_MAX) editHistory.shift();
  redoHistory.length = 0;
  lastEditSnapshot = v;
  syncHistoryButtons();
}
function resetEditHistory(v) {
  editHistory.length = 0;
  redoHistory.length = 0;
  editHistory.push(v || '');
  lastEditSnapshot = v || '';
  syncHistoryButtons();
}
function undoEdit() {
  if (editHistory.length < 2) return;
  // wos49: pop the CURRENT state, expose the previous one. Symmetric model.
  const current = editHistory.pop();
  redoHistory.push(current);
  const prev = editHistory[editHistory.length - 1];
  editHistorySuspend = true;
  els.editArtInput.value = prev;
  lastEditSnapshot = prev;
  editHistorySuspend = false;
  renderSketch(true);
  runAudit();
  syncHistoryButtons();
}
function redoEdit() {
  if (!redoHistory.length) return;
  const next = redoHistory.pop();
  editHistory.push(next);
  editHistorySuspend = true;
  els.editArtInput.value = next;
  lastEditSnapshot = next;
  editHistorySuspend = false;
  renderSketch(true);
  runAudit();
  syncHistoryButtons();
}

/* wos27: Canvas/Drawing mode + no-default-brush.
 *   canvasMode true  → "Canvas mode": taps don't paint (long-press grab-move
 *                      and scrolling still work, so you can rearrange/look
 *                      without dropping unwanted characters).
 *   canvasMode false → "Drawing/Input mode": taps paint activeBrush (or erase).
 * The chip (#sketch-active-char) is the toggle button between the two. Picking
 * a palette char selects it AND drops you into Drawing mode so you can paint
 * right away. */
function canPaint() {
  return !canvasMode && (eraserOn || !!activeBrush);
}

function updateBrushChip() {
  const chip = els.sketchActiveChar;
  if (!chip) return;
  chip.classList.toggle('canvas-mode', canvasMode);
  chip.classList.toggle('eraser', !canvasMode && eraserOn);
  chip.classList.toggle('empty', !canvasMode && !eraserOn && !activeBrush);
  if (canvasMode) {
    chip.textContent = '✋';
    chip.title = 'Canvas mode — tap to switch to Drawing';
    chip.setAttribute('aria-pressed', 'false');
  } else if (eraserOn) {
    chip.textContent = '⌫';
    chip.title = 'Drawing mode (eraser) — tap to switch to Canvas';
    chip.setAttribute('aria-pressed', 'true');
  } else if (activeBrush) {
    chip.textContent = activeBrush;
    chip.title = 'Drawing mode — tap to switch to Canvas';
    chip.setAttribute('aria-pressed', 'true');
  } else {
    chip.textContent = '·';
    chip.title = 'Pick a character from the palette to draw';
    chip.setAttribute('aria-pressed', 'true');
  }
}

function toggleCanvasMode() {
  canvasMode = !canvasMode;
  updateBrushChip();
}

function setActiveBrush(ch) {
  activeBrush = ch;
  eraserOn = false;     // choosing a paint char clears the eraser
  canvasMode = false;   // ...and enters Drawing mode so you can paint immediately
  if (els.sketchEraser) els.sketchEraser.classList.remove('active');
  updateBrushChip();
  // Highlight the matching palette button so the user can see what's selected.
  if (els.charPalette) {
    for (const b of els.charPalette.querySelectorAll('.palette-btn')) {
      b.classList.toggle('brush-active', b.dataset.char === ch);
    }
  }
  if (els.favoritesBar) {
    for (const b of els.favoritesBar.querySelectorAll('.fav-slot')) {
      b.classList.toggle('brush-active', b.textContent === ch);
    }
  }
}

function setEraser(on) {
  eraserOn = !!on;
  if (eraserOn) canvasMode = false;   // eraser is a Drawing-mode tool
  if (els.sketchEraser) els.sketchEraser.classList.toggle('active', eraserOn);
  updateBrushChip();
}

/* wos28: the canvas renders each line as ONE continuous text node — so the
 * browser shapes it and picks fonts exactly like the card's
 * <pre class="art-render"> does. The old per-<span>-per-character structure
 * forced isolated shaping/fallback on every glyph, which is why the editor
 * never matched the card. Hit-testing is now geometry-based (measureLineCells
 * + cellFromPoint) so painting still targets the right cell on a proportional
 * font. */
let gridW = 0, gridH = 0;   // current canvas dimensions (cols, rows)
let overlayEl = null;       // drop-target highlight layer (grab-move)

function lineModelText(rawLine) {
  // Pad the model line to gridW NBSPs for DISPLAY only (never written back to
  // the model) so the whole grid stays paintable to the right of the art.
  const gs = (rawLine != null) ? graphemes(rawLine) : [];
  while (gs.length < gridW) gs.push(' ');
  return gs.join('');
}
function buildLineEl(y, rawLine) {
  const lineEl = document.createElement('div');
  lineEl.className = 'sketch-line';
  lineEl.dataset.y = y;
  lineEl.textContent = lineModelText(rawLine);
  lineEl._cells = null; // lazy boundary cache (x offsets relative to the line)
  return lineEl;
}
function renderLine(y) {
  const lineEl = els.sketchView.children[y];
  if (!lineEl || !lineEl.classList.contains('sketch-line')) return;
  const lines = els.editArtInput.value.split('\n');
  lineEl.textContent = lineModelText(lines[y]);
  lineEl._cells = null; // glyph widths shift on a proportional font — re-measure lazily
}
function ensureOverlay() {
  overlayEl = document.createElement('div');
  overlayEl.className = 'sketch-overlay';
  els.sketchView.appendChild(overlayEl);
  renderWrapGuides();
}
// wos49: thin vertical guides at WoS safe / hard wrap boundaries so users
// see where their art will wrap in the WoS chat bubble — visual cue only,
// never blocks input. Reference width is measured from a hidden 34×'o' line
// so the guide position is content-independent (matches the "average char"
// row, regardless of what the user actually typed).
let _wrapGuideRefCache = null;
function measureWrapGuideRef() {
  const probe = document.createElement('div');
  probe.className = 'sketch-line';
  probe.style.visibility = 'hidden';
  probe.style.position = 'absolute';
  probe.style.top = '-9999px';
  probe.style.whiteSpace = 'pre';
  probe.textContent = 'o'.repeat(WOS_HARD_LIMIT);
  els.sketchView.appendChild(probe);
  const w = probe.getBoundingClientRect().width;
  probe.remove();
  return w / WOS_HARD_LIMIT;
}
function renderWrapGuides() {
  if (!overlayEl || !els.sketchView) return;
  overlayEl.querySelectorAll('.sketch-wrap-guide').forEach(g => g.remove());
  const firstLine = els.sketchView.querySelector('.sketch-line');
  if (!firstLine) return;
  if (!_wrapGuideRefCache) _wrapGuideRefCache = measureWrapGuideRef();
  const refWidth = _wrapGuideRefCache;
  if (!refWidth) return;
  const viewRect = els.sketchView.getBoundingClientRect();
  const offsetX = firstLine.getBoundingClientRect().left - viewRect.left;
  const safePx = offsetX + (WOS_SAFE_WIDTH * refWidth);
  const hardPx = offsetX + (WOS_HARD_LIMIT * refWidth);
  const make = (cls, px) => {
    const g = document.createElement('div');
    g.className = 'sketch-wrap-guide ' + cls;
    g.style.left = px + 'px';
    g.setAttribute('aria-hidden', 'true');
    overlayEl.appendChild(g);
  };
  make('safe', safePx);
  make('hard', hardPx);
}

function renderSketch(force) {
  if (!els.sketchView) return;
  if (!force && !isSketchMode()) return;
  const text = els.editArtInput.value;
  els.sketchView.innerHTML = '';
  // wos49: free-form input — render at least an empty row so first tap lands
  // somewhere. Expand to fit existing content; cap at FREEFORM_MAX_ROWS.
  const lines = text ? text.split('\n') : [''];
  let actualWidest = 0;
  for (const l of lines) actualWidest = Math.max(actualWidest, graphemeCount(l));
  gridW = Math.max(WOS_DEFAULT_COLS, actualWidest);
  gridH = Math.min(FREEFORM_MAX_ROWS, Math.max(WOS_DEFAULT_ROWS, lines.length));
  for (let y = 0; y < gridH; y++) {
    els.sketchView.appendChild(buildLineEl(y, lines[y] != null ? lines[y] : ''));
  }
  ensureOverlay();
  // wos36: the overlay was just rebuilt empty — restore selection highlight.
  if (selectMode && selection.size) renderSelectionHighlight();
  // wos82: the view was wiped, taking the cursor box with it — re-place it.
  // Guard on `.drawing` (set the moment the canvas is active) rather than
  // `.open`, since openAdd renders once more before it adds the `.open` class.
  if (els.edit && els.edit.classList.contains('drawing')) positionCursor();
}

function replaceCharAt(y, x) {
  // Note: this does NOT push history per-call. History is pushed once at
  // stroke start (pointerdown / touchstart) so a drag = one undo, not many.
  const text = els.editArtInput.value;
  const lines = text.split('\n');
  while (y >= lines.length) lines.push('');
  if (x < 0) return;
  const gs = graphemes(lines[y]);
  while (gs.length < x) gs.push('\u00A0');
  // Paint exactly ONE grapheme into the cell. A multi-character brush (a whole
  // kaomoji face, a bracket pair, an eye like "\u25DC\u25DD") would otherwise drop several
  // characters into one slot and shove the rest of the row to the right \u2014 the
  // user wants a stroke to replace the cell it lands on, not insert into it.
  // Stamp the FULL brush across consecutive cells. The brush may be a single
  // char or a multi-char face/kaomoji; EVERY grapheme must land so faces print
  // whole instead of just their first character. The eraser is one blank cell.
  const brush = eraserOn ? ['\u00A0'] : graphemes(activeBrush);
  if (!brush.length) return;
  // Cheap no-op guard when repainting the same single char (keeps drags light).
  if (brush.length === 1 && x < gs.length && gs[x] === brush[0]) return;
  for (let i = 0; i < brush.length; i++) {
    const col = x + i;
    while (gs.length <= col) gs.push('\u00A0');
    gs[col] = brush[i];
  }
  lines[y] = gs.join('');
  editHistorySuspend = true; // avoid the input listener pushing history
  els.editArtInput.value = lines.join('\n');
  editHistorySuspend = false;
  lastEditSnapshot = els.editArtInput.value;

  // wos28: a paint can shift glyph widths across the rest of the row on a
  // proportional font, so re-render the whole affected line (cheap) instead
  // of mutating one cell in place.
  // wos29: a multi-grapheme brush pushing past the current gridW would leave
  // other rows with stale padding — full re-render so gridW + every line's
  // padding recompute together.
  // wos49: free-form input — when paint lands in a new row (y >= gridH) or
  // pushes a row beyond gridW, the per-line update has no element to write
  // to. Force a full re-render so the new cell becomes part of the grid and
  // future taps in that region work too.
  const newRowLen = graphemes(lines[y]).length;
  const grewBeyondGrid = (y >= gridH) || (lines.length > gridH) || (newRowLen > gridW);
  if (grewBeyondGrid || (brush.length > 1 && newRowLen > gridW)) renderSketch(true);
  else renderLine(y);
  runAudit();
}

function startStroke() {
  // wos49: snapshot pre-stroke value but DON'T push history yet — the push
  // happens at endStroke once the stroke is complete, so the snapshot at
  // history's top is the POST-stroke state (granular per-stroke undo).
  strokeStartSnapshot = els.editArtInput.value;
}
function endStroke() {
  paintActive = false;
  if (strokeStartSnapshot !== null && strokeStartSnapshot !== els.editArtInput.value) {
    pushEditHistory();
    // wos84: paints/tap-placements set editArtInput.value programmatically (the
    // native 'input' event is suppressed), so the input-driven autosave never
    // fires. Schedule a draft write here so click-placed / dragged art survives
    // an in-modal Close/Cancel (which don't trigger pagehide/visibilitychange).
    debouncedAutosave();
  }
  strokeStartSnapshot = null;
}

/* ---- Canvas gestures: tap/drag to paint, long-press to grab & move ----
 * One unified model so the gestures never fight:
 *   quick tap           -> paint one cell with the active brush
 *   drag                -> paint a stroke
 *   long-press (~450ms) -> GRAB the character under the finger, drag it, and
 *                          release to DROP it in a new cell (origin left blank,
 *                          so it MOVES rather than copies).
 * Painting is deferred until we know it is not a long-press, so grabbing a
 * character never paints over it first. */
let paintActive = false;
let gesturePending = null;   // {y,x,clientX,clientY} captured at down
let grabState = null;        // {ch, fromY, fromX} while a character is held
let grabGhostEl = null;      // floating chip that follows the finger
let grabHoldTimer = null;
const GRAB_HOLD_MS = 450;

function measureLineCells(lineEl) {
  // Cache each grapheme cell as {left,right} pixel offsets RELATIVE to the
  // line element, so the cache survives canvas scrolling. Recomputed lazily
  // after any edit (renderLine nulls _cells).
  if (lineEl._cells) return lineEl._cells;
  const node = lineEl.firstChild;
  const cells = [];
  if (node && node.nodeType === 3) {
    const lineLeft = lineEl.getBoundingClientRect().left;
    const gs = graphemes(node.nodeValue);
    const range = document.createRange();
    let cu = 0;
    for (let i = 0; i < gs.length; i++) {
      const len = gs[i].length;
      range.setStart(node, cu);
      range.setEnd(node, cu + len);
      const r = range.getBoundingClientRect();
      cells.push({ left: r.left - lineLeft, right: r.right - lineLeft });
      cu += len;
    }
  }
  lineEl._cells = cells;
  return cells;
}
// wos28/49: pixel -> {y,x} grid cell by geometry. Free-form: extrapolates
// beyond rendered grid bounds (right of last cell, below last row) so taps
// in empty space create new cells. Bounded by FREEFORM_MAX_ROWS/COLS.
function cellFromPoint(cx, cy) {
  const view = els.sketchView;
  if (!view || gridH === 0) return null;
  // Walk children: collect first/last row and detect exact-Y hit.
  let lineEl = null;
  let firstRowEl = null;
  let lastRowEl = null;
  let rowHeight = 0;
  for (let y = 0; y < gridH; y++) {
    const el = view.children[y];
    if (!el || !el.classList || !el.classList.contains('sketch-line')) continue;
    if (!firstRowEl) firstRowEl = el;
    lastRowEl = el;
    const r = el.getBoundingClientRect();
    if (!rowHeight && r.height) rowHeight = r.height;
    if (cy >= r.top && cy <= r.bottom) { lineEl = el; break; }
  }
  // FREE-FORM Y: tap below the last row extrapolates to a new row index.
  if (!lineEl && lastRowEl) {
    const lastRect = lastRowEl.getBoundingClientRect();
    if (cy > lastRect.bottom && rowHeight > 0) {
      const extra = Math.floor((cy - lastRect.bottom) / rowHeight) + 1;
      const newY = (+lastRowEl.dataset.y) + extra;
      if (newY >= FREEFORM_MAX_ROWS) return null;
      return { y: newY, x: cellXFromPoint(lastRowEl, cx) };
    }
    if (firstRowEl) {
      const firstRect = firstRowEl.getBoundingClientRect();
      if (cy < firstRect.top) lineEl = firstRowEl;
    }
  }
  if (!lineEl) return null;
  const y = +lineEl.dataset.y;
  return { y, x: cellXFromPoint(lineEl, cx) };
}
// Compute the column index for a given pixel x on a specific line element.
// Free-form: returns indices beyond cells.length-1 when cx is right of the
// last rendered cell, using the cell width as the extrapolation step.
function cellXFromPoint(lineEl, cx) {
  const cells = measureLineCells(lineEl);
  if (!cells.length) return 0;
  const lineRect = lineEl.getBoundingClientRect();
  const cxRel = cx - lineRect.left;
  if (cxRel < cells[0].left) return 0;
  const lastCell = cells[cells.length - 1];
  if (cxRel >= lastCell.right) {
    const cellWidth = (lastCell.right - lastCell.left) || 12;
    const extra = Math.floor((cxRel - lastCell.right) / cellWidth) + 1;
    const newX = cells.length - 1 + extra;
    return Math.min(FREEFORM_MAX_COLS - 1, newX);
  }
  let lo = 0, hi = cells.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (cxRel < cells[mid].left) hi = mid - 1;
    else if (cxRel >= cells[mid].right) lo = mid + 1;
    else return mid;
  }
  return Math.min(cells.length - 1, Math.max(0, lo));
}
function cellContent(y, x) {
  const lines = els.editArtInput.value.split('\n');
  if (y < 0 || y >= lines.length) return '\u00A0';
  const gs = graphemes(lines[y]);
  return (x >= 0 && x < gs.length) ? gs[x] : '\u00A0';
}
function isBlankCell(ch) {
  return ch === undefined || ch === '' || ch === '\u00A0' || ch === ' ';
}

// Write a single grapheme into one cell (model + DOM in place). Used by grab/move.
function writeCell(y, x, ch) {
  if (x < 0 || y < 0) return;
  const lines = els.editArtInput.value.split('\n');
  while (y >= lines.length) lines.push('');
  const gs = graphemes(lines[y]);
  while (gs.length <= x) gs.push('\u00A0');
  gs[x] = ch;
  lines[y] = gs.join('');
  editHistorySuspend = true;
  els.editArtInput.value = lines.join('\n');
  editHistorySuspend = false;
  lastEditSnapshot = els.editArtInput.value;
  renderLine(y);
  runAudit();
}

/* wos36: precise SELECTION mode. selectMode ON => taps/box-drags build a set
 * of exactly the cells the user wants; long-press a selected cell drags ONLY
 * those. Gives full control so you never drag "half a gun" attached to a cat. */
let selectMode = false;
let selection = new Set();   // "y,x" keys of currently-selected cells
let marqueeActive = false;   // true while dragging a selection box

/* Find the connected 2D shape of non-blank cells that includes the pressed
 * cell — 4-way (orthogonal only) so corner-touching neighbors are left behind.
 * Used by the quick long-press grab when NOT in Select mode. Returns null if
 * the pressed cell is itself blank. */
function findShape(startY, startX) {
  const lines = els.editArtInput.value.split('\n');
  if (startY < 0 || startY >= lines.length) return null;
  const lineGS = lines.map(graphemes);
  if (startX < 0 || startX >= lineGS[startY].length || isBlankCell(lineGS[startY][startX])) return null;
  const visited = new Set();
  const cells = [];
  const stack = [[startY, startX]];
  let minY = startY, maxY = startY, minX = startX, maxX = startX;
  // 4-way neighbors only — diagonals were dragging unrelated chars along.
  const NEIGHBORS = [[-1, 0], [1, 0], [0, -1], [0, 1]];
  while (stack.length) {
    const [y, x] = stack.pop();
    const key = y + ',' + x;
    if (visited.has(key)) continue;
    if (y < 0 || y >= lineGS.length) continue;
    const row = lineGS[y];
    if (x < 0 || x >= row.length || isBlankCell(row[x])) continue;
    visited.add(key);
    cells.push({ y: y, x: x, ch: row[x] });
    if (y < minY) minY = y;
    if (y > maxY) maxY = y;
    if (x < minX) minX = x;
    if (x > maxX) maxX = x;
    for (const [dy, dx] of NEIGHBORS) stack.push([y + dy, x + dx]);
  }
  return {
    cells: cells, minY: minY, maxY: maxY, minX: minX, maxX: maxX,
    pressDY: startY - minY,
    pressDX: startX - minX,
  };
}

// wos28: grab-move highlight uses an absolutely-positioned overlay layer
// (there are no per-cell elements to add a class to anymore). Each target
// cell is drawn as a box positioned from the measured grapheme rect.
function clearDropTarget() {
  if (overlayEl) overlayEl.innerHTML = '';
}
// Draw one overlay box over grid cell (ny,nx) with the given class. Shared by
// the drop-target preview, the selection highlight, and the marquee preview.
function overlayCellBox(ny, nx, cls) {
  if (!overlayEl) return;
  const view = els.sketchView;
  if (ny < 0 || ny >= gridH || nx < 0 || nx >= gridW) return;
  const lineEl = view.children[ny];
  if (!lineEl || !lineEl.classList || !lineEl.classList.contains('sketch-line')) return;
  const cells = measureLineCells(lineEl);
  if (nx >= cells.length) return;
  const cell = cells[nx];
  const viewRect = view.getBoundingClientRect();
  const lineRect = lineEl.getBoundingClientRect();
  const sl = view.scrollLeft, st = view.scrollTop;
  const box = document.createElement('div');
  box.className = cls;
  box.style.left = ((lineRect.left - viewRect.left) + sl + cell.left) + 'px';
  box.style.top = ((lineRect.top - viewRect.top) + st) + 'px';
  box.style.width = Math.max(2, cell.right - cell.left) + 'px';
  box.style.height = lineRect.height + 'px';
  overlayEl.appendChild(box);
}
function highlightDropShape(shape, releaseY, releaseX) {
  clearDropTarget();
  if (!overlayEl) return;
  const newMinY = releaseY - shape.pressDY;
  const newMinX = releaseX - shape.pressDX;
  for (const c of shape.cells) {
    overlayCellBox(newMinY + (c.y - shape.minY), newMinX + (c.x - shape.minX), 'sketch-drop');
  }
}

/* ---- wos36 selection helpers ---- */
function clearSelection() {
  selection.clear();
  marqueeActive = false;
  if (overlayEl) overlayEl.innerHTML = '';
}
// Re-draw the persistent highlight for every selected cell.
function renderSelectionHighlight() {
  if (!overlayEl) return;
  overlayEl.innerHTML = '';
  if (!selectMode) return;
  for (const key of selection) {
    const [y, x] = key.split(',').map(Number);
    overlayCellBox(y, x, 'sketch-selected');
  }
}
// While dragging a box: show the current selection plus a preview of the
// non-blank cells the box currently covers.
function renderMarquee(aY, aX, bY, bX) {
  if (!overlayEl) return;
  overlayEl.innerHTML = '';
  for (const key of selection) {
    const [y, x] = key.split(',').map(Number);
    overlayCellBox(y, x, 'sketch-selected');
  }
  const y0 = Math.min(aY, bY), y1 = Math.max(aY, bY);
  const x0 = Math.min(aX, bX), x1 = Math.max(aX, bX);
  const lineGS = els.editArtInput.value.split('\n').map(graphemes);
  for (let y = y0; y <= y1; y++) {
    for (let x = x0; x <= x1; x++) {
      if (lineGS[y] && x < lineGS[y].length && !isBlankCell(lineGS[y][x])) {
        overlayCellBox(y, x, 'sketch-marquee');
      }
    }
  }
}
// Add every non-blank cell inside the box to the selection (additive).
function commitMarquee(aY, aX, bY, bX) {
  const y0 = Math.min(aY, bY), y1 = Math.max(aY, bY);
  const x0 = Math.min(aX, bX), x1 = Math.max(aX, bX);
  const lineGS = els.editArtInput.value.split('\n').map(graphemes);
  for (let y = y0; y <= y1; y++) {
    for (let x = x0; x <= x1; x++) {
      if (lineGS[y] && x < lineGS[y].length && !isBlankCell(lineGS[y][x])) selection.add(y + ',' + x);
    }
  }
}
// Build a movable shape object from the current selection, pressed at (py,px).
function shapeFromSelection(py, px) {
  const lineGS = els.editArtInput.value.split('\n').map(graphemes);
  const cells = [];
  let minY = Infinity, maxY = -Infinity, minX = Infinity, maxX = -Infinity;
  for (const key of selection) {
    const [y, x] = key.split(',').map(Number);
    const ch = (lineGS[y] && x < lineGS[y].length) ? lineGS[y][x] : ' ';
    cells.push({ y, x, ch });
    if (y < minY) minY = y; if (y > maxY) maxY = y;
    if (x < minX) minX = x; if (x > maxX) maxX = x;
  }
  if (!cells.length) return null;
  return { cells, minY, maxY, minX, maxX, pressDY: py - minY, pressDX: px - minX };
}
// Lift a shape off the canvas and start the ghost drag (shared by quick-grab
// and selection-move).
function beginShapeDrag(shape, pressY, pressX, clientX, clientY) {
  // wos49: capture pre-grab snapshot for stroke logic, but DON'T push to
  // history until the grab is committed (drop or restore). The push happens
  // at gestureUp (line ~2423) so one grab = one undo entry.
  grabStartSnapshot = els.editArtInput.value;
  grabState = shape;
  els.sketchView.classList.add('grabbing');
  for (const c of shape.cells) writeCell(c.y, c.x, ' ');
  grabGhostEl = document.createElement('div');
  const multi = (shape.maxY > shape.minY) || (shape.maxX > shape.minX);
  grabGhostEl.className = 'grab-ghost' + (multi ? ' multi' : '');
  grabGhostEl.textContent = buildGhostText(shape);
  document.body.appendChild(grabGhostEl);
  moveGhost(clientX, clientY);
  highlightDropShape(shape, pressY, pressX);
  gesturePending = null;
  paintActive = false;
}
function updateSelectChip() {
  if (!els.sketchSelect) return;
  els.sketchSelect.classList.toggle('active', selectMode);
  els.sketchSelect.setAttribute('aria-pressed', selectMode ? 'true' : 'false');
  els.sketchSelect.textContent = (selectMode && selection.size)
    ? `⬚ Select (${selection.size})`
    : '⬚ Select';
}
/* Render the shape into a single (multi-line if needed) string for the ghost. */
function buildGhostText(shape) {
  const h = shape.maxY - shape.minY + 1;
  const w = shape.maxX - shape.minX + 1;
  if (h === 1 && w === 1) return shape.cells[0].ch;
  const buf = Array.from({ length: h }, () => Array(w).fill('\u00A0'));
  for (const c of shape.cells) buf[c.y - shape.minY][c.x - shape.minX] = c.ch;
  return buf.map(function (r) { return r.join(''); }).join('\n');
}
function moveGhost(cx, cy) {
  if (grabGhostEl) { grabGhostEl.style.left = cx + 'px'; grabGhostEl.style.top = cy + 'px'; }
}
function endGrab() {
  if (grabGhostEl) { grabGhostEl.remove(); grabGhostEl = null; }
  clearDropTarget();
  els.sketchView.classList.remove('grabbing');
  grabState = null;
}

function gestureDown(cx, cy, cell) {
  if (!cell) return;
  gesturePending = { y: cell.y, x: cell.x, clientX: cx, clientY: cy };
  clearTimeout(grabHoldTimer);
  if (selectMode) {
    // In Select mode, only a press on an ALREADY-selected cell arms a move
    // (long-press). Pressing elsewhere becomes a tap-toggle or a box drag,
    // handled in gestureMove / gestureUp. No painting happens in this mode.
    if (selection.has(cell.y + ',' + cell.x)) {
      grabHoldTimer = setTimeout(() => {
        if (!gesturePending) return;
        const shape = shapeFromSelection(gesturePending.y, gesturePending.x);
        if (!shape) return;
        beginShapeDrag(shape, gesturePending.y, gesturePending.x, gesturePending.clientX, gesturePending.clientY);
      }, GRAB_HOLD_MS);
    }
    return;
  }
  grabHoldTimer = setTimeout(() => {
    if (!gesturePending) return;
    const shape = findShape(gesturePending.y, gesturePending.x);
    if (!shape) return; // pressed cell is blank; fall back to paint on release
    beginShapeDrag(shape, gesturePending.y, gesturePending.x, gesturePending.clientX, gesturePending.clientY);
  }, GRAB_HOLD_MS);
}

function gestureMove(cx, cy) {
  if (grabState) {
    moveGhost(cx, cy);
    const cell = cellFromPoint(cx, cy);
    if (!cell) { clearDropTarget(); return; }
    highlightDropShape(grabState, cell.y, cell.x);
    return;
  }
  if (selectMode && gesturePending) {
    const cell = cellFromPoint(cx, cy);
    if (cell && (cell.y !== gesturePending.y || cell.x !== gesturePending.x)) {
      clearTimeout(grabHoldTimer);   // a drag = box-select, not a move
      marqueeActive = true;
      renderMarquee(gesturePending.y, gesturePending.x, cell.y, cell.x);
    }
    return;
  }
  const cell = cellFromPoint(cx, cy);
  if (gesturePending) {
    // Moved off the origin cell before the hold fired => paint drag.
    if (cell && (cell.y !== gesturePending.y || cell.x !== gesturePending.x)) {
      clearTimeout(grabHoldTimer);
      // wos27: in Canvas mode (or with no brush) a drag places nothing — cancel
      // the gesture. Long-press grab-move is armed separately and still works.
      if (!canPaint()) { gesturePending = null; return; }
      startStroke();
      replaceCharAt(gesturePending.y, gesturePending.x);
      paintActive = true;
      gesturePending = null;
      replaceCharAt(cell.y, cell.x);
    }
    return;
  }
  if (paintActive && cell) replaceCharAt(cell.y, cell.x);
}

function gestureUp(cx, cy) {
  clearTimeout(grabHoldTimer);
  if (grabState) {
    const cell = cellFromPoint(cx, cy);
    const shape = grabState;
    let placed = false;
    if (cell) {
      const newMinY = (cell.y) - shape.pressDY;
      const newMinX = (cell.x) - shape.pressDX;
      const lineCount = gridH;
      // Fit-check every cell of the shape against the canvas; if ANY would
      // land off, snap the whole shape back to origin rather than clipping.
      let valid = true;
      for (const c of shape.cells) {
        const ny = newMinY + (c.y - shape.minY);
        const nx = newMinX + (c.x - shape.minX);
        if (ny < 0 || ny >= lineCount) { valid = false; break; }
        const rowWidth = gridW;
        if (nx < 0 || nx >= rowWidth) { valid = false; break; }
      }
      if (valid) {
        for (const c of shape.cells) {
          const ny = newMinY + (c.y - shape.minY);
          const nx = newMinX + (c.x - shape.minX);
          writeCell(ny, nx, c.ch);
        }
        placed = true;
        // wos36: if this was a selection move, re-key the selection to the
        // cells' new positions so they stay highlighted at the drop site.
        if (selectMode) {
          const ns = new Set();
          for (const c of shape.cells) ns.add((newMinY + (c.y - shape.minY)) + ',' + (newMinX + (c.x - shape.minX)));
          selection = ns;
        }
      }
    }
    if (!placed) {
      for (const c of shape.cells) writeCell(c.y, c.x, c.ch);
    }
    pushEditHistory();
    debouncedAutosave();   // wos84: persist grab-moved art to the draft too
    endGrab();
    if (selectMode) { renderSelectionHighlight(); updateSelectChip(); }
    return;
  }
  if (selectMode && gesturePending) {
    const cell = cellFromPoint(cx, cy);
    if (marqueeActive) {
      commitMarquee(gesturePending.y, gesturePending.x, (cell || gesturePending).y, (cell || gesturePending).x);
      marqueeActive = false;
    } else {
      // a tap: toggle the single pressed cell (only non-blank cells select)
      const key = gesturePending.y + ',' + gesturePending.x;
      if (selection.has(key)) selection.delete(key);
      else if (!isBlankCell(cellContent(gesturePending.y, gesturePending.x))) selection.add(key);
    }
    gesturePending = null;
    renderSelectionHighlight();
    updateSelectChip();
    return;
  }
  if (gesturePending) {
    const { y, x } = gesturePending;
    // wos84: an explicit tap PLACES the armed character at that exact cell — the
    // classic "pick a char, then click the spot" flow. Selecting a palette char
    // only arms it now; the character isn't dropped until this click. With
    // nothing armed (Canvas mode / no brush) the tap just repositions the text
    // cursor so keyboard typing continues from there. Either way the cursor
    // lands here and the keyboard proxy stays focused.
    if (canPaint()) {
      startStroke();
      replaceCharAt(y, x);
      endStroke();
      const adv = eraserOn ? 1 : Math.max(1, graphemes(activeBrush).length);
      placeCursorAt(y, x + adv);
    } else {
      placeCursorAt(y, x);
    }
    focusTypeProxy();
    gesturePending = null;
    return;
  }
  if (paintActive) endStroke();
}

// wos53: when the user taps the canvas scrollbar gutter, the touch lands on
// .sketch-view and would otherwise trigger paint. Use a 18px hit zone
// along the right/bottom edges when a scrollbar is present — wider than
// the native scrollbar (which can be 4px on mobile) so imprecise finger
// taps near the scrollbar register as scroll intent, not paint.
const SCROLLBAR_HIT = 18;
function isOnScrollbar(el, x, y) {
  const rect = el.getBoundingClientRect();
  const relX = x - rect.left;
  const relY = y - rect.top;
  const sbW = el.offsetWidth - el.clientWidth;
  const sbH = el.offsetHeight - el.clientHeight;
  if (sbW > 0 && relX >= el.offsetWidth - SCROLLBAR_HIT) return true;
  if (sbH > 0 && relY >= el.offsetHeight - SCROLLBAR_HIT) return true;
  return false;
}

els.sketchView.addEventListener('pointerdown', (e) => {
  if (Date.now() - lastTouchAt < 400) return; // ignore synthetic post-touch pointer
  if (isOnScrollbar(els.sketchView, e.clientX, e.clientY)) return;
  const cell = cellFromPoint(e.clientX, e.clientY);
  if (!cell) return;
  gestureDown(e.clientX, e.clientY, cell);
  e.preventDefault();
});
els.sketchView.addEventListener('pointermove', (e) => {
  if (Date.now() - lastTouchAt < 400) return;
  if (!gesturePending && !paintActive && !grabState) return;
  gestureMove(e.clientX, e.clientY);
  e.preventDefault();
});
window.addEventListener('pointerup', (e) => {
  if (gesturePending || paintActive || grabState) gestureUp(e.clientX, e.clientY);
});
window.addEventListener('pointercancel', () => {
  clearTimeout(grabHoldTimer);
  if (grabState) {
    for (const c of grabState.cells) writeCell(c.y, c.x, c.ch);
    endGrab();
  }
  gesturePending = null; paintActive = false;
});

// Touch fallbacks (fire before pointer events; mark time so pointer skips dupes).
els.sketchView.addEventListener('touchstart', (e) => {
  lastTouchAt = Date.now();
  const t = e.touches[0]; if (!t) return;
  if (isOnScrollbar(els.sketchView, t.clientX, t.clientY)) return; // wos53
  const cell = cellFromPoint(t.clientX, t.clientY);
  if (!cell) return;
  gestureDown(t.clientX, t.clientY, cell);
  e.preventDefault();
}, { passive: false });
els.sketchView.addEventListener('touchmove', (e) => {
  lastTouchAt = Date.now();
  const t = e.touches[0]; if (!t) return;
  if (!gesturePending && !paintActive && !grabState) return;
  gestureMove(t.clientX, t.clientY);
  e.preventDefault();
}, { passive: false });
els.sketchView.addEventListener('touchend', (e) => {
  lastTouchAt = Date.now();
  const t = e.changedTouches && e.changedTouches[0];
  if (t) gestureUp(t.clientX, t.clientY); else gestureUp(-1, -1);
});
els.sketchView.addEventListener('touchcancel', () => {
  clearTimeout(grabHoldTimer);
  if (grabState) {
    for (const c of grabState.cells) writeCell(c.y, c.x, c.ch);
    endGrab();
  }
  gesturePending = null; paintActive = false;
});

/* ============================================================================
 * wos82 — TYPEABLE CANVAS. The draw grid is now directly typeable: a text
 * cursor sits on a cell, the keyboard writes into cells (overwrite + advance),
 * and tapping a cell moves the cursor there. Drag-to-paint, palette, grab-move
 * and Select all still work on the same surface — so Type and Draw are ONE mode
 * with no toggle. The existing #edit-art-input textarea stays in the DOM as the
 * KEYBOARD PROXY (a <div> grid can't summon a mobile soft keyboard); we
 * intercept its input events so its value is only ever changed through our own
 * positional writes — the textarea itself is an invisible, focusable overlay.
 * ========================================================================== */
let cursorCell = { y: 0, x: 0 };
let cursorEl = null;

function focusTypeProxy() {
  // Immediate focus (called from within a tap gesture) so the mobile soft
  // keyboard reliably appears; preventScroll avoids the page jumping.
  try { els.editArtInput.focus({ preventScroll: true }); } catch {}
}

function clampCursor(y, x) {
  return {
    y: Math.max(0, Math.min(y, FREEFORM_MAX_ROWS - 1)),
    x: Math.max(0, Math.min(x, FREEFORM_MAX_COLS - 1)),
  };
}

// Position the blinking cursor box over the current cell (same geometry the
// overlay boxes use). Re-run after any render since renderSketch wipes the view.
function positionCursor() {
  const view = els.sketchView;
  if (!cursorEl) {
    cursorEl = document.createElement('div');
    cursorEl.className = 'sketch-cursor';
    cursorEl.setAttribute('aria-hidden', 'true');
  }
  if (!view) return;
  if (cursorEl.parentNode !== view) view.appendChild(cursorEl);
  const ry = Math.max(0, Math.min(cursorCell.y, gridH - 1));
  const lineEl = view.children[ry];
  if (!lineEl || !lineEl.classList || !lineEl.classList.contains('sketch-line')) {
    cursorEl.style.display = 'none';
    return;
  }
  const cells = measureLineCells(lineEl);
  if (!cells.length) { cursorEl.style.display = 'none'; return; }
  const viewRect = view.getBoundingClientRect();
  const lineRect = lineEl.getBoundingClientRect();
  const baseLeft = (lineRect.left - viewRect.left) + view.scrollLeft;
  const baseTop = (lineRect.top - viewRect.top) + view.scrollTop;
  const x = cursorCell.x;
  let cellLeft, cellW;
  if (x < cells.length) {
    cellLeft = cells[x].left;
    cellW = Math.max(3, cells[x].right - cells[x].left);
  } else {
    const last = cells[cells.length - 1];
    const step = (last.right - last.left) || 10;
    cellLeft = last.right + step * (x - cells.length);
    cellW = Math.max(3, step);
  }
  cursorEl.style.display = 'block';
  cursorEl.style.left = (baseLeft + cellLeft) + 'px';
  cursorEl.style.top = baseTop + 'px';
  cursorEl.style.width = cellW + 'px';
  cursorEl.style.height = lineRect.height + 'px';
}

function scrollCursorIntoView() {
  const view = els.sketchView;
  if (!cursorEl || !view || cursorEl.style.display === 'none') return;
  const cTop = cursorEl.offsetTop, cBot = cTop + cursorEl.offsetHeight;
  if (cTop < view.scrollTop) view.scrollTop = cTop;
  else if (cBot > view.scrollTop + view.clientHeight) view.scrollTop = cBot - view.clientHeight;
  const cLeft = cursorEl.offsetLeft, cRight = cLeft + cursorEl.offsetWidth;
  if (cLeft < view.scrollLeft) view.scrollLeft = cLeft;
  else if (cRight > view.scrollLeft + view.clientWidth) view.scrollLeft = cRight - view.clientWidth;
}

function placeCursorAt(y, x) {
  cursorCell = clampCursor(y, x);
  positionCursor();
}
function moveCursor(dy, dx) {
  cursorCell = clampCursor(cursorCell.y + dy, cursorCell.x + dx);
  positionCursor();
  scrollCursorIntoView();
}

// Type a string into the grid at the cursor: each grapheme OVERWRITES its cell
// and advances; '\n' drops to column 0 of the next row. One history entry per
// call = one undo per keystroke / paste.
// wos92 — the KEYBOARD path uses normal-text INSERT semantics (not overwrite):
// a character (incl. space) is spliced in at the cursor and pushes the rest of
// the line to the RIGHT, like any text box. Overwrite/positional placement is
// still available for DRAWING via tap + drag (replaceCharAt), untouched. Fixes
// "the space bar deletes characters instead of pushing them over" — overwrite
// made a typed space replace the character sitting under the cursor.
function commitLines(lines, before) {
  editHistorySuspend = true;
  els.editArtInput.value = lines.join('\n');
  editHistorySuspend = false;
  lastEditSnapshot = els.editArtInput.value;
  renderSketch(true);
  positionCursor();
  scrollCursorIntoView();
  if (before !== els.editArtInput.value) { pushEditHistory(); debouncedAutosave(); }
  runAudit();
}
function typeAtCursor(str) {
  if (!str) return;
  const before = els.editArtInput.value;
  const lines = els.editArtInput.value.split('\n');
  for (const g of graphemes(str)) {
    while (cursorCell.y >= lines.length) lines.push('');
    if (g === '\n' || g === '\r') {
      // Split the current line at the cursor into two lines (normal Enter).
      const gs = graphemes(lines[cursorCell.y]);
      while (gs.length < cursorCell.x) gs.push(' ');
      lines.splice(cursorCell.y, 1, gs.slice(0, cursorCell.x).join(''), gs.slice(cursorCell.x).join(''));
      cursorCell = clampCursor(cursorCell.y + 1, 0);
      continue;
    }
    const gs = graphemes(lines[cursorCell.y]);
    while (gs.length < cursorCell.x) gs.push(' ');   // pad a gap up to the cursor
    gs.splice(cursorCell.x, 0, g);                         // INSERT — push the rest right
    lines[cursorCell.y] = gs.join('');
    cursorCell = clampCursor(cursorCell.y, cursorCell.x + 1);
  }
  commitLines(lines, before);
}

// Backspace: remove the character BEFORE the cursor and pull the rest left; at
// column 0, join this line onto the end of the previous one (normal text).
function backspaceAtCursor() {
  const before = els.editArtInput.value;
  const lines = els.editArtInput.value.split('\n');
  if (cursorCell.y >= lines.length) cursorCell = clampCursor(Math.max(0, lines.length - 1), 0);
  if (cursorCell.x > 0) {
    const gs = graphemes(lines[cursorCell.y] || '');
    if (cursorCell.x - 1 < gs.length) gs.splice(cursorCell.x - 1, 1);
    lines[cursorCell.y] = gs.join('');
    cursorCell = clampCursor(cursorCell.y, cursorCell.x - 1);
  } else if (cursorCell.y > 0) {
    const joinX = graphemes(lines[cursorCell.y - 1] || '').length;
    lines[cursorCell.y - 1] = (lines[cursorCell.y - 1] || '') + (lines[cursorCell.y] || '');
    lines.splice(cursorCell.y, 1);
    cursorCell = clampCursor(cursorCell.y - 1, joinX);
  }
  commitLines(lines, before);
}
// Delete: remove the character AT the cursor and pull the rest left; at the line
// end, pull the next line up (normal text).
function deleteAtCursor() {
  const before = els.editArtInput.value;
  const lines = els.editArtInput.value.split('\n');
  const gs = graphemes(lines[cursorCell.y] || '');
  if (cursorCell.x < gs.length) {
    gs.splice(cursorCell.x, 1);
    lines[cursorCell.y] = gs.join('');
  } else if (cursorCell.y < lines.length - 1) {
    lines[cursorCell.y] = (lines[cursorCell.y] || '') + (lines[cursorCell.y + 1] || '');
    lines.splice(cursorCell.y + 1, 1);
  }
  commitLines(lines, before);
}

// ---- Keyboard proxy: route the hidden textarea's input onto the grid cursor.
els.editArtInput.addEventListener('keydown', (e) => {
  if (!els.edit.classList.contains('open')) return;
  if (e.isComposing || e.keyCode === 229) return;   // let IME composition run
  switch (e.key) {
    case 'ArrowLeft':  moveCursor(0, -1); e.preventDefault(); break;
    case 'ArrowRight': moveCursor(0, 1);  e.preventDefault(); break;
    case 'ArrowUp':    moveCursor(-1, 0); e.preventDefault(); break;
    case 'ArrowDown':  moveCursor(1, 0);  e.preventDefault(); break;
    case 'Home': placeCursorAt(cursorCell.y, 0); e.preventDefault(); break;
    case 'End': {
      const lines = els.editArtInput.value.split('\n');
      placeCursorAt(cursorCell.y, graphemes(lines[cursorCell.y] || '').length);
      e.preventDefault();
      break;
    }
    // wos90: handle Space / Enter / Backspace / Delete HERE, not only via
    // beforeinput. beforeinput doesn't fire for these consistently across
    // browsers (Safari + physical tablet keyboards were the report: "can't use
    // the space bar or delete"). keydown fires reliably for physical keys, and
    // preventDefault stops beforeinput from also running (no double input). The
    // beforeinput handler below still covers soft keyboards that report keys as
    // 'Unidentified' (keyCode 229, guarded above) and IME/emoji text.
    case ' ':
    case 'Spacebar':                       // legacy name (old Edge)
      typeAtCursor(' '); e.preventDefault(); break;
    case 'Enter':
      typeAtCursor('\n'); e.preventDefault(); break;
    case 'Backspace':
      backspaceAtCursor(); e.preventDefault(); break;
    case 'Delete':
      deleteAtCursor(); e.preventDefault(); break;
  }
});
els.editArtInput.addEventListener('beforeinput', (e) => {
  if (!els.edit.classList.contains('open')) return;
  const t = e.inputType || '';
  if (t === 'insertText' || t === 'insertReplacementText') {
    if (e.data != null) typeAtCursor(e.data);
  } else if (t === 'insertParagraph' || t === 'insertLineBreak') {
    typeAtCursor('\n');
  } else if (t === 'deleteContentBackward') {
    backspaceAtCursor();
  } else if (t === 'deleteContentForward') {
    deleteAtCursor();
  }
  // Always block the native edit — the textarea value is our model and must
  // only change through the positional writes above (keeps the grid coherent).
  e.preventDefault();
});
// Paste gives the full (possibly multi-line) text in one shot.
els.editArtInput.addEventListener('paste', (e) => {
  if (!els.edit.classList.contains('open')) return;
  const cb = e.clipboardData || window.clipboardData;
  const txt = cb && cb.getData ? cb.getData('text') : '';
  if (txt) { typeAtCursor(txt); e.preventDefault(); }
});

// Consolidated "Clear": reset to a FRESH blank 27×12 grid so there's always a
// paintable surface (replaces the old separate Blank + Clear buttons).
function fillBlankGrid() {
  pushEditHistory();
  // wos92: start from EMPTY lines (not an NBSP-filled grid) so keyboard INSERT
  // typing doesn't widen the canvas per keystroke; the paint grid still shows
  // via display padding, and tap/drag pad cells on demand.
  const rows = WOS_DEFAULT_ROWS;
  els.editArtInput.value = Array(rows).fill('').join('\n');
  lastEditSnapshot = els.editArtInput.value;
  clearSelection();          // wos36: nothing left to keep selected
  if (els.sketchSelect) updateSelectChip();
  renderSketch(true);
  runAudit();
  // wos31: persist the cleared state to the autosaved draft immediately.
  // Setting .value programmatically does NOT fire the input event, so the
  // debounced autosave never ran \u2014 the draft kept the PRE-clear art and
  // restored it on reopen ("whatever I cleared comes right back"). Saving
  // here makes the clear stick across close/reopen.
  writeDraft();
}
if (els.sketchClear) els.sketchClear.addEventListener('click', () => {
  if (!confirm('Clear the canvas and start over with a fresh blank grid?')) return;
  fillBlankGrid();
});
els.sketchUndo.addEventListener('click', undoEdit);
if (els.sketchRedo) els.sketchRedo.addEventListener('click', redoEdit);
const textUndoBtn = document.getElementById('text-undo');
if (textUndoBtn) textUndoBtn.addEventListener('click', undoEdit);
if (els.sketchEraser) els.sketchEraser.addEventListener('click', () => setEraser(!eraserOn));
if (els.sketchSelect) els.sketchSelect.addEventListener('click', () => {
  selectMode = !selectMode;
  if (selectMode) {
    // Select mode owns the canvas; turn off paint/eraser so taps don't paint.
    eraserOn = false;
    if (els.sketchEraser) els.sketchEraser.classList.remove('active');
  } else {
    clearSelection();
  }
  updateSelectChip();
  renderSelectionHighlight();
});
// wos27: the active-char chip is the Canvas/Drawing mode toggle.
if (els.sketchActiveChar) els.sketchActiveChar.addEventListener('click', toggleCanvasMode);

els.editArtInput.addEventListener('input', () => {
  // wos49: push the POST-edit value so undo is granular per keystroke.
  // wos52: tablet/mobile autosuggest, swipe-typing, paste, and predictive
  // keyboards all insert MULTIPLE characters in a single input event. The
  // previous wos49 behavior treated those as one undo step, so a single
  // undo would revert a whole word — user reported "undo reverts 6 inputs".
  // Now: when an input event inserts N>1 contiguous chars, push N
  // intermediate history states so undo walks back one character at a
  // time, no matter how the chars were entered.
  if (!editHistorySuspend) {
    const oldVal = lastEditSnapshot;
    const newVal = els.editArtInput.value;
    if (newVal !== oldVal) {
      let i = 0;
      while (i < oldVal.length && i < newVal.length && oldVal[i] === newVal[i]) i++;
      let oldEnd = oldVal.length, newEnd = newVal.length;
      while (oldEnd > i && newEnd > i && oldVal[oldEnd - 1] === newVal[newEnd - 1]) {
        oldEnd--; newEnd--;
      }
      const insertedLen = newEnd - i;
      const removedLen  = oldEnd - i;
      // Pure insertion of >1 chars (no replacement) → split per-char.
      if (insertedLen > 1 && removedLen === 0 && insertedLen <= 50) {
        const prefix = oldVal.slice(0, i);
        const suffix = oldVal.slice(oldEnd);
        const inserted = newVal.slice(i, newEnd);
        for (let k = 1; k <= inserted.length; k++) {
          const step = prefix + inserted.slice(0, k) + suffix;
          if (editHistory.length && editHistory[editHistory.length - 1] === step) continue;
          editHistory.push(step);
          if (editHistory.length > EDIT_HISTORY_MAX) editHistory.shift();
        }
        redoHistory.length = 0;
        lastEditSnapshot = newVal;
        syncHistoryButtons();
      } else {
        pushEditHistory();
      }
    }
  }
  if (isSketchMode()) renderSketch();
});

// Keyboard shortcuts inside the editor:
//   Ctrl/Cmd + Z          -> undo
//   Ctrl/Cmd + Shift + Z  -> redo
//   Ctrl/Cmd + Y          -> redo
document.addEventListener('keydown', (e) => {
  if (!els.edit.classList.contains('open')) return;
  const ctrl = e.ctrlKey || e.metaKey;
  if (!ctrl) return;
  if (!e.shiftKey && (e.key === 'z' || e.key === 'Z')) {
    e.preventDefault();
    undoEdit();
  } else if ((e.shiftKey && (e.key === 'z' || e.key === 'Z')) || e.key === 'y' || e.key === 'Y') {
    e.preventDefault();
    redoEdit();
  }
});

function toggleFavorite(ch) {
  const favs = loadFavorites();
  const idx = favs.indexOf(ch);
  if (idx >= 0) {
    favs.splice(idx, 1);
  } else if (favs.length < 10) {
    favs.push(ch);
  } else {
    // 10 slots full — drop the oldest, append the new one
    favs.shift();
    favs.push(ch);
  }
  saveFavorites(favs);
  buildFavoritesBar();
  refreshPaletteFavoriteState();
}
function removeFavorite(ch) {
  const favs = loadFavorites().filter((c) => c !== ch);
  saveFavorites(favs);
  buildFavoritesBar();
  refreshPaletteFavoriteState();
}
function refreshPaletteFavoriteState() {
  if (!els.charPalette) return;
  const favSet = new Set(loadFavorites());
  for (const b of els.charPalette.querySelectorAll('.palette-btn')) {
    b.classList.toggle('favorited', favSet.has(b.dataset.char));
  }
}

function attachLongPress(el, { onTap, onLong }) {
  let timer = null;
  let triggered = false;
  let pressed = false;
  let startX = 0, startY = 0;
  el.addEventListener('pointerdown', (e) => {
    pressed = true;
    triggered = false;
    startX = e.clientX;
    startY = e.clientY;
    timer = setTimeout(() => {
      if (pressed) {
        triggered = true;
        onLong();
        if (navigator.vibrate) navigator.vibrate(20);
      }
    }, 450);
  });
  // Only cancel if the finger actually moves a lot — small micro-movements
  // on touch screens should not abort a long-press.
  el.addEventListener('pointermove', (e) => {
    if (!pressed) return;
    if (Math.hypot(e.clientX - startX, e.clientY - startY) > 10) {
      pressed = false;
      if (timer) { clearTimeout(timer); timer = null; }
    }
  });
  el.addEventListener('pointerup', () => {
    const wasTriggered = triggered;
    const wasPressed = pressed;
    pressed = false;
    if (timer) { clearTimeout(timer); timer = null; }
    if (wasPressed && !wasTriggered) onTap();
  });
  el.addEventListener('pointercancel', () => {
    pressed = false;
    if (timer) { clearTimeout(timer); timer = null; }
  });
  // suppress the default context menu so right-click / 2-finger long-press
  // doesn't pop one up over our long-press handler
  el.addEventListener('contextmenu', (e) => e.preventDefault());
}

function isSketchMode() {
  // wos30: `.drawing` is the always-on unified workspace; draw-INPUT mode is
  // when we're NOT in the `.typing` sub-mode. Paint/render gating uses this.
  return els.edit.classList.contains('drawing') && !els.edit.classList.contains('typing');
}

function handlePaletteSelection(ch) {
  // wos84: selecting a palette char only ARMS it (readies it for placement) —
  // it is NOT dropped onto the canvas here. The character is placed when the
  // user explicitly clicks a cell (see the tap handler in gestureUp), or by
  // dragging a stroke. This restores the classic "pick a char, click a spot"
  // flow; the earlier auto-type-on-select was the reported regression.
  setActiveBrush(ch);
}

// A leading combining mark (e.g. a bare mouth/nose piece) has nothing to attach
// to inside a button, so show it on a dotted circle (◌). The inserted value is
// still the raw mark — only the on-screen label gets the placeholder base.
function paletteLabel(ch) {
  return /^\p{M}/u.test(ch) ? '◌' + ch : ch;
}

/* Dynamic palette head label: as the user scrolls the palette, name whichever
 * group is currently most prominently in view. The per-group inline labels are
 * hidden in CSS so this is the single source of truth. */
let refreshGroupLabel = function () {};
function setupGroupLabelTracker() {
  const palette = els.charPalette;
  const labelEl = document.getElementById('palette-active-group');
  if (!palette || !labelEl) return;
  let rafPending = false;
  function update() {
    rafPending = false;
    const groups = palette.querySelectorAll('.palette-group');
    if (!groups.length) return;
    const palRect = palette.getBoundingClientRect();
    // Palette is not laid out yet (modal hidden) -> every group reports {top:0}
    // and the loop would pick the LAST one. Bail; a synthetic scroll on modal
    // open will re-run this with real rects.
    if (palRect.height === 0) return;
    let active = '';
    for (const g of groups) {
      const gRect = g.getBoundingClientRect();
      // Most-recent group whose top is at-or-above the palette's viewport top.
      if (gRect.top - palRect.top <= 12) {
        const heading = g.querySelector('.palette-group-label');
        active = heading ? heading.textContent.trim() : '';
      } else {
        break;
      }
    }
    if (!active && groups[0]) {
      const heading = groups[0].querySelector('.palette-group-label');
      active = heading ? heading.textContent.trim() : '';
    }
    if (labelEl.textContent !== active) {
      labelEl.classList.add('is-changing');
      labelEl.textContent = active;
      requestAnimationFrame(() => labelEl.classList.remove('is-changing'));
    }
  }
  palette.addEventListener('scroll', function () {
    if (rafPending) return;
    rafPending = true;
    requestAnimationFrame(update);
  }, { passive: true });
  refreshGroupLabel = update;
  update();
}

/* Live palette source. Starts as a deep-ish clone of the bundled
 * PALETTE_GROUPS from palette-data.js. If the admin has saved a custom
 * palette via the Settings -> Character Palette section, the boot loader
 * fetches it from /get-palette and replaces this array, then rebuilds.
 * buildPalette() reads this; never reads PALETTE_GROUPS directly. */
let LIVE_PALETTE_GROUPS = (typeof PALETTE_GROUPS !== 'undefined' ? PALETTE_GROUPS : []).map((g) => ({
  label: g.label,
  wide: !!g.wide,
  chars: Array.isArray(g.chars) ? [...g.chars] : [],
}));

function buildPalette() {
  els.charPalette.innerHTML = '';
  const favs = new Set(loadFavorites());
  for (const group of LIVE_PALETTE_GROUPS) {
    const section = document.createElement('div');
    section.className = 'palette-group';

    const heading = document.createElement('div');
    heading.className = 'palette-group-label';
    heading.textContent = group.label;
    section.appendChild(heading);

    const grid = document.createElement('div');
    grid.className = 'palette-grid' + (group.wide ? ' wide' : '');
    for (const ch of group.chars) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'palette-btn' + (favs.has(ch) ? ' favorited' : '');
      b.textContent = paletteLabel(ch);
      b.dataset.char = ch;
      b.title = ch;
      attachLongPress(b, {
        onTap: () => handlePaletteSelection(ch),
        onLong: () => toggleFavorite(ch),
      });
      grid.appendChild(b);
    }
    section.appendChild(grid);
    els.charPalette.appendChild(section);
  }
}

function buildFavoritesBar() {
  els.favoritesBar.innerHTML = '';
  const favs = loadFavorites();
  for (let i = 0; i < 10; i++) {
    const ch = favs[i];
    const slot = document.createElement('button');
    slot.type = 'button';
    slot.className = 'fav-slot' + (ch ? ' filled' : ' empty');
    if (ch) {
      slot.textContent = paletteLabel(ch);
      attachLongPress(slot, {
        onTap: () => handlePaletteSelection(ch),
        onLong: () => removeFavorite(ch),
      });
    } else {
      slot.textContent = '';
      slot.disabled = true;
      slot.title = 'Empty — long-press a palette character to add';
    }
    els.favoritesBar.appendChild(slot);
  }
}

/* ============ 13  Save / delete / flag / verified ============ */
function newId() {
  return 'user-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 6);
}

/* Two-step save: tap Save -> name the piece in the sheet -> confirm. Keeps the
   Title/Tags fields out of the drawing view so the canvas + palette own it. */
/* ============ wos94 — USER SUBMISSIONS (direct publish) ============
 * Visitors create art in the SAME editor and it goes STRAIGHT into the public
 * gallery — no review queue (wos135: so it shows as 18+ until a curator marks it
 * All ages; a submitter may mark their own art 18+, never All ages). Ownership:
 * this device holds a secret random token ('frostline:owner'); the server
 * stores sha256(token) per piece and refuses update/delete unless the
 * presented token matches (or the admin password is used) — so users can
 * manage ONLY their own art, and that guarantee lives server-side (client
 * checks here are UX only). */
const OWNER_TOKEN_KEY = 'frostline:owner';
let submitMode = false;          // the editor modal is in public-submission mode
let editingSubmission = null;    // piece being revised via the submission path

function ownerToken(create) {
  try {
    let t = localStorage.getItem(OWNER_TOKEN_KEY);
    if (!t && create) {
      const bytes = new Uint8Array(24);
      crypto.getRandomValues(bytes);
      t = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
      localStorage.setItem(OWNER_TOKEN_KEY, t);
    }
    return t || null;
  } catch { return null; }
}

function setSubmitMode(on) {
  submitMode = !!on;
  if (!on) editingSubmission = null;
  // CSS hook: hides the Draft/Published status row + relabels via .submit-mode
  els.edit.classList.toggle('submit-mode', submitMode);
  const confirmBtn = document.getElementById('save-confirm');
  if (confirmBtn) confirmBtn.textContent = submitMode ? 'Publish art' : 'Save art';
  syncSheetUnlockHint();   // wos111
  syncSheetAge();          // wos135: the curator's All ages / 18+, or the submitter's "Mark it 18+"
}

/* ============ wos111: locked-admin recovery ============
 * The editor unlock expires on refresh (by design), and since wos110 both
 * art buttons carry the same "Submit Art" label — so a silently re-locked
 * admin used to land in the PUBLIC submit editor where the Draft/Published
 * row is hidden ("the save/draft option is gone"). Two guarantees fix it:
 * (1) an UNLOCKED admin always gets the full editor whatever entry point
 * she uses, and (2) a LOCKED device that has unlocked before gets a quiet
 * unlock row inside the save sheet that flips the open editor back to the
 * admin flow — typed work preserved. */
function syncSheetUnlockHint() {
  const hint = document.getElementById('sheet-unlock-hint');
  if (!hint) return;
  let wasAdmin = false;
  try { wasAdmin = localStorage.getItem(HAS_UNLOCKED_KEY) === '1'; } catch {}
  hint.hidden = !(submitMode && !state.editor && wasAdmin);
}

function adoptEditorSessionAfterUnlock() {
  try { localStorage.setItem(HAS_UNLOCKED_KEY, '1'); } catch {}
  // If the editor is open in public-submission mode, adopt it into the admin
  // flow: the Draft/Published row and "Save art" appear in place, and the
  // typed art/title/tags stay exactly as they were.
  if (els.edit && els.edit.classList.contains('open') && submitMode) {
    setSubmitMode(false);
    els.editTitle.textContent = 'Add new art';
  }
  syncSheetUnlockHint();
}

(() => {
  const hint = document.getElementById('sheet-unlock-hint');
  if (hint) hint.addEventListener('click', () => openAuth());
})();

// Public entry: same editor, direct-publish save path.
function openSubmit() {
  // wos111: an unlocked admin always gets the FULL editor (drafts included),
  // whichever entry point brought her here.
  if (state.editor) { openAdd(); return; }
  openAdd();                      // resets submitMode — flip it after
  setSubmitMode(true);
  editingSubmission = null;
  els.editTitle.textContent = 'Submit your art';
}
// Owner editing one of their own live pieces.
function openSubmitEdit(p) {
  openEdit(p);
  setSubmitMode(true);
  editingSubmission = p;
  els.editTitle.textContent = 'Edit your art';
}

// Is this piece owned by THIS device? (UX helper only — the server re-verifies
// the owner token on every write.)
function isMine(id) {
  if (recentDels.has(id)) return false;
  return state.myLiveIds.includes(id) || recentSubs.has(id);
}

async function commitSubmit() {
  // the piece being revised, if any — read now: closeEdit() below forgets it (setSubmitMode(false))
  const prev = editingSubmission;
  const title = els.editTitleInput.value.trim();
  const tags = parseTags(els.editTagsInput.value);
  let art = els.editArtInput.value;
  if (!title) { alert('Title is required'); els.editTitleInput.focus(); return; }
  if (!art.trim()) { alert('Art is required'); closeSaveSheet(); return; }
  art = spacesToNbsp(art);
  art = trimTrailingBlankRows(art);
  const { width, height } = measure(art);

  // wos112: NO publish gate. The whitelist heuristic blocked a real user's
  // art that works fine in game. Curation + 🚩 bug reports govern the
  // gallery; publishing is open to everyone.

  // wos135: a submitter can mark their own art 18+, never All ages (the server refuses that).
  const markAdult = !!document.getElementById('edit-age-own-input')?.checked;
  const piece = {
    id: prev ? prev.id : newId(),
    title, tags, art, width, height,
    ...(markAdult ? { adult: true } : {}),
  };
  const confirmBtn = document.getElementById('save-confirm');
  if (confirmBtn) { confirmBtn.disabled = true; confirmBtn.textContent = 'Publishing…'; }
  const r = await API.submitArt({
    action: prev ? 'update' : 'create',
    ownerToken: ownerToken(true),
    piece,
  });
  if (confirmBtn) { confirmBtn.disabled = false; confirmBtn.textContent = 'Publish art'; }
  if (!r.ok) {
    alert('Publish failed: ' + (r.error || 'unknown'));
    return;
  }
  clearDraft();
  closeSaveSheet();
  closeEdit();
  showToast(ownerLiveNote(!!prev, markAdult), 4200);
  // DIRECT PUBLISH: put the piece straight into the local library so it shows
  // instantly; remember it for 90s so a refresh() during the Blobs list lag
  // can't blink it out (see resolveLibrary + refreshMyArt).
  // wos135: the same 18+ marker the server stores (submit-art.js adultAfterUpdate): 18+ when
  // marked so (now or before), otherwise not sorted — an owner's save never keeps All ages.
  const adult = markAdult || (prev && prev.adult === true) ? true : undefined;
  const livePiece = {
    ...piece, wosVerified: !!(prev && prev.wosVerified),
    ...(typeof adult === 'boolean' ? { adult } : {}),
  };
  if (typeof adult !== 'boolean') delete livePiece.adult;
  recentDels.delete(piece.id);
  recentSubs.set(piece.id, { rec: livePiece, ts: Date.now() });
  const idx = state.library.findIndex((u) => u.id === piece.id);
  if (idx >= 0) state.library[idx] = livePiece;
  else state.library.push(livePiece);
  state.deletedIds.delete(piece.id);
  if (!state.myLiveIds.includes(piece.id)) state.myLiveIds.push(piece.id);
  cacheNow();
  recomputeMerged();
  render();
  if (state.activeTag !== '__mine') setActiveTag('__mine');
  refreshMyArt();
}

async function deleteSubmission(p) {
  if (!confirm(`Delete your art "${p.title}"?`)) return;
  const r = await API.submitArt({ action: 'delete', ownerToken: ownerToken(true), id: p.id });
  if (!r.ok) { alert('Delete failed: ' + (r.error || 'unknown')); return; }
  // Optimistic: a laggy server list must not resurrect the just-deleted piece.
  recentSubs.delete(p.id);
  recentDels.set(p.id, Date.now());
  state.myLiveIds = state.myLiveIds.filter((id) => id !== p.id);
  state.library = state.library.filter((u) => u.id !== p.id);
  state.deletedIds.add(p.id);   // server tombstoned it
  cacheNow();
  recomputeMerged();
  render();
  refreshMyArt();
}

// ---- "My art" (this device's published pieces) ----
// Netlify Blobs list() is eventually consistent: remember what THIS session
// just published / deleted for 90s and merge it over the server response, so
// "My art" (and the gallery) shows a just-published piece instantly and never
// resurrects a just-deleted one while the server list catches up.
const RECENT_WINDOW_MS = 90000;
const recentSubs = new Map();   // id -> { rec, ts }
const recentDels = new Map();   // id -> ts
// wos120: pieces the EDITOR just saved from this device (tabs, title, art). A
// get-art read that trails the write returns the old copy; without this the
// edit would blink back out of the gallery ("I put it in a tab and it isn't
// there"). Overlaid in resolveLibrary for the same 90s window.
const recentEdits = new Map();  // id -> { rec, ts, ok }   ok = the server CONFIRMED this copy
const RECENT_EDITS_KEY = 'frostline:recent-edits:v1';
// Kept in localStorage as well as memory: a reload inside the window starts with an
// empty map, while the store may still be serving the old copy of the piece.
(() => {
  try {
    const saved = JSON.parse(localStorage.getItem(RECENT_EDITS_KEY) || '{}');
    const now = Date.now();
    for (const [id, v] of Object.entries(saved || {})) {
      if (v && v.rec && v.rec.id === id && now - v.ts < RECENT_WINDOW_MS) recentEdits.set(id, { rec: v.rec, ts: v.ts, ok: true });
    }
  } catch { /* storage unavailable or unreadable — start empty */ }
})();
// Only copies the server CONFIRMED are written down: after a reload the page must never
// show a change the server may not have.
function persistRecentEdits() {
  try {
    const confirmed = {};
    for (const [id, v] of recentEdits) if (v.ok) confirmed[id] = { rec: v.rec, ts: v.ts };
    const text = JSON.stringify(confirmed);
    // nothing to remember, or a huge batch (a tab used by hundreds of pieces): memory only
    if (text === '{}' || text.length >= 900000) localStorage.removeItem(RECENT_EDITS_KEY);
    else localStorage.setItem(RECENT_EDITS_KEY, text);
  } catch {
    // storage full or blocked: never leave an OLDER snapshot behind (a reload would overlay a stale copy)
    try { localStorage.removeItem(RECENT_EDITS_KEY); } catch { /* blocked */ }
  }
}
// confirmed:false = shown at once but not yet accepted by the server (kept in memory only);
// persist:false lets a batch (a tab rename touching many pieces) write to storage once at the end.
function rememberEdit(rec, { confirmed = true, persist = true } = {}) {
  recentEdits.set(rec.id, { rec, ts: Date.now(), ok: confirmed });
  if (persist) persistRecentEdits();
}
function forgetEdit(id) { if (recentEdits.delete(id)) persistRecentEdits(); }
function pruneRecent() {
  const now = Date.now();
  for (const [id, v] of recentSubs) if (now - v.ts > RECENT_WINDOW_MS) recentSubs.delete(id);
  for (const [id, ts] of recentDels) if (now - ts > RECENT_WINDOW_MS) recentDels.delete(id);
  let dropped = false;
  for (const [id, v] of recentEdits) if (now - v.ts > RECENT_WINDOW_MS) { recentEdits.delete(id); dropped = true; }
  if (dropped) persistRecentEdits();
}
async function refreshMyArt() {
  const t = ownerToken(false);
  if (!t) { state.myLiveIds = []; syncMineTab(); return; }
  const r = await API.getMine(t);
  pruneRecent();
  const ids = new Set((Array.isArray(r.liveIds) ? r.liveIds : []).filter((id) => !recentDels.has(id)));
  for (const id of recentSubs.keys()) ids.add(id);
  const prev = state.myLiveIds;
  state.myLiveIds = [...ids];
  syncMineTab();
  // Re-render the CURRENT view whenever ownership changed — a returning owner's
  // first gallery render happens before get-mine resolves, so their cards would
  // otherwise miss the YOURS pill + edit/delete until an unrelated re-render.
  const changed = prev.length !== state.myLiveIds.length
    || state.myLiveIds.some((id) => !prev.includes(id));
  if (changed && state.booted) render();
}
function syncMineTab() {
  const btn = document.getElementById('drawer-mine-btn');
  if (!btn) return;
  // wos135: the number is what the My art view shows (the pieces it has in the gallery; your own
  // art always shows to you) — before the gallery has loaded, what the server says is yours
  const count = state.booted && (state.merged || []).length
    ? (state.merged || []).filter((p) => p && !p.draft && isMine(p.id) && showable(p)).length
    : state.myLiveIds.filter((id) => !recentDels.has(id)).length;
  btn.hidden = count === 0;
  setRowCount(btn, count, `🎨 My art (${count})`);
  btn.classList.toggle('active', state.activeTag === '__mine');
  btn.setAttribute('aria-pressed', state.activeTag === '__mine' ? 'true' : 'false');
  // Direct reset (not setActiveTag) — this runs inside render(), matching the
  // syncFlaggedTab pattern to avoid re-entrant renders.
  if (count === 0 && state.activeTag === '__mine') state.activeTag = 'all';
}
/* ============ end wos94 user submissions ============ */

function openSaveSheet() {
  if (!state.editor && !submitMode) return;   // wos93: submissions may save too
  if (!els.editArtInput.value.trim()) { alert('Add some art before saving.'); return; }
  const sheet = document.getElementById('save-sheet');
  if (sheet) sheet.classList.add('open');
  syncSheetUnlockHint();   // wos111
  syncSheetCats();         // wos120
  syncSheetAge();          // wos135
  setTimeout(() => { if (els.editTitleInput) els.editTitleInput.focus(); }, 60);
}
function closeSaveSheet() {
  const sheet = document.getElementById('save-sheet');
  if (sheet) sheet.classList.remove('open');
}
async function commitSave() {
  if (submitMode) return commitSubmit();   // wos93: public submission path
  if (!state.editor) return;
  const title = els.editTitleInput.value.trim();
  const tags = parseTags(els.editTagsInput.value);
  let art = els.editArtInput.value;
  if (!title) { alert('Title is required'); els.editTitleInput.focus(); return; }
  if (!art.trim()) { alert('Art is required'); closeSaveSheet(); return; }

  art = spacesToNbsp(art);
  // wos24: strip trailing all-blank rows before persisting. Draw mode primes
  // the canvas as a 27×12 NBSP grid via fillBlankGrid(); if the user only
  // paints in the top few rows, the rest of the textarea is still pure
  // NBSP padding, which renders as a tall empty void below the art on every
  // subsequent view. Only TRAILING rows are dropped — leading and inner
  // blank rows can carry intentional vertical positioning, and per-row
  // trailing whitespace can carry intentional horizontal padding.
  art = trimTrailingBlankRows(art);
  const { width, height } = measure(art);

  // wos35: read Draft checkbox state. Default to true for new art (private
  // WIP), false for existing pieces (preserve their published state).
  const draft = els.editDraftInput ? !!els.editDraftInput.checked : false;
  // wos121: the tabs chosen in the sheet (only ones that still exist)
  const tabs = sheetTabs.filter((t) => TAGS.includes(t) && t !== 'all');

  let piece;
  if (editing) {
    piece = { ...editing, title, tags, tabs, art, width, height, draft };
  } else {
    piece = {
      id: newId(),
      title, tags, tabs, art, width, height,
      wosVerified: false,
      draft,
    };
  }
  // wos135: who can see it — the curator's choice in the sheet (none = not sorted, shows as 18+)
  if (sheetAge === 'all') piece.adult = false;
  else if (sheetAge === 'adult') piece.adult = true;
  else delete piece.adult;

  // Flat library is authoritative: replace the piece by id, or append if new.
  const prevLib = state.library;
  const prevDel = new Set(state.deletedIds);
  const next = state.library.slice();
  const existingIdx = next.findIndex((p) => p.id === piece.id);
  if (existingIdx >= 0) next[existingIdx] = piece;
  else next.push(piece);
  state.library = next;
  state.deletedIds.delete(piece.id); // editing un-deletes

  const confirmBtn = document.getElementById('save-confirm');
  if (confirmBtn) { confirmBtn.disabled = true; confirmBtn.textContent = 'Saving…'; }
  const r = await API.savePiece(piece, state.password);
  if (confirmBtn) { confirmBtn.disabled = false; confirmBtn.textContent = 'Save art'; }

  if (!r.ok) {
    state.library = prevLib;
    state.deletedIds = prevDel;
    alert('Save failed: ' + (r.error || 'unknown'));
    return;
  }
  rememberEdit(piece);   // wos120
  cacheNow();
  recomputeMerged();
  clearDraft(); // successful save → autosaved draft is now obsolete
  closeSaveSheet();
  closeEdit();
  render();
  if (r.local) {
    alert('Saved on this device, but the server was unreachable — it won’t sync to other devices until you’re back online and save again.');
  } else {
    refresh(); // pull in anything another device changed
  }
}

els.editSave.addEventListener('click', openSaveSheet);
document.getElementById('save-confirm')?.addEventListener('click', commitSave);
document.getElementById('save-back')?.addEventListener('click', closeSaveSheet);

async function deletePiece(p) {
  if (!confirm(`Delete "${p.title}"?`)) return;
  const prevLib = state.library;
  const prevDel = new Set(state.deletedIds);

  state.library = state.library.filter((u) => u.id !== p.id);
  state.deletedIds.add(p.id); // tombstone so a redeploy can't bring it back
  const prevEdit = recentEdits.get(p.id);
  forgetEdit(p.id);           // wos120: a deleted piece must not be re-added from the edit overlay

  const r = await API.deletePiece(p.id, state.password);
  if (!r.ok) {
    state.library = prevLib;
    state.deletedIds = prevDel;
    if (prevEdit) { recentEdits.set(p.id, prevEdit); persistRecentEdits(); }   // the piece is back, with its protection
    alert('Delete failed: ' + (r.error || 'unknown'));
    return;
  }
  cacheNow();
  recomputeMerged();
  render();
  if (!r.local) refresh();
}

async function toggleFlag(p, card, box, flag, note) {
  const wasFlagged = p.id in state.flags;
  // optimistic UI
  if (wasFlagged) {
    delete state.flags[p.id];
    card.classList.remove('flagged');
    box.textContent = '';
    flag.lastChild.textContent = ' flag';
  } else {
    state.flags[p.id] = '';
    card.classList.add('flagged');
    box.textContent = '🚩';
    flag.lastChild.textContent = ' flagged';
    note.value = '';
  }
  syncFlaggedTab();
  // wos93: Safe Mode is gone — a flag is now purely a REPORT for admin review
  // (the card stays visible), so no public re-render is needed here.
  const r = await API.saveFlag(p.id, 'toggle');
  if (r && r.flagged !== undefined) {
    if (r.flagged) state.flags[p.id] = r.note || '';
    else delete state.flags[p.id];
    syncFlaggedTab();
  }
}

async function toggleVerified(p) {
  const prevLib = state.library;
  const next = state.library.slice();
  const idx = next.findIndex((u) => u.id === p.id);
  const base = idx >= 0 ? next[idx] : p;
  const updated = { ...base, wosVerified: !base.wosVerified };
  if (idx >= 0) next[idx] = updated;
  else next.push(updated);
  state.library = next;

  const r = await API.savePiece(updated, state.password);
  if (!r.ok) {
    state.library = prevLib;
    alert('Save failed: ' + (r.error || 'unknown'));
    return;
  }
  cacheNow();
  recomputeMerged();
  render();
}

/* ============ 14  Export art.js ============ */
els.btnExport.addEventListener('click', () => {
  // wos99: export in CANONICAL library order. state.merged is display-shuffled
  // per page load (wos98), so iterating it would emit a randomly-ordered
  // bundle on every export and permanently reshuffle the checked-in library.
  const canonical = state.library.filter((p) => !state.deletedIds.has(p.id));
  if (!canonical.length) return;
  const out = ['/**',
    ' * Frostline — bundled art library. AUTO-GENERATED.',
    ' * Regenerated ' + new Date().toISOString(),
    ' * NBSP (U+00A0) and ideographic-space (U+3000) preserved.',
    ' */',
    'const ART = [',
  ];
  for (const p of canonical) {
    out.push('  {');
    out.push(`    id: ${JSON.stringify(p.id)},`);
    out.push(`    title: ${JSON.stringify(p.title)},`);
    out.push(`    tags: ${JSON.stringify(p.tags || [])},`);
    if (Array.isArray(p.tabs) && p.tabs.length) out.push(`    tabs: ${JSON.stringify(p.tabs)},`);
    const m = measure(p.art);
    out.push(`    width: ${m.width}, height: ${m.height},`);
    // Use a normal JSON string (no template literals) to preserve special chars cleanly.
    out.push(`    art: ${JSON.stringify(p.art)},`);
    if (p.wosVerified) out.push('    wosVerified: true,');
    if (typeof p.adult === 'boolean') out.push(`    adult: ${p.adult},`);   // wos135: All ages (false) / 18+ (true)
    if (p.wosRisk) out.push('    wosRisk: true,');
    out.push('  },');
  }
  out.push('];');
  out.push('');
  out.push("if (typeof window !== 'undefined') window.ART = ART;");
  out.push('');

  const blob = new Blob([out.join('\n')], { type: 'text/javascript' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'art.js';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

/* ============ 14  Character Palette manager (admin-only) ============
 * Lives in the Menu drawer's "Character Palette" accordion section.
 * Section is hidden unless body.editor is set (CSS-driven).
 *
 * Operations:
 *   - Tap a character to select it; the action panel under that group shows
 *     a "Move to" group picker + a Delete button.
 *   - Add a character: type/paste into the input at the bottom of a group's
 *     card and hit "+" (or Enter). Accepts multi-character strings (e.g. a
 *     full kaomoji or a bracket pair).
 *   - Add a new group: bottom of the section. Empty groups are allowed so
 *     you can name them first and fill later.
 *   - Delete a group: × on the group's head, after confirm. Refuses if the
 *     group still has characters (delete those first or move them).
 *
 * Every mutation rebuilds the in-app palette and triggers a debounced save
 * to /save-palette so the next page load (anywhere) sees the change.
 */
let paletteMgrSelected = null; // { groupIndex, charIndex } or null
let paletteMgrSaveTimer = null;
const PALETTE_SAVE_DEBOUNCE_MS = 800;

function paletteMgrSetStatus(text, kind) {
  const el = document.getElementById('palette-mgr-status');
  if (!el) return;
  el.className = 'palette-mgr-status' + (kind ? ` is-${kind}` : '');
  el.textContent = text;
}

async function paletteMgrSave() {
  if (!state.editor || !state.password) return;
  paletteMgrSetStatus('Saving…', 'saving');
  try {
    const url = await fnUrl('save-palette');
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${state.password}`,
      },
      body: JSON.stringify({ groups: LIVE_PALETTE_GROUPS }),
    });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      paletteMgrSetStatus(`Save failed: ${data.error || res.status}`, 'error');
      return;
    }
    paletteMgrSetStatus('Saved', 'saved');
    setTimeout(() => {
      const el = document.getElementById('palette-mgr-status');
      if (el && el.textContent === 'Saved') paletteMgrSetStatus('');
    }, 1800);
  } catch (err) {
    paletteMgrSetStatus('Save failed: network', 'error');
  }
}

function paletteMgrScheduleSave() {
  if (paletteMgrSaveTimer) clearTimeout(paletteMgrSaveTimer);
  paletteMgrSaveTimer = setTimeout(paletteMgrSave, PALETTE_SAVE_DEBOUNCE_MS);
}

function paletteMgrCommitChange() {
  // Rebuild the in-app palette so the change shows immediately in the editor
  buildPalette();
  // Refresh the dynamic group label since group structure may have changed
  if (typeof refreshGroupLabel === 'function') refreshGroupLabel();
  // Re-render the manager UI itself
  renderPaletteManager();
  // Save (debounced)
  paletteMgrScheduleSave();
}

function renderPaletteManager() {
  const host = document.getElementById('palette-mgr-groups');
  if (!host) return;
  host.innerHTML = '';

  LIVE_PALETTE_GROUPS.forEach((group, groupIndex) => {
    const card = document.createElement('div');
    card.className = 'palette-mgr-group';

    const head = document.createElement('div');
    head.className = 'palette-mgr-group-head';
    const label = document.createElement('span');
    label.className = 'palette-mgr-group-label';
    label.textContent = group.label;
    head.appendChild(label);
    const delGroupBtn = document.createElement('button');
    delGroupBtn.type = 'button';
    delGroupBtn.className = 'palette-mgr-group-delete';
    delGroupBtn.title = 'Delete this whole group';
    delGroupBtn.textContent = '×';
    delGroupBtn.addEventListener('click', () => {
      if (group.chars.length > 0) {
        if (!confirm(`Delete the "${group.label}" group and all ${group.chars.length} characters in it?`)) return;
      } else if (!confirm(`Delete the empty "${group.label}" group?`)) return;
      LIVE_PALETTE_GROUPS.splice(groupIndex, 1);
      paletteMgrSelected = null;
      paletteMgrCommitChange();
    });
    head.appendChild(delGroupBtn);
    card.appendChild(head);

    const chars = document.createElement('div');
    chars.className = 'palette-mgr-chars';
    group.chars.forEach((ch, charIndex) => {
      const tile = document.createElement('button');
      tile.type = 'button';
      tile.className = 'palette-mgr-char' + (group.wide || ch.length > 2 ? ' wide' : '');
      tile.textContent = paletteLabel(ch);
      tile.title = ch;
      if (paletteMgrSelected && paletteMgrSelected.groupIndex === groupIndex && paletteMgrSelected.charIndex === charIndex) {
        tile.classList.add('is-selected');
      }
      tile.addEventListener('click', () => {
        if (paletteMgrSelected && paletteMgrSelected.groupIndex === groupIndex && paletteMgrSelected.charIndex === charIndex) {
          paletteMgrSelected = null;
        } else {
          paletteMgrSelected = { groupIndex, charIndex };
        }
        renderPaletteManager();
      });
      chars.appendChild(tile);
    });
    card.appendChild(chars);

    // Selected-char action panel — only when selection is in this group
    if (paletteMgrSelected && paletteMgrSelected.groupIndex === groupIndex) {
      const selected = group.chars[paletteMgrSelected.charIndex];
      if (selected) {
        const info = document.createElement('div');
        info.className = 'palette-mgr-charinfo';

        const row = document.createElement('div');
        row.className = 'palette-mgr-charinfo-row';
        const preview = document.createElement('span');
        preview.className = 'palette-mgr-charinfo-preview';
        preview.textContent = selected;
        row.appendChild(preview);

        const moveLabel = document.createElement('span');
        moveLabel.textContent = 'Move to';
        row.appendChild(moveLabel);

        const select = document.createElement('select');
        const placeholder = document.createElement('option');
        placeholder.value = '';
        placeholder.textContent = 'choose group…';
        select.appendChild(placeholder);
        LIVE_PALETTE_GROUPS.forEach((g, idx) => {
          if (idx === groupIndex) return;
          const opt = document.createElement('option');
          opt.value = String(idx);
          opt.textContent = g.label;
          select.appendChild(opt);
        });
        select.addEventListener('change', () => {
          const targetIdx = parseInt(select.value, 10);
          if (!Number.isInteger(targetIdx) || targetIdx === groupIndex) return;
          const ch = group.chars.splice(paletteMgrSelected.charIndex, 1)[0];
          LIVE_PALETTE_GROUPS[targetIdx].chars.push(ch);
          paletteMgrSelected = null;
          paletteMgrCommitChange();
        });
        row.appendChild(select);

        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'palette-mgr-btn danger';
        delBtn.textContent = 'Delete';
        delBtn.addEventListener('click', () => {
          group.chars.splice(paletteMgrSelected.charIndex, 1);
          paletteMgrSelected = null;
          paletteMgrCommitChange();
        });
        row.appendChild(delBtn);

        info.appendChild(row);
        card.appendChild(info);
      }
    }

    // Add-character input
    const addRow = document.createElement('form');
    addRow.className = 'palette-mgr-addrow';
    const input = document.createElement('input');
    input.type = 'text';
    input.placeholder = 'Add character…';
    input.maxLength = 80;
    addRow.appendChild(input);
    const addBtn = document.createElement('button');
    addBtn.type = 'submit';
    addBtn.className = 'palette-mgr-btn';
    addBtn.textContent = '+';
    addRow.appendChild(addBtn);
    addRow.addEventListener('submit', (e) => {
      e.preventDefault();
      const val = input.value;
      if (!val || !val.length) return;
      if (val.length > 80) {
        paletteMgrSetStatus('Character too long (max 80 chars)', 'error');
        return;
      }
      if (group.chars.includes(val)) {
        paletteMgrSetStatus('Already in this group', 'error');
        return;
      }
      group.chars.push(val);
      input.value = '';
      paletteMgrCommitChange();
    });
    card.appendChild(addRow);

    host.appendChild(card);
  });
}

(function wirePaletteManager() {
  const form = document.getElementById('palette-mgr-newgroup');
  if (!form) return;
  const input = document.getElementById('palette-mgr-newgroup-input');
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const label = (input.value || '').trim();
    if (!label) return;
    if (label.length > 60) {
      paletteMgrSetStatus('Group name too long (max 60 chars)', 'error');
      return;
    }
    if (LIVE_PALETTE_GROUPS.some((g) => g.label === label)) {
      paletteMgrSetStatus('A group with that name already exists', 'error');
      return;
    }
    LIVE_PALETTE_GROUPS.push({ label, wide: false, chars: [] });
    input.value = '';
    paletteMgrCommitChange();
  });
})();

async function loadCustomPalette() {
  try {
    const url = await fnUrl('get-palette');
    const res = await fetch(url);
    if (res.status === 404) return; // no custom palette yet
    if (!res.ok) return;
    const data = await res.json();
    if (!data || !Array.isArray(data.groups)) return;
    // Sanitize incoming data — only keep well-formed groups/chars
    const clean = [];
    for (const g of data.groups) {
      if (!g || typeof g.label !== 'string' || !Array.isArray(g.chars)) continue;
      clean.push({
        label: g.label,
        wide: !!g.wide,
        chars: g.chars.filter((c) => typeof c === 'string' && c.length > 0 && c.length <= 80),
      });
    }
    if (clean.length === 0) return;
    LIVE_PALETTE_GROUPS = clean;
    buildPalette();
    if (typeof refreshGroupLabel === 'function') refreshGroupLabel();
    renderPaletteManager();
  } catch {
    // network/parse error — silently fall back to default palette
  }
}

/* ============ Site Text manager (wos21) ===================================
 * Lets the admin edit the chrome text — site title, tagline, share-bar URL
 * label, add-button label, search placeholder, footer — from the drawer.
 * Mirrors the palette-manager pattern: debounced autosave on change, status
 * line shows Saving… → Saved, falls back silently if the network is down.
 *
 * Data flow:
 *   - Defaults live in index.html (the literal text in each [data-st] node)
 *   - On boot: capture defaults, then apply localStorage cache (already done
 *     by the pre-paint script in index.html), then fetch from get-site-text
 *     and apply any newer customizations.
 *   - On admin edit: write to DOM live → cache to localStorage → debounced
 *     POST to save-site-text.
 *
 * Keys are validated server-side in save-site-text.js; we additionally
 * trim and reject empty values client-side so the form can't accidentally
 * clear the page chrome to whitespace.
 */
const SITE_TEXT_CACHE_KEY = 'frostline:siteText:v1';
const SITE_TEXT_SAVE_DEBOUNCE_MS = 500;
const SITE_TEXT_KEYS = [
  'siteTitle',
  'tagline',
  'shareUrlLabel',
  'addButtonLabel',
  'searchPlaceholder',
  'footerText',
];

const SITE_TEXT_DEFAULTS = {};
let siteTextSaveTimer = null;

function siteTextCaptureDefaults() {
  // Run before any custom text is applied so we always know the originals.
  // Note: by the time this runs, the pre-paint script in index.html may
  // have already replaced [data-st] textContent with cached values. To
  // avoid recording cache values as "defaults", we use the cached values
  // ONLY if no cache exists; otherwise capture is a no-op.
  if (Object.keys(SITE_TEXT_DEFAULTS).length > 0) return;
  let cached = null;
  try { cached = JSON.parse(localStorage.getItem(SITE_TEXT_CACHE_KEY) || 'null'); } catch {}
  document.querySelectorAll('[data-st]').forEach((el) => {
    const key = el.getAttribute('data-st');
    const attr = el.getAttribute('data-st-attr');
    const current = attr ? el.getAttribute(attr) : el.textContent;
    if (cached && typeof cached[key] === 'string') {
      // Pre-paint script already swapped this in; we don't know the
      // original. Falling back to current is fine — the only thing
      // defaults are used for is the "Reset to defaults" button, and
      // a reset on a cached page still produces a sensible value
      // (whatever the cached one was) until the next deploy.
      SITE_TEXT_DEFAULTS[key] = current || '';
    } else {
      SITE_TEXT_DEFAULTS[key] = (current || '').trim();
    }
  });
}

function siteTextApply(text) {
  if (!text || typeof text !== 'object') return;
  document.querySelectorAll('[data-st]').forEach((el) => {
    const key = el.getAttribute('data-st');
    const val = text[key];
    if (typeof val !== 'string' || val.length === 0) return;
    const attr = el.getAttribute('data-st-attr');
    if (attr) el.setAttribute(attr, val);
    else el.textContent = val;
  });
}

function siteTextSetStatus(msg, kind) {
  const el = document.getElementById('site-text-status');
  if (!el) return;
  el.className = 'site-text-status' + (kind ? ` is-${kind}` : '');
  el.textContent = msg;
}

function siteTextReadForm() {
  const out = {};
  SITE_TEXT_KEYS.forEach((key) => {
    const input = document.querySelector(`[data-st-field="${key}"]`);
    if (!input) return;
    const v = (input.value || '').trim();
    if (v.length > 0) out[key] = v;
  });
  return out;
}

function siteTextFillForm(text) {
  SITE_TEXT_KEYS.forEach((key) => {
    const input = document.querySelector(`[data-st-field="${key}"]`);
    if (!input) return;
    const val = (text && typeof text[key] === 'string') ? text[key] : (SITE_TEXT_DEFAULTS[key] || '');
    input.value = val;
  });
}

async function siteTextSave() {
  if (!state.editor || !state.password) return;
  const text = siteTextReadForm();
  siteTextSetStatus('Saving…', 'saving');
  try {
    const url = await fnUrl('save-site-text');
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${state.password}`,
      },
      body: JSON.stringify({ text }),
    });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      siteTextSetStatus(`Save failed: ${data.error || res.status}`, 'error');
      return;
    }
    try { localStorage.setItem(SITE_TEXT_CACHE_KEY, JSON.stringify(text)); } catch {}
    siteTextSetStatus('Saved', 'saved');
    setTimeout(() => {
      const el = document.getElementById('site-text-status');
      if (el && el.textContent === 'Saved') siteTextSetStatus('');
    }, 1800);
  } catch {
    siteTextSetStatus('Save failed: network', 'error');
  }
}

function siteTextScheduleSave() {
  if (siteTextSaveTimer) clearTimeout(siteTextSaveTimer);
  siteTextSaveTimer = setTimeout(siteTextSave, SITE_TEXT_SAVE_DEBOUNCE_MS);
}

function setupSiteTextEditor() {
  const form = document.getElementById('site-text-form');
  if (!form) return;
  // Live-apply each keystroke to the DOM so the admin sees the change
  // immediately (same UX as the palette manager), then schedule a save.
  form.addEventListener('input', (e) => {
    const input = e.target.closest('[data-st-field]');
    if (!input) return;
    const key = input.getAttribute('data-st-field');
    const partial = {};
    const v = (input.value || '').trim();
    partial[key] = v.length > 0 ? v : (SITE_TEXT_DEFAULTS[key] || '');
    siteTextApply(partial);
    siteTextScheduleSave();
  });
  const resetBtn = document.getElementById('site-text-reset');
  if (resetBtn) {
    resetBtn.addEventListener('click', () => {
      if (!confirm('Reset all site text to defaults?')) return;
      siteTextFillForm({});
      siteTextApply(SITE_TEXT_DEFAULTS);
      try { localStorage.removeItem(SITE_TEXT_CACHE_KEY); } catch {}
      siteTextScheduleSave();
    });
  }
}

async function loadCustomSiteText() {
  try {
    const url = await fnUrl('get-site-text');
    const res = await fetch(url);
    if (res.status === 404) {
      // No custom text saved — pre-fill the form with defaults so the
      // admin sees what's currently displayed.
      siteTextFillForm({});
      return;
    }
    if (!res.ok) return;
    const data = await res.json();
    if (!data || !data.text || typeof data.text !== 'object') return;
    siteTextApply(data.text);
    siteTextFillForm(data.text);
    try { localStorage.setItem(SITE_TEXT_CACHE_KEY, JSON.stringify(data.text)); } catch {}
  } catch {
    // network/parse error — leave the in-HTML defaults alone
  }
}

/* ============ 15  Init ============ */
buildPalette();
buildFavoritesBar();
setupGroupLabelTracker();
renderPaletteManager();
loadCustomPalette();
siteTextCaptureDefaults();
setupSiteTextEditor();
loadCustomSiteText();

/* ===== wos93: user-submission wiring =====
   (Safe Mode removed in wos93; wos135 hides 18+ art per piece instead — see "18+ only where it's needed".) */
(function setupSubmissions() {
  const submitBtn = document.getElementById('btn-submit-art');
  if (submitBtn) submitBtn.addEventListener('click', openSubmit);
  // wos127: the same from the menu (☰) — an unlocked editor gets the full editor
  const submitRow = document.getElementById('drawer-submit-btn');
  if (submitRow) submitRow.addEventListener('click', () => { closeDrawer(); openSubmit(); });
  const mineBtn = document.getElementById('drawer-mine-btn');
  if (mineBtn) mineBtn.addEventListener('click', () => {
    setActiveTag(state.activeTag === '__mine' ? 'all' : '__mine');
    closeDrawer();
  });
})();

boot().catch((err) => {
  console.error('boot failed', err);
  renderEmpty('Failed to load. Refresh to try again.');
});
