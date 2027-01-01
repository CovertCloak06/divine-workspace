// Frostline — the "Game tools" in the menu (☰). This small file loads with the gallery;
// a tool's own code and styles are fetched only when someone opens it. A tool needs
// no sign-in, and opening one never loads chat or the Supabase library (a member's
// "Your alliance's events" asks chat for them, quietly, only after the tool is open).
//
// One full-screen overlay (#tool-overlay): a title row with ×. The phone's Back button
// closes it (one history entry, like chat). Opening a chat screen from a tool closes the
// tool and hands chat the same history entry; chat's Back reopens the tool.
// wos135: ☰ › My look (my-look.js, this device's colours and text size) opens in the same overlay.

const LOADERS = { time: () => import('./game-time.js'), calc: () => import('./speedup-calc.js'), look: () => import('./my-look.js') };
const TITLES = { time: 'Game time & events', calc: 'Speedup calculator', look: 'My look' };
const VERSION = (/[?&]v=([\w-]+)/.exec(import.meta.url) || [])[1] || '';

let overlay = null;
let bodyEl = null;
let titleEl = null;
let toastEl = null;
let shown = null;       // { name, mod, view }
let pushed = false;     // our history entry is in place
let lastFocus = null;
let cssDone = false;
let seq = 0;

const toast = (msg, ms = 2600) => {
  if (overlay && !overlay.hidden && toastEl) {
    toastEl.textContent = msg;
    toastEl.classList.add('show');
    clearTimeout(toast.t);
    toast.t = setTimeout(() => toastEl.classList.remove('show'), ms);
  } else window.FrostlineHost?.toast?.(msg, ms);
};

function loadCss() {
  if (cssDone) return;
  cssDone = true;
  const l = document.createElement('link');
  l.rel = 'stylesheet';
  l.href = new URL('./tools.css', import.meta.url).pathname + (VERSION ? `?v=${VERSION}` : '');
  document.head.append(l);
}

function build() {
  if (overlay) return;
  const close = document.createElement('button');
  close.type = 'button';
  close.className = 'tool-close';
  close.setAttribute('aria-label', 'Close');
  close.textContent = '×';
  close.addEventListener('click', () => closeTool());
  titleEl = document.createElement('h2');
  titleEl.className = 'tool-title';
  titleEl.id = 'tool-title';
  bodyEl = document.createElement('div');
  bodyEl.className = 'tool-body';
  toastEl = document.createElement('div');
  toastEl.className = 'tool-toast';
  toastEl.setAttribute('role', 'status');
  toastEl.setAttribute('aria-live', 'polite');
  const top = document.createElement('div');
  top.className = 'tool-top';
  top.append(titleEl, close);
  const panel = document.createElement('div');
  panel.className = 'tool-panel';
  panel.append(top, bodyEl, toastEl);
  overlay = document.createElement('div');
  overlay.id = 'tool-overlay';
  overlay.className = 'tool-overlay';
  overlay.hidden = true;
  overlay.setAttribute('role', 'dialog');
  overlay.setAttribute('aria-modal', 'true');
  overlay.setAttribute('aria-labelledby', 'tool-title');
  overlay.append(panel);
  document.body.append(overlay);
  // Esc closes the tool (capture phase, so the gallery underneath does not react too)
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape' || !overlay || overlay.hidden || e.isComposing) return;
    e.stopImmediatePropagation();
    e.preventDefault();
    closeTool();
  }, true);
}

/** Open a tool. reuseEntry: the page's history entry is already ours (chat gave it back). */
async function openTool(name, { reuseEntry = false, from = null } = {}) {
  if (!LOADERS[name]) return;
  const mine = ++seq;
  build();
  loadCss();
  if (!overlay.hidden && shown?.name === name) return;
  if (overlay.hidden) lastFocus = from || document.activeElement;
  titleEl.textContent = TITLES[name];
  bodyEl.textContent = '';
  const wait = document.createElement('p');
  wait.className = 'tool-wait';
  wait.textContent = 'Loading…';
  bodyEl.append(wait);
  overlay.hidden = false;
  document.documentElement.classList.add('tool-open');
  requestAnimationFrame(() => overlay.classList.add('open'));
  overlay.querySelector('.tool-close').focus({ preventScroll: true });
  if (!pushed) {
    try {
      if (reuseEntry) history.replaceState({ frostlineTool: name }, '');
      else history.pushState({ frostlineTool: name }, '');
      pushed = true;
    } catch { /* no history API */ }
  }
  try {
    const mod = await LOADERS[name]();
    if (mine !== seq || overlay.hidden) return;
    bodyEl.textContent = '';
    shown = { name, mod, view: mod.mount(bodyEl, { toast, openChat, close: () => closeTool() }) };
  } catch {
    if (mine !== seq) return;
    closeTool();
    toast('Could not load — check your connection');
  }
}

function hide() {
  if (!overlay || overlay.hidden) return;
  seq += 1;
  try { shown?.view?.destroy?.(); } catch { /* ignore */ }
  shown = null;
  overlay.classList.remove('open');
  overlay.hidden = true;
  bodyEl.textContent = '';
  document.documentElement.classList.remove('tool-open');
  try { (lastFocus && document.contains(lastFocus) && lastFocus !== document.body ? lastFocus : document.getElementById('hamburger'))?.focus({ preventScroll: true }); } catch { /* gone */ }
}

/** Close the tool. handoff: chat takes over the history entry, so it stays. */
function closeTool({ handoff = false } = {}) {
  if (!overlay || overlay.hidden) return;
  hide();
  if (pushed) {
    pushed = false;
    if (!handoff) { try { history.back(); } catch { /* ignore */ } }
  }
}

// The phone's Back button
window.addEventListener('popstate', () => {
  if (overlay && !overlay.hidden && pushed) { pushed = false; hide(); }
});

/** A chat screen from inside a tool ('events', conversation id): the tool closes, chat opens,
 *  and chat's Back comes back here. */
function openChat(screen, id) {
  const name = shown?.name || 'time';
  closeTool({ handoff: true });
  if (window.FrostlineChat?.openTo) window.FrostlineChat.openTo(screen, id, { returnTo: `tool:${name}`, fromTool: true });
}

window.FrostlineTools = { open: (name, opts) => openTool(name, opts || {}), close: () => closeTool() };

document.getElementById('drawer-sections')?.addEventListener('click', (e) => {
  const row = e.target.closest?.('[data-tool]');
  if (!row) return;
  window.FrostlineHost?.closeMenu?.();
  openTool(row.dataset.tool, { from: document.getElementById('hamburger') });
});
