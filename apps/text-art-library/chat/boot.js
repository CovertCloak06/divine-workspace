// Frostline chat — the tiny part that loads with the gallery. It wires the Chat button
// in the menu (☰) (and "Send to a friend" in the picture view). The chat itself and the
// Supabase library load only when someone opens chat — or quietly in the background
// for a member already signed in on this device, so the unread badge can show.
import { hasSavedSession } from './chat-api.js';

const btn = document.getElementById('btn-chat');
let uiPromise = null;

function loadUi() {
  if (!uiPromise) {
    uiPromise = import('./chat-ui.js')
      .then((m) => m.ensureChat())
      .catch((e) => { uiPromise = null; throw e; });
  }
  return uiPromise;
}

async function open(opts) {
  if (btn) btn.classList.add('is-loading');
  try {
    const chat = await loadUi();
    await chat.open(opts);
  } catch {
    const toast = window.FrostlineHost?.toast;
    if (toast) toast('Chat could not load — check your connection');
  } finally {
    if (btn) btn.classList.remove('is-loading');
  }
}

window.FrostlineChat = {
  open: () => open({}),
  /** An alliance join link / code: the join screen (or one tap, when signed in). */
  join: (code) => open({ join: code }),
  /** art: { id, title, art } — opens chat on "Send to…" for that piece. */
  shareArt: (art) => open({ share: art }),
};

if (btn) {
  btn.addEventListener('click', () => {
    window.FrostlineHost?.closeMenu?.();   // the menu slides away, chat opens over the gallery
    open({});
  });
}

// Opened from an alliance join link: index.html already took the code out of the address
// bar (before anything could log it) and left it here for one use.
let joinCode = null;
try { joinCode = sessionStorage.getItem('frostline:join'); sessionStorage.removeItem('frostline:join'); } catch { /* blocked */ }
if (joinCode && /^[A-Z0-9]{8}$/.test(joinCode)) open({ join: joinCode });

// A join link opened while the site is already open in this tab only changes the #…:
// take the code out of the address bar the same way, then open it.
window.addEventListener('hashchange', () => {
  const m = /(?:^#|[#&])join=([A-Za-z0-9-]{8,9})/.exec(location.hash || '');
  if (!m) return;
  try { history.replaceState(history.state, '', location.pathname + location.search); } catch { /* old browser */ }
  const code = m[1].replace('-', '').toUpperCase();
  if (/^[A-Z0-9]{8}$/.test(code)) open({ join: code });
});

if (hasSavedSession()) {
  const start = () => loadUi().then((chat) => chat.startBackground()).catch(() => {});
  if ('requestIdleCallback' in window) window.requestIdleCallback(start, { timeout: 5000 });
  else setTimeout(start, 2500);
}
