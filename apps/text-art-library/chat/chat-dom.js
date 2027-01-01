// Frostline chat — small DOM helpers shared by the chat screens.
// Everything a member typed is put on the page with textContent (never as HTML).

/** h('div', { class: 'x', onclick, text: 'hi', attrs... }, ...children) */
export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else if (k === 'checked' || k === 'disabled' || k === 'hidden' || k === 'required') el[k] = !!v;
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of children.flat(Number.POSITIVE_INFINITY)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

export function clear(el) { while (el.firstChild) el.firstChild.remove(); return el; }

/** parent.append(...) that skips null / false / undefined (plain append would print "null"). */
export function add(parent, ...kids) {
  for (const k of kids.flat(Number.POSITIVE_INFINITY)) if (k !== null && k !== undefined && k !== false) parent.append(k);
  return parent;
}

/** The name to show for a member: display name, else username. */
export function nameOf(p) {
  if (!p) return 'Removed member';
  return (p.display_name && String(p.display_name).trim()) || p.username || 'Member';
}

const AVATAR_COLORS = ['#3b82c4', '#2f9e8f', '#8a5cc2', '#c2577a', '#c98a2b', '#4f8f3a', '#5a6fd1', '#b3563d'];
function hash(s) {
  let x = 0;
  for (let i = 0; i < s.length; i++) x = (x * 31 + s.charCodeAt(i)) >>> 0;
  return x;
}

// Light, readable-on-dark colours for names in group chats (one per member, always the same).
// wos135: each is a --look-name-N setting with the colour as its fallback, so a personal look
// (☰ › My look, index.html) can swap in a version that reads on its own background.
const NAME_COLORS = ['#7cc4f0', '#6ee7b7', '#f9a8d4', '#fcd34d', '#c4b5fd', '#fdba74', '#86efac', '#a5b4fc', '#f0abfc', '#5eead4', '#fca5a5', '#bef264'];
/** The colour of a member's name in group chats (a CSS colour value). */
export function nameColor(seed) {
  const i = hash(String(seed || '')) % NAME_COLORS.length;
  return `var(--look-name-${i}, ${NAME_COLORS[i]})`;
}

/** 5 = owner, 4 = leader, 1 = member, 0 = not in the group (as the database's group_rank). */
export const rankOf = (role) => (role === 'owner' ? 5 : role === 'leader' ? 4 : role ? 1 : 0);

/** A small rank chip next to a name in a group: owner / leader (R5 / R4 in alliances). */
export function rankChip(role, { alliance = false } = {}) {
  if (role !== 'owner' && role !== 'leader') return null;
  const label = alliance ? (role === 'owner' ? 'R5' : 'R4') : role;
  return h('span', { class: `chat-rank is-${role}`, text: label, title: role === 'owner' ? 'Group owner' : 'Group leader' });
}

/** A round initial badge, colored per member (or a group icon). */
export function avatar(seed, label, { group = false, size = 40 } = {}) {
  const letter = group ? '👥' : (Array.from(String(label || '?').trim())[0] || '?').toUpperCase();
  return h('span', {
    class: `chat-avatar${group ? ' is-group' : ''}`,
    style: `--av:${AVATAR_COLORS[hash(String(seed || label || '')) % AVATAR_COLORS.length]};--av-size:${size}px`,
    'aria-hidden': 'true',
    text: letter,
  });
}

const sameDay = (a, b) => a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();

/** "3:42 PM" today, "Tue" this week, "Dec 3" this year, else "Dec 3, 2025". */
export function shortTime(iso, now = new Date()) {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  if (sameDay(d, now)) return d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  const days = (now - d) / 86400000;
  if (days < 6.5 && days > 0) return d.toLocaleDateString([], { weekday: 'short' });
  if (d.getFullYear() === now.getFullYear()) return d.toLocaleDateString([], { month: 'short', day: 'numeric' });
  return d.toLocaleDateString([], { month: 'short', day: 'numeric', year: 'numeric' });
}

/** Time for a message bubble: always the clock time, with the day when not today. */
export function messageTime(iso, now = new Date()) {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const t = d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  return sameDay(d, now) ? t : `${shortTime(iso, now)} · ${t}`;
}

/** A labelled field with an input (or textarea) inside. */
export function field(label, input, hint) {
  const id = input.id || `cf-${Math.random().toString(36).slice(2, 9)}`;
  input.id = id;
  return h('div', { class: 'chat-field' },
    h('label', { for: id, text: label }),
    input,
    hint ? h('div', { class: 'chat-hint', text: hint }) : null);
}

/** A simple "busy" wrapper for buttons: disables while the promise runs. */
export async function busy(btn, fn) {
  if (btn.disabled) return undefined;
  btn.disabled = true;
  btn.classList.add('is-busy');
  try { return await fn(); } finally { btn.disabled = false; btn.classList.remove('is-busy'); }
}

/** Copy plain text (falls back to a hidden textarea when the clipboard API is blocked). */
export async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch { /* fall back */ }
  const ta = h('textarea', { style: 'position:fixed;opacity:0;top:0;left:0' });
  ta.value = text;
  document.body.append(ta);
  ta.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch { /* nothing more to try */ }
  ta.remove();
  return ok;
}
