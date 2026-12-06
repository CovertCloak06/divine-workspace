/* Frostline AI Studio — shared UI pieces: dialogs, art previews, meter, badges. */

import { h, clear } from './dom.js';

let dialogHost = document.body;
export function setDialogHost(el) { dialogHost = el; }

/* Where an error thrown by a dialog button's action is reported (the Studio sets a toast). */
let reportError = (err) => { console.error('AI Studio dialog action failed', err); };
export function setErrorReporter(fn) { reportError = typeof fn === 'function' ? fn : reportError; }

/* ------------------------------------------------------------------ dialogs */

/* A bottom sheet on phones, a centred card on larger screens. Esc and a tap on
 * the dim area close it; focus goes in and comes back out. Returns { el, close }. */
export function openDialog({ title, content, actions = [], onClose, labelledBy = 'ais-dialog-title' }) {
  const previous = document.activeElement;
  const buttons = [];
  let working = false;
  // While an action is running (it may ask a question, or talk to the server) every button is off,
  // so a second tap cannot run it twice; an action that throws is reported, and the dialog stays.
  const run = async (a) => {
    if (working) return;
    working = true;
    buttons.forEach((b) => { b.disabled = true; });
    let keepOpen = false;
    try {
      keepOpen = a.onClick ? await a.onClick(api) === false : false;
    } catch (err) {
      reportError(err);
      keepOpen = true;
    } finally {
      working = false;
      buttons.forEach((b, i) => { b.disabled = Boolean(actions[i].disabled); });
    }
    if (!keepOpen) api.close();
  };
  const dialog = h('div', { class: 'ais-dialog', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': labelledBy },
    title ? h('h3', { id: labelledBy }, title) : null,
    content,
    actions.length ? h('div', { class: 'ais-dialog-actions' }, actions.map((a) => {
      const b = h('button', {
        type: 'button',
        class: `ais-btn ${a.kind === 'primary' || !a.kind ? '' : a.kind}`.trim(),
        disabled: a.disabled,
        onClick: () => run(a),
      }, a.label);
      buttons.push(b);
      return b;
    })) : null);
  const scrim = h('div', { class: 'ais-scrim' }, dialog);
  let closed = false;
  const api = {
    el: dialog,
    close() {
      if (closed) return;
      closed = true;
      scrim.remove();
      document.removeEventListener('keydown', onKey, true);
      if (previous && previous.focus && previous.isConnected) previous.focus();
      if (onClose) onClose();
    },
  };
  function onKey(e) {
    if (e.key === 'Escape') { e.stopPropagation(); e.preventDefault(); api.close(); }
  }
  scrim.addEventListener('mousedown', (e) => { if (e.target === scrim) api.close(); });
  document.addEventListener('keydown', onKey, true);
  dialogHost.append(scrim);
  const first = dialog.querySelector('input, textarea, select, button.ais-btn');
  if (first) setTimeout(() => first.focus(), 30);
  return api;
}

export function confirmDialog({ title, body, confirmLabel = 'OK', cancelLabel = 'Cancel', danger = false }) {
  return new Promise((resolve) => {
    let answer = false;
    openDialog({
      title,
      content: [].concat(body).map((p) => (typeof p === 'string' ? h('p', null, p) : p)),
      actions: [
        { label: cancelLabel, kind: 'ghost', onClick: () => { answer = false; } },
        { label: confirmLabel, kind: danger ? 'danger' : 'primary', onClick: () => { answer = true; } },
      ],
      onClose: () => resolve(answer),
    });
  });
}

/* Asks for one line (or a few) of text. Resolves with the string, or null if cancelled. */
export function promptDialog({ title, label, value = '', placeholder = '', multiline = false, confirmLabel = 'OK', hint = '', maxLength = 200 }) {
  return new Promise((resolve) => {
    let answer = null;
    const field = multiline
      ? h('textarea', { id: 'ais-prompt-field', rows: 3, value, placeholder, maxLength })
      : h('input', { id: 'ais-prompt-field', type: 'text', value, placeholder, maxLength, autocomplete: 'off' });
    const submit = (api) => { answer = field.value; api.close(); return false; };
    const dlg = openDialog({
      title,
      content: h('div', { class: 'ais-field' }, label ? h('label', { for: 'ais-prompt-field' }, label) : null, field, hint ? h('p', { class: 'ais-hint' }, hint) : null),
      actions: [
        { label: 'Cancel', kind: 'ghost', onClick: () => { answer = null; } },
        { label: confirmLabel, kind: 'primary', onClick: (api) => submit(api) },
      ],
      onClose: () => resolve(answer),
    });
    field.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !multiline) { e.preventDefault(); submit(dlg); } });
  });
}

export function infoDialog({ title, content, closeLabel = 'Close' }) {
  return openDialog({ title, content, actions: [{ label: closeLabel, kind: 'ghost' }] });
}

/* ------------------------------------------------------------------ previews */

/* The art as the app itself draws it. view: 'game' (the chat bubble, wrapped) or
 * 'flat' (rigid rows). Returns { el, fit }; call fit() once mounted. */
export function artView(host, art, view) {
  const frozen = host.previewNode(art, view === 'flat' ? 'flat' : 'wrap');
  const el = view === 'flat'
    ? h('div', { class: 'ais-flat' }, frozen)
    : h('div', { class: 'wos-preview' }, h('pre', { class: 'art-render has-bmp' }, frozen));
  return { el, fit: () => host.fit(frozen), frozen };
}

export function artThumb(host, art) {
  const frozen = host.previewNode(art, 'flat');
  const el = h('div', { class: 'ais-thumb' }, frozen);
  return { el, fit: () => host.fit(frozen) };
}

/* Mounts a preview and fits it after layout. */
export function mount(container, view) {
  clear(container);
  container.append(view.el);
  requestAnimationFrame(() => { view.fit(); requestAnimationFrame(view.fit); });
}

/* --------------------------------------------------------------- compatibility */

const LEVEL_TEXT = { safe: 'Predicted to fit', warn: 'Close to the limit', fail: 'Predicted too wide' };

/* The width meter. info = { level, width }; limits = { safe, hard }. It always says
 * "predicted": nothing here has been tested in the game. */
export function meter(info, limits) {
  const cap = limits.hard * 1.3;
  const pct = Math.max(2, Math.min(100, (info.width / cap) * 100));
  const tick = (v) => h('span', { class: 'ais-meter-tick', style: { left: `${(v / cap) * 100}%` } });
  return h('div', { class: `ais-meter ${info.level}`, role: 'group', 'aria-label': 'Predicted chat width' },
    h('div', { class: 'ais-meter-line' },
      h('span', null, h('span', { class: `ais-lvl ${info.level}` }, LEVEL_TEXT[info.level] || info.level), ' (heuristic)'),
      h('span', null, `${Number(info.width).toFixed(1)} / ${limits.safe} safe · ${limits.hard} max`)),
    h('div', { class: 'ais-meter-bar', 'aria-hidden': 'true' }, h('div', { class: 'ais-meter-fill', style: { width: `${pct}%` } }), tick(limits.safe), tick(limits.hard)),
    h('div', { class: 'ais-note' }, 'A prediction from Frostline’s width model. Only pasting it into Whiteout Survival can confirm it.'));
}

export function badge(text, kind = '', title = '') {
  return h('span', { class: `ais-badge ${kind}`.trim(), title: title || undefined }, text);
}

/* The badges that describe an artwork's standing, honestly worded. `dirty`: the text on screen is
 * not what was saved, so a "tested" mark (which vouches for one exact text) and a "published"
 * mark no longer describe it. */
export function standingBadges(w, wosLevel, { dirty = false } = {}) {
  const out = [];
  if (w.favorite) out.push(badge('★ Favourite', 'warn'));
  const v = w.verification && w.verification.state === 'verified' && !dirty;
  out.push(v
    ? badge('✓ Tested in game by you', 'good', 'You marked this as pasted into Whiteout Survival and looking right.')
    : badge('Not tested in game', '', dirty && w.verification && w.verification.state === 'verified'
      ? 'This was tested before you changed it. A tested mark only covers the exact text that was pasted.'
      : 'Compatibility is a prediction until you paste it into the game and mark it tested.'));
  if (w.published) {
    const current = w.published.current && !dirty;
    out.push(badge(current ? '↑ Published' : '↑ Published (older version)', current ? 'good' : 'warn'));
  }
  if (wosLevel === 'warn') out.push(badge('Near width limit', 'warn'));
  if (wosLevel === 'fail') out.push(badge('Too wide', 'bad'));
  return out;
}
