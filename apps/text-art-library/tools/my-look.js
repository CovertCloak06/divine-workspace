// Frostline — "My look" (☰ › My look): this device's own colours and text size, shown in the
// Game tools overlay. Every change shows at once everywhere (window.FrostlineLook, set up by the
// <head> script in index.html, works out readable colours and saves the look on this device).
// Pure page code: no chat, no Supabase, no network.
import { el } from './wos-ui.js';

// This screen's own styles come with its code; the screen is drawn once they are in.
await new Promise((done) => {
  const boot = document.querySelector('script[src*="tools/tools-boot.js"]')?.getAttribute('src') || '';
  const v = (/[?&]v=([\w-]+)/.exec(boot) || [])[1];
  const link = document.createElement('link');
  link.rel = 'stylesheet';
  link.href = new URL('./my-look.css', import.meta.url).pathname + (v ? `?v=${v}` : '');
  link.addEventListener('load', done);
  link.addEventListener('error', done);
  setTimeout(done, 3000);
  document.head.append(link);
});

/** The ready-made looks, in the order shown (their colours come from FrostlineLook). */
export const LOOKS = [
  ['frostline', 'Frostline'], ['viking', 'Viking'], ['frostfire', 'Frostfire'], ['aurora', 'Aurora'], ['monochrome', 'Monochrome'],
  ['midnight', 'Midnight'], ['light', 'Light'], ['contrast', 'High contrast'],
];
export const ACCENTS = [
  ['Ice blue', '#4a9fd4'], ['Teal', '#1fa38c'], ['Green', '#3fa35a'], ['Gold', '#e0a526'],
  ['Orange', '#e87420'], ['Red', '#d9434b'], ['Pink', '#d4508f'], ['Purple', '#8f74d1'],
];
export const BACKGROUNDS = [
  ['Navy', '#0d1a2e'], ['Midnight', '#04070d'], ['Charcoal', '#1a1b1e'], ['Forest', '#0e231b'],
  ['Plum', '#22132e'], ['Cocoa', '#1c1310'], ['Mist', '#e8edf3'], ['White', '#ffffff'],
];
/** Looks that are whole themes (their own pictures and effects: themes/<id>.css). */
export const THEMES = ['viking'];
export const SIZES = [['smaller', 'Smaller'], ['normal', 'Normal'], ['larger', 'Larger']];
export const NUDGED = 'Adjusted slightly so text stays readable';
const FROSTLINE = { bg: '#0d1a2e', accent: '#4a9fd4' };   // Frostline's own panel and accent

/** A look's own background and accent (what its swatch shows). */
function colours(api, preset) {
  if (preset === 'frostline') return FROSTLINE;
  const v = api.compute({ v: 1, preset }).vars;
  return { bg: v['--look-surface-0'] || FROSTLINE.bg, accent: v['--look-accent'] || FROSTLINE.accent };
}

/** Arrow keys (and Home / End) in a radio group → the index to move to, or null. */
function arrowTo(e, i, n) {
  const keys = { ArrowRight: i + 1, ArrowDown: i + 1, ArrowLeft: i - 1, ArrowUp: i - 1, Home: 0, End: n - 1 };
  if (!(e.key in keys) || e.altKey || e.ctrlKey || e.metaKey) return null;
  e.preventDefault();
  return (keys[e.key] + n) % n;
}

/** A row of radio buttons (role=radio, one tab stop, arrow keys move and choose).
 *  items: [{ value, label, kids, cls, onClick }] — onClick(value) replaces choosing (the Custom… swatch). */
function radioGroup({ labelledby, cls, items, onPick }) {
  const row = el('div', { class: cls, role: 'radiogroup', 'aria-labelledby': labelledby });
  const buttons = items.map((it, i) => {
    const b = el('button', { type: 'button', role: 'radio', class: it.cls || '', 'aria-checked': 'false', tabindex: '-1', 'data-value': it.value, ...(it.label ? { 'aria-label': it.label } : {}) }, it.kids);
    b.addEventListener('click', () => (it.onClick ? it.onClick(it.value) : onPick(it.value)));
    b.addEventListener('keydown', (e) => {
      const j = arrowTo(e, i, items.length);
      if (j === null) return;
      buttons[j].focus();
      onPick(items[j].value, { key: true });
    });
    row.append(b);
    return b;
  });
  return {
    node: row,
    buttons,
    /** Tick the button for `value` (the first one when none matches). */
    sync(value) {
      let on = buttons.findIndex((b) => b.dataset.value === value);
      buttons.forEach((b, i) => { b.setAttribute('aria-checked', String(i === on)); b.tabIndex = i === (on < 0 ? 0 : on) ? 0 : -1; });
      if (on < 0) on = 0;
      return buttons[on];
    },
  };
}

export function mount(body, { toast } = {}) {
  const api = window.FrostlineLook;
  if (!api) { body.append(el('p', { class: 'wt-dim', text: 'My look is not available here.' })); return {}; }
  let look = api.get();
  const lastCustom = { accent: null, bg: null };          // the Custom… swatches keep their last colour
  let frame = 0;
  let pending = null;

  const note = el('p', { class: 'lk-note', role: 'status', 'aria-live': 'polite' });
  const say = (adjusted) => { note.textContent = adjusted ? NUDGED : ''; note.hidden = !adjusted; };

  /** Save and show a look now (colour pickers: at most once a frame). */
  function put(next, { soon = false } = {}) {
    look = { ...look, ...next };
    if (look.accent && !ACCENTS.some(([, c]) => c === look.accent)) lastCustom.accent = look.accent;
    if (look.bg && !BACKGROUNDS.some(([, c]) => c === look.bg)) lastCustom.bg = look.bg;
    const run = () => {
      frame = 0;
      const r = api.set(pending || look);
      pending = null;
      look = r.look;
      say(r.adjusted);
      sync();
    };
    if (!soon) { cancelAnimationFrame(frame); pending = null; run(); return; }
    pending = look;
    if (!frame) frame = requestAnimationFrame(run);
  }

  /* ---- the sample at the top: a few pieces of the site in this look ---- */
  const sample = el('div', { class: 'lk-sample', 'aria-hidden': 'true' },
    el('div', { class: 'lk-sample-top' }, el('span', { class: 'lk-sample-title', text: 'Frostline' }), el('span', { class: 'lk-sample-dim', text: 'Sample' })),
    el('div', { class: 'lk-sample-row' }, el('span', { class: 'lk-bubble', text: 'Bear at 19:00?' })),
    el('div', { class: 'lk-sample-row is-mine' }, el('span', { class: 'lk-bubble is-mine', text: 'On my way!' })),
    el('div', { class: 'lk-sample-row' }, el('span', { class: 'lk-sample-btn', text: 'Copy' }), el('span', { class: 'lk-sample-dim', text: 'Times are in UTC' })));

  /* ---- ready-made looks ---- */
  const presets = radioGroup({
    labelledby: 'lk-h-look',
    cls: 'lk-looks',
    items: LOOKS.map(([id, name]) => {
      const c = colours(api, id);
      const full = THEMES.includes(id);   // a full theme: its own pictures, not just colours
      return {
        value: id,
        cls: full ? 'lk-look is-theme' : 'lk-look',
        kids: [
          el('span', { class: 'lk-look-sw', style: `--sw-bg:${c.bg};--sw-ac:${c.accent}`, 'aria-hidden': 'true' }),
          el('span', { class: 'lk-look-words' }, el('span', { class: 'lk-look-name', text: name }), full ? el('span', { class: 'lk-look-tag', text: 'Full theme' }) : null),
        ],
      };
    }),
    onPick: (id) => put({ preset: id, accent: null, bg: null }),
  });

  /* ---- accent and background swatches (the look's own, 8 colours, Custom…) ---- */
  function swatches(kind, heading, list) {
    const word = kind === 'accent' ? 'Accent' : 'Background';
    const input = el('input', { type: 'color', class: 'lk-color-in', tabindex: '-1', 'aria-hidden': 'true' });
    const own = () => colours(api, look.preset)[kind];
    const custom = el('span', { class: 'lk-sw lk-sw-custom', 'aria-hidden': 'true' });
    const pick = () => {
      input.value = look[kind] || lastCustom[kind] || own();
      try { input.showPicker(); } catch { input.click(); }
    };
    input.addEventListener('input', () => put({ [kind]: input.value.toLowerCase() }, { soon: true }));
    input.addEventListener('change', () => put({ [kind]: input.value.toLowerCase() }));
    const group = radioGroup({
      labelledby: `lk-h-${kind}`,
      cls: 'lk-swatches',
      items: [
        { value: 'own', label: `${word}: the look’s own`, cls: 'lk-swatch is-own', kids: [el('span', { class: 'lk-sw lk-sw-own', 'aria-hidden': 'true' })] },
        ...list.map(([name, c]) => ({ value: c, label: `${word}: ${name}`, cls: 'lk-swatch', kids: [el('span', { class: 'lk-sw', style: `--sw:${c}`, 'aria-hidden': 'true' })] })),
        { value: 'custom', label: `${word}: Custom…`, cls: 'lk-swatch is-custom', kids: [custom, el('span', { class: 'lk-custom-word', text: 'Custom…', 'aria-hidden': 'true' })], onClick: pick },
      ],
      onPick: (v, { key } = {}) => {
        if (v === 'own') put({ [kind]: null });
        else if (v === 'custom') {
          // arrow keys choose the last custom colour; with none yet, Custom… is only focused
          // (Enter or Space opens the colour picker)
          const c = look[kind] && !list.some(([, x]) => x === look[kind]) ? look[kind] : lastCustom[kind];
          if (!key) pick(); else if (c) put({ [kind]: c });
        }
        else put({ [kind]: v });
      },
    });
    const sync = () => {
      const v = look[kind];
      const value = !v ? 'own' : list.some(([, c]) => c === v) ? v : 'custom';
      group.sync(value);
      group.buttons[0].querySelector('.lk-sw-own').style.setProperty('--sw', own());
      const shown = value === 'custom' ? v : lastCustom[kind];
      if (shown) custom.style.setProperty('--sw', shown); else custom.style.removeProperty('--sw');
      custom.classList.toggle('has-colour', !!shown);
    };
    const node = el('section', { class: 'wt-card lk-card' }, el('h3', { class: 'wt-h', id: `lk-h-${kind}`, text: heading }), group.node, input);
    return { node, sync };
  }
  const accents = swatches('accent', 'Accent colour', ACCENTS);
  const backgrounds = swatches('bg', 'Background colour', BACKGROUNDS);
  // a full theme has its own dark room and frames: its background is not changed (the accent still is)
  const themeNote = el('p', { class: 'wt-dim lk-theme-note' });

  /* ---- text size ---- */
  const sizes = radioGroup({
    labelledby: 'lk-h-text',
    cls: 'lk-sizes',
    items: SIZES.map(([v, name]) => ({ value: v, cls: `lk-size is-${v}`, kids: [el('span', { class: 'lk-size-aa', text: 'Aa', 'aria-hidden': 'true' }), el('span', { text: name })] })),
    onPick: (v) => put({ text: v }),
  });

  const reset = el('button', { type: 'button', class: 'wt-btn lk-reset', text: 'Reset to Frostline default' });
  reset.addEventListener('click', () => {
    cancelAnimationFrame(frame); frame = 0; pending = null;
    const r = api.reset();
    look = r.look;
    say(false);
    sync();
    toast?.('Back to the Frostline look');
  });

  function sync() {
    presets.sync(look.preset);
    accents.sync();
    backgrounds.sync();
    const theme = THEMES.includes(look.preset) && LOOKS.find(([id]) => id === look.preset)[1];
    backgrounds.node.hidden = !!theme;
    themeNote.hidden = !theme;
    themeNote.textContent = theme ? `${theme} has its own room and frames, so its background stays as it is. You can still change the accent colour.` : '';
    sizes.sync(look.text);
  }

  body.append(el('div', { class: 'wt-wrap lk-wrap' },
    sample,
    el('section', { class: 'wt-card lk-card' }, el('h3', { class: 'wt-h', id: 'lk-h-look', text: 'Ready-made looks' }), presets.node),
    accents.node,
    backgrounds.node,
    themeNote,
    note,
    el('section', { class: 'wt-card lk-card' }, el('h3', { class: 'wt-h', id: 'lk-h-text', text: 'Text size' }), sizes.node),
    reset,
    el('p', { class: 'wt-dim wt-foot', text: 'Your look is saved on this device only. Text is always kept readable.' })));
  say(api.compute(look).adjusted);
  sync();
  // another tab (or step 2's account sync) changed the look while this screen is open
  const stop = api.onChange((l) => { if (JSON.stringify(l) !== JSON.stringify(look)) { look = l; say(api.compute(look).adjusted); sync(); } });
  return { destroy() { stop(); cancelAnimationFrame(frame); } };
}
