/* Frostline AI Studio — the Create tab's settings panel and picture attach. */

import { h } from './dom.js';
import { pickCharacters, pickReferences, pictureDialog } from './pickers.js';
import { CATEGORIES, MODES } from './schema.js';
import { applyProfile, blankWork, pushUndo } from './state.js';

const MODE_LABEL = { ascii: 'ASCII', unicode: 'Unicode', braille: 'Braille', emoji: 'Emoji', mixed: 'Mixed' };
const COMPLEXITY = ['', 'Very simple', 'Simple', 'Moderate', 'Detailed', 'Very intricate'];
const DETAIL = ['', 'Minimal lines', 'Light lines', 'Balanced', 'Rich shading', 'Maximum shading'];

/* ui: what the panel needs from the Create view (the prompt box, a toast, the attach strip, a repaint).
 * Returns { el, sync } where sync() copies the state into the controls. */
export function createSettingsPanel(ctx, ui) {
  const { S, host } = ctx;
  const { promptField, toast, renderAttach, scheduleRender, hasArt } = ui;
  const controlRefs = {};          // the settings controls, so they can be re-synced from state

  /* ----------------------------------------------------------- settings panel */
  function buildSettings() {
    const id = (n) => `ais-s-${n}`;
    const persist = () => ctx.persistSettings();
    const select = (key, label, options, onChange) => {
      const sel = h('select', { id: id(key) }, options.map(([v, t]) => h('option', { value: v }, t)));
      sel.addEventListener('change', () => { onChange(sel.value); persist(); scheduleRender(); });
      controlRefs[key] = sel;
      return h('div', { class: 'ais-field' }, h('label', { for: id(key) }, label), sel);
    };
    const range = (key, label, min, max, onChange, fmt = (v) => String(v), hint) => {
      const out = h('span', { class: 'ais-val' });
      const input = h('input', { id: id(key), type: 'range', min, max, step: 1 });
      input.addEventListener('input', () => { onChange(Number(input.value)); out.textContent = fmt(Number(input.value)); persist(); });
      controlRefs[key] = { input, out, fmt };
      return h('div', { class: 'ais-field' }, h('label', { for: id(key) }, label, out), input, hint ? h('p', { class: 'ais-hint' }, hint) : null);
    };
    const palBtn = h('button', { type: 'button', class: 'ais-btn ghost small', id: id('palette') }, 'Characters');
    palBtn.addEventListener('click', async () => {
      const r = await pickCharacters(host, { palette: S.controls.palette, strict: S.controls.paletteStrict });
      if (!r) return;
      S.controls.palette = r.palette;
      S.controls.paletteStrict = r.strict && r.palette.length > 0;
      persist();
      syncSettings();
      scheduleRender();
    });
    controlRefs.palette = palBtn;
    const refBtn = h('button', { type: 'button', class: 'ais-btn ghost small', id: id('refs') }, 'Choose pieces');
    refBtn.addEventListener('click', async () => {
      const ids = await pickReferences(host, { selectedIds: S.refs.selectedIds });
      if (ids) { S.refs.selectedIds = ids; syncSettings(); }
    });
    controlRefs.refs = refBtn;
    const autoBox = h('input', { id: id('auto'), type: 'checkbox' });
    autoBox.addEventListener('change', () => { S.refs.auto = autoBox.checked; persist(); });
    controlRefs.auto = autoBox;
    const styleSel = h('select', { id: id('style') });
    styleSel.addEventListener('change', () => {
      applyProfile(S, S.profiles.find((p) => p.id === styleSel.value) || null);
      persist();
      syncSettings();
      scheduleRender();
    });
    controlRefs.style = styleSel;
    const fileInput = h('input', { type: 'file', accept: 'image/*', hidden: true, id: id('file') });
    fileInput.addEventListener('change', async () => {
      const file = fileInput.files && fileInput.files[0];
      fileInput.value = '';
      if (file) await usePicture(file);
    });
    controlRefs.file = fileInput;

    return h('details', { class: 'ais-settings', open: true },
      h('summary', null, 'Settings'),
      h('div', { class: 'ais-settings-body' },
        h('div', { class: 'ais-grid2' },
          select('mode', 'Style of characters', MODES.map((m) => [m, MODE_LABEL[m]]), (v) => { S.controls.mode = v; }),
          select('symmetry', 'Symmetry', [['any', 'Any'], ['symmetrical', 'Symmetrical'], ['asymmetrical', 'Asymmetrical']], (v) => { S.controls.symmetry = v; })),
        range('width', 'Width', 12, 60, (v) => { S.controls.width = v; }, (v) => `${v} columns`, 'About 30 fits the game chat; 34 is the most it can show.'),
        range('height', 'Height', 4, 40, (v) => { S.controls.height = v; }, (v) => `${v} rows`),
        h('div', { class: 'ais-grid2' },
          range('complexity', 'Complexity', 1, 5, (v) => { S.controls.complexity = v; }, (v) => COMPLEXITY[v]),
          range('detail', 'Detail', 1, 5, (v) => { S.controls.detail = v; }, (v) => DETAIL[v])),
        h('div', { class: 'ais-grid2' },
          select('variations', 'Variations', [1, 2, 3, 4, 5].map((n) => [String(n), n === 1 ? 'Just one' : `${n} to choose from`]), (v) => { S.controls.variations = Number(v); }),
          select('category', 'Category', [['', 'Auto'], ...CATEGORIES.map((c) => [c, c])], (v) => { S.controls.category = v; })),
        h('div', { class: 'ais-field' }, h('label', { for: id('palette') }, 'Characters'), h('div', { class: 'ais-row' }, palBtn)),
        h('div', { class: 'ais-field' }, h('label', { for: id('style') }, 'Style profile'), styleSel,
          h('p', { class: 'ais-hint' }, 'Reuse a saved look. Manage them in the Styles tab.')),
        h('div', { class: 'ais-field' }, h('label', null, 'Learn from the library'),
          h('div', { class: 'ais-check' }, autoBox, h('label', { for: id('auto') }, 'Show the AI similar pieces automatically')),
          range('count', 'How many similar pieces', 0, 5, (v) => { S.refs.count = v; }, (v) => String(v)),
          h('div', { class: 'ais-row' }, refBtn),
          h('p', { class: 'ais-hint' }, 'Only a few relevant pieces are sent, for style only. Nothing is learned permanently and nothing in the library is changed.')),
        h('div', { class: 'ais-field' }, h('label', { for: id('file') }, 'Picture'),
          h('div', { class: 'ais-row' },
            h('button', { type: 'button', class: 'ais-btn ghost small', onClick: () => fileInput.click() }, '🖼 Convert or attach a picture…'), fileInput),
          h('p', { class: 'ais-hint' }, 'Turn a photo into text art right here, or let the AI look at it while it draws.'))));
  }

  function syncSettings() {
    const c = S.controls;
    const set = (key, v, fmt) => { const r = controlRefs[key]; if (r && r.input) { r.input.value = String(v); r.out.textContent = (fmt || r.fmt)(v); } };
    controlRefs.mode.value = c.mode;
    controlRefs.symmetry.value = c.symmetry;
    controlRefs.variations.value = String(c.variations);
    controlRefs.category.value = c.category || '';
    set('width', c.width);
    set('height', c.height);
    set('complexity', c.complexity);
    set('detail', c.detail);
    set('count', S.refs.count);
    controlRefs.auto.checked = S.refs.auto;
    controlRefs.palette.textContent = c.palette.length ? `${c.palette.length} characters${c.paletteStrict ? ' (strict)' : ''}` : 'Choose characters…';
    controlRefs.refs.textContent = S.refs.selectedIds.length ? `${S.refs.selectedIds.length} picked by you` : 'Pick specific pieces…';
    const sel = controlRefs.style;
    sel.replaceChildren(h('option', { value: '' }, 'None'), ...S.profiles.map((p) => h('option', { value: p.id }, p.name)));
    sel.value = S.profile ? S.profile.id : '';
  }

  async function usePicture(file) {
    const r = await pictureDialog(host, file, { width: S.controls.width });
    if (!r) return;
    if (r.aiImage) {
      S.image = { dataUrl: r.aiImage, name: r.name };
      renderAttach();
      toast('The AI will look at that picture with your next message.');
      promptField.focus();
      return;
    }
    if (r.art) {
      if (hasArt()) pushUndo(S); else { S.undo = []; S.redo = []; }
      const keepId = hasArt() ? S.work : null;
      if (!keepId) S.work = blankWork();
      S.work.art = r.art;
      if (!S.work.title) S.work.title = r.title;
      S.work.source = { kind: 'image', prompt: '' };
      toast('Converted. You can edit it, or ask the AI to improve it.');
      scheduleRender();
    }
  }

  return { el: buildSettings(), sync: syncSettings };
}
