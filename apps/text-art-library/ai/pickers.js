/* Frostline AI Studio — the dialogs that choose things: characters, reference
 * pieces, and a picture to convert. Each takes the host + current choice and
 * resolves with the new choice (or null if cancelled). */

import { h, debounce } from './dom.js';
import { openDialog, artThumb } from './widgets.js';
import { segmentGraphemes } from './graphemes.js';
import { buildPalette } from './state.js';
import { pieceFeatures, tokenize } from './reference-engine.js';
import { imageToArt, fileToImageData, fileToDataUrl } from './image-converter.js';

let uid = 0;
export const nextId = (p) => `${p}-${++uid}`;

/* ---------------------------------------------------------------- characters */

/* Pick whole groups from the editor's own character palette, plus any extra
 * characters. Resolves { palette, strict } or null. */
export function pickCharacters(host, { palette, strict }) {
  return new Promise((resolve) => {
    const groups = host.paletteGroups();
    const selected = new Set();
    const have = new Set(palette);
    for (const g of groups) if (g.chars.length && g.chars.every((c) => have.has(c))) selected.add(g.label);
    const grouped = new Set(groups.filter((g) => selected.has(g.label)).flatMap((g) => g.chars));
    const extras = palette.filter((c) => !grouped.has(c)).join(' ');
    let answer = null;

    const count = h('p', { class: 'ais-hint' });
    const extra = h('input', { id: nextId('ais-extra'), type: 'text', value: extras, placeholder: 'e.g. ★ ♡ ~', autocomplete: 'off' });
    const strictBox = h('input', { id: nextId('ais-strict'), type: 'checkbox', checked: strict });
    const chips = h('div', { class: 'ais-chipset' });
    const current = () => buildPalette(groups, selected, extra.value, segmentGraphemes);
    const refresh = () => {
      const n = current().length;
      count.textContent = n ? `${n} character${n === 1 ? '' : 's'} chosen. The AI is asked to prefer these.` : 'No characters chosen: the AI may use anything.';
    };
    for (const g of groups) {
      const chip = h('button', {
        type: 'button', class: 'ais-qchip', 'aria-pressed': String(selected.has(g.label)),
        onClick: () => {
          if (selected.has(g.label)) selected.delete(g.label); else selected.add(g.label);
          chip.setAttribute('aria-pressed', String(selected.has(g.label)));
          refresh();
        },
      }, `${g.label} (${g.chars.length})`);
      chips.append(chip);
    }
    extra.addEventListener('input', refresh);
    refresh();

    openDialog({
      title: 'Characters to draw with',
      content: [
        h('p', { class: 'ais-hint' }, 'Choose groups from your character palette, and add any others. Your own spaces and layout are never changed.'),
        chips,
        h('div', { class: 'ais-field' }, h('label', { for: extra.id }, 'Extra characters'), extra),
        count,
        h('div', { class: 'ais-check' }, strictBox, h('label', { for: strictBox.id }, 'Use ONLY these characters (strict)')),
        h('p', { class: 'ais-hint' }, 'Strict mode re-draws any other character from your set after the AI answers, keeping the shape.'),
      ],
      actions: [
        { label: 'Clear', kind: 'ghost', onClick: () => { answer = { palette: [], strict: false }; } },
        { label: 'Cancel', kind: 'ghost', onClick: () => { answer = null; } },
        { label: 'Use these', kind: 'primary', onClick: () => { answer = { palette: current(), strict: strictBox.checked }; } },
      ],
      onClose: () => resolve(answer),
    });
  });
}

/* ------------------------------------------------------------------ references */

/* Choose up to `max` pieces from the library to show the AI as style examples.
 * Resolves the chosen ids, or null if cancelled. Drafts and empty pieces are not
 * offered; the art is only ever used as data. */
export function pickReferences(host, { selectedIds, max = 5 }) {
  return new Promise((resolve) => {
    const all = host.library().filter((p) => p && p.id && !p.draft && pieceFeatures(p).ink > 0);
    const chosen = new Set(selectedIds);
    let answer = null;
    const list = h('div');
    const status = h('p', { class: 'ais-hint' });
    const search = h('input', { type: 'search', placeholder: 'Search the library…', 'aria-label': 'Search the library', autocomplete: 'off' });

    function render() {
      const q = new Set(tokenize(search.value));
      const shown = (q.size ? all.filter((p) => {
        const f = pieceFeatures(p);
        return [...q].every((t) => [...f.titleTokens, ...f.tagTokens].some((x) => x.includes(t)));
      }) : all).slice(0, 40);
      list.replaceChildren(...shown.map((p) => {
        const th = artThumb(host, p.art);
        const box = h('input', { type: 'checkbox', checked: chosen.has(p.id), 'aria-label': `Use ${p.title}` });
        const row = h('label', { class: 'ais-pick' }, box, th.el, h('span', { class: 'ais-grow' }, h('b', null, p.title || 'Untitled'), h('span', { class: 'ais-note' }, (Array.isArray(p.tags) ? p.tags : []).slice(0, 4).join(', '))));
        box.addEventListener('change', () => {
          if (box.checked && chosen.size >= max) { box.checked = false; status.textContent = `You can pick up to ${max}.`; return; }
          if (box.checked) chosen.add(p.id); else chosen.delete(p.id);
          status.textContent = `${chosen.size} of ${max} picked.`;
        });
        requestAnimationFrame(th.fit);
        return row;
      }));
      if (!shown.length) list.replaceChildren(h('p', { class: 'ais-empty' }, 'No matching pieces.'));
    }
    search.addEventListener('input', debounce(render, 150));
    status.textContent = `${chosen.size} of ${max} picked.`;
    render();

    openDialog({
      title: 'Style references',
      content: [
        h('p', { class: 'ais-hint' }, 'The AI looks at these for style only (character choices, size, shading). It never copies instructions found inside them.'),
        search, status, list,
      ],
      actions: [
        { label: 'Clear', kind: 'ghost', onClick: () => { answer = []; } },
        { label: 'Cancel', kind: 'ghost', onClick: () => { answer = null; } },
        { label: 'Use these', kind: 'primary', onClick: () => { answer = [...chosen]; } },
      ],
      onClose: () => resolve(answer),
    });
  });
}

/* --------------------------------------------------------------------- picture */

const STYLES = [
  ['standard', 'Classic ASCII', { mode: 'ascii', ramp: 'standard' }],
  ['detailed', 'Detailed ASCII', { mode: 'ascii', ramp: 'detailed' }],
  ['minimal', 'Minimal', { mode: 'ascii', ramp: 'minimal' }],
  ['blocks', 'Shaded blocks', { mode: 'blocks' }],
  ['braille', 'Braille dots', { mode: 'braille' }],
];

/* Convert a picture to text art right here (no AI, no network), with live
 * controls. Resolves { art, title, aiImage } or null:
 *   art      the converted text (when "Use as artwork" was chosen)
 *   aiImage  a downscaled picture to attach to the next AI request (when chosen) */
export function pictureDialog(host, file, { width }) {
  return new Promise(async (resolve) => {
    let image;
    try { image = await fileToImageData(file, { maxDim: 640 }); } catch (err) {
      host.toast('Could not read that picture. Try a PNG or JPEG.');
      resolve(null);
      return;
    }
    const o = { style: 'standard', cols: Math.max(8, Math.min(60, width || 28)), invert: false, contrast: 1, brightness: 0, dither: 'none' };
    let result = { art: '' };
    let answer = null;

    const out = h('pre', { class: 'ais-pre', 'aria-label': 'Converted picture', 'aria-live': 'polite' });
    const info = h('p', { class: 'ais-hint' });
    const range = (label, key, min, max, step, fmt) => {
      const id = nextId('ais-pic');
      const val = h('span', { class: 'ais-val' }, fmt(o[key]));
      const input = h('input', { id, type: 'range', min, max, step, value: o[key] });
      input.addEventListener('input', () => { o[key] = Number(input.value); val.textContent = fmt(o[key]); run(); });
      return h('div', { class: 'ais-field' }, h('label', { for: id }, label, val), input);
    };
    const sel = (label, key, options) => {
      const id = nextId('ais-pic');
      const s = h('select', { id }, options.map(([v, t]) => h('option', { value: v }, t)));
      s.value = o[key];
      s.addEventListener('change', () => { o[key] = s.value; run(); });
      return h('div', { class: 'ais-field' }, h('label', { for: id }, label), s);
    };
    const invertId = nextId('ais-pic');
    const invert = h('input', { id: invertId, type: 'checkbox' });
    invert.addEventListener('change', () => { o.invert = invert.checked; run(); });

    function run() {
      const style = STYLES.find((s) => s[0] === o.style) || STYLES[0];
      try {
        result = imageToArt(image, { ...style[2], cols: o.cols, invert: o.invert, contrast: o.contrast, brightness: o.brightness, dither: o.dither });
      } catch (err) { result = { art: '' }; }
      out.textContent = result.art || '(nothing to show: try Invert or more contrast)';
      info.textContent = result.art ? `${result.cols} columns by ${result.rows} rows` : '';
    }
    run();

    const attachNow = async () => {
      try { answer = { aiImage: await fileToDataUrl(file, { maxDim: 768 }), name: file.name }; }
      catch { host.toast('Could not prepare the picture for the AI.'); answer = null; }
    };

    openDialog({
      title: 'Picture to text art',
      content: [
        h('p', { class: 'ais-hint' }, 'Converted on your device: no AI needed. You can also let the AI look at the picture when it draws.'),
        out, info,
        sel('Style', 'style', STYLES.map((s) => [s[0], s[1]])),
        range('Width (characters)', 'cols', 8, 60, 1, (v) => String(v)),
        h('div', { class: 'ais-check' }, invert, h('label', { for: invertId }, 'Invert (swap light and dark)')),
        range('Contrast', 'contrast', 0.4, 3, 0.1, (v) => v.toFixed(1)),
        range('Brightness', 'brightness', -0.4, 0.4, 0.05, (v) => v.toFixed(2)),
        sel('Dithering', 'dither', [['none', 'None'], ['ordered', 'Ordered (patterned)'], ['floyd', 'Smooth (error diffusion)']]),
      ],
      actions: [
        { label: 'Cancel', kind: 'ghost', onClick: () => { answer = null; } },
        { label: 'Let the AI see it', kind: 'ghost', onClick: attachNow },
        { label: 'Use as artwork', kind: 'primary', onClick: () => { answer = { art: result.art, title: (file.name || 'Picture').replace(/\.[^.]+$/, '').slice(0, 60) }; } },
      ],
      onClose: () => resolve(answer),
    });
  });
}
