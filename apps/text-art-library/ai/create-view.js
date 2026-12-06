/* Frostline AI Studio — the Create tab: preview, checks, tools and chat. What the tab does (asking the
 * AI, saving, publishing) lives in create-flows.js; its settings panel in create-settings.js. */

import { clear, debounce, h, plural } from './dom.js';
import { graphemeCount } from './graphemes.js';
import { applyOperations, resizeCanvas } from './renderer.js';
import { CATEGORIES } from './schema.js';
import { isDirty, pushUndo, redo, setArt, undo } from './state.js';
import { ISSUE, autoFix, validateArt } from './validator.js';
import { artThumb, artView, confirmDialog, meter, mount, openDialog, promptDialog, standingBadges } from './widgets.js';
import { createFlows, LOCAL_LIMITS } from './create-flows.js';
import { createSettingsPanel } from './create-settings.js';

const QUICK_NEW = ['A howling wolf', 'A cute penguin in a scarf', 'An alliance banner', 'A snowflake'];

export function createCreateView(ctx) {
  const { S, host } = ctx;
  const root = h('section', { class: 'ais-panel ais-create', id: 'ais-panel-create', role: 'tabpanel', 'aria-labelledby': 'ais-tab-create' });

  /* ------------------------------------------------------------- stage parts */
  const stagebar = h('div', { class: 'ais-stagebar' });
  const artHost = h('div', { class: 'ais-arthost' });
  const textArea = h('textarea', {
    class: 'art-render ais-arttext', spellcheck: false, autocapitalize: 'off', autocomplete: 'off', autocorrect: 'off', wrap: 'off',
    'aria-label': 'Artwork text. Edit it directly.', rows: 8,
  });
  const badgesEl = h('div', { class: 'ais-badges' });
  const meterHost = h('div');
  const checksHost = h('div', { class: 'ais-checks', 'aria-live': 'polite' });
  const variantsHost = h('div', { 'aria-label': 'Variations' });
  const toolsHost = h('div', { class: 'ais-tools', role: 'toolbar', 'aria-label': 'Drawing tools' });
  const detailsHost = h('div');
  const actionsHost = h('div', { class: 'ais-actions' });
  const stage = h('div', { class: 'ais-stage' }, stagebar, artHost, badgesEl, meterHost, checksHost, variantsHost, toolsHost, detailsHost, actionsHost);

  /* --------------------------------------------------------------- chat parts */
  const banner = h('div');
  const chatEl = h('div', { class: 'ais-chat', role: 'log', 'aria-live': 'polite', 'aria-label': 'Conversation' });
  const progressEl = h('div');
  const attachEl = h('div');
  const promptField = h('textarea', { id: 'ais-prompt', rows: 2, placeholder: 'Describe what to draw, or what to change…', 'aria-label': 'Your request', maxLength: 2000 });
  const sendBtn = h('button', { type: 'button', class: 'ais-btn', id: 'ais-send' }, 'Send');
  const modeSwitch = h('div');
  const chipsEl = h('div', { class: 'ais-chips' });
  const chatCol = h('div', { class: 'ais-chatcol' },
    banner,
    h('div', { class: 'ais-card' }, chatEl, progressEl, attachEl, modeSwitch,
      h('div', { class: 'ais-composer' }, h('div', { class: 'ais-grow' }, promptField), sendBtn), chipsEl));
  root.append(stage, chatCol);

  let renderQueued = false;

  /* ---------------------------------------------------------------- helpers */
  const hasArt = () => Boolean(S.work.art.trim());
  const vopts = () => ({
    palette: S.controls.palette, paletteStrict: S.controls.paletteStrict, symmetry: S.controls.symmetry, maxChars: 12000,
  });
  const toast = (m, ms) => host.toast(m, ms);
  const report = () => (hasArt() ? validateArt(S.work.art, vopts()) : null);
  /* Unsaved work that only the editor has: changes made by hand or with the tools. A drawing that is
   * exactly what the AI last produced is not lost by replacing it (Undo brings it back), so it does
   * not need a question. */
  const hasHumanWork = () => isDirty(S.work) && S.work.art !== S.work.aiArt;

  function scheduleRender() {
    if (renderQueued) return;
    renderQueued = true;
    requestAnimationFrame(() => { renderQueued = false; renderAll(); });
  }

  /* The flows (ask the AI, save, publish) and the settings panel are separate modules. They are
   * given what they need from this view, and the view calls them through these objects. */
  const flows = createFlows(ctx, {
    hasArt, hasHumanWork, toast, scheduleRender, renderAll, renderChat, renderProgress, renderComposer, renderTools,
    renderBadges, renderActions, promptField, sendBtn,
  });
  const { send, flushTurns, saveWork, chooseVariant, toggleFavorite, toggleVerified, duplicateWork,
    showHistory, newWork, openInEditor, publish } = flows;
  const settings = createSettingsPanel(ctx, { promptField, toast, renderAttach, scheduleRender, hasArt });
  chatCol.append(settings.el);

  /* ------------------------------------------------------------------ render */
  function renderStagebar() {
    clear(stagebar);
    const seg = h('div', { class: 'ais-seg', role: 'group', 'aria-label': 'Preview style' },
      ...[['game', 'Game view'], ['flat', 'Flat']].map(([v, label]) => h('button', {
        type: 'button', 'aria-pressed': String(S.view === v), onClick: () => { S.view = v; renderArt(); renderStagebar(); },
      }, label)));
    stagebar.append(
      seg,
      h('button', { type: 'button', class: 'ais-btn ghost small', disabled: !S.undo.length, 'aria-label': 'Undo', onClick: () => step(undo) }, '↶ Undo'),
      h('button', { type: 'button', class: 'ais-btn ghost small', disabled: !S.redo.length, 'aria-label': 'Redo', onClick: () => step(redo) }, '↷ Redo'),
      h('button', { type: 'button', class: `ais-btn ghost small ${S.editing ? 'on' : ''}`, 'aria-pressed': String(S.editing), onClick: toggleEdit }, S.editing ? 'Done editing' : '✎ Edit text'));
  }

  function renderArt() {
    clear(artHost);
    if (S.editing) {
      textArea.value = S.work.art;
      artHost.append(textArea);
    }
    if (!hasArt()) {
      if (!S.editing) artHost.append(h('div', { class: 'ais-placeholder' }, 'Your artwork will appear here. Describe it below, drop in a picture, or tap Edit text to draw by hand.'));
      return;
    }
    const holder = h('div', { class: S.editing ? 'ais-live' : '' });
    artHost.append(holder);
    mount(holder, artView(host, S.work.art, S.view));
  }

  function renderBadges() {
    clear(badgesEl);
    if (!hasArt()) return;
    const level = host.classifyWidth(S.work.art).level;
    badgesEl.append(...standingBadges(S.work, level, { dirty: isDirty(S.work) }));
    if (isDirty(S.work)) badgesEl.append(h('span', { class: 'ais-badge warn' }, 'Unsaved changes'));
  }

  function renderMeter() {
    clear(meterHost);
    if (!hasArt()) return;
    meterHost.append(meter(host.classifyWidth(S.work.art), host.limits()));
  }

  function renderChecks() {
    clear(checksHost);
    if (!hasArt()) return;
    const rep = report();
    const frostline = host.audit(S.work.art);
    const items = [];
    for (const m of frostline) items.push({ level: m.level === 'error' ? 'error' : 'warn', text: `Frostline check: ${m.msg}`, widthIssue: true });
    const widthCodes = new Set([ISSUE.TOO_WIDE, ISSUE.CAUTION_WIDTH]);
    for (const i of rep.issues) {
      if (widthCodes.has(i.code)) continue;                       // Frostline's own line above covers it
      if (i.severity === 'info' && i.code === ISSUE.SIZE_MISMATCH) continue;
      items.push({ level: i.severity === 'error' ? 'error' : i.severity === 'warn' ? 'warn' : 'info', text: i.message, issue: i });
    }
    const wide = host.classifyWidth(S.work.art).level !== 'safe';
    const ul = h('ul');
    for (const it of items) {
      const fix = it.issue && it.issue.fixable === 'auto'
        ? h('button', { type: 'button', class: 'ais-btn ghost small', onClick: () => fixAuto(rep) }, 'Fix')
        : null;
      ul.append(h('li', { class: `ais-check-item ${it.level}` }, h('span', { class: 'ais-grow' }, it.text), fix));
    }
    if (wide) {
      ul.append(h('li', { class: 'ais-check-item warn' },
        h('span', { class: 'ais-grow' }, 'Too wide for comfort? Trim empty margins first; if that is not enough the AI can redraw it narrower.'),
        h('button', { type: 'button', class: 'ais-btn ghost small', onClick: () => runOps([{ op: 'trim' }], 'Trimmed the empty margins.') }, 'Trim'),
        h('button', { type: 'button', class: 'ais-btn ghost small', disabled: S.busy, onClick: shrinkWithAi }, 'Ask AI')));
    }
    if (!items.length && !wide) ul.append(h('li', { class: 'ais-check-item' }, h('span', { class: 'ais-grow' }, 'No problems found. This is a prediction: paste it into the game to be sure.')));
    checksHost.append(ul);
  }

  function renderVariants() {
    clear(variantsHost);
    const ok = S.results.filter((r) => r.ok);
    // A lone result is offered here only when it was NOT put on the canvas (S.chosen === -1): the AI
    // finished after the drawing had been changed, and the editor decides whether to use it.
    const held = S.chosen === -1 && ok.length >= 1;
    if (ok.length < 2 && !held) return;
    const strip = h('div', { class: 'ais-variants' });
    for (const r of ok) {
      const th = artThumb(host, r.art);
      strip.append(h('button', {
        type: 'button', class: 'ais-variant', 'aria-pressed': String(S.chosen === r.index), 'aria-label': `Variation ${r.index + 1}: ${r.title}`,
        onClick: () => chooseVariant(r),
      }, th.el, h('small', null, `${r.index + 1}. ${r.title}`)));
      requestAnimationFrame(th.fit);
    }
    variantsHost.append(h('div', { class: 'ais-note' }, held
      ? `The AI finished after you changed the drawing, so nothing was replaced. Tap ${ok.length === 1 ? 'the result' : 'one'} to use it.`
      : `${ok.length} variations. Tap one to work on it.`), strip);
  }

  function renderTools() {
    clear(toolsHost);
    const dis = !hasArt() || S.busy;
    const t = (label, fn, title) => toolsHost.append(h('button', { type: 'button', class: 'ais-btn ghost small', disabled: dis, title, 'aria-label': title || label, onClick: fn }, label));
    t('⇆ Mirror', () => runOps([{ op: 'mirror', axis: 'horizontal', mode: 'flip' }], 'Flipped left to right.'), 'Flip left to right');
    t('⇅ Flip', () => runOps([{ op: 'mirror', axis: 'vertical', mode: 'flip' }], 'Flipped top to bottom.'), 'Flip top to bottom');
    t('◐ Symmetrize', () => runOps([{ op: 'symmetrize' }], 'Made it symmetrical.'), 'Make symmetrical (mirror the stronger half)');
    t('↔ Center', () => runOps([{ op: 'align', align: 'center' }], 'Centered every row.'), 'Center every row');
    t('✂ Trim', () => runOps([{ op: 'trim' }], 'Trimmed the empty margins.'), 'Trim empty margins');
    t('⠇ Braille', () => runOps([{ op: 'to_braille' }], 'Converted to Braille.'), 'Convert to Braille');
    t('░ Lighter', () => runOps([{ op: 'density', direction: 'lighter', steps: 1 }], 'Made it lighter.'), 'Lighter shading');
    t('▓ Denser', () => runOps([{ op: 'density', direction: 'denser', steps: 1 }], 'Made it denser.'), 'Denser shading');
    t('Aa Caption', addCaption, 'Add a caption underneath');
    t('⤢ Resize', resizeDialog, 'Resize the canvas');
    if (S.controls.palette.length) t('▦ Re-palette', () => runOps([{ op: 'remap_palette' }], 'Re-drew it with your characters.'), 'Re-draw using only your chosen characters');
  }

  function renderDetails() {
    clear(detailsHost);
    if (!hasArt()) return;
    const w = S.work;
    const id = (n) => `ais-d-${n}`;
    const title = h('input', { id: id('title'), type: 'text', maxLength: 80, value: w.title, placeholder: 'Title' });
    const desc = h('input', { id: id('desc'), type: 'text', maxLength: 400, value: w.description, placeholder: 'Short description' });
    const cat = h('select', { id: id('cat') }, h('option', { value: '' }, 'Category: auto'), CATEGORIES.map((c) => h('option', { value: c }, c)));
    cat.value = w.category || '';
    const tags = h('input', { id: id('tags'), type: 'text', maxLength: 160, value: w.tags.join(', '), placeholder: 'wolf, night, alliance' });
    const upd = () => { renderBadges(); renderActions(); };
    title.addEventListener('input', () => { w.title = title.value; upd(); });
    desc.addEventListener('input', () => { w.description = desc.value; upd(); });
    cat.addEventListener('change', () => { w.category = cat.value; upd(); });
    tags.addEventListener('input', () => { w.tags = tags.value.split(',').map((x) => x.trim().toLowerCase()).filter(Boolean).slice(0, 8); upd(); });
    detailsHost.append(h('details', { class: 'ais-settings', open: !w.title },
      h('summary', null, 'Title, description and tags'),
      h('div', { class: 'ais-settings-body' },
        h('div', { class: 'ais-field' }, h('label', { for: id('title') }, 'Title'), title),
        h('div', { class: 'ais-field' }, h('label', { for: id('desc') }, 'Description'), desc),
        h('div', { class: 'ais-grid2' },
          h('div', { class: 'ais-field' }, h('label', { for: id('cat') }, 'Category'), cat),
          h('div', { class: 'ais-field' }, h('label', { for: id('tags') }, 'Tags'), tags)))));
  }

  function renderActions() {
    clear(actionsHost);
    if (!hasArt()) return;
    const w = S.work;
    const saved = Boolean(w.id);
    const dirty = isDirty(w);
    const verified = w.verification && w.verification.state === 'verified' && !dirty;
    const locked = flows.isSaving();        // a save is in flight: nothing that depends on it can start
    const btn = (label, fn, opts = {}) => actionsHost.append(h('button', { type: 'button', class: `ais-btn ${opts.kind || 'ghost'}`, disabled: opts.disabled, onClick: fn }, label));
    btn('📋 Copy', (e) => host.copy(S.work.art, e.currentTarget));
    btn(dirty || !saved ? '💾 Save to AI library' : '✓ Saved', saveWork, { kind: dirty || !saved ? '' : 'ghost', disabled: (!dirty && saved) || locked });
    if (saved) {
      btn(w.favorite ? '★ Favourite' : '☆ Favourite', toggleFavorite, { kind: w.favorite ? 'on ghost' : 'ghost' });
      btn(verified ? '✓ Tested in game' : 'Mark tested in game', toggleVerified, { kind: verified ? 'on ghost' : 'ghost', disabled: dirty || locked });
      btn('⧉ Duplicate', duplicateWork, { disabled: locked });
      btn('History', showHistory, { disabled: locked });
    }
    btn('✏ Open in editor', openInEditor);
    btn('⬆ Publish…', publish, { disabled: locked });
    btn('New', newWork);
  }

  function renderChat() {
    clear(chatEl);
    if (!S.chat.length) {
      chatEl.append(h('div', { class: 'ais-empty' }, 'Tell me what to draw, or drop in a picture. After that, ask for changes: “make it symmetrical”, “replace the eyes with stars”, “five variations”.'));
    }
    for (const m of S.chat) {
      const bubble = h('div', { class: `ais-msg ${m.role}${m.error ? ' error' : ''}` }, m.content);
      if (m.notes && m.notes.length) bubble.append(h('ul', null, m.notes.map((n) => h('li', null, n))));
      chatEl.append(bubble);
    }
    chatEl.scrollTop = chatEl.scrollHeight;
  }

  function renderProgress() {
    clear(progressEl);
    if (!S.busy) return;
    progressEl.append(h('div', { class: 'ais-progress', role: 'status' },
      h('span', { class: 'ais-spin', 'aria-hidden': 'true' }), h('span', { class: 'ais-grow' }, S.progress || 'Working…'),
      h('button', { type: 'button', class: 'ais-btn ghost small', onClick: () => S.abort && S.abort.abort() }, 'Stop')));
  }

  function renderAttach() {
    clear(attachEl);
    if (!S.image) return;
    attachEl.append(h('span', { class: 'ais-attach' }, `🖼 ${S.image.name || 'Picture'} attached for the AI`,
      h('button', { type: 'button', 'aria-label': 'Remove the picture', onClick: () => { S.image = null; renderAttach(); } }, '✕')));
  }

  const chipsFor = () => (hasArt()
    ? [['Make it symmetrical', 'ai'], ['Convert to Braille', 'ai'], ['Center it', 'ai'], ['Make it lighter', 'ai'], ['Five variations', 'v'], ['Add a caption…', 'cap']]
    : QUICK_NEW.map((t) => [t, 'fill']));

  function renderComposer() {
    clear(modeSwitch);
    if (hasArt()) {
      S.sendMode = S.sendMode || 'refine';
      modeSwitch.append(h('div', { class: 'ais-seg', role: 'group', 'aria-label': 'What the next message does' },
        ...[['refine', 'Change this'], ['new', 'Start new']].map(([v, label]) => h('button', {
          type: 'button', 'aria-pressed': String(S.sendMode === v), onClick: () => { S.sendMode = v; renderComposer(); },
        }, label))), h('div', { style: { height: '8px' } }));
    }
    clear(chipsEl);
    for (const [label, kind] of chipsFor()) {
      chipsEl.append(h('button', {
        type: 'button', class: 'ais-qchip', disabled: S.busy && kind !== 'fill',
        onClick: () => {
          if (kind === 'fill') { promptField.value = label; promptField.focus(); return; }
          S.sendMode = 'refine';             // these act on the drawing on screen, never start a new one
          if (kind === 'cap') addCaption();
          else if (kind === 'v') send('Generate five variations of this design');
          else send(label.replace(/^Convert to Braille$/, 'Convert this into Braille'));
        },
      }, label));
    }
    sendBtn.disabled = S.busy;
    promptField.disabled = false;
  }

  function renderBanner() {
    clear(banner);
    if (S.checking) return;
    if (!S.status || !S.status.configured) {
      banner.append(h('div', { class: 'ais-card' },
        h('b', null, 'AI drawing is not switched on yet'),
        h('p', { class: 'ais-note' }, S.statusError
          ? S.statusError
          : 'The site owner needs to add AI_API_KEY in Netlify (Site settings, Environment variables) and redeploy. Meanwhile everything else works: edit by hand, use the tools, convert a picture, and keep a library.'),
        h('button', { type: 'button', class: 'ais-btn ghost small', onClick: ctx.openStatus }, 'See what is missing')));
    } else if (S.status.advisory) {
      banner.append(h('div', { class: 'ais-card' }, h('b', null, 'Heads up about the AI model'), h('p', { class: 'ais-note' }, S.status.advisory.message)));
    }
  }

  function renderAll() {
    hadArt = hasArt();
    renderStagebar();
    renderArt();
    renderBadges();
    renderMeter();
    renderChecks();
    renderVariants();
    renderTools();
    renderDetails();
    renderActions();
    renderChat();
    renderProgress();
    renderAttach();
    renderComposer();
    renderBanner();
    settings.sync();
  }

  /* ----------------------------------------------------------- local editing */
  function step(fn) {
    if (!fn(S)) return;
    scheduleRender();
  }

  let burst = false;
  let burstTimer = 0;
  textArea.addEventListener('input', () => {
    if (!burst) { pushUndo(S); burst = true; }
    clearTimeout(burstTimer);
    burstTimer = setTimeout(() => { burst = false; }, 900);
    setArt(S, textArea.value, { track: false });
    liveUpdate();
  });
  let hadArt = false;
  const liveUpdate = debounce(() => {
    renderBadges(); renderMeter(); renderChecks(); renderActions(); renderStagebar(); renderTools(); renderLivePreview();
    if (hasArt() !== hadArt) { hadArt = hasArt(); renderDetails(); renderComposer(); }   // first/last character typed
  }, 140);
  function renderLivePreview() {
    // while editing, the preview under the text box follows what is typed
    if (!S.editing) return;
    let holder = artHost.querySelector('.ais-live');
    if (!hasArt()) { if (holder) holder.remove(); return; }
    if (!holder) holder = artHost.appendChild(h('div', { class: 'ais-live' }));
    mount(holder, artView(host, S.work.art, S.view));
  }

  function toggleEdit() {
    S.editing = !S.editing;
    renderStagebar();
    renderArt();
    if (S.editing) { renderLivePreview(); textArea.focus(); }
  }

  function runOps(ops, label) {
    if (!hasArt()) return;
    const r = applyOperations(S.work.art, ops, { palette: S.controls.palette, ...LOCAL_LIMITS });
    const failed = r.applied.find((a) => !a.ok);
    if (failed) { toast(`Could not do that: ${failed.message || failed.op}`); return; }
    if (r.art === S.work.art) { toast('Nothing changed.'); return; }
    setArt(S, r.art);
    toast(label);
    scheduleRender();
  }

  async function addCaption() {
    if (!hasArt()) return;
    const text = await promptDialog({ title: 'Add a caption', label: 'Text to put underneath', placeholder: 'FROST WOLVES', maxLength: 60, confirmLabel: 'Add' });
    if (text && text.trim()) runOps([{ op: 'caption', text: text.trim(), align: 'center', gap: 1 }], 'Added the caption.');
  }

  async function resizeDialog() {
    if (!hasArt()) return;
    const cur = host.classifyWidth(S.work.art);
    const rows = S.work.art.split('\n').length;
    const wField = h('input', { id: 'ais-rs-w', type: 'text', inputMode: 'numeric', value: String(Math.max(...S.work.art.split('\n').map((l) => graphemeCount(l)))) });
    const hField = h('input', { id: 'ais-rs-h', type: 'text', inputMode: 'numeric', value: String(rows) });
    openDialog({
      title: 'Resize the canvas',
      content: [
        h('p', { class: 'ais-hint' }, `Adds blank space or crops. Currently ${cur.width.toFixed(1)} visual columns. Cropping asks first if it would remove drawing.`),
        h('div', { class: 'ais-grid2' },
          h('div', { class: 'ais-field' }, h('label', { for: 'ais-rs-w' }, 'Width (characters)'), wField),
          h('div', { class: 'ais-field' }, h('label', { for: 'ais-rs-h' }, 'Height (rows)'), hField)),
      ],
      actions: [
        { label: 'Cancel', kind: 'ghost' },
        {
          label: 'Resize', kind: 'primary',
          onClick: async () => {
            const width = Math.max(1, Math.min(120, parseInt(wField.value, 10) || 0));
            const height = Math.max(1, Math.min(80, parseInt(hField.value, 10) || 0));
            const probe = resizeCanvas(S.work.art, { width, height, anchor: 'top-left' });
            if (probe.cropped && probe.cropped.ink > 0) {
              const ok = await confirmDialog({ title: 'Crop the drawing?', body: `This would cut off ${plural(probe.cropped.ink, 'character')} of artwork.`, confirmLabel: 'Crop it', danger: true });
              if (!ok) return false;
            }
            runOps([{ op: 'resize', width, height, anchor: 'top-left' }], 'Resized the canvas.');
            return true;
          },
        },
      ],
    });
  }

  function fixAuto(rep) {
    const fx = autoFix(S.work.art, rep, { palette: S.controls.palette, paletteStrict: true });      // an explicit Fix: enforce the palette
    if (!fx.changed) { toast('Nothing to fix automatically.'); return; }
    setArt(S, fx.art);
    toast(`Fixed: ${fx.applied.join('; ')}.`);
    scheduleRender();
  }

  async function shrinkWithAi() {
    const safe = host.limits().safe;
    S.sendMode = 'refine';
    await send(`Make every row fit within ${safe} visual columns while keeping the drawing and its details. Change as little as possible.`, { width: Math.min(S.controls.width, safe) });
  }

  /* --------------------------------------------------------------- public API */
  return {
    el: root,
    refresh: renderAll,
    scheduleRender,
    send,
    flushTurns,
    setPrompt: (t) => { promptField.value = t; },
    focusPrompt: () => promptField.focus(),
  };
}
