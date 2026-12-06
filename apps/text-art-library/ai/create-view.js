/* Frostline AI Studio — the Create tab: preview, checks, tools, chat, settings. */

import { h, clear, debounce, plural } from './dom.js';
import { mount, artView, meter, standingBadges, confirmDialog, promptDialog, openDialog, infoDialog, artThumb } from './widgets.js';
import { pickCharacters, pickReferences, pictureDialog, nextId } from './pickers.js';
import { validateArt, autoFix, ISSUE } from './validator.js';
import { applyOperations, resizeCanvas } from './renderer.js';
import { interpretCommand, buildRequest, pollJob, friendlyError, summarizeResult } from './generator.js';
import { CATEGORIES, MODES } from './schema.js';
import { blankWork, isDirty, pushUndo, setArt, undo, redo, loadWork, applyProfile, settingsFromState } from './state.js';
import { ApiError } from './library.js';
import { timeAgo } from './dom.js';

const MODE_LABEL = { ascii: 'ASCII', unicode: 'Unicode', braille: 'Braille', emoji: 'Emoji', mixed: 'Mixed' };
const COMPLEXITY = ['', 'Very simple', 'Simple', 'Moderate', 'Detailed', 'Very intricate'];
const DETAIL = ['', 'Minimal lines', 'Light lines', 'Balanced', 'Rich shading', 'Maximum shading'];
const QUICK_NEW = ['A howling wolf', 'A cute penguin in a scarf', 'An alliance banner', 'A snowflake'];

export function createCreateView(ctx) {
  const { S, host, api } = ctx;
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
  const controlRefs = {};          // the settings controls, so they can be re-synced from state
  const banner = h('div');
  const chatEl = h('div', { class: 'ais-chat', role: 'log', 'aria-live': 'polite', 'aria-label': 'Conversation' });
  const progressEl = h('div');
  const attachEl = h('div');
  const promptField = h('textarea', { id: 'ais-prompt', rows: 2, placeholder: 'Describe what to draw, or what to change…', 'aria-label': 'Your request', maxLength: 2000 });
  const sendBtn = h('button', { type: 'button', class: 'ais-btn', id: 'ais-send' }, 'Send');
  const modeSwitch = h('div');
  const chipsEl = h('div', { class: 'ais-chips' });
  const settingsEl = buildSettings();
  const chatCol = h('div', { class: 'ais-chatcol' },
    banner,
    h('div', { class: 'ais-card' }, chatEl, progressEl, attachEl, modeSwitch,
      h('div', { class: 'ais-composer' }, h('div', { class: 'ais-grow' }, promptField), sendBtn), chipsEl),
    settingsEl);
  root.append(stage, chatCol);

  let renderQueued = false;

  /* ---------------------------------------------------------------- helpers */
  const work = () => S.work;
  const hasArt = () => Boolean(S.work.art.trim());
  const vopts = () => ({
    palette: S.controls.palette, paletteStrict: S.controls.paletteStrict, symmetry: S.controls.symmetry, maxChars: 12000,
  });
  const toast = (m, ms) => host.toast(m, ms);
  const report = () => (hasArt() ? validateArt(S.work.art, vopts()) : null);
  const savedAndClean = () => Boolean(S.work.id) && !isDirty(S.work);

  function scheduleRender() {
    if (renderQueued) return;
    renderQueued = true;
    requestAnimationFrame(() => { renderQueued = false; renderAll(); });
  }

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
    badgesEl.append(...standingBadges(S.work, level));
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
    if (ok.length < 2) return;
    const strip = h('div', { class: 'ais-variants' });
    for (const r of ok) {
      const th = artThumb(host, r.art);
      strip.append(h('button', {
        type: 'button', class: 'ais-variant', 'aria-pressed': String(S.chosen === r.index), 'aria-label': `Variation ${r.index + 1}: ${r.title}`,
        onClick: () => chooseVariant(r),
      }, th.el, h('small', null, `${r.index + 1}. ${r.title}`)));
      requestAnimationFrame(th.fit);
    }
    variantsHost.append(h('div', { class: 'ais-note' }, `${ok.length} variations. Tap one to work on it.`), strip);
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
    const verified = w.verification && w.verification.state === 'verified';
    const btn = (label, fn, opts = {}) => actionsHost.append(h('button', { type: 'button', class: `ais-btn ${opts.kind || 'ghost'}`, disabled: opts.disabled, onClick: fn }, label));
    btn('📋 Copy', (e) => host.copy(S.work.art, e.currentTarget));
    btn(dirty || !saved ? '💾 Save to AI library' : '✓ Saved', saveWork, { kind: dirty || !saved ? '' : 'ghost', disabled: !dirty && saved });
    if (saved) {
      btn(w.favorite ? '★ Favourite' : '☆ Favourite', toggleFavorite, { kind: w.favorite ? 'on ghost' : 'ghost' });
      btn(verified ? '✓ Tested in game' : 'Mark tested in game', toggleVerified, { kind: verified ? 'on ghost' : 'ghost', disabled: dirty });
      btn('⧉ Duplicate', duplicateWork);
      btn('History', showHistory);
    }
    btn('✏ Open in editor', openInEditor);
    btn('⬆ Publish…', publish);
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
          if (kind === 'fill') { promptField.value = label; promptField.focus(); } else if (kind === 'cap') addCaption();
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
    syncSettings();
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
    const r = applyOperations(S.work.art, ops, { palette: S.controls.palette, maxWidth: 60, maxHeight: 40 });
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
    const wField = h('input', { id: 'ais-rs-w', type: 'text', inputMode: 'numeric', value: String(Math.max(...S.work.art.split('\n').map((l) => [...l].length))) });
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

  /* ------------------------------------------------------------- generation */
  function addChat(role, content, extra) {
    const m = { role, content, at: Date.now(), ...(extra || {}) };
    S.chat.push(m);
    renderChat();
    return m;
  }

  async function persistTurns(turns) {
    try {
      const c = await api.appendTurns(S.conversationId, turns.map((t) => ({ role: t.role, content: t.content, at: t.at, artworkId: S.work.id || undefined })), { artworkId: S.work.id || undefined });
      S.conversationId = c.id;
    } catch { /* the chat still works; it is just not saved this time */ }
  }

  async function send(text, overrides = {}) {
    text = String(text || '').trim();
    if (!text || S.busy) return;
    const user = addChat('user', text);
    promptField.value = '';
    const forceNew = hasArt() && S.sendMode === 'new';
    const cmd = interpretCommand(text, { hasArt: hasArt() && !forceNew, palette: S.controls.palette });

    if (cmd.kind === 'ask') {
      const a = addChat('assistant', cmd.message);
      persistTurns([user, a]);
      return;
    }
    if (cmd.kind === 'local') {
      const before = S.work.art;
      const r = applyOperations(before, cmd.ops, { palette: S.controls.palette, maxWidth: 60, maxHeight: 40 });
      const failed = r.applied.find((x) => !x.ok);
      if (failed) { addChat('assistant', `I could not do that: ${failed.message || failed.op}`, { error: true }); return; }
      if (r.art !== before) setArt(S, r.art);
      const a = addChat('assistant', r.art === before ? 'That already looks the way you asked, so nothing changed.' : cmd.label, { local: true });
      persistTurns([user, a]);
      scheduleRender();
      return;
    }

    if (!S.status || !S.status.configured) {
      addChat('assistant', friendlyError({ code: 'AI_NOT_CONFIGURED' }), { error: true });
      return;
    }

    const refining = hasArt() && !forceNew;
    const kind = refining ? 'refine' : 'generate';
    const controls = { ...S.controls, ...(overrides.width ? { width: overrides.width } : {}) };
    const body = buildRequest({
      kind, text, controls, work: S.work, library: host.library(), refs: S.refs, profile: S.profile,
      history: S.chat.slice(0, -1), image: S.image, conversationId: S.conversationId, variations: cmd.variations,
    });
    S.busy = true;
    S.abort = new AbortController();
    S.progress = 'Starting…';
    S.lastPrompt = text;
    renderProgress();
    renderComposer();
    renderTools();
    try {
      const sub = await api.submit(kind, body, { signal: S.abort.signal });
      const job = await pollJob(api, sub.jobId, {
        signal: S.abort.signal,
        onUpdate: (j) => {
          S.progress = j.status === 'queued' ? 'Waiting for the AI to start…'
            : `Drawing${j.progress && j.progress.total > 1 ? ` ${Math.min(j.progress.done + 1, j.progress.total)} of ${j.progress.total}` : ''}…`;
          renderProgress();
        },
      });
      S.image = null;
      handleJob(job, { kind, body, user, text, fresh: !refining });
    } catch (err) {
      if (err && err.name === 'AbortError') err = new ApiError('CANCELLED', 'Stopped.', 0);
      const a = addChat('assistant', friendlyError(err), { error: true });
      if (err && err.code === 'AI_NOT_CONFIGURED') ctx.refreshStatus();
      persistTurns([user, a]);
    } finally {
      S.busy = false;
      S.abort = null;
      S.progress = '';
      renderAll();
    }
  }

  function handleJob(job, { kind, body, user, text, fresh }) {
    const results = job.results || [];
    S.results = results;
    const ok = results.filter((r) => r.ok);
    if (!ok.length) {
      const err = job.error || (results.find((r) => !r.ok) || {}).error || { code: 'AI_BAD_RESPONSE' };
      const a = addChat('assistant', friendlyError(err) + (err.message && !/^AI_/.test(err.code) ? '' : ''), { error: true, detail: err.message });
      if (err.message && err.code === 'AI_LIMIT') a.content = err.message;
      persistTurns([user, a]);
      return;
    }
    S.lastRefIds = (body.references || []).map((r) => r.id).filter(Boolean);
    S.lastKind = kind;
    S.lastJob = job;
    const first = ok[0];
    applyResult(first, { fresh, job });
    const s = summarizeResult(first);
    const more = ok.length > 1 ? ` I made ${ok.length} variations: tap one above to switch.` : '';
    const failedNote = results.length > ok.length ? [`${results.length - ok.length} variation(s) could not be made.`] : [];
    const a = addChat('assistant', `${s.text}${more}`, { notes: [...s.notes, ...failedNote] });
    persistTurns([user, a]);
  }

  function applyResult(r, { fresh, job }) {
    if (fresh) {
      const was = S.work;
      S.work = blankWork();
      S.undo = was.art ? [was.art] : [];
      S.redo = [];
    } else {
      pushUndo(S);
    }
    const w = S.work;
    w.art = r.art;
    if (fresh || !w.title) w.title = r.title;
    if (fresh || !w.description) w.description = r.description;
    w.category = r.category || w.category;
    if (r.tags && r.tags.length) w.tags = r.tags;
    w.source = {
      kind: S.lastKind || 'generate', prompt: S.lastPrompt || '', jobId: job ? job.id : null, variation: r.index,
      conversationId: S.conversationId, styleProfileId: S.profile ? S.profile.id : null, referenceIds: S.lastRefIds || [], model: job ? job.model : '',
    };
    S.chosen = r.index;
  }

  function chooseVariant(r) {
    if (S.chosen === r.index) return;
    applyResult(r, { fresh: false, job: S.lastJob });
    scheduleRender();
  }

  async function sendFromField() {
    const t = promptField.value;
    if (t.trim()) await send(t);
  }
  sendBtn.addEventListener('click', sendFromField);
  promptField.addEventListener('keydown', (e) => {
    const desktop = matchMedia('(pointer: fine)').matches;
    if (e.key === 'Enter' && !e.shiftKey && (desktop || e.metaKey || e.ctrlKey)) { e.preventDefault(); sendFromField(); }
  });

  /* --------------------------------------------------------- library actions */
  async function ensureTitle() {
    if (S.work.title.trim()) return true;
    const t = await promptDialog({ title: 'Name this artwork', label: 'Title', placeholder: 'Howling wolf', confirmLabel: 'Save', maxLength: 80 });
    if (!t || !t.trim()) return false;
    S.work.title = t.trim();
    return true;
  }

  async function saveWork() {
    if (!hasArt() || !(await ensureTitle())) return false;
    const w = S.work;
    const artwork = {
      id: w.id || undefined, title: w.title, description: w.description, category: w.category || 'other', tags: w.tags,
      art: w.art, mode: S.controls.mode, source: w.source,
    };
    try {
      const rec = await api.save(artwork, w.id ? w.version : undefined, w.id ? 'Edited in the Studio' : 'Saved from the Studio');
      applySaved(rec);
      toast('Saved to your AI library.');
      ctx.libraryChanged();
      return true;
    } catch (err) {
      if (err instanceof ApiError && err.code === 'AI_CONFLICT') {
        const copy = await confirmDialog({ title: 'Changed somewhere else', body: 'This artwork was changed on another device since you opened it. Save your version as a new copy instead?', confirmLabel: 'Save as copy' });
        if (copy) { S.work.id = null; S.work.version = null; return saveWork(); }
        return false;
      }
      toast(friendlyError(err), 3500);
      return false;
    }
  }

  function applySaved(rec) {
    const w = S.work;
    w.id = rec.id;
    w.version = rec.version;
    w.verification = rec.verification;
    w.published = rec.publishedPieceId ? { pieceId: rec.publishedPieceId, current: rec.publishedArtHash === rec.artHash } : null;
    w.saved = JSON.stringify([w.title, w.description, w.category, w.tags, w.art]);
    // the server may have cleaned the text; keep what it stored
    if (rec.art !== w.art) { w.art = rec.art; w.saved = JSON.stringify([w.title, w.description, w.category, w.tags, w.art]); }
    renderAll();
  }

  async function toggleFavorite() {
    try {
      const value = !S.work.favorite;
      await api.favorite(S.work.id, value);
      S.work.favorite = value;
      renderBadges();
      renderActions();
      ctx.libraryChanged();
    } catch (err) { toast(friendlyError(err), 3000); }
  }

  async function toggleVerified() {
    const verified = S.work.verification && S.work.verification.state === 'verified';
    if (!verified) {
      const ok = await confirmDialog({
        title: 'Mark as tested in the game?',
        body: ['Only do this after you pasted it into Whiteout Survival chat and it looked right.', 'If you change the art afterwards, this mark is removed automatically, because it only vouches for this exact text.'],
        confirmLabel: 'Yes, I tested it',
      });
      if (!ok) return;
    }
    try {
      applySaved(await api.verify(S.work.id, verified ? 'unverified' : 'verified', verified ? '' : 'Pasted into game chat'));
      toast(verified ? 'Removed the tested mark.' : 'Marked as tested in the game.');
      ctx.libraryChanged();
    } catch (err) { toast(friendlyError(err), 3000); }
  }

  async function duplicateWork() {
    try {
      const rec = await api.duplicate(S.work.id);
      toast('Made a copy in your AI library.');
      ctx.libraryChanged();
      ctx.openArtwork(rec.id);
    } catch (err) { toast(friendlyError(err), 3000); }
  }

  async function showHistory() {
    let items;
    try { items = await api.revisions(S.work.id); } catch (err) { toast(friendlyError(err), 3000); return; }
    const list = h('div');
    for (const r of items) {
      const th = artThumb(host, r.preview);
      list.append(h('div', { class: 'ais-pick' }, th.el,
        h('span', { class: 'ais-grow' }, h('b', null, `Version ${r.n}`), h('span', { class: 'ais-note' }, `${r.note || ''} · ${timeAgo(r.at)}`)),
        h('button', {
          type: 'button', class: 'ais-btn ghost small',
          onClick: async () => {
            if (isDirty(S.work) && !(await confirmDialog({ title: 'Discard unsaved changes?', body: 'Restoring replaces what is on screen. Your older versions are kept.', confirmLabel: 'Restore', danger: true }))) return;
            try {
              const rec = await api.restore(S.work.id, r.n, S.work.version);
              loadWork(S, { ...rec, published: rec.publishedPieceId ? { pieceId: rec.publishedPieceId, current: rec.publishedArtHash === rec.artHash } : null, favorite: S.work.favorite });
              dlg.close();
              toast(`Restored version ${r.n} as a new version.`);
              ctx.libraryChanged();
              renderAll();
            } catch (err) { toast(friendlyError(err), 3000); }
          },
        }, 'Restore')));
      requestAnimationFrame(th.fit);
    }
    const dlg = openDialog({ title: 'Version history', content: items.length ? list : h('p', { class: 'ais-empty' }, 'No history yet.'), actions: [{ label: 'Close', kind: 'ghost' }] });
  }

  async function newWork() {
    if (isDirty(S.work) && !(await confirmDialog({ title: 'Start over?', body: 'You have unsaved changes. Unsaved artwork is lost, but you can still Undo until you close the Studio.', confirmLabel: 'Start over', danger: true }))) return;
    S.undo = hasArt() ? [S.work.art] : [];
    S.redo = [];
    S.work = blankWork();
    S.results = [];
    S.chosen = -1;
    S.editing = false;
    S.conversationId = null;
    S.chat = [];
    renderAll();
  }

  /* ------------------------------------------------- the main library hand-off */
  async function openInEditor() {
    if (!hasArt()) return;
    const r = await host.openInEditor({ title: S.work.title || 'Untitled', tags: S.work.tags, art: S.work.art, draft: true });
    if (r.cancelled) return;
    toast(r.saved ? 'Saved in the Frostline editor.' : 'Closed the editor without saving.');
  }

  async function publish() {
    if (!hasArt()) return;
    const ok = await confirmDialog({
      title: 'Publish to the Frostline gallery?',
      body: [
        'This keeps a copy in your AI library, then opens Frostline’s normal editor with the artwork filled in.',
        'Nothing is public until you press Save there, and it starts as a Draft. You stay in control of the final step.',
      ],
      confirmLabel: 'Open the editor',
    });
    if (!ok) return;
    if (!(await saveWork()) && !S.work.id) return;
    const r = await host.openInEditor({ title: S.work.title, tags: S.work.tags, art: S.work.art, draft: true });
    if (r.cancelled) return;
    if (!r.saved || !r.piece) { toast('Not published. The editor was closed without saving.'); return; }
    try {
      applySaved(await api.markPublished(S.work.id, r.piece.id));
      toast('Saved to the Frostline library (check its Draft switch).', 3500);
      ctx.libraryChanged();
    } catch (err) { toast('Published, but the AI library could not note it. ' + friendlyError(err), 4000); }
  }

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

  /* --------------------------------------------------------------- public API */
  return {
    el: root,
    refresh: renderAll,
    scheduleRender,
    send,
    setPrompt: (t) => { promptField.value = t; },
    focusPrompt: () => promptField.focus(),
  };
}
