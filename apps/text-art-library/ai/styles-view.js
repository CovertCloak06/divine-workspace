/* Frostline AI Studio — the Styles tab: saved looks learned from the library.
 *
 * A style profile is a name, a few notes, up to 12 library pieces to look at, a
 * character palette and some default settings. "Learning" means retrieval only:
 * the pieces are shown to the AI as examples on each request. No model is trained
 * and the library is never modified. */

import { h, clear, plural } from './dom.js';
import { confirmDialog, openDialog } from './widgets.js';
import { pickReferences, nextId } from './pickers.js';
import { summarizeStyle, describeStyle } from './reference-engine.js';
import { applyProfile } from './state.js';
import { friendlyError } from './generator.js';

export function createStylesView(ctx) {
  const { S, host, api } = ctx;
  const root = h('section', { class: 'ais-panel', id: 'ais-panel-styles', role: 'tabpanel', 'aria-labelledby': 'ais-tab-styles', hidden: true });
  const list = h('div');
  const msg = h('p', { class: 'ais-hint', role: 'status', 'aria-live': 'polite' });
  root.append(
    h('div', { class: 'ais-card' },
      h('h3', null, 'Saved styles'),
      h('p', { class: 'ais-note' }, 'A style remembers a look: the library pieces to take inspiration from, your characters and your usual settings. Pick one in Create to draw in that style.'),
      h('button', { type: 'button', class: 'ais-btn', id: 'ais-new-style', onClick: () => edit(null) }, '+ New style from library pieces'), msg),
    list);

  async function load() {
    try { S.profiles = await api.profiles(); } catch (err) { msg.textContent = friendlyError(err); S.profiles = []; }
    render();
    ctx.refreshCreate();
  }

  function render() {
    clear(list);
    if (!S.profiles.length) { list.append(h('p', { class: 'ais-empty' }, 'No styles yet.')); return; }
    for (const p of S.profiles) {
      const using = S.profile && S.profile.id === p.id;
      const desc = p.fingerprint ? describeStyle(p.fingerprint) : '';
      list.append(h('article', { class: 'ais-card', 'aria-label': p.name },
        h('h3', null, p.name, using ? h('span', { class: 'ais-badge good', style: { marginLeft: '8px' } }, 'In use') : null),
        p.notes ? h('p', null, p.notes) : null,
        h('p', { class: 'ais-note' }, [plural(p.referenceIds.length, 'reference piece'), p.palette.length ? plural(p.palette.length, 'character') : null].filter(Boolean).join(' · ')),
        desc ? h('p', { class: 'ais-note' }, desc) : null,
        h('div', { class: 'ais-row' },
          h('button', { type: 'button', class: 'ais-btn small', onClick: () => use(using ? null : p) }, using ? 'Stop using' : 'Use this style'),
          h('button', { type: 'button', class: 'ais-btn ghost small', onClick: () => edit(p) }, 'Edit'),
          h('button', { type: 'button', class: 'ais-btn danger small', 'aria-label': `Delete style ${p.name}`, onClick: () => del(p) }, 'Delete'))));
    }
  }

  function use(p) {
    applyProfile(S, p);
    ctx.persistSettings();
    render();
    ctx.refreshCreate();
    host.toast(p ? `Using “${p.name}”.` : 'Not using a style.');
  }

  async function del(p) {
    if (!(await confirmDialog({ title: `Delete the style “${p.name}”?`, body: 'Only the saved style is removed. Library pieces and your artwork are not touched.', confirmLabel: 'Delete', danger: true }))) return;
    try {
      await api.deleteProfile(p.id);
      if (S.profile && S.profile.id === p.id) applyProfile(S, null);
      await load();
    } catch (err) { host.toast(friendlyError(err), 3000); }
  }

  /* Create or edit. A new style starts from the current settings and picks. */
  function edit(p) {
    let refIds = p ? p.referenceIds.slice() : S.refs.selectedIds.slice();
    const id = (n) => nextId(`ais-st-${n}`);
    const nameId = id('name');
    const notesId = id('notes');
    const name = h('input', { id: nameId, type: 'text', maxLength: 60, value: p ? p.name : '', placeholder: 'Cute round animals' });
    const notes = h('textarea', { id: notesId, rows: 3, maxLength: 600, placeholder: 'Soft shapes, small eyes, little stars around.' });
    notes.value = p ? p.notes : '';
    const refInfo = h('span', { class: 'ais-note' });
    const sync = () => { refInfo.textContent = plural(refIds.length, 'reference piece'); };
    sync();
    const captureId = id('cap');
    const palId = id('pal');
    const capture = h('input', { id: captureId, type: 'checkbox', checked: Boolean(p && p.defaults && Object.keys(p.defaults).length) || !p });
    const pal = h('input', { id: palId, type: 'checkbox', checked: Boolean(p ? p.palette.length : S.controls.palette.length), disabled: !S.controls.palette.length && !(p && p.palette.length) });
    openDialog({
      title: p ? 'Edit style' : 'New style',
      content: [
        h('div', { class: 'ais-field' }, h('label', { for: nameId }, 'Name'), name),
        h('div', { class: 'ais-field' }, h('label', { for: notesId }, 'Notes for the AI (optional)'), notes),
        h('div', { class: 'ais-field' }, h('label', null, 'Library pieces to take inspiration from'),
          h('div', { class: 'ais-row' }, h('button', {
            type: 'button', class: 'ais-btn ghost small',
            onClick: async () => { const ids = await pickReferences(host, { selectedIds: refIds, max: 12 }); if (ids) { refIds = ids; sync(); } },
          }, 'Choose pieces…'), refInfo)),
        h('div', { class: 'ais-check' }, capture, h('label', { for: captureId }, 'Remember my current size, symmetry and style settings')),
        h('div', { class: 'ais-check' }, pal, h('label', { for: palId }, 'Remember my chosen characters')),
      ],
      actions: [
        { label: 'Cancel', kind: 'ghost' },
        {
          label: 'Save style', kind: 'primary',
          onClick: async () => {
            if (!name.value.trim()) { name.focus(); return false; }
            const lib = host.library();
            const pieces = refIds.map((rid) => lib.find((x) => x.id === rid)).filter(Boolean);
            const c = S.controls;
            const profile = {
              id: p ? p.id : undefined,
              name: name.value, notes: notes.value, referenceIds: refIds,
              palette: pal.checked ? c.palette : [],
              defaults: capture.checked ? { mode: c.mode, width: c.width, height: c.height, complexity: c.complexity, detail: c.detail, symmetry: c.symmetry } : {},
              fingerprint: pieces.length ? summarizeStyle(pieces) : null,
            };
            try {
              const saved = await api.saveProfile(profile, p ? p.version : undefined);
              if (S.profile && S.profile.id === saved.id) applyProfile(S, saved);
              await load();
              host.toast('Style saved.');
              return true;
            } catch (err) { host.toast(friendlyError(err), 3500); return false; }
          },
        },
      ],
    });
  }

  return { el: root, show: load };
}
