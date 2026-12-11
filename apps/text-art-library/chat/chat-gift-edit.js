// Frostline chat — sharing a gift code (Wave 4 step 5; any member of a group). A small sheet: the code,
// an optional "Ends on" day (UTC, today up to 60 days ahead) and an optional note, then Share. Opened from
// 🎁 in the message box, or from "Share a gift code" in the menu of my own message (filled in with the
// code that message most likely carries). The checks are the database's checks, in its words; the
// database has the last word and its words are shown.
import { friendlyError } from './chat-api.js';
import { h, field } from './chat-dom.js';
import { markGiftsMissing, cleanCode, CODE_RE, endMoment } from './chat-gift.js';
import { whenLine, DAY } from '../tools/wos-time.js';

const utcDay = (ms) => new Date(ms).toISOString().slice(0, 10);

/** The code's problem in the database's words, or null. */
export function codeProblem(v) {
  const c = cleanCode(v);
  if (!c) return 'Type the gift code';
  if (!CODE_RE.test(c)) return 'A gift code is 4 to 24 letters and numbers (no spaces)';
  return null;
}

/**
 * The editor. opts: { convoId, prefill }. Resolves { shared: true, id } once shared, else null.
 */
export function giftEditSheet(app, { convoId, prefill = '' } = {}) {
  return app.openSheet((done) => {
    const now = Date.now();
    const today = utcDay(now);
    const last = utcDay(now + 60 * DAY);
    const codeIn = h('input', {
      class: 'chat-input gf-code-input', maxlength: 40, autocomplete: 'off', autocapitalize: 'off', autocorrect: 'off',
      spellcheck: 'false', enterkeyhint: 'done', placeholder: 'e.g. WOS2024', value: cleanCode(prefill),
    });
    const endIn = h('input', { class: 'chat-input gf-end-input', type: 'date', min: today, max: last });
    const endLine = h('p', { class: 'chat-dim chat-hint gf-end-line', role: 'status' });
    const noteIn = h('input', { class: 'chat-input gf-note-input', maxlength: 140, autocomplete: 'off', placeholder: 'e.g. for new members too' });
    const hint = h('p', { class: 'chat-dim chat-hint gf-savehint', role: 'status' });
    const err = h('p', { class: 'chat-error gf-edit-error', role: 'alert' });
    const shareBtn = h('button', { class: 'chat-btn primary wide gf-share', type: 'button', text: 'Share', onclick: () => share() });
    let saving = false;

    const endProblem = () => {
      const v = endIn.value;
      if (!v) return null;
      return v < today || v > last ? 'Pick an end date from today to 60 days ahead' : null;
    };
    function refresh() {
      const bad = codeProblem(codeIn.value) || endProblem();
      hint.textContent = bad || '';
      shareBtn.disabled = !!bad || saving;
      shareBtn.setAttribute('aria-disabled', String(!!bad || saving));
      endLine.textContent = endIn.value && !endProblem() ? `Ends ${whenLine(endMoment(endIn.value))}` : 'A UTC day: the code works until 23:59 UTC that day.';
    }
    codeIn.addEventListener('input', () => { err.textContent = ''; refresh(); });
    codeIn.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); share(); } });
    endIn.addEventListener('input', () => { err.textContent = ''; refresh(); });
    endIn.addEventListener('change', () => refresh());
    noteIn.addEventListener('input', () => { err.textContent = ''; });

    async function share() {
      if (saving || codeProblem(codeIn.value) || endProblem()) return;
      saving = true;
      refresh();
      try {
        const id = await app.api.shareGiftCode(convoId, { code: cleanCode(codeIn.value), endsOn: endIn.value || null, note: noteIn.value.trim() || null });
        app.toast('Gift code shared');
        done({ shared: true, id });
      } catch (e) {
        if (e?.code === 'PGRST202') {
          markGiftsMissing();
          app.toast('Gift codes are not ready yet — try again later');
          done(null);
        } else err.textContent = friendlyError(e);
      }
      saving = false;
      if (shareBtn.isConnected) refresh();
    }
    refresh();
    return {
      body: [
        h('div', { class: 'chat-sheet-head' }, h('h3', { class: 'chat-sheet-title', text: '🎁 Share a gift code' }),
          h('button', { class: 'chat-icon-btn chat-sheet-close', type: 'button', 'aria-label': 'Close', title: 'Close', onclick: () => done(null) },
            h('span', { 'aria-hidden': 'true', text: '×' }))),
        h('div', { class: 'gf-edit' },
          field('Gift code', codeIn),
          hint,
          field('Ends on (optional)', endIn), endLine,
          field('Note (optional)', noteIn),
          h('p', { class: 'chat-dim chat-hint', text: 'Everyone in the group sees the code and can mark it Redeemed.' }),
          err, shareBtn),
      ],
      focus: codeIn,
    };
  }, { label: 'Share a gift code', cls: 'gf-edit-sheet' });
}
