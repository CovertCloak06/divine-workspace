// Frostline chat — the message box at the bottom of a chat: what you are replying to,
// @mention suggestions, the 🎨 art button, the 📊 poll button (R5/R4 — a group's owner and
// leaders), the 🎁 gift-code button (every member of a group), and a draft that survives leaving the
// chat (or switching to the game).
import { h, clear, nameOf, nameColor } from './chat-dom.js';
import { drafts } from './chat-store.js';

const isCoarse = () => !!(window.matchMedia?.('(pointer: coarse)').matches);
const MAX = 2000;

/**
 * opts: { uid, convoId, isGroup(): bool, people(): Map(user_id → person), onSend({ text, reply }),
 *         onArt(), canArt(): bool, onPoll(), canPoll(): bool, onGift(), canGift(): bool }
 * reply: { id, name, preview } of the message being answered.
 */
export function createComposer(app, opts) {
  const { uid, convoId } = opts;
  let reply = null;
  let picks = [];
  let pickAt = 0;

  const input = h('textarea', {
    class: 'cm-input', rows: 1, maxlength: MAX, placeholder: 'Message', 'aria-label': 'Message',
    enterkeyhint: isCoarse() ? 'enter' : 'send', autocomplete: 'off',
  });
  const sendBtn = h('button', { class: 'cm-send', type: 'submit', 'aria-label': 'Send', title: 'Send' }, h('span', { 'aria-hidden': 'true', text: '➤' }));
  const artBtn = h('button', { class: 'cm-art-btn', type: 'button', 'aria-label': 'Send art from the gallery', title: 'Send art' },
    h('span', { 'aria-hidden': 'true', text: '🎨' }));
  // keep the keyboard open on phones: tapping Send must not take focus from the box
  sendBtn.addEventListener('pointerdown', (e) => e.preventDefault());
  artBtn.addEventListener('click', () => opts.onArt());
  const pollBtn = h('button', { class: 'cm-art-btn cm-poll-btn', type: 'button', 'aria-label': 'Start a poll', title: 'Poll', hidden: true },
    h('span', { 'aria-hidden': 'true', text: '📊' }));
  pollBtn.addEventListener('click', () => opts.onPoll?.());
  const giftBtn = h('button', { class: 'cm-art-btn cm-gift-btn', type: 'button', 'aria-label': 'Share a gift code', title: 'Gift code', hidden: true },
    h('span', { 'aria-hidden': 'true', text: '🎁' }));
  giftBtn.addEventListener('click', () => opts.onGift?.());

  const replyName = h('span', { class: 'cm-reply-name' });
  const replyText = h('span', { class: 'cm-reply-text' });
  const replyBar = h('div', { class: 'cm-reply-bar', hidden: true },
    h('span', { class: 'cm-reply-icon', 'aria-hidden': 'true', text: '↩' }),
    h('span', { class: 'cm-reply-main' }, replyName, replyText),
    h('button', { class: 'chat-icon-btn cm-reply-x', type: 'button', 'aria-label': 'Don’t reply', title: 'Don’t reply', onclick: () => { setReply(null); input.focus(); } },
      h('span', { 'aria-hidden': 'true', text: '×' })));
  const mentionList = h('div', { class: 'cm-mentions', role: 'listbox', 'aria-label': 'People to mention', hidden: true });
  const form = h('form', { class: 'cm-composer' }, artBtn, pollBtn, giftBtn, input, sendBtn);
  const el = h('div', { class: 'cm-compose-wrap' }, mentionList, replyBar, form);

  function autosize() {
    input.style.height = 'auto';
    input.style.height = `${Math.min(input.scrollHeight, 132)}px`;
  }

  let saveTimer = null;
  function saveDraft() {
    clearTimeout(saveTimer);
    drafts.set(uid, convoId, { text: input.value, reply });
  }
  const saveSoon = () => { clearTimeout(saveTimer); saveTimer = setTimeout(saveDraft, 400); };

  function setReply(r) {
    reply = r ? { id: Number(r.id), name: r.name || '', preview: r.preview || '' } : null;
    replyBar.hidden = !reply;
    if (reply) {
      replyName.textContent = `Replying to ${reply.name}`;
      replyText.textContent = reply.preview;
    }
    saveDraft();
  }

  /* ---- @mentions ---- */
  function mentionToken() {
    if (!opts.isGroup()) return null;
    const at = input.selectionStart ?? input.value.length;
    const before = input.value.slice(0, at);
    const m = before.match(/(^|\s)@([A-Za-z0-9_]{0,20})$/);
    return m ? { query: m[2].toLowerCase(), start: at - m[2].length - 1, end: at } : null;
  }
  function updateMentions() {
    const t = mentionToken();
    picks = [];
    if (t) {
      const q = t.query;
      picks = [...opts.people().values()]
        .filter((p) => p.user_id !== uid && p.username)
        .filter((p) => !q || p.username.startsWith(q) || String(p.display_name || '').toLowerCase().includes(q))
        .sort((a, b) => (a.username.startsWith(q) ? 0 : 1) - (b.username.startsWith(q) ? 0 : 1) || a.username.localeCompare(b.username))
        .slice(0, 6);
    }
    pickAt = 0;
    drawMentions();
  }
  function drawMentions() {
    clear(mentionList);
    mentionList.hidden = !picks.length;
    picks.forEach((p, i) => {
      const b = h('button', {
        class: `cm-mention-pick${i === pickAt ? ' is-on' : ''}`, type: 'button', role: 'option', 'aria-selected': String(i === pickAt),
      },
      h('span', { class: 'cm-mention-name', text: nameOf(p), style: `color:${nameColor(p.user_id)}` }),
      h('span', { class: 'chat-dim', text: ` @${p.username}` }));
      b.addEventListener('pointerdown', (e) => e.preventDefault());   // keep the keyboard up
      b.addEventListener('click', () => pick(p));
      mentionList.append(b);
    });
  }
  function pick(p) {
    const t = mentionToken();
    if (!t) { picks = []; drawMentions(); return; }
    const insert = `@${p.username} `;
    input.value = input.value.slice(0, t.start) + insert + input.value.slice(t.end);
    const caret = t.start + insert.length;
    input.setSelectionRange(caret, caret);
    picks = [];
    drawMentions();
    autosize();
    saveSoon();
    input.focus();
  }

  function send() {
    const text = input.value.trim();
    if (!text) { input.focus(); return; }
    if (text.length > MAX) { app.toast(`Messages can be up to ${MAX} characters`); return; }
    const r = reply;
    input.value = '';
    autosize();
    setReply(null);
    picks = [];
    drawMentions();
    drafts.set(uid, convoId, null);
    opts.onSend({ text, reply: r });
  }

  form.addEventListener('submit', (e) => { e.preventDefault(); send(); });
  input.addEventListener('keydown', (e) => {
    if (picks.length) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        pickAt = (pickAt + (e.key === 'ArrowDown' ? 1 : picks.length - 1)) % picks.length;
        drawMentions();
        return;
      }
      if ((e.key === 'Enter' && !e.shiftKey) || e.key === 'Tab') { e.preventDefault(); pick(picks[pickAt]); return; }
      if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); picks = []; drawMentions(); return; }
    }
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && !isCoarse()) { e.preventDefault(); send(); }
  });
  input.addEventListener('input', () => { autosize(); updateMentions(); saveSoon(); });
  input.addEventListener('click', updateMentions);
  input.addEventListener('blur', () => { setTimeout(() => { if (document.activeElement !== input) { picks = []; drawMentions(); } }, 150); });

  // bring back what was typed here last time
  const saved = drafts.get(uid, convoId);
  if (saved) {
    input.value = saved.text || '';
    if (saved.reply) setReply(saved.reply);
    requestAnimationFrame(autosize);
  }

  /** Three or more round buttons showing: on a narrow phone they shrink a little (chat.css, is-crowded). */
  const crowd = () => form.classList.toggle('is-crowded', [artBtn, pollBtn, giftBtn].filter((b) => !b.hidden).length >= 3);

  return {
    el,
    input,
    setReply(r) { setReply(r); input.focus(); },
    saveDraft,
    set hidden(v) { el.hidden = !!v; },
    get hidden() { return el.hidden; },
    refreshArt() { artBtn.hidden = !opts.canArt(); crowd(); },
    refreshPoll() { pollBtn.hidden = !(opts.canPoll && opts.canPoll()); crowd(); },
    refreshGift() { giftBtn.hidden = !(opts.canGift && opts.canGift()); crowd(); },
  };
}
