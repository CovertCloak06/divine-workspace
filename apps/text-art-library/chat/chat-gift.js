// Frostline chat — gift codes as chat cards (Wave 4 step 5). A gift code is one chat message (its text
// "🎁 " + the code, + " — " + the note) with card_kind 'gift': this file draws its card — the code in a
// monospace pill, 📋 Copy code, "Open the official page", how to redeem on Android and iPhone, the note
// (in <bdi>), the end date in UTC and in your time, the card's advice ("New, nobody checked yet", "✓ Worked
// for 3", …: advice only — the code is never hidden or greyed out because of it), and my own state: Not
// done yet → ✓ Redeemed / ✗ Didn't work (with a reason) / Hide this code (the card folds to one line
// with Show). The poster and leaders also get "Mark as ended". The editor that shares a code is
// chat-gift-edit.js; the ☰ "Gift codes" sheet (every code of the last 14 days in my groups) is here too.
// Reads: a tap sends no live signal, so cards read their numbers again at most once a minute each
// (batched: one call for every card that needs it), and at once after my own tap. A database without gift
// codes (PGRST202): cards are drawn as their plain text and 🎁 hides itself. Everything a member typed goes
// on the page with textContent; names and notes sit in <bdi>.
import { friendlyError } from './chat-api.js';
import { h, clear, copyText } from './chat-dom.js';
import { sheetHead } from './chat-sheets.js';
import { allianceTitle } from './chat-alliance.js';
import { whenLine, DAY } from '../tools/wos-time.js';

/** The game's own gift-code page (iPhone players redeem there with their Player ID). */
export const OFFICIAL_URL = 'https://wos-giftcode.centurygame.com/';
/** What a copy of the code says — and, when the phone would not let it copy, how to copy it by hand. */
export const COPIED = 'Code copied — paste it in the game';
export const COPY_FAILED = 'Could not copy — long-press the code to copy it';
/** A gift code as the database keeps it. */
export const CODE_RE = /^[A-Za-z0-9]{4,24}$/;
export const REASONS = [['expired', 'Expired'], ['not_found', 'Not found'], ['limit', 'Limit reached'], ['had_it', 'Already had it']];
const REASON_WORD = Object.fromEntries(REASONS);

/** At most one read of a code's numbers per this many ms, unless it is my own tap (tests shorten it). */
const gap = () => Number((globalThis.__frostlineChatTimeouts || {}).giftGap ?? 60000);

const store = new Map();          // code id → { row, seq, asked, wanted, loading, cool, again, againNow, error, gone, timer, busy }
const cards = new Set();          // the cards on screen (chat and sheet): { id, el, m, app, opts }
const queue = new Set();          // ids waiting for the next batched read
let flushTimer = null;
let missing = false;              // this database has no gift-code functions
let ticker = null;
let gen = 0;                      // bumped on sign-out: answers to an earlier account are dropped

/** True when this database has no gift codes (🎁 hides, cards are plain text). */
export const giftsMissing = () => missing;
export function markGiftsMissing() { missing = true; }
/** Signed out (or tests): forget every code, mark and card. */
export function resetGiftData() {
  for (const e of store.values()) clearTimeout(e.timer);
  store.clear();
  cards.clear();
  queue.clear();
  clearTimeout(flushTimer);
  flushTimer = null;
  missing = false;
  clearInterval(ticker);
  ticker = null;
  gen += 1;
}
const entry = (id) => {
  if (!store.has(id)) {
    store.set(id, { row: null, seq: -1, asked: -1, wanted: -1, loading: false, cool: false, again: false, againNow: false, error: null, gone: false, timer: null, busy: false });
  }
  return store.get(id);
};

/** Cleans a typed or pasted code the way the database does (white space around it out) — plus
 *  invisible characters, which never belong in a code. Capitals and everything else stay as typed. */
export const cleanCode = (v) => String(v ?? '').replace(/[​-‍⁠﻿]/g, '').trim();

/**
 * The code a message most likely carries, for "Share a gift code": among the words (punctuation around
 * them dropped) that fit the code pattern, the first with both letters and digits ("HAPPY2026"), else the
 * first all-capitals word of 5+ letters ("WOSXMAS") — else nothing: a plain number ("2000") or an ordinary
 * word ("code", "frostfest") is never filled in.
 */
export function guessCode(text) {
  const words = String(text || '').split(/\s+/).map((w) => w.replace(/^[^A-Za-z0-9]+|[^A-Za-z0-9]+$/g, '')).filter((w) => CODE_RE.test(w));
  return words.find((w) => /\d/.test(w) && /[A-Za-z]/.test(w)) || words.find((w) => /^[A-Z]{5,}$/.test(w)) || '';
}

/** The code of a gift-code message: from its card when read, else from its text ("🎁 CODE — note"). */
export function giftCodeOf(m) {
  const r = m?.card_id ? store.get(Number(m.card_id))?.row : null;
  if (r?.code) return r.code;
  return /^🎁 ([A-Za-z0-9]{4,24})(?:\s|$)/.exec(String(m?.body || ''))?.[1] || '';
}

/** The end of the code's last day (it works until 23:59 UTC that day), in ms — or null. */
export const endMoment = (endsOn) => (endsOn ? Date.parse(`${String(endsOn).slice(0, 10)}T23:59:00Z`) : null);
/** Ended: marked ended (the database says so), or its end date (UTC) is over by now. */
export const isEnded = (r, now = Date.now()) => !!r.ended || (!!r.ends_on && now > endMoment(r.ends_on) + 59999);

/**
 * The card's advice lines, as [kind, words]. Advice only: nothing here hides or greys the code.
 * - 'Ended' (marked ended, or past its end date) — else 'May have expired' after 14 days — else
 *   'New, nobody checked yet' while nobody has marked it Redeemed or Didn't work;
 * - '✓ Worked for N';
 * - 'Some people say it did not work (N)' when at least 3 people said so after the last Redeemed
 *   ("Already had it" is not counted: the code worked for them before);
 * - 'Check the spelling' after 2 or more "Not found" and nobody redeemed it.
 */
export function giftAdvice(r, now = Date.now()) {
  const n = (k) => Number(r[k]) || 0;
  const got = n('got');
  const checked = got + n('failed_expired') + n('failed_not_found') + n('failed_limit') + n('failed_other') + n('failed_had_it');
  const out = [];
  if (isEnded(r, now)) out.push(['ended', 'Ended']);
  else if (now - Date.parse(r.posted_at) >= 14 * DAY) out.push(['old', 'May have expired']);
  else if (!checked) out.push(['new', 'New, nobody checked yet']);
  if (got) out.push(['got', `✓ Worked for ${got}`]);
  if (n('failed_since_got') >= 3) out.push(['failed', `Some people say it did not work (${n('failed_since_got')})`]);
  if (n('failed_not_found') >= 2 && !got) out.push(['spelling', 'Check the spelling']);
  return out;
}

/** My state in words. */
export function stateWords(mine, reason) {
  if (mine === 'got') return '✓ Redeemed';
  if (mine === 'failed') return reason ? `✗ Didn't work · ${REASON_WORD[reason] || reason}` : "✗ Didn't work";
  if (mine === 'hidden') return 'Hidden';
  return 'Not done yet';
}

/* ---------------- reading the numbers (batched) ---------------- */
// Each code is "cool" for a minute after it was read: no read then, unless it is my own tap (force). A
// newer change number seen while cool (someone marked it ended) is read once the minute is over. Once
// the minute is over, the next time the card is drawn (or the ticker passes) it reads again. Freshness
// follows timers, never the clock, so a phone whose clock jumps cannot stop or flood the reads.
function want(app, id, seq = null, force = false) {
  const e = entry(id);
  const s = seq === null || seq === undefined ? null : Number(seq);
  const newer = s !== null && s > Math.max(e.seq, e.asked);
  if (s !== null && s > e.wanted) e.wanted = s;
  if (e.loading) {                                                  // the answer on its way may be old
    if (force) e.againNow = true;
    else if (newer) e.again = true;
    return;
  }
  if (!force) {
    if (e.gone || (!e.row && e.error)) return;                    // (Try again reads it)
    if (e.cool) { if (newer) e.again = true; return; }             // read in the last minute: after it
  }
  queue.add(id);
  if (!flushTimer) flushTimer = setTimeout(() => flush(app), 0);
}
function flush(app) {
  flushTimer = null;
  const ids = [...queue];
  queue.clear();
  for (let i = 0; i < ids.length; i += 100) read(app, ids.slice(i, i + 100));
}
/** Cool for a minute from now; then a held-back newer change is read. */
function cool(app, id) {
  const e = entry(id);
  e.cool = true;
  clearTimeout(e.timer);
  e.timer = setTimeout(() => { e.cool = false; if (e.again) { e.again = false; want(app, id, null, true); } }, gap());
}
async function read(app, ids) {
  const mine = gen;
  for (const id of ids) { const e = entry(id); e.loading = true; e.againNow = false; e.asked = e.wanted; }
  let rows = null;
  let err = null;
  try { rows = await app.api.giftStatus(ids); } catch (x) { err = x; }
  if (mine !== gen) return;                                        // signed out meanwhile
  if (err?.code === 'PGRST202') missing = true;
  const byId = new Map((rows || []).map((r) => [Number(r.code_id), r]));
  const now = [];
  for (const id of ids) {
    const e = entry(id);
    e.loading = false;
    if (rows) {
      const r = byId.get(id);
      if (r) { e.row = r; e.seq = Number(r.seq ?? -1); e.gone = false; } else { e.row = null; e.gone = true; }
      e.error = null;
    } else if (!e.row) e.error = err;
    cool(app, id);
    if (e.againNow) { e.againNow = false; now.push(id); }            // my own tap came while this was on its way
  }
  repaint(new Set(ids));
  for (const id of now) want(app, id, null, true);
  if (missing) for (const c of [...cards]) c.opts.onMissing?.();
}

/** Every card of these codes on screen draws itself again (null: every card). */
function repaint(ids) {
  for (const c of [...cards]) {
    if (!c.el.isConnected) { cards.delete(c); continue; }
    if (ids === null || ids.has(c.id)) paint(c);
  }
}
/** While cards are on screen: the advice follows the clock ("Ended" at midnight UTC, "May have expired"),
 *  and each card reads its numbers again once they are a minute old. (paint leaves a card whose look did
 *  not change as it is.) */
function startTicker() {
  if (ticker) return;
  ticker = setInterval(() => {
    for (const c of [...cards]) if (!c.el.isConnected) cards.delete(c);
    if (!cards.size) { clearInterval(ticker); ticker = null; return; }
    if (document.hidden) return;
    repaint(null);
    for (const c of cards) want(c.app, c.id, c.m.seq);
  }, Math.max(1000, Math.min(gap(), 60000)));
}

/* ---------------- the card ---------------- */
/**
 * The card for a gift-code message, or null when it can only be shown as text (a database without gift
 * codes). opts: { canMark(), onMissing() }.
 */
export function giftCard(app, m, opts) {
  if (missing || !m.card_id) return null;
  const id = Number(m.card_id);
  const card = { id, el: h('div', { class: 'gf-card', dataset: { gift: String(id) } }), m, app, opts };
  cards.add(card);
  want(app, id, m.seq);
  paint(card);
  startTicker();
  return card.el;
}

/** Everything a card's drawing depends on, as one string (the clock only through what it changes on the
 *  card: ended, past its end day, the advice). */
function lookOf(card, now) {
  const e = entry(card.id);
  const r = e.row;
  return JSON.stringify([missing, e.gone, e.busy, e.error ? friendlyError(e.error) : null, card.m.body || '', !!card.opts.canMark(),
    r, r ? isEnded(r, now) : null, r?.ends_on ? now > endMoment(r.ends_on) : null, r ? giftAdvice(r, now) : null]);
}
/** After a redraw, the keyboard goes back to the button it was on — or to the one that took its place. */
const SAME_PLACE = { hidden: 'show', show: 'hidden' };
function refocus(el, k) {
  if (!k) return;
  (el.querySelector(`[data-k="${k}"]`) || (SAME_PLACE[k] ? el.querySelector(`[data-k="${SAME_PLACE[k]}"]`) : null))?.focus({ preventScroll: true });
}

function paint(card) {
  const { el, m, app, opts, id } = card;
  const e = entry(id);
  const sheet = !!opts.inSheet;
  const now = Date.now();
  // drawn again only when something on it changes: a redraw would end a text selection or a long-press
  // on the code (the minute's ticker and reads with the same numbers leave the card as it is)
  const look = lookOf(card, now);
  if (look === card.look) return;
  card.look = look;
  // keep the keyboard where it was when the card draws itself again
  const focusKey = el.contains(document.activeElement) ? document.activeElement.dataset.k : null;
  clear(el);
  const plain = missing || e.gone;
  el.classList.toggle('is-plain', plain);
  el.classList.remove('is-hidden', 'is-ended');
  if (plain) { el.append(h('div', { class: 'cm-text', text: m.body || '' })); return; }
  // (while a tap is being saved the buttons are aria-disabled, not disabled: a disabled button cannot
  // keep the keyboard, so the focus would be lost)
  const btn = (text, k, fn, cls = '', extra = {}) => h('button', {
    class: `chat-btn small ${cls}`.trim(), type: 'button', text, dataset: { k }, 'aria-disabled': e.busy ? 'true' : null,
    onclick: (ev) => { ev.stopPropagation(); if (!e.busy) fn(ev.currentTarget); }, ...extra,
  });
  const r = e.row;
  if (!r) {
    el.append(h('div', { class: 'gf-head', text: '🎁 Gift code' }), h('div', { class: 'cm-text gf-body', text: m.body || '' }));
    if (e.error) {
      el.append(h('p', { class: 'chat-error gf-error', text: friendlyError(e.error) }),
        btn('Try again', 'retry', () => { e.error = null; want(app, id, null, true); paint(card); }));
    } else el.append(h('p', { class: 'chat-dim gf-loading', text: 'Loading the code…' }));
    return;
  }
  const ended = isEnded(r, now);
  const can = opts.canMark();
  const mine = r.mine || null;
  el.classList.toggle('is-ended', ended);

  if (mine === 'hidden') {
    // folded to one line; Show brings the card back (and "Not done yet")
    el.classList.add('is-hidden');
    el.append(h('div', { class: 'gf-hidden-row' },
      h('span', { class: 'gf-hidden-text' }, '🎁 ', h('span', { class: 'gf-code-mini', text: r.code }), ' · hidden'),
      can ? btn('Show', 'show', () => setMark(app, id, 'none')) : null));
    refocus(el, focusKey);
    return;
  }

  el.append(h('div', { class: 'gf-head', text: '🎁 Gift code' }));
  el.append(h('div', { class: 'gf-code-row' },
    h('span', { class: 'gf-code', translate: 'no', text: r.code }),
    btn('📋 Copy code', 'copy', async () => { app.toast((await copyText(r.code)) ? COPIED : COPY_FAILED); }, 'gf-copy')));
  if (r.note) el.append(h('p', { class: 'gf-note' }, h('bdi', { text: r.note })));
  if (r.ends_on) {
    const end = endMoment(r.ends_on);
    el.append(h('p', { class: 'gf-ends', text: `${ended && now > end ? 'Ended' : 'Ends'} ${whenLine(end)}` }));
  }
  const advice = giftAdvice(r, now);
  if (advice.length) {
    el.append(h('p', { class: 'gf-advice' }, advice.map(([k, words]) => h('span', { class: `gf-adv is-${k}`, dataset: { adv: k }, text: words }))));
  }

  // my own state
  el.append(h('p', { class: `gf-state is-${mine || 'none'}`, role: 'status', text: stateWords(mine, r.mine_reason) }));
  if (can) {
    const toggle = (status) => (mine === status ? 'none' : status);
    const markBtn = (text, k, status, cls) => btn(text, k, () => setMark(app, id, toggle(status)),
      `gf-mark-btn ${cls}`, { 'aria-pressed': String(mine === status) });
    el.append(h('div', { class: 'gf-marks', role: 'group', 'aria-label': 'Did it work for you?' },
      markBtn('✓ Redeemed', 'got', 'got', 'is-got'),
      markBtn("✗ Didn't work", 'failed', 'failed', 'is-failed'),
      markBtn('Hide this code', 'hidden', 'hidden', 'is-hide')));
    if (mine === 'failed') {
      el.append(h('div', { class: 'chat-choice-row gf-reasons', role: 'radiogroup', 'aria-label': "Why didn't it work?" },
        REASONS.map(([v, words]) => {
          const on = r.mine_reason === v;
          return h('button', {
            class: `chat-choice small${on ? ' is-on' : ''}`, type: 'button', role: 'radio', 'aria-checked': String(on),
            dataset: { k: `r-${v}`, reason: v }, text: words, 'aria-disabled': e.busy ? 'true' : null,
            onclick: (ev) => { ev.stopPropagation(); if (!e.busy) setMark(app, id, 'failed', on ? null : v); },
          });
        })));
    }
  }
  if (!sheet) {
    el.append(h('a', {
      class: 'gf-official', href: OFFICIAL_URL, target: '_blank', rel: 'noopener noreferrer', text: 'Open the official page',
      onclick: (ev) => ev.stopPropagation(),
    }));
    el.append(h('ul', { class: 'gf-how' },
      h('li', {}, h('b', { text: 'Android: ' }), 'Avatar → Settings → Gift Code'),
      h('li', {}, h('b', { text: 'iPhone: ' }), 'Use the website with your Player ID')));
  }
  if (can && r.can_end && !ended) {
    el.append(h('div', { class: 'gf-actions' }, btn('Mark as ended', 'end', () => endCode(card))));
  }
  refocus(el, focusKey);
}

/** My tap: shown at once, saved, then the card's numbers are read again right away (my own tap does not
 *  wait for the minute). The ☰ count follows (the chats list is read again shortly). */
async function setMark(app, id, status, reason = null) {
  const e = entry(id);
  if (e.busy || !e.row) return;
  const before = e.row;
  e.busy = true;
  e.row = { ...e.row, mine: status === 'none' ? null : status, mine_reason: status === 'failed' ? reason : null };
  repaint(new Set([id]));
  let ok = true;
  try {
    await app.api.markGiftCode(id, status, status === 'failed' ? reason : null);
  } catch (err) {
    ok = false;
    if (entry(id) === e) e.row = before;
    if (err?.code === 'PGRST202') missing = true;
    app.toast(friendlyError(err));
  }
  e.busy = false;
  want(app, id, null, true);
  repaint(new Set([id]));
  if (ok) app.debounce?.('convos', () => app.refreshConvos(), 600);
}

async function endCode(card) {
  const { app, id } = card;
  if (!(await app.confirm('Mark this code as ended? Everyone in the group sees “Ended” on it.', { ok: 'Mark as ended' }))) return;
  const e = entry(id);
  e.busy = true;
  repaint(new Set([id]));
  try {
    await app.api.markGiftCode(id, 'ended');
    app.toast('Marked as ended');
  } catch (err) { app.toast(friendlyError(err)); }
  e.busy = false;
  want(app, id, null, true);
  repaint(new Set([id]));
  app.debounce?.('convos', () => app.refreshConvos(), 600);
}

/* ---------------- ☰ "Gift codes": every code of the last 14 days in my groups ---------------- */
/** The sheet; resolves when it closes. Codes still to redeem first, then the rest; each with Copy and the
 *  same state buttons as in the chat. */
export function giftSheet(app) {
  return app.openSheet((done) => {
    const count = h('p', { class: 'chat-dim gf-sheet-count', role: 'status' });
    const list = h('div', { class: 'gf-sheet-list' }, h('p', { class: 'chat-dim', text: 'Loading…' }));
    let rows = [];
    const paintCount = () => {
      const n = rows.filter((r) => { const x = store.get(Number(r.code_id))?.row || r; return r.pending && !x.mine && !isEnded(x); }).length;
      count.textContent = rows.length ? (n ? `${n} to redeem` : 'Nothing left to redeem') : '';
    };
    const opts = { canMark: () => true, inSheet: true, onMissing: () => {} };
    const mine = gen;
    app.api.myGiftCodes().then((got) => {
      if (mine !== gen) return;
      const now = Date.now();
      const rank = (r) => (r.mine === 'hidden' ? 3 : r.pending && !r.mine && !isEnded(r, now) ? 0 : !r.mine && !isEnded(r, now) ? 1 : 2);
      rows = got.slice().sort((a, b) => rank(a) - rank(b) || Date.parse(b.posted_at) - Date.parse(a.posted_at));
      clear(list);
      if (!rows.length) list.append(h('p', { class: 'chat-dim gf-sheet-empty', text: 'No gift codes in your groups in the last 14 days.' }));
      for (const r of rows) {
        const id = Number(r.code_id);
        const e = entry(id);
        e.row = { ...r };
        e.gone = false;
        e.error = null;
        cool(app, id);                     // (just read: the chat's card does not read it again for a minute)
        const group = r.is_alliance ? allianceTitle({ name: r.group_name, tag: r.alliance_tag }) : (r.group_name || 'Group');
        const card = { id, el: h('div', { class: 'gf-card is-sheet', dataset: { gift: String(id) } }), m: { body: `🎁 ${r.code}`, seq: null }, app, opts };
        cards.add(card);
        paint(card);
        list.append(h('div', { class: 'gf-item' },
          h('p', { class: 'gf-item-where' }, h('bdi', { text: group }), r.posted_by_name ? [' · ', h('bdi', { text: r.posted_by_name })] : null),
          card.el));
      }
      startTicker();
      paintCount();
    }).catch((err) => {
      if (mine !== gen) return;
      if (err?.code === 'PGRST202') missing = true;
      clear(list).append(h('p', { class: 'chat-error', text: err?.code === 'PGRST202' ? 'Gift codes are not ready yet — try again later' : friendlyError(err) }));
    });
    // the count under the title follows my taps
    const watch = new MutationObserver(() => paintCount());
    watch.observe(list, { subtree: true, childList: true });
    return {
      body: [sheetHead('🎁 Gift codes', (v) => { watch.disconnect(); done(v); }), count,
        h('p', { class: 'chat-dim chat-hint gf-sheet-how' },
          'Copy a code, then redeem it in the game — Android: Avatar → Settings → Gift Code. iPhone: ',
          h('a', { class: 'gf-official', href: OFFICIAL_URL, target: '_blank', rel: 'noopener noreferrer', text: 'Open the official page' }),
          ' with your Player ID.'),
        list],
      focus: null,
    };
  }, { label: 'Gift codes', cls: 'is-tall gf-sheet' });
}
