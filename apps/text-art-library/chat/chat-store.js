// Frostline chat — what this phone keeps for you between visits: the outbox (messages
// that have not reached the chat yet), unsent drafts, and the art you sent recently.
// Everything is stored per member in this browser only, and wiped when you sign out.
import { friendlyError } from './chat-api.js';

const OUTBOX = (uid) => `frostline:chat-outbox:${uid}`;
const DRAFTS = (uid) => `frostline:chat-drafts:${uid}`;
const RECENT = (uid) => `frostline:chat-recent-art:${uid}`;
const OUTBOX_MAX = 50;
const DRAFTS_MAX = 60;
const RECENT_MAX = 30;
const WEEK = 7 * 86400000;

function read(key, fallback) {
  try {
    const v = JSON.parse(localStorage.getItem(key) || 'null');
    return v ?? fallback;
  } catch { return fallback; }
}
function write(key, value) {
  try { localStorage.setItem(key, JSON.stringify(value)); return true; } catch { return false; }
}
function drop(key) { try { localStorage.removeItem(key); } catch { /* storage blocked */ } }

/** Art in a saved outbox item: the art itself, or (storage was full) a gallery piece's id. */
function usableArt(a) {
  return !!a && typeof a === 'object'
    && (typeof a.art === 'string' ? a.art.length > 0 : a.fromGallery === true && typeof a.id === 'string' && a.id.length > 0);
}

export function newClientId() {
  if (crypto.randomUUID) return crypto.randomUUID();
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const x = [...b].map((n) => n.toString(16).padStart(2, '0')).join('');
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20)}`;
}

/** No signal (or a reply that never came): worth trying again by itself. */
export function isTransient(err) {
  const msg = String(err?.message ?? err ?? '');
  return err?.code === 'timeout' || err?.code === '54000'
    || /failed to fetch|networkerror|load failed|network request failed|fetch failed|timed out|slow down|a lot of sending/i.test(msg);
}

/**
 * Messages wait here until the database has them. Each has its own id (made here), so
 * sending it again after bad signal can never make a second copy. Messages go out in
 * order; with no signal the outbox waits and tries again by itself (sooner when the
 * phone says it is back online or chat comes back to the screen).
 * Events: 'change' (anything changed), 'sent' ({ item, id }).
 */
export class Outbox extends EventTarget {
  constructor(app) {
    super();
    this.app = app;
    this.uid = null;
    this.items = [];
    this.kept = true;        // false: storage is full and the outbox is only in memory
    this.sending = false;
    this.again = false;      // something new arrived while a run was busy: run once more after it
    this.timer = null;
    this.tries = 0;
    window.addEventListener('online', () => this.kick(true));
  }

  emit(type, detail) { this.dispatchEvent(new CustomEvent(type, { detail })); }

  /** Switch to a member's outbox (on sign-in); messages older than a week are dropped. */
  load(uid) {
    if (this.uid === uid) return;
    clearTimeout(this.timer);
    this.uid = uid;
    this.kept = true;
    const now = Date.now();
    this.items = (read(OUTBOX(uid), []) || [])
      .filter((x) => x && x.client_id && x.convo && now - Date.parse(x.created_at) < WEEK && (x.body || usableArt(x.art)))
      .map((x) => ({ ...x, art: usableArt(x.art) ? x.art : null, state: x.state === 'failed' ? 'failed' : 'waiting' }));
    this.items.forEach((it) => this.fillArt(it));
    this.emit('change');
    this.kick(true);
  }

  /**
   * Keep the outbox on this phone. When storage is full it tries, in order:
   *   1. the whole outbox;
   *   2. gallery art kept by its id only (the art itself is put back from the gallery
   *      before sending, so nothing is lost);
   *   3. the same after making room: the old saved copy and the Recent art list (which
   *      only orders the art drawer) are cleared first.
   * If even that fails, nothing is on the phone: the old copy stays cleared (so a message
   * you deleted, or one that already went, can't come back after a restart), every
   * waiting message says it is only kept while chat stays open, and a toast says so once.
   */
  save() {
    if (!this.uid) return;
    const key = OUTBOX(this.uid);
    const keep = this.items.map(({ client_id, convo, body, art, reply_to, reply_preview, reply_name, created_at, state, error }) =>
      ({ client_id, convo, body, art, reply_to, reply_preview, reply_name, created_at, state, error }));
    if (!keep.length) { drop(key); this.setKept(true); return; }
    if (write(key, keep)) { this.setKept(true); return; }
    const slim = keep.map((x) => (x.art && x.art.id ? { ...x, art: { id: x.art.id, title: x.art.title ?? null, fromGallery: true } } : x));
    if (write(key, slim)) { this.setKept(true); return; }
    drop(key);
    drop(RECENT(this.uid));
    this.setKept(write(key, slim));
  }

  /** false: storage is full and the waiting messages are only in memory. */
  setKept(ok) {
    if (this.kept === ok) return;
    this.kept = ok;
    if (!ok && typeof this.app.toast === 'function') {
      this.app.toast('This phone’s storage is full — keep chat open until your messages send', 6000);
    }
    this.emit('change');
  }

  /**
   * Art saved by its id only: put the art back from the gallery. Resolves 'ok', 'later'
   * (the gallery has not loaded yet) or 'gone' (the piece is no longer in the gallery).
   */
  fillArt(it) {
    if (!it.art || typeof it.art.art === 'string') return 'ok';
    const host = this.app.host || {};
    const all = typeof host.listArt === 'function' ? host.listArt() : [];
    const p = all.find((x) => x.id === it.art.id);
    if (p) { it.art = { id: p.id, title: it.art.title ?? p.title, art: p.art }; return 'ok'; }
    return all.length ? 'gone' : 'later';
  }

  forConvo(id) {
    const list = this.items.filter((x) => x.convo === id);
    list.forEach((it) => this.fillArt(it));
    return list;
  }

  /** Queue a message; it shows straight away and is sent as soon as possible. */
  add({ convo, body = null, art = null, replyTo = null, replyPreview = null, replyName = null }) {
    if (this.items.length >= OUTBOX_MAX) throw new Error('Too many messages waiting to send — wait for signal');
    const item = {
      client_id: newClientId(), convo, body, art, reply_to: replyTo, reply_preview: replyPreview, reply_name: replyName,
      created_at: new Date().toISOString(), state: 'sending', error: null,
    };
    this.items.push(item);
    this.save();
    this.emit('change');
    this.kick(true);
    return item;
  }

  remove(clientId) {
    this.items = this.items.filter((x) => x.client_id !== clientId);
    this.save();
    this.emit('change');
  }

  retry(clientId) {
    const it = this.items.find((x) => x.client_id === clientId);
    if (!it) return;
    it.state = 'sending';
    it.error = null;
    this.save();
    this.emit('change');
    this.kick(true);
  }

  /** Try to send everything waiting. `now`: skip the back-off wait. */
  kick(now = false) {
    clearTimeout(this.timer);
    if (now) this.tries = 0;
    if (!this.uid) return;
    if (this.sending) { this.again = true; return; }
    if (!this.items.some((x) => x.state !== 'failed')) return;
    this.sending = true;
    this.run().finally(() => {
      this.sending = false;
      if (this.again) { this.again = false; this.kick(); }
    });
  }

  async run() {
    const uid = this.uid;
    for (const it of [...this.items]) {
      if (this.uid !== uid) return;
      if (it.state === 'failed' || !this.items.includes(it)) continue;
      if (it.state !== 'sending') { it.state = 'sending'; this.emit('change'); }
      const art = this.fillArt(it);
      if (art === 'later') { this.wait(it); return; }
      if (art === 'gone') {
        it.state = 'failed';
        it.error = 'that art is no longer in the gallery';
        this.save();
        this.emit('change');
        continue;
      }
      let api;
      try { api = await this.app.getApi(); } catch { this.wait(it); return; }
      if (!this.app.me || this.app.me.id !== uid) { this.wait(it); return; }
      try {
        const id = await api.send(it.convo, it.body, it.art, { replyTo: it.reply_to, clientId: it.client_id });
        if (this.uid !== uid) return;
        this.items = this.items.filter((x) => x !== it);
        this.tries = 0;
        this.save();
        this.emit('sent', { item: it, id: Number(id) });
        this.emit('change');
      } catch (e) {
        if (this.uid !== uid) return;
        // the message it answers was deleted meanwhile: send it as a plain message instead
        if (it.reply_to && /replying to is gone/i.test(String(e?.message ?? ''))) {
          it.reply_to = null; it.reply_preview = null; it.reply_name = null;
          this.save();
          this.again = true;
          return;
        }
        if (isTransient(e)) { this.wait(it, e); return; }
        it.state = 'failed';
        it.error = friendlyError(e);
        this.save();
        this.emit('change');
      }
    }
  }

  /** No signal: show "waiting" and try again a little later (2 s, 5 s, 10 s … 1 min). */
  wait(it, err = null) {
    it.state = 'waiting';
    // "too many messages" is not bad signal: say what it really is
    it.error = err && (err.code === '54000' || /slow down|a lot of sending/i.test(String(err.message ?? ''))) ? friendlyError(err) : null;
    this.save();
    this.emit('change');
    const steps = [2000, 5000, 10000, 20000, 30000, 60000];
    const ms = steps[Math.min(this.tries, steps.length - 1)];
    this.tries += 1;
    clearTimeout(this.timer);
    this.timer = setTimeout(() => this.kick(), ms);
  }

  /** Signing out on purpose: nothing of yours stays behind on this phone. */
  clear(uid = this.uid) {
    if (uid) drop(OUTBOX(uid));
    if (uid === this.uid) { this.items = []; this.uid = null; this.kept = true; clearTimeout(this.timer); this.emit('change'); }
  }
}

/** Unsent text per chat (survives switching to the game, or the phone closing the app). */
export const drafts = {
  get(uid, convo) { return (read(DRAFTS(uid), {}) || {})[convo] || null; },
  set(uid, convo, draft) {
    const all = read(DRAFTS(uid), {}) || {};
    const has = draft && (draft.text || draft.reply);
    if (!has) { if (!(convo in all)) return; delete all[convo]; } else all[convo] = { ...draft, at: Date.now() };
    const keys = Object.keys(all);
    if (keys.length > DRAFTS_MAX) {
      keys.sort((a, b) => (all[a].at || 0) - (all[b].at || 0)).slice(0, keys.length - DRAFTS_MAX).forEach((k) => delete all[k]);
    }
    write(DRAFTS(uid), all);
  },
  clear(uid) { drop(DRAFTS(uid)); },
};

/** Art you sent or copied in chat lately (newest first), for the art drawer's Recent tab. */
export const recentArt = {
  ids(uid) { return (read(RECENT(uid), []) || []).filter((x) => typeof x === 'string'); },
  add(uid, id) {
    if (!uid || !id) return;
    const next = [id, ...recentArt.ids(uid).filter((x) => x !== id)].slice(0, RECENT_MAX);
    write(RECENT(uid), next);
  },
  clear(uid) { drop(RECENT(uid)); },
};
