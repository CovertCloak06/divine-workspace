// Frostline chat — alliances: the join screen (from a link or a typed code), the waiting
// screen, and what R5/R4 manage in group info (the join link and who wants to join), plus
// the group log. Design: docs/chat-wave2.md.
import { friendlyError, normInvite, USERNAME_RE } from './chat-api.js';
import { h, clear, field, busy, copyText, nameOf, shortTime } from './chat-dom.js';

/* ---------------- small helpers ---------------- */

/** Pull an 8-character code out of anything pasted: the link, a whole WoS message, "ABCD-2345". */
export function extractCode(text) {
  const t = String(text || '').toUpperCase();
  const m = t.match(/JOIN=([A-Z0-9]{4}-?[A-Z0-9]{4})(?![A-Z0-9])/)
    || t.match(/(?:^|[^A-Z0-9])([A-Z0-9]{4}-[A-Z0-9]{4})(?![A-Z0-9])/)
    || (t.trim().length <= 12 ? t.match(/(?:^|[^A-Z0-9])([A-Z0-9]{8})(?![A-Z0-9])/) : null);
  return m ? m[1].replace('-', '') : null;
}

const pretty = (code) => `${code.slice(0, 4)}-${code.slice(4)}`;
function randomDigits(n) {
  const a = crypto.getRandomValues(new Uint8Array(n));
  return [...a].map((x) => String(x % 10)).join('');
}

/** A sign-in name made from an in-game name: a–z, 0–9 and _ (3–20). Names in other
 *  scripts (Korean, Arabic, Thai…) get "<tag>_123". */
export function suggestUsername(gameName, tag) {
  const map = { ø: 'o', ł: 'l', ß: 'ss', æ: 'ae', đ: 'd', œ: 'oe', þ: 'th', ð: 'd' };
  let s = String(gameName || '').normalize('NFKC').normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
  s = s.replace(/[øłßæđœþð]/g, (c) => map[c] || '').replace(/[^a-z0-9]+/g, '_').replace(/_+/g, '_').replace(/^_|_$/g, '').slice(0, 20).replace(/_$/, '');
  if (s.length < 3) {
    const base = String(tag || '').toLowerCase().replace(/[^a-z0-9]/g, '') || 'wos';
    s = `${base}_${randomDigits(3)}`;
  }
  return s;
}

/** "[iCe] Wolves · State 1234" (the tag exactly as the R5 typed it). */
export function allianceTitle({ name, tag, state }) {
  return `${tag ? `[${tag}] ` : ''}${name || 'Alliance'}${state ? ` · State ${state}` : ''}`;
}

export function joinUrl(code) { return `${location.origin}/#join=${code}`; }

/** One short line to paste in WoS alliance chat or mail: the link, and the code for people
 *  whose game doesn't make links tappable. */
export function joinMessage(code, { tag, name } = {}) {
  const who = tag ? `[${tag}]` : (name || 'our alliance');
  return `Join ${who} chat on Frostline: ${joinUrl(code)} (or open ${location.host} → ☰ → Chat → I have a code → ${pretty(code)})`;
}

/* ---------------- the join screen ---------------- */

/** Make an account from an alliance link / "New alliance" code: in-game name + password;
 *  the sign-in name is made for you (and can be changed). */
export function joinScreen(app, { code, info }) {
  const start = info.kind === 'alliance';
  const s = { kind: 'join', title: start ? 'Start your alliance' : 'Join your alliance' };
  const wrap = h('div', { class: 'chat-auth chat-join' });
  const err = h('div', { class: 'chat-error', role: 'alert' });
  const game = h('input', { class: 'chat-input', name: 'game-name', autocomplete: 'nickname', maxlength: 40, required: true, autofocus: true });
  const pass = h('input', { class: 'chat-input', name: 'new-password', type: 'text', autocomplete: 'new-password', minlength: 8, required: true, autocapitalize: 'none', autocorrect: 'off', spellcheck: 'false' });
  const hide = h('button', { class: 'chat-btn small chat-pass-toggle', type: 'button', text: 'Hide', 'aria-pressed': 'false' });
  hide.addEventListener('click', () => {
    const hidden = pass.type === 'password';
    pass.type = hidden ? 'text' : 'password';
    hide.textContent = hidden ? 'Hide' : 'Show';
    hide.setAttribute('aria-pressed', String(!hidden));
  });
  const user = h('input', { class: 'chat-input chat-signin-name', name: 'username', autocomplete: 'username', readonly: true, maxlength: 20, autocapitalize: 'none', autocorrect: 'off', spellcheck: 'false', 'aria-label': 'Sign-in name' });
  const edit = h('button', { class: 'chat-icon-btn chat-signin-edit', type: 'button', 'aria-label': 'Change the sign-in name', title: 'Change', text: '✎' });
  let edited = false;
  edit.addEventListener('click', () => { edited = true; user.readOnly = false; user.focus(); user.select(); });
  user.addEventListener('input', () => { edited = true; });
  game.addEventListener('input', () => { if (!edited) user.value = suggestUsername(game.value, info.tag); });
  const submit = h('button', { class: 'chat-btn primary wide', type: 'submit', text: start ? 'Start the alliance' : 'Join' });

  const form = h('form', { class: 'chat-form', novalidate: true },
    field('Your name in WoS', game, 'Exactly as in the game, so your R5/R4 know it’s you.'),
    h('div', { class: 'chat-field' },
      h('label', { for: 'cj-pass', text: 'Pick a password' }),
      h('div', { class: 'chat-pass-row' }, Object.assign(pass, { id: 'cj-pass' }), hide),
      h('div', { class: 'chat-hint', text: 'At least 8 characters. There is no email — keep it somewhere safe.' })),
    h('div', { class: 'chat-field' },
      h('label', { for: 'cj-user', text: 'Sign-in name (a–z, 0–9)' }),
      h('div', { class: 'chat-pass-row' }, Object.assign(user, { id: 'cj-user' }), edit),
      h('div', { class: 'chat-hint', text: 'Made from your WoS name. You sign in with this, and friends add you by it.' })),
    err, submit);

  async function join() {
    err.textContent = '';
    const name = game.value.trim();
    if (!name) { err.textContent = 'Type your name in WoS'; game.focus(); return; }
    if (pass.value.length < 8) { err.textContent = 'Passwords need at least 8 characters'; pass.focus(); return; }
    let username = (user.value || suggestUsername(name, info.tag)).trim().toLowerCase();
    if (!USERNAME_RE.test(username)) { err.textContent = 'Sign-in names are 3–20 lowercase letters, numbers or _'; edit.click(); return; }
    const api = await app.getApi();
    for (let tries = 0; tries < 4; tries++) {
      try {
        await api.signUp({ invite: code, username, password: pass.value, displayName: name, join: true });
        user.value = username;
        showSignInCard(username);
        return;
      } catch (e) {
        if (e.accountCreated) { app.reset(app.authScreen, { mode: 'signin', note: e.message, username }); return; }
        if (e.field === 'username' && /taken/i.test(e.message) && !edited) {
          username = `${username.slice(0, 17)}${randomDigits(2)}`;       // someone has it: try a close one
          continue;
        }
        err.textContent = friendlyError(e);
        if (e.field === 'username') { edit.click(); }
        else if (e.field === 'password') pass.focus();
        else if (e.field === 'displayName') game.focus();
        return;
      }
    }
    err.textContent = 'That sign-in name is taken — tap ✎ and pick another';
  }
  form.addEventListener('submit', (e) => { e.preventDefault(); busy(submit, join); });

  function showSignInCard(username) {
    clear(wrap).append(
      h('div', { class: 'chat-auth-hero' }, h('div', { class: 'chat-auth-icon', 'aria-hidden': 'true', text: '🎉' }),
        h('p', { text: start ? 'Your alliance is ready.' : info.approval ? 'You’re in line — an R5/R4 will let you in.' : 'Welcome to the alliance!' })),
      h('div', { class: 'chat-invite-card chat-signin-card' },
        h('div', { class: 'chat-dim', text: 'Your sign-in name' }),
        h('div', { class: 'chat-invite-code', text: username }),
        h('button', { class: 'chat-btn', type: 'button', text: '📋 Copy it', onclick: async () => { await copyText(username); app.toast('Copied'); } }),
        h('p', { class: 'chat-dim', text: 'Take a screenshot so you don’t forget it — with your password, it’s the only way back in.' })),
      h('button', { class: 'chat-btn primary wide', type: 'button', text: 'Continue', onclick: () => app.afterSignIn({ joinedCode: code }) }));
  }

  wrap.append(
    h('div', { class: 'chat-join-head' },
      h('div', { class: 'chat-join-badge', text: info.tag ? `[${info.tag}]` : '🛡' }),
      h('div', { class: 'chat-join-title', text: allianceTitle(info) }),
      h('p', { class: 'chat-dim', text: start ? 'You’ll be its R5. Make your account:'
        : info.approval ? 'An R5/R4 lets each person in.' : 'You’ll go straight in.' })),
    h('button', {
      class: 'chat-btn wide chat-join-signin', type: 'button', text: 'Already on Frostline? Sign in',
      onclick: () => { app.pendingJoin = code; app.reset(app.authScreen, { mode: 'signin', note: `Sign in, then you can ${start ? 'start' : 'join'} ${allianceTitle(info)}.` }); },
    }),
    h('p', { class: 'chat-dim chat-or', text: 'New here? It takes half a minute:' }),
    form,
    h('p', { class: 'chat-dim chat-fineprint', text: 'Frostline admins never ask for your password.' }));
  s.body = wrap;
  s.focus = game;
  return s;
}

/** Signed in already: one tap to join (or start) the alliance. */
export function joinConfirmScreen(app, { code, info }) {
  const start = info.kind === 'alliance';
  const s = { kind: 'join-confirm', title: start ? 'Start your alliance' : 'Join your alliance' };
  const err = h('div', { class: 'chat-error', role: 'alert' });
  const go = h('button', { class: 'chat-btn primary wide', type: 'button', text: start ? 'Start it — I’m the R5' : `Join ${allianceTitle({ ...info, state: null })}` });
  go.addEventListener('click', () => busy(go, async () => {
    err.textContent = '';
    try {
      const r = await app.api.requestJoin(code);
      // a waiting account that just got in (or started an alliance) is waiting no more
      if (app.me?.pending && r?.status !== 'waiting') {
        await app.api.loadProfile();
        app.outbox.load(app.me.id);
        app.api.startLive();
        app.schedulePolls();
      }
      await app.refreshConvos();
      if (r?.status === 'waiting') {
        if (app.me?.pending) { app.reset(waitingScreen); return; }
        app.reset(app.homeScreen);
        app.toast('Asked — an R5/R4 will let you in', 4000);
        return;
      }
      app.toast(r?.status === 'owner' ? 'Your alliance is ready' : 'You’re in!');
      app.openConversation(r?.conversation_id);
    } catch (e) { err.textContent = friendlyError(e); }
  }));
  s.body = h('div', { class: 'chat-auth chat-join' },
    h('div', { class: 'chat-join-head' },
      h('div', { class: 'chat-join-badge', text: info.tag ? `[${info.tag}]` : '🛡' }),
      h('div', { class: 'chat-join-title', text: allianceTitle(info) }),
      h('p', { class: 'chat-dim', text: start ? 'You’ll be its R5.' : info.approval ? 'An R5/R4 lets each person in.' : 'You’ll go straight in.' })),
    err, go,
    h('button', { class: 'chat-btn wide', type: 'button', text: 'Not now', onclick: () => app.reset(app.me?.pending ? waitingScreen : app.homeScreen) }));
  s.focus = go;
  return s;
}

/* ---------------- the waiting screen ---------------- */

/** For an account waiting to be let into an alliance: what it's waiting for, and what it
 *  can do meanwhile. No live connection (checks when you come back, and every minute). */
export function waitingScreen(app) {
  const api = app.api;
  const s = { kind: 'waiting', title: 'Waiting to be let in' };
  const list = h('div', { class: 'chat-waiting-list', text: 'Loading…' });
  const pasteInput = h('input', { class: 'chat-input', placeholder: 'Paste a join link or code', autocomplete: 'off', autocapitalize: 'characters', spellcheck: 'false', 'aria-label': 'Another join link or code' });
  const pasteBtn = h('button', { class: 'chat-btn', type: 'button', text: 'Use it' });
  const me = app.me;

  async function check() {
    try {
      const p = await api.loadProfile();
      if (!p.pending) { app.afterSignIn(); app.toast('You’re in! 🎉', 3500); return; }
    } catch { /* try again later */ }
    draw();
  }

  async function draw() {
    let rows = [];
    try { rows = await api.myJoinRequests(); } catch (e) { clear(list).append(h('p', { class: 'chat-error', text: friendlyError(e) })); return; }
    clear(list);
    if (!rows.length) {
      list.append(h('p', { text: 'You’re not waiting for an alliance right now. Paste your alliance’s join link below.' }));
      return;
    }
    for (const r of rows) {
      const waiting = r.status === 'pending';
      list.append(h('div', { class: `chat-waiting-row${waiting ? '' : ' is-declined'}` },
        h('div', { class: 'chat-waiting-name', text: allianceTitle(r) }),
        h('div', { class: 'chat-dim', text: waiting ? `Waiting since ${shortTime(r.created_at)} — your R5/R4 have been told.`
          : 'Not accepted — ask your R5/R4 in the game.' }),
        waiting ? h('button', {
          class: 'chat-btn small', type: 'button', text: 'Cancel my request',
          onclick: async () => {
            if (!(await app.confirm(`Stop waiting for ${allianceTitle(r)}?`, { ok: 'Stop waiting', danger: true }))) return;
            try { await api.cancelJoin(r.conversation_id); draw(); } catch (e) { app.toast(friendlyError(e)); }
          },
        }) : null));
    }
  }

  pasteBtn.addEventListener('click', () => busy(pasteBtn, async () => {
    const code = extractCode(pasteInput.value);
    if (!code) { app.toast('That doesn’t look like a join link or code'); return; }
    try {
      const r = await api.requestJoin(code);
      pasteInput.value = '';
      if (r?.status === 'waiting') app.toast('Asked — an R5/R4 will let you in');
      await check();
    } catch (e) { app.toast(friendlyError(e)); }
  }));

  const askText = () => `Please let me into our Frostline chat — I'm ${nameOf(me)} (sign-in name: ${me.username})`;
  s.body = h('div', { class: 'chat-page chat-waiting' },
    h('div', { class: 'chat-auth-hero' }, h('div', { class: 'chat-auth-icon', 'aria-hidden': 'true', text: '⏳' }),
      h('p', { text: 'An R5/R4 of your alliance needs to let you in.' }),
      h('p', { class: 'chat-dim', text: 'You can close this. Come back later and you’ll be let in right here.' })),
    list,
    h('div', { class: 'chat-info-actions' },
      h('button', { class: 'chat-btn primary', type: 'button', text: 'Check again', onclick: (e) => busy(e.currentTarget, check) }),
      h('button', { class: 'chat-btn', type: 'button', text: '📋 Copy a message for alliance chat', onclick: async () => { await copyText(askText()); app.toast('Copied — paste it in your alliance chat in WoS', 3500); } })),
    h('section', { class: 'chat-section' },
      h('h3', { class: 'chat-section-title', text: 'Have another join link?' }),
      h('div', { class: 'chat-addfriend' }, pasteInput, pasteBtn)),
    h('section', { class: 'chat-section chat-dim' },
      h('h3', { class: 'chat-section-title', text: 'Find Frostline again' }),
      h('p', { text: 'iPhone: Share → Add to Home Screen. Android: ⋮ → Add to Home screen.' })),
    h('button', { class: 'chat-btn wide', type: 'button', text: 'Sign out', onclick: async () => { const uid = app.me?.id; await api.signOut(); app.onSignedOut({ deliberate: true, uid }); } }));

  let timer = null;
  const tick = () => { clearTimeout(timer); timer = setTimeout(() => { if (app.top() === s && !document.hidden && app.isOpen()) check(); tick(); }, 60000); };
  s.onShow = () => { draw(); tick(); };
  s.onVisible = () => check();
  s.destroy = () => clearTimeout(timer);
  return s;
}

/* ---------------- R5/R4: the join link ---------------- */

const PEOPLE = [20, 50, 100, 200];
const DAYS = [[0, 'Until stopped'], [1, '1 day'], [7, '7 days'], [30, '30 days']];

/** The "make a link" sheet: presets for people and time; links without approval are the
 *  R5's alone (at most 20 people, 2 days). Resolves { people, days, approval } or null. */
function makeLinkSheet(app, { isR5 }) {
  return app.openSheet((done) => {
    let people = 100;
    let days = 0;
    let approval = true;
    const peopleRow = h('div', { class: 'chat-choice-row', role: 'radiogroup', 'aria-label': 'How many people' });
    const daysRow = h('div', { class: 'chat-choice-row', role: 'radiogroup', 'aria-label': 'Works for' });
    const warn = h('p', { class: 'chat-note chat-open-warn', hidden: true, text: '⚠ Anyone who sees this link gets straight in — for at most 20 people and 2 days.' });
    const draw = () => {
      clear(peopleRow).append(...PEOPLE.filter((n) => approval || n <= 20).map((n) => choice(`${n} people`, people === n, () => { people = n; draw(); })));
      clear(daysRow).append(...DAYS.filter(([d]) => approval || (d >= 1 && d <= 2)).map(([d, label]) => choice(label, days === d, () => { days = d; draw(); })));
      warn.hidden = approval;
    };
    const choice = (label, on, pick) => h('button', { class: `chat-choice${on ? ' is-on' : ''}`, type: 'button', role: 'radio', 'aria-checked': String(on), text: label, onclick: pick });
    const open = isR5 ? h('label', { class: 'chat-check' },
      h('input', {
        type: 'checkbox', onchange: (e) => {
          approval = !e.target.checked;
          if (!approval) { people = Math.min(people, 20); if (!(days >= 1 && days <= 2)) days = 1; if (!PEOPLE.includes(people) || people > 20) people = 20; }
          draw();
        },
      }), ' Let people in without an R5/R4 (R5 only)') : null;
    draw();
    return {
      body: [
        h('div', { class: 'chat-sheet-head' }, h('h3', { class: 'chat-sheet-title', text: 'New join link' })),
        h('p', { class: 'chat-dim', text: 'Making a new link stops the old one.' }),
        h('div', { class: 'chat-field' }, h('div', { class: 'chat-field-label', text: 'People' }), peopleRow),
        h('div', { class: 'chat-field' }, h('div', { class: 'chat-field-label', text: 'Works for' }), daysRow),
        open ? h('details', { class: 'chat-more' }, h('summary', { text: 'More' }), open) : null,
        warn,
        h('button', { class: 'chat-btn primary wide', type: 'button', text: 'Make the link', onclick: () => done({ people, days, approval }) }),
      ],
    };
  }, { label: 'New join link' });
}

/** Group info, for R5/R4 of an alliance: the live join link with Copy / New / Stop. */
export function joinLinkSection(app, convo, { isR5, onChange }) {
  const api = app.api;
  const box = h('section', { class: 'chat-section chat-joinlink' }, h('h3', { class: 'chat-section-title', text: 'Join link' }), h('p', { class: 'chat-dim', text: 'Loading…' }));
  async function load() {
    let link = null;
    try { link = await api.joinLink(convo.id); } catch (e) { clear(box).append(h('p', { class: 'chat-error', text: friendlyError(e) })); return; }
    const title = h('h3', { class: 'chat-section-title', text: 'Join link' });
    const make = h('button', { class: 'chat-btn primary', type: 'button', text: link ? 'New link' : 'Make a join link' });
    make.addEventListener('click', async () => {
      const opts = await makeLinkSheet(app, { isR5 });
      if (!opts) return;
      if (link && !(await app.confirm('Make a new link? The old one stops working.', { ok: 'New link' }))) return;
      try { await api.makeJoinLink(convo.id, opts.people, opts.days, opts.approval); app.toast('New link ready — copy it into WoS'); load(); onChange?.(); } catch (e) { app.toast(friendlyError(e)); }
    });
    if (!link) {
      clear(box).append(title, h('p', { class: 'chat-dim', text: 'One link for the whole alliance — paste it in WoS chat or mail. People you let in land here.' }), make);
      return;
    }
    const facts = [
      `People: ${link.used} of ${link.people} used`,
      link.expires_at ? `works until ${shortTime(link.expires_at)}` : 'works until stopped',
      link.approval ? 'R5/R4 let each person in' : '⚠ anyone with it gets in',
    ].join(' · ');
    clear(box).append(title,
      h('div', { class: 'chat-invite-card chat-joinlink-card' },
        h('div', { class: 'chat-invite-code', text: pretty(link.code) }),
        h('div', { class: 'chat-dim', text: facts }),
        link.waiting ? h('div', { class: 'chat-note', text: `${link.waiting} waiting to be let in` }) : null,
        h('div', { class: 'chat-info-actions' },
          h('button', { class: 'chat-btn primary', type: 'button', text: '📋 Copy message for WoS', onclick: async () => { await copyText(joinMessage(link.code, convo)); app.toast('Copied — paste it in WoS chat or mail', 3500); } }),
          h('button', { class: 'chat-btn', type: 'button', text: 'Copy link', onclick: async () => { await copyText(joinUrl(link.code)); app.toast('Link copied'); } }))),
      h('p', { class: 'chat-dim chat-hint', text: `Made by ${link.made_by_name || 'a leader'} · ${shortTime(link.created_at)}` }),
      h('div', { class: 'chat-info-actions' }, make,
        h('button', {
          class: 'chat-btn danger', type: 'button', text: 'Stop the link',
          onclick: async () => {
            if (!(await app.confirm('Stop the join link? Nobody new can use it.', { ok: 'Stop it', danger: true }))) return;
            try { await api.stopJoinLink(convo.id); app.toast('Stopped'); load(); onChange?.(); } catch (e) { app.toast(friendlyError(e)); }
          },
        })));
  }
  load();
  return box;
}

/* ---------------- R5/R4: who wants to join ---------------- */

/** Group info, for R5/R4: people waiting (one-tap Approve, Approve all, Decline with a
 *  confirm) and those declined lately ("Let in after all"). */
export function requestsSection(app, convo, { onChange }) {
  const api = app.api;
  const box = h('section', { class: 'chat-section chat-requests', id: `requests-${convo.id}` });
  async function decide(users, accept, label) {
    try {
      const n = await api.decideJoin(convo.id, users, accept);
      const full = accept && Array.isArray(users) && n < users.length;
      app.toast(accept ? (full ? `Let ${n} in — the alliance is full now` : n === 1 ? 'Let in' : `Let ${n} people in`) : (n === 1 ? 'Declined' : `Declined ${n}`), full ? 5000 : 2600);
    } catch (e) { app.toast(friendlyError(e)); }
    await load();
    onChange?.();
    return label;
  }
  async function load() {
    let rows = [];
    try { rows = await api.joinRequests(convo.id); } catch (e) { clear(box).append(h('p', { class: 'chat-error', text: friendlyError(e) })); return; }
    const waiting = rows.filter((r) => r.status === 'pending');
    const declined = rows.filter((r) => r.status === 'declined');
    clear(box);
    if (!rows.length) { box.hidden = true; return; }
    box.hidden = false;
    box.append(h('h3', { class: 'chat-section-title', text: waiting.length ? `${waiting.length} want${waiting.length === 1 ? 's' : ''} to join` : 'Join requests' }));
    if (waiting.length > 1) {
      box.append(h('button', {
        class: 'chat-btn primary', type: 'button', text: `Let all ${waiting.length} in`,
        // exactly the people shown here: nobody who asks a second later slips in
        onclick: async () => { if (await app.confirm(`Let all ${waiting.length} people into ${convo.name}?`, { ok: 'Let them in' })) decide(waiting.map((r) => r.user_id), true); },
      }));
    }
    for (const r of waiting) {
      box.append(h('div', { class: 'chat-person chat-request' },
        h('span', { class: 'chat-person-main' },
          h('span', { class: 'chat-person-name' }, h('bdi', { text: nameOf(r) })),
          h('span', { class: 'chat-person-sub', text: `@${r.username} · asked ${shortTime(r.created_at)}` }),
          r.removed_at ? h('span', { class: 'chat-flag', text: `⚠ Removed by ${r.removed_by_name || 'a leader'} on ${shortTime(r.removed_at)}` }) : null,
          r.same_name ? h('span', { class: 'chat-flag', text: '⚠ Someone in the alliance already has this name' }) : null),
        h('span', { class: 'chat-request-actions' },
          h('button', { class: 'chat-btn small primary', type: 'button', text: 'Let in', onclick: (e) => busy(e.currentTarget, () => decide([r.user_id], true)) }),
          h('button', {
            class: 'chat-btn small', type: 'button', text: 'Decline',
            onclick: async () => { if (await app.confirm(`Decline ${nameOf(r)} (@${r.username})? You can still let them in for 14 days.`, { ok: 'Decline', danger: true })) decide([r.user_id], false); },
          }))));
    }
    if (declined.length) {
      box.append(h('div', { class: 'chat-dim chat-hint', text: 'Declined lately' }));
      for (const r of declined) {
        box.append(h('div', { class: 'chat-person chat-request is-declined' },
          h('span', { class: 'chat-person-main' },
            h('span', { class: 'chat-person-name' }, h('bdi', { text: nameOf(r) })),
            h('span', { class: 'chat-person-sub', text: `@${r.username} · declined by ${r.decided_by_name || 'a leader'}` })),
          h('button', { class: 'chat-btn small', type: 'button', text: 'Let in after all', onclick: (e) => busy(e.currentTarget, () => decide([r.user_id], true)) })));
      }
    }
  }
  box.hidden = true;
  load();
  box.reload = load;
  return box;
}

/* ---------------- the group log ---------------- */

const LOG_WORDS = {
  add: (a, t) => `${a} added ${t}`,
  remove: (a, t) => `${a} removed ${t}`,
  promote: (a, t) => `${a} made ${t} a leader`,
  demote: (a, t) => `${a} took away ${t}'s leader rank`,
  handover: (a, t) => `${a} handed the group to ${t}`,
  delete: (a, t) => `${a} deleted a message from ${t}`,
  approve: (a, t) => `${a} let ${t} in`,
  decline: (a, t) => `${a} declined ${t}`,
  link: (a) => `${a} made a new join link`,
  link_stop: (a) => `${a} stopped the join link`,
  start: (a) => `${a} started the alliance`,
  writers: (a) => `${a} changed who can write`,
  event: (a) => `${a} changed the events`,
};

export function groupLogSheet(app, convoId) {
  const me = app.me.id;
  return app.openSheet((done) => {
    const list = h('div', { class: 'chat-sheet-list chat-log', text: 'Loading…' });
    app.api.groupLog(convoId).then((rows) => {
      clear(list);
      if (!rows.length) { list.append(h('p', { class: 'chat-dim', text: 'Nothing yet. Leader actions show here for 90 days.' })); return; }
      for (const r of rows) {
        const a = r.actor === me ? 'You' : nameOf(r.actor_username ? { username: r.actor_username, display_name: r.actor_name } : null);
        const t = r.target === me ? 'you' : nameOf(r.target_username ? { username: r.target_username, display_name: r.target_name } : null);
        const say = LOG_WORDS[r.action] || ((x, y) => `${x} → ${y}`);
        list.append(h('div', { class: 'chat-log-row' },
          h('div', { class: 'chat-log-what', text: say(a, t) }),
          r.detail ? h('div', { class: 'chat-log-detail', text: r.detail }) : null,
          h('div', { class: 'chat-dim chat-log-when', text: shortTime(r.created_at) })));
      }
    }).catch((e) => { clear(list).append(h('p', { class: 'chat-error', text: friendlyError(e) })); });
    return {
      body: [
        h('div', { class: 'chat-sheet-head' }, h('h3', { class: 'chat-sheet-title', text: 'Group log' }),
          h('button', { class: 'chat-icon-btn chat-sheet-close', type: 'button', 'aria-label': 'Close', onclick: () => done(null) }, h('span', { 'aria-hidden': 'true', text: '×' }))),
        h('p', { class: 'chat-dim', text: 'Who added, removed, let in, promoted, deleted, changed who can write or changed the events — the last 90 days. Only the owner/R5, leaders/R4 and Frostline admins see this.' }),
        list,
      ],
    };
  }, { label: 'Group log', cls: 'is-tall' });
}

export { normInvite };
