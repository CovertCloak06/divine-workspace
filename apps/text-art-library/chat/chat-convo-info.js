// Frostline chat — a chat's info page (people, rename, leave, block…) and adding
// people to a group.
import { friendlyError } from './chat-api.js';
import { h, clear, avatar, nameOf, busy, shortTime, rankOf, rankChip } from './chat-dom.js';
import { homeScreen } from './chat-ui.js';

const LOG_WORDS = {
  add: (a, t) => `${a} added ${t}`,
  remove: (a, t) => `${a} removed ${t}`,
  promote: (a, t) => `${a} made ${t} a leader`,
  demote: (a, t) => `${a} took away ${t}'s leader rank`,
  handover: (a, t) => `${a} handed the group to ${t}`,
  delete: (a, t) => `${a} deleted a message from ${t}`,
};

/* ---------------- chat info ---------------- */
export function conversationInfoScreen(app, { id }) {
  const api = app.api;
  const me = app.me.id;
  const s = { kind: 'convo-info', title: 'Chat info' };
  const wrap = h('div', { class: 'chat-page' });
  let people = [];

  const convo = () => app.convos.find((c) => c.id === id) || null;

  async function leaveToHome(msg) {
    await app.refreshConvos();
    app.reset(homeScreen);
    if (msg) app.toast(msg);
  }

  function personRow(p, extra) {
    return h('div', { class: 'chat-person' },
      avatar(p.user_id, nameOf(p), { size: 36 }),
      h('span', { class: 'chat-person-main' },
        h('span', { class: 'chat-person-name' }, h('bdi', { text: nameOf(p) }), p.user_id === me ? ' (you)' : '', rankChip(p.role)),
        h('span', { class: 'chat-person-sub', text: `@${p.username}` })),
      extra || null);
  }

  /** What I may do to this person, given both ranks (nobody acts on equal or higher rank). */
  function allowedActions(p) {
    const c = convo();
    const mine = rankOf(c?.my_role);
    const theirs = rankOf(p.role);
    if (p.user_id === me || mine < 4) return [];
    const out = [];
    if (mine === 5 && theirs === 1) out.push(['promote', '⭐', 'Make leader']);
    if (mine === 5 && theirs === 4) out.push(['demote', '↓', 'Take away leader rank']);
    if (mine === 5) out.push(['handover', '👑', 'Hand the group over']);
    if (theirs === 1) out.push(['remove', '🚪', 'Remove from group', 'danger']);
    return out;
  }

  function personSheet(p) {
    const acts = allowedActions(p);
    return app.openSheet((done) => ({
      body: [
        h('div', { class: 'chat-sheet-head' },
          avatar(p.user_id, nameOf(p), { size: 40 }),
          h('div', { class: 'chat-sheet-who' },
            h('div', { class: 'chat-sheet-title' }, h('bdi', { text: nameOf(p) }), rankChip(p.role)),
            h('div', { class: 'chat-dim', text: `@${p.username}` }))),
        acts.length ? h('div', { class: 'chat-sheet-list' }, acts.map(([action, icon, label, cls]) =>
          h('button', { class: `chat-sheet-item ${cls || ''}`.trim(), type: 'button', onclick: () => done(action) },
            h('span', { class: 'chat-sheet-icon', 'aria-hidden': 'true', text: icon }), h('span', { text: label }))))
          : h('p', { class: 'chat-dim', text: 'Nothing you can change for this person.' }),
      ],
    }), { label: nameOf(p) });
  }

  async function actOn(p) {
    const c = convo();
    const action = await personSheet(p);
    if (!action || !c) return;
    const who = `${nameOf(p)} (@${p.username})`;
    try {
      if (action === 'promote') { await api.setRole(id, p.user_id, 'leader'); app.toast(`${nameOf(p)} is now a leader`); }
      if (action === 'demote') { await api.setRole(id, p.user_id, 'member'); app.toast(`${nameOf(p)} is a member again`); }
      if (action === 'remove') {
        if (!(await app.confirm(`Remove ${who} from “${c.name}”?`, { ok: 'Remove', danger: true }))) return;
        await api.removeMember(id, p.user_id);
        app.toast('Removed');
      }
      if (action === 'handover') {
        if (!(await app.confirm(`Hand “${c.name}” over to ${who}? They become the owner and you become a leader.`, { ok: 'Next', danger: true }))) return;
        const typed = await app.prompt(`To be sure, type their sign-in name: ${p.username}`, {
          ok: 'Hand over', placeholder: p.username, maxlength: 20,
          validate: (v) => (v.trim().toLowerCase().replace(/^@/, '') === p.username ? null : 'That isn’t their sign-in name'),
        });
        if (typed === null) return;
        await api.setRole(id, p.user_id, 'owner');
        app.toast(`${nameOf(p)} is now the owner`);
      }
    } catch (e) { app.toast(friendlyError(e)); }
    await app.refreshConvos();
    await loadPeople();
  }

  function logSheet() {
    return app.openSheet((done) => {
      const list = h('div', { class: 'chat-sheet-list chat-log', text: 'Loading…' });
      api.groupLog(id).then((rows) => {
        clear(list);
        if (!rows.length) { list.append(h('p', { class: 'chat-dim', text: 'Nothing yet. Leader actions show here for 90 days.' })); return; }
        for (const r of rows) {
          const a = r.actor === me ? 'You' : nameOf({ username: r.actor_username, display_name: r.actor_name });
          const t = r.target === me ? 'you' : nameOf(r.target_username ? { username: r.target_username, display_name: r.target_name } : null);
          const say = LOG_WORDS[r.action] || ((x, y) => `${x} → ${y}`);
          list.append(h('div', { class: 'chat-log-row' },
            h('div', { class: 'chat-log-what', text: say(a, t) }),
            r.detail ? h('div', { class: 'chat-log-detail', text: r.detail }) : null,
            h('div', { class: 'chat-dim chat-log-when', text: shortTime(r.created_at) })));
        }
      }).catch((e) => { clear(list).append(h('p', { class: 'chat-error', text: friendlyError(e) })); });
      return { body: [h('div', { class: 'chat-sheet-head' }, h('h3', { class: 'chat-sheet-title', text: 'Group log' }),
        h('button', { class: 'chat-icon-btn chat-sheet-close', type: 'button', 'aria-label': 'Close', onclick: () => done(null) }, h('span', { 'aria-hidden': 'true', text: '×' }))),
      h('p', { class: 'chat-dim', text: 'Who added, removed, promoted or deleted what — the last 90 days. Only the owner and leaders see this.' }),
      list] };
    }, { label: 'Group log', cls: 'is-tall' });
  }

  function draw() {
    const c = convo();
    clear(wrap);
    if (!c) { wrap.append(h('p', { class: 'chat-dim', text: 'This chat is no longer available.' })); return; }
    const name = app.convoName(c);
    app.setTitle(s, c.is_group ? 'Group info' : 'Chat info');
    wrap.append(h('div', { class: 'chat-info-head' },
      avatar(c.is_group ? c.id : c.other_user, name, { group: c.is_group, size: 64 }),
      h('div', { class: 'chat-info-name', text: name }),
      !c.is_group && c.other_username ? h('div', { class: 'chat-dim', text: `@${c.other_username}` }) : null));

    if (c.is_group) {
      const owner = c.my_role === 'owner';
      if (owner) {
        wrap.append(h('button', {
          class: 'chat-btn', type: 'button', text: 'Rename group',
          onclick: async () => {
            const v = await app.prompt('New name for the group', { value: c.name || '', ok: 'Rename', maxlength: 40, validate: (x) => (x.trim() ? null : 'Give the group a name') });
            if (v === null) return;
            try { await api.renameGroup(id, v.trim()); await app.refreshConvos(); draw(); app.toast('Renamed'); } catch (e) { app.toast(friendlyError(e)); }
          },
        }));
      }
      const leader = rankOf(c.my_role) >= 4;
      wrap.append(h('h3', { class: 'chat-section-title', text: `People (${people.length || c.member_count})` }));
      if (leader) wrap.append(h('p', { class: 'chat-dim chat-hint', text: 'Tap someone to change their rank or remove them.' }));
      const listEl = h('div', { class: 'chat-people' });
      for (const p of people) {
        const acts = allowedActions(p);
        const row = personRow(p, acts.length ? h('span', { class: 'chat-person-more', 'aria-hidden': 'true', text: '⋯' }) : null);
        if (acts.length) {
          row.classList.add('is-tappable');
          row.setAttribute('role', 'button');
          row.setAttribute('tabindex', '0');
          row.setAttribute('aria-label', `${nameOf(p)} — options`);
          row.addEventListener('click', () => actOn(p));
          row.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); actOn(p); } });
        }
        listEl.append(row);
      }
      wrap.append(listEl);
      if (leader) {
        wrap.append(h('div', { class: 'chat-info-actions' },
          h('button', { class: 'chat-btn primary', type: 'button', text: '＋ Add people', onclick: () => app.go(addMembersScreen, { id }) }),
          h('button', { class: 'chat-btn', type: 'button', text: '📜 Group log', onclick: () => logSheet() })));
      }
      wrap.append(h('button', {
        class: 'chat-btn danger wide', type: 'button', text: 'Leave group',
        onclick: async () => {
          if (!(await app.confirm(`Leave “${c.name}”? You’ll stop getting its messages.`, { ok: 'Leave', danger: true }))) return;
          try { await api.leave(id); await leaveToHome('You left the group'); } catch (e) { app.toast(friendlyError(e)); }
        },
      }));
      return;
    }

    // one-to-one
    const other = c.other_user;
    const status = other ? app.friendStatus(other) : null;
    if (other && status === 'friend') {
      wrap.append(h('button', {
        class: 'chat-btn', type: 'button', text: 'Remove friend',
        onclick: async () => {
          if (!(await app.confirm(`Remove ${name} from your friends? You won’t be able to message each other until one of you adds the other again.`, { ok: 'Remove', danger: true }))) return;
          try { await api.removeFriend(other); await app.refreshFriends(); draw(); app.toast('Removed from friends'); } catch (e) { app.toast(friendlyError(e)); }
        },
      }));
    }
    if (other && status !== 'blocked') {
      wrap.append(h('button', {
        class: 'chat-btn', type: 'button', text: 'Block',
        onclick: async () => {
          if (!(await app.confirm(`Block ${name}? They won’t be able to message you or add you as a friend. You can unblock them in Friends.`, { ok: 'Block', danger: true }))) return;
          try { await api.block(other); await app.refreshFriends(); draw(); app.toast(`${name} is blocked`); } catch (e) { app.toast(friendlyError(e)); }
        },
      }));
    }
    if (other) {
      wrap.append(h('button', {
        class: 'chat-btn', type: 'button', text: 'Report to admins',
        onclick: async () => {
          const reason = await app.prompt(`Report ${name} to the admins? Say briefly what happened.`, { ok: 'Report', placeholder: 'Reason', maxlength: 300 });
          if (reason === null) return;
          try { await api.report({ userId: other, reason }); app.toast('Reported — thank you'); } catch (e) { app.toast(friendlyError(e)); }
        },
      }));
    }
    wrap.append(h('button', {
      class: 'chat-btn danger wide', type: 'button', text: 'Remove chat from my list',
      onclick: async () => {
        if (!(await app.confirm('Remove this chat from your list? It comes back if they write to you again.', { ok: 'Remove', danger: true }))) return;
        try { await api.leave(id); await leaveToHome('Chat removed'); } catch (e) { app.toast(friendlyError(e)); }
      },
    }));
  }

  async function loadPeople() {
    try { people = await api.people(id); } catch { people = []; }
    draw();
  }

  s.body = wrap;
  s.onShow = () => { loadPeople(); };
  s.onData = () => draw();
  draw();
  return s;
}

/* ---------------- add people to a group ---------------- */
export function addMembersScreen(app, { id }) {
  const api = app.api;
  const s = { kind: 'add-members', title: 'Add people' };
  const wrap = h('div', { class: 'chat-page' });
  const chosen = new Set();
  let inGroup = new Set();
  const addBtn = h('button', { class: 'chat-btn primary wide', type: 'button', text: 'Add', disabled: true });

  let peopleLoaded = false;
  function draw() {
    clear(wrap);
    if (!peopleLoaded || !app.loaded.friends) { wrap.append(app.loadingNote('friends')); return; }
    const friends = app.friends.filter((f) => f.status === 'accepted' && !inGroup.has(f.user_id));
    if (!friends.length) {
      wrap.append(h('p', { class: 'chat-dim', text: 'All your friends are already in this group. Add more friends first, then come back.' }));
      return;
    }
    const listEl = h('div', { class: 'chat-people' });
    for (const f of friends) {
      const cb = h('input', { type: 'checkbox', checked: chosen.has(f.user_id), onchange: (e) => { if (e.target.checked) chosen.add(f.user_id); else chosen.delete(f.user_id); addBtn.disabled = !chosen.size; } });
      listEl.append(h('label', { class: 'chat-person chat-pick' }, cb, avatar(f.user_id, nameOf(f), { size: 36 }),
        h('span', { class: 'chat-person-main' }, h('span', { class: 'chat-person-name', text: nameOf(f) }), h('span', { class: 'chat-person-sub', text: `@${f.username}` }))));
    }
    wrap.append(listEl, addBtn);
  }
  addBtn.addEventListener('click', () => busy(addBtn, async () => {
    const adding = [...chosen].filter((u) => !inGroup.has(u));
    try {
      await api.addMembers(id, adding);
      await app.refreshConvos();
      app.ifStillOn(s, () => app.back());
      app.toast(adding.length === 1 ? 'Added' : `Added ${adding.length} people`);
    } catch (e) { app.toast(friendlyError(e)); }
  }));
  s.body = wrap;
  s.onShow = async () => {
    try { inGroup = new Set((await api.people(id)).map((p) => p.user_id)); } catch { /* show all friends */ }
    peopleLoaded = true;
    if (!app.loaded.friends) await app.refreshFriends();
    draw();
  };
  s.onData = (what) => { if (what === 'friends' || what === 'friends-error') draw(); };
  draw();
  return s;
}
