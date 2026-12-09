// Frostline chat — a chat's info page (people, rename, leave, block…) and adding
// people to a group.
import { friendlyError } from './chat-api.js';
import { h, clear, avatar, nameOf, busy } from './chat-dom.js';
import { homeScreen } from './chat-ui.js';

const RANK = { owner: ' · owner', leader: ' · leader' };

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
        h('span', { class: 'chat-person-name', text: nameOf(p) + (p.user_id === me ? ' (you)' : '') }),
        h('span', { class: 'chat-person-sub', text: `@${p.username}${RANK[p.role] || ''}` })),
      extra || null);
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
      wrap.append(h('h3', { class: 'chat-section-title', text: `People (${people.length || c.member_count})` }));
      const listEl = h('div', { class: 'chat-people' });
      for (const p of people) {
        const canRemove = owner && p.user_id !== me;
        listEl.append(personRow(p, canRemove ? h('button', {
          class: 'chat-btn small', type: 'button', text: 'Remove',
          onclick: async () => {
            if (!(await app.confirm(`Remove ${nameOf(p)} from “${c.name}”?`, { ok: 'Remove', danger: true }))) return;
            try { await api.removeMember(id, p.user_id); await loadPeople(); app.refreshConvos(); app.toast('Removed'); } catch (e) { app.toast(friendlyError(e)); }
          },
        }) : null));
      }
      wrap.append(listEl);
      if (owner) wrap.append(h('button', { class: 'chat-btn primary', type: 'button', text: '＋ Add people', onclick: () => app.go(addMembersScreen, { id }) }));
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
