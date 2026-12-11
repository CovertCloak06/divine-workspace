// Frostline chat — a chat's info page (people, rename, leave, block…) and adding
// people to a group.
import { friendlyError } from './chat-api.js';
import { h, clear, avatar, nameOf, busy, shortTime, rankOf, rankChip } from './chat-dom.js';
import { homeScreen } from './chat-ui.js';
import { joinLinkSection, requestsSection, groupLogSheet } from './chat-alliance.js';
import { eventsSection } from './chat-events.js';
import { activitySection } from './chat-activity.js';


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
        h('span', { class: 'chat-person-name' }, h('bdi', { text: nameOf(p) }), p.user_id === me ? ' (you)' : '', rankChip(p.role, { alliance: !!convo()?.is_alliance })),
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
    const ally = !!convo()?.is_alliance;
    if (mine === 5 && theirs === 1) out.push(['promote', '⭐', ally ? 'Make R4' : 'Make leader']);
    if (mine === 5 && theirs === 4) out.push(['demote', '↓', ally ? 'Take away R4' : 'Take away leader rank']);
    if (mine === 5) out.push(['handover', '👑', ally ? 'Hand the alliance over (make R5)' : 'Hand the group over']);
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
            h('div', { class: 'chat-sheet-title' }, h('bdi', { text: nameOf(p) }), rankChip(p.role, { alliance: !!convo()?.is_alliance })),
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
      const ally = !!c.is_alliance;
      if (action === 'promote') { await api.setRole(id, p.user_id, 'leader'); app.toast(`${nameOf(p)} is now ${ally ? 'an R4' : 'a leader'}`); }
      if (action === 'demote') { await api.setRole(id, p.user_id, 'member'); app.toast(`${nameOf(p)} is a member again`); }
      if (action === 'remove') {
        if (!(await app.confirm(`Remove ${who} from “${c.name}”?`, { ok: 'Remove', danger: true }))) return;
        await api.removeMember(id, p.user_id);
        app.toast('Removed');
      }
      if (action === 'handover') {
        const msg = ally ? `Hand ${app.convoName(c)} over to ${who}? They become R5 and you become an R4.`
          : `Hand “${c.name}” over to ${who}? They become the owner and you become a leader.`;
        if (!(await app.confirm(msg, { ok: 'Next', danger: true }))) return;
        const typed = await app.prompt(`To be sure, type their sign-in name: ${p.username}`, {
          ok: 'Hand over', placeholder: p.username, maxlength: 20,
          validate: (v) => (v.trim().toLowerCase().replace(/^@/, '') === p.username ? null : 'That isn’t their sign-in name'),
        });
        if (typed === null) return;
        await api.setRole(id, p.user_id, 'owner');
        app.toast(`${nameOf(p)} is now ${ally ? 'the R5' : 'the owner'}`);
      }
    } catch (e) { app.toast(friendlyError(e)); }
    await app.refreshConvos();
    await loadPeople();
  }


  /** "Who can write": the owner/R5 picks Everyone or only the owner and leaders (R5/R4 in
   *  alliances); everyone else sees one line saying which it is. */
  function writersSection(c) {
    const ally = !!c.is_alliance;
    const few = ally ? 'Only R5/R4' : 'Only the owner and leaders';
    const on = !!c.leaders_only;
    if (c.my_role !== 'owner') return h('p', { class: 'chat-dim chat-writers', text: `Who can write: ${on ? few : 'Everyone'}` });
    const pick = async (value) => {
      if (value === on) return;
      const ask = value
        ? `${ally ? 'Only R5/R4' : 'Only the owner and leaders'} will be able to write here. Everything they write becomes an announcement. Members can still read, react and report. Earlier messages stay as they are.`
        : 'Everyone will be able to write here again. Earlier messages stay as they are.';
      if (!(await app.confirm(ask, { ok: 'Change' }))) return;
      try { await api.setWhoCanWrite(id, value); await app.refreshConvos(); draw(); app.toast('Saved'); } catch (e) { app.toast(friendlyError(e)); }
    };
    const choice = (label, value) => h('button', {
      class: `chat-choice${on === value ? ' is-on' : ''}`, type: 'button', role: 'radio', 'aria-checked': String(on === value), text: label, onclick: () => pick(value),
    });
    return h('section', { class: 'chat-section chat-writers' },
      h('h3', { class: 'chat-section-title', text: 'Who can write' }),
      h('div', { class: 'chat-choice-row', role: 'radiogroup', 'aria-label': 'Who can write' }, choice('Everyone', false), choice(few, true)),
      h('p', { class: 'chat-dim chat-hint', text: `${few}: everything they write becomes an announcement. Members can still read, react and report.` }));
  }

  function draw() {
    const c = convo();
    clear(wrap);
    // (opened from the menu right after signing in, the chats list may still be on its way)
    if (!c) { wrap.append(h('p', { class: 'chat-dim', text: app.loaded.convos ? 'This chat is no longer available.' : 'Loading…' })); return; }
    const name = app.convoName(c);
    app.setTitle(s, c.is_group ? 'Group info' : 'Chat info');
    wrap.append(h('div', { class: 'chat-info-head' },
      avatar(c.is_group ? c.id : c.other_user, name, { group: c.is_group, size: 64 }),
      h('div', { class: 'chat-info-name', text: name }),
      !c.is_group && c.other_username ? h('div', { class: 'chat-dim', text: `@${c.other_username}` }) : null,
      c.is_alliance ? h('div', { class: 'chat-dim', text: `Alliance${c.alliance_state ? ` · State ${c.alliance_state}` : ''}` }) : null));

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
      if (c.is_alliance && leader) {
        const refresh = () => app.refreshConvos();
        wrap.append(requestsSection(app, c, { onChange: () => { loadPeople(); refresh(); } }));
        wrap.append(joinLinkSection(app, c, { isR5: c.my_role === 'owner', onChange: refresh }));
      }
      if (c.is_alliance && c.my_role === 'owner') {
        wrap.append(h('button', {
          class: 'chat-btn', type: 'button', text: 'Alliance tag and state',
          onclick: async () => {
            const tag = await app.prompt('Alliance tag (3 letters or numbers, exactly as in WoS)', { value: c.alliance_tag || '', ok: 'Next', maxlength: 3,
              validate: (v) => (!v.trim() || /^[A-Za-z0-9]{3}$/.test(v.trim()) ? null : 'A tag is 3 letters or numbers') });
            if (tag === null) return;
            const st = await app.prompt('State number (optional)', { value: c.alliance_state ? String(c.alliance_state) : '', ok: 'Save', maxlength: 5, type: 'text',
              validate: (v) => (!v.trim() || /^\d{1,5}$/.test(v.trim()) ? null : 'A state is a number') });
            if (st === null) return;
            try { await api.setAllianceTag(id, tag.trim(), st.trim() ? Number(st.trim()) : null); await app.refreshConvos(); draw(); app.toast('Saved'); } catch (e) { app.toast(friendlyError(e)); }
          },
        }));
      }
      if ('leaders_only' in c) wrap.append(writersSection(c));      // (an older database has no such setting)
      wrap.append(eventsSection(app, c));                          // 📅 Events: the next one, all of them, ＋ New event (leaders)
      wrap.append(activitySection(app, c));                        // 📈 When members read the alliance chat (R5/R4 of alliances of 10+)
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
          h('button', { class: 'chat-btn', type: 'button', text: '📜 Group log', onclick: () => groupLogSheet(app, id) })));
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
