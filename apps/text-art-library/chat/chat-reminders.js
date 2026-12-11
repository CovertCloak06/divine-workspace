// Frostline chat — phone reminders on screen (Wave 4 step 2): the "Phone reminders" part of Chat
// account (turn on / off for this phone, Send me a test, quiet hours), the "Reminders are off on
// this phone" banner on the Events screen, and the "Remind me" chips on each event card.
// The browser plumbing is in chat-push.js. On a database without the reminders update the
// functions are missing (PGRST202) and every reminder control stays hidden.
import { friendlyError } from './chat-api.js';
import { h, clear, busy, field } from './chat-dom.js';
import { REMIND_MINUTES, remindLabel } from '../tools/wos-time.js';
import { phoneState, turnOn, turnOff, pushKey, getQuiet, setQuiet, BLOCKED_TEXT } from './chat-push.js';

export const IOS_TEXT = 'On iPhone, reminders come to the Frostline app: tap Share → Add to Home Screen, then open Frostline from its icon.';
export const UNSUPPORTED_TEXT = 'This browser can’t show reminders. Try Chrome.';
const SERVER_TEXT = 'Reminders need Frostline’s server. If one is late or missing, check the game.';
const ON_TEXT = 'Reminders are on for this phone.';
const OFF_TEXT = 'Reminders are off on this phone.';

/** Turn on from a tap, and say how it went. Resolves true when on. */
async function tapTurnOn(app) {
  try {
    const { dropped } = await turnOn(app);
    app.toast(dropped ? 'You have 5 phones with reminders; the oldest one was turned off.' : 'Reminders are on for this phone', dropped ? 5000 : 2600);
    return true;
  } catch (e) {
    app.toast(friendlyError(e), 4000);
    return false;
  }
}

/** The hour labels for quiet hours, in the phone's own 12/24-hour style ("22:00" / "10 PM"). */
function hourLabel(hr) {
  const d = new Date(2026, 0, 1, hr, 0, 0);
  try {
    const f = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' });
    const cycle = f.resolvedOptions().hourCycle;
    return cycle === 'h23' || cycle === 'h24' ? `${String(hr).padStart(2, '0')}:00` : f.format(d);
  } catch { return `${String(hr).padStart(2, '0')}:00`; }
}

function quietControls(app) {
  const q = getQuiet();
  const from = h('select', { class: 'chat-input rm-quiet-from', 'aria-label': 'Quiet from' },
    h('option', { value: '', text: 'Off' }),
    Array.from({ length: 24 }, (_, i) => h('option', { value: String(i), text: hourLabel(i), selected: q?.from === i })));
  const to = h('select', { class: 'chat-input rm-quiet-to', 'aria-label': 'Quiet until' },
    Array.from({ length: 24 }, (_, i) => h('option', { value: String(i), text: hourLabel(i), selected: (q ? q.to : 7) === i })));
  const save = async () => {
    to.disabled = from.value === '';
    const v = from.value === '' ? null : { from: Number(from.value), to: Number(to.value) };
    if (v && v.from === v.to) { app.toast('Pick two different hours'); return; }
    await setQuiet(v);
    app.toast(v ? `Quiet from ${hourLabel(v.from)} to ${hourLabel(v.to)}` : 'Quiet hours off');
  };
  from.addEventListener('change', save);
  to.addEventListener('change', save);
  to.disabled = !q;
  return h('div', { class: 'rm-quiet' },
    h('div', { class: 'chat-field-label', text: 'Quiet hours (my time)' }),
    h('div', { class: 'rm-quiet-row' }, field('From', from), field('Until', to)),
    h('p', { class: 'chat-hint', text: 'Reminders still come, just without a sound.' }));
}

/* ---------------- Chat account → Phone reminders ---------------- */
export function remindersSection(app) {
  // (hidden until we know this database has reminders: nothing flashes on an older one)
  const box = h('section', { class: 'chat-section rm-section', hidden: true, 'aria-label': 'Phone reminders' });
  let gen = 0;
  async function paint() {
    const n = ++gen;
    try { await app.api.myPushDevices(); } catch (e) {
      if (e?.code === 'PGRST202') { box.hidden = true; return; }   // (an older database: no reminders yet)
    }
    const state = await phoneState(app.me.id);
    if (n !== gen) return;
    clear(box);
    box.hidden = false;
    box.dataset.state = state;
    box.append(h('h3', { class: 'chat-section-title', text: 'Phone reminders' }));
    if (state === 'ios-tab') box.append(h('p', { class: 'chat-note rm-ios', text: IOS_TEXT }));
    else if (state === 'unsupported') box.append(h('p', { class: 'chat-dim', text: UNSUPPORTED_TEXT }));
    else if (state === 'blocked') box.append(h('p', { class: 'chat-note rm-off', text: `🔕 ${OFF_TEXT} ${BLOCKED_TEXT}` }));
    else if (state === 'off') {
      pushKey().catch(() => {});                              // ready before the tap (iPhone wants the question asked right away)
      const on = h('button', { class: 'chat-btn primary wide rm-on', type: 'button', text: '🔔 Turn on reminders on this phone' });
      on.addEventListener('click', () => busy(on, async () => { if (await tapTurnOn(app)) paint(); }));
      box.append(h('p', { class: 'chat-dim rm-off', text: `🔕 ${OFF_TEXT} Turn them on to get a reminder before your groups’ events.` }), on);
    } else {
      const test = h('button', { class: 'chat-btn rm-test', type: 'button', text: 'Send me a test' });
      test.addEventListener('click', () => busy(test, async () => {
        try { await app.api.pushTest(); app.toast('Test sent — it should arrive in a few seconds'); } catch (e) { app.toast(friendlyError(e), 4000); }
      }));
      const off = h('button', { class: 'chat-btn rm-off-btn', type: 'button', text: 'Turn off on this phone' });
      off.addEventListener('click', () => busy(off, async () => { await turnOff(app); app.toast('Reminders are off on this phone'); paint(); }));
      box.append(h('p', { class: 'chat-note rm-on-note', text: `✓ ${ON_TEXT}` }),
        h('div', { class: 'chat-info-actions' }, test, off),
        quietControls(app));
    }
    if (state !== 'unsupported') {
      box.append(h('p', { class: 'chat-hint', text: 'Pick which events in each group’s 📅 Events.' }),
        h('p', { class: 'chat-hint', text: SERVER_TEXT }));
    }
  }
  paint();
  return box;
}

/* ---------------- the Events screen ---------------- */
/** True when this database has reminders (its events carry my_minutes). */
export const remindersReady = (rows) => Array.isArray(rows) && rows.some((r) => r && 'my_minutes' in r);

/** "🔕 Reminders are off on this phone — Turn on" (nothing when they are on). */
export function remindersBanner(app, onChange) {
  const box = h('div', { class: 'rm-banner', hidden: true, role: 'status' });
  phoneState(app.me.id).then((state) => {
    if (state === 'on') return;
    box.hidden = false;
    box.dataset.state = state;
    if (state === 'ios-tab') { box.append(h('p', { text: `🔕 ${OFF_TEXT}` }), h('p', { class: 'chat-dim', text: IOS_TEXT })); return; }
    if (state === 'unsupported') { box.append(h('p', { text: `🔕 ${UNSUPPORTED_TEXT}` })); return; }
    if (state === 'blocked') { box.append(h('p', { text: `🔕 ${OFF_TEXT}` }), h('p', { class: 'chat-dim', text: BLOCKED_TEXT })); return; }
    pushKey().catch(() => {});
    const on = h('button', { class: 'chat-btn primary small rm-on', type: 'button', text: '🔔 Turn on' });
    on.addEventListener('click', () => busy(on, async () => { if (await tapTurnOn(app)) { box.hidden = true; onChange?.(); } }));
    box.append(h('p', { text: `🔕 ${OFF_TEXT}` }), on);
  }).catch(() => {});
  return box;
}

/** "Remind me: 60 min · 30 min · 10 min · When it starts" on one event card. */
export function reminderChips(app, ev) {
  const picked = new Set((ev.my_minutes || []).map(Number));
  const row = h('div', { class: 'chat-choice-row', role: 'group', 'aria-label': `Remind me before ${ev.title}` });
  let saving = Promise.resolve();
  for (const m of REMIND_MINUTES) {
    const b = h('button', { class: 'chat-choice small rm-chip', type: 'button', 'aria-pressed': String(picked.has(m)), dataset: { min: String(m) }, text: remindLabel(m) });
    b.addEventListener('click', () => {
      const was = new Set(picked);
      if (picked.has(m)) picked.delete(m); else picked.add(m);
      b.setAttribute('aria-pressed', String(picked.has(m)));
      const want = [...picked].sort((a, c) => c - a);
      saving = saving.then(async () => {
        try {
          await app.api.setEventReminder(ev.id, want);
          ev.my_minutes = want.length ? want : null;
          const state = want.length ? await phoneState(app.me.id) : 'on';
          app.toast(!want.length ? 'Reminder off' : state === 'on' ? 'Reminder saved' : 'Saved — turn on reminders on this phone to get them');
        } catch (e) {
          picked.clear();
          for (const x of was) picked.add(x);
          for (const c of row.children) c.setAttribute('aria-pressed', String(picked.has(Number(c.dataset.min))));
          app.toast(friendlyError(e), 4000);
        }
      });
    });
    row.append(b);
  }
  return h('div', { class: 'rm-remind' }, h('span', { class: 'chat-hint', text: 'Remind me' }), row);
}

