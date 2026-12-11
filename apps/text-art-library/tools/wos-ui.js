// Frostline — small page helpers shared by the Game time tool and the chat Events
// screens (no chat code, no Supabase). Everything shown is set with textContent.

/** el('div', { class, text, onclick, …attrs }, ...children) */
export function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') n.className = v;
    else if (k === 'text') n.textContent = v;
    else if (k.startsWith('on') && typeof v === 'function') n.addEventListener(k.slice(2), v);
    else if (k === 'value') n.value = v;
    else if (k === 'disabled' || k === 'hidden' || k === 'checked') n[k] = !!v;
    else n.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of kids.flat(Infinity)) if (c !== null && c !== undefined && c !== false) n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return n;
}

/** A name from a member or a leader, always in <bdi> (it can be written right-to-left). */
export const bdi = (text) => el('bdi', { text });

/** Copy plain text; true when it worked. */
export async function copyPlain(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch { /* try the old way */ }
  const ta = el('textarea', { style: 'position:fixed;opacity:0;top:0;left:0', 'aria-hidden': 'true' });
  ta.value = text;
  document.body.append(ta);
  ta.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch { /* nothing more to try */ }
  ta.remove();
  return ok;
}

/** Hand a text file to the phone: a download called `name`. */
export function downloadText(name, text, type = 'text/calendar;charset=utf-8') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = el('a', { href: url, download: name, style: 'display:none' });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

/** "Alarm before: 60 · 30 · 10 min" — toggle chips (options: the minutes offered; 0 reads
 *  "When it starts"). `chosen` (a Set of minutes, 10 ticked to begin with, or the person's own
 *  reminder picks) changes as the person taps. */
export function alarmChips(chosen = new Set([10]), { chip = 'wt-chip', row: rowClass = 'wt-chips', label = 'wt-label', options = [60, 30, 10] } = {}) {
  const row = el('div', { class: rowClass, role: 'group', 'aria-label': 'Alarm before, in minutes' });
  for (const m of options) {
    const b = el('button', { class: chip, type: 'button', 'aria-pressed': String(chosen.has(m)), text: m === 0 ? 'When it starts' : `${m} min` });
    b.addEventListener('click', () => {
      if (chosen.has(m)) chosen.delete(m); else chosen.add(m);
      b.setAttribute('aria-pressed', String(chosen.has(m)));
    });
    row.append(b);
  }
  return el('div', { class: 'wt-alarms' }, el('div', { class: label, text: 'Alarm before' }), row);
}

export const CALENDAR_NOTE = 'Calendar copies don’t change when leaders change the time. After a clock change, some calendars move repeating times by an hour — check them.';
