// Engine behaviour added in review: per-variation call budgets, the prompt-size backstop,
// repairs that make progress, results with nothing in them, and palettes that are only
// preferred.

import test from 'node:test';
import assert from 'node:assert/strict';
import { runJob, promptBudget, promptChars } from '../../netlify/functions/_ai/engine.js';
import { readConfig } from '../../netlify/functions/_ai/config.js';
import { CODES } from '../../netlify/functions/_ai/errors.js';
import { normalizeRequest } from '../../ai/schema.js';

const cfg = (extra = {}) => readConfig({ AI_API_KEY: 'k'.repeat(16), AI_MODEL: 'm', AI_CONCURRENCY: '1', ...extra });
const request = (kind, input, c = cfg()) => normalizeRequest(kind, input, c.limits).value;
const reply = (art, extra = {}) => ({
  text: JSON.stringify({ assistant_message: 'ok', title: 'T', art, ...extra }),
  finishReason: 'stop', model: 'm', usage: { promptTokens: 5, completionTokens: 7 }, attempts: 1,
});
const garbage = () => ({ text: 'sorry, here is no json at all', finishReason: 'stop', model: 'm', usage: { promptTokens: 1, completionTokens: 1 }, attempts: 1 });
const rule = (n) => '='.repeat(n);
const WIDE = (n) => `${rule(n)}\nxx`;
const widthOf = (art) => Math.max(...art.split('\n').map((l) => [...l].length));
const BLANK = '\u{2800}';

/* The art the model was shown in a repair prompt. */
function shownArt(messages) {
  const user = messages.at(-1).content;
  const m = String(typeof user === 'string' ? user : user.map((p) => p.text || '').join('')).match(/<<<CURRENT ARTWORK #[0-9a-f]+>>>\n([\s\S]*?)\n<<<END CURRENT ARTWORK #/);
  return m ? m[1] : null;
}

/* ------------------------------------------------------------ call budgets */

test('each variation has its own allowance of calls, so one in trouble cannot starve the next', async () => {
  const c = cfg({ AI_MAX_FORMAT_RETRIES: '2', AI_MAX_CORRECTIONS: '2' });     // 3 x 3 = 9 calls per variation
  // variation 0 uses all nine: two unusable replies before every usable one
  const script = [
    garbage, garbage, () => reply(WIDE(40)),
    garbage, garbage, () => reply(WIDE(40)),
    garbage, garbage, () => reply(WIDE(40)),
    // variation 1 then needs a draft and a repair
    () => reply(WIDE(40)), () => reply(WIDE(28)),
  ];
  let n = 0;
  const provider = { chat: async () => script[n++]() };
  const out = await runJob({ request: request('generate', { prompt: 'x', variations: 2 }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.equal(n, 11, 'every scripted call was made');
  assert.equal(out.usage.calls, 11);
  const second = out.results.find((r) => r.index === 1);
  assert.equal(second.ok, true);
  assert.ok(widthOf(second.art) <= 30, 'the second variation still got its repair (the old shared pool would have run dry)');
});

test('no variation can exceed its own allowance, whatever the model does', async () => {
  const c = cfg({ AI_MAX_FORMAT_RETRIES: '1', AI_MAX_CORRECTIONS: '1' });     // 2 x 2 = 4 per variation
  let n = 0;
  const provider = { chat: async () => { n++; return garbage(); } };
  const out = await runJob({ request: request('generate', { prompt: 'x', variations: 3 }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.equal(out.ok, false);
  assert.ok(n <= 3 * 4, `${n} calls`);
  assert.equal(out.results.length, 3);
});

/* ----------------------------------------------------------- prompt backstop */

test('a prompt beyond the total budget is refused before any model call', async () => {
  const c = cfg();
  assert.equal(promptBudget(c), 30_000 + 3 * c.limits.maxChars);
  let calls = 0;
  const provider = { chat: async () => { calls++; return reply('ab'); } };
  const req = { ...request('generate', { prompt: 'x' }, c), text: 'x'.repeat(promptBudget(c) + 1) };
  const out = await runJob({ request: req, provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.equal(calls, 0, 'nothing was sent to the provider');
  assert.equal(out.ok, false);
  assert.equal(out.error.code, CODES.BAD_REQUEST);
  assert.match(out.error.message, /too large for one model call/);
  assert.equal(out.usage.calls, 0);
});

test('an ordinary request with everything at its limit fits comfortably', async () => {
  const c = cfg();
  const input = {
    prompt: 'p'.repeat(c.limits.maxPromptChars),
    palette: Array.from({ length: 400 }, (_, i) => String.fromCodePoint(0x4e00 + i)),
    references: Array.from({ length: 5 }, (_, i) => ({ id: `r${i}`, title: 't', art: ('abc\n'.repeat(700)) })),
    styleNotes: 's'.repeat(900),
    history: Array.from({ length: 8 }, (_, i) => ({ role: i % 2 ? 'assistant' : 'user', content: 'h'.repeat(600) })),
  };
  let seen = 0;
  const provider = { chat: async (messages) => { seen = Math.max(seen, promptChars(messages)); return reply('ab\ncd'); } };
  const out = await runJob({ request: request('generate', input, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.equal(out.ok, true);
  assert.ok(seen > 12_000 && seen < promptBudget(c) / 3, `${seen} characters against a budget of ${promptBudget(c)}`);
});

test('promptChars counts text, including text parts next to a picture, but not the picture', () => {
  assert.equal(promptChars([{ role: 'system', content: 'abc' }, { role: 'user', content: [{ type: 'text', text: 'de' }, { type: 'image_url', image_url: { url: 'data:image/png;base64,' + 'A'.repeat(5000) } }] }]), 5);
  assert.equal(promptChars(null), 0);
});

/* ----------------------------------------------------------- repairs that help */

test('a repair that is still too wide but clearly narrower is progress, and the next round continues from it', async () => {
  const c = cfg({ AI_MAX_CORRECTIONS: '2' });
  let n = 0;
  const provider = {
    chat: async (messages) => {
      n++;
      if (n === 1) return reply(WIDE(44));
      const shown = shownArt(messages).split('\n')[0].length;       // the model trims six columns off what it is shown
      return reply(WIDE(shown - 6));
    },
  };
  const out = await runJob({ request: request('generate', { prompt: 'x' }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  const r = out.results[0];
  assert.equal(r.ok, true);
  assert.equal(widthOf(r.art), 32, '44 -> 38 (still too wide, accepted) -> 32 (comfortable)');
  assert.equal(r.corrections, 2);
  assert.equal(r.autoFixes.filter((f) => /smaller repair/.test(f)).length, 2);
  assert.equal(r.report.wos.level, 'warn');
});

test('a repair that is no narrower and no cleaner is still discarded', async () => {
  const c = cfg({ AI_MAX_CORRECTIONS: '2' });
  let n = 0;
  const provider = { chat: async () => { n++; return reply(WIDE(44)); } };
  const out = await runJob({ request: request('generate', { prompt: 'x' }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.equal(widthOf(out.results[0].art), 44);
  assert.ok(out.results[0].warnings.some((w) => /did not improve/.test(w)));
  assert.equal(n, 3, 'a draft and two rejected repairs');
});

test('narrowing alone does not justify a repair that was about something else', async () => {
  // the problem is height: a narrower but equally tall answer fixes nothing
  const c = cfg({ AI_MAX_CORRECTIONS: '1' });
  // 'o' counts one column ('#' counts one and a half), so neither drawing has any width problem
  const tall = Array.from({ length: 70 }, (_, i) => `${'o'.repeat(20)}${i}`).join('\n');
  const narrowTall = Array.from({ length: 70 }, (_, i) => `${'o'.repeat(10)}${i}`).join('\n');
  let n = 0;
  const provider = { chat: async () => reply(n++ === 0 ? tall : narrowTall) };
  const out = await runJob({ request: request('generate', { prompt: 'x' }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.equal(out.results[0].art, tall);
});

/* ----------------------------------------------------------- nothing to show */

test('artwork with nothing visible in it is an error for that variation, not a success', async () => {
  const c = cfg();
  const provider = { chat: async () => reply(BLANK.repeat(8)) };
  const out = await runJob({ request: request('generate', { prompt: 'x' }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.equal(out.ok, false);
  assert.equal(out.results[0].ok, false);
  assert.equal(out.results[0].error.code, CODES.BAD_RESPONSE);
  assert.match(out.results[0].error.message, /nothing visible/);
});

test('operations that would delete every row do not wipe the artwork', async () => {
  const c = cfg();
  const provider = { chat: async () => ({ ...reply('ab'), text: JSON.stringify({ title: 'T', operations: [{ op: 'delete_row', index: 0 }] }) }) };
  const out = await runJob({ request: request('refine', { instruction: 'remove it', currentArt: 'ab' }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.equal(out.ok, false);
  assert.match(out.results[0].error.message, /removed all of the artwork/);
});

test('a variation that stays valid is unaffected by the new check', async () => {
  const c = cfg();
  const provider = { chat: async () => reply('ab\ncd') };
  const out = await runJob({ request: request('generate', { prompt: 'x' }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.equal(out.ok, true);
  assert.equal(out.results[0].art, 'ab\ncd');
});

/* ------------------------------------------------- a palette that is preferred */

test('a preferred palette is reported but not enforced; a strict one is', async () => {
  const c = cfg();
  const provider = { chat: async () => reply('@#\n#@') };
  const soft = await runJob({ request: request('generate', { prompt: 'x', palette: ['#', '.'] }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.equal(soft.results[0].art, '@#\n#@', 'the model\'s own character choices stand');
  assert.ok(soft.results[0].report.issues.some((i) => i.code === 'PALETTE_VIOLATION'), 'and the report says so');
  assert.ok(!soft.results[0].autoFixes.some((f) => /palette/.test(f)));

  const strict = await runJob({ request: request('generate', { prompt: 'x', palette: ['#', '.'], paletteStrict: true }, c), provider, cfg: c, deadlineAt: Date.now() + 60_000 });
  assert.ok(!strict.results[0].art.includes('@'), 'strict palettes are enforced');
  assert.ok(strict.results[0].autoFixes.some((f) => /palette/.test(f)));
  assert.equal(strict.results[0].report.ok, true);
});
