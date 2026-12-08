// The card footer: Copy sits in one bottom corner, the flag in the other, the thumbs-up between them
// (or, when the three cannot share a row, on a row of its own ABOVE them) — all inside the card's own
// border, never on top of each other, flagged or not, visitor or editor, on a tiny phone with big
// system text as much as on a desktop — and tapping Copy never re-flows any of it.
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/*.test.mjs

import assert from 'node:assert/strict';
import { siteSuite, test } from './harness.mjs';
import { __seed } from './_helpers/blobs-stand-in.mjs';

const WIDTHS = [320, 340, 360, 390, 412, 480, 481, 600, 768, 1100, 1440];
const SCALES = [1, 1.15, 1.3, 1.5];
const FLAGGED = ['wolf-1', 'cat-1', 'banner-1', 'plain-1'];

/* Imitates the browser's text-size setting: only the TEXT grows while boxes, paddings and gaps stay put.
 * A real phone may do this in either of two ways, and the page has to cope with both:
 *   'all'      — computed font sizes grow, the footer's own too (so em units grow with them)
 *   'controls' — only the glyphs of Copy / thumbs-up / flag grow; the footer's computed size (the em that
 *                the CSS thresholds are measured in) stays the same
 * Runs in the page. */
function setTextScale({ scale, mode }) {
  for (const f of document.querySelectorAll('.card-footer')) {
    const els = [...f.querySelectorAll('.copy-btn, .card-act')];
    if (mode === 'all') els.push(f);
    for (const el of els) {
      if (el.dataset.fs0 === undefined) el.dataset.fs0 = getComputedStyle(el).fontSize;
      el.style.setProperty('font-size', `${parseFloat(el.dataset.fs0) * scale}px`, 'important');
    }
  }
  window.dispatchEvent(new Event('resize'));   // the page re-measures its footers on a resize
}
const MODES = ['all', 'controls'];
const settle = (page) => page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));

/* Runs in the page: the problems found on EVERY card in the grid (an empty list = all clear). */
function problems({ width, scale }) {
  const R = (e) => { const b = e.getBoundingClientRect(); return { l: b.left, r: b.right, t: b.top, b: b.bottom }; };
  const hit = (a, b) => a.l < b.r - 0.5 && b.l < a.r - 0.5 && a.t < b.b - 0.5 && b.t < a.b - 0.5;
  const sameRow = (a, b) => Math.abs((a.t + a.b) / 2 - (b.t + b.b) / 2) < 6;
  // Narrowest screens at which Copy and the flag are still expected to share the BOTTOM row, by text size.
  // (Below that even the two of them do not fit side by side, and a third row is the last-resort fallback.)
  const expectRow = (width >= (scale <= 1.15 ? 320 : scale <= 1.3 ? 340 : 360));
  const out = [];
  const kinds = { single: 0, stacked: 0, other: 0 };
  let flagged = 0;
  const cards = [...document.querySelectorAll('.grid .card')];
  for (const c of cards) {
    const f = c.querySelector('.card-footer');
    const copy = R(c.querySelector('.copy-btn')), like = R(c.querySelector('.like-btn')), flag = R(c.querySelector('.flag-corner'));
    const fr = R(f), cr = R(c), cs = getComputedStyle(c);
    const why = [];
    if (hit(copy, like)) why.push('Copy overlaps the thumbs-up');
    if (hit(copy, flag)) why.push('Copy overlaps the flag');
    if (hit(like, flag)) why.push('the thumbs-up overlaps the flag');
    const note = c.querySelector('.flag-note');
    if (note && getComputedStyle(note).display !== 'none') {
      const nr = R(note);
      for (const [k, v] of Object.entries({ copy, like, flag })) if (hit(nr, v)) why.push(`the flag note overlaps ${k}`);
    }
    for (const [k, v] of Object.entries({ copy, like, flag })) {
      if (v.l < fr.l - 0.6 || v.r > fr.r + 0.6 || v.t < fr.t - 0.6 || v.b > fr.b + 0.6) why.push(`${k} sticks out of the footer`);
    }
    if (fr.l < cr.l + parseFloat(cs.borderLeftWidth) - 0.6 || fr.r > cr.r - parseFloat(cs.borderRightWidth) + 0.6
        || fr.b > cr.b - parseFloat(cs.borderBottomWidth) + 0.6) why.push('the footer is outside the card border');
    if (Math.abs(copy.l - fr.l) > 1.2) why.push('Copy is not at the left edge');
    if (Math.abs(fr.r - flag.r) > 1.2) why.push('the flag is not at the right edge');
    // which arrangement is this?
    let kind = 'other';
    if (sameRow(copy, like) && sameRow(like, flag)) {
      kind = 'single';
      if (!(copy.r <= like.l + 0.5 && like.r <= flag.l + 0.5)) why.push('in one row the thumbs-up is not between Copy and the flag');
    } else if (sameRow(copy, flag) && like.b <= copy.t + 4) {
      kind = 'stacked';
    }
    kinds[kind]++;
    // the point of the exercise: Copy and the flag are BOTH on the bottom row, in the two bottom corners
    if (expectRow && !sameRow(copy, flag)) why.push('Copy and the flag are not on the same bottom row');
    if (expectRow && flag.b < like.b - 0.5) why.push('the thumbs-up sits below the flag');
    for (const el of f.querySelectorAll('*')) {
      const pos = getComputedStyle(el).position;
      if (pos === 'absolute' || pos === 'fixed') { why.push(`${el.className} is positioned ${pos}`); break; }
    }
    const label = c.querySelector('.flag-label').textContent.trim();
    const isFlagged = c.classList.contains('flagged');
    if (isFlagged) flagged++;
    if (label !== (isFlagged ? 'flagged' : 'flag')) why.push(`flag caption says "${label}"`);
    if (getComputedStyle(c.querySelector('.flag-label')).display === 'none') why.push('the flag caption is hidden');
    if (why.length) out.push({ id: c.dataset.id, why });
  }
  return { problems: out, cards: cards.length, flagged, kinds };
}

siteSuite('card footer', (env) => {
  const flagSome = () => { for (const id of FLAGGED) __seed('frostline', `flag/${id}`, 'broken in chat'); };

  for (const width of WIDTHS) {
    for (const editor of [false, true]) {
      test(`${width}px, ${editor ? 'editor' : 'visitor'}: Copy left, flag right, nothing overlaps (flagged and not, text up to 150%, both ways a phone can enlarge it)`, async () => {
        env.reset();
        flagSome();
        const { page, errors } = await env.app({ width, height: 900, unlocked: editor });
        for (const mode of MODES) {
          for (const scale of SCALES) {
            await page.evaluate(setTextScale, { scale, mode });
            await settle(page);
            const r = await page.evaluate(problems, { width, scale });
            assert.ok(r.cards >= 7, 'the whole test library is on screen');
            assert.equal(r.flagged, FLAGGED.length, 'the flagged cards are shown flagged');
            assert.deepEqual(r.problems, [], `at ${scale}x text (${mode}): ${JSON.stringify(r.problems.slice(0, 2))}`);
          }
        }
        assert.deepEqual(errors, []);
      });
    }
  }

  test('on a normal phone at normal text the three controls share ONE row (the footer stays short)', async () => {
    env.reset();
    flagSome();
    for (const width of [360, 390, 412, 600, 1100]) {
      const { page, ctx } = await env.app({ width, height: 900, unlocked: false });
      const r = await page.evaluate(problems, { width, scale: 1 });
      assert.equal(r.kinds.single, r.cards, `${width}px: ${JSON.stringify(r.kinds)}`);
      await ctx.close();
    }
  });

  test('when text is bigger and the three cannot share a row, the THUMBS-UP moves up — Copy and the flag stay at the bottom corners', async () => {
    env.reset();
    flagSome();
    // (the em-based CSS rule is deliberately a little conservative, so with 'all' it also stacks a bit earlier than
    //  strictly needed; with 'controls' only the measured switch can stack, and it stacks exactly when the controls do not fit)
    const PAIRS = {
      all: [[360, 1.15], [360, 1.3], [390, 1.3], [412, 1.3], [412, 1.5], [340, 1.3], [768, 1.5]],
      controls: [[360, 1.15], [360, 1.3], [340, 1.3], [390, 1.5], [768, 1.5]],
    };
    for (const mode of MODES) {
      for (const [width, scale] of PAIRS[mode]) {
        const { page, ctx } = await env.app({ width, height: 900, unlocked: false });
        await page.evaluate(setTextScale, { scale, mode });
        await settle(page);
        const r = await page.evaluate(problems, { width, scale });
        assert.equal(r.kinds.stacked, r.cards, `${width}px at ${scale}x (${mode}): ${JSON.stringify(r.kinds)}`);
        assert.deepEqual(r.problems, []);
        await ctx.close();
      }
    }
  });

  test('the page measures the real widths: a text-size change that leaves em alone still stacks the footer, and undoing it un-stacks', async () => {
    env.reset();
    const { page } = await env.app({ width: 360, height: 900, unlocked: false });
    const tight = () => page.$eval('#grid', (g) => g.classList.contains('footer-tight'));
    assert.equal(await tight(), false, 'normal text on a normal phone: one row');
    await page.evaluate(setTextScale, { scale: 1.3, mode: 'controls' });
    await settle(page);
    assert.equal(await tight(), true, 'bigger glyphs, same em: measured, so stacked');
    await page.evaluate(setTextScale, { scale: 1, mode: 'controls' });
    await settle(page);
    assert.equal(await tight(), false, 'back to normal: one row again');
  });

  test('flagging a card as the editor does not move Copy or change the footer height', async () => {
    env.reset();
    const { page, errors } = await env.app({ width: 360, height: 900, unlocked: true });
    const measure = () => page.evaluate(() => {
      const c = document.querySelector('.card[data-id="cat-1"]');
      const b = (s) => { const r = c.querySelector(s).getBoundingClientRect(); return { l: +r.left.toFixed(1), r: +r.right.toFixed(1), w: +r.width.toFixed(1) }; };
      return { copy: b('.copy-btn'), like: b('.like-btn'), flag: b('.flag-corner'), footerH: +c.querySelector('.card-footer').getBoundingClientRect().height.toFixed(1), label: c.querySelector('.flag-label').textContent.trim() };
    });
    const before = await measure();
    assert.equal(before.label, 'flag');
    await page.click('.card[data-id="cat-1"] .flag-corner');
    await page.waitForFunction(() => document.querySelector('.card[data-id="cat-1"]').classList.contains('flagged'));
    const after = await measure();
    assert.equal(after.label, 'flagged');
    assert.deepEqual(after.copy, before.copy, 'Copy stays put');
    assert.equal(after.flag.r, before.flag.r, 'the flag stays in the corner');
    assert.equal(after.flag.w, before.flag.w, 'the flag takes the same room with either caption');
    assert.equal(after.footerH, before.footerH);
    // and the note box that appears for the editor does not touch the footer controls
    const clash = await page.evaluate(() => {
      const c = document.querySelector('.card[data-id="cat-1"]');
      const n = c.querySelector('.flag-note').getBoundingClientRect();
      return ['.copy-btn', '.like-btn', '.flag-corner'].some((s) => { const r = c.querySelector(s).getBoundingClientRect(); return n.left < r.right && r.left < n.right && n.top < r.bottom && r.top < n.bottom; });
    });
    assert.equal(clash, false);
    assert.deepEqual(errors, []);
  });

  test('every control still does its job: Copy copies, the thumbs-up likes, the flag flags', async () => {
    env.reset();
    const { page } = await env.app({ width: 360, height: 900, unlocked: true });
    await page.click('.card[data-id="cat-1"] .like-btn');
    assert.equal(await page.getAttribute('.card[data-id="cat-1"] .like-btn', 'aria-pressed'), 'true');
    await page.click('.card[data-id="cat-1"] .flag-corner');
    await page.waitForFunction(() => document.querySelector('.card[data-id="cat-1"]').classList.contains('flagged'));
    await page.click('.card[data-id="cat-1"] .copy-btn');
    await page.waitForFunction(() => document.querySelector('.card[data-id="cat-1"] .copy-btn').classList.contains('copied'));
    assert.equal(await page.locator('#lightbox.open').count(), 0, 'none of the three opened the picture view');
  });

  test('Copy puts the art itself on the clipboard (spaces as non-breaking spaces, as the game needs)', async () => {
    env.reset();
    const { page } = await env.app({ width: 360, height: 900, unlocked: false, clipboard: true });
    await page.click('.card[data-id="cat-1"] .copy-btn');
    await page.waitForFunction(() => document.querySelector('.card[data-id="cat-1"] .copy-btn').classList.contains('copied'));
    const clip = await page.evaluate(() => navigator.clipboard.readText());
    const art = await page.evaluate(() => spacesToNbsp(state.library.find((p) => p.id === 'cat-1').art));
    assert.equal(clip, art);
    assert.ok(clip.includes('\u00A0') && !clip.includes(' '), 'no plain spaces left');
    assert.ok(clip.includes('( -.- )'.replace(/ /g, '\u00A0')), 'it is that piece');
  });

  test('keyboard order: Copy, thumbs-up, flag — the picture\'s order in the normal one-row footer', async () => {
    env.reset();
    const { page } = await env.app({ width: 1100, height: 900, unlocked: false });
    const orders = () => page.evaluate(() => {
      const ctl = [...document.querySelector('.card .card-footer').querySelectorAll('button, [role="button"]')];
      const name = (e) => (e.classList.contains('copy-btn') ? 'copy' : e.classList.contains('like-btn') ? 'like' : 'flag');
      const visual = [...ctl].sort((a, b) => { const x = a.getBoundingClientRect(), y = b.getBoundingClientRect(); return (Math.abs(x.top - y.top) > 6 ? x.top - y.top : x.left - y.left); });
      return { dom: ctl.map(name), visual: visual.map(name) };
    });
    const one = await orders();
    assert.deepEqual(one.dom, ['copy', 'like', 'flag']);
    assert.deepEqual(one.visual, one.dom, 'one row: tab order == what the eye sees');
    // Known and accepted: when the thumbs-up moves ABOVE the other two (narrow phone / big text) it is first to the
    // eye but still second for the Tab key — the order the footer has in the common case.
    await page.setViewportSize({ width: 360, height: 900 });
    await page.evaluate(setTextScale, { scale: 1.3, mode: 'controls' });
    await settle(page);
    const two = await orders();
    assert.deepEqual(two.dom, ['copy', 'like', 'flag']);
    assert.deepEqual(two.visual, ['like', 'copy', 'flag']);
  });
});

siteSuite('card footer: tapping Copy', (env) => {
  const snapshot = (page, id) => page.evaluate((cardId) => {
    const c = document.querySelector(`.card[data-id="${cardId}"]`);
    // positions are measured from the card's own corner, so scrolling the page (a click scrolls) never counts as movement
    const o = c.getBoundingClientRect();
    const r = (s) => { const b = c.querySelector(s).getBoundingClientRect(); return { l: +(b.left - o.left).toFixed(1), r: +(b.right - o.left).toFixed(1), t: +(b.top - o.top).toFixed(1), b: +(b.bottom - o.top).toFixed(1) }; };
    const btn = c.querySelector('.copy-btn');
    return { copy: r('.copy-btn'), like: r('.like-btn'), flag: r('.flag-corner'), footerH: +c.querySelector('.card-footer').getBoundingClientRect().height.toFixed(1), cardH: +c.getBoundingClientRect().height.toFixed(1), label: btn.textContent, aria: btn.getAttribute('aria-label') };
  }, id);
  const size = (box) => ({ w: +(box.r - box.l).toFixed(1), h: +(box.b - box.t).toFixed(1) });

  for (const width of [350, 360, 390, 412, 481, 520, 560, 600, 768, 850, 1100]) {
    test(`${width}px: nothing in the footer moves or resizes while it says "copied", and the button comes back as plain "Copy"`, async () => {
      env.reset();
      const { page } = await env.app({ width, height: 900, unlocked: false });
      const before = await snapshot(page, 'cat-1');
      assert.equal(before.label, 'Copy');
      assert.equal(before.aria, null);
      await page.click('.card[data-id="cat-1"] .copy-btn');
      await page.waitForFunction(() => document.querySelector('.card[data-id="cat-1"] .copy-btn').classList.contains('copied'));
      const during = await snapshot(page, 'cat-1');
      assert.equal(during.aria, 'Copied', 'the check mark has a name for screen readers');
      assert.equal(during.cardH, before.cardH, 'the card does not grow');
      assert.equal(during.footerH, before.footerH, 'the footer does not wrap');
      assert.deepEqual(during.like, before.like, 'the thumbs-up does not move');
      assert.deepEqual(during.flag, before.flag, 'the flag does not move');
      // the button itself: the same width AND the same height (±0.5px), at the same place
      assert.ok(Math.abs(size(during.copy).w - size(before.copy).w) <= 0.5, `width ${size(before.copy).w} -> ${size(during.copy).w}`);
      assert.ok(Math.abs(size(during.copy).h - size(before.copy).h) <= 0.5, `height ${size(before.copy).h} -> ${size(during.copy).h}`);
      assert.equal(during.copy.l, before.copy.l);
      await page.waitForFunction(() => !document.querySelector('.card[data-id="cat-1"] .copy-btn').classList.contains('copied'), null, { timeout: 4000 });
      const after = await snapshot(page, 'cat-1');
      assert.equal(after.label, 'Copy', 'the original label, not a different one');
      assert.equal(after.aria, null, 'the temporary name is gone');
      assert.deepEqual(after, before, 'exactly as before');
    });
  }

  test('tapping Copy twice quickly still ends up as plain "Copy" at its original size', async () => {
    env.reset();
    const { page } = await env.app({ width: 360, height: 900, unlocked: false });
    const before = await snapshot(page, 'cat-1');
    await page.click('.card[data-id="cat-1"] .copy-btn');
    await page.waitForTimeout(500);
    await page.click('.card[data-id="cat-1"] .copy-btn');
    await page.waitForFunction(() => !document.querySelector('.card[data-id="cat-1"] .copy-btn').classList.contains('copied'), null, { timeout: 4000 });
    assert.deepEqual(await snapshot(page, 'cat-1'), before);
  });

  test('the big Copy button in the picture view keeps its words ("✓ Copied!" and back)', async () => {
    env.reset();
    const { page } = await env.app({ width: 360, height: 900, unlocked: false });
    await page.click('.card[data-id="cat-1"] .card-title');
    await page.waitForSelector('#lightbox.open');
    const label = await page.textContent('#lb-copy');
    await page.click('#lb-copy');
    await page.waitForFunction(() => /Copied/.test(document.getElementById('lb-copy').textContent));
    await page.waitForFunction((l) => document.getElementById('lb-copy').textContent === l, label, { timeout: 4000 });
  });

  test('phones keep the compact Copy pill; desktop keeps its normal one (not shrunk by the footer change)', async () => {
    env.reset();
    const phone = await env.app({ width: 360, height: 900, unlocked: false });
    const p = await phone.page.$eval('.card[data-id="cat-1"] .copy-btn', (b) => { const s = getComputedStyle(b); return { l: s.paddingLeft, t: s.paddingTop }; });
    assert.deepEqual(p, { l: '6px', t: '3px' });
    const desk = await env.app({ width: 1100, height: 900, unlocked: false });
    const d = await desk.page.$eval('.card[data-id="cat-1"] .copy-btn', (b) => { const s = getComputedStyle(b); return { l: s.paddingLeft, t: s.paddingTop }; });
    assert.deepEqual(d, { l: '12px', t: '4px' });
  });
});
