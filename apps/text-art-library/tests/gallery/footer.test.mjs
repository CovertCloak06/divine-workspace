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
  window.dispatchEvent(new Event('resize'));
}
const MODES = ['all', 'controls'];
const settle = (page) => page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));

/* Runs in the page: the problems found on EVERY card in the grid (an empty list = all clear).
 * The arrangement (wos122): the Copy PILL on top, centred; below it the thumbs-up in the bottom-LEFT
 * corner and the flag in the bottom-RIGHT corner. */
function problems({ width = 1100, scale = 1 } = {}) {
  // On the very narrowest phones (<=340px) at the very largest text (150%) the two captioned
  // controls cannot sit side by side; the flag then drops just below the thumbs-up (still in the
  // right corner, still overlapping nothing). Everywhere else they share the bottom row.
  const mustShareRow = !(width <= 340 && scale >= 1.5);
  const R = (e) => { const b = e.getBoundingClientRect(); return { l: b.left, r: b.right, t: b.top, b: b.bottom }; };
  const hit = (a, b) => a.l < b.r - 0.5 && b.l < a.r - 0.5 && a.t < b.b - 0.5 && b.t < a.b - 0.5;
  const sameRow = (a, b) => Math.abs((a.t + a.b) / 2 - (b.t + b.b) / 2) < 6;
  const out = [];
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
    // the arrangement itself
    if (copy.b > Math.min(like.t, flag.t) + 0.5) why.push('Copy is not ABOVE the thumbs-up and the flag');
    if (Math.abs((copy.l + copy.r) / 2 - (fr.l + fr.r) / 2) > 1.5) why.push('Copy is not centred');
    if (mustShareRow && !sameRow(like, flag)) why.push('the thumbs-up and the flag are not on the same (bottom) row');
    if (Math.abs(like.l - fr.l) > 1.2) why.push('the thumbs-up is not in the bottom-left corner');
    if (Math.abs(fr.r - flag.r) > 1.2) why.push('the flag is not in the bottom-right corner');
    if (Math.abs(fr.b - Math.max(like.b, flag.b)) > 1.2) why.push('the thumbs-up / flag row is not at the bottom');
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
  return { problems: out, cards: cards.length, flagged };
}

siteSuite('card footer', (env) => {
  const flagSome = () => { for (const id of FLAGGED) __seed('frostline', `flag/${id}`, 'broken in chat'); };

  for (const width of WIDTHS) {
    for (const editor of [false, true]) {
      test(`${width}px, ${editor ? 'editor' : 'visitor'}: Copy pill on top, thumbs-up and flag in the bottom corners, nothing overlaps (flagged and not, text up to 150%)`, async () => {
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

  test('keyboard order follows the picture — Copy, then thumbs-up, then flag — on a phone and on a desktop', async () => {
    env.reset();
    for (const width of [360, 1100]) {
      const { page, ctx } = await env.app({ width, height: 900, unlocked: false });
      const o = await page.evaluate(() => {
        const ctl = [...document.querySelector('.card .card-footer').querySelectorAll('button, [role="button"]')];
        const name = (e) => (e.classList.contains('copy-btn') ? 'copy' : e.classList.contains('like-btn') ? 'like' : 'flag');
        const visual = [...ctl].sort((a, b) => { const x = a.getBoundingClientRect(), y = b.getBoundingClientRect(); return (Math.abs(x.top - y.top) > 6 ? x.top - y.top : x.left - y.left); });
        return { dom: ctl.map(name), visual: visual.map(name) };
      });
      assert.deepEqual(o.dom, ['copy', 'like', 'flag']);
      assert.deepEqual(o.visual, o.dom, `${width}px: tab order == what the eye sees`);
      await ctx.close();
    }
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

  test('the Copy pill has its set size on phones and on a desktop (it has a row to itself now)', async () => {
    env.reset();
    const phone = await env.app({ width: 360, height: 900, unlocked: false });
    const p = await phone.page.$eval('.card[data-id="cat-1"] .copy-btn', (b) => { const s = getComputedStyle(b); return { l: s.paddingLeft, t: s.paddingTop }; });
    assert.deepEqual(p, { l: '14px', t: '3px' });
    const desk = await env.app({ width: 1100, height: 900, unlocked: false });
    const d = await desk.page.$eval('.card[data-id="cat-1"] .copy-btn', (b) => { const s = getComputedStyle(b); return { l: s.paddingLeft, t: s.paddingTop }; });
    assert.deepEqual(d, { l: '16px', t: '4px' });
  });
});
