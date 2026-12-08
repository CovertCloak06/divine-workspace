// The card footer: Copy sits in one bottom corner, the flag in the other, the thumbs-up between them —
// all inside the card's own border, never on top of each other, flagged or not, visitor or editor,
// on a tiny phone with big system text as much as on a desktop.
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/*.test.mjs

import assert from 'node:assert/strict';
import { siteSuite, test, SEED } from './harness.mjs';
import { __seed } from './_helpers/blobs-stand-in.mjs';

const WIDTHS = [320, 340, 360, 390, 412, 480, 600, 768, 1100, 1440];
const FLAGGED = ['wolf-1', 'cat-1', 'banner-1', 'plain-1'];

/* Runs in the page. `scale` zooms the footer to imitate larger system text. Returns the problems found
 * on EVERY card in the grid (an empty list = all clear). */
function problems({ scale }) {
  const R = (e) => { const b = e.getBoundingClientRect(); return { l: b.left, r: b.right, t: b.top, b: b.bottom }; };
  const hit = (a, b) => a.l < b.r - 0.5 && b.l < a.r - 0.5 && a.t < b.b - 0.5 && b.t < a.b - 0.5;
  const out = [];
  let flagged = 0, wrapped = 0;
  const cards = [...document.querySelectorAll('.grid .card')];
  for (const c of cards) {
    const f = c.querySelector('.card-footer');
    f.style.zoom = scale === 1 ? '' : String(scale);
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
    if (Math.abs(copy.l - fr.l) > 1.2) why.push('Copy is not in the left corner');
    if (Math.abs(fr.r - flag.r) > 1.2) why.push('the flag is not in the right corner');
    if (flag.t > copy.b + 1) wrapped++;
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
  for (const f of document.querySelectorAll('.card-footer')) f.style.zoom = '';
  return { problems: out, cards: cards.length, flagged, wrapped };
}

siteSuite('card footer', (env) => {
  const flagSome = () => { for (const id of FLAGGED) __seed('frostline', `flag/${id}`, 'broken in chat'); };

  for (const width of WIDTHS) {
    for (const editor of [false, true]) {
      test(`${width}px, ${editor ? 'editor' : 'visitor'}: Copy left, flag right, nothing overlaps (flagged and not, text up to 150%)`, async () => {
        env.reset();
        flagSome();
        const { page, errors } = await env.app({ width, height: 900, unlocked: editor });
        for (const scale of [1, 1.15, 1.3, 1.5]) {
          const r = await page.evaluate(problems, { scale });
          assert.ok(r.cards >= 7, 'the whole test library is on screen');
          assert.equal(r.flagged, FLAGGED.length, 'the flagged cards are shown flagged');
          assert.deepEqual(r.problems, [], `at ${scale}x text: ${JSON.stringify(r.problems.slice(0, 2))}`);
        }
        assert.deepEqual(errors, []);
      });
    }
  }

  test('on a normal phone the three controls share ONE row (it only drops to two rows on the very narrowest screens)', async () => {
    env.reset();
    flagSome();
    for (const width of [360, 390, 412, 600, 1100]) {
      const { page, ctx } = await env.app({ width, height: 900, unlocked: false });
      const r = await page.evaluate(problems, { scale: 1 });
      assert.equal(r.wrapped, 0, `${width}px: ${r.wrapped} footers wrapped`);
      await ctx.close();
    }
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
    await page.waitForFunction(() => document.querySelector('.card[data-id="cat-1"] .copy-btn').classList.contains('copied') || /cop/i.test(document.querySelector('.card[data-id="cat-1"] .copy-btn').textContent));
    assert.equal(await page.locator('#lightbox.open').count(), 0, 'none of the three opened the picture view');
  });

  test('keyboard order follows the picture: Copy, then thumbs-up, then flag', async () => {
    env.reset();
    const { page } = await env.app({ width: 1100, height: 900, unlocked: false });
    const order = await page.evaluate(() => [...document.querySelector('.card .card-footer').querySelectorAll('button, [role="button"]')]
      .map((e) => (e.classList.contains('copy-btn') ? 'copy' : e.classList.contains('like-btn') ? 'like' : 'flag')));
    assert.deepEqual(order, ['copy', 'like', 'flag']);
  });

  test('the library the test uses is what we think it is', () => {
    assert.ok(SEED.length >= 8);
  });
});
