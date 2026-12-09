// Tabs, in a real browser against the REAL server functions (in-memory store):
// start fresh with only "All", make tabs, put art in them, and see it there — and keep seeing it
// after a reload, after a slow server read, and offline.
//   node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/*.test.mjs

import assert from 'node:assert/strict';
import { siteSuite, test, PUBLISHED, LEGACY_TABS, SEED } from './harness.mjs';
import { __dump, __serveStale, __seed } from './_helpers/blobs-stand-in.mjs';

const ids = (page) => page.$$eval('.grid .card', (cs) => cs.map((c) => c.dataset.id).sort());
const tabNames = (page) => page.$$eval('#theme-tabs .theme-tab[data-tag]', (ts) => ts.map((t) => t.dataset.tag));
const serverTabs = () => { const raw = __dump('frostline')['config/theme-tags']; return raw === undefined ? undefined : JSON.parse(raw); };
const serverPiece = (id) => JSON.parse(__dump('frostline')[`piece/${id}`]);
const tabsOf = (p) => (p && Array.isArray(p.tabs) ? p.tabs : []);
const waitFor = async (fn, what, ms = 8000) => {
  const end = Date.now() + ms;
  for (;;) {
    try { if (await fn()) return; } catch { /* not yet */ }
    if (Date.now() > end) assert.fail(`timed out waiting for: ${what}`);
    await new Promise((r) => setTimeout(r, 40));
  }
};
const openManager = async (page) => {
  await page.click('#theme-tabs .manage-tab');
  await page.waitForSelector('#tags-modal.open');
};
/* Make tabs in the manager: type each name in the "new tab" box and save. */
const makeTabs = async (page, names, { clickAdd = true } = {}) => {
  await openManager(page);
  for (const [i, n] of names.entries()) {
    await page.fill('#tagm-new', n);
    // the LAST name may be left typed-but-not-added on purpose: Save must still count it
    if (clickAdd || i < names.length - 1) await page.click('#tagm-add-btn');
  }
  await page.click('#tags-save');
  await page.waitForSelector('#tags-modal', { state: 'hidden' });
};
const openPicker = async (page, id) => {
  await page.click(`.card[data-id="${id}"] .chip-add`);
  await page.waitForSelector('#cat-modal.open');
};
const toggleInPicker = (page, tab) => page.click(`#cat-chips .cat-chip[data-tab="${tab}"]`);
const closePicker = async (page) => { await page.click('#cat-done'); await page.waitForSelector('#cat-modal', { state: 'hidden' }); };
const selectTab = async (page, tab) => {
  // Tapping the tab you are already on switches it off (back to All), and the app remembers the
  // tab across reloads — so only tap when it is not already the selected one.
  const on = await page.$eval(`#theme-tabs .theme-tab[data-tag="${tab}"]`, (t) => t.classList.contains('active'));
  if (!on) await page.click(`#theme-tabs .theme-tab[data-tag="${tab}"]`);
  await page.waitForFunction((t) => document.querySelector(`#theme-tabs .theme-tab[data-tag="${t}"]`)?.classList.contains('active'), tab);
};

siteSuite('tabs: starting fresh', (env) => {
  test('the old tabs are gone — only "All" is left — and every piece of art is still there', async () => {
    env.reset({ tabs: LEGACY_TABS });
    const { page, errors } = await env.app({ unlocked: false });
    assert.deepEqual(await tabNames(page), ['all']);
    assert.deepEqual(await ids(page), PUBLISHED.map((p) => p.id).sort(), 'All shows all the art, untouched');
    assert.deepEqual(errors, []);
  });

  test('a brand-new gallery (no tab record at all) also starts with just "All"', async () => {
    env.reset();
    const { page } = await env.app({ unlocked: false });
    assert.deepEqual(await tabNames(page), ['all']);
  });

  test('the art keeps the labels it already had (nothing was rewritten)', async () => {
    env.reset({ tabs: LEGACY_TABS });
    const before = JSON.stringify(Object.entries(__dump('frostline')).filter(([k]) => k.startsWith('piece/')));
    const { page } = await env.app();
    await page.waitForTimeout(300);
    const after = JSON.stringify(Object.entries(__dump('frostline')).filter(([k]) => k.startsWith('piece/')));
    assert.equal(after, before);
  });

  test('the editor sees "✎ edit" even with no tabs, and the manager says there are none', async () => {
    env.reset({ tabs: LEGACY_TABS });
    const { page } = await env.app();
    await openManager(page);
    assert.equal(await page.locator('#tagm-list .tagm-row').count(), 0);
    assert.equal(await page.isVisible('#tagm-empty'), true);
  });

  test('visitors do not get the editing tools', async () => {
    env.reset({ tabs: { v: 2, tags: ['sign cat'] } });
    const { page } = await env.app({ unlocked: false });
    assert.equal(await page.locator('.chip-add').count(), 0);
    assert.equal(await page.isVisible('#theme-tabs .manage-tab'), false);
  });
});

siteSuite('tabs: making tabs', (env) => {
  test('a name typed in the box but never added with "+ Add" is still saved when Save is tapped', async () => {
    env.reset({ tabs: LEGACY_TABS });
    const { page, errors } = await env.app();
    await makeTabs(page, ['Sign Cat'], { clickAdd: false });
    await page.waitForSelector('#theme-tabs .theme-tab[data-tag="sign cat"]');
    await waitFor(() => JSON.stringify(serverTabs()) === JSON.stringify({ v: 2, tags: ['sign cat'] }), 'the tab to reach the server');
    assert.deepEqual(errors, []);
  });

  test('several tabs keep the order they were made in; the list survives a reload', async () => {
    env.reset();
    const { page } = await env.app();
    await makeTabs(page, ['sign cat', 'love', 'animals']);
    await waitFor(() => serverTabs()?.tags.length === 3, 'save');
    assert.deepEqual(await tabNames(page), ['all', 'sign cat', 'love', 'animals']);
    await page.reload();
    await page.waitForSelector('.grid .card');
    assert.deepEqual(await tabNames(page), ['all', 'sign cat', 'love', 'animals']);
  });

  test('a bad name is explained, not silently dropped', async () => {
    env.reset();
    const { page } = await env.app();
    await openManager(page);
    await page.fill('#tagm-new', 'no,commas');
    await page.click('#tagm-add-btn');
    assert.match(await page.textContent('#tags-error'), /Lowercase letters/);
    await page.fill('#tagm-new', 'all');
    await page.click('#tagm-add-btn');
    assert.match(await page.textContent('#tags-error'), /built in/);
    assert.equal(serverTabs(), undefined, 'nothing was saved');
  });

  test('all the tabs can be removed again — "Keep at least one" is gone', async () => {
    env.reset({ tabs: { v: 2, tags: ['sign cat', 'love'] } });
    const { page, errors } = await env.app();
    assert.deepEqual(await tabNames(page), ['all', 'sign cat', 'love']);
    await openManager(page);
    await page.click('#tagm-list .tagm-row:first-child .tagm-del');
    await page.click('#tagm-list .tagm-row:first-child .tagm-del');
    assert.equal(await page.isVisible('#tagm-empty'), true);
    await page.click('#tags-save');
    await page.waitForSelector('#tags-modal', { state: 'hidden' });
    assert.deepEqual(await tabNames(page), ['all']);
    await waitFor(() => JSON.stringify(serverTabs()) === JSON.stringify({ v: 2, tags: [] }), 'empty list on the server');
    await page.reload();
    await page.waitForSelector('.grid .card');
    assert.deepEqual(await tabNames(page), ['all']);
    assert.deepEqual(errors, []);
  });

  test('removing the tab you are looking at drops you back on "All"', async () => {
    env.reset({ tabs: { v: 2, tags: ['love', 'sign cat'] } });
    const { page } = await env.app();
    await selectTab(page, 'love');
    assert.deepEqual(await ids(page), ['love-1']);
    await openManager(page);
    await page.click('#tagm-list .tagm-row:first-child .tagm-del');
    await page.click('#tags-save');
    await page.waitForSelector('#tags-modal', { state: 'hidden' });
    assert.equal(await page.evaluate(() => state.activeTag), 'all');
    assert.equal((await ids(page)).length, PUBLISHED.length);
  });

  test('a tab that holds nothing yet tells the editor how to fill it', async () => {
    env.reset();
    const { page } = await env.app();
    await makeTabs(page, ['empty one']);
    await selectTab(page, 'empty one');
    assert.match(await page.textContent('.grid-empty'), /Nothing in “empty one” yet/);
  });

  test('the manager shows how many pieces each tab holds', async () => {
    env.reset({ tabs: { v: 2, tags: ['sign cat', 'animal', 'nothing here'] } });
    const { page } = await env.app();
    await openManager(page);
    const counts = await page.$$eval('#tagm-list .tagm-row', (rs) => rs.map((r) => [r.querySelector('input').value, r.querySelector('.tagm-count').textContent]));
    // 'sign cat' → cat-2 (its stored label is "  Sign   Cat ", same tab); the draft is not counted
    assert.deepEqual(counts, [['sign cat', '1'], ['animal', '2'], ['nothing here', '0']]);
  });

  test('renaming a tab renames it on every piece, so the art stays in it', async () => {
    env.reset({ tabs: { v: 2, tags: ['animal'] } });
    const { page } = await env.app();
    await openManager(page);
    await page.fill('#tagm-list .tagm-row input', 'creatures');
    await page.click('#tags-save');
    await page.waitForSelector('#theme-tabs .theme-tab[data-tag="creatures"]');
    await selectTab(page, 'creatures');
    assert.deepEqual(await ids(page), ['cat-1', 'wolf-1']);
    await waitFor(() => tabsOf(serverPiece('wolf-1')).includes('creatures') && !tabsOf(serverPiece('wolf-1')).includes('animal'), 'rename on the server');
    await page.reload();
    await page.waitForSelector('.grid .card');
    await selectTab(page, 'creatures');
    assert.deepEqual(await ids(page), ['cat-1', 'wolf-1']);
  });
});

siteSuite('renaming a tab is safe', (env) => {
  test('only the pieces that carry the old name are sent (never the whole library)', async () => {
    env.reset({ tabs: { v: 2, tags: ['animal'] } });
    const { page, requests } = await env.app();
    await openManager(page);
    await page.fill('#tagm-list .tagm-row input', 'creatures');
    await page.click('#tags-save');
    await page.waitForSelector('#tags-modal', { state: 'hidden' });
    const posts = requests.filter((r) => r.method === 'POST' && /save-art/.test(r.url)).map((r) => JSON.parse(r.body));
    assert.equal(posts.length, 1);
    assert.deepEqual(posts[0].pieces.map((p) => p.id).sort(), ['cat-1', 'wolf-1'], 'just the two pieces labelled "animal"');
    assert.deepEqual(posts[0].deletedIds, []);
  });

  test('if the art cannot be renamed, NOTHING changes: not the tab list, not the pieces, and the dialog says why', async () => {
    env.reset({ tabs: { v: 2, tags: ['animal'] } });
    const { page } = await env.app();
    const listBefore = JSON.stringify(serverTabs());
    const wolfBefore = JSON.stringify(serverPiece('wolf-1'));
    await page.route('**/.netlify/functions/save-art', (route) => route.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"Blob write failed"}' }));
    await openManager(page);
    await page.fill('#tagm-list .tagm-row input', 'creatures');
    await page.click('#tags-save');
    await page.waitForFunction(() => /nothing was changed/.test(document.getElementById('tags-error').textContent));
    assert.equal(await page.isVisible('#tags-modal'), true, 'the dialog stays open');
    assert.equal(JSON.stringify(serverTabs()), listBefore, 'the tab list was not touched');
    assert.equal(JSON.stringify(serverPiece('wolf-1')), wolfBefore);
    assert.deepEqual(await libTabs(page, 'wolf-1'), ['animal'], 'the screen still has the old name');
    assert.deepEqual(await tabNames(page), ['all', 'animal']);
    // …and trying again once the server is back works
    await page.unroute('**/.netlify/functions/save-art');
    await page.click('#tags-save');
    await page.waitForSelector('#tags-modal', { state: 'hidden' });
    await selectTab(page, 'creatures');
    assert.deepEqual(await ids(page), ['cat-1', 'wolf-1']);
    await waitFor(() => serverTabs()?.tags.includes('creatures'), 'the tab list followed');
  });

  test('if the art was renamed but the tab list could not be saved, the screen shows exactly that and a retry finishes the job', async () => {
    env.reset({ tabs: { v: 2, tags: ['animal'] } });
    const { page } = await env.app();
    await page.route('**/.netlify/functions/save-tags', (route) => route.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"Blob write failed"}' }));
    await openManager(page);
    await page.fill('#tagm-list .tagm-row input', 'creatures');
    await page.click('#tags-save');
    await page.waitForFunction(() => /Save failed/.test(document.getElementById('tags-error').textContent));
    assert.deepEqual(serverTabs(), { v: 2, tags: ['animal'] }, 'the list on the server is unchanged');
    assert.ok(tabsOf(serverPiece('wolf-1')).includes('creatures'), 'the art did move');
    await page.unroute('**/.netlify/functions/save-tags');
    await page.click('#tags-save');
    await page.waitForSelector('#tags-modal', { state: 'hidden' });
    await selectTab(page, 'creatures');
    assert.deepEqual(await ids(page), ['cat-1', 'wolf-1']);
    assert.deepEqual(serverTabs(), { v: 2, tags: ['creatures'] });
  });

  test('a rename does not overwrite what ANOTHER device saved to an unrelated piece in the meantime', async () => {
    env.reset({ tabs: { v: 2, tags: ['animal'] } });
    const { page } = await env.app();
    // another device edits an unrelated piece after this page loaded
    __seed('frostline', 'piece/banner-1', { ...serverPiece('banner-1'), title: 'Renamed on the other device' });
    await openManager(page);
    await page.fill('#tagm-list .tagm-row input', 'creatures');
    await page.click('#tags-save');
    await page.waitForSelector('#tags-modal', { state: 'hidden' });
    await waitFor(() => tabsOf(serverPiece('wolf-1')).includes('creatures'), 'rename saved');
    assert.equal(serverPiece('banner-1').title, 'Renamed on the other device', 'the unrelated piece kept the other device\'s change');
  });
});

siteSuite('a true fresh start: art is only in the tabs the editor puts it in', (env) => {
  /* the real live situation: every piece carries old free-text labels and NONE is in a tab yet */
  const resetUncategorised = (tabs) => {
    env.reset({ tabs });
    for (const p of SEED) __seed('frostline', `piece/${p.id}`, { ...p, tabs: undefined });
  };

  test('a new tab starts EMPTY even when art carries an old label with the very same name', async () => {
    resetUncategorised(LEGACY_TABS);
    const { page } = await env.app();
    await makeTabs(page, ['banner', 'love', 'cat', 'animal']);
    for (const t of ['banner', 'love', 'cat', 'animal']) {
      await selectTab(page, t);
      assert.deepEqual(await ids(page), [], `"${t}" starts empty`);
    }
    // she decides: ONE piece goes in "love" — exactly that one shows, nothing else
    await page.evaluate(() => setActiveTag('all'));
    await openPicker(page, 'banner-1');
    await toggleInPicker(page, 'love');
    await waitFor(() => tabsOf(serverPiece('banner-1')).includes('love'), 'saved');
    await closePicker(page);
    await selectTab(page, 'love');
    assert.deepEqual(await ids(page), ['banner-1']);
  });

  test('the manager counts only what she put in each tab (0 for a brand-new tab)', async () => {
    resetUncategorised({ v: 2, tags: ['love', 'cat'] });
    const { page } = await env.app();
    await openManager(page);
    const counts = await page.$$eval('#tagm-list .tagm-row', (rs) => rs.map((r) => [r.querySelector('input').value, r.querySelector('.tagm-count').textContent]));
    assert.deepEqual(counts, [['love', '0'], ['cat', '0']]);
  });

  test('cards and the picture view show the tabs a piece is in — never the old labels', async () => {
    env.reset({ tabs: { v: 2, tags: ['love', 'animal', 'sign cat'] } });
    const { page } = await env.app({ unlocked: false });
    const chips = (id) => page.$$eval(`.card[data-id="${id}"] .chip`, (cs) => cs.map((c) => c.textContent));
    assert.deepEqual(await chips('banner-1'), [], 'its old labels (banner, alliance, love) are not shown');
    assert.deepEqual(await chips('plain-1'), []);
    assert.deepEqual(await chips('love-1'), ['love']);
    assert.deepEqual(await chips('wolf-1'), ['animal'], 'only its tab, not "wolf" or "night"');
    const pills = async (id) => {
      await page.click(`.card[data-id="${id}"] .card-title`);
      await page.waitForSelector('#lightbox.open');
      const v = await page.$$eval('#lb-pills .chip', (cs) => cs.map((c) => c.textContent));
      await page.keyboard.press('Escape');
      await page.waitForSelector('#lightbox', { state: 'hidden' });
      return v;
    };
    assert.deepEqual(await pills('banner-1'), []);
    assert.deepEqual(await pills('love-1'), ['love']);
  });

  test('search still finds art by its title, its old labels (now search words) and its tabs', async () => {
    env.reset({ tabs: { v: 2, tags: ['zebra stripes'] } });
    __seed('frostline', 'piece/plain-1', { ...SEED.find((p) => p.id === 'plain-1'), tabs: ['zebra stripes'] });
    const { page } = await env.app({ unlocked: false });
    const search = async (q) => {
      await page.fill('#search', q);
      await page.waitForTimeout(250);
      return ids(page);
    };
    assert.deepEqual(await search('alliance'), ['banner-1'], 'by an old label');
    assert.deepEqual(await search('zebra'), ['plain-1'], 'by the tab it is in');
    assert.deepEqual(await search('howling'), ['wolf-1'], 'by title');
  });

  test('removing a tab takes its art out of it — making a tab with that name again starts empty', async () => {
    env.reset({ tabs: { v: 2, tags: ['love', 'animal'] } });
    const { page } = await env.app();
    await openManager(page);
    await page.click('#tagm-list .tagm-row:first-child .tagm-del');   // remove "love"
    await page.click('#tags-save');
    await page.waitForSelector('#tags-modal', { state: 'hidden' });
    await waitFor(() => tabsOf(serverPiece('love-1')).length === 0, 'love-1 left the removed tab');
    assert.deepEqual(tabsOf(serverPiece('wolf-1')), ['animal'], 'art in other tabs is untouched');
    await makeTabs(page, ['love']);
    await selectTab(page, 'love');
    assert.deepEqual(await ids(page), [], 'the new "love" starts empty');
  });

  test('removing one tab keeps the art in its OTHER tabs', async () => {
    env.reset({ tabs: { v: 2, tags: ['animal', 'night'] } });
    __seed('frostline', 'piece/wolf-1', { ...SEED.find((p) => p.id === 'wolf-1'), tabs: ['animal', 'night'] });
    const { page } = await env.app();
    await openManager(page);
    await page.click('#tagm-list .tagm-row:last-child .tagm-del');    // remove "night"
    await page.click('#tags-save');
    await page.waitForSelector('#tags-modal', { state: 'hidden' });
    await waitFor(() => JSON.stringify(tabsOf(serverPiece('wolf-1'))) === JSON.stringify(['animal']), 'only "night" removed');
    await selectTab(page, 'animal');
    assert.deepEqual(await ids(page), ['cat-1', 'wolf-1']);
  });
});

siteSuite('categorising: art put in a tab appears in it', (env) => {
  test('tap 🏷 on a card, tap a tab, and the art is in that tab — now and after a reload', async () => {
    env.reset();
    const { page, errors } = await env.app();
    await makeTabs(page, ['sign cat']);
    await page.waitForSelector('#theme-tabs .theme-tab[data-tag="sign cat"]');

    await openPicker(page, 'cat-1');
    assert.equal(await page.getAttribute('#cat-chips .cat-chip[data-tab="sign cat"]', 'aria-pressed'), 'false');
    await toggleInPicker(page, 'sign cat');
    assert.equal(await page.getAttribute('#cat-chips .cat-chip[data-tab="sign cat"]', 'aria-pressed'), 'true');
    await waitFor(() => tabsOf(serverPiece('cat-1')).includes('sign cat'), 'the label to reach the server');
    await closePicker(page);

    await selectTab(page, 'sign cat');
    // cat-1 (just put there) and cat-2 (already labelled "Sign Cat" in different capitals/spacing)
    assert.deepEqual(await ids(page), ['cat-1', 'cat-2']);
    assert.equal(await page.locator('.card[data-id="draft-1"]').count(), 0, 'drafts stay out of tabs');

    await page.reload();
    await page.waitForSelector('.grid .card');
    await selectTab(page, 'sign cat');
    assert.deepEqual(await ids(page), ['cat-1', 'cat-2'], 'still there after a reload');
    assert.deepEqual(errors, []);
  });

  test('a visitor sees the same art in the tab (no editor needed)', async () => {
    env.reset({ tabs: { v: 2, tags: ['sign cat'] } });
    const { page } = await env.app({ unlocked: false });
    await selectTab(page, 'sign cat');
    assert.deepEqual(await ids(page), ['cat-2']);
  });

  test('tapping the tab again takes the art back out', async () => {
    env.reset({ tabs: { v: 2, tags: ['love'] } });
    const { page } = await env.app();
    await selectTab(page, 'love');
    assert.deepEqual(await ids(page), ['love-1']);
    await openPicker(page, 'love-1');
    assert.equal(await page.getAttribute('#cat-chips .cat-chip[data-tab="love"]', 'aria-pressed'), 'true');
    await toggleInPicker(page, 'love');
    await waitFor(() => !tabsOf(serverPiece('love-1')).includes('love'), 'removal on the server');
    await closePicker(page);
    assert.deepEqual(await ids(page), [], 'it leaves the tab as soon as the picker closes');
  });

  test('Escape, the ✕ and tapping outside all close the picker — and the change is kept', async () => {
    env.reset({ tabs: { v: 2, tags: ['sign cat'] } });
    const { page } = await env.app();
    await openPicker(page, 'plain-1');
    await toggleInPicker(page, 'sign cat');
    await page.keyboard.press('Escape');
    await page.waitForSelector('#cat-modal', { state: 'hidden' });
    await waitFor(() => tabsOf(serverPiece('plain-1')).includes('sign cat'), 'saved');
    await openPicker(page, 'plain-1');
    await page.click('#cat-close');
    await page.waitForSelector('#cat-modal', { state: 'hidden' });
    await openPicker(page, 'plain-1');
    await page.mouse.click(4, 4);   // the dimmed area outside the dialog
    await page.waitForSelector('#cat-modal', { state: 'hidden' });
    await selectTab(page, 'sign cat');
    assert.deepEqual(await ids(page), ['cat-2', 'plain-1']);
  });

  test('one piece can be in several tabs; each tab shows it', async () => {
    env.reset({ tabs: { v: 2, tags: ['one', 'two'] } });
    const { page } = await env.app();
    await openPicker(page, 'plain-1');
    await toggleInPicker(page, 'one');
    await toggleInPicker(page, 'two');
    await waitFor(() => JSON.stringify(tabsOf(serverPiece('plain-1'))) === JSON.stringify(['one', 'two']), 'both labels saved');
    await closePicker(page);
    await selectTab(page, 'one');
    assert.deepEqual(await ids(page), ['plain-1']);
    await selectTab(page, 'two');
    assert.deepEqual(await ids(page), ['plain-1']);
  });

  test('putting art in a tab changes nothing else about it (its search words included)', async () => {
    env.reset({ tabs: { v: 2, tags: ['sign cat'] } });
    const { page } = await env.app();
    const before = serverPiece('wolf-1');
    await openPicker(page, 'wolf-1');
    await toggleInPicker(page, 'sign cat');
    await waitFor(() => tabsOf(serverPiece('wolf-1')).includes('sign cat'), 'save');
    const after = serverPiece('wolf-1');
    assert.deepEqual(after.tabs, [...before.tabs, 'sign cat']);
    for (const k of Object.keys(before)) if (k !== 'tabs') assert.deepEqual(after[k], before[k], k);
  });

  test('a draft cannot appear in a tab: the picker says so and can publish it', async () => {
    env.reset({ tabs: { v: 2, tags: ['sign cat'] } });
    const { page } = await env.app();
    // find the draft in the Drafts view
    await page.evaluate(() => setActiveTag('__drafts'));
    await page.waitForSelector('.card[data-id="draft-1"]');
    await openPicker(page, 'draft-1');
    assert.equal(await page.isVisible('#cat-draft'), true);
    await page.click('#cat-publish');
    await waitFor(() => serverPiece('draft-1').draft === false, 'published');
    assert.equal(await page.isVisible('#cat-draft'), false);
    await closePicker(page);
    await page.evaluate(() => setActiveTag('all'));
    await selectTab(page, 'sign cat');
    assert.deepEqual(await ids(page), ['cat-2', 'draft-1']);
  });

  test('if the server refuses a save, the screen goes back and says so (it never pretends)', async () => {
    env.reset({ tabs: { v: 2, tags: ['sign cat'] } });
    const { page } = await env.app();
    await openPicker(page, 'plain-1');
    // the editor password stops being valid (changed elsewhere) → the save is refused
    await page.evaluate(() => { state.password = 'not-the-password'; });
    await toggleInPicker(page, 'sign cat');
    await page.waitForFunction(() => /save that/i.test(document.querySelector('.session-toast')?.textContent || ''));
    assert.equal(await page.getAttribute('#cat-chips .cat-chip[data-tab="sign cat"]', 'aria-pressed'), 'false');
    assert.deepEqual(tabsOf(serverPiece('plain-1')), [], 'the server copy never changed');
    await closePicker(page);
    await selectTab(page, 'sign cat');
    assert.deepEqual(await ids(page), ['cat-2']);
  });
});

siteSuite('categorising from the save sheet', (env) => {
  const openSheetWithArt = async (page) => {
    await page.click('#btn-add');
    await page.waitForSelector('#edit.open');
    await page.evaluate(() => {
      const t = document.getElementById('edit-art-input');
      t.value = 'hello\nworld';
      t.dispatchEvent(new Event('input', { bubbles: true }));
    });
    await page.click('#edit-save');
    await page.waitForSelector('#save-sheet.open');
  };

  test('the tab chips are the piece\'s own choice — typing in "search words" never lights or sets one', async () => {
    env.reset({ tabs: { v: 2, tags: ['sign cat', 'love'] } });
    const { page } = await env.app();
    await openSheetWithArt(page);
    assert.equal(await page.isVisible('#edit-cats-field'), true);
    const pressed = (t) => page.getAttribute(`#edit-cats .cat-chip[data-tab="${t}"]`, 'aria-pressed');
    await page.click('#edit-cats .cat-chip[data-tab="love"]');
    assert.equal(await pressed('love'), 'true');
    await page.click('#edit-cats .cat-chip[data-tab="sign cat"]');
    await page.click('#edit-cats .cat-chip[data-tab="love"]');
    assert.equal(await pressed('love'), 'false');
    assert.equal(await pressed('sign cat'), 'true');
    assert.equal(await page.inputValue('#edit-tags-input'), '', 'the search-words box is untouched');
    await page.fill('#edit-tags-input', 'Love , other');
    assert.equal(await pressed('love'), 'false', 'a typed word is not a tab');
    assert.match(await page.textContent('label[for="edit-tags-input"]'), /Search words/);
  });

  test('new art put in a tab and published shows up in that tab', async () => {
    env.reset({ tabs: { v: 2, tags: ['sign cat'] } });
    const { page, errors } = await env.app();
    await openSheetWithArt(page);
    await page.fill('#edit-title-input', 'Brand new');
    await page.click('#edit-cats .cat-chip[data-tab="sign cat"]');
    // new art starts as a Draft — the sheet warns that drafts stay out of tabs
    assert.equal(await page.isVisible('#edit-cats-draft'), true);
    await page.click('.status-opt[data-status="published"]');
    assert.equal(await page.isVisible('#edit-cats-draft'), false);
    await page.click('#save-confirm');
    await page.waitForSelector('#edit', { state: 'hidden' });
    await waitFor(() => Object.values(__dump('frostline')).some((v) => v.includes('"Brand new"')), 'new piece saved');
    const stored = JSON.parse(Object.values(__dump('frostline')).find((v) => v.includes('"Brand new"')));
    assert.deepEqual(stored.tabs, ['sign cat']);
    assert.deepEqual(stored.tags, [], 'the tab is not written into its search words');
    await selectTab(page, 'sign cat');
    const titles = await page.$$eval('.grid .card .card-title', (t) => t.map((x) => x.textContent).sort());
    assert.deepEqual(titles, ['Brand new', 'Sign cat']);
    await page.reload();
    await page.waitForSelector('.grid .card');
    await selectTab(page, 'sign cat');
    assert.equal((await ids(page)).length, 2, 'still there after a reload');
    assert.deepEqual(errors, []);
  });

  test('search words are saved tidy (lowercase, single spaces, no duplicates) — and put the art in no tab', async () => {
    env.reset({ tabs: { v: 2, tags: ['sign cat'] } });
    const { page } = await env.app();
    await openSheetWithArt(page);
    await page.fill('#edit-title-input', 'Tidy');
    await page.fill('#edit-tags-input', '  Sign   CAT , sign cat,  Love ,, ');
    await page.click('.status-opt[data-status="published"]');
    const posted = page.waitForResponse((r) => /\/save-art$/.test(new URL(r.url()).pathname) && r.request().method() === 'POST');
    await page.click('#save-confirm');
    assert.equal((await posted).status(), 200, 'the save reached the server');
    await page.waitForSelector('#edit', { state: 'hidden' });
    await waitFor(() => Object.values(__dump('frostline')).some((v) => v.includes('"Tidy"')), 'saved');
    const saved = Object.entries(__dump('frostline')).map(([, v]) => v).find((v) => v.includes('"Tidy"'));
    assert.deepEqual(JSON.parse(saved).tags, ['sign cat', 'love']);
    assert.deepEqual(JSON.parse(saved).tabs, [], 'typing "sign cat" as a search word did not put it in the "sign cat" tab');
    await selectTab(page, 'sign cat');
    assert.deepEqual(await ids(page), ['cat-2']);
  });

  test('visitors submitting art do not get the tab chips', async () => {
    env.reset({ tabs: { v: 2, tags: ['sign cat'] } });
    const { page } = await env.app({ unlocked: false });
    await page.click('#btn-submit-art');
    await page.waitForSelector('#edit.open');
    await page.evaluate(() => {
      const t = document.getElementById('edit-art-input');
      t.value = 'hello';
      t.dispatchEvent(new Event('input', { bubbles: true }));
    });
    await page.click('#edit-save');
    await page.waitForSelector('#save-sheet.open');
    assert.equal(await page.isVisible('#edit-cats-field'), false);
  });
});

siteSuite('tabs stay right when the server is slow to catch up', (env) => {
  test('a late server answer cannot undo a tab list the editor just saved', async () => {
    env.reset({ tabs: LEGACY_TABS });
    const { page } = await env.app();
    await makeTabs(page, ['sign cat']);
    await waitFor(() => serverTabs()?.tags.includes('sign cat'), 'saved');
    // the next reads of the tab list return what was there BEFORE (the old list)
    __serveStale('config/theme-tags', JSON.stringify(LEGACY_TABS), 3);
    await page.evaluate(() => refresh());
    await page.evaluate(() => refresh());
    assert.deepEqual(await tabNames(page), ['all', 'sign cat'], 'the new tab is still there');
  });

  test('…and also not after a quick reload', async () => {
    env.reset({ tabs: LEGACY_TABS });
    const { page } = await env.app();
    await makeTabs(page, ['sign cat']);
    await waitFor(() => serverTabs()?.tags.includes('sign cat'), 'saved');
    // EVERY read of the tab list in the next while says "not there yet" (the page reads it several
    // times while it loads), so the list must hold through all of them, not just the first
    __serveStale('config/theme-tags', null, 50);
    await page.reload();
    await page.waitForSelector('.grid .card');
    await page.waitForTimeout(600);
    assert.deepEqual(await tabNames(page), ['all', 'sign cat']);
  });

  test('a tab list erased somewhere else is erased here too (an empty answer from the server is a real answer)', async () => {
    env.reset({ tabs: { v: 2, tags: [] } });
    // this device remembers tabs from last time…
    const { page } = await env.app({ storage: { 'frostline:themes:v2': { tags: ['old one', 'old two'], pendingAt: 0 } } });
    // …but the server says there are none now
    assert.deepEqual(await tabNames(page), ['all']);
  });

  test('once the server has caught up (or a couple of minutes pass) the server list wins again', async () => {
    env.reset();
    const { page } = await env.app();
    await makeTabs(page, ['mine']);
    await waitFor(() => serverTabs()?.tags.includes('mine'), 'saved');
    // another device changes the list; this device's "just saved" window has long passed
    __serveStale('config/theme-tags', null, 0);
    await page.evaluate(() => { pendingThemes.at -= 10 * 60 * 1000; });
    __seed('frostline', 'config/theme-tags', { v: 2, tags: ['from other device'] });
    await page.evaluate(() => refresh());
    assert.deepEqual(await tabNames(page), ['all', 'from other device']);
  });

  test('art put in a tab does not blink out when a slow read returns the old copy', async () => {
    env.reset({ tabs: { v: 2, tags: ['sign cat'] } });
    const { page } = await env.app();
    const oldCopy = serverPiece('plain-1');
    await openPicker(page, 'plain-1');
    await toggleInPicker(page, 'sign cat');
    await waitFor(() => tabsOf(serverPiece('plain-1')).includes('sign cat'), 'saved');
    await closePicker(page);
    __serveStale('piece/plain-1', JSON.stringify(oldCopy), 4);   // slow read: the OLD piece
    await page.evaluate(() => refresh());
    await selectTab(page, 'sign cat');
    assert.deepEqual(await ids(page), ['cat-2', 'plain-1']);
  });

  test('the last tab list is remembered, so tabs show offline and without a flash on the next visit', async () => {
    env.reset();
    const { page, ctx } = await env.app();
    await makeTabs(page, ['sign cat', 'love']);
    await waitFor(() => serverTabs()?.tags.length === 2, 'saved');
    await page.reload();
    await page.waitForSelector('.grid .card');
    await ctx.route('**/.netlify/functions/get-art', (r) => r.abort());
    await page.reload();
    await page.waitForSelector('.grid .card');
    assert.deepEqual(await tabNames(page), ['all', 'sign cat', 'love']);
  });

  test('the tab you were on is still selected after a reload (custom tabs included)', async () => {
    env.reset({ tabs: { v: 2, tags: ['love', 'sign cat'] } });
    const { page } = await env.app({ unlocked: false });
    await selectTab(page, 'sign cat');
    await page.reload();
    await page.waitForSelector('.grid .card');
    assert.equal(await page.evaluate(() => state.activeTag), 'sign cat');
    assert.deepEqual(await ids(page), ['cat-2']);
  });
});

/* The title box lives in the save sheet (not on screen while drawing), so type into it the way the app sees it. */
const typeTitle = (page, text) => page.evaluate((t) => {
  const el = document.getElementById('edit-title-input');
  el.value = t;
  el.dispatchEvent(new Event('input', { bubbles: true }));
}, text);
const openEditOf = async (page, id) => {
  await page.click(`.card[data-id="${id}"] .icon-btn:not(.danger)`);
  await page.waitForSelector('#edit.open');
};
const cancelEdit = async (page) => { await page.click('#edit-cancel'); await page.waitForSelector('#edit', { state: 'hidden' }); };
const libTabs = (page, id) => page.evaluate((x) => state.library.find((p) => p.id === x).tabs || [], id);
/* what this device wrote down about a piece it just saved (null = nothing) */
const remembered = (page, id) => page.evaluate((x) => { const o = JSON.parse(localStorage.getItem('frostline:recent-edits:v1') || '{}'); return o[x] ? (o[x].rec.tabs || []) : null; }, id);

siteSuite('the picker: an old editor draft cannot bring back tabs it just changed', (env) => {
  const draftThenCancel = async (page, id) => {
    await openEditOf(page, id);
    await typeTitle(page, await page.$eval('#edit-title-input', (e) => e.value));   // an edit → the editor autosaves a draft
    await page.waitForFunction((k) => JSON.parse(localStorage.getItem('frostline:drafts:v1') || '{}')[k], `edit:${id}`);
    await cancelEdit(page);
  };

  test('put in a tab with 🏷 → editing the piece later shows the NEW tabs, not a stale draft of the old ones', async () => {
    env.reset({ tabs: { v: 2, tags: ['sign cat'] } });
    const { page } = await env.app();
    await draftThenCancel(page, 'wolf-1');
    await openPicker(page, 'wolf-1');
    await toggleInPicker(page, 'sign cat');
    await waitFor(() => tabsOf(serverPiece('wolf-1')).includes('sign cat'), 'saved');
    await closePicker(page);
    await openEditOf(page, 'wolf-1');
    assert.deepEqual(await page.evaluate(() => sheetTabs), ['animal', 'sign cat'], 'the save sheet starts with the NEW tabs');
    assert.equal(await page.$eval('#edit-tags-input', (e) => e.value), 'wolf, animal, night', 'search words untouched');
    assert.equal(await page.locator('.draft-discard-btn').count(), 0, 'no "Restored draft" notice');
  });

  test('…and so does a tab rename', async () => {
    env.reset({ tabs: { v: 2, tags: ['animal'] } });
    const { page } = await env.app();
    await draftThenCancel(page, 'wolf-1');
    await openManager(page);
    await page.fill('#tagm-list .tagm-row input', 'creatures');
    await page.click('#tags-save');
    await page.waitForSelector('#tags-modal', { state: 'hidden' });
    await openEditOf(page, 'wolf-1');
    assert.deepEqual(await page.evaluate(() => sheetTabs), ['creatures']);
    assert.equal(await page.locator('.draft-discard-btn').count(), 0);
  });

  test('a draft with other unsaved changes keeps them (only its tabs follow the picker)', async () => {
    env.reset({ tabs: { v: 2, tags: ['sign cat'] } });
    const { page } = await env.app();
    await openEditOf(page, 'wolf-1');
    await typeTitle(page, 'Howling wolf — work in progress');
    await page.waitForFunction(() => JSON.parse(localStorage.getItem('frostline:drafts:v1') || '{}')['edit:wolf-1']?.title?.includes('work in progress'));
    await cancelEdit(page);
    await openPicker(page, 'wolf-1');
    await toggleInPicker(page, 'sign cat');
    await waitFor(() => tabsOf(serverPiece('wolf-1')).includes('sign cat'), 'saved');
    await closePicker(page);
    await openEditOf(page, 'wolf-1');
    assert.equal(await page.$eval('#edit-title-input', (e) => e.value), 'Howling wolf — work in progress');
    assert.deepEqual(await page.evaluate(() => sheetTabs), ['animal', 'sign cat']);
  });
});

siteSuite('the picker: edits survive a reload while the server catches up', (env) => {
  test('put in a tab, reload at once while the store still serves the OLD piece: it is still in the tab, and the next tap keeps both', async () => {
    env.reset({ tabs: { v: 2, tags: ['sign cat', 'love'] } });
    const { page } = await env.app();
    const oldCopy = serverPiece('plain-1');
    await openPicker(page, 'plain-1');
    await toggleInPicker(page, 'sign cat');
    await waitFor(() => tabsOf(serverPiece('plain-1')).includes('sign cat'), 'saved');
    await closePicker(page);
    __serveStale('piece/plain-1', JSON.stringify(oldCopy), 60);   // every read in the next while is the OLD piece
    await page.reload();
    await page.waitForSelector('.grid .card');
    await selectTab(page, 'sign cat');
    assert.deepEqual(await ids(page), ['cat-2', 'plain-1'], 'still in the tab after the reload');
    await page.evaluate(() => setActiveTag('all'));
    await openPicker(page, 'plain-1');
    await toggleInPicker(page, 'love');
    await waitFor(() => tabsOf(serverPiece('plain-1')).includes('love'), 'second tap saved');
    assert.deepEqual(tabsOf(serverPiece('plain-1')), ['sign cat', 'love'], 'the first tab was not lost');
  });

  test('after the window the server copy wins again (a change made elsewhere shows up)', async () => {
    env.reset({ tabs: { v: 2, tags: ['sign cat'] } });
    const { page } = await env.app();
    await openPicker(page, 'plain-1');
    await toggleInPicker(page, 'sign cat');
    await waitFor(() => tabsOf(serverPiece('plain-1')).includes('sign cat'), 'saved');
    await closePicker(page);
    // someone edits the same piece on another device, and this device's "just saved" window has passed
    await page.evaluate(() => {
      const o = JSON.parse(localStorage.getItem('frostline:recent-edits:v1'));
      for (const k of Object.keys(o)) o[k].ts -= 10 * 60 * 1000;
      localStorage.setItem('frostline:recent-edits:v1', JSON.stringify(o));
    });
    __seed('frostline', 'piece/plain-1', { ...serverPiece('plain-1'), tabs: ['elsewhere'] });
    await page.reload();
    await page.waitForSelector('.grid .card');
    assert.deepEqual(await libTabs(page, 'plain-1'), ['elsewhere']);
  });

  test('a delete wins over a remembered edit', async () => {
    env.reset({ tabs: { v: 2, tags: ['sign cat'] } });
    const { page } = await env.app();
    await openPicker(page, 'plain-2');
    await toggleInPicker(page, 'sign cat');
    await waitFor(() => tabsOf(serverPiece('plain-2')).includes('sign cat'), 'saved');
    await closePicker(page);
    await page.evaluate(() => { window.confirm = () => true; });   // "Delete …?" → yes
    await page.click('.card[data-id="plain-2"] .icon-btn.danger');
    await page.waitForFunction(() => !document.querySelector('.card[data-id="plain-2"]'));
    await page.evaluate(() => refresh());
    assert.equal(await page.locator('.card[data-id="plain-2"]').count(), 0, 'not brought back by the edit overlay');
    assert.equal(await page.evaluate(() => (JSON.parse(localStorage.getItem('frostline:recent-edits:v1') || '{}'))['plain-2'] === undefined), true);
  });
});

siteSuite('the picker: a refused save is undone cleanly', (env) => {
  const refuseSaves = (page, delayMs = 0) => page.route('**/.netlify/functions/save-art', async (route) => {
    if (delayMs) await new Promise((r) => setTimeout(r, delayMs));
    await route.fulfill({ status: 401, contentType: 'application/json', body: '{"error":"Unauthorized"}' });
  });
  const pressed = (page, tab) => page.getAttribute(`#cat-chips .cat-chip[data-tab="${tab}"]`, 'aria-pressed');

  test('a refresh() between the tap and the refusal does not stop the screen going back', async () => {
    env.reset({ tabs: { v: 2, tags: ['sign cat'] } });
    const { page } = await env.app();
    await openPicker(page, 'plain-1');
    await refuseSaves(page, 500);
    await toggleInPicker(page, 'sign cat');
    assert.equal(await pressed(page, 'sign cat'), 'true', 'shown at once');
    await page.evaluate(() => refresh());                       // replaces the library's piece objects
    await page.waitForFunction(() => /save that/i.test(document.querySelector('.session-toast')?.textContent || ''));
    assert.equal(await pressed(page, 'sign cat'), 'false');
    assert.deepEqual(await libTabs(page, 'plain-1'), []);
    assert.deepEqual(tabsOf(serverPiece('plain-1')), []);
    assert.equal(await remembered(page, 'plain-1'), null, 'nothing is remembered for a change the server refused');
    await page.evaluate(() => refresh());
    assert.deepEqual(await libTabs(page, 'plain-1'), [], 'and a later refresh does not bring it back');
    await page.reload();
    await page.waitForSelector('.grid .card');
    assert.deepEqual(await libTabs(page, 'plain-1'), [], 'nor does a reload');
  });

  test('two quick taps that are BOTH refused leave the piece exactly as it was (not half-way)', async () => {
    env.reset({ tabs: { v: 2, tags: ['a', 'b'] } });
    const { page } = await env.app();
    await openPicker(page, 'plain-1');
    await refuseSaves(page, 300);
    await toggleInPicker(page, 'a');
    await toggleInPicker(page, 'b');
    await page.waitForFunction(() => /save that/i.test(document.querySelector('.session-toast')?.textContent || ''));
    await page.waitForTimeout(500);
    assert.equal(await pressed(page, 'a'), 'false');
    assert.equal(await pressed(page, 'b'), 'false');
    assert.deepEqual(await libTabs(page, 'plain-1'), []);
    // the on-device copy matches too (a reload must not show a tab the server never got)
    const cached = await page.evaluate(() => readCache().library.find((p) => p.id === 'plain-1').tabs || []);
    assert.deepEqual(cached, []);
  });

  test('saves go ONE AT A TIME per piece, taps made meanwhile are folded into one follow-up save, and the last tap wins', async () => {
    env.reset({ tabs: { v: 2, tags: ['a', 'b', 'c'] } });
    const { page } = await env.app();
    await openPicker(page, 'plain-1');
    let inFlight = 0, maxInFlight = 0, posts = 0, release;
    const held = new Promise((r) => { release = r; });
    await page.route('**/.netlify/functions/save-art', async (route) => {
      posts++; inFlight++; maxInFlight = Math.max(maxInFlight, inFlight);
      if (posts === 1) await held;                 // the FIRST save is slow; every later one would be instant
      await route.continue();
      inFlight--;
    });
    // four taps in the same instant, while nothing has been saved yet
    await page.evaluate(() => { for (const t of ['a', 'b', 'c', 'b']) document.querySelector(`#cat-chips .cat-chip[data-tab="${t}"]`).click(); });
    assert.equal(await pressed(page, 'a'), 'true');
    assert.equal(await pressed(page, 'b'), 'false', 'b was tapped twice: off');
    assert.equal(await pressed(page, 'c'), 'true');
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(posts, 1, 'only the first save is out; the other taps wait for it');
    release();
    await waitFor(() => JSON.stringify(tabsOf(serverPiece('plain-1'))) === JSON.stringify(['a', 'c']) && posts >= 2, 'the follow-up save');
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(maxInFlight, 1, 'never two saves of the same piece at once');
    assert.equal(posts, 2, 'the three later taps went out as ONE follow-up save');
    assert.deepEqual(tabsOf(serverPiece('plain-1')), ['a', 'c']);
  });

  test('an edit the server accepted stays protected even if a LATER tap is refused', async () => {
    env.reset({ tabs: { v: 2, tags: ['a', 'b'] } });
    const { page } = await env.app();
    const oldCopy = serverPiece('plain-1');
    await openPicker(page, 'plain-1');
    await toggleInPicker(page, 'a');
    await waitFor(() => tabsOf(serverPiece('plain-1')).includes('a'), 'a saved');
    await refuseSaves(page);
    await toggleInPicker(page, 'b');
    await page.waitForFunction(() => /save that/i.test(document.querySelector('.session-toast')?.textContent || ''));
    assert.equal(await pressed(page, 'a'), 'true', 'a (accepted) is still on');
    assert.equal(await pressed(page, 'b'), 'false', 'b (refused) is off');
    assert.deepEqual(await remembered(page, 'plain-1'), ['a'], 'the accepted copy is still remembered');
    await page.unroute('**/.netlify/functions/save-art');
    await closePicker(page);
    __serveStale('piece/plain-1', JSON.stringify(oldCopy), 60);     // a slow read of the OLD piece
    await page.reload();
    await page.waitForSelector('.grid .card');
    assert.deepEqual(await libTabs(page, 'plain-1'), ['a'], 'a survives the reload');
  });

  test('a change is written down only once the server has CONFIRMED it', async () => {
    env.reset({ tabs: { v: 2, tags: ['a'] } });
    const { page } = await env.app();
    await openPicker(page, 'plain-1');
    let release;
    const held = new Promise((r) => { release = r; });
    await page.route('**/.netlify/functions/save-art', async (route) => { await held; await route.continue(); });
    await toggleInPicker(page, 'a');
    assert.equal(await pressed(page, 'a'), 'true', 'shown at once');
    await new Promise((r) => setTimeout(r, 200));
    assert.equal(await remembered(page, 'plain-1'), null, 'not written down while the server has not answered');
    release();
    await waitFor(() => tabsOf(serverPiece('plain-1')).includes('a'), 'saved');
    await page.waitForFunction(() => { const o = JSON.parse(localStorage.getItem('frostline:recent-edits:v1') || '{}'); return Boolean(o['plain-1']); });
    assert.deepEqual(await remembered(page, 'plain-1'), ['a']);
  });

  test('a save that hangs is given up on (20s), the screen goes back and says so', async () => {
    env.reset({ tabs: { v: 2, tags: ['a'] } });
    const { page } = await env.app();
    await openPicker(page, 'plain-1');
    await page.route('**/.netlify/functions/save-art', () => { /* never answers */ });
    await page.clock.install();
    await toggleInPicker(page, 'a');
    assert.equal(await pressed(page, 'a'), 'true');
    await page.clock.fastForward(21000);
    await page.waitForFunction(() => /save that/i.test(document.querySelector('.session-toast')?.textContent || ''));
    assert.match(await page.textContent('.session-toast'), /could not be reached/);
    assert.equal(await pressed(page, 'a'), 'false');
    assert.equal(await remembered(page, 'plain-1'), null);
  });

  test('a server that cannot be reached counts as refused (the change is not left looking saved)', async () => {
    env.reset({ tabs: { v: 2, tags: ['a'] } });
    const { page } = await env.app();
    await openPicker(page, 'plain-1');
    await page.route('**/.netlify/functions/save-art', (route) => route.abort('connectionrefused'));
    await toggleInPicker(page, 'a');
    await page.waitForFunction(() => /save that/i.test(document.querySelector('.session-toast')?.textContent || ''));
    assert.equal(await pressed(page, 'a'), 'false');
    assert.deepEqual(await libTabs(page, 'plain-1'), []);
  });

  test('a full / blocked storage never leaves an OLDER snapshot behind to be applied after a reload', async () => {
    env.reset({ tabs: { v: 2, tags: ['a'] } });
    const { page } = await env.app();
    // an older snapshot from a previous save is sitting in storage…
    await page.evaluate(() => {
      const p = state.library.find((x) => x.id === 'plain-1');
      localStorage.setItem('frostline:recent-edits:v1', JSON.stringify({ 'plain-1': { rec: { ...p, tags: ['stale'] }, ts: Date.now() } }));
      // …and from now on the browser refuses to write that key (quota)
      const orig = Storage.prototype.setItem;
      Storage.prototype.setItem = function (k, v) { if (k === 'frostline:recent-edits:v1') throw new DOMException('quota', 'QuotaExceededError'); return orig.call(this, k, v); };
    });
    await openPicker(page, 'plain-1');
    await toggleInPicker(page, 'a');
    await waitFor(() => tabsOf(serverPiece('plain-1')).includes('a'), 'saved');
    await page.waitForTimeout(200);
    assert.equal(await page.evaluate(() => localStorage.getItem('frostline:recent-edits:v1')), null, 'the stale snapshot is gone');
  });

  test('a full storage does not leave stale tags in an editor draft either (the draft is dropped instead)', async () => {
    env.reset({ tabs: { v: 2, tags: ['a'] } });
    const { page } = await env.app();
    await page.evaluate(() => {
      localStorage.setItem('frostline:drafts:v1', JSON.stringify({ 'edit:plain-1': { title: 'No labels yet', tags: '', tabs: [], art: '~~~~\\n~~~~', ts: Date.now() } }));
      const orig = Storage.prototype.setItem;
      let armed = true;
      Storage.prototype.setItem = function (k, v) { if (k === 'frostline:drafts:v1' && armed && String(v).includes('"tabs":["a"]')) { armed = false; throw new DOMException('quota', 'QuotaExceededError'); } return orig.call(this, k, v); };
    });
    await openPicker(page, 'plain-1');
    await toggleInPicker(page, 'a');
    await waitFor(() => tabsOf(serverPiece('plain-1')).includes('a'), 'saved');
    const drafts = await page.evaluate(() => JSON.parse(localStorage.getItem('frostline:drafts:v1') || '{}'));
    assert.equal(drafts['edit:plain-1'], undefined, 'no stale draft left to put the old tags back');
  });

  test('a refused delete gives the piece back with its protection', async () => {
    env.reset({ tabs: { v: 2, tags: ['a'] } });
    const { page } = await env.app();
    await openPicker(page, 'plain-1');
    await toggleInPicker(page, 'a');
    await waitFor(() => tabsOf(serverPiece('plain-1')).includes('a'), 'saved');
    await closePicker(page);
    await refuseSaves(page);
    await page.evaluate(() => { window.confirm = () => true; });
    const answered = page.waitForResponse((r) => /\/save-art$/.test(new URL(r.url()).pathname) && r.request().method() === 'POST');
    await page.click('.card[data-id="plain-1"] .icon-btn.danger');
    assert.equal((await answered).status(), 401, 'the server refused the delete');
    // the page puts the piece back after the refusal (it shows "Delete failed") — wait for that, not for a guess
    await page.waitForFunction(() => Boolean(JSON.parse(localStorage.getItem('frostline:recent-edits:v1') || '{}')['plain-1']), null, { timeout: 4000 });
    assert.equal(await page.locator('.card[data-id="plain-1"]').count(), 1, 'the piece is still there');
    assert.deepEqual(await remembered(page, 'plain-1'), ['a'], 'its protection came back with it');
  });

  test('after a refusal the very next tap saves normally (nothing is stuck)', async () => {
    env.reset({ tabs: { v: 2, tags: ['a'] } });
    const { page } = await env.app();
    await openPicker(page, 'plain-1');
    await refuseSaves(page);
    await toggleInPicker(page, 'a');
    await page.waitForFunction(() => /save that/i.test(document.querySelector('.session-toast')?.textContent || ''));
    await page.unroute('**/.netlify/functions/save-art');
    await toggleInPicker(page, 'a');
    await waitFor(() => tabsOf(serverPiece('plain-1')).includes('a'), 'saved after the refusal');
  });

});

siteSuite('tab list guard lasts the whole window', (env) => {
  test('a stale read AFTER the server has already answered correctly once still cannot undo the saved list', async () => {
    env.reset({ tabs: LEGACY_TABS });
    const { page } = await env.app();
    await makeTabs(page, ['sign cat']);
    await waitFor(() => serverTabs()?.tags.includes('sign cat'), 'saved');
    await page.evaluate(() => refresh());                                     // the server answers with the NEW list…
    __serveStale('config/theme-tags', JSON.stringify(LEGACY_TABS), 5);          // …then a node that has not caught up answers with the OLD one
    await page.evaluate(() => refresh());
    await page.evaluate(() => refresh());
    assert.deepEqual(await tabNames(page), ['all', 'sign cat']);
  });
});

siteSuite('a long list of tabs never pushes the buttons off the screen', (env) => {
  const FORTY = Array.from({ length: 40 }, (_, i) => `tab number ${i + 1}`);

  test('the picker: 40 tabs on a small phone — the list scrolls, Done stays on screen, the last tab is reachable', async () => {
    env.reset({ tabs: { v: 2, tags: FORTY } });
    const { page } = await env.app({ width: 360, height: 640 });
    await openPicker(page, 'plain-1');
    const m = await page.evaluate(() => {
      const box = document.getElementById('cat-chips');
      const done = document.getElementById('cat-done').getBoundingClientRect();
      return { overflow: getComputedStyle(box).overflowY, scrolls: box.scrollHeight > box.clientHeight + 4, doneBottom: done.bottom, vh: innerHeight };
    });
    assert.equal(m.overflow, 'auto');
    assert.ok(m.scrolls, 'the chip list scrolls');
    assert.ok(m.doneBottom <= m.vh, `Done is on screen (${m.doneBottom} <= ${m.vh})`);
    await page.$eval('#cat-chips', (el) => { el.scrollTop = el.scrollHeight; });
    await toggleInPicker(page, 'tab number 40');
    await waitFor(() => tabsOf(serverPiece('plain-1')).includes('tab number 40'), 'the last tab can be used');
  });

  test('the save sheet: 40 tabs on a small phone — Save art stays on screen', async () => {
    env.reset({ tabs: { v: 2, tags: FORTY } });
    const { page } = await env.app({ width: 360, height: 640 });
    await page.click('#btn-add');
    await page.waitForSelector('#edit.open');
    await page.evaluate(() => {
      const t = document.getElementById('edit-art-input');
      t.value = 'hello';
      t.dispatchEvent(new Event('input', { bubbles: true }));
    });
    await page.click('#edit-save');
    await page.waitForSelector('#save-sheet.open');
    const m = await page.evaluate(() => {
      const box = document.getElementById('edit-cats');
      const save = document.getElementById('save-confirm').getBoundingClientRect();
      return { overflow: getComputedStyle(box).overflowY, scrolls: box.scrollHeight > box.clientHeight + 4, saveBottom: save.bottom, saveTop: save.top, vh: innerHeight };
    });
    assert.equal(m.overflow, 'auto');
    assert.ok(m.scrolls, 'the chip list scrolls');
    assert.ok(m.saveBottom <= m.vh && m.saveTop >= 0, `Save art is on screen (${m.saveTop}..${m.saveBottom} of ${m.vh})`);
  });
});
