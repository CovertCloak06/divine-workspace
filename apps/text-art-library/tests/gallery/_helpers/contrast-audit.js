/* Test-only: the contrast of every piece of text on screen, as the browser draws it.
 * For each visible element with its own text it finds the text colour and the colour behind it
 * (its own and its ancestors' backgrounds, see-through ones blended in, the first colour of a
 * gradient), and the WCAG contrast between them. Art (the game-true previews) and text over
 * pictures (the ice frames and ice buttons) are skipped: their colours are not the look's.
 *   window.__contrastAudit(root = document.body, { min = 4.5 }) -> [{ text, ratio, fg, bg, sel }]
 * (the rows under `min`; pass min: 99 to get every row). */
(() => {
  const parse = (c) => {
    const m = /rgba?\(([^)]+)\)/.exec(c || '');
    if (!m) return null;
    const p = m[1].split(/[\s,/]+/).filter(Boolean).map(Number);
    return [p[0], p[1], p[2], p.length > 3 ? p[3] : 1];
  };
  const lin = (v) => { v /= 255; return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; };
  const lum = (c) => 0.2126 * lin(c[0]) + 0.7152 * lin(c[1]) + 0.0722 * lin(c[2]);
  const ratio = (a, b) => { const x = lum(a) + 0.05; const y = lum(b) + 0.05; return x > y ? x / y : y / x; };
  const over = (top, under) => {        // top (with alpha) drawn over an opaque colour
    const a = top[3];
    return [0, 1, 2].map((i) => top[i] * a + under[i] * (1 - a)).concat(1);
  };
  const SKIP = '.art-render, .art-freeze, pre, .cm-wos, .cm-art-pre, .wos-preview, .preview, .chat-avatar, .smoke, [aria-hidden="true"]';
  const PICTURE = /url\(/;
  /** The colours behind el, nearest first; 'picture' when a picture is behind the text. */
  function behind(el) {
    const layers = [];
    for (let e = el; e && e.nodeType === 1; e = e.parentElement) {
      const cs = getComputedStyle(e);
      const img = cs.backgroundImage;
      if (img && img !== 'none') {
        if (PICTURE.test(img) && e !== document.body) return 'picture';
        const g = parse((/(rgba?\([^)]+\))/.exec(img) || [])[1]);
        if (g && g[3] > 0 && e !== document.body) { layers.push(g); if (g[3] >= 1) break; }
      }
      const c = parse(cs.backgroundColor);
      if (c && c[3] > 0) { layers.push(c); if (c[3] >= 1) break; }
      if (cs.borderImageSource && cs.borderImageSource !== 'none' && /fill/.test(cs.borderImageSlice)) return 'picture';
    }
    let base = parse(getComputedStyle(document.body).backgroundColor) || [0, 0, 0, 1];
    base = [base[0], base[1], base[2], 1];
    for (let i = layers.length - 1; i >= 0; i--) base = over(layers[i], base);
    return base;
  }
  window.__contrastAudit = (root = document.body, { min = 4.5 } = {}) => {
    // colours caught half-way through a fade or a transition are not what people read
    for (const a of document.getAnimations()) { try { a.finish(); } catch { /* an endless one */ } }
    const rows = [];
    for (const el of root.querySelectorAll('*')) {
      if (el.closest(SKIP)) continue;
      const own = [...el.childNodes].filter((n) => n.nodeType === 3 && n.textContent.trim()).map((n) => n.textContent.trim()).join(' ');
      if (!own) continue;
      const r = el.getBoundingClientRect();
      if (!r.width || !r.height || r.bottom < 0 || r.top > innerHeight || r.right < 0 || r.left > innerWidth) continue;
      const cs = getComputedStyle(el);
      if (cs.visibility === 'hidden' || cs.display === 'none') continue;
      let op = 1;
      for (let e = el; e && e.nodeType === 1; e = e.parentElement) op *= Number(getComputedStyle(e).opacity);
      if (op < 0.2) continue;
      if (el.closest('[hidden], [disabled], .is-disabled')) continue;
      const bg = behind(el);
      if (bg === 'picture') continue;
      let fg = parse(cs.color);
      if (!fg) continue;
      fg = over([fg[0], fg[1], fg[2], fg[3] * op], bg);
      const k = ratio(fg, bg);
      if (k < min) rows.push({ text: own.slice(0, 40), ratio: Math.round(k * 100) / 100, fg: fg.slice(0, 3).map(Math.round), bg: bg.slice(0, 3).map(Math.round), sel: el.tagName.toLowerCase() + (el.className && typeof el.className === 'string' ? '.' + el.className.trim().split(/\s+/).join('.') : '') });
    }
    return rows;
  };
})();
