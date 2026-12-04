// Release hygiene for the AI Studio. No browser: these read the repository files.
//   - the version is consistent everywhere an update depends on it
//   - the service worker caches only files that exist
//   - the Studio stays removable and cannot reach a secret from the browser
//   - nothing in the repo looks like a credential (Netlify's smart secret scanning
//     fails a deploy on those, which already cost us one preview deploy)

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const read = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const exists = (rel) => fs.existsSync(path.join(ROOT, rel));
const walk = (dir, out = []) => {
  for (const e of fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true })) {
    const rel = `${dir}/${e.name}`;
    if (e.isDirectory()) { if (e.name !== 'node_modules') walk(rel, out); } else out.push(rel);
  }
  return out;
};

test('the version is the same in version.json, app.js, the script tags and the service-worker cache', () => {
  const v = JSON.parse(read('version.json')).version;
  assert.match(v, /^wos\d+$/);
  assert.equal(read('app.js').match(/const APP_VERSION = '([^']+)'/)[1], v, 'app.js APP_VERSION');
  const html = read('index.html');
  assert.equal(html.match(/<script src="app\.js\?v=([^"]+)"/)[1], v, 'app.js ?v=');
  assert.equal(html.match(/<script src="ai\/host\.js\?v=([^"]+)"/)[1], v, 'ai/host.js ?v=');
  // The app's auto-update self-heal (inline script in index.html) reads the RUNNING build from the
  // stylesheet link and compares it with version.json. If they differ, every fresh session wipes the
  // service worker and caches and reloads. So the stylesheet link must carry the release version too.
  assert.equal(html.match(/<link rel="stylesheet" href="style\.css\?v=([^"]+)"/)[1], v, 'style.css ?v= (read by the self-heal)');
  assert.match(read('sw.js').match(/const CACHE = '([^']+)'/)[1], new RegExp(`^frostline-v\\d+-${v}$`), 'service worker cache name');
});

test('every file the service worker pre-caches exists, and the bridge is among them', () => {
  const shell = read('sw.js').match(/const SHELL = \[([\s\S]*?)\];/)[1].match(/'([^']+)'/g).map((s) => s.slice(1, -1));
  assert.ok(shell.length > 10);
  for (const url of shell) {
    const rel = url === '/' ? 'index.html' : url.slice(1);
    assert.ok(exists(rel), `${url} is listed in the service worker but missing on disk`);
  }
  assert.ok(shell.includes('/ai/host.js'));
  assert.ok(!shell.some((u) => u.startsWith('/ai/') && u !== '/ai/host.js'), 'the Studio itself is NOT pre-cached: it loads (and caches) on first use');
});

test('the Studio plugs into the page in exactly two places, and the bridge loads after the app', () => {
  const html = read('index.html');
  assert.equal((html.match(/id="drawer-ai-btn"/g) || []).length, 1);
  assert.match(html, /<button type="button" id="drawer-ai-btn" class="drawer-drafts-cta" hidden>/, 'hidden until the bridge shows it to an editor');
  assert.equal((html.match(/<script src="ai\/host\.js/g) || []).length, 1);
  assert.ok(html.indexOf('<script src="ai/host.js') > html.indexOf('<script src="app.js?v='), 'host.js must run after app.js defines what it reads');
  assert.ok(!/ai\/studio\./.test(html), 'the Studio files are never referenced by the page itself');
});

test('removable: nothing outside the AI Studio\'s own files refers to it', () => {
  const outside = ['app.js', 'style.css', 'art.js', 'palette-data.js', 'sw.js', 'netlify.toml', 'netlify/functions/save-art.js', 'netlify/functions/get-art.js', 'netlify/functions/_auth.js'];
  for (const f of outside) {
    const text = read(f);
    assert.ok(!/frostline-ai|FrostlineHost|ai-library|ai-generate|ai-worker/.test(text), `${f} must not depend on the AI Studio`);
  }
});

test('the browser cannot reach a secret: no client file knows provider hosts, keys or process.env', () => {
  const client = ['index.html', 'app.js', ...walk('ai').filter((f) => f.endsWith('.js') || f.endsWith('.css'))];
  for (const f of client) {
    const text = read(f);
    assert.ok(!/process\.env/.test(text), `${f} reads process.env`);
    assert.ok(!/generativelanguage\.googleapis\.com|api\.openai\.com|api\.anthropic\.com|deepseek\.com/.test(text), `${f} names an AI provider host`);
    assert.ok(!/apiKey|api_key|AIza/.test(text), `${f} mentions a provider key`);
  }
});

test('only the bridge talks to the network: every other Studio file goes through host.post', () => {
  for (const f of walk('ai').filter((x) => x.endsWith('.js'))) {
    const text = read(f).replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    if (f === 'ai/host.js') { assert.match(text, /fetch\(/); continue; }
    assert.ok(!/\bfetch\(|XMLHttpRequest|WebSocket|sendBeacon/.test(text), `${f} makes its own network request`);
  }
});

test('local storage holds no credentials: the Studio never writes to it', () => {
  for (const f of walk('ai').filter((x) => x.endsWith('.js'))) {
    assert.ok(!/localStorage|sessionStorage|indexedDB|document\.cookie/.test(read(f)), `${f} touches browser storage`);
  }
});

test('the function folder: _ai holds helpers only, so Netlify does not publish it as a function', () => {
  const files = fs.readdirSync(path.join(ROOT, 'netlify/functions/_ai'));
  assert.ok(files.length >= 8);
  assert.ok(!files.includes('index.js') && !files.includes('_ai.js'), 'a main file would turn the folder into a function');
  const top = fs.readdirSync(path.join(ROOT, 'netlify/functions')).filter((f) => /^ai-.*\.js$/.test(f)).sort();
  assert.deepEqual(top, ['ai-generate.js', 'ai-library.js', 'ai-refine.js', 'ai-worker-background.js']);
  for (const f of top) assert.match(read(`netlify/functions/${f}`), /export const handler\b/, `${f} must export a handler`);
});

test('no credential-shaped literal sits in a committed file (Netlify fails deploys on those)', () => {
  const patterns = [
    /AIza[0-9A-Za-z_-]{20,}/,                                    // Google API key
    /\bsk-[A-Za-z0-9_-]{16,}/,                                   // OpenAI / Anthropic style key
    /\bghp_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}/,     // GitHub tokens
    /Bearer [A-Za-z0-9._-]{16,}/,                                // a real-looking bearer token
    /[?&](?:key|api_key|token)=[A-Za-z0-9_-]{16,}/,              // key in a URL
    /(?:KEY|SECRET|TOKEN|PASSWORD)[A-Za-z_]*\s*[:=]\s*['"][A-Za-z0-9_+/-]{20,}['"]/,   // NAME = 'long random-looking value'
  ];
  const files = [...walk('ai'), ...walk('netlify'), ...walk('tests'), 'index.html', 'app.js', 'sw.js', 'netlify.toml', 'package.json']
    .filter((f) => /\.(js|mjs|cjs|json|html|css|toml|md|env|example)$/.test(f) && !f.includes('package-lock'));
  const hits = [];
  for (const f of files) {
    read(f).split('\n').forEach((line, i) => {
      if (patterns.some((p) => p.test(line))) hits.push(`${f}:${i + 1}: ${line.trim().slice(0, 90)}`);
    });
  }
  assert.deepEqual(hits, [], 'build these fakes at runtime instead:\n' + hits.join('\n'));
});

/* A replica of Netlify's "smart detection" (@netlify/build, plugins_core/secrets_scanning): a quote
 * or "=" followed by a known key prefix and at least 12 more characters, accepted when the token's
 * Shannon entropy is at least 4.5 bits per character. It fails a deploy on a hit, and it caused the one
 * failed preview of this feature (a fake key in a test helper). */
const PREFIXES = ['aws_', 'asia', 'akia', 'aida', 'ar0a', 'apka', 'abia', 'asca', 'xoxb-', 'xwfp-', 'xoxp-', 'xapp-', 'aiza', 'ya29', 'nf_',
  'ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'github_pat_', 'shpss_', 'shpat_', 'shpca_', 'shppa_', 'sq0atp-', 'sk_', 'pat_', 'sk-', 'db_',
  'api_', 'secret_', 'auth_', 'access_', 'twilio_', '-----begin', 'ls0tls1crudjtib'];
const LIKELY_SECRET = new RegExp(`(?:["'\`]|[=]) *(?<token>(?<prefix>${PREFIXES.map((x) => x.replace(/[$*+?.()|[\]{}]/g, '\\$&')).join('|')})[a-zA-Z0-9-]{12}[a-zA-Z0-9-]*?)(?:["'\`]|$)`, 'gi');
const entropy = (s) => {
  const f = new Map();
  for (const c of s) f.set(c, (f.get(c) || 0) + 1);
  let h = 0;
  for (const n of f.values()) h -= (n / s.length) * Math.log2(n / s.length);
  return h;
};
const smartDetectionHits = (text) => [...text.matchAll(LIKELY_SECRET)].filter((m) => entropy(m.groups.token) >= 4.5).map((m) => m.groups.token);

test('Netlify smart secret detection (replica of its rule) finds nothing anywhere in the app', () => {
  const hits = [];
  const skip = (rel) => /^(node_modules|\.git)\//.test(rel);
  const all = (dir) => fs.readdirSync(path.join(ROOT, dir || '.'), { withFileTypes: true }).flatMap((e) => {
    const rel = dir ? `${dir}/${e.name}` : e.name;
    if (skip(`${rel}/`)) return [];
    return e.isDirectory() ? all(rel) : [rel];
  });
  for (const f of all('')) {
    let text;
    try { text = read(f); } catch { continue; }
    for (const token of smartDetectionHits(text)) hits.push(`${f}: ${token.slice(0, 40)}`);
  }
  assert.deepEqual(hits, [], `Netlify would fail the deploy:\n${hits.join('\n')}`);
});

test('the replica really does flag what failed the deploy (so the check above has teeth)', () => {
  const fake = ['AI', 'zaSy', 'TESTKEY1234567890abcdefghijkl'].join('');
  assert.equal(smartDetectionHits(`export const KEY = '${fake}';`).length, 1);
  assert.equal(smartDetectionHits(`const x = "${['g', 'hp_', 'Qw7ErTy2UiOp9AsDf3GhJk5LzXc8VbNm1'].join('')}"`).length, 1);
  assert.equal(smartDetectionHits(`const x = "${['s', 'k-', 'abcdefghijklmnopqrstuv'].join('')}"`).length, 0, 'an alphabet run falls just under the entropy threshold (4.48 < 4.5)');
  assert.equal(smartDetectionHits(`const x = 'api_${'a'.repeat(30)}'`).length, 0, 'low entropy is not flagged');
  assert.equal(smartDetectionHits(`const label = 'frostline:cache:v2'`).length, 0, 'ordinary strings are not flagged');
});

test('no file contains the exact values an owner is told to set in Netlify (a scanner would fail the deploy)', () => {
  // Assembled here for the same reason the sources assemble them.
  const model = ['gemini', '2.5', 'pro'].join('-');
  const endpoint = `${['generativelanguage', 'googleapis', 'com'].join('.')}/v1beta/openai`;
  const hits = [];
  const files = [...walk('ai'), ...walk('netlify'), ...walk('tests'), 'index.html', 'app.js', 'sw.js', 'netlify.toml', 'package.json', 'README.md', '.env.example'].filter((f) => exists(f) && /\.(js|mjs|json|html|css|toml|md|example)$|\.env/.test(f));
  for (const f of files) {
    const text = read(f);
    if (text.includes(model)) hits.push(`${f} contains the retired model id`);
    if (text.includes(endpoint)) hits.push(`${f} contains the default endpoint`);
  }
  assert.deepEqual(hits, [], hits.join('\n'));
});

test('no raw invisible characters in the Studio sources (they hide in diffs and break regexes)', () => {
  const bad = [];
  for (const f of [...walk('ai'), ...walk('netlify/functions/_ai'), ...walk('tests/ai'), ...walk('tests/ui')].filter((x) => /\.(js|mjs|css)$/.test(x))) {
    read(f).split('\n').forEach((line, i) => {
      for (const ch of line) {
        const cp = ch.codePointAt(0);
        const invisible = cp === 0xa0 || cp === 0xad || cp === 0x2800 || (cp >= 0x2000 && cp <= 0x200f) || (cp >= 0x2028 && cp <= 0x202f) || cp === 0xfeff || (cp >= 0xe000 && cp <= 0xf8ff);
        if (invisible) bad.push(`${f}:${i + 1}: U+${cp.toString(16).toUpperCase()}`);
      }
    });
  }
  assert.deepEqual(bad, [], bad.join('\n'));
});
