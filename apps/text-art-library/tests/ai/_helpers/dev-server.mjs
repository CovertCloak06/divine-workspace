// A local stand-in for Netlify, for browser tests: serves the real app files and
// runs the REAL function files behind /.netlify/functions/<name>.
//
//   - Lambda-style handlers get a Lambda-style event, like on Netlify.
//   - A function whose name ends in "-background" answers 202 at once and keeps
//     running, like Netlify's background functions. So ai-generate's call to
//     ai-worker-background is exercised for real, over HTTP, to this server.
//   - @netlify/blobs is the in-memory stand-in (run with register.mjs), so every
//     write is recorded and tests can see exactly which store was touched.
//
// Test-only. Nothing here touches the internet.

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { fnContext } from './blobs-stand-in.mjs';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.jsx': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json',
  '.woff2': 'font/woff2',
  '.webp': 'image/webp',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};

export async function startDevServer({ root }) {
  const background = [];
  const hits = [];                  // every request path, for "was X ever downloaded?" assertions
  const modules = new Map();

  async function loadFunction(name) {
    if (!/^[a-z0-9-]+$/.test(name)) return null;
    const file = path.join(root, 'netlify', 'functions', `${name}.js`);
    if (!fs.existsSync(file)) return null;
    if (!modules.has(name)) modules.set(name, import(pathToFileURL(file).href));
    return (await modules.get(name)).handler || null;
  }

  async function runFunction(req, res, url, body) {
    const name = url.pathname.slice('/.netlify/functions/'.length);
    const handler = await loadFunction(name);
    if (!handler) { res.writeHead(404, { 'Content-Type': 'application/json' }); res.end('{"error":"not deployed"}'); return; }
    const headers = Object.fromEntries(Object.entries(req.headers).map(([k, v]) => [k.toLowerCase(), String(v)]));
    headers['x-forwarded-proto'] = 'http';        // Netlify always sets this; the test server speaks plain HTTP
    const event = {
      httpMethod: req.method,
      path: url.pathname,
      rawUrl: url.href,
      headers,
      queryStringParameters: Object.fromEntries(url.searchParams),
      body: body.length ? body.toString('utf8') : null,
      isBase64Encoded: false,
    };
    if (name.endsWith('-background')) {
      background.push(fnContext.run(name, () => Promise.resolve(handler(event, {}))).catch(() => {}));
      res.writeHead(202);
      res.end();
      return;
    }
    let out;
    try { out = await fnContext.run(name, () => handler(event, {})); } catch (err) { out = { statusCode: 500, body: JSON.stringify({ error: String(err && err.message ? err.message : err) }) }; }
    res.writeHead(out.statusCode || 200, out.headers || {});
    res.end(out.body || '');
  }

  function serveStatic(res, url) {
    let rel = decodeURIComponent(url.pathname);
    if (rel === '/') rel = '/index.html';
    const file = path.normalize(path.join(root, rel));
    if (!file.startsWith(root) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
      res.writeHead(404);
      res.end('not found');
      return;
    }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    fs.createReadStream(file).pipe(res);
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://local');
      hits.push(`${req.method} ${url.pathname}`);
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = Buffer.concat(chunks);
      if (url.pathname.startsWith('/.netlify/functions/')) await runFunction(req, res, url, body);
      else serveStatic(res, url);
    } catch (err) {
      res.writeHead(500);
      res.end(String(err && err.stack ? err.stack : err));
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}`,
    port,
    hits,
    settle: () => Promise.all(background.splice(0)),
    close: () => new Promise((resolve) => { if (server.closeAllConnections) server.closeAllConnections(); server.close(() => resolve()); }),
  };
}
