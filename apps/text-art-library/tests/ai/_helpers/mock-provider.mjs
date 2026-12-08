// A real HTTP server that behaves like an OpenAI-compatible provider, so the
// adapter is tested over actual sockets (timeouts, Retry-After, bad bodies...).
// Test-only. Nothing here talks to the internet.

import http from 'node:http';

/* handler(record, n) -> { status?, headers?, body?, delayMs? } | undefined
 * record: { method, url, headers, body (parsed JSON or null), raw } */
export async function startMockProvider(handler) {
  const requests = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks).toString('utf8');
    let body = null;
    try { body = raw ? JSON.parse(raw) : null; } catch { /* leave null */ }
    const record = { method: req.method, url: req.url, headers: req.headers, body, raw };
    requests.push(record);
    const reply = (await handler(record, requests.length)) || {};
    if (reply.delayMs) await new Promise((r) => setTimeout(r, reply.delayMs));
    if (res.destroyed || res.writableEnded) return;
    res.writeHead(reply.status || 200, { 'Content-Type': 'application/json', ...(reply.headers || {}) });
    res.end(typeof reply.body === 'string' ? reply.body : JSON.stringify(reply.body === undefined ? {} : reply.body));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}/v1/`,
    port,
    requests,
    close: () => new Promise((resolve) => {
      if (server.closeAllConnections) server.closeAllConnections();
      server.close(() => resolve());
    }),
  };
}

/* A well-formed chat completion carrying `text`. */
export const okReply = (text, extra = {}) => ({
  body: {
    model: 'mock-model',
    choices: [{ index: 0, message: { role: 'assistant', content: text }, finish_reason: 'stop' }],
    usage: { prompt_tokens: 11, completion_tokens: 22 },
    ...extra,
  },
});

/* The JSON object the Studio asks a model for. */
export function artJson(over = {}) {
  return JSON.stringify({
    assistant_message: 'Here you go.',
    title: 'Wolf',
    description: 'A small wolf.',
    category: 'animal',
    tags: ['wolf', 'night'],
    art: '  /\\_/\\\n ( o.o )\n  > ^ <',
    ...over,
  });
}
