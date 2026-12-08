// Frostline AI Studio — HTTP helpers shared by the ai-* functions.
// Mirrors the conventions of save-art.js: CORS block, json() helper, Bearer auth.

import { verifyRequest } from '../_auth.js';
import { AiError, CODES, HTTP_STATUS, publicError, redact, logEvent } from './errors.js';

export const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type',
};

export const MAX_BODY_BYTES = 4 * 1024 * 1024;

export const json = (statusCode, obj) => ({
  statusCode,
  headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...CORS },
  body: JSON.stringify(obj),
});

/* Error response in the shape the Studio client reads: { error, message, ... }. */
export function errorResponse(err, secrets = []) {
  if (err instanceof AiError) {
    const pub = publicError(err, secrets);
    const body = { ok: false, error: pub.code, message: pub.message };
    if (err.details) body.details = err.details;
    if (err.retryAfterMs) body.retryAfterSec = Math.ceil(err.retryAfterMs / 1000);
    return json(HTTP_STATUS[pub.code] || 500, body);
  }
  // Not one of ours: say so in the logs (code and a short redacted message, never content).
  logEvent('unexpected_error', { message: redact(err && err.message ? err.message : err, secrets).slice(0, 160) });
  return json(500, { ok: false, error: CODES.UPSTREAM, message: 'Unexpected server error.' });
}

/* Handles the boilerplate every endpoint needs. Returns { response } to send
 * immediately, or { body } once the caller is authenticated and the JSON parsed. */
export async function gate(event, { method = 'POST', auth = true } = {}) {
  if (event.httpMethod === 'OPTIONS') return { response: { statusCode: 204, headers: CORS } };
  if (event.httpMethod !== method) return { response: json(405, { ok: false, error: 'METHOD', message: 'Method not allowed' }) };
  if (auth && !(await verifyRequest(event))) {
    return { response: json(401, { ok: false, error: 'UNAUTHORIZED', message: 'Unauthorized' }) };
  }
  const raw = event.body || '';
  const size = event.isBase64Encoded ? Math.floor((raw.length * 3) / 4) : Buffer.byteLength(raw);
  if (size > MAX_BODY_BYTES) {
    return { response: json(413, { ok: false, error: 'TOO_LARGE', message: 'Request body is too large.' }) };
  }
  let body;
  try {
    const text = event.isBase64Encoded ? Buffer.from(raw, 'base64').toString('utf8') : raw;
    body = JSON.parse(text || '{}');
  } catch {
    return { response: json(400, { ok: false, error: CODES.BAD_REQUEST, message: 'Bad JSON' }) };
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { response: json(400, { ok: false, error: CODES.BAD_REQUEST, message: 'Expected a JSON object' }) };
  }
  return { body };
}

const HOST_RE = /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:\d{1,5})?$/i;
const LOOPBACK_RE = /^(localhost|127\.0\.0\.1)(:\d+)?$/i;

/* The origin this request arrived on, so the worker is started on the SAME deploy
 * (on a preview that is the preview, not production). Only the Host header is used:
 * the platform routes by it, so a caller cannot point it somewhere else. X-Forwarded-*
 * headers are deliberately ignored because a client can send those, and this URL is
 * where the worker's single-use token is posted. The host must also be a plain host
 * name (no path, query, fragment or credentials). The scheme is https, except for
 * loopback where local development speaks plain http. */
export function requestOrigin(event, env = process.env) {
  const h = event.headers || {};
  const host = String(h.host || h.Host || '').trim();
  if (host.length <= 255 && HOST_RE.test(host)) {
    const loopback = LOOPBACK_RE.test(host);
    const forwarded = String(h['x-forwarded-proto'] || h['X-Forwarded-Proto'] || '').split(',')[0].trim().toLowerCase();
    return `${loopback && forwarded !== 'https' ? 'http' : 'https'}://${host}`;
  }
  const own = env.DEPLOY_PRIME_URL || env.DEPLOY_URL || env.URL || '';
  try { return own ? new URL(own).origin : ''; } catch { return ''; }
}
