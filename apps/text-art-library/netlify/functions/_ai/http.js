// Frostline AI Studio — HTTP helpers shared by the ai-* functions.
// Mirrors the conventions of save-art.js: CORS block, json() helper, Bearer auth.

import { verifyRequest } from '../_auth.js';
import { AiError, CODES, HTTP_STATUS, publicError } from './errors.js';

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

/* Public origin of THIS request (not process.env.URL, which is the production
 * URL even on a deploy preview). */
export function requestOrigin(event) {
  const h = event.headers || {};
  const host = h['x-forwarded-host'] || h['X-Forwarded-Host'] || h.host || h.Host;
  const proto = (h['x-forwarded-proto'] || h['X-Forwarded-Proto'] || 'https').split(',')[0].trim();
  if (host) return `${proto}://${host}`;
  return process.env.DEPLOY_URL || process.env.URL || '';
}
