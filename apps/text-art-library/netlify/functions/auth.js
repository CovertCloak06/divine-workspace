// Frostline — POST /auth
// Validates the editor password. Source of truth: see _auth.js
// (blob `auth/password` if rotated, env var EDITOR_PASSWORD otherwise).
// Returns { ok: true } on success, 401 on failure.

import { connectLambda } from '@netlify/blobs';
import { checkPassword, clientIp } from './_auth.js';

export const handler = async (event) => {
  // wos47: REQUIRED before the password check reads the blob. Without this,
  // getStore() throws inside _auth.js — which (wos135) now REFUSES every
  // password rather than falling back to the env var.
  connectLambda(event);

  if (event.httpMethod !== 'POST') {
    return { statusCode: 405, body: JSON.stringify({ error: 'Method not allowed' }) };
  }

  let body;
  try { body = JSON.parse(event.body || '{}'); }
  catch { return { statusCode: 400, body: JSON.stringify({ error: 'Bad JSON' }) }; }

  const { ok, limited } = await checkPassword(body.password, { ip: clientIp(event) });
  if (limited) {
    // wos135: too many wrong passwords from this address lately (best-effort, see _auth.js)
    return {
      statusCode: 429,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ error: 'Too many wrong passwords — wait 15 minutes and try again' }),
    };
  }
  if (ok) {
    return {
      statusCode: 200,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ok: true }),
    };
  }
  return {
    statusCode: 401,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ error: 'Wrong password' }),
  };
};
