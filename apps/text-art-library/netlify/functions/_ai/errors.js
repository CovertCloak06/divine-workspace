// Frostline AI Studio — error type and secret redaction.
//
// Every failure the AI endpoints report goes through AiError so the client gets
// a stable code plus a message a person can act on, and so nothing sensitive
// (API keys, bearer tokens, key-bearing URLs) can leak into a response, a job
// record or a log line.

export const CODES = Object.freeze({
  NOT_CONFIGURED: 'AI_NOT_CONFIGURED',
  BAD_REQUEST: 'AI_BAD_REQUEST',
  LIMIT: 'AI_LIMIT',
  AUTH: 'AI_AUTH',                  // the PROVIDER rejected our key
  MODEL_NOT_FOUND: 'AI_MODEL_NOT_FOUND',
  RATE_LIMIT: 'AI_RATE_LIMIT',
  TIMEOUT: 'AI_TIMEOUT',
  UPSTREAM: 'AI_UPSTREAM',
  BAD_RESPONSE: 'AI_BAD_RESPONSE',
  BLOCKED: 'AI_BLOCKED',            // provider safety filter declined
  TRUNCATED: 'AI_TRUNCATED',
  WORKER: 'AI_WORKER',              // background worker never started / stalled
  NOT_FOUND: 'AI_NOT_FOUND',
  CONFLICT: 'AI_CONFLICT',
  STALE: 'AI_STALE',                // storage has not caught up with the caller's last save yet
});

/* HTTP status the Frostline endpoints answer with for each code. */
export const HTTP_STATUS = Object.freeze({
  AI_NOT_CONFIGURED: 503,
  AI_BAD_REQUEST: 400,
  AI_LIMIT: 429,
  AI_AUTH: 502,
  AI_MODEL_NOT_FOUND: 502,
  AI_RATE_LIMIT: 429,
  AI_TIMEOUT: 504,
  AI_UPSTREAM: 502,
  AI_BAD_RESPONSE: 502,
  AI_BLOCKED: 422,
  AI_TRUNCATED: 502,
  AI_WORKER: 502,
  AI_NOT_FOUND: 404,
  AI_CONFLICT: 409,
  AI_STALE: 503,
});

export class AiError extends Error {
  constructor(code, message, opts = {}) {
    super(message);
    this.name = 'AiError';
    this.code = code;
    this.status = opts.status || null;          // upstream HTTP status, if any
    this.retryable = Boolean(opts.retryable);
    this.retryAfterMs = opts.retryAfterMs || null;
    this.details = opts.details || null;
  }
}

const SECRET_PATTERNS = [
  /AIza[0-9A-Za-z_-]{20,}/g,                       // Google API keys
  /\bsk-[A-Za-z0-9_-]{16,}/g,                      // OpenAI / Anthropic style keys
  /\bBearer\s+[A-Za-z0-9._~+/=-]{10,}/gi,          // bearer tokens
  /([?&](?:key|api_key|apikey|access_token|token)=)[^&\s"']+/gi,
  // Providers often echo a MASKED key back ("sk-proj-********wxyz", "AIza**********1234",
  // "sk-...wxyz"). The mask is theirs, but the beginning and end of a key are still part of it.
  /[A-Za-z0-9_-]{2,}[*\u2022]{4,}[A-Za-z0-9_-]*/g,
  /\b(?:sk|pk|rk)-[A-Za-z0-9_-]{0,12}\.{3}[A-Za-z0-9_-]{2,8}/g,
];

/* Removes known secrets (exact values) and anything shaped like one. */
export function redact(text, secrets = []) {
  let out = String(text == null ? '' : text);
  for (const s of secrets) {
    if (typeof s === 'string' && s.length >= 8) out = out.split(s).join('[redacted]');
  }
  out = out.replace(SECRET_PATTERNS[0], '[redacted]')
    .replace(SECRET_PATTERNS[1], '[redacted]')
    .replace(SECRET_PATTERNS[2], 'Bearer [redacted]')
    .replace(SECRET_PATTERNS[3], '$1[redacted]')
    .replace(SECRET_PATTERNS[4], '[redacted]')
    .replace(SECRET_PATTERNS[5], '[redacted]');
  return out;
}

/* { code, message } safe to store in a job record or send to the browser. */
export function publicError(err, secrets = []) {
  if (err instanceof AiError) {
    return { code: err.code, message: redact(err.message, secrets).slice(0, 500) };
  }
  return { code: CODES.UPSTREAM, message: 'Unexpected error while generating artwork.' };
}

/* Structured log line with no prompt, artwork or credential content. */
export function logEvent(event, fields = {}) {
  try {
    if (process.env.AI_LOG === 'off') return;          // tests keep their output clean
    const safe = {};
    for (const [k, v] of Object.entries(fields)) {
      if (typeof v === 'number' || typeof v === 'boolean' || v == null) safe[k] = v;
      else safe[k] = redact(String(v)).slice(0, 120);
    }
    console.log(JSON.stringify({ ai: event, ...safe }));
  } catch { /* logging must never break a request */ }
}
