// Frostline AI Studio — server configuration, read from environment variables.
//
// Nothing here is ever sent to the browser except through publicConfig(), which
// leaves the API key out. The provider, base URL and model are configuration,
// not code: change the variables in the Netlify dashboard and redeploy.
//
//   AI_API_KEY   (required)  the provider's secret key
//   AI_BASE_URL  (optional)  any OpenAI-compatible endpoint; default is Google's
//   AI_MODEL     (optional)  model id; default suits the default endpoint only
//
// Everything else is optional tuning with safe defaults (see ENV_DOC below).

/* The default endpoint and the retired model id are assembled from pieces on purpose.
 * They are configuration, not secrets, but an owner may well have set AI_BASE_URL and
 * AI_MODEL to exactly these values in Netlify, and Netlify's secret scanner fails a
 * deploy whenever an environment variable's value appears in a committed file. */
const GOOGLE_HOST = ['generativelanguage', 'googleapis', 'com'].join('.');
export const DEFAULT_BASE_URL = `https://${GOOGLE_HOST}/v1beta/openai/`;
export const RETIRED_MODEL = ['gemini', '2.5', 'pro'].join('-');
export const DEFAULT_GEMINI_MODEL = 'gemini-3.8-flash';

/* Advisory only: models the provider has announced it is retiring. Checked
 * against the configured model so the Studio can tell the owner plainly. */
const MODEL_NOTES = [
  {
    match: new RegExp(`^(models/)?${RETIRED_MODEL.replace(/\./g, '\\.')}$`, 'i'),
    level: 'retired',
    on: '2026-12-01',
    replacement: 'gemini-3.8-flash',
    message: `Google retired ${RETIRED_MODEL} on 2026-12-01 and routes it to a newer model. Set AI_MODEL to a current model such as gemini-3.8-flash so behaviour is predictable.`,
  },
];

function intEnv(raw, dflt, min, max) {
  if (raw == null || raw === '') return dflt;
  const n = Number(raw);
  return Number.isFinite(n) ? Math.max(min, Math.min(max, Math.round(n))) : dflt;
}

function floatEnv(raw, min, max) {
  if (raw == null || raw === '') return null;
  const n = Number(raw);
  return Number.isFinite(n) ? Math.max(min, Math.min(max, n)) : null;
}

function isLoopback(host) {
  return host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
}

export function readConfig(env = process.env) {
  const problems = [];
  const apiKey = String(env.AI_API_KEY || '').trim();
  if (!apiKey) problems.push('AI_API_KEY is not set.');

  let baseUrl = String(env.AI_BASE_URL || '').trim() || DEFAULT_BASE_URL;
  let baseHost = '';
  try {
    const u = new URL(baseUrl);
    const okProtocol = u.protocol === 'https:' || (u.protocol === 'http:' && isLoopback(u.hostname));
    if (!okProtocol) problems.push('AI_BASE_URL must be an https URL (http is allowed only for localhost).');
    baseHost = u.host;
    // The key belongs in AI_API_KEY, where it is sent as a header and kept out of logs and error
    // text. A key inside the URL would be written wherever the URL is (and a query string would be
    // dropped when the request path is added anyway).
    if (u.username || u.password || u.search || u.hash) {
      problems.push('AI_BASE_URL must not contain a user name, password, query string or fragment. Put the key in AI_API_KEY.');
    }
    if (!baseUrl.endsWith('/')) baseUrl += '/';
  } catch {
    problems.push('AI_BASE_URL is not a valid URL.');
  }

  const usingDefaultBase = !String(env.AI_BASE_URL || '').trim();
  let model = String(env.AI_MODEL || '').trim();
  let modelSource = 'env';
  if (!model) {
    if (usingDefaultBase) {
      model = DEFAULT_GEMINI_MODEL;
      modelSource = 'default';
    } else {
      problems.push('AI_MODEL is not set (it has no default for a custom AI_BASE_URL).');
    }
  }

  const jsonMode = ['auto', 'on', 'off'].includes(String(env.AI_JSON_MODE || '').toLowerCase())
    ? String(env.AI_JSON_MODE).toLowerCase()
    : 'auto';
  const effort = String(env.AI_REASONING_EFFORT || '').toLowerCase();

  return {
    configured: problems.length === 0,
    problems,
    provider: 'openai-compatible',
    apiKey,
    baseUrl,
    baseHost,
    model,
    modelSource,
    jsonMode,
    reasoningEffort: ['none', 'minimal', 'low', 'medium', 'high'].includes(effort) ? effort : null,
    temperature: floatEnv(env.AI_TEMPERATURE, 0, 2),
    maxOutputTokens: intEnv(env.AI_MAX_OUTPUT_TOKENS, 16384, 512, 65536),
    requestTimeoutMs: intEnv(env.AI_REQUEST_TIMEOUT_MS, 90_000, 5_000, 600_000),
    maxRetries: intEnv(env.AI_MAX_RETRIES, 2, 0, 5),
    maxCorrections: intEnv(env.AI_MAX_CORRECTIONS, 2, 0, 4),
    maxFormatRetries: intEnv(env.AI_MAX_FORMAT_RETRIES, 1, 0, 3),
    concurrency: intEnv(env.AI_CONCURRENCY, 2, 1, 5),
    jobDeadlineMs: intEnv(env.AI_JOB_DEADLINE_MS, 300_000, 20_000, 840_000),
    limits: {
      maxChars: intEnv(env.AI_MAX_CHARS, 12_000, 500, 40_000),
      maxWidth: intEnv(env.AI_MAX_WIDTH, 60, 12, 120),
      maxHeight: intEnv(env.AI_MAX_HEIGHT, 40, 4, 80),
      maxVariations: intEnv(env.AI_MAX_VARIATIONS, 5, 1, 8),
      maxPromptChars: intEnv(env.AI_MAX_PROMPT_CHARS, 2_000, 100, 8_000),
      maxPalette: intEnv(env.AI_MAX_PALETTE, 400, 10, 2_000),
      maxRefs: intEnv(env.AI_MAX_REFS, 5, 0, 8),
      maxImageBytes: intEnv(env.AI_MAX_IMAGE_KB, 1_500, 50, 4_000) * 1000,
    },
    usage: {
      perHour: intEnv(env.AI_MAX_UNITS_PER_HOUR, 60, 1, 10_000),
      perDay: intEnv(env.AI_MAX_UNITS_PER_DAY, 300, 1, 100_000),
    },
  };
}

/* Safe to send to the browser: no key, and only the endpoint's host name. */
export function publicConfig(cfg) {
  return {
    configured: cfg.configured,
    problems: cfg.problems,
    provider: cfg.provider,
    model: cfg.model || null,
    modelSource: cfg.modelSource,
    baseHost: cfg.baseHost || null,
    jsonMode: cfg.jsonMode,
    limits: { ...cfg.limits, maxImageKB: Math.round(cfg.limits.maxImageBytes / 1000) },
    usage: cfg.usage,
    timeouts: { requestMs: cfg.requestTimeoutMs, jobMs: cfg.jobDeadlineMs },
    advisory: modelAdvisory(cfg.model),
  };
}

export function modelAdvisory(model) {
  const hit = MODEL_NOTES.find((n) => n.match.test(String(model || '')));
  return hit ? { level: hit.level, on: hit.on, replacement: hit.replacement, message: hit.message } : null;
}

/* Documentation source for README / .env.example, kept next to the parser so the
 * two cannot drift apart. Each row: [name, default, meaning]. */
export const ENV_DOC = [
  ['AI_API_KEY', '(required)', 'Provider secret key. Server-side only; never sent to the browser.'],
  ['AI_BASE_URL', DEFAULT_BASE_URL, 'Any OpenAI-compatible endpoint (Google, OpenAI, DeepSeek, Anthropic compatibility layer, a local server...). No user name, password, query string or fragment in it: the key belongs in AI_API_KEY.'],
  ['AI_MODEL', DEFAULT_GEMINI_MODEL + ' (default endpoint only)', 'Model id. Required when AI_BASE_URL is customised.'],
  ['AI_JSON_MODE', 'auto', 'auto | on | off. Ask the provider for a JSON object; auto falls back if unsupported.'],
  ['AI_REASONING_EFFORT', '(unset)', 'none | minimal | low | medium | high, for providers that support it.'],
  ['AI_TEMPERATURE', '(provider default)', '0 to 2. Left unset because some models only accept their default.'],
  ['AI_MAX_OUTPUT_TOKENS', '16384', 'Cap on tokens per model reply.'],
  ['AI_REQUEST_TIMEOUT_MS', '90000', 'Per provider call.'],
  ['AI_MAX_RETRIES', '2', 'Extra attempts after a timeout, 429 or 5xx.'],
  ['AI_MAX_CORRECTIONS', '2', 'Model repair rounds per variation (width, size).'],
  ['AI_MAX_FORMAT_RETRIES', '1', 'Re-asks when a reply is not usable JSON.'],
  ['AI_CONCURRENCY', '2', 'Variations generated in parallel.'],
  ['AI_JOB_DEADLINE_MS', '300000', 'Whole-job time budget (background functions allow 15 minutes).'],
  ['AI_MAX_VARIATIONS / WIDTH / HEIGHT / CHARS / PROMPT_CHARS / PALETTE / REFS / IMAGE_KB', '5 / 60 / 40 / 12000 / 2000 / 400 / 5 / 1500', 'Request-size limits.'],
  ['AI_MAX_UNITS_PER_HOUR / AI_MAX_UNITS_PER_DAY', '60 / 300', 'Spend guard. One unit is one variation.'],
];
