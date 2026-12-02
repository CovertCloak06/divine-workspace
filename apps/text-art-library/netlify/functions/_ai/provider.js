// Frostline AI Studio — provider adapter.
//
// One interface, one implementation today: any OpenAI-compatible
// /chat/completions endpoint. That covers Google Gemini's compatibility layer
// (the default), OpenAI, DeepSeek, Anthropic's compatibility endpoint and local
// servers (Ollama, LM Studio, llama.cpp). Nothing here knows which one it is
// talking to: provider, base URL and model all come from configuration.
//
// To add a native (non OpenAI-shaped) provider, write a factory returning the
// same { name, model, chat(), listModels(), checkModel() } and register it in
// REGISTRY below. The engine only ever calls that interface.
//
// Guarantees: every call has a timeout; failures are retried a bounded number of
// times with exponential backoff and honour Retry-After; every error is an
// AiError with a stable code; secrets are redacted from everything we surface.

import { AiError, CODES, redact, logEvent } from './errors.js';

const USER_AGENT = 'Frostline-AI-Studio/1';   // generic on purpose: no personal details
const MAX_BACKOFF_MS = 8_000;
const MAX_RETRY_AFTER_MS = 20_000;

const defaultSleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function endpoint(base, path) {
  return new URL(path, base.endsWith('/') ? base : `${base}/`).toString();
}

/* The text of an upstream error body. Handles {error:{message}}, a bare string
 * error, a message field, and Google's habit of wrapping the object in an array. */
export function upstreamMessage(text) {
  let data = null;
  try { data = JSON.parse(text); } catch { /* plain text body */ }
  const first = Array.isArray(data) ? data[0] : data;
  let msg = '';
  if (first && typeof first === 'object') {
    const e = first.error !== undefined ? first.error : first;
    msg = typeof e === 'string' ? e : (e && (e.message || e.detail || e.error_description)) || '';
  }
  if (!msg) msg = String(text || '');
  return msg.replace(/\s+/g, ' ').trim().slice(0, 300);
}

function parseRetryAfter(value) {
  if (!value) return null;
  const secs = Number(value);
  if (Number.isFinite(secs)) return Math.max(0, Math.min(MAX_RETRY_AFTER_MS, secs * 1000));
  const when = Date.parse(value);
  return Number.isFinite(when) ? Math.max(0, Math.min(MAX_RETRY_AFTER_MS, when - Date.now())) : null;
}

function classify(status, detail, retryAfterMs, model) {
  const tail = detail ? ` The provider said: ${detail}` : '';
  if (status === 401 || status === 403) {
    return new AiError(CODES.AUTH, `The AI provider rejected the API key (HTTP ${status}). Check AI_API_KEY.${tail}`, { status });
  }
  if (status === 404) {
    return new AiError(CODES.MODEL_NOT_FOUND, `The AI provider could not find the model "${model}" or the endpoint (HTTP 404). Check AI_MODEL and AI_BASE_URL.${tail}`, { status });
  }
  if (status === 429) {
    return new AiError(CODES.RATE_LIMIT, `The AI provider is rate limiting requests (HTTP 429).${tail}`, { status, retryable: true, retryAfterMs });
  }
  if (status === 408 || status >= 500) {
    return new AiError(CODES.UPSTREAM, `The AI provider had a problem (HTTP ${status}).${tail}`, { status, retryable: true, retryAfterMs });
  }
  if (status === 413) {
    return new AiError(CODES.BAD_REQUEST, `The request was too large for the AI provider (HTTP 413).${tail}`, { status });
  }
  if (status >= 400) {
    return new AiError(CODES.BAD_REQUEST, `The AI provider rejected the request (HTTP ${status}).${tail}`, { status });
  }
  return new AiError(CODES.UPSTREAM, `Unexpected response from the AI provider (HTTP ${status}).${tail}`, { status });
}

function readChoice(data) {
  const choice = data && Array.isArray(data.choices) ? data.choices[0] : null;
  const message = choice && choice.message;
  let text = '';
  if (message && typeof message.content === 'string') text = message.content;
  else if (message && Array.isArray(message.content)) {
    text = message.content.map((p) => (typeof p === 'string' ? p : (p && p.text) || '')).join('');
  }
  const finish = choice ? (choice.finish_reason || choice.finishReason || null) : null;
  return { text, finish };
}

function createOpenAICompatible(cfg, deps = {}) {
  const fetchImpl = deps.fetchImpl || ((...args) => globalThis.fetch(...args));
  const sleep = deps.sleep || defaultSleep;
  const random = deps.random || Math.random;
  const now = deps.now || Date.now;
  const secrets = [cfg.apiKey];
  const state = { jsonUnsupported: false };

  const headers = () => ({
    'Content-Type': 'application/json',
    Accept: 'application/json',
    'User-Agent': USER_AGENT,
    ...(cfg.apiKey ? { Authorization: `Bearer ${cfg.apiKey}` } : {}),
  });

  /* One HTTP exchange with its own timeout. Throws AiError. */
  async function exchange(url, init, { timeoutMs, signal }) {
    const ctrl = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; ctrl.abort(); }, timeoutMs);
    const onAbort = () => ctrl.abort();
    if (signal) {
      if (signal.aborted) ctrl.abort();
      else signal.addEventListener('abort', onAbort, { once: true });
    }
    try {
      const res = await fetchImpl(url, { ...init, signal: ctrl.signal });
      const text = await res.text();
      return { status: res.status, text, headers: res.headers };
    } catch (err) {
      if (timedOut) {
        throw new AiError(CODES.TIMEOUT, `The AI provider did not answer within ${Math.round(timeoutMs / 1000)} seconds.`, { retryable: true });
      }
      if (signal && signal.aborted) {
        throw new AiError(CODES.TIMEOUT, 'The job ran out of time before the AI provider answered.');
      }
      throw new AiError(CODES.UPSTREAM, `Could not reach the AI provider: ${redact(err && err.message ? err.message : err, secrets).slice(0, 160)}`, { retryable: true });
    } finally {
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
    }
  }

  async function once(messages, { json, maxTokens, timeoutMs, signal }) {
    const body = {
      model: cfg.model,
      messages,
      stream: false,
      max_tokens: maxTokens,
    };
    if (cfg.temperature != null) body.temperature = cfg.temperature;
    if (cfg.reasoningEffort) body.reasoning_effort = cfg.reasoningEffort;
    if (json) body.response_format = { type: 'json_object' };

    const started = now();
    const res = await exchange(endpoint(cfg.baseUrl, 'chat/completions'), {
      method: 'POST', headers: headers(), body: JSON.stringify(body),
    }, { timeoutMs, signal });
    logEvent('provider.call', { status: res.status, ms: now() - started, json });

    if (res.status < 200 || res.status >= 300) {
      throw classify(res.status, redact(upstreamMessage(res.text), secrets), parseRetryAfter(res.headers && res.headers.get && res.headers.get('retry-after')), cfg.model);
    }
    let data;
    try { data = JSON.parse(res.text); } catch {
      throw new AiError(CODES.BAD_RESPONSE, 'The AI provider returned something that was not JSON.', { retryable: true });
    }
    const { text, finish } = readChoice(data);
    if (!text.trim()) {
      if (finish === 'content_filter' || finish === 'safety') {
        throw new AiError(CODES.BLOCKED, 'The AI provider declined to answer this request (safety filter). Try rewording it.');
      }
      if (finish === 'length') {
        throw new AiError(CODES.TRUNCATED, 'The model ran out of output tokens before it finished. Raise AI_MAX_OUTPUT_TOKENS or ask for something simpler.');
      }
      throw new AiError(CODES.BAD_RESPONSE, 'The AI provider returned an empty answer.', { retryable: true });
    }
    const u = data.usage || {};
    return {
      text,
      finishReason: finish,
      model: typeof data.model === 'string' ? data.model : cfg.model,
      usage: {
        promptTokens: Number(u.prompt_tokens) || 0,
        completionTokens: Number(u.completion_tokens) || 0,
      },
    };
  }

  return {
    name: 'openai-compatible',
    model: cfg.model,

    /* messages: OpenAI chat messages. Returns { text, finishReason, model, usage, attempts }.
     * opts: { signal, timeoutMs, maxRetries, maxTokens, json, deadlineAt } */
    async chat(messages, opts = {}) {
      const timeoutMs = opts.timeoutMs || cfg.requestTimeoutMs;
      const maxRetries = opts.maxRetries == null ? cfg.maxRetries : opts.maxRetries;
      const maxTokens = opts.maxTokens || cfg.maxOutputTokens;
      let json = opts.json !== false && cfg.jsonMode !== 'off' && !(cfg.jsonMode === 'auto' && state.jsonUnsupported);
      let attempt = 0;
      let downgraded = false;
      for (;;) {
        if (opts.signal && opts.signal.aborted) {
          throw new AiError(CODES.TIMEOUT, 'The job ran out of time before the AI provider answered.');
        }
        try {
          const out = await once(messages, { json, maxTokens, timeoutMs, signal: opts.signal });
          return { ...out, attempts: attempt + 1 };
        } catch (err) {
          if (!(err instanceof AiError)) {
            throw new AiError(CODES.UPSTREAM, 'Unexpected error talking to the AI provider.', { retryable: false });
          }
          // Provider does not understand response_format: drop it once, for free.
          if (err.code === CODES.BAD_REQUEST && json && cfg.jsonMode === 'auto' && !downgraded
              && /response_format|json_object|json mode|json schema/i.test(err.message)) {
            downgraded = true;
            json = false;
            state.jsonUnsupported = true;
            continue;
          }
          if (!err.retryable || attempt >= maxRetries) throw err;
          const backoff = Math.min(MAX_BACKOFF_MS, 500 * 2 ** attempt) * (0.5 + random() * 0.5);
          const wait = Math.max(err.retryAfterMs || 0, backoff);
          if (opts.deadlineAt && now() + wait >= opts.deadlineAt) throw err;   // not worth waiting
          attempt += 1;
          await sleep(wait);
        }
      }
    },

    /* GET /models. Returns { ids } with any "models/" prefix removed. */
    async listModels(opts = {}) {
      const res = await exchange(endpoint(cfg.baseUrl, 'models'), { method: 'GET', headers: headers() }, {
        timeoutMs: opts.timeoutMs || 15_000, signal: opts.signal,
      });
      if (res.status < 200 || res.status >= 300) {
        throw classify(res.status, redact(upstreamMessage(res.text), secrets), null, cfg.model);
      }
      let data;
      try { data = JSON.parse(res.text); } catch {
        throw new AiError(CODES.BAD_RESPONSE, 'The AI provider returned an unreadable model list.');
      }
      const list = Array.isArray(data) ? data : (data && (data.data || data.models)) || [];
      const ids = list
        .map((m) => (typeof m === 'string' ? m : m && (m.id || m.name)))
        .filter((s) => typeof s === 'string' && s)
        .map((s) => s.replace(/^models\//, ''));
      return { ids };
    },

    /* Is the configured model offered by the provider? listed === null means the
     * provider has no usable /models endpoint, so nothing can be concluded. */
    async checkModel(opts = {}) {
      try {
        const { ids } = await this.listModels(opts);
        const wanted = String(cfg.model).replace(/^models\//, '');
        return { reachable: true, listed: ids.includes(wanted), count: ids.length, sample: ids.slice(0, 12) };
      } catch (err) {
        if (err instanceof AiError && (err.code === CODES.AUTH)) {
          return { reachable: true, listed: null, error: { code: err.code, message: redact(err.message, secrets) } };
        }
        if (err instanceof AiError && (err.code === CODES.MODEL_NOT_FOUND || err.status === 404 || err.status === 405)) {
          return { reachable: true, listed: null, note: 'This provider does not offer a model list; the model will be tried on the first generation.' };
        }
        return { reachable: false, listed: null, error: { code: err instanceof AiError ? err.code : CODES.UPSTREAM, message: redact(err && err.message ? err.message : err, secrets).slice(0, 300) } };
      }
    },
  };
}

const REGISTRY = {
  'openai-compatible': createOpenAICompatible,
};

export function createProvider(cfg, deps) {
  const factory = REGISTRY[cfg.provider];
  if (!factory) throw new AiError(CODES.NOT_CONFIGURED, `Unknown AI provider "${cfg.provider}".`);
  return factory(cfg, deps);
}

export const PROVIDERS = Object.keys(REGISTRY);
