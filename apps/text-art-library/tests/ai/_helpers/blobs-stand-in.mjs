// In-memory stand-in for the slice of @netlify/blobs the functions use:
// get / set / delete / list(prefix), across several named stores.
// It records every WRITE with the store it went to, so tests can prove that the
// AI Studio never writes anywhere but its own `frostline-ai` store.
// Test-only. Nothing here touches a network.

import { AsyncLocalStorage } from 'node:async_hooks';

const stores = new Map();           // store name -> Map(key -> string)
export const writes = [];           // { store, op: 'set' | 'delete', key, fn }
/* The dev server runs each function inside fnContext.run(name, ...), so a write
 * can be attributed to the function that made it (fn is null outside a server). */
export const fnContext = new AsyncLocalStorage();

/* How much storage was touched: lets a test prove a request was turned away BEFORE
 * any storage access. */
export const access = { opens: 0, reads: 0 };
/* Fault injection: the next `times` operations of kind `op` on keys starting with
 * `prefix` throw `error`. Inert unless a test arms it. */
const faults = [];
export function __failNext({ op = 'set', prefix = '', times = 1, error = new Error('injected storage failure') } = {}) {
  faults.push({ op, prefix, times, error });
}
function maybeFail(op, key) {
  const f = faults.find((x) => x.op === op && x.times > 0 && String(key).startsWith(x.prefix));
  if (f) {
    f.times -= 1;
    throw f.error;
  }
}

export function __reset() {
  stores.clear();
  writes.length = 0;
  faults.length = 0;
  access.opens = 0;
  access.reads = 0;
}
export function __seed(storeName, key, value) {
  if (!stores.has(storeName)) stores.set(storeName, new Map());
  stores.get(storeName).set(key, typeof value === 'string' ? value : JSON.stringify(value));
}
export function __dump(storeName) {
  return Object.fromEntries(stores.get(storeName) || []);
}
export function __keys(storeName, prefix = '') {
  return [...(stores.get(storeName) || new Map()).keys()].filter((k) => k.startsWith(prefix));
}
export function __writesTo(storeName) {
  return writes.filter((w) => w.store === storeName);
}
/* Writes to a store made by functions whose name starts with `fnPrefix`. */
export function __writesBy(storeName, fnPrefix) {
  return writes.filter((w) => w.store === storeName && typeof w.fn === 'string' && w.fn.startsWith(fnPrefix));
}

export const connectLambda = () => {};

export function getStore(arg) {
  const name = typeof arg === 'string' ? arg : arg && arg.name;
  if (!stores.has(name)) stores.set(name, new Map());
  const data = stores.get(name);
  access.opens += 1;
  return {
    async get(key, opts) {
      access.reads += 1;
      maybeFail('get', key);
      const v = data.has(key) ? data.get(key) : null;
      if (v != null && opts && opts.type === 'json') return JSON.parse(v);
      return v;
    },
    async set(key, value) {
      maybeFail('set', key);
      data.set(key, String(value));
      writes.push({ store: name, op: 'set', key, fn: fnContext.getStore() || null });
    },
    async delete(key) {
      data.delete(key);
      writes.push({ store: name, op: 'delete', key, fn: fnContext.getStore() || null });
    },
    async list({ prefix = '' } = {}) {
      access.reads += 1;
      maybeFail('list', prefix);
      return { blobs: [...data.keys()].filter((k) => k.startsWith(prefix)).map((key) => ({ key })) };
    },
  };
}
