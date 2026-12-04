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

export function __reset() {
  stores.clear();
  writes.length = 0;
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
  return {
    async get(key, opts) {
      const v = data.has(key) ? data.get(key) : null;
      if (v != null && opts && opts.type === 'json') return JSON.parse(v);
      return v;
    },
    async set(key, value) {
      data.set(key, String(value));
      writes.push({ store: name, op: 'set', key, fn: fnContext.getStore() || null });
    },
    async delete(key) {
      data.delete(key);
      writes.push({ store: name, op: 'delete', key, fn: fnContext.getStore() || null });
    },
    async list({ prefix = '' } = {}) {
      return { blobs: [...data.keys()].filter((k) => k.startsWith(prefix)).map((key) => ({ key })) };
    },
  };
}
