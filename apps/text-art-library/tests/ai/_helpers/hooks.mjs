// Node module-resolution hook: point the bare specifier '@netlify/blobs' at the
// in-memory stand-in so the real function files run unmodified.
export async function resolve(specifier, context, nextResolve) {
  if (specifier === '@netlify/blobs') {
    return { url: new URL('./blobs-stand-in.mjs', import.meta.url).href, shortCircuit: true };
  }
  return nextResolve(specifier, context);
}
