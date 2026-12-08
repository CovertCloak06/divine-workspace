// Loaded with `node --import ./tests/gallery/_helpers/register.mjs --test tests/gallery/`
// Points '@netlify/blobs' at the in-memory stand-in (see hooks.mjs) so the REAL
// function files run unmodified.
import { register } from 'node:module';
register('./hooks.mjs', import.meta.url);
