// Loaded with `node --import ./tests/ai/_helpers/register.mjs --test ...`
import { register } from 'node:module';
process.env.AI_LOG = 'off';
register('./hooks.mjs', import.meta.url);
