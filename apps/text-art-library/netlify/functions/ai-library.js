// Frostline — POST /ai-library  (AI Studio)
// Editors only (Authorization: Bearer <editor password>).
//
// One endpoint for everything the AI Studio keeps: its own artwork library,
// revisions, conversations, style profiles, favourites, preferences, backup
// export/import, generation-job polling, and the configuration status. All of it
// lives in the separate `frostline-ai` Blob store; the main library is never
// touched. Body: { action, ...args }. See _ai/library.js for the actions.

import { connectLambda } from '@netlify/blobs';
import { gate, json, errorResponse } from './_ai/http.js';
import { aiStore } from './_ai/store.js';
import { readConfig } from './_ai/config.js';
import { dispatch } from './_ai/library.js';

export const handler = async (event) => {
  connectLambda(event);
  const g = await gate(event);
  if (g.response) return g.response;
  try {
    const result = await dispatch(g.body, aiStore());
    return json(200, { ok: true, ...result });
  } catch (err) {
    return errorResponse(err, [readConfig(process.env).apiKey]);
  }
};
