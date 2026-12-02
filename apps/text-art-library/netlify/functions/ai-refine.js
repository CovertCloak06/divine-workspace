// Frostline — POST /ai-refine  (AI Studio)
// Editors only (Authorization: Bearer <editor password>).
// Same flow as /ai-generate, for "change this artwork" requests: the body carries
// `instruction` and `currentArt` instead of `prompt`.

import { makeJobEndpoint } from './_ai/job-endpoint.js';

export const handler = makeJobEndpoint('refine');
