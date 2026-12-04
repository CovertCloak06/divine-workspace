// Frostline — POST /ai-generate  (AI Studio)
// Editors only (Authorization: Bearer <editor password>).
// Starts a generation job and answers 202 { jobId } immediately; poll the result
// with POST /ai-library { action: "job", id }. See _ai/jobs.js for the flow.

import { makeJobEndpoint } from './_ai/job-endpoint.js';

export const handler = makeJobEndpoint('generate');
