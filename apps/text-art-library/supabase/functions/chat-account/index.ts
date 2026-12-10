// Supabase Edge Function entry point. All the logic lives in handler.ts (tested in
// tests/chat-functions). Deploy with verify_jwt = false: sign-up callers are not
// signed in yet, and admin calls are checked inside the handler.
import { handle } from './handler.ts';

Deno.serve((req: Request) => handle(req, Deno.env.toObject()));
