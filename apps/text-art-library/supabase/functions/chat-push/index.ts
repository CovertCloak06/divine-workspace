// Supabase Edge Function entry point for phone reminders. All the logic lives in handler.ts
// (tested in tests/chat-functions/push.test.mjs). Deploy with verify_jwt = false: the database
// wakes it through pg_net with its own token (x-push-token), not with a login, and phones read
// the public key with a plain GET.
//
// Secrets (Edge Function secrets, never in the repo): VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY,
// VAPID_SUBJECT (https://frostline-art.netlify.app), and optionally VAPID_VERSION (default 1).
// web-push builds and encrypts each request; handler.ts adds the signed VAPID header itself, so
// one signed token per push service is reused for 6 hours.
import webpush from 'npm:web-push@3.6.7';
import { handle } from './handler.ts';

declare const EdgeRuntime: { waitUntil(p: Promise<unknown>): void };

Deno.serve((req: Request) => {
  const env = Deno.env.toObject();
  return handle(req, env, {
    fetch,
    buildRequest: (sub, payload, opts) => webpush.generateRequestDetails(sub, payload, opts),
    signVapid: (audience, expSeconds) => webpush.getVapidHeaders(
      audience, env.VAPID_SUBJECT, env.VAPID_PUBLIC_KEY, env.VAPID_PRIVATE_KEY, 'aes128gcm', expSeconds,
    ).Authorization,
    now: () => Date.now(),
    waitUntil: (p) => EdgeRuntime.waitUntil(p),
  });
});
