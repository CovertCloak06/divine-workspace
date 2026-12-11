// Supabase Edge Function entry point for phone reminders. All the logic lives in handler.ts
// (tested in tests/chat-functions/push.test.mjs). Deploy with verify_jwt = false: the database
// wakes it through pg_net with its own token (x-push-token), not with a login, and phones read
// the public key with a plain GET.
//
// No VAPID secrets: the key pair lives in the database (push_vapid_keys) and is made by handler.ts the
// first time a key version needs one. VAPID_SUBJECT is optional (default https://frostline-art.netlify.app).
// web-push builds and encrypts each request; handler.ts adds the signed VAPID header itself (signed here
// with web-push's getVapidHeaders), so one signed token per push service is reused for 6 hours.
import webpush from 'npm:web-push@3.6.7';
import { handle } from './handler.ts';

declare const EdgeRuntime: { waitUntil(p: Promise<unknown>): void };

Deno.serve((req: Request) => {
  const env = Deno.env.toObject();
  return handle(req, env, {
    fetch,
    buildRequest: (sub, payload, opts) => webpush.generateRequestDetails(sub, payload, opts),
    signVapid: (audience, expSeconds, keys, subject) => webpush.getVapidHeaders(
      audience, subject, keys.publicKey, keys.privateKey, 'aes128gcm', expSeconds,
    ).Authorization,
    now: () => Date.now(),
    waitUntil: (p) => EdgeRuntime.waitUntil(p),
  });
});
