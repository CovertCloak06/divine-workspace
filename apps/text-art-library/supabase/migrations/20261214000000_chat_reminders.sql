-- Frostline chat — Wave 4, step 2: phone reminders for events (wos131).
--
--   * Opting in is per phone: a member taps "Turn on reminders on this phone"; the browser hands
--     over a push address (an "endpoint") and two keys, saved with push_subscribe. Up to 5 phones per
--     person: a 6th pushes out the one used least recently, and the app says so.
--   * Per event, each person picks when to be reminded: 60, 30 or 10 minutes before, and 0 ("when it
--     starts"). The 0 is accepted here so the app can offer or drop that choice without a database change.
--   * Reminders are only for current members: leaving, being removed or banned drops that person's
--     picks and waiting pushes for the group's events. Waiting accounts get nothing.
--   * The sending path: pg_cron runs push_tick() every minute → push_tick queues what is due (one row
--     per phone, never twice) → only when something is due it asks pg_net to POST to the Edge Function
--     chat-push → chat-push claims a batch (push_claim), sends Web Push, reports back (push_settle).
--   * Push addresses must be on an allow-list of known push services (Google FCM, Mozilla, Apple,
--     Windows), kept in ONE place: chat_push_endpoint_ok() below (the Edge Function re-checks the host
--     before each send, and a test compares its copy with this one). Samsung Internet's push host is
--     not on it yet: it must be checked on a real Galaxy phone first.
--   * Limits: 5 phones per person; reminders on up to 100 events per person; 60 reminder changes and
--     20 phone sign-ups an hour per person; "Send me a test" 5 times an hour; at most 40 reminder pushes
--     an hour per person (the rest are dropped and counted, so a leader cannot flood phones).
--   * A phone signed up by another account moves over only when it shows the same keys (the same
--     browser always does). A phone that is refused 3 times in a row (400/401/403) and never got a
--     reminder is removed.
--   * Each claim gets a lease number (the try count); a report about a row only counts while that
--     lease is the current one, so a late report from an earlier run cannot settle a re-claimed row.
--   * Upkeep: a daily job (push_prune) clears week-old queue rows, phones that keep failing, picks on
--     events that are over, rate-limit rows older than 2 days (the longest limit window in use is
--     1 day) and old cron run history.
--   * Admin → Room gets "Phone reminders" numbers (admin_capacity gains 5 trailing columns);
--     group_events and my_events gain a trailing my_minutes (my own picks, or null).
--
-- How pg_cron, pg_net and the secret are set up (read before applying):
--   * pg_cron and pg_net are created by this migration only when the database offers them and they
--     are not installed yet (the guarded block in "Scheduling"); the two cron jobs are scheduled only
--     when cron.schedule exists. So the same file applies cleanly to the live project and to the plain
--     Postgres the tests use (tests/chat-db/prelude.sql gives that one stand-ins for cron.schedule,
--     cron.unschedule and net.http_post that record every call). Enabling both extensions in the
--     dashboard first is fine too: the block then only schedules the jobs. The block also takes
--     every right on the net and cron schemas away from anon and authenticated (where it can).
--   * The jobs are named, so applying again updates them in place: 'frostline-push-tick' every minute
--     and 'frostline-prune' at 03:17 UTC.
--   * The token that lets push_tick wake chat-push is made here, inside the database (64 hex
--     characters from two random UUIDs), and is rotated by every reminders migration (or by a one-line
--     update of chat_meta 'push_token'). It never appears in the repo, in a test or in the Edge
--     Function's settings: chat-push only passes on what pg_net sent, and push_claim / push_settle
--     compare it and refuse a wrong one without writing anything (chat-push counts refusals and
--     reports them at most once a minute through push_bad_token). Applying this file again makes a
--     new token, so a run in flight is refused when it reports back: apply it while the queue is idle. It lives in chat_meta, which has row level security on, every right revoked from
--     anon and authenticated, and no function that returns it. (Not Supabase Vault: Vault is not in
--     the test database, and the token on its own only makes chat-push look at the queue sooner —
--     claiming and settling also need the server key, which only Edge Functions have.)
--   * The VAPID keys are Edge Function secrets (VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY, VAPID_SUBJECT, and
--     optionally VAPID_VERSION), never stored here. chat_meta 'vapid_version' says which key version
--     phones must have been signed up with to be sent to (phones re-sign up by themselves when it
--     changes). It must always change together with the VAPID_VERSION secret.
--
-- Apply as ONE request (one transaction). No BEGIN/COMMIT. The grant list is restated at the end.


-- ---------------------------------------------------------------------------
-- The push services we send to (the one list)
-- ---------------------------------------------------------------------------

-- https only; a known push service's host; no user name, no port, no fragment; a path of safe
-- characters (FCM paths have a ':'), and a query only of the same (Windows push addresses have one).
create function public.chat_push_endpoint_ok(p_endpoint text)
returns boolean language sql immutable set search_path = '' as $$
  select p_endpoint is not null and char_length(p_endpoint) <= 1000
     and p_endpoint ~ '^https://(fcm\.googleapis\.com|updates\.push\.services\.mozilla\.com|([a-z0-9-]+\.)+push\.apple\.com|([a-z0-9-]+\.)+notify\.windows\.com)/[A-Za-z0-9._~%/+=:-]+(\?[A-Za-z0-9._~%/+=:&-]+)?$';
$$;

-- ---------------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------------

-- A phone (or computer browser) that gets reminders. The endpoint is the push service's address
-- for this browser; p256dh and auth are the browser's keys that encrypt what we send.
create table public.push_devices (
  id bigint generated always as identity primary key,
  user_id uuid not null references public.profiles (id) on delete cascade,
  endpoint text not null unique check (public.chat_push_endpoint_ok(endpoint)),
  p256dh text not null check (p256dh ~ '^[A-Za-z0-9_-]{87}$'),
  auth text not null check (auth ~ '^[A-Za-z0-9_-]{22}$'),
  key_version smallint not null default 1 check (key_version >= 1),
  platform text check (platform in ('android', 'ios', 'desktop', 'other')),
  created_at timestamptz not null default now(),
  last_ok_at timestamptz,
  fail_count smallint not null default 0,
  rejects smallint not null default 0          -- 400/401/403 answers in a row
);
create index push_devices_user_idx on public.push_devices (user_id);

-- My picks for one event: minutes before (60, 30, 10, and 0 = when it starts).
create table public.event_reminders (
  user_id uuid not null references public.profiles (id) on delete cascade,
  event_id bigint not null references public.chat_events (id) on delete cascade,
  minutes smallint[] not null check (minutes <@ '{60,30,10,0}'::smallint[] and cardinality(minutes) >= 1),
  primary key (user_id, event_id)
);
create index event_reminders_event_idx on public.event_reminders (event_id);

-- What is due to be sent: one row per phone, so a retry only touches the phone that failed.
create table public.push_queue (
  id bigint generated always as identity primary key,
  user_id uuid not null references public.profiles (id) on delete cascade,
  device_id bigint not null references public.push_devices (id) on delete cascade,
  kind text not null default 'reminder' check (kind in ('reminder', 'test')),
  event_id bigint references public.chat_events (id) on delete cascade,
  occurrence_at timestamptz,
  minutes smallint,
  due_at timestamptz not null,
  status text not null default 'queued' check (status in ('queued', 'sending', 'sent', 'failed', 'gone', 'dropped')),
  lease_until timestamptz,
  tries smallint not null default 0,
  last_status int,
  created_at timestamptz not null default now(),
  constraint push_queue_once unique (device_id, event_id, occurrence_at, minutes),
  constraint push_queue_shape_check
    check ((kind = 'test' and event_id is null and occurrence_at is null and minutes is null)
        or (kind = 'reminder' and event_id is not null and occurrence_at is not null and minutes is not null))
);
create index push_queue_due_idx on public.push_queue (due_at) where status in ('queued', 'sending');
create index push_queue_user_idx on public.push_queue (user_id, created_at);
create index push_queue_event_idx on public.push_queue (event_id) where event_id is not null;

alter table public.push_devices enable row level security;
alter table public.event_reminders enable row level security;
alter table public.push_queue enable row level security;
revoke all on table public.push_devices, public.event_reminders, public.push_queue from anon, authenticated;
revoke all on all sequences in schema public from anon, authenticated;

-- The private settings (chat_meta: no member can read it). A new token with every update.
insert into public.chat_meta (key, value, updated_at) values
  ('push_token', replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''), now()),
  ('push_url', 'https://rqfmlniwobkvlenrqfjr.supabase.co/functions/v1/chat-push', now())
on conflict (key) do update set value = excluded.value, updated_at = excluded.updated_at;
insert into public.chat_meta (key, value) values ('vapid_version', '1') on conflict (key) do nothing;

-- ---------------------------------------------------------------------------
-- Small internal helpers (not granted)
-- ---------------------------------------------------------------------------

-- The key version phones must have signed up with.
create function public.chat_vapid_version()
returns smallint language sql stable security definer set search_path = '' as $$
  select coalesce((select case when m.value ~ '^[0-9]{1,4}$' then m.value::smallint end
                     from public.chat_meta m where m.key = 'vapid_version'), 1::smallint);
$$;

-- True when p_token is the database's own push token. Only reads: a wrong token writes nothing here
-- (chat-push counts them and reports them through push_bad_token at most once a minute).
create function public.chat_push_token_ok(p_token text)
returns boolean language sql stable security definer set search_path = '' as $$
  select coalesce((select p_token is not null and p_token = m.value from public.chat_meta m where m.key = 'push_token'), false);
$$;

-- ---------------------------------------------------------------------------
-- Members: phones
-- ---------------------------------------------------------------------------

-- Save this phone for reminders (or update it). p_old_endpoint: the address the phone had before
-- its browser changed it. Returns how many of my older phones were turned off to stay at 5.
-- The same browser signed up by another account before moves over to me, and that account's
-- waiting pushes for it go (push addresses cannot be guessed, so only that browser can do this).
create function public.push_subscribe(p_endpoint text, p_p256dh text, p_auth text, p_key_version int default 1,
                                      p_platform text default null, p_old_endpoint text default null)
returns int language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  v_platform text := case when p_platform in ('android', 'ios', 'desktop', 'other') then p_platform end;
  v_dev public.push_devices%rowtype;
  v_dropped int;
begin
  if not public.chat_push_endpoint_ok(p_endpoint) then
    raise exception 'Reminders don''t work in this browser yet — try Chrome' using errcode = '22023';
  end if;
  if p_p256dh is null or p_p256dh !~ '^[A-Za-z0-9_-]{87}$' or p_auth is null or p_auth !~ '^[A-Za-z0-9_-]{22}$' then
    raise exception 'This phone sent a broken reminder key — turn reminders off and on again' using errcode = '22023';
  end if;
  if p_key_version is null or p_key_version not between 1 and 32767 then
    raise exception 'This copy of Frostline is out of date — reload the page and try again' using errcode = '22023';
  end if;
  begin
    perform public.rate_limit(me, 'push_sub', 20, interval '1 hour');
  exception when sqlstate '54000' then
    raise exception 'Too many tries — wait an hour and try again' using errcode = '54000';
  end;
  perform pg_advisory_xact_lock(hashtext('chat:push:' || me::text));

  if p_old_endpoint is not null and p_old_endpoint is distinct from p_endpoint then
    delete from public.push_devices d where d.endpoint = p_old_endpoint and d.user_id = me;
  end if;
  select * into v_dev from public.push_devices d where d.endpoint = p_endpoint for update;
  if found then
    if v_dev.user_id <> me then
      -- the same browser always shows the same keys; anything else is not this phone
      if v_dev.p256dh <> p_p256dh or v_dev.auth <> p_auth then
        raise exception 'This phone gets reminders for another account — turn them off there first' using errcode = '42501';
      end if;
      delete from public.push_queue q where q.device_id = v_dev.id;
    end if;
    update public.push_devices d
       set user_id = me, p256dh = p_p256dh, auth = p_auth, key_version = p_key_version, platform = v_platform,
           fail_count = 0, rejects = 0, created_at = case when v_dev.user_id <> me then now() else d.created_at end
     where d.id = v_dev.id;
  else
    insert into public.push_devices (user_id, endpoint, p256dh, auth, key_version, platform)
    values (me, p_endpoint, p_p256dh, p_auth, p_key_version, v_platform);
  end if;

  -- at most 5 phones: the ones used least recently go (never the one signing up now)
  with gone as (
    delete from public.push_devices d
     where d.id in (select x.id from public.push_devices x
                     where x.user_id = me and x.endpoint <> p_endpoint
                     order by coalesce(x.last_ok_at, x.created_at) desc, x.id desc
                     offset 4)
    returning 1)
  select count(*)::int into v_dropped from gone;
  return v_dropped;
end;
$$;

-- This phone no longer gets reminders (signing out, or "Turn off on this phone"). Waiting accounts
-- may do it too, so signing out always cleans up.
create function public.push_unsubscribe(p_endpoint text)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_account_id();
begin
  delete from public.push_devices d where d.endpoint = p_endpoint and d.user_id = me;
end;
$$;

-- My phones. The page finds its own by the hash of its address (addresses are never sent back).
create function public.my_push_devices()
returns table (id bigint, platform text, created_at timestamptz, last_ok_at timestamptz, key_version smallint,
               endpoint_hash text)
language plpgsql stable security definer set search_path = '' as $$
declare me uuid := public.require_member_id();
begin
  return query
    select d.id, d.platform, d.created_at, d.last_ok_at, d.key_version,
           encode(sha256(convert_to(d.endpoint, 'UTF8')), 'hex')
      from public.push_devices d
     where d.user_id = me
     order by d.created_at desc, d.id desc;
end;
$$;

-- ---------------------------------------------------------------------------
-- Members: picks per event, and the test button
-- ---------------------------------------------------------------------------

-- My reminder picks for one event (an empty list turns its reminders off). Any member of the
-- event's group may; picks taken away also take back their waiting pushes.
create function public.set_event_reminder(p_event bigint, p_minutes int[])
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  v_conv uuid;
  v_min smallint[];
begin
  select e.conversation_id into v_conv from public.chat_events e where e.id = p_event;
  if not found then
    raise exception 'That event is gone' using errcode = '22023';
  end if;
  if not public.is_member(v_conv) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  if exists (select 1 from unnest(coalesce(p_minutes, '{}')) x where x is null or x not in (60, 30, 10, 0)) then
    raise exception 'Pick when to be reminded' using errcode = '22023';
  end if;
  select coalesce(array_agg(distinct x::smallint order by x::smallint desc), '{}') into v_min
    from unnest(coalesce(p_minutes, '{}')) x;
  -- nothing changed: no cost
  if v_min = coalesce((select r.minutes from public.event_reminders r where r.user_id = me and r.event_id = p_event),
                      '{}'::smallint[]) then
    return;
  end if;
  begin
    perform public.rate_limit(me, 'reminder', 60, interval '1 hour');
  exception when sqlstate '54000' then
    raise exception 'Up to 60 reminder changes an hour — try again later' using errcode = '54000';
  end;
  if cardinality(v_min) = 0 then
    delete from public.event_reminders r where r.user_id = me and r.event_id = p_event;
  else
    -- (rate_limit holds a lock per person until the end, so two taps cannot both slip past the cap)
    if not exists (select 1 from public.event_reminders r where r.user_id = me and r.event_id = p_event)
       and (select count(*) from public.event_reminders r where r.user_id = me) >= 100 then
      raise exception 'You can have reminders on up to 100 events' using errcode = '54000';
    end if;
    insert into public.event_reminders (user_id, event_id, minutes) values (me, p_event, v_min)
    on conflict (user_id, event_id) do update set minutes = excluded.minutes;
  end if;
  delete from public.push_queue q
   where q.user_id = me and q.event_id = p_event and q.status = 'queued' and not (q.minutes = any (v_min));
end;
$$;

-- "Send me a test": one push to each of my phones, right away. 5 an hour.
create function public.push_test()
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  v_ver smallint := public.chat_vapid_version();
begin
  if not exists (select 1 from public.push_devices d where d.user_id = me and d.key_version = v_ver) then
    raise exception 'Turn on reminders on this phone first' using errcode = '22023';
  end if;
  begin
    perform public.rate_limit(me, 'push_test', 5, interval '1 hour');
  exception when sqlstate '54000' then
    raise exception 'You can send 5 tests an hour — try again later' using errcode = '54000';
  end;
  insert into public.push_queue (user_id, device_id, kind, due_at)
  select me, d.id, 'test', now() from public.push_devices d where d.user_id = me and d.key_version = v_ver;
  perform public.push_kick();
end;
$$;

-- ---------------------------------------------------------------------------
-- Server only: the tick, the wake-up call, claiming and settling, the daily clean-up
-- ---------------------------------------------------------------------------

-- Wake chat-push (pg_net sends the POST after this transaction commits; fire and forget — a lost
-- call is made again by the next tick, because leases run out after 90 s). Returns pg_net's id.
create function public.push_kick()
returns bigint language plpgsql security definer set search_path = '' as $$
declare
  v_url text;
  v_tok text;
begin
  if to_regnamespace('net') is null then
    return null;
  end if;
  select m.value into v_url from public.chat_meta m where m.key = 'push_url';
  select m.value into v_tok from public.chat_meta m where m.key = 'push_token';
  if v_url is null or v_tok is null then
    return null;
  end if;
  return net.http_post(url := v_url, body := '{}'::jsonb,
                       headers := jsonb_build_object('Content-Type', 'application/json', 'x-push-token', v_tok),
                       timeout_milliseconds := 5000);
end;
$$;

-- Every minute (pg_cron). Queues each due reminder once per phone: for each pick m, the first start
-- s at or after (now − 2 min + m) is due when s − m is in (now − 2 min, now + 30 s]. Runs twice
-- safely (one row per phone, start and pick), only for current members, only to phones with today's
-- key version. At most 40 reminder pushes an hour per person: the rest are kept as 'dropped' rows
-- (counted in Admin → Room, never sent). A phone signed up after a reminder was queued for the
-- person's other phones gets it too, until the start. Wakes chat-push only when a row is due and not
-- leased (or its lease ran out). Returns how many rows it queued to be sent.
create function public.push_tick()
returns int language plpgsql security definer set search_path = '' as $$
declare
  v_now timestamptz := now();
  v_ver smallint := public.chat_vapid_version();
  v_n int;
begin
  with cand as (
    select r.user_id, e.id as event_id, n.s as occurrence_at, m.m::smallint as minutes,
           n.s - make_interval(mins => m.m) as due_at
      from public.event_reminders r
      join public.chat_events e on e.id = r.event_id
      join public.conversation_members cm on cm.conversation_id = e.conversation_id and cm.user_id = r.user_id
      join public.profiles p on p.id = r.user_id and not p.pending
     cross join lateral unnest(r.minutes) as m(m)
     cross join lateral (select public.chat_event_next(e.first_at, e.every_s, e.extra_s, 0, e.until_at,
                                                       v_now - interval '2 minutes' + make_interval(mins => m.m)) as s) n
     where n.s is not null
       and n.s - make_interval(mins => m.m) > v_now - interval '2 minutes'
       and n.s - make_interval(mins => m.m) <= v_now + interval '30 seconds'
  ), fresh as (                                   -- not decided yet for this person (on any phone)
    select c.* from cand c
     where not exists (select 1 from public.push_queue q
                        where q.user_id = c.user_id and q.event_id = c.event_id
                          and q.occurrence_at = c.occurrence_at and q.minutes = c.minutes)
  ), capped as (
    select f.*,
           row_number() over (partition by f.user_id order by f.due_at, f.event_id, f.minutes) as rn,
           (select count(distinct (q.event_id, q.occurrence_at, q.minutes)) from public.push_queue q
             where q.user_id = f.user_id and q.kind = 'reminder' and q.status <> 'dropped'
               and q.created_at > v_now - interval '1 hour') as used
      from fresh f
  ), todo as (
    select c.user_id, c.event_id, c.occurrence_at, c.minutes, c.due_at,
           case when c.used + c.rn <= 40 then 'queued' else 'dropped' end as status
      from capped c
    union all
    -- already queued for this person's other phones: a phone signed up since gets it too
    select q.user_id, q.event_id, q.occurrence_at, q.minutes, min(q.due_at), 'queued'
      from public.push_queue q
      join public.chat_events e on e.id = q.event_id
      join public.conversation_members cm on cm.conversation_id = e.conversation_id and cm.user_id = q.user_id
      join public.profiles p on p.id = q.user_id and not p.pending
      join public.event_reminders r on r.user_id = q.user_id and r.event_id = q.event_id and q.minutes = any (r.minutes)
     where q.kind = 'reminder' and q.status in ('queued', 'sending', 'sent') and q.occurrence_at > v_now
     group by q.user_id, q.event_id, q.occurrence_at, q.minutes
  ), ins as (
    insert into public.push_queue (user_id, device_id, kind, event_id, occurrence_at, minutes, due_at, status)
    select t.user_id, d.id, 'reminder', t.event_id, t.occurrence_at, t.minutes, t.due_at, t.status
      from todo t
      join public.push_devices d on d.user_id = t.user_id and d.key_version = v_ver
    on conflict on constraint push_queue_once do nothing
    returning status
  )
  select count(*) filter (where ins.status = 'queued')::int into v_n from ins;

  if exists (select 1 from public.push_queue q
              where q.status in ('queued', 'sending') and q.due_at <= v_now + interval '30 seconds'
                and (q.lease_until is null or q.lease_until < v_now)) then
    perform public.push_kick();
  end if;
  return v_n;
end;
$$;

-- chat-push asks for up to p_limit rows to send (leased for 90 s; each claim is one try). Before
-- that, rows that must not go out are closed in SQL: started already (a "when it starts" one gets
-- 2 minutes: the tick that queues it runs just after the start), too many tries or an old test
-- ('failed'); the person left the group, dropped that pick, or the leaders moved the event so this
-- start no longer happens ('gone'). The payload holds only checked fields; the phone builds the
-- words itself. lease: this claim's number for the row (its try count), to be sent back with the
-- result. A wrong token is refused ('Not allowed') and nothing is written.
create function public.push_claim(p_token text, p_limit int default 40)
returns table (queue_id bigint, endpoint text, p256dh text, auth text, payload jsonb, ttl int, topic text, lease int)
language plpgsql security definer set search_path = '' as $$
declare
  v_now timestamptz := now();
  v_limit int := least(greatest(coalesce(p_limit, 40), 1), 100);
begin
  if not public.chat_push_token_ok(p_token) then
    raise exception 'Not allowed' using errcode = '42501';
  end if;
  update public.push_queue q set status = 'failed', lease_until = null
   where q.status in ('queued', 'sending') and (q.lease_until is null or q.lease_until < v_now)
     and (q.tries >= 4
          or (q.kind = 'reminder' and q.occurrence_at <= v_now - case when q.minutes = 0 then interval '2 minutes' else interval '0 seconds' end)
          or (q.kind = 'test' and q.created_at < v_now - interval '10 minutes'));
  update public.push_queue q set status = 'gone', lease_until = null
   where q.status in ('queued', 'sending') and (q.lease_until is null or q.lease_until < v_now)
     and q.kind = 'reminder'
     and not exists (
       select 1 from public.chat_events e
         join public.conversation_members cm on cm.conversation_id = e.conversation_id and cm.user_id = q.user_id
         join public.profiles p on p.id = q.user_id and not p.pending
         join public.event_reminders r on r.user_id = q.user_id and r.event_id = e.id
        where e.id = q.event_id and q.minutes = any (r.minutes)
          and public.chat_event_next(e.first_at, e.every_s, e.extra_s, 0, e.until_at, q.occurrence_at) = q.occurrence_at);

  return query
  with picked as (
    select q.id from public.push_queue q
     where q.status in ('queued', 'sending') and (q.lease_until is null or q.lease_until < v_now)
       and q.due_at <= v_now + interval '30 seconds'
     order by q.due_at, q.id
     limit v_limit
     for update skip locked
  ), leased as (
    update public.push_queue q
       set status = 'sending', lease_until = v_now + interval '90 seconds', tries = q.tries + 1
      from picked
     where q.id = picked.id
    returning q.id, q.user_id, q.device_id, q.kind, q.event_id, q.occurrence_at, q.minutes, q.due_at, q.tries
  )
  select l.id, d.endpoint, d.p256dh, d.auth,
         case when l.kind = 'test' then
           jsonb_build_object('t', 'test', 'u', left(encode(sha256(convert_to(l.user_id::text, 'UTF8')), 'hex'), 8))
         else
           jsonb_build_object(
             't', 'r', 'e', l.event_id, 'c', e.conversation_id,
             'title', left(regexp_replace(e.title,
               '[\x01-\x1F\x7F\x00AD\x034F\x061C\x115F\x1160\x17B4\x17B5\x180E\x200B-\x200F\x202A-\x202E\x2060-\x2064\x2066-\x206F\x2800\x3164\xFE00-\xFE0F\xFEFF\xFFA0\xE0000-\xE007F]',
               '', 'g'), 40),
             'start', to_char(l.occurrence_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
             'min', l.minutes,
             'u', left(encode(sha256(convert_to(l.user_id::text, 'UTF8')), 'hex'), 8))
         end,
         case when l.kind = 'test' then 600
              else greatest(60, ceil(extract(epoch from l.occurrence_at - v_now))::int) end,
         left(translate(encode(sha256(convert_to(
           coalesce(l.event_id::text || ':' || extract(epoch from l.occurrence_at)::bigint::text, 'test:' || l.id::text)
           || ':' || l.device_id::text, 'UTF8')), 'base64'), '+/=', '-_'), 32),
         l.tries::int
    from leased l
    join public.push_devices d on d.id = l.device_id
    left join public.chat_events e on e.id = l.event_id
   order by l.due_at, l.id;
end;
$$;

-- chat-push reports what happened to each claimed row: [{ id, lease, status, retry_after }]. status
-- is the push service's HTTP answer (0 = no answer). 2xx sent; 404/410 the phone's address is dead
-- (the phone and its rows go); 429, 5xx and no answer try again later (Retry-After, else 1, 2, 4,
-- 8 min); anything else (400, 403, 413 …) failed — and a phone refused with 400/401/403 three times
-- in a row that never got a reminder is removed. Only rows still out under THAT lease are touched
-- (a late report from an earlier run is ignored). A wrong token is refused. Returns how many.
create function public.push_settle(p_token text, p_results jsonb)
returns int language plpgsql security definer set search_path = '' as $$
declare
  v_n int := 0;
  r record;
  q public.push_queue%rowtype;
begin
  if not public.chat_push_token_ok(p_token) then
    raise exception 'Not allowed' using errcode = '42501';
  end if;
  if p_results is null or jsonb_typeof(p_results) <> 'array' then
    return 0;
  end if;
  for r in
    select case when x ->> 'id' ~ '^[0-9]{1,18}$' then (x ->> 'id')::bigint end as id,
           case when x ->> 'status' ~ '^[0-9]{1,3}$' then (x ->> 'status')::int else 0 end as st,
           case when x ->> 'retry_after' ~ '^[0-9]{1,6}$' then (x ->> 'retry_after')::int end as ra,
           case when x ->> 'lease' ~ '^[0-9]{1,4}$' then (x ->> 'lease')::int end as lease
      from jsonb_array_elements(p_results) x
     where jsonb_typeof(x) = 'object'
     limit 200
  loop
    select * into q from public.push_queue pq where pq.id = r.id and pq.status = 'sending' and pq.tries = r.lease for update;
    if not found then
      continue;
    end if;
    if r.st between 200 and 299 then
      update public.push_queue set status = 'sent', lease_until = null, last_status = r.st where id = q.id;
      update public.push_devices set last_ok_at = now(), fail_count = 0, rejects = 0 where id = q.device_id;
    elsif r.st in (404, 410) then
      delete from public.push_devices where id = q.device_id;
    elsif r.st = 429 or r.st >= 500 or r.st = 0 then
      if q.tries >= 4 then
        update public.push_queue set status = 'failed', lease_until = null, last_status = r.st where id = q.id;
      else
        update public.push_queue
           set status = 'queued', lease_until = null, last_status = r.st,
               due_at = now() + make_interval(secs => (case when r.ra is null then 60 * power(2, greatest(q.tries, 1) - 1)
                                                           else least(greatest(r.ra, 1), 900) end)::double precision)
         where id = q.id;
      end if;
      update public.push_devices set fail_count = least(fail_count + 1, 30000), rejects = 0 where id = q.device_id;
    else
      update public.push_queue set status = 'failed', lease_until = null, last_status = r.st where id = q.id;
      update public.push_devices
         set fail_count = least(fail_count + 1, 30000),
             rejects = case when r.st in (400, 401, 403) then least(rejects + 1, 30000) else 0 end
       where id = q.device_id;
      -- refused three times in a row and never reached: not a working phone
      delete from public.push_devices d where d.id = q.device_id and d.rejects >= 3 and d.last_ok_at is null;
    end if;
    v_n := v_n + 1;
  end loop;
  return v_n;
end;
$$;

-- chat-push reports how many calls it refused for a wrong token (it batches them: at most one call a
-- minute per running copy). Counted for the last day; Admin → Room shows it.
create function public.push_bad_token(p_count int default 1)
returns void language plpgsql security definer set search_path = '' as $$
declare v_add int := least(greatest(coalesce(p_count, 1), 1), 1000000);
begin
  insert into public.chat_meta (key, value, updated_at) values ('push_bad_token', v_add::text, now())
  on conflict (key) do update
    set value = least(case when public.chat_meta.updated_at < now() - interval '24 hours'
                             or public.chat_meta.value !~ '^[0-9]{1,9}$' then 0
                           else public.chat_meta.value::int end + v_add, 999999999)::text,
        updated_at = now();
end;
$$;

-- Daily (pg_cron, 03:17 UTC): week-old queue rows; phones that failed 10 times in a row and have
-- not worked for 30 days; picks on events that are over (they can no longer be cleared on screen,
-- and they count towards the 100); rate-limit rows older than 2 days (the longest limit window in use is
-- 1 day — re-check this if a longer one is ever added); cron's own run history older than 3 days.
create function public.push_prune()
returns void language plpgsql security definer set search_path = '' as $$
begin
  delete from public.push_queue q where q.created_at < now() - interval '7 days';
  delete from public.push_devices d
   where d.fail_count >= 10 and coalesce(d.last_ok_at, d.created_at) < now() - interval '30 days';
  delete from public.event_reminders r using public.chat_events e
   where e.id = r.event_id
     and public.chat_event_next(e.first_at, e.every_s, e.extra_s, e.duration_s, e.until_at, now()) is null;
  delete from public.action_log a where a.created_at < now() - interval '2 days';
  if to_regclass('cron.job_run_details') is not null then
    execute 'delete from cron.job_run_details where end_time < now() - interval ''3 days''';
  end if;
end;
$$;

-- ---------------------------------------------------------------------------
-- Leaving, removal and bans drop reminders (the rest of the trigger is unchanged)
-- ---------------------------------------------------------------------------

create or replace function public.chat_after_member_removed()
returns trigger language plpgsql security definer set search_path = '' as $$
declare heir uuid;
begin
  -- reminders are for members only: that person's picks and waiting pushes for this group go
  delete from public.event_reminders r using public.chat_events e
   where e.id = r.event_id and e.conversation_id = old.conversation_id and r.user_id = old.user_id;
  delete from public.push_queue q using public.chat_events e
   where e.id = q.event_id and e.conversation_id = old.conversation_id and q.user_id = old.user_id
     and q.status in ('queued', 'sending');
  perform 1 from public.conversations c where c.id = old.conversation_id for update;
  if not found then
    return null;                                     -- the whole chat is being deleted
  end if;
  if not exists (select 1 from public.conversation_members m where m.conversation_id = old.conversation_id) then
    delete from public.conversations where id = old.conversation_id;
    return null;
  end if;
  if old.role = 'owner' and not exists (
       select 1 from public.conversation_members m
        where m.conversation_id = old.conversation_id and m.role = 'owner') then
    select m.user_id into heir from public.conversation_members m
     where m.conversation_id = old.conversation_id
     order by (m.role = 'leader') desc, m.joined_at, m.user_id limit 1;
    update public.conversation_members set role = 'owner'
     where conversation_id = old.conversation_id and user_id = heir;
    update public.conversations set owner_changed_auto_at = now()
     where id = old.conversation_id and is_alliance;
  end if;
  return null;
end;
$$;

-- ---------------------------------------------------------------------------
-- Readers with my own picks (a trailing my_minutes), and the Room numbers
-- ---------------------------------------------------------------------------

drop function public.group_events(uuid);
create function public.group_events(p_conversation uuid)
returns table (id bigint, kind text, title text, first_at timestamptz, every_s int, extra_s int[],
               duration_s int, until_at timestamptz, note text, next_at timestamptz,
               updated_at timestamptz, updated_by_name text, my_minutes smallint[])
language plpgsql stable security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  v_group boolean;
begin
  if not public.is_member(p_conversation) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  select c.is_group into v_group from public.conversations c where c.id = p_conversation;
  if not coalesce(v_group, false) then
    raise exception 'Events are only for groups' using errcode = '22023';
  end if;
  return query
    select e.id, e.kind, e.title, e.first_at, e.every_s, e.extra_s, e.duration_s, e.until_at, e.note,
           n.next_at, e.updated_at,
           (select coalesce(p.display_name, p.username) from public.profiles p
             where p.id = e.updated_by and public.group_rank(e.conversation_id, p.id) >= 4),
           (select r.minutes from public.event_reminders r where r.user_id = me and r.event_id = e.id)
      from public.chat_events e
     cross join lateral (select public.chat_event_next(e.first_at, e.every_s, e.extra_s, e.duration_s,
                                                       e.until_at, now()) as next_at) n
     where e.conversation_id = p_conversation
     order by n.next_at nulls last, e.id
     limit 20;
end;
$$;

drop function public.my_events();
create function public.my_events()
returns table (id bigint, conversation_id uuid, group_name text, is_alliance boolean, alliance_tag text,
               kind text, title text, first_at timestamptz, every_s int, extra_s int[], duration_s int,
               until_at timestamptz, note text, next_at timestamptz, my_minutes smallint[])
language plpgsql stable security definer set search_path = '' as $$
declare me uuid := public.require_member_id();
begin
  return query
    select e.id, e.conversation_id, c.name, c.is_alliance, c.alliance_tag,
           e.kind, e.title, e.first_at, e.every_s, e.extra_s, e.duration_s, e.until_at, e.note, n.next_at,
           (select r.minutes from public.event_reminders r where r.user_id = me and r.event_id = e.id)
      from public.conversation_members cm
      join public.conversations c on c.id = cm.conversation_id and c.is_group
      join public.chat_events e on e.conversation_id = c.id
     cross join lateral (select public.chat_event_next(e.first_at, e.every_s, e.extra_s, e.duration_s,
                                                       e.until_at, now()) as next_at) n
     where cm.user_id = me and n.next_at is not null
     order by n.next_at, e.id
     limit 50;
end;
$$;

drop function public.admin_capacity();
create function public.admin_capacity()
returns table (db_bytes bigint, db_limit_bytes bigint, members int, groups int, chats int,
               messages_30d bigint, deliveries_30d bigint, deliveries_limit bigint,
               largest_group int, last_ping timestamptz,
               push_devices int, push_sent_7d int, push_failed_7d int, push_bad_token_24h int, push_dropped_7d int)
language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.require_admin();
  return query
    select pg_database_size(current_database()),
           500::bigint * 1024 * 1024,
           (select count(*)::int from public.profiles),
           (select count(*)::int from public.conversations c where c.is_group),
           (select count(*)::int from public.conversations),
           (select count(*) from public.messages m where m.created_at > now() - interval '30 days'),
           -- every new or changed message reaches at most each member of its chat once
           (select coalesce(sum(s.n), 0)::bigint
              from public.messages m
              join (select cm.conversation_id, count(*) as n from public.conversation_members cm group by 1) s
                on s.conversation_id = m.conversation_id
             where m.created_at > now() - interval '30 days'),
           2000000::bigint,
           (select coalesce(max(s.n), 0)::int
              from (select count(*) as n from public.conversation_members cm
                      join public.conversations c on c.id = cm.conversation_id and c.is_group
                     group by cm.conversation_id) s),
           (select cm2.updated_at from public.chat_meta cm2 where cm2.key = 'last_ping'),
           (select count(*)::int from public.push_devices),
           (select count(*)::int from public.push_queue q where q.status = 'sent' and q.created_at > now() - interval '7 days'),
           (select count(*)::int from public.push_queue q where q.status = 'failed' and q.created_at > now() - interval '7 days'),
           coalesce((select case when m.updated_at > now() - interval '24 hours' and m.value ~ '^[0-9]{1,9}$'
                                 then m.value::int else 0 end
                       from public.chat_meta m where m.key = 'push_bad_token'), 0),
           -- reminders over the 40-an-hour limit (one per person, start and pick)
           (select count(*)::int from (select distinct q.user_id, q.event_id, q.occurrence_at, q.minutes
                                         from public.push_queue q
                                        where q.status = 'dropped' and q.created_at > now() - interval '7 days') x);
end;
$$;

-- ---------------------------------------------------------------------------
-- Scheduling (pg_cron, pg_net) — only where the database has them
-- ---------------------------------------------------------------------------

do $$
begin
  if not exists (select 1 from pg_extension where extname = 'pg_cron')
     and exists (select 1 from pg_available_extensions where name = 'pg_cron')
     and to_regnamespace('cron') is null then
    create extension pg_cron with schema pg_catalog;
  end if;
  if not exists (select 1 from pg_extension where extname = 'pg_net')
     and exists (select 1 from pg_available_extensions where name = 'pg_net')
     and to_regnamespace('net') is null then
    if to_regnamespace('extensions') is not null then
      create extension pg_net with schema extensions;
    else
      create extension pg_net;
    end if;
  end if;
  -- defence in depth: members and visitors get nothing in these schemas (pg_net keeps its
  -- request headers — our token among them — in net tables for a while)
  if to_regnamespace('net') is not null then
    revoke all on schema net from anon, authenticated;
  end if;
  if to_regnamespace('cron') is not null then
    revoke all on schema cron from anon, authenticated;
  end if;
  if to_regprocedure('cron.schedule(text,text,text)') is not null then
    perform cron.schedule('frostline-push-tick', '* * * * *', 'select public.push_tick()');
    perform cron.schedule('frostline-prune', '17 3 * * *', 'select public.push_prune()');
  else
    raise warning 'pg_cron is not installed here: phone reminders are saved but not sent until it is';
  end if;
end $$;

-- ---------------------------------------------------------------------------
-- Who may call what (the list of 20261213000000, plus the five new member functions)
-- ---------------------------------------------------------------------------

revoke execute on all functions in schema public from public, anon, authenticated;
grant execute on function
  public.set_display_name(text), public.my_profile(),
  public.my_friends(), public.my_blocked(),
  public.send_friend_request(text), public.respond_friend_request(uuid, boolean), public.remove_friend(uuid),
  public.block_user(uuid), public.unblock_user(uuid),
  public.start_dm(uuid), public.create_group(text, uuid[]), public.add_group_members(uuid, uuid[]),
  public.remove_group_member(uuid, uuid), public.rename_group(uuid, text), public.leave_conversation(uuid),
  public.set_group_role(uuid, uuid, text), public.group_log_list(uuid),
  public.conversation_people(uuid), public.my_conversations(),
  public.send_message(uuid, text, text, text, text, bigint, uuid),
  public.get_messages(uuid, bigint, int), public.get_message_changes(uuid, bigint, int),
  public.get_pins(uuid), public.message_reactors(bigint),
  public.react(bigint, text), public.pin_message(bigint, boolean),
  public.delete_message(bigint), public.mark_read(uuid),
  public.report(bigint, uuid, text),
  public.request_join(text), public.cancel_join_request(uuid), public.my_join_requests(),
  public.group_join_requests(uuid), public.decide_join_requests(uuid, uuid[], boolean),
  public.get_join_link(uuid), public.make_join_link(uuid, int, int, boolean), public.stop_join_link(uuid),
  public.set_alliance_tag(uuid, text, int),
  public.admin_create_invite(text, int, int, uuid), public.admin_revoke_invite(text), public.admin_list_invites(),
  public.admin_list_members(), public.admin_set_admin(uuid, boolean),
  public.admin_list_reports(), public.admin_resolve_report(bigint), public.admin_delete_message(bigint),
  public.admin_capacity(),
  public.admin_create_alliance(text, text, int), public.admin_list_alliances(), public.admin_set_owner(uuid, uuid),
  public.admin_remove_from_group(uuid, uuid), public.admin_stop_alliance(uuid),
  public.is_member(uuid), public.is_admin(), public.can_see_profile(uuid),
  public.announce_message(bigint, boolean), public.get_announcements(uuid),
  public.announcement_seen(bigint), public.set_who_can_write(uuid, boolean),
  public.group_events(uuid), public.my_events(),
  public.save_event(uuid, bigint, text, text, timestamptz, int, int[], int, timestamptz, text),
  public.delete_event(bigint),
  public.push_subscribe(text, text, text, int, text, text), public.push_unsubscribe(text),
  public.my_push_devices(), public.set_event_reminder(bigint, int[]), public.push_test()
  to authenticated;
grant execute on function public.keepalive() to anon, authenticated;
-- the Edge Function (server key) and the cron owner only
grant execute on function public.push_claim(text, int), public.push_settle(text, jsonb), public.push_kick(),
  public.push_bad_token(int), public.push_tick(), public.push_prune() to service_role;
