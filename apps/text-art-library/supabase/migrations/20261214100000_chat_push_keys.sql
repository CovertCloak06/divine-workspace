-- Frostline chat — Wave 4, step 2, part 2: the reminder keys (VAPID) live in the database (wos131).
--
-- 20261214000000_chat_reminders.sql is already applied; this file only adds to it.
--
--   * Supabase's secret tool cannot be handed a value, so there are no VAPID secrets at all:
--     chat-push makes its own key pair the first time it needs one (WebCrypto, P-256) and keeps it
--     here, one pair per key version. The first copy of chat-push to store a pair for a version wins
--     (push_vapid_init: insert … on conflict do nothing, then hand back what is stored), so copies
--     starting at the same moment all end up signing with the same pair.
--   * The table has row level security on and every right revoked from anon and authenticated; the
--     two functions that read and write it are for the server key (service_role) only. The private
--     key is as safe as the database itself: the project's owners, the server key and backups can
--     read it (the same people who could read an Edge Function secret).
--   * The key version is chat_meta 'vapid_version' (chat_vapid_version()), as before. A new pair:
--     `update chat_meta set value = '2' where key = 'vapid_version'` — nothing else. chat-push makes
--     the version 2 pair on its next use (it re-reads the version at least every 5 minutes), phones
--     sign up again with it by themselves the next time Frostline opens, and push_tick, push_test
--     and push_claim only use phones on the current version.
--   * push_claim now also hands out each row's key_version, so chat-push signs every message with the
--     key that phone signed up with; rows of phones still on an older version are closed as 'gone'.
--     (Dropped and created again: its result gains a trailing column.)
--   * The member functions are unchanged (69); the grant list is restated at the end.
--
-- Apply as ONE request (one transaction). No BEGIN/COMMIT.


-- ---------------------------------------------------------------------------
-- The key pairs
-- ---------------------------------------------------------------------------

-- public_key: an uncompressed P-256 point (0x04 ‖ x ‖ y, 65 bytes) in base64url, so it starts with 'B';
-- private_key: the 32-byte private value in base64url.
create table public.push_vapid_keys (
  version smallint primary key check (version >= 1),
  public_key text not null check (public_key ~ '^B[A-Za-z0-9_-]{86}$'),
  private_key text not null check (private_key ~ '^[A-Za-z0-9_-]{43}$'),
  created_at timestamptz not null default now()
);
alter table public.push_vapid_keys enable row level security;
revoke all on table public.push_vapid_keys from anon, authenticated;

-- The current key version and its pair — the keys are null while no pair has been made for it yet.
-- Always exactly one row. Server key only.
create function public.push_vapid_get()
returns table (version smallint, public_key text, private_key text)
language sql stable security definer set search_path = '' as $$
  select cur.v, k.public_key, k.private_key
    from (select public.chat_vapid_version() as v) cur
    left join public.push_vapid_keys k on k.version = cur.v;
$$;

-- chat-push stores the pair it made for the current version; the first one stored stays (a second
-- call does nothing) and the stored pair is handed back, so everyone signs with the same one. A
-- version that is not the current one, or keys in the wrong shape, are refused. Server key only.
create function public.push_vapid_init(p_version smallint, p_public text, p_private text)
returns table (version smallint, public_key text, private_key text)
language plpgsql security definer set search_path = '' as $$
#variable_conflict use_column
begin
  if p_version is null or p_version is distinct from public.chat_vapid_version() then
    raise exception 'That is not the current key version' using errcode = '22023';
  end if;
  if p_public is null or p_public !~ '^B[A-Za-z0-9_-]{86}$' or p_private is null or p_private !~ '^[A-Za-z0-9_-]{43}$' then
    raise exception 'Those are not reminder keys' using errcode = '22023';
  end if;
  insert into public.push_vapid_keys (version, public_key, private_key) values (p_version, p_public, p_private)
  on conflict on constraint push_vapid_keys_pkey do nothing;
  return query select k.version, k.public_key, k.private_key from public.push_vapid_keys k where k.version = p_version;
end;
$$;

-- ---------------------------------------------------------------------------
-- push_claim: each row's key version (dropped and created again: one more column)
-- ---------------------------------------------------------------------------

drop function public.push_claim(text, int);
-- chat-push asks for up to p_limit rows to send (leased for 90 s; each claim is one try). Before
-- that, rows that must not go out are closed in SQL: started already (a "when it starts" one gets
-- 2 minutes: the tick that queues it runs just after the start), too many tries or an old test
-- ('failed'); the person left the group, dropped that pick, or the leaders moved the event so this
-- start no longer happens ('gone'). The payload holds only checked fields; the phone builds the
-- words itself. lease: this claim's number for the row (its try count), to be sent back with the
-- result. key_version: the key the phone signed up with — chat-push signs with exactly that one
-- (rows of phones on an older version are closed as 'gone': no key for them any more). A wrong
-- token is refused ('Not allowed') and nothing is written.
create function public.push_claim(p_token text, p_limit int default 40)
returns table (queue_id bigint, endpoint text, p256dh text, auth text, payload jsonb, ttl int, topic text, lease int,
               key_version smallint)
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
  update public.push_queue q set status = 'gone', lease_until = null
   where q.status in ('queued', 'sending') and (q.lease_until is null or q.lease_until < v_now)
     and exists (select 1 from public.push_devices d
                  where d.id = q.device_id and d.key_version <> public.chat_vapid_version());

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
         l.tries::int,
         d.key_version
    from leased l
    join public.push_devices d on d.id = l.device_id
    left join public.chat_events e on e.id = l.event_id
   order by l.due_at, l.id;
end;
$$;

-- ---------------------------------------------------------------------------
-- Who may call what (the list of 20261214000000 restated, plus the two key functions for the server)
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
  public.push_bad_token(int), public.push_tick(), public.push_prune(),
  public.push_vapid_get(), public.push_vapid_init(smallint, text, text) to service_role;
