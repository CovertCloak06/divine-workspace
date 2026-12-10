-- Frostline chat — hardening after the security review of 20261209000000_chat.sql.
--
--   * Rate limits that cannot be dodged: friend requests (and username look-ups) and new
--     groups are counted in an action log, so cancelling and re-sending still counts.
--   * Reports keep a copy of the reported message, so deleting it afterwards does not
--     destroy the evidence the admins need.
--   * Invite codes come from the strong random generator.
--   * Members no longer see who is an admin (only their own flag, via my_profile()).
--   * The "first account becomes admin" rule can only ever fire once.
--   * Message volume is capped (characters per hour), counted under a lock.
--   * The per-member live-update feed is capped in size.
--   * Objects created later in `public` get no automatic access for browsers.

-- ---------------------------------------------------------------------------
-- Bookkeeping tables (no browser access at all)
-- ---------------------------------------------------------------------------

create table public.chat_meta (
  key        text primary key,
  value      text not null,
  updated_at timestamptz not null default now()
);
alter table public.chat_meta enable row level security;
revoke all on table public.chat_meta from anon, authenticated;
-- a project that already has an admin is already bootstrapped
insert into public.chat_meta (key, value)
select 'admin_bootstrapped', 'yes' where exists (select 1 from public.profiles where is_admin);

create table public.action_log (
  id         bigint generated always as identity primary key,
  user_id    uuid not null references public.profiles (id) on delete cascade,
  action     text not null,
  created_at timestamptz not null default now()
);
create index action_log_user_action_idx on public.action_log (user_id, action, created_at desc);
alter table public.action_log enable row level security;
revoke all on table public.action_log from anon, authenticated;
revoke all on all sequences in schema public from anon, authenticated;

-- Count one attempt of `p_action` for `p_user`; refuse beyond `p_max` per `p_window`.
-- Serialised per member + action, so parallel calls cannot slip past the count.
create function public.rate_limit(p_user uuid, p_action text, p_max int, p_window interval)
returns void language plpgsql security definer set search_path = '' as $$
begin
  perform pg_advisory_xact_lock(hashtext('chat:' || p_action || ':' || p_user::text));
  delete from public.action_log
   where user_id = p_user and action = p_action and created_at < now() - p_window;
  if (select count(*) from public.action_log where user_id = p_user and action = p_action) >= p_max then
    raise exception 'Too many tries — please wait a while and try again' using errcode = '54000';
  end if;
  insert into public.action_log (user_id, action) values (p_user, p_action);
end;
$$;

-- ---------------------------------------------------------------------------
-- First account → admin, exactly once
-- ---------------------------------------------------------------------------

create or replace function public.chat_handle_new_user()
returns trigger language plpgsql security definer set search_path = '' as $$
declare
  v_name text := split_part(lower(new.email), '@', 1);
  v_code text := upper(btrim(new.raw_user_meta_data ->> 'invite'));
  v_disp text := nullif(left(btrim(coalesce(new.raw_user_meta_data ->> 'display_name', '')), 40), '');
  v_first int;
begin
  insert into public.chat_meta (key, value) values ('admin_bootstrapped', 'yes')
  on conflict (key) do nothing;
  get diagnostics v_first = row_count;
  insert into public.profiles (id, username, display_name, is_admin)
  values (new.id, v_name, v_disp, v_first > 0);
  update public.invites set used_by = new.id, used_at = now() where code = v_code;
  return new;
end;
$$;

-- ---------------------------------------------------------------------------
-- Leaving: two people leaving the same chat at the same moment must not leave an
-- empty chat behind (lock the chat row so the second leaver sees the first's change)
-- ---------------------------------------------------------------------------

create or replace function public.chat_after_member_removed()
returns trigger language plpgsql security definer set search_path = '' as $$
declare heir uuid;
begin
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
     where m.conversation_id = old.conversation_id order by m.joined_at, m.user_id limit 1;
    update public.conversation_members set role = 'owner'
     where conversation_id = old.conversation_id and user_id = heir;
  end if;
  return null;
end;
$$;

-- ---------------------------------------------------------------------------
-- Profiles: members see names, not who is an admin
-- ---------------------------------------------------------------------------

revoke select on table public.profiles from authenticated;
grant select (id, username, display_name, created_at) on table public.profiles to authenticated;

create function public.my_profile()
returns table (id uuid, username text, display_name text, is_admin boolean)
language sql stable security definer set search_path = '' as $$
  select p.id, p.username, p.display_name, p.is_admin from public.profiles p where p.id = auth.uid();
$$;

-- ---------------------------------------------------------------------------
-- Friend requests: every attempt counts (also unknown usernames, which now
-- answer 'not_found' instead of an error so that the attempt is recorded)
-- ---------------------------------------------------------------------------

create or replace function public.send_friend_request(p_username text)
returns text language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  them uuid;
  f public.friendships%rowtype;
begin
  perform public.rate_limit(me, 'friend_request', 30, interval '1 hour');
  select p.id into them from public.profiles p
   where p.username = lower(btrim(coalesce(p_username, '')));
  if them is null then return 'not_found'; end if;
  if them = me then return 'self'; end if;
  if public.is_blocked_between(me, them) then return 'blocked'; end if;
  select * into f from public.friendships
   where user_a = least(me, them) and user_b = greatest(me, them) for update;
  if found then
    if f.status = 'accepted' then return 'already_friends'; end if;
    if f.requested_by = them then                  -- they asked first: this accepts
      update public.friendships set status = 'accepted', responded_at = now()
       where user_a = f.user_a and user_b = f.user_b;
      perform public.notify(them, 'friends');
      return 'accepted';
    end if;
    return 'already_requested';
  end if;
  insert into public.friendships (user_a, user_b, requested_by, status)
  values (least(me, them), greatest(me, them), me, 'pending');
  perform public.notify(them, 'friends');
  return 'requested';
end;
$$;

-- ---------------------------------------------------------------------------
-- Groups: a cap on how many a member can start
-- ---------------------------------------------------------------------------

create or replace function public.create_group(p_name text, p_members uuid[])
returns uuid language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  v_name text := btrim(coalesce(p_name, ''));
  people uuid[];
  c uuid;
  u uuid;
begin
  if char_length(v_name) not between 1 and 40 then
    raise exception 'Give the group a name (up to 40 characters)' using errcode = '22023';
  end if;
  select coalesce(array_agg(distinct x), '{}') into people
    from unnest(coalesce(p_members, '{}')) x where x is not null and x <> me;
  if cardinality(people) < 1 then raise exception 'Add at least one friend' using errcode = '22023'; end if;
  if cardinality(people) > 49 then raise exception 'A group can have up to 50 people' using errcode = '22023'; end if;
  foreach u in array people loop
    if not public.are_friends(me, u) or public.is_blocked_between(me, u) then
      raise exception 'You can only add your friends' using errcode = '42501';
    end if;
  end loop;
  perform public.rate_limit(me, 'create_group', 20, interval '1 hour');
  insert into public.conversations (is_group, name, created_by) values (true, v_name, me) returning id into c;
  insert into public.conversation_members (conversation_id, user_id, role) values (c, me, 'owner');
  insert into public.conversation_members (conversation_id, user_id, role)
  select c, x, 'member' from unnest(people) x;
  foreach u in array people loop perform public.notify(u, 'conversations'); end loop;
  return c;
end;
$$;

-- ---------------------------------------------------------------------------
-- Messages: count and size caps, under a per-member lock
-- ---------------------------------------------------------------------------

create or replace function public.send_message(
  p_conversation uuid, p_body text,
  p_art_id text default null, p_art_title text default null, p_art_text text default null)
returns bigint language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  cv public.conversations%rowtype;
  other uuid;
  v_body text := nullif(btrim(coalesce(p_body, '')), '');
  v_art text := nullif(p_art_text, '');
  v_id bigint;
  recent int;
  volume bigint;
  rc int;
begin
  select * into cv from public.conversations where id = p_conversation;
  if not found or not public.is_member(p_conversation) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  if not cv.is_group then
    other := public.dm_partner(cv.dm_key, me);
    if not exists (select 1 from public.profiles where id = other)
       or public.is_blocked_between(me, other) or not public.are_friends(me, other) then
      raise exception 'You can''t message this member' using errcode = '42501';
    end if;
  end if;
  if v_body is null and (v_art is null or btrim(v_art) = '') then
    raise exception 'Write something first' using errcode = '22023';
  end if;
  if char_length(coalesce(v_body, '')) > 2000 then
    raise exception 'Messages can be up to 2000 characters' using errcode = '22001';
  end if;
  if char_length(coalesce(v_art, '')) > 20000 then
    raise exception 'That art is too large to share' using errcode = '22001';
  end if;
  if p_art_id is not null and p_art_id !~ '^[A-Za-z0-9_.:-]{1,200}$' then
    raise exception 'Bad art id' using errcode = '22023';
  end if;
  perform pg_advisory_xact_lock(hashtext('chat:send:' || me::text));
  select count(*) into recent from public.messages
   where sender_id = me and created_at > now() - interval '1 minute';
  if recent >= 30 then
    raise exception 'Slow down a little — too many messages in a minute' using errcode = '54000';
  end if;
  select coalesce(sum(char_length(coalesce(body, '')) + char_length(coalesce(art_text, ''))), 0) into volume
    from public.messages where sender_id = me and created_at > now() - interval '1 hour';
  if volume + char_length(coalesce(v_body, '')) + char_length(coalesce(v_art, '')) > 300000 then
    raise exception 'That is a lot of sending for one hour — please wait a while' using errcode = '54000';
  end if;
  insert into public.messages (conversation_id, sender_id, body, art_id, art_title, art_text)
  values (p_conversation, me, v_body,
          case when v_art is null then null else p_art_id end,
          case when v_art is null then null else nullif(left(btrim(coalesce(p_art_title, '')), 80), '') end,
          v_art)
  returning id into v_id;
  update public.conversations set last_message_at = now() where id = p_conversation;
  update public.conversation_members set last_read_at = now()
   where conversation_id = p_conversation and user_id = me;
  if not cv.is_group then
    -- the friend may have removed this chat from their list: bring it back for them
    insert into public.conversation_members (conversation_id, user_id, last_read_at)
    values (p_conversation, other, now() - interval '1 millisecond')
    on conflict do nothing;
    get diagnostics rc = row_count;
    if rc > 0 then perform public.notify(other, 'conversations'); end if;
  end if;
  return v_id;
end;
$$;

-- ---------------------------------------------------------------------------
-- Live-update feed: at most the newest 200 events per member
-- ---------------------------------------------------------------------------

create index events_user_id_idx on public.events (user_id, id desc);

create or replace function public.notify(p_user uuid, p_kind text)
returns void language plpgsql security definer set search_path = '' as $$
begin
  if p_user is null then return; end if;
  insert into public.events (user_id, kind) values (p_user, p_kind);
  delete from public.events e
   where e.user_id = p_user
     and (e.created_at < now() - interval '7 days'
          or e.id < (select x.id from public.events x where x.user_id = p_user order by x.id desc offset 199 limit 1));
end;
$$;

-- ---------------------------------------------------------------------------
-- Reports keep a copy of what was reported
-- ---------------------------------------------------------------------------

alter table public.reports
  add column message_body      text,
  add column message_art_title text,
  add column message_art_text  text,
  add column message_sent_at   timestamptz;

create or replace function public.report(p_message bigint default null, p_user uuid default null, p_reason text default null)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  m public.messages%rowtype;
  recent int;
begin
  if p_message is null and p_user is null then
    raise exception 'Nothing to report' using errcode = '22023';
  end if;
  if p_message is not null then
    select * into m from public.messages x where x.id = p_message;
    if not found or not public.is_member(m.conversation_id) then
      raise exception 'You can only report messages in your chats' using errcode = '42501';
    end if;
  end if;
  if p_user is not null and not public.can_see_profile(p_user) then
    raise exception 'No such member' using errcode = 'P0002';
  end if;
  select count(*) into recent from public.reports where reporter = me and created_at > now() - interval '1 hour';
  if recent >= 20 then raise exception 'Too many reports — try again later' using errcode = '54000'; end if;
  insert into public.reports (reporter, message_id, reported_user, reason,
                              message_body, message_art_title, message_art_text, message_sent_at)
  values (me, p_message, coalesce(p_user, m.sender_id),
          nullif(left(btrim(coalesce(p_reason, '')), 300), ''),
          m.body, m.art_title, m.art_text, m.created_at);
end;
$$;

create or replace function public.admin_list_reports()
returns table (id bigint, created_at timestamptz, reason text, reporter_username text,
               reported_user uuid, reported_username text, message_id bigint, message_body text,
               message_art_title text, message_deleted boolean, resolved_at timestamptz)
language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.require_admin();
  return query
    select r.id, r.created_at, r.reason, rp.username, r.reported_user, up.username, r.message_id,
           coalesce(r.message_body, m.body), coalesce(r.message_art_title, m.art_title),
           r.message_id is not null and (m.id is null or m.deleted_at is not null), r.resolved_at
      from public.reports r
      left join public.profiles rp on rp.id = r.reporter
      left join public.profiles up on up.id = r.reported_user
      left join public.messages m on m.id = r.message_id
     order by (r.resolved_at is null) desc, r.created_at desc
     limit 200;
end;
$$;

-- ---------------------------------------------------------------------------
-- Admin: strong random invite codes; no race when the last admins step down
-- ---------------------------------------------------------------------------

create or replace function public.admin_create_invite(p_note text default null, p_days int default 14)
returns text language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_admin();
  alphabet text := 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';   -- 32 letters: no 0/O or 1/I mix-ups
  bytes bytea;
  v text;
  i int;
  open_count int;
begin
  select count(*) into open_count from public.invites
   where used_at is null and revoked_at is null and (expires_at is null or expires_at > now());
  if open_count >= 50 then
    raise exception 'Too many unused invites — revoke some first' using errcode = '54000';
  end if;
  loop
    -- gen_random_uuid() draws on the strong random source; bytes 0-5 and 10-11 are
    -- fully random (the version/variant bits live in bytes 6 and 8). 256 % 32 = 0: no bias.
    bytes := uuid_send(gen_random_uuid());
    v := '';
    foreach i in array array[0, 1, 2, 3, 4, 5, 10, 11] loop
      v := v || substr(alphabet, 1 + get_byte(bytes, i) % 32, 1);
    end loop;
    exit when not exists (select 1 from public.invites where code = v);
  end loop;
  insert into public.invites (code, created_by, note, expires_at)
  values (v, me, nullif(left(btrim(coalesce(p_note, '')), 80), ''),
          case when p_days is null or p_days <= 0 then null
               else now() + make_interval(days => least(p_days, 365)) end);
  return v;
end;
$$;

create or replace function public.admin_set_admin(p_user uuid, p_on boolean)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_admin();
begin
  perform 1 from public.profiles where is_admin for update;      -- one change at a time
  if not coalesce(p_on, false)
     and (select count(*) from public.profiles where is_admin and id <> p_user) < 1 then
    raise exception 'Frostline chat needs at least one admin' using errcode = '22023';
  end if;
  update public.profiles set is_admin = coalesce(p_on, false) where id = p_user;
  if not found then raise exception 'No such member' using errcode = 'P0002'; end if;
end;
$$;

-- ---------------------------------------------------------------------------
-- Who may call what (new + replaced functions), and safer defaults from now on
-- ---------------------------------------------------------------------------

revoke execute on all functions in schema public from public, anon, authenticated;
grant execute on function
  public.set_display_name(text), public.my_profile(),
  public.my_friends(), public.my_blocked(),
  public.send_friend_request(text), public.respond_friend_request(uuid, boolean), public.remove_friend(uuid),
  public.block_user(uuid), public.unblock_user(uuid),
  public.start_dm(uuid), public.create_group(text, uuid[]), public.add_group_members(uuid, uuid[]),
  public.remove_group_member(uuid, uuid), public.rename_group(uuid, text), public.leave_conversation(uuid),
  public.conversation_people(uuid), public.my_conversations(),
  public.send_message(uuid, text, text, text, text), public.get_messages(uuid, bigint, int),
  public.delete_message(bigint), public.mark_read(uuid),
  public.report(bigint, uuid, text),
  public.admin_create_invite(text, int), public.admin_revoke_invite(text), public.admin_list_invites(),
  public.admin_list_members(), public.admin_set_admin(uuid, boolean),
  public.admin_list_reports(), public.admin_resolve_report(bigint), public.admin_delete_message(bigint),
  public.is_member(uuid), public.is_admin(), public.can_see_profile(uuid)
  to authenticated;

alter default privileges in schema public revoke all on tables from anon, authenticated;
alter default privileges in schema public revoke all on sequences from anon, authenticated;
alter default privileges in schema public revoke execute on functions from public, anon, authenticated;
