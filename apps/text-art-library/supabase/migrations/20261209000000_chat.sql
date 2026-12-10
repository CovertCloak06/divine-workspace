-- Frostline chat — invite-only accounts, friends, one-to-one and group chats.
--
-- Runs on Supabase (Postgres + Supabase Auth + Realtime). Design rules:
--   * Every table has Row Level Security ON. A member can only ever read chats they
--     are in; nobody who is signed out can read anything.
--   * All changes go through the functions below (security definer, empty search_path,
--     every check done inside). Browsers get no INSERT/UPDATE/DELETE on any table.
--   * Accounts exist ONLY through an invite. The trigger on auth.users refuses any new
--     account without a valid, unused invite code — whichever way it was created.
--     The `chat-account` Edge Function creates accounts as
--     `<username>@frostline.invalid` (Supabase Auth needs an email-shaped name; the
--     reserved .invalid domain can never receive mail).
--   * The first account ever created becomes the admin.

-- ---------------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------------

create table public.profiles (
  id           uuid primary key references auth.users (id) on delete cascade,
  username     text not null unique check (username ~ '^[a-z0-9_]{3,20}$'),
  display_name text check (display_name is null or char_length(display_name) between 1 and 40),
  is_admin     boolean not null default false,
  created_at   timestamptz not null default now()
);

create table public.invites (
  code       text primary key check (code ~ '^[A-Z0-9]{8}$'),
  created_by uuid references public.profiles (id) on delete set null,
  note       text check (note is null or char_length(note) <= 80),
  created_at timestamptz not null default now(),
  expires_at timestamptz,
  used_by    uuid references public.profiles (id) on delete set null,
  used_at    timestamptz,
  revoked_at timestamptz
);
create index invites_created_by_idx on public.invites (created_by);
create index invites_used_by_idx on public.invites (used_by);

create table public.friendships (
  user_a       uuid not null references public.profiles (id) on delete cascade,
  user_b       uuid not null references public.profiles (id) on delete cascade,
  requested_by uuid not null references public.profiles (id) on delete cascade,
  status       text not null check (status in ('pending', 'accepted')),
  created_at   timestamptz not null default now(),
  responded_at timestamptz,
  primary key (user_a, user_b),
  check (user_a < user_b),
  check (requested_by = user_a or requested_by = user_b)
);
create index friendships_user_b_idx on public.friendships (user_b);
create index friendships_requested_by_idx on public.friendships (requested_by, created_at desc);

create table public.blocks (
  blocker    uuid not null references public.profiles (id) on delete cascade,
  blocked    uuid not null references public.profiles (id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (blocker, blocked),
  check (blocker <> blocked)
);
create index blocks_blocked_idx on public.blocks (blocked);

create table public.conversations (
  id              uuid primary key default gen_random_uuid(),
  is_group        boolean not null,
  name            text check (name is null or char_length(name) between 1 and 40),
  dm_key          text unique,        -- one-to-one chats: '<smaller uuid>:<larger uuid>'
  created_by      uuid references public.profiles (id) on delete set null,
  created_at      timestamptz not null default now(),
  last_message_at timestamptz,
  check ((is_group and dm_key is null and name is not null) or (not is_group and dm_key is not null and name is null))
);
create index conversations_created_by_idx on public.conversations (created_by);

create table public.conversation_members (
  conversation_id uuid not null references public.conversations (id) on delete cascade,
  user_id         uuid not null references public.profiles (id) on delete cascade,
  role            text not null default 'member' check (role in ('owner', 'member')),
  joined_at       timestamptz not null default now(),
  last_read_at    timestamptz not null default now(),
  primary key (conversation_id, user_id)
);
create index conversation_members_user_idx on public.conversation_members (user_id);

create table public.messages (
  id              bigint generated always as identity primary key,
  conversation_id uuid not null references public.conversations (id) on delete cascade,
  sender_id       uuid references public.profiles (id) on delete set null,
  body            text check (body is null or char_length(body) between 1 and 2000),
  art_id          text check (art_id is null or art_id ~ '^[A-Za-z0-9_.:-]{1,200}$'),
  art_title       text check (art_title is null or char_length(art_title) <= 80),
  art_text        text check (art_text is null or char_length(art_text) <= 20000),
  created_at      timestamptz not null default now(),
  deleted_at      timestamptz,
  check (deleted_at is not null or body is not null or art_text is not null)
);
create index messages_conversation_idx on public.messages (conversation_id, id desc);
create index messages_sender_recent_idx on public.messages (sender_id, created_at desc);

create table public.reports (
  id            bigint generated always as identity primary key,
  reporter      uuid references public.profiles (id) on delete set null,
  message_id    bigint references public.messages (id) on delete set null,
  reported_user uuid references public.profiles (id) on delete set null,
  reason        text check (reason is null or char_length(reason) <= 300),
  created_at    timestamptz not null default now(),
  resolved_at   timestamptz,
  resolved_by   uuid references public.profiles (id) on delete set null
);
create index reports_reporter_idx on public.reports (reporter, created_at desc);
create index reports_message_idx on public.reports (message_id);
create index reports_reported_user_idx on public.reports (reported_user);
create index reports_resolved_by_idx on public.reports (resolved_by);

-- A tiny per-member "something changed, refresh your lists" feed for live updates
-- (friend requests, being added to a group, ...). Only the member can read their own.
create table public.events (
  id         bigint generated always as identity primary key,
  user_id    uuid not null references public.profiles (id) on delete cascade,
  kind       text not null check (kind in ('friends', 'conversations')),
  created_at timestamptz not null default now()
);
create index events_user_idx on public.events (user_id, created_at);

-- ---------------------------------------------------------------------------
-- Helpers (security definer so the read rules can use them without recursion)
-- ---------------------------------------------------------------------------

create function public.is_member(p_conversation uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.conversation_members m
     where m.conversation_id = p_conversation and m.user_id = auth.uid()
  );
$$;

create function public.is_admin()
returns boolean language sql stable security definer set search_path = '' as $$
  select coalesce((select p.is_admin from public.profiles p where p.id = auth.uid()), false);
$$;

create function public.are_friends(p_a uuid, p_b uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.friendships f
     where f.user_a = least(p_a, p_b) and f.user_b = greatest(p_a, p_b) and f.status = 'accepted'
  );
$$;

create function public.is_blocked_between(p_a uuid, p_b uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.blocks b
     where (b.blocker = p_a and b.blocked = p_b) or (b.blocker = p_b and b.blocked = p_a)
  );
$$;

-- A member can see the profile of: themselves, their friends and friend requests,
-- people they share a chat with. Admins can see everyone.
create function public.can_see_profile(p_id uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select auth.uid() is not null and (
       p_id = auth.uid()
    or public.is_admin()
    or exists (select 1 from public.friendships f
                where f.user_a = least(auth.uid(), p_id) and f.user_b = greatest(auth.uid(), p_id))
    or exists (select 1 from public.conversation_members a
                 join public.conversation_members b on b.conversation_id = a.conversation_id
                where a.user_id = auth.uid() and b.user_id = p_id)
  );
$$;

create function public.require_member_id()
returns uuid language plpgsql stable security definer set search_path = '' as $$
declare v uuid := auth.uid();
begin
  if v is null or not exists (select 1 from public.profiles p where p.id = v) then
    raise exception 'Sign in first' using errcode = '28000';
  end if;
  return v;
end;
$$;

create function public.require_admin()
returns uuid language plpgsql stable security definer set search_path = '' as $$
declare me uuid := public.require_member_id();
begin
  if not public.is_admin() then raise exception 'Admins only' using errcode = '42501'; end if;
  return me;
end;
$$;

create function public.notify(p_user uuid, p_kind text)
returns void language plpgsql security definer set search_path = '' as $$
begin
  if p_user is null then return; end if;
  delete from public.events where user_id = p_user and created_at < now() - interval '7 days';
  insert into public.events (user_id, kind) values (p_user, p_kind);
end;
$$;

-- The other person in a one-to-one chat, from its key (works even if they left it).
create function public.dm_partner(p_dm_key text, p_me uuid)
returns uuid language sql immutable set search_path = '' as $$
  select case when split_part(p_dm_key, ':', 1)::uuid = p_me
              then split_part(p_dm_key, ':', 2)::uuid
              else split_part(p_dm_key, ':', 1)::uuid end;
$$;

-- ---------------------------------------------------------------------------
-- Invite-only accounts: the gate on auth.users
-- ---------------------------------------------------------------------------

-- BEFORE INSERT: refuse any account that is not '<username>@frostline.invalid' with a
-- valid, unused invite code in its sign-up data. (Supabase Auth writes user_metadata
-- in the INSERT itself; app_metadata only arrives in a later UPDATE, so it can't be
-- used here.) Knowing a valid code is the permission to join.
create function public.chat_gate_new_user()
returns trigger language plpgsql security definer set search_path = '' as $$
declare
  v_email text := lower(coalesce(new.email, ''));
  v_code  text := upper(btrim(coalesce(new.raw_user_meta_data ->> 'invite', '')));
  v_inv   public.invites%rowtype;
begin
  if v_email !~ '^[a-z0-9_]{3,20}@frostline\.invalid$' then
    raise exception 'Frostline chat accounts need an invite' using errcode = '42501';
  end if;
  if v_code = '' then
    raise exception 'Frostline chat is invite-only' using errcode = '42501';
  end if;
  select * into v_inv from public.invites i where i.code = v_code for update;
  if not found or v_inv.used_at is not null or v_inv.revoked_at is not null
     or (v_inv.expires_at is not null and v_inv.expires_at < now()) then
    raise exception 'That invite code is not valid' using errcode = '42501';
  end if;
  if exists (select 1 from public.profiles p where p.username = split_part(v_email, '@', 1)) then
    raise exception 'That username is taken' using errcode = '23505';
  end if;
  return new;
end;
$$;

-- AFTER INSERT: create the profile and use up the invite, in the same transaction.
create function public.chat_handle_new_user()
returns trigger language plpgsql security definer set search_path = '' as $$
declare
  v_name text := split_part(lower(new.email), '@', 1);
  v_code text := upper(btrim(new.raw_user_meta_data ->> 'invite'));
  v_disp text := nullif(left(btrim(coalesce(new.raw_user_meta_data ->> 'display_name', '')), 40), '');
  v_first boolean := not exists (select 1 from public.profiles);
begin
  insert into public.profiles (id, username, display_name, is_admin)
  values (new.id, v_name, v_disp, v_first);
  update public.invites set used_by = new.id, used_at = now() where code = v_code;
  return new;
end;
$$;

create trigger chat_gate_new_user before insert on auth.users
  for each row execute function public.chat_gate_new_user();
create trigger chat_handle_new_user after insert on auth.users
  for each row execute function public.chat_handle_new_user();

-- When someone leaves a chat (or their account is removed): the last one out deletes
-- the chat, and a group whose owner left gets the longest-standing member as owner.
create function public.chat_after_member_removed()
returns trigger language plpgsql security definer set search_path = '' as $$
declare heir uuid;
begin
  if not exists (select 1 from public.conversations c where c.id = old.conversation_id) then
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

create trigger chat_after_member_removed after delete on public.conversation_members
  for each row execute function public.chat_after_member_removed();

-- ---------------------------------------------------------------------------
-- Row Level Security — read rules (all writes go through the functions below)
-- ---------------------------------------------------------------------------

alter table public.profiles             enable row level security;
alter table public.invites              enable row level security;
alter table public.friendships          enable row level security;
alter table public.blocks               enable row level security;
alter table public.conversations        enable row level security;
alter table public.conversation_members enable row level security;
alter table public.messages             enable row level security;
alter table public.reports              enable row level security;
alter table public.events               enable row level security;

create policy "see allowed profiles" on public.profiles
  for select to authenticated using (public.can_see_profile(id));
create policy "admins see invites" on public.invites
  for select to authenticated using (public.is_admin());
create policy "see own friendships" on public.friendships
  for select to authenticated using ((select auth.uid()) in (user_a, user_b));
create policy "see own blocks" on public.blocks
  for select to authenticated using (blocker = (select auth.uid()));
create policy "see own chats" on public.conversations
  for select to authenticated using (public.is_member(id));
create policy "see members of own chats" on public.conversation_members
  for select to authenticated using (public.is_member(conversation_id));
create policy "see messages of own chats" on public.messages
  for select to authenticated using (public.is_member(conversation_id));
create policy "admins see reports" on public.reports
  for select to authenticated using (public.is_admin());
create policy "see own events" on public.events
  for select to authenticated using (user_id = (select auth.uid()));

-- Browsers may only read (through the rules above). Signed-out visitors get nothing.
revoke all on table
  public.profiles, public.invites, public.friendships, public.blocks, public.conversations,
  public.conversation_members, public.messages, public.reports, public.events
  from anon, authenticated;
grant select on table
  public.profiles, public.invites, public.friendships, public.blocks, public.conversations,
  public.conversation_members, public.messages, public.reports, public.events
  to authenticated;
revoke all on all sequences in schema public from anon, authenticated;

-- ---------------------------------------------------------------------------
-- Profile
-- ---------------------------------------------------------------------------

create function public.set_display_name(p_name text)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_member_id();
begin
  update public.profiles
     set display_name = nullif(left(btrim(coalesce(p_name, '')), 40), '')
   where id = me;
end;
$$;

-- ---------------------------------------------------------------------------
-- Friends and blocks
-- ---------------------------------------------------------------------------

create function public.my_friends()
returns table (user_id uuid, username text, display_name text, status text, incoming boolean, since timestamptz)
language sql stable security definer set search_path = '' as $$
  select o.id, o.username, o.display_name, f.status,
         f.requested_by <> auth.uid(), coalesce(f.responded_at, f.created_at)
    from public.friendships f
    join public.profiles o on o.id = case when f.user_a = auth.uid() then f.user_b else f.user_a end
   where auth.uid() in (f.user_a, f.user_b)
   order by f.status desc, lower(coalesce(o.display_name, o.username));
$$;

create function public.my_blocked()
returns table (user_id uuid, username text, display_name text)
language sql stable security definer set search_path = '' as $$
  select p.id, p.username, p.display_name
    from public.blocks b join public.profiles p on p.id = b.blocked
   where b.blocker = auth.uid()
   order by lower(p.username);
$$;

create function public.send_friend_request(p_username text)
returns text language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  them uuid;
  f public.friendships%rowtype;
  recent int;
begin
  select p.id into them from public.profiles p
   where p.username = lower(btrim(coalesce(p_username, '')));
  if them is null then raise exception 'No member with that username' using errcode = 'P0002'; end if;
  if them = me then raise exception 'That is you' using errcode = '22023'; end if;
  if public.is_blocked_between(me, them) then
    raise exception 'You can''t add this member' using errcode = '42501';
  end if;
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
  select count(*) into recent from public.friendships
   where requested_by = me and created_at > now() - interval '1 hour';
  if recent >= 30 then
    raise exception 'Too many friend requests — try again later' using errcode = '54000';
  end if;
  insert into public.friendships (user_a, user_b, requested_by, status)
  values (least(me, them), greatest(me, them), me, 'pending');
  perform public.notify(them, 'friends');
  return 'requested';
end;
$$;

create function public.respond_friend_request(p_user uuid, p_accept boolean)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_member_id();
begin
  if p_accept then
    update public.friendships set status = 'accepted', responded_at = now()
     where user_a = least(me, p_user) and user_b = greatest(me, p_user)
       and status = 'pending' and requested_by = p_user;
    if not found then raise exception 'No request to accept' using errcode = 'P0002'; end if;
  else
    delete from public.friendships
     where user_a = least(me, p_user) and user_b = greatest(me, p_user)
       and status = 'pending' and requested_by = p_user;
    if not found then return; end if;
  end if;
  perform public.notify(p_user, 'friends');
end;
$$;

-- Unfriend, or cancel a request you sent.
create function public.remove_friend(p_user uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_member_id();
begin
  delete from public.friendships where user_a = least(me, p_user) and user_b = greatest(me, p_user);
  if found then perform public.notify(p_user, 'friends'); end if;
end;
$$;

create function public.block_user(p_user uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_member_id();
begin
  if p_user = me then raise exception 'That is you' using errcode = '22023'; end if;
  if not exists (select 1 from public.profiles where id = p_user) then
    raise exception 'No such member' using errcode = 'P0002';
  end if;
  insert into public.blocks (blocker, blocked) values (me, p_user) on conflict do nothing;
  delete from public.friendships where user_a = least(me, p_user) and user_b = greatest(me, p_user);
  if found then perform public.notify(p_user, 'friends'); end if;
end;
$$;

create function public.unblock_user(p_user uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_member_id();
begin
  delete from public.blocks where blocker = me and blocked = p_user;
end;
$$;

-- ---------------------------------------------------------------------------
-- Conversations
-- ---------------------------------------------------------------------------

-- Open (or reopen) the one-to-one chat with a friend.
create function public.start_dm(p_user uuid)
returns uuid language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  k text;
  c uuid;
begin
  if p_user is null or p_user = me then raise exception 'Pick a friend' using errcode = '22023'; end if;
  if not public.are_friends(me, p_user) then
    raise exception 'You can only message friends' using errcode = '42501';
  end if;
  if public.is_blocked_between(me, p_user) then
    raise exception 'You can''t message this member' using errcode = '42501';
  end if;
  k := least(me, p_user)::text || ':' || greatest(me, p_user)::text;
  select id into c from public.conversations where dm_key = k;
  if c is null then
    insert into public.conversations (is_group, dm_key, created_by) values (false, k, me)
    on conflict (dm_key) do nothing
    returning id into c;
    if c is null then
      select id into c from public.conversations where dm_key = k;
    else
      insert into public.conversation_members (conversation_id, user_id) values (c, p_user)
      on conflict do nothing;
      perform public.notify(p_user, 'conversations');
    end if;
  end if;
  insert into public.conversation_members (conversation_id, user_id) values (c, me)
  on conflict do nothing;
  return c;
end;
$$;

create function public.create_group(p_name text, p_members uuid[])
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
  insert into public.conversations (is_group, name, created_by) values (true, v_name, me) returning id into c;
  insert into public.conversation_members (conversation_id, user_id, role) values (c, me, 'owner');
  insert into public.conversation_members (conversation_id, user_id, role)
  select c, x, 'member' from unnest(people) x;
  foreach u in array people loop perform public.notify(u, 'conversations'); end loop;
  return c;
end;
$$;

create function public.require_group_owner(p_conversation uuid)
returns uuid language plpgsql stable security definer set search_path = '' as $$
declare me uuid := public.require_member_id();
begin
  if not exists (select 1 from public.conversation_members m
                   join public.conversations cv on cv.id = m.conversation_id
                  where m.conversation_id = p_conversation and m.user_id = me
                    and m.role = 'owner' and cv.is_group) then
    raise exception 'Only the group''s owner can do that' using errcode = '42501';
  end if;
  return me;
end;
$$;

create function public.add_group_members(p_conversation uuid, p_members uuid[])
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_group_owner(p_conversation);
  people uuid[];
  u uuid;
  n int;
begin
  select coalesce(array_agg(distinct x), '{}') into people
    from unnest(coalesce(p_members, '{}')) x
   where x is not null and x <> me
     and not exists (select 1 from public.conversation_members m
                      where m.conversation_id = p_conversation and m.user_id = x);
  foreach u in array people loop
    if not public.are_friends(me, u) or public.is_blocked_between(me, u) then
      raise exception 'You can only add your friends' using errcode = '42501';
    end if;
  end loop;
  select count(*) into n from public.conversation_members where conversation_id = p_conversation;
  if n + cardinality(people) > 50 then
    raise exception 'A group can have up to 50 people' using errcode = '22023';
  end if;
  insert into public.conversation_members (conversation_id, user_id, role)
  select p_conversation, x, 'member' from unnest(people) x;
  foreach u in array people loop perform public.notify(u, 'conversations'); end loop;
end;
$$;

create function public.remove_group_member(p_conversation uuid, p_user uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_group_owner(p_conversation);
begin
  if p_user = me then raise exception 'Use Leave instead' using errcode = '22023'; end if;
  delete from public.conversation_members where conversation_id = p_conversation and user_id = p_user;
  if found then perform public.notify(p_user, 'conversations'); end if;
end;
$$;

create function public.rename_group(p_conversation uuid, p_name text)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_group_owner(p_conversation);
  v_name text := btrim(coalesce(p_name, ''));
  u uuid;
begin
  if char_length(v_name) not between 1 and 40 then
    raise exception 'Give the group a name (up to 40 characters)' using errcode = '22023';
  end if;
  update public.conversations set name = v_name where id = p_conversation;
  for u in select m.user_id from public.conversation_members m
            where m.conversation_id = p_conversation and m.user_id <> me loop
    perform public.notify(u, 'conversations');
  end loop;
end;
$$;

-- Leave a group, or remove a one-to-one chat from your list (it comes back if the
-- friend writes again). The last one out deletes the chat for good.
create function public.leave_conversation(p_conversation uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  grp boolean;
  u uuid;
begin
  select is_group into grp from public.conversations where id = p_conversation;
  delete from public.conversation_members where conversation_id = p_conversation and user_id = me;
  if found and grp then
    for u in select m.user_id from public.conversation_members m where m.conversation_id = p_conversation loop
      perform public.notify(u, 'conversations');
    end loop;
  end if;
end;
$$;

-- Everyone in a chat you're in, with names.
create function public.conversation_people(p_conversation uuid)
returns table (user_id uuid, username text, display_name text, role text, joined_at timestamptz)
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.is_member(p_conversation) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  return query
    select m.user_id, p.username, p.display_name, m.role, m.joined_at
      from public.conversation_members m join public.profiles p on p.id = m.user_id
     where m.conversation_id = p_conversation
     order by m.role = 'owner' desc, m.joined_at;
end;
$$;

-- The chats list: name (or the friend's name for one-to-one), last message, unread count.
create function public.my_conversations()
returns table (
  id uuid, is_group boolean, name text, other_user uuid, other_username text, other_display_name text,
  member_count int, last_message_at timestamptz, last_preview text, last_sender uuid, unread int, my_role text,
  created_at timestamptz)
language sql stable security definer set search_path = '' as $$
  select c.id, c.is_group, c.name,
         o.id, o.username, o.display_name,
         (select count(*)::int from public.conversation_members mm where mm.conversation_id = c.id),
         c.last_message_at,
         lm.preview, lm.sender_id,
         (select count(*)::int from public.messages x
           where x.conversation_id = c.id and x.created_at > me.last_read_at
             and x.sender_id is distinct from auth.uid() and x.deleted_at is null),
         me.role, c.created_at
    from public.conversation_members me
    join public.conversations c on c.id = me.conversation_id
    left join public.profiles o on not c.is_group and o.id = public.dm_partner(c.dm_key, auth.uid())
    left join lateral (
      select case when x.deleted_at is not null then 'Message deleted'
                  when x.body is null then 'Shared art: ' || coalesce(x.art_title, 'untitled')
                  else left(x.body, 120) end as preview,
             x.sender_id
        from public.messages x where x.conversation_id = c.id order by x.id desc limit 1
    ) lm on true
   where me.user_id = auth.uid()
   order by coalesce(c.last_message_at, c.created_at) desc;
$$;

-- ---------------------------------------------------------------------------
-- Messages
-- ---------------------------------------------------------------------------

create function public.send_message(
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
  select count(*) into recent from public.messages
   where sender_id = me and created_at > now() - interval '1 minute';
  if recent >= 30 then
    raise exception 'Slow down a little — too many messages in a minute' using errcode = '54000';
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

-- A page of a chat's messages (newest first), with the senders' names.
create function public.get_messages(p_conversation uuid, p_before bigint default null, p_limit int default 50)
returns table (id bigint, sender_id uuid, sender_username text, sender_display_name text, body text,
               art_id text, art_title text, art_text text, created_at timestamptz, deleted_at timestamptz)
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.is_member(p_conversation) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  return query
    select m.id, m.sender_id, p.username, p.display_name, m.body, m.art_id, m.art_title, m.art_text,
           m.created_at, m.deleted_at
      from public.messages m left join public.profiles p on p.id = m.sender_id
     where m.conversation_id = p_conversation and (p_before is null or m.id < p_before)
     order by m.id desc
     limit greatest(1, least(coalesce(p_limit, 50), 100));
end;
$$;

-- Take back your own message (it stays as "Message deleted").
create function public.delete_message(p_message bigint)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_member_id();
begin
  update public.messages
     set deleted_at = now(), body = null, art_id = null, art_title = null, art_text = null
   where id = p_message and sender_id = me and deleted_at is null;
  if not found then raise exception 'You can only delete your own messages' using errcode = '42501'; end if;
end;
$$;

create function public.mark_read(p_conversation uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_member_id();
begin
  update public.conversation_members set last_read_at = now()
   where conversation_id = p_conversation and user_id = me;
end;
$$;

-- ---------------------------------------------------------------------------
-- Reports
-- ---------------------------------------------------------------------------

create function public.report(p_message bigint default null, p_user uuid default null, p_reason text default null)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  recent int;
begin
  if p_message is null and p_user is null then
    raise exception 'Nothing to report' using errcode = '22023';
  end if;
  if p_message is not null and not exists (
       select 1 from public.messages m where m.id = p_message and public.is_member(m.conversation_id)) then
    raise exception 'You can only report messages in your chats' using errcode = '42501';
  end if;
  if p_user is not null and not public.can_see_profile(p_user) then
    raise exception 'No such member' using errcode = 'P0002';
  end if;
  select count(*) into recent from public.reports where reporter = me and created_at > now() - interval '1 hour';
  if recent >= 20 then raise exception 'Too many reports — try again later' using errcode = '54000'; end if;
  insert into public.reports (reporter, message_id, reported_user, reason)
  values (me, p_message,
          coalesce(p_user, (select sender_id from public.messages where id = p_message)),
          nullif(left(btrim(coalesce(p_reason, '')), 300), ''));
end;
$$;

-- ---------------------------------------------------------------------------
-- Admin (profiles.is_admin = true)
-- ---------------------------------------------------------------------------

create function public.admin_create_invite(p_note text default null, p_days int default 14)
returns text language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_admin();
  alphabet text := 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';   -- no 0/O or 1/I mix-ups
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
    v := '';
    for i in 1..8 loop
      v := v || substr(alphabet, 1 + floor(random() * length(alphabet))::int, 1);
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

create function public.admin_revoke_invite(p_code text)
returns void language plpgsql security definer set search_path = '' as $$
begin
  perform public.require_admin();
  update public.invites set revoked_at = now()
   where code = upper(btrim(coalesce(p_code, ''))) and used_at is null and revoked_at is null;
end;
$$;

create function public.admin_list_invites()
returns table (code text, note text, created_at timestamptz, expires_at timestamptz,
               used_at timestamptz, used_by_username text, revoked_at timestamptz)
language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.require_admin();
  return query
    select i.code, i.note, i.created_at, i.expires_at, i.used_at, u.username, i.revoked_at
      from public.invites i left join public.profiles u on u.id = i.used_by
     order by i.created_at desc
     limit 200;
end;
$$;

create function public.admin_list_members()
returns table (id uuid, username text, display_name text, is_admin boolean, created_at timestamptz)
language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.require_admin();
  return query select p.id, p.username, p.display_name, p.is_admin, p.created_at
                 from public.profiles p order by p.created_at;
end;
$$;

create function public.admin_set_admin(p_user uuid, p_on boolean)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_admin();
begin
  if not coalesce(p_on, false) and p_user = me
     and (select count(*) from public.profiles where is_admin) <= 1 then
    raise exception 'You are the only admin' using errcode = '22023';
  end if;
  update public.profiles set is_admin = coalesce(p_on, false) where id = p_user;
  if not found then raise exception 'No such member' using errcode = 'P0002'; end if;
end;
$$;

create function public.admin_list_reports()
returns table (id bigint, created_at timestamptz, reason text, reporter_username text,
               reported_user uuid, reported_username text, message_id bigint, message_body text,
               message_art_title text, message_deleted boolean, resolved_at timestamptz)
language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.require_admin();
  return query
    select r.id, r.created_at, r.reason, rp.username, r.reported_user, up.username, r.message_id,
           m.body, m.art_title, m.deleted_at is not null, r.resolved_at
      from public.reports r
      left join public.profiles rp on rp.id = r.reporter
      left join public.profiles up on up.id = r.reported_user
      left join public.messages m on m.id = r.message_id
     order by (r.resolved_at is null) desc, r.created_at desc
     limit 200;
end;
$$;

create function public.admin_resolve_report(p_report bigint)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_admin();
begin
  update public.reports set resolved_at = now(), resolved_by = me where id = p_report and resolved_at is null;
end;
$$;

create function public.admin_delete_message(p_message bigint)
returns void language plpgsql security definer set search_path = '' as $$
begin
  perform public.require_admin();
  update public.messages
     set deleted_at = now(), body = null, art_id = null, art_title = null, art_text = null
   where id = p_message and deleted_at is null;
end;
$$;

-- ---------------------------------------------------------------------------
-- Who may call what: only signed-in members, only the functions meant for them.
-- ---------------------------------------------------------------------------

revoke execute on all functions in schema public from public, anon, authenticated;
grant execute on function
  public.set_display_name(text),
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
  -- used inside the read rules, so the reading role needs them too
  public.is_member(uuid), public.is_admin(), public.can_see_profile(uuid)
  to authenticated;

-- ---------------------------------------------------------------------------
-- Live updates (Supabase Realtime applies the read rules above to every event)
-- ---------------------------------------------------------------------------

alter publication supabase_realtime add table public.messages, public.events;
