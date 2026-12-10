-- Frostline chat — Wave 2, step 2: alliances and joining them (design: docs/chat-wave2.md).
--
--   * An admin starts an alliance with a one-use "New alliance" code; whoever uses it (a
--     new account or a signed-in member) becomes its R5. No friend needed, and the admin
--     never joins the group.
--   * One live join link per alliance, made by its R5/R4: people (seats), how long it
--     works (or until stopped), and "R5/R4 let each person in" (on by default). A link
--     without approval only from the R5, for at most 20 people and 2 days.
--   * A new account made from an approval link starts out WAITING: it has no rows anywhere
--     (no chats, no friends), every chat function refuses it, and it can only see its
--     own request. R5/R4 approve (one by one or all at once) or decline (undoable for 14
--     days). A removed person is refused on no-approval links and flagged on the others.
--   * Waiting accounts nobody let in delete themselves after 7 days.
--   * The alliance's R5 can't simply leave (hand over first). If the R5's account goes
--     anyway, the heir rule still runs and the alliance is flagged for the admins.
--   * The Edge Function's public "link info" and its rate limits use service-only functions.
--   * Names are cleaned: no invisible/direction characters or tick marks, and members
--     can't call themselves admin/Frostline/moderator/official/support or start with "[TAG]".
--   * Small leftovers from the Wave 1 review: live signals say whether a chat's list
--     entry can have changed (msg_seq), so a reaction no longer makes every phone refetch
--     its chats list; replies to your own deleted messages don't count "for you".

-- ---------------------------------------------------------------------------
-- Signals: msg_seq moves only for new, deleted or (un)pinned messages
-- ---------------------------------------------------------------------------

alter table public.chat_signals add column msg_seq bigint not null default 0;
update public.chat_signals set msg_seq = seq;

create or replace function public.chat_signal()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  -- (removing an account can delete one of its chats in the same moment: skip those)
  insert into public.chat_signals (conversation_id, seq, msg_seq, changed_at)
  select new.conversation_id, new.seq,
         case when tg_op = 'INSERT' or old.deleted_at is distinct from new.deleted_at
                   or old.pinned_at is distinct from new.pinned_at then new.seq else 0 end,
         now()
   where exists (select 1 from public.conversations c where c.id = new.conversation_id)
  on conflict (conversation_id) do update
    set seq = greatest(public.chat_signals.seq, excluded.seq),
        msg_seq = greatest(public.chat_signals.msg_seq, excluded.msg_seq),
        changed_at = now();
  return null;
end;
$$;

-- ---------------------------------------------------------------------------
-- Alliances, codes, waiting accounts, join requests
-- ---------------------------------------------------------------------------

alter table public.conversations
  add column is_alliance boolean not null default false,
  add column alliance_tag text check (alliance_tag is null or alliance_tag ~ '^[A-Za-z0-9]{3}$'),
  add column alliance_state int check (alliance_state is null or alliance_state between 1 and 99999),
  add column people_changed_at timestamptz not null default now(),
  add column owner_changed_auto_at timestamptz;
-- the same tag twice is allowed only in different states (WoS tags are unique per state)
create unique index conversations_alliance_tag_idx
  on public.conversations (upper(alliance_tag), coalesce(alliance_state, 0)) where is_alliance and alliance_tag is not null;

alter table public.invites
  add column kind text not null default 'invite' check (kind in ('invite', 'join', 'alliance')),
  add column requires_approval boolean not null default false,
  add column alliance_name text check (alliance_name is null or char_length(alliance_name) between 1 and 40),
  add column alliance_tag text check (alliance_tag is null or alliance_tag ~ '^[A-Za-z0-9]{3}$'),
  add column alliance_state int check (alliance_state is null or alliance_state between 1 and 99999);

alter table public.profiles add column pending boolean not null default false;

create table public.join_requests (
  conversation_id uuid not null references public.conversations (id) on delete cascade,
  user_id         uuid not null references public.profiles (id) on delete cascade,
  code            text references public.invites (code) on delete set null,
  status          text not null default 'pending' check (status in ('pending', 'approved', 'declined', 'removed')),
  created_at      timestamptz not null default now(),
  decided_at      timestamptz,
  decided_by      uuid references public.profiles (id) on delete set null,
  removed_at      timestamptz,
  removed_by      uuid references public.profiles (id) on delete set null,
  primary key (conversation_id, user_id)
);
create index join_requests_pending_idx on public.join_requests (conversation_id) where status = 'pending';
create index join_requests_user_idx on public.join_requests (user_id);
create index join_requests_code_idx on public.join_requests (code);
create index join_requests_decided_by_idx on public.join_requests (decided_by);
create index join_requests_removed_by_idx on public.join_requests (removed_by);
alter table public.join_requests enable row level security;
revoke all on table public.join_requests from anon, authenticated;

-- the Edge Function's rate limits (hashed client address + bucket); service only
create table public.edge_hits (
  bucket text not null,
  at     timestamptz not null default now()
);
create index edge_hits_bucket_idx on public.edge_hits (bucket, at);
create index edge_hits_at_idx on public.edge_hits (at);
alter table public.edge_hits enable row level security;
revoke all on table public.edge_hits from anon, authenticated;

alter table public.group_log drop constraint group_log_action_check;
alter table public.group_log add constraint group_log_action_check
  check (action in ('add', 'remove', 'promote', 'demote', 'handover', 'delete',
                    'approve', 'decline', 'link', 'link_stop', 'start'));

-- ---------------------------------------------------------------------------
-- Names
-- ---------------------------------------------------------------------------

-- Invisible and direction-changing characters and tick marks out; for members
-- (p_strict) also no reserved words and no leading "[TAG]" (badges are drawn by the app).
create function public.chat_clean_name(p_name text, p_strict boolean)
returns text language plpgsql immutable set search_path = '' as $$
declare v text := coalesce(p_name, '');
begin
  v := regexp_replace(v, '[\x00AD\x061C\x180E\x200B-\x200F\x202A-\x202E\x2060-\x2064\x2066-\x206F\xFEFF]', '', 'g');
  v := regexp_replace(v, '[\x2611\x2705\x2713\x2714\x2716]', '', 'g');
  v := btrim(regexp_replace(v, '\s+', ' ', 'g'));
  if p_strict then
    v := btrim(regexp_replace(v, '^\[[^\]]{1,8}\]\s*', ''));
    if v ~* '(admin|frostline|moderator|official|support)' then
      raise exception 'That name isn''t allowed — pick another' using errcode = '22023';
    end if;
  end if;
  return nullif(left(v, 40), '');
end;
$$;

create or replace function public.set_display_name(p_name text)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_account_id();
begin
  update public.profiles
     set display_name = public.chat_clean_name(p_name, not public.is_admin())
   where id = me;
end;
$$;

-- ---------------------------------------------------------------------------
-- Who is signed in, and waiting accounts
-- ---------------------------------------------------------------------------

-- Signed in, and has a profile (waiting accounts included).
create function public.require_account_id()
returns uuid language plpgsql stable security definer set search_path = '' as $$
declare v uuid := auth.uid();
begin
  if v is null or not exists (select 1 from public.profiles p where p.id = v) then
    raise exception 'Sign in first' using errcode = '28000';
  end if;
  return v;
end;
$$;

-- A member who may chat: every chat function goes through this, so waiting accounts
-- are refused everywhere (with a message the app turns into the waiting screen).
create or replace function public.require_member_id()
returns uuid language plpgsql stable security definer set search_path = '' as $$
declare v uuid := public.require_account_id();
begin
  if (select p.pending from public.profiles p where p.id = v) then
    raise exception 'Waiting for an R5/R4 to let you in' using errcode = '42501';
  end if;
  return v;
end;
$$;

-- Waiting accounts never get rows: no chats, no friends (a database rule, not just a
-- function check).
create function public.chat_no_rows_while_waiting()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if tg_table_name = 'conversation_members' then
    if exists (select 1 from public.profiles p where p.id = new.user_id and p.pending) then
      raise exception 'Waiting for an R5/R4 to let you in' using errcode = '42501';
    end if;
  elsif exists (select 1 from public.profiles p where p.id in (new.user_a, new.user_b) and p.pending) then
    raise exception 'Waiting for an R5/R4 to let you in' using errcode = '42501';
  end if;
  return new;
end;
$$;
create trigger chat_no_members_while_waiting before insert on public.conversation_members
  for each row execute function public.chat_no_rows_while_waiting();
create trigger chat_no_friends_while_waiting before insert on public.friendships
  for each row execute function public.chat_no_rows_while_waiting();

-- Waiting accounts can't be found by username.
create or replace function public.send_friend_request(p_username text)
returns text language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  them uuid;
  f public.friendships%rowtype;
begin
  perform public.rate_limit(me, 'friend_request', 30, interval '1 hour');
  select p.id into them from public.profiles p
   where p.username = lower(btrim(coalesce(p_username, ''))) and not p.pending;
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

create or replace function public.admin_set_admin(p_user uuid, p_on boolean)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_admin();
begin
  perform 1 from public.profiles where is_admin for update;      -- one change at a time
  if not coalesce(p_on, false)
     and (select count(*) from public.profiles where is_admin and id <> p_user) < 1 then
    raise exception 'Frostline chat needs at least one admin' using errcode = '22023';
  end if;
  if coalesce(p_on, false) and exists (select 1 from public.profiles where id = p_user and pending) then
    raise exception 'They are still waiting to be let into an alliance' using errcode = '22023';
  end if;
  update public.profiles set is_admin = coalesce(p_on, false) where id = p_user;
  if not found then raise exception 'No such member' using errcode = 'P0002'; end if;
end;
$$;

-- ---------------------------------------------------------------------------
-- Codes: one generator, one validity check (sign-up gate, request_join, link info)
-- ---------------------------------------------------------------------------

create function public.chat_new_code()
returns text language plpgsql volatile security definer set search_path = '' as $$
declare
  alphabet text := 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';   -- 32 letters: no 0/O or 1/I mix-ups
  bytes bytea;
  v text;
  i int;
begin
  loop
    bytes := uuid_send(gen_random_uuid());
    v := '';
    foreach i in array array[0, 1, 2, 3, 4, 5, 10, 11] loop
      v := v || substr(alphabet, 1 + get_byte(bytes, i) % 32, 1);
    end loop;
    exit when not exists (select 1 from public.invites where code = v);
  end loop;
  return v;
end;
$$;

-- The code's row, locked, if it can be used right now; otherwise one plain refusal.
create function public.chat_check_code(p_code text)
returns public.invites language plpgsql security definer set search_path = '' as $$
declare
  v public.invites%rowtype;
  g public.conversations%rowtype;
begin
  select * into v from public.invites i where i.code = upper(btrim(coalesce(p_code, ''))) for update;
  if not found or v.use_count >= v.max_uses or v.revoked_at is not null
     or (v.expires_at is not null and v.expires_at < now()) then
    raise exception 'That invite code is not valid' using errcode = '42501';
  end if;
  if v.kind = 'invite' and v.group_id is not null then
    -- an admin's group code works while its maker is an admin and still leads the group
    if v.created_by is null
       or not exists (select 1 from public.profiles p where p.id = v.created_by and p.is_admin)
       or public.group_rank(v.group_id, v.created_by) < 4 then
      raise exception 'That invite code is not valid' using errcode = '42501';
    end if;
  elsif v.kind = 'join' then
    select * into g from public.conversations c where c.id = v.group_id;
    if not found or not g.is_alliance then
      raise exception 'That invite code is not valid' using errcode = '42501';
    end if;
    -- a link without approval works only while its R5 still leads the alliance
    if not v.requires_approval and (v.created_by is null or public.group_rank(v.group_id, v.created_by) < 5) then
      raise exception 'That invite code is not valid' using errcode = '42501';
    end if;
    if v.requires_approval
       and (select count(*) from public.join_requests r where r.code = v.code and r.status = 'pending') >= 20 then
      raise exception 'The R5/R4 have many people waiting already — try again later' using errcode = '54000';
    end if;
  end if;
  return v;
end;
$$;

-- For the public join screen (called by the Edge Function with the server key only):
-- the alliance's name/tag/state and whether R5/R4 let each person in — only for a live
-- join or alliance code. Everything else gets no row.
create function public.chat_link_info(p_code text)
returns table (kind text, name text, tag text, state int, approval boolean)
language plpgsql security definer set search_path = '' as $$
declare v public.invites%rowtype;
begin
  begin
    v := public.chat_check_code(p_code);
  exception when others then
    return;
  end;
  if v.kind = 'join' then
    return query select 'join'::text, c.name, c.alliance_tag, c.alliance_state, v.requires_approval
                   from public.conversations c where c.id = v.group_id;
  elsif v.kind = 'alliance' then
    return query select 'alliance'::text, v.alliance_name, v.alliance_tag, v.alliance_state, false;
  end if;
end;
$$;

-- A hit against a rate-limit bucket (the Edge Function's sign-up and link-info limits).
-- True when allowed. Service only.
create function public.edge_hit(p_bucket text, p_max int, p_window interval)
returns boolean language plpgsql security definer set search_path = '' as $$
begin
  perform pg_advisory_xact_lock(hashtext('edge:' || p_bucket));
  delete from public.edge_hits where bucket = p_bucket and at < now() - p_window;
  if (select count(*) from public.edge_hits where bucket = p_bucket) >= p_max then
    return false;
  end if;
  insert into public.edge_hits (bucket) values (p_bucket);
  -- old rows of every bucket go eventually
  delete from public.edge_hits where at < now() - interval '2 days';
  return true;
end;
$$;

-- ---------------------------------------------------------------------------
-- Admitting people, starting alliances
-- ---------------------------------------------------------------------------

create function public.chat_notify_leaders(p_group uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare u uuid;
begin
  for u in select m.user_id from public.conversation_members m
            where m.conversation_id = p_group and m.role in ('owner', 'leader') loop
    perform public.notify(u, 'conversations');
  end loop;
end;
$$;

-- Let someone into an alliance (approval, or a link without approval).
create function public.chat_admit(p_group uuid, p_user uuid, p_actor uuid)
returns void language plpgsql security definer set search_path = '' as $$
begin
  perform 1 from public.conversations c where c.id = p_group for update;   -- one change at a time
  if exists (select 1 from public.conversation_members m where m.conversation_id = p_group and m.user_id = p_user) then
    return;
  end if;
  if (select count(*) from public.conversation_members m where m.conversation_id = p_group) >= public.chat_group_cap() then
    raise exception 'The alliance is full (% people)', public.chat_group_cap() using errcode = '54000';
  end if;
  update public.profiles set pending = false where id = p_user and pending;
  insert into public.conversation_members (conversation_id, user_id, role) values (p_group, p_user, 'member');
  insert into public.join_requests (conversation_id, user_id, status, decided_at, decided_by)
  values (p_group, p_user, 'approved', now(), p_actor)
  on conflict (conversation_id, user_id) do update
    set status = 'approved', decided_at = now(), decided_by = p_actor;
  perform public.notify(p_user, 'conversations');
end;
$$;

-- A new alliance from an admin's "New alliance" code, with p_user as its R5.
create function public.chat_start_alliance(p_code text, p_user uuid)
returns uuid language plpgsql security definer set search_path = '' as $$
declare
  v public.invites%rowtype;
  g uuid;
begin
  select * into v from public.invites where code = p_code;
  update public.profiles set pending = false where id = p_user and pending;
  begin
    insert into public.conversations (is_group, is_alliance, name, alliance_tag, alliance_state, created_by)
    values (true, true, v.alliance_name, v.alliance_tag, v.alliance_state, p_user)
    returning id into g;
  exception when unique_violation then
    raise exception 'An alliance with that tag already exists in that state — ask a Frostline admin' using errcode = '23505';
  end;
  insert into public.conversation_members (conversation_id, user_id, role) values (g, p_user, 'owner');
  perform public.chat_log(g, p_user, 'start', p_user, v.alliance_name);
  perform public.notify(p_user, 'conversations');
  return g;
end;
$$;

-- ---------------------------------------------------------------------------
-- Sign-up (the gate before, and the set-up after, a new auth user)
-- ---------------------------------------------------------------------------

create or replace function public.chat_gate_new_user()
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
  v_inv := public.chat_check_code(v_code);
  -- straight into a group: it must have room (checked again, locked, when they are added)
  if v_inv.group_id is not null and (v_inv.kind = 'invite' or not v_inv.requires_approval) then
    perform 1 from public.conversations c where c.id = v_inv.group_id for update;
    if (select count(*) from public.conversation_members m where m.conversation_id = v_inv.group_id)
       >= public.chat_group_cap() then
      raise exception 'That group is full' using errcode = '42501';
    end if;
  end if;
  if exists (select 1 from public.profiles p where p.username = split_part(v_email, '@', 1)) then
    raise exception 'That username is taken' using errcode = '23505';
  end if;
  return new;
end;
$$;

create or replace function public.chat_handle_new_user()
returns trigger language plpgsql security definer set search_path = '' as $$
declare
  v_name text := split_part(lower(new.email), '@', 1);
  v_code text := upper(btrim(new.raw_user_meta_data ->> 'invite'));
  v_disp text;
  v_first int;
  v_inv public.invites%rowtype;
  v_wait boolean;
begin
  begin
    v_disp := public.chat_clean_name(new.raw_user_meta_data ->> 'display_name', true);
  exception when others then
    v_disp := null;                          -- a name that isn't allowed: they pick another later
  end;
  select * into v_inv from public.invites where code = v_code;
  v_wait := v_inv.kind = 'join' and v_inv.requires_approval;
  insert into public.chat_meta (key, value) values ('admin_bootstrapped', 'yes')
  on conflict (key) do nothing;
  get diagnostics v_first = row_count;
  insert into public.profiles (id, username, display_name, is_admin, pending)
  values (new.id, v_name, v_disp, v_first > 0, coalesce(v_wait, false));
  update public.invites
     set use_count = use_count + 1, used_by = new.id, used_at = now()
   where code = v_code;
  insert into public.invite_uses (code, user_id) values (v_code, new.id) on conflict do nothing;
  if v_inv.kind = 'alliance' then
    perform public.chat_start_alliance(v_code, new.id);
  elsif v_inv.kind = 'join' then
    if v_wait then
      insert into public.join_requests (conversation_id, user_id, code, status)
      values (v_inv.group_id, new.id, v_code, 'pending');
      perform public.chat_notify_leaders(v_inv.group_id);
    else
      perform public.chat_admit(v_inv.group_id, new.id, null);
    end if;
  elsif v_inv.group_id is not null and exists (select 1 from public.conversations c where c.id = v_inv.group_id and c.is_group) then
    insert into public.conversation_members (conversation_id, user_id, role)
    values (v_inv.group_id, new.id, 'member') on conflict do nothing;
  end if;
  return new;
end;
$$;

-- ---------------------------------------------------------------------------
-- Joining with a link while signed in, and the waiting account's own view
-- ---------------------------------------------------------------------------

-- status: 'member' (in now), 'waiting' (R5/R4 will let you in), 'owner' (you started an alliance)
create function public.request_join(p_code text)
returns table (status text, conversation_id uuid)
language plpgsql security definer set search_path = '' as $$
#variable_conflict use_column
declare
  me uuid := public.require_account_id();
  v public.invites%rowtype;
  r public.join_requests%rowtype;
  rc int;
  g uuid;
begin
  perform public.rate_limit(me, 'join', 20, interval '1 hour');
  v := public.chat_check_code(p_code);
  if v.kind = 'invite' then
    raise exception 'That code is for making a new account — you already have one' using errcode = '22023';
  end if;
  insert into public.invite_uses (code, user_id) values (v.code, me) on conflict do nothing;
  get diagnostics rc = row_count;
  if v.kind = 'alliance' then
    if rc = 0 then raise exception 'That invite code is not valid' using errcode = '42501'; end if;
    update public.invites set use_count = use_count + 1, used_by = me, used_at = now() where code = v.code;
    g := public.chat_start_alliance(v.code, me);
    return query select 'owner'::text, g;
    return;
  end if;
  g := v.group_id;
  if exists (select 1 from public.conversation_members m where m.conversation_id = g and m.user_id = me) then
    return query select 'member'::text, g;
    return;
  end if;
  select * into r from public.join_requests j where j.conversation_id = g and j.user_id = me for update;
  if found then
    -- already waiting: an approval link keeps them waiting; a link without approval lets them in
    if r.status = 'pending' and v.requires_approval then return query select 'waiting'::text, g; return; end if;
    if r.status = 'declined' and r.decided_at > now() - interval '14 days' then
      raise exception 'An R5/R4 of this alliance said no — ask them in the game' using errcode = '42501';
    end if;
    if r.removed_at is not null and not v.requires_approval then
      raise exception 'Ask an R5/R4 to let you back in' using errcode = '42501';
    end if;
  end if;
  -- a waiting account waits for one alliance at a time
  if (select p.pending from public.profiles p where p.id = me)
     and exists (select 1 from public.join_requests j where j.user_id = me and j.status = 'pending' and j.conversation_id <> g) then
    raise exception 'You are already waiting for another alliance — cancel that first' using errcode = '22023';
  end if;
  if rc > 0 then
    update public.invites set use_count = use_count + 1 where code = v.code;
  end if;
  if v.requires_approval then
    insert into public.join_requests (conversation_id, user_id, code, status, created_at)
    values (g, me, v.code, 'pending', now())
    on conflict (conversation_id, user_id) do update
      set status = 'pending', code = excluded.code, created_at = now(), decided_at = null, decided_by = null;
    perform public.chat_notify_leaders(g);
    return query select 'waiting'::text, g;
  else
    perform public.chat_admit(g, me, null);
    return query select 'member'::text, g;
  end if;
end;
$$;

create function public.cancel_join_request(p_conversation uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_account_id();
begin
  delete from public.join_requests where conversation_id = p_conversation and user_id = me and status = 'pending';
end;
$$;

-- Your own requests: what you are waiting for, or what was declined lately.
create function public.my_join_requests()
returns table (conversation_id uuid, name text, tag text, state int, status text, created_at timestamptz, decided_at timestamptz)
language plpgsql stable security definer set search_path = '' as $$
declare me uuid := public.require_account_id();
begin
  return query
    select r.conversation_id, c.name, c.alliance_tag, c.alliance_state, r.status, r.created_at, r.decided_at
      from public.join_requests r join public.conversations c on c.id = r.conversation_id
     where r.user_id = me
       and (r.status = 'pending' or (r.status = 'declined' and r.decided_at > now() - interval '14 days'))
     order by r.created_at desc;
end;
$$;

drop function public.my_profile();
create function public.my_profile()
returns table (id uuid, username text, display_name text, is_admin boolean, pending boolean)
language sql stable security definer set search_path = '' as $$
  select p.id, p.username, p.display_name, p.is_admin, p.pending from public.profiles p where p.id = auth.uid();
$$;

-- ---------------------------------------------------------------------------
-- R5/R4: requests and the join link
-- ---------------------------------------------------------------------------

create function public.group_join_requests(p_conversation uuid)
returns table (user_id uuid, username text, display_name text, status text, created_at timestamptz,
               decided_at timestamptz, decided_by_name text, removed_at timestamptz, removed_by_name text, same_name boolean)
language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.require_group_rank(p_conversation, 4);
  return query
    select r.user_id, p.username, p.display_name, r.status, r.created_at, r.decided_at,
           coalesce(d.display_name, d.username), r.removed_at, coalesce(x.display_name, x.username),
           -- someone already in the alliance has the same name: maybe an impersonator
           exists (select 1 from public.conversation_members m join public.profiles q on q.id = m.user_id
                    where m.conversation_id = p_conversation and m.user_id <> r.user_id
                      and lower(coalesce(q.display_name, q.username)) = lower(coalesce(p.display_name, p.username)))
      from public.join_requests r
      join public.profiles p on p.id = r.user_id
      left join public.profiles d on d.id = r.decided_by
      left join public.profiles x on x.id = r.removed_by
     where r.conversation_id = p_conversation
       and (r.status = 'pending' or (r.status = 'declined' and r.decided_at > now() - interval '14 days'))
     order by r.status = 'pending' desc, r.created_at
     limit 300;
end;
$$;

-- Approve (p_accept) or decline people; p_users null = everyone waiting. Approving a
-- declined person ("let in after all") works too. Returns how many were handled.
create function public.decide_join_requests(p_conversation uuid, p_users uuid[], p_accept boolean)
returns int language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_group_rank(p_conversation, 4);
  u uuid;
  n int := 0;
begin
  for u in
    select r.user_id from public.join_requests r
     where r.conversation_id = p_conversation
       and (p_users is null or r.user_id = any (p_users))
       and (r.status = 'pending' or (coalesce(p_accept, false) and r.status = 'declined'))
     order by r.created_at
     for update
  loop
    if coalesce(p_accept, false) then
      perform public.chat_admit(p_conversation, u, me);
      perform public.chat_log(p_conversation, me, 'approve', u);
    else
      update public.join_requests set status = 'declined', decided_at = now(), decided_by = me
       where conversation_id = p_conversation and user_id = u;
      perform public.chat_log(p_conversation, me, 'decline', u);
      perform public.notify(u, 'conversations');
    end if;
    n := n + 1;
  end loop;
  return n;
end;
$$;

create function public.get_join_link(p_conversation uuid)
returns table (code text, people int, used int, expires_at timestamptz, approval boolean,
               made_by_name text, created_at timestamptz, waiting int)
language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.require_group_rank(p_conversation, 4);
  return query
    select i.code, i.max_uses, i.use_count, i.expires_at, i.requires_approval,
           coalesce(p.display_name, p.username), i.created_at,
           (select count(*)::int from public.join_requests r where r.code = i.code and r.status = 'pending')
      from public.invites i left join public.profiles p on p.id = i.created_by
     where i.group_id = p_conversation and i.kind = 'join' and i.revoked_at is null
       and (i.expires_at is null or i.expires_at > now()) and i.use_count < i.max_uses
     order by i.created_at desc
     limit 1;
end;
$$;

-- A new join link (the alliance's previous one stops). p_days 0 = until stopped.
create function public.make_join_link(p_conversation uuid, p_people int, p_days int, p_approval boolean)
returns text language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_group_rank(p_conversation, 4);
  v text;
begin
  if not exists (select 1 from public.conversations c where c.id = p_conversation and c.is_alliance) then
    raise exception 'Only alliances have join links — ask a Frostline admin' using errcode = '42501';
  end if;
  if coalesce(p_approval, true) then
    if coalesce(p_people, 0) not between 1 and 200 then
      raise exception 'A link is for 1 to 200 people' using errcode = '22023';
    end if;
    if coalesce(p_days, 0) not between 0 and 30 then
      raise exception 'A link works for up to 30 days, or until you stop it' using errcode = '22023';
    end if;
  else
    if public.group_rank(p_conversation, me) < 5 then
      raise exception 'Only the R5 can make a link without approval' using errcode = '42501';
    end if;
    if coalesce(p_people, 0) not between 1 and 20 or coalesce(p_days, 0) not between 1 and 2 then
      raise exception 'A link without approval is for at most 20 people and 2 days' using errcode = '22023';
    end if;
  end if;
  perform public.rate_limit(me, 'join_link', 10, interval '1 day');
  update public.invites set revoked_at = now()
   where group_id = p_conversation and kind = 'join' and revoked_at is null;
  v := public.chat_new_code();
  insert into public.invites (code, created_by, kind, group_id, max_uses, requires_approval, expires_at)
  values (v, me, 'join', p_conversation, p_people, coalesce(p_approval, true),
          case when coalesce(p_days, 0) = 0 then null else now() + make_interval(days => p_days) end);
  perform public.chat_log(p_conversation, me, 'link', null,
    p_people || ' people · ' || case when coalesce(p_days, 0) = 0 then 'until stopped' else p_days || ' days' end
    || case when coalesce(p_approval, true) then '' else ' · no approval' end);
  perform public.chat_sweep();
  return v;
end;
$$;

create function public.stop_join_link(p_conversation uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_group_rank(p_conversation, 4);
begin
  update public.invites set revoked_at = now()
   where group_id = p_conversation and kind = 'join' and revoked_at is null;
  if found then perform public.chat_log(p_conversation, me, 'link_stop', null); end if;
end;
$$;

-- The R5 sets the alliance's tag (3 letters/numbers, kept as typed) and state number.
create function public.set_alliance_tag(p_conversation uuid, p_tag text, p_state int)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_group_rank(p_conversation, 5);
begin
  if not exists (select 1 from public.conversations c where c.id = p_conversation and c.is_alliance) then
    raise exception 'Only alliances have a tag' using errcode = '22023';
  end if;
  begin
    update public.conversations
       set alliance_tag = nullif(btrim(coalesce(p_tag, '')), ''), alliance_state = p_state
     where id = p_conversation;
  exception
    when unique_violation then
      raise exception 'Another alliance in that state already uses that tag' using errcode = '23505';
    when check_violation then
      raise exception 'A tag is 3 letters or numbers; a state is a number' using errcode = '22023';
  end;
end;
$$;

-- ---------------------------------------------------------------------------
-- Leaving and removing in alliances
-- ---------------------------------------------------------------------------

-- The alliance's R5 hands over before leaving (no silent R5 for whoever joined first).
create or replace function public.leave_conversation(p_conversation uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  grp boolean;
  u uuid;
begin
  select is_group into grp from public.conversations where id = p_conversation;
  if exists (select 1 from public.conversations c join public.conversation_members m on m.conversation_id = c.id
              where c.id = p_conversation and c.is_alliance and m.user_id = me and m.role = 'owner')
     and (select count(*) from public.conversation_members m where m.conversation_id = p_conversation) > 1 then
    raise exception 'Hand the alliance over first — tap someone in the member list' using errcode = '22023';
  end if;
  delete from public.conversation_members where conversation_id = p_conversation and user_id = me;
  if found and grp then
    for u in select m.user_id from public.conversation_members m where m.conversation_id = p_conversation loop
      perform public.notify(u, 'conversations');
    end loop;
  end if;
end;
$$;

-- A removed person is marked, so a link without approval refuses them and an approval
-- request from them is flagged.
create or replace function public.remove_group_member(p_conversation uuid, p_user uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_group_rank(p_conversation, 4);
  v_role text;
begin
  if p_user = me then raise exception 'Use Leave instead' using errcode = '22023'; end if;
  perform public.rate_limit(me, 'remove', 30, interval '1 hour');
  delete from public.conversation_members m
   where m.conversation_id = p_conversation and m.user_id = p_user and m.role = 'member'
  returning m.role into v_role;
  if not found then
    if exists (select 1 from public.conversation_members m where m.conversation_id = p_conversation and m.user_id = p_user) then
      raise exception 'Take away their leader rank first' using errcode = '42501';
    end if;
    return;                                   -- already gone
  end if;
  if exists (select 1 from public.conversations c where c.id = p_conversation and c.is_alliance) then
    insert into public.join_requests (conversation_id, user_id, status, removed_at, removed_by)
    values (p_conversation, p_user, 'removed', now(), me)
    on conflict (conversation_id, user_id) do update set status = 'removed', removed_at = now(), removed_by = me;
  end if;
  perform public.chat_log(p_conversation, me, 'remove', p_user);
  perform public.notify(p_user, 'conversations');
end;
$$;

-- When the owner disappears anyway (account removed), the heir rule still runs; in an
-- alliance the change is flagged for the admins.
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

-- Who's who changed: open chats refresh their names and rank chips.
create function public.chat_people_changed()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  update public.conversations set people_changed_at = now()
   where id = coalesce(new.conversation_id, old.conversation_id);
  return null;
end;
$$;
create trigger chat_people_changed after insert or delete or update of role on public.conversation_members
  for each row execute function public.chat_people_changed();

-- ---------------------------------------------------------------------------
-- Admin: alliances (escalations only)
-- ---------------------------------------------------------------------------

create function public.admin_create_alliance(p_name text, p_tag text default null, p_state int default null)
returns text language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_admin();
  v_name text := public.chat_clean_name(p_name, false);
  v_tag text := nullif(btrim(coalesce(p_tag, '')), '');
  v text;
begin
  if v_name is null then raise exception 'Give the alliance a name' using errcode = '22023'; end if;
  if v_tag is not null and v_tag !~ '^[A-Za-z0-9]{3}$' then
    raise exception 'A tag is 3 letters or numbers' using errcode = '22023';
  end if;
  if p_state is not null and p_state not between 1 and 99999 then
    raise exception 'A state is a number' using errcode = '22023';
  end if;
  if v_tag is not null and exists (select 1 from public.conversations c
       where c.is_alliance and upper(c.alliance_tag) = upper(v_tag) and coalesce(c.alliance_state, 0) = coalesce(p_state, 0)) then
    raise exception 'Another alliance in that state already uses that tag' using errcode = '23505';
  end if;
  perform public.rate_limit(me, 'new_alliance', 20, interval '1 day');
  v := public.chat_new_code();
  insert into public.invites (code, created_by, kind, max_uses, expires_at, alliance_name, alliance_tag, alliance_state, note)
  values (v, me, 'alliance', 1, now() + interval '30 days', v_name, v_tag, p_state, 'New alliance: ' || v_name);
  return v;
end;
$$;

create function public.admin_list_alliances()
returns table (id uuid, name text, tag text, state int, owner_id uuid, owner_username text, owner_name text,
               members int, link_live boolean, waiting int, owner_changed_auto_at timestamptz, created_at timestamptz,
               start_code text, start_expires_at timestamptz)
language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.require_admin();
  return query
    select c.id, c.name, c.alliance_tag, c.alliance_state, o.id, o.username, o.display_name,
           (select count(*)::int from public.conversation_members m where m.conversation_id = c.id),
           exists (select 1 from public.invites i where i.group_id = c.id and i.kind = 'join' and i.revoked_at is null
                     and (i.expires_at is null or i.expires_at > now()) and i.use_count < i.max_uses),
           (select count(*)::int from public.join_requests r where r.conversation_id = c.id and r.status = 'pending'),
           c.owner_changed_auto_at, c.created_at, null::text, null::timestamptz
      from public.conversations c
      left join public.conversation_members om on om.conversation_id = c.id and om.role = 'owner'
      left join public.profiles o on o.id = om.user_id
     where c.is_alliance
    union all
    -- "New alliance" codes nobody has used yet
    select null, i.alliance_name, i.alliance_tag, i.alliance_state, null, null, null, 0, false, 0, null, i.created_at,
           i.code, i.expires_at
      from public.invites i
     where i.kind = 'alliance' and i.use_count < i.max_uses and i.revoked_at is null
       and (i.expires_at is null or i.expires_at > now())
     order by 12 desc;
end;
$$;

-- Set the R5 (the old R5 becomes an R4). For "our R5 quit" and hijacked accounts.
create function public.admin_set_owner(p_conversation uuid, p_user uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_admin();
  old_owner uuid;
begin
  select m.user_id into old_owner from public.conversation_members m
   where m.conversation_id = p_conversation and m.role = 'owner';
  perform 1 from public.conversation_members m
   where m.conversation_id = p_conversation and m.user_id in (old_owner, p_user)
   order by m.user_id for update;
  if not exists (select 1 from public.conversation_members m where m.conversation_id = p_conversation and m.user_id = p_user) then
    raise exception 'They are not in this group' using errcode = 'P0002';
  end if;
  if old_owner = p_user then return; end if;
  update public.conversation_members set role = 'leader' where conversation_id = p_conversation and user_id = old_owner;
  update public.conversation_members set role = 'owner' where conversation_id = p_conversation and user_id = p_user;
  update public.conversations set owner_changed_auto_at = null where id = p_conversation;
  perform public.chat_log(p_conversation, me, 'handover', p_user, 'by a Frostline admin');
  perform public.notify(p_user, 'conversations');
  if old_owner is not null then perform public.notify(old_owner, 'conversations'); end if;
end;
$$;

-- An admin takes someone out of an alliance (any rank; the heir rule covers the R5).
create function public.admin_remove_from_group(p_conversation uuid, p_user uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_admin();
begin
  delete from public.conversation_members where conversation_id = p_conversation and user_id = p_user;
  if found then
    perform public.chat_log(p_conversation, me, 'remove', p_user, 'by a Frostline admin');
    perform public.notify(p_user, 'conversations');
  end if;
end;
$$;

-- Stop being an alliance (the group stays as an ordinary group).
create function public.admin_stop_alliance(p_conversation uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_admin();
begin
  update public.conversations set is_alliance = false where id = p_conversation;
  update public.invites set revoked_at = now() where group_id = p_conversation and kind = 'join' and revoked_at is null;
  update public.join_requests set status = 'declined', decided_at = now(), decided_by = me
   where conversation_id = p_conversation and status = 'pending';
end;
$$;

create or replace function public.admin_revoke_invite(p_code text)
returns void language plpgsql security definer set search_path = '' as $$
begin
  perform public.require_admin();
  update public.invites set revoked_at = now()
   where code = upper(btrim(coalesce(p_code, ''))) and use_count < max_uses and revoked_at is null;
end;
$$;

-- Admin invites: only the admins' own codes count, are listed, or are cancelled on demotion.
create or replace function public.admin_create_invite(p_note text default null, p_days int default 14,
                                                      p_max_uses int default 1, p_group uuid default null)
returns text language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_admin();
  v text;
  open_count int;
begin
  if coalesce(p_max_uses, 1) not between 1 and 500 then
    raise exception 'An invite can be used 1 to 500 times' using errcode = '22023';
  end if;
  if p_group is not null and public.group_rank(p_group, me) < 4 then
    raise exception 'Only that group''s owner or leaders can invite people into it' using errcode = '42501';
  end if;
  select count(*) into open_count from public.invites
   where kind = 'invite' and use_count < max_uses and revoked_at is null and (expires_at is null or expires_at > now());
  if open_count >= 50 then
    raise exception 'Too many unused invites — revoke some first' using errcode = '54000';
  end if;
  v := public.chat_new_code();
  insert into public.invites (code, created_by, note, expires_at, max_uses, group_id)
  values (v, me, nullif(left(btrim(coalesce(p_note, '')), 80), ''),
          case when p_days is null or p_days <= 0 then null
               else now() + make_interval(days => least(p_days, 365)) end,
          coalesce(p_max_uses, 1), p_group);
  return v;
end;
$$;

create or replace function public.admin_list_invites()
returns table (code text, note text, created_at timestamptz, expires_at timestamptz,
               used_at timestamptz, used_by_username text, revoked_at timestamptz,
               max_uses int, use_count int, group_name text)
language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.require_admin();
  return query
    select i.code, i.note, i.created_at, i.expires_at, i.used_at, u.username, i.revoked_at,
           i.max_uses, i.use_count, g.name
      from public.invites i
      left join public.profiles u on u.id = i.used_by
      left join public.conversations g on g.id = i.group_id
     where i.kind = 'invite'
     order by i.created_at desc
     limit 200;
end;
$$;

create or replace function public.chat_after_admin_removed()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  update public.invites set revoked_at = now()
   where created_by = new.id and kind = 'invite' and revoked_at is null and use_count < max_uses;
  return null;
end;
$$;

drop function public.admin_list_members();
create function public.admin_list_members()
returns table (id uuid, username text, display_name text, is_admin boolean, created_at timestamptz, pending boolean)
language plpgsql stable security definer set search_path = '' as $$
begin
  perform public.require_admin();
  return query select p.id, p.username, p.display_name, p.is_admin, p.created_at, p.pending
                 from public.profiles p order by p.created_at;
end;
$$;

-- ---------------------------------------------------------------------------
-- Waiting accounts nobody let in remove themselves (at most 25 a run)
-- ---------------------------------------------------------------------------

create function public.chat_sweep()
returns int language plpgsql security definer set search_path = '' as $$
declare
  u uuid;
  n int := 0;
begin
  for u in
    select p.id from public.profiles p
     where p.pending and p.created_at < now() - interval '1 day'
       and not exists (select 1 from public.join_requests r
                        where r.user_id = p.id and r.status = 'pending' and r.created_at > now() - interval '7 days')
       and not exists (select 1 from public.join_requests r
                        where r.user_id = p.id and r.status = 'declined' and r.decided_at > now() - interval '7 days')
     order by p.created_at
     limit 25
  loop
    delete from auth.users where id = u;     -- the profile and its request go with it
    n := n + 1;
  end loop;
  return n;
end;
$$;

-- The daily keep-alive also tidies up (still at most one write an hour).
create or replace function public.keepalive()
returns text language plpgsql security definer set search_path = '' as $$
begin
  if not exists (select 1 from public.chat_meta
                  where key = 'last_ping' and updated_at > now() - interval '1 hour') then
    insert into public.chat_meta (key, value, updated_at) values ('last_ping', now()::text, now())
    on conflict (key) do update set value = excluded.value, updated_at = now()
     where public.chat_meta.updated_at < now() - interval '1 hour';
    perform public.chat_sweep();
  end if;
  return 'ok';
end;
$$;

-- ---------------------------------------------------------------------------
-- The chats list: alliance details, people changes, waiting requests for leaders
-- ---------------------------------------------------------------------------

drop function public.my_conversations();
create function public.my_conversations()
returns table (
  id uuid, is_group boolean, name text, other_user uuid, other_username text, other_display_name text,
  member_count int, last_message_at timestamptz, last_preview text, last_sender uuid, unread int, my_role text,
  created_at timestamptz, for_me int, my_last_read_at timestamptz, pin_count int,
  is_alliance boolean, alliance_tag text, alliance_state int, people_changed_at timestamptz, pending_requests int)
language sql stable security definer set search_path = '' as $$
  select c.id, c.is_group, c.name,
         o.id, o.username, o.display_name,
         (select count(*)::int from public.conversation_members mm where mm.conversation_id = c.id),
         c.last_message_at,
         lm.preview, lm.sender_id,
         un.unread,
         me.role, c.created_at,
         -- one-to-one: everything is for you; groups: only @mentions of you and replies to you
         case when not c.is_group then un.unread else
           (select count(*)::int from public.messages x
             where x.conversation_id = c.id and x.created_at > me.last_read_at
               and x.sender_id is distinct from auth.uid() and x.deleted_at is null
               and not exists (select 1 from public.blocks b where b.blocker = auth.uid() and b.blocked = x.sender_id)
               and (auth.uid() = any (x.mentions)
                    or (select r.sender_id from public.messages r where r.id = x.reply_to and r.deleted_at is null) = auth.uid()))
         end,
         me.last_read_at,
         (select count(*)::int from public.messages x
           where x.conversation_id = c.id and x.pinned_at is not null and x.deleted_at is null),
         c.is_alliance, c.alliance_tag, c.alliance_state, c.people_changed_at,
         case when me.role in ('owner', 'leader') then
           (select count(*)::int from public.join_requests r where r.conversation_id = c.id and r.status = 'pending')
         else 0 end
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
    cross join lateral (
      select count(*)::int as unread from public.messages x
       where x.conversation_id = c.id and x.created_at > me.last_read_at
         and x.sender_id is distinct from auth.uid() and x.deleted_at is null
         and not exists (select 1 from public.blocks b where b.blocker = auth.uid() and b.blocked = x.sender_id)
    ) un
   where me.user_id = auth.uid()
   order by coalesce(c.last_message_at, c.created_at) desc;
$$;

-- ---------------------------------------------------------------------------
-- Who may call what. The Edge Function's helpers (chat_link_info, edge_hit,
-- chat_sweep) stay with the server key only.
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
  public.is_member(uuid), public.is_admin(), public.can_see_profile(uuid)
  to authenticated;
grant execute on function public.keepalive() to anon, authenticated;
