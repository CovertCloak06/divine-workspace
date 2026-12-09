-- Frostline chat — Wave 0 foundations (before the v2 features are built on top).
--
--   * Lighter live updates. Every message gets a change number (seq) that is renewed
--     whenever the message changes; a chat can be caught up with "everything after
--     seq N". Live updates no longer ship whole message rows (art can be 20 KB): a
--     one-row-per-chat signal table carries just (chat, latest seq), and the phone
--     fetches only what changed.
--   * Ranks groundwork: a chat member can be 'owner' (R5), 'leader' (R4) or 'member';
--     a leaving owner hands the group to a leader first.
--   * Bigger groups: up to 200 people (one place to change it: chat_group_cap()).
--   * Multi-use invite codes (one code for several people, with a use limit) that can
--     also drop the new member straight into a group.
--   * Privacy: members can no longer read when other members last read a chat.
--   * Keep-alive: a tiny public function a daily job calls so the free project is
--     never paused for low use.
--   * Admin "room left" numbers against the free plan's limits.

-- ---------------------------------------------------------------------------
-- Change numbers on messages
-- ---------------------------------------------------------------------------

create sequence public.message_seq;
revoke all on sequence public.message_seq from anon, authenticated;

alter table public.messages add column seq bigint;
update public.messages set seq = nextval('public.message_seq')
 where id in (select id from public.messages order by id);
alter table public.messages
  alter column seq set default nextval('public.message_seq'),
  alter column seq set not null;
create index messages_conversation_seq_idx on public.messages (conversation_id, seq);

-- Any change to a message gives it a fresh, higher change number.
create function public.chat_bump_seq()
returns trigger language plpgsql set search_path = '' as $$
begin
  new.seq := nextval('public.message_seq');
  return new;
end;
$$;
create trigger chat_bump_seq before update on public.messages
  for each row execute function public.chat_bump_seq();

-- One small row per chat: "chat X changed, latest change number Y". This is what
-- the live connection carries (instead of whole messages).
create table public.chat_signals (
  conversation_id uuid primary key references public.conversations (id) on delete cascade,
  seq             bigint not null,
  changed_at      timestamptz not null default now()
);
alter table public.chat_signals enable row level security;
create policy "see signals of own chats" on public.chat_signals
  for select to authenticated using (public.is_member(conversation_id));
revoke all on table public.chat_signals from anon, authenticated;
grant select on table public.chat_signals to authenticated;

create function public.chat_signal()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  -- (removing an account can delete one of its chats in the same moment: skip those)
  insert into public.chat_signals (conversation_id, seq, changed_at)
  select new.conversation_id, new.seq, now()
   where exists (select 1 from public.conversations c where c.id = new.conversation_id)
  on conflict (conversation_id) do update
    set seq = greatest(public.chat_signals.seq, excluded.seq), changed_at = now();
  return null;
end;
$$;
create trigger chat_signal after insert or update on public.messages
  for each row execute function public.chat_signal();

insert into public.chat_signals (conversation_id, seq)
select conversation_id, max(seq) from public.messages group by conversation_id
on conflict do nothing;

alter publication supabase_realtime drop table public.messages;
alter publication supabase_realtime add table public.chat_signals;

-- The newest page of a chat (newest first), now with change numbers.
drop function public.get_messages(uuid, bigint, int);
create function public.get_messages(p_conversation uuid, p_before bigint default null, p_limit int default 50)
returns table (id bigint, seq bigint, sender_id uuid, sender_username text, sender_display_name text, body text,
               art_id text, art_title text, art_text text, created_at timestamptz, deleted_at timestamptz)
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.is_member(p_conversation) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  return query
    select m.id, m.seq, m.sender_id, p.username, p.display_name, m.body, m.art_id, m.art_title, m.art_text,
           m.created_at, m.deleted_at
      from public.messages m left join public.profiles p on p.id = m.sender_id
     where m.conversation_id = p_conversation and (p_before is null or m.id < p_before)
     order by m.id desc
     limit greatest(1, least(coalesce(p_limit, 50), 100));
end;
$$;

-- Everything in a chat that is new or changed since change number p_after_seq
-- (oldest change first). A phone that knows "I have everything up to N" asks for this.
create function public.get_message_changes(p_conversation uuid, p_after_seq bigint, p_limit int default 100)
returns table (id bigint, seq bigint, sender_id uuid, sender_username text, sender_display_name text, body text,
               art_id text, art_title text, art_text text, created_at timestamptz, deleted_at timestamptz)
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.is_member(p_conversation) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  return query
    select m.id, m.seq, m.sender_id, p.username, p.display_name, m.body, m.art_id, m.art_title, m.art_text,
           m.created_at, m.deleted_at
      from public.messages m left join public.profiles p on p.id = m.sender_id
     where m.conversation_id = p_conversation and m.seq > coalesce(p_after_seq, 0)
     order by m.seq
     limit greatest(1, least(coalesce(p_limit, 100), 200));
end;
$$;

-- ---------------------------------------------------------------------------
-- Ranks groundwork and bigger groups
-- ---------------------------------------------------------------------------

alter table public.conversation_members drop constraint conversation_members_role_check;
alter table public.conversation_members
  add constraint conversation_members_role_check check (role in ('owner', 'leader', 'member'));

-- 5 = owner (R5), 4 = leader (R4), 1 = member, 0 = not in the chat.
create function public.group_rank(p_conversation uuid, p_user uuid)
returns int language sql stable security definer set search_path = '' as $$
  select coalesce((select case m.role when 'owner' then 5 when 'leader' then 4 else 1 end
                     from public.conversation_members m
                    where m.conversation_id = p_conversation and m.user_id = p_user), 0);
$$;

create function public.chat_group_cap()
returns int language sql immutable set search_path = '' as $$ select 200 $$;

-- A group whose owner left goes to its longest-standing leader, else the
-- longest-standing member; the last one out deletes the chat.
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
  end if;
  return null;
end;
$$;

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
  if cardinality(people) + 1 > public.chat_group_cap() then
    raise exception 'A group can have up to % people', public.chat_group_cap() using errcode = '22023';
  end if;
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

create or replace function public.add_group_members(p_conversation uuid, p_members uuid[])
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
  if n + cardinality(people) > public.chat_group_cap() then
    raise exception 'A group can have up to % people', public.chat_group_cap() using errcode = '22023';
  end if;
  insert into public.conversation_members (conversation_id, user_id, role)
  select p_conversation, x, 'member' from unnest(people) x;
  foreach u in array people loop perform public.notify(u, 'conversations'); end loop;
end;
$$;

-- ---------------------------------------------------------------------------
-- Multi-use invites (optionally joining a group)
-- ---------------------------------------------------------------------------

alter table public.invites
  add column max_uses  int not null default 1 check (max_uses between 1 and 500),
  add column use_count int not null default 0 check (use_count >= 0),
  add column group_id  uuid references public.conversations (id) on delete set null;
update public.invites set use_count = 1 where used_at is not null;
create index invites_group_idx on public.invites (group_id);

-- Who joined with which code (a multi-use code has many).
create table public.invite_uses (
  code    text not null references public.invites (code) on delete cascade,
  user_id uuid not null references public.profiles (id) on delete cascade,
  used_at timestamptz not null default now(),
  primary key (code, user_id)
);
create index invite_uses_user_idx on public.invite_uses (user_id);
alter table public.invite_uses enable row level security;
revoke all on table public.invite_uses from anon, authenticated;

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
  select * into v_inv from public.invites i where i.code = v_code for update;
  if not found or v_inv.use_count >= v_inv.max_uses or v_inv.revoked_at is not null
     or (v_inv.expires_at is not null and v_inv.expires_at < now()) then
    raise exception 'That invite code is not valid' using errcode = '42501';
  end if;
  if v_inv.group_id is not null
     and (select count(*) from public.conversation_members m where m.conversation_id = v_inv.group_id)
         >= public.chat_group_cap() then
    raise exception 'That group is full' using errcode = '42501';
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
  v_disp text := nullif(left(btrim(coalesce(new.raw_user_meta_data ->> 'display_name', '')), 40), '');
  v_first int;
  v_group uuid;
begin
  insert into public.chat_meta (key, value) values ('admin_bootstrapped', 'yes')
  on conflict (key) do nothing;
  get diagnostics v_first = row_count;
  insert into public.profiles (id, username, display_name, is_admin)
  values (new.id, v_name, v_disp, v_first > 0);
  update public.invites
     set use_count = use_count + 1, used_by = new.id, used_at = now()
   where code = v_code
  returning group_id into v_group;
  insert into public.invite_uses (code, user_id) values (v_code, new.id) on conflict do nothing;
  if v_group is not null and exists (select 1 from public.conversations c where c.id = v_group and c.is_group) then
    insert into public.conversation_members (conversation_id, user_id, role)
    values (v_group, new.id, 'member') on conflict do nothing;
  end if;
  return new;
end;
$$;

drop function public.admin_create_invite(text, int);
create function public.admin_create_invite(p_note text default null, p_days int default 14,
                                           p_max_uses int default 1, p_group uuid default null)
returns text language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_admin();
  alphabet text := 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';   -- 32 letters: no 0/O or 1/I mix-ups
  bytes bytea;
  v text;
  i int;
  open_count int;
begin
  if coalesce(p_max_uses, 1) not between 1 and 500 then
    raise exception 'An invite can be used 1 to 500 times' using errcode = '22023';
  end if;
  if p_group is not null and public.group_rank(p_group, me) < 4 then
    raise exception 'Only that group''s owner or leaders can invite people into it' using errcode = '42501';
  end if;
  select count(*) into open_count from public.invites
   where use_count < max_uses and revoked_at is null and (expires_at is null or expires_at > now());
  if open_count >= 50 then
    raise exception 'Too many unused invites — revoke some first' using errcode = '54000';
  end if;
  loop
    bytes := uuid_send(gen_random_uuid());
    v := '';
    foreach i in array array[0, 1, 2, 3, 4, 5, 10, 11] loop
      v := v || substr(alphabet, 1 + get_byte(bytes, i) % 32, 1);
    end loop;
    exit when not exists (select 1 from public.invites where code = v);
  end loop;
  insert into public.invites (code, created_by, note, expires_at, max_uses, group_id)
  values (v, me, nullif(left(btrim(coalesce(p_note, '')), 80), ''),
          case when p_days is null or p_days <= 0 then null
               else now() + make_interval(days => least(p_days, 365)) end,
          coalesce(p_max_uses, 1), p_group);
  return v;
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

drop function public.admin_list_invites();
create function public.admin_list_invites()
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
     order by i.created_at desc
     limit 200;
end;
$$;

-- ---------------------------------------------------------------------------
-- Privacy: when someone last read a chat stays private
-- ---------------------------------------------------------------------------

revoke select on table public.conversation_members from authenticated;
grant select (conversation_id, user_id, role, joined_at) on table public.conversation_members to authenticated;

-- ---------------------------------------------------------------------------
-- Keep-alive (called once a day by a scheduled job with the public key)
-- ---------------------------------------------------------------------------

create function public.keepalive()
returns text language plpgsql security definer set search_path = '' as $$
begin
  insert into public.chat_meta (key, value, updated_at) values ('last_ping', now()::text, now())
  on conflict (key) do update set value = excluded.value, updated_at = now()
   where public.chat_meta.updated_at < now() - interval '1 hour';   -- at most one write an hour
  return 'ok';
end;
$$;

-- ---------------------------------------------------------------------------
-- Admin: how much room is left on the free plan
-- ---------------------------------------------------------------------------

create function public.admin_capacity()
returns table (db_bytes bigint, db_limit_bytes bigint, members int, groups int, chats int,
               messages_30d bigint, deliveries_30d bigint, deliveries_limit bigint,
               largest_group int, last_ping timestamptz)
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
           (select cm2.updated_at from public.chat_meta cm2 where cm2.key = 'last_ping');
end;
$$;

-- ---------------------------------------------------------------------------
-- Who may call the new and replaced functions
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
  public.send_message(uuid, text, text, text, text),
  public.get_messages(uuid, bigint, int), public.get_message_changes(uuid, bigint, int),
  public.delete_message(bigint), public.mark_read(uuid),
  public.report(bigint, uuid, text),
  public.admin_create_invite(text, int, int, uuid), public.admin_revoke_invite(text), public.admin_list_invites(),
  public.admin_list_members(), public.admin_set_admin(uuid, boolean),
  public.admin_list_reports(), public.admin_resolve_report(bigint), public.admin_delete_message(bigint),
  public.admin_capacity(),
  public.is_member(uuid), public.is_admin(), public.can_see_profile(uuid)
  to authenticated;
grant execute on function public.keepalive() to anon, authenticated;
