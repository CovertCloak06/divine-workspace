-- Frostline chat — Wave 2, step 1: ranks.
--
-- Every group has one owner (shown as R5 in alliances), leaders (R4) and members.
--   * The owner makes and unmakes leaders, and can hand the group over (the old owner
--     becomes a leader).
--   * Leaders can add their friends, remove members, and delete members' messages in
--     the group. To remove a leader, the owner first takes their rank away.
--   * Nobody acts on someone of equal or higher rank.
--   * Every such action goes into the group's log (kept 90 days), which the owner, the
--     leaders and the site admins can read. A deleted message's text is kept there, so
--     the evidence survives.
--   * Exactly one owner per group (a unique index).

create unique index conversation_members_one_owner
  on public.conversation_members (conversation_id) where role = 'owner';

-- ---------------------------------------------------------------------------
-- The group log
-- ---------------------------------------------------------------------------

create table public.group_log (
  id              bigint generated always as identity primary key,
  conversation_id uuid not null references public.conversations (id) on delete cascade,
  actor           uuid references public.profiles (id) on delete set null,
  action          text not null check (action in ('add', 'remove', 'promote', 'demote', 'handover', 'delete')),
  target          uuid references public.profiles (id) on delete set null,
  detail          text check (detail is null or char_length(detail) <= 2000),
  created_at      timestamptz not null default now()
);
create index group_log_conversation_idx on public.group_log (conversation_id, created_at desc);
create index group_log_actor_idx on public.group_log (actor);
create index group_log_target_idx on public.group_log (target);
alter table public.group_log enable row level security;
revoke all on table public.group_log from anon, authenticated;

create function public.chat_log(p_conversation uuid, p_actor uuid, p_action text, p_target uuid, p_detail text default null)
returns void language plpgsql security definer set search_path = '' as $$
begin
  insert into public.group_log (conversation_id, actor, action, target, detail)
  values (p_conversation, p_actor, p_action, p_target, left(p_detail, 2000));
  delete from public.group_log
   where conversation_id = p_conversation and created_at < now() - interval '90 days';
end;
$$;

-- Raises unless `me` ranks at least p_min in the group (5 = owner, 4 = leader).
create function public.require_group_rank(p_conversation uuid, p_min int)
returns uuid language plpgsql stable security definer set search_path = '' as $$
declare me uuid := public.require_member_id();
begin
  if not exists (select 1 from public.conversations c where c.id = p_conversation and c.is_group)
     or public.group_rank(p_conversation, me) < p_min then
    if p_min >= 5 then
      raise exception 'Only the group''s owner can do that' using errcode = '42501';
    end if;
    raise exception 'Only the group''s owner or leaders can do that' using errcode = '42501';
  end if;
  return me;
end;
$$;

-- ---------------------------------------------------------------------------
-- Ranks
-- ---------------------------------------------------------------------------

-- The owner sets someone's rank: 'leader', 'member', or 'owner' (hand the group over;
-- the old owner becomes a leader).
create function public.set_group_role(p_conversation uuid, p_user uuid, p_role text)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  v_old text;
begin
  if p_role not in ('owner', 'leader', 'member') then
    raise exception 'Pick owner, leader or member' using errcode = '22023';
  end if;
  if p_user = me then raise exception 'You can''t change your own rank' using errcode = '22023'; end if;
  -- both rows, always in the same order, before anything is decided
  perform 1 from public.conversation_members m
   where m.conversation_id = p_conversation and m.user_id in (me, p_user)
   order by m.user_id for update;
  if not exists (select 1 from public.conversation_members m join public.conversations c on c.id = m.conversation_id
                  where m.conversation_id = p_conversation and m.user_id = me and m.role = 'owner' and c.is_group) then
    raise exception 'Only the group''s owner can do that' using errcode = '42501';
  end if;
  select m.role into v_old from public.conversation_members m
   where m.conversation_id = p_conversation and m.user_id = p_user;
  if not found then raise exception 'They are not in this group' using errcode = 'P0002'; end if;
  if v_old = p_role then return; end if;
  perform public.rate_limit(me, 'rank', 30, interval '1 hour');
  if p_role = 'owner' then
    update public.conversation_members set role = 'leader' where conversation_id = p_conversation and user_id = me;
    update public.conversation_members set role = 'owner' where conversation_id = p_conversation and user_id = p_user;
    perform public.chat_log(p_conversation, me, 'handover', p_user);
  else
    update public.conversation_members set role = p_role where conversation_id = p_conversation and user_id = p_user;
    perform public.chat_log(p_conversation, me, case when p_role = 'leader' then 'promote' else 'demote' end, p_user);
  end if;
  perform public.notify(p_user, 'conversations');
end;
$$;

-- Leaders (and the owner) add their friends.
create or replace function public.add_group_members(p_conversation uuid, p_members uuid[])
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_group_rank(p_conversation, 4);
  people uuid[];
  u uuid;
  n int;
begin
  perform 1 from public.conversations c where c.id = p_conversation for update;   -- one change at a time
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
  foreach u in array people loop
    perform public.chat_log(p_conversation, me, 'add', u);
    perform public.notify(u, 'conversations');
  end loop;
end;
$$;

-- Leaders (and the owner) remove members — never a leader or the owner (the owner
-- first takes a leader's rank away). The rank check is part of the delete itself, so a
-- rank change at the same moment cannot slip past it.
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
  perform public.chat_log(p_conversation, me, 'remove', p_user);
  perform public.notify(p_user, 'conversations');
end;
$$;

-- ---------------------------------------------------------------------------
-- Deleting messages: your own, or (as a leader) a lower rank's in your group
-- ---------------------------------------------------------------------------

create function public.chat_soft_delete(p_message bigint)
returns void language plpgsql security definer set search_path = '' as $$
begin
  update public.messages
     set deleted_at = now(), body = null, art_id = null, art_title = null, art_text = null,
         mentions = null, pinned_at = null, pinned_by = null
   where id = p_message and deleted_at is null;
  delete from public.message_reactions where message_id = p_message;
end;
$$;

create or replace function public.delete_message(p_message bigint)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  m public.messages%rowtype;
  grp boolean;
  mine int;
  theirs int;
begin
  select * into m from public.messages where id = p_message and deleted_at is null;
  if not found then raise exception 'You can only delete your own messages' using errcode = '42501'; end if;
  if m.sender_id is distinct from me then
    select c.is_group into grp from public.conversations c where c.id = m.conversation_id;
    mine := public.group_rank(m.conversation_id, me);
    theirs := case when m.sender_id is null then 0 else public.group_rank(m.conversation_id, m.sender_id) end;
    if not coalesce(grp, false) or mine < 4 or theirs >= mine then
      raise exception 'You can only delete your own messages' using errcode = '42501';
    end if;
    perform public.rate_limit(me, 'leader_delete', 30, interval '1 hour');
    perform public.chat_log(m.conversation_id, me, 'delete', m.sender_id,
      coalesce(m.body, '') || case when m.art_text is not null then
        case when m.body is null then '' else E'\n' end || '🎨 ' || coalesce(m.art_title, 'Art') else '' end);
  end if;
  perform public.chat_soft_delete(p_message);
end;
$$;

create or replace function public.admin_delete_message(p_message bigint)
returns void language plpgsql security definer set search_path = '' as $$
begin
  perform public.require_admin();
  perform public.chat_soft_delete(p_message);
end;
$$;

-- ---------------------------------------------------------------------------
-- Reading the log (owner, leaders, site admins)
-- ---------------------------------------------------------------------------

create function public.group_log_list(p_conversation uuid)
returns table (id bigint, created_at timestamptz, action text, actor uuid, actor_username text, actor_name text,
               target uuid, target_username text, target_name text, detail text)
language plpgsql stable security definer set search_path = '' as $$
declare me uuid := public.require_member_id();
begin
  if public.group_rank(p_conversation, me) < 4 and not public.is_admin() then
    raise exception 'Only the group''s owner or leaders can do that' using errcode = '42501';
  end if;
  return query
    select g.id, g.created_at, g.action, g.actor, a.username, a.display_name, g.target, t.username, t.display_name, g.detail
      from public.group_log g
      left join public.profiles a on a.id = g.actor
      left join public.profiles t on t.id = g.target
     where g.conversation_id = p_conversation
     order by g.created_at desc, g.id desc
     limit 100;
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
  public.set_group_role(uuid, uuid, text), public.group_log_list(uuid),
  public.conversation_people(uuid), public.my_conversations(),
  public.send_message(uuid, text, text, text, text, bigint, uuid),
  public.get_messages(uuid, bigint, int), public.get_message_changes(uuid, bigint, int),
  public.get_pins(uuid), public.message_reactors(bigint),
  public.react(bigint, text), public.pin_message(bigint, boolean),
  public.delete_message(bigint), public.mark_read(uuid),
  public.report(bigint, uuid, text),
  public.admin_create_invite(text, int, int, uuid), public.admin_revoke_invite(text), public.admin_list_invites(),
  public.admin_list_members(), public.admin_set_admin(uuid, boolean),
  public.admin_list_reports(), public.admin_resolve_report(bigint), public.admin_delete_message(bigint),
  public.admin_capacity(),
  public.is_member(uuid), public.is_admin(), public.can_see_profile(uuid)
  to authenticated;
grant execute on function public.keepalive() to anon, authenticated;
