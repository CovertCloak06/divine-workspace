-- Frostline chat — Wave 2, step 2: fixes from the independent review (wos128).
--
--   * "Let all N in" lets in only the people who are WAITING (and only the ones the R5/R4
--     was shown, sent by the app). Someone declined is let in only when picked by name.
--   * A nearly full alliance: as many as fit are let in, the rest keep waiting (before,
--     nobody was let in).
--   * Letting in someone who is already in marks their request done; letting someone in
--     clears the "removed earlier" mark (so links without approval work for them again).
--   * A link without approval made by an earlier R5 is no longer shown as working (it
--     stopped working when the R5 changed).
--   * Declined waiting accounts are kept for the full 14 days the R5/R4 can undo it.
--   * Admin tools refuse one-to-one chats; "stop alliance" needs an alliance.
--   * A "New alliance" code still works if its tag was taken meanwhile (no tag; the R5 sets
--     one), and a waiting account that starts an alliance stops waiting elsewhere.
--   * Names: more look-alike ticks, check boxes and invisible fillers come out, nested
--     "[TAG] [TAG]" goes, and new sign-in names can't use the reserved words either.

-- ---------------------------------------------------------------------------
-- Names
-- ---------------------------------------------------------------------------

create or replace function public.chat_clean_name(p_name text, p_strict boolean)
returns text language plpgsql immutable set search_path = '' as $$
declare
  v text := coalesce(p_name, '');
  prev text;
begin
  -- invisible, direction-changing and blank "filler" characters (Hangul fillers, the
  -- braille blank, variation selectors, tag characters …)
  v := regexp_replace(v, '[\x00AD\x034F\x061C\x115F\x1160\x17B4\x17B5\x180E\x200B-\x200F\x202A-\x202E\x2060-\x2064\x2066-\x206F\x2800\x3164\xFE00-\xFE0F\xFEFF\xFFA0\xE0000-\xE007F]', '', 'g');
  -- tick marks and check boxes: the app draws the only real badges
  v := regexp_replace(v, '[\x2611\x2705\x2713\x2714\x2716\x1F5F8\x1F5F9]', '', 'g');
  v := btrim(regexp_replace(v, '\s+', ' ', 'g'));
  if p_strict then
    loop                                     -- "[ICE] [R4] name", "【ICE】name", "［ICE］name"
      prev := v;
      v := btrim(regexp_replace(v, '^[\[\x3010\xFF3B][^\]\x3011\xFF3D]{1,8}[\]\x3011\xFF3D]\s*', ''));
      exit when v = prev;
    end loop;
    if v ~* '(admin|frostline|moderator|official|support)' then
      raise exception 'That name isn''t allowed — pick another' using errcode = '22023';
    end if;
  end if;
  return nullif(left(v, 40), '');
end;
$$;

-- New sign-in names can't use the reserved words either (shown when there is no in-game name).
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
  if split_part(v_email, '@', 1) ~ '(admin|frostline|moderator|official|support)' then
    raise exception 'That username isn''t allowed — pick another' using errcode = '22023';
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

-- ---------------------------------------------------------------------------
-- Letting people in
-- ---------------------------------------------------------------------------

-- Let someone into an alliance (approval, or a link without approval). Their request is
-- marked done (also when they were already in), and an earlier "removed" mark clears.
create or replace function public.chat_admit(p_group uuid, p_user uuid, p_actor uuid)
returns void language plpgsql security definer set search_path = '' as $$
begin
  perform 1 from public.conversations c where c.id = p_group for update;   -- one change at a time
  if not exists (select 1 from public.conversation_members m where m.conversation_id = p_group and m.user_id = p_user) then
    if (select count(*) from public.conversation_members m where m.conversation_id = p_group) >= public.chat_group_cap() then
      raise exception 'The alliance is full (% people)', public.chat_group_cap() using errcode = '54000';
    end if;
    update public.profiles set pending = false where id = p_user and pending;
    insert into public.conversation_members (conversation_id, user_id, role) values (p_group, p_user, 'member');
    perform public.notify(p_user, 'conversations');
  end if;
  insert into public.join_requests (conversation_id, user_id, status, decided_at, decided_by)
  values (p_group, p_user, 'approved', now(), p_actor)
  on conflict (conversation_id, user_id) do update
    set status = 'approved', decided_at = now(), decided_by = p_actor, removed_at = null, removed_by = null;
end;
$$;

-- Approve (p_accept) or decline. p_users: the people the R5/R4 picked — the app sends the
-- list it showed, so nobody who asked a second later slips in. p_users null = everyone
-- WAITING (never the declined: "let in after all" is one person at a time, by name).
-- When the alliance fills up, the ones who fit are let in and the rest keep waiting.
-- Returns how many were handled.
create or replace function public.decide_join_requests(p_conversation uuid, p_users uuid[], p_accept boolean)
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
       and (r.status = 'pending'
            or (coalesce(p_accept, false) and p_users is not null and r.status = 'declined'))
     order by r.created_at
     for update
  loop
    if coalesce(p_accept, false) then
      begin
        perform public.chat_admit(p_conversation, u, me);
      exception when sqlstate '54000' then
        if n = 0 then raise; end if;       -- nobody fits: say so
        exit;                              -- full now: the rest keep waiting
      end;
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

-- A new alliance from an admin's "New alliance" code, with p_user as its R5. If another
-- alliance took the tag meanwhile, it starts without one (the R5 sets it). A waiting
-- account that starts an alliance stops waiting for any other.
create or replace function public.chat_start_alliance(p_code text, p_user uuid)
returns uuid language plpgsql security definer set search_path = '' as $$
declare
  v public.invites%rowtype;
  g uuid;
begin
  select * into v from public.invites where code = p_code;
  if (select p.pending from public.profiles p where p.id = p_user) then
    delete from public.join_requests where user_id = p_user and status = 'pending';
    update public.profiles set pending = false where id = p_user;
  end if;
  begin
    insert into public.conversations (is_group, is_alliance, name, alliance_tag, alliance_state, created_by)
    values (true, true, v.alliance_name, v.alliance_tag, v.alliance_state, p_user)
    returning id into g;
  exception when unique_violation then
    insert into public.conversations (is_group, is_alliance, name, alliance_tag, alliance_state, created_by)
    values (true, true, v.alliance_name, null, v.alliance_state, p_user)
    returning id into g;
  end;
  insert into public.conversation_members (conversation_id, user_id, role) values (g, p_user, 'owner');
  perform public.chat_log(g, p_user, 'start', p_user, v.alliance_name);
  perform public.notify(p_user, 'conversations');
  return g;
end;
$$;

-- ---------------------------------------------------------------------------
-- The join link: a link without approval works only while its maker is the R5
-- ---------------------------------------------------------------------------

create or replace function public.get_join_link(p_conversation uuid)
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
       and (i.requires_approval or (i.created_by is not null and public.group_rank(p_conversation, i.created_by) >= 5))
     order by i.created_at desc
     limit 1;
end;
$$;

create or replace function public.admin_list_alliances()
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
                     and (i.expires_at is null or i.expires_at > now()) and i.use_count < i.max_uses
                     and (i.requires_approval or (i.created_by is not null and public.group_rank(c.id, i.created_by) >= 5))),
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

-- ---------------------------------------------------------------------------
-- Admin tools: groups only (never one-to-one chats); "stop" needs an alliance
-- ---------------------------------------------------------------------------

create or replace function public.admin_set_owner(p_conversation uuid, p_user uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_admin();
  old_owner uuid;
begin
  if not exists (select 1 from public.conversations c where c.id = p_conversation and c.is_group) then
    raise exception 'That is not a group' using errcode = '22023';
  end if;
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

create or replace function public.admin_remove_from_group(p_conversation uuid, p_user uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_admin();
begin
  if not exists (select 1 from public.conversations c where c.id = p_conversation and c.is_group) then
    raise exception 'That is not a group' using errcode = '22023';
  end if;
  delete from public.conversation_members where conversation_id = p_conversation and user_id = p_user;
  if found then
    perform public.chat_log(p_conversation, me, 'remove', p_user, 'by a Frostline admin');
    perform public.notify(p_user, 'conversations');
  end if;
end;
$$;

create or replace function public.admin_stop_alliance(p_conversation uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_admin();
begin
  if not exists (select 1 from public.conversations c where c.id = p_conversation and c.is_alliance) then
    raise exception 'That is not an alliance' using errcode = '22023';
  end if;
  update public.conversations set is_alliance = false where id = p_conversation;
  update public.invites set revoked_at = now() where group_id = p_conversation and kind = 'join' and revoked_at is null;
  update public.join_requests set status = 'declined', decided_at = now(), decided_by = me
   where conversation_id = p_conversation and status = 'pending';
end;
$$;

-- ---------------------------------------------------------------------------
-- Clean-up: declined waiting accounts are kept for the 14 days a decline can be undone
-- ---------------------------------------------------------------------------

create or replace function public.chat_sweep()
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
                        where r.user_id = p.id and r.status = 'declined' and r.decided_at > now() - interval '14 days')
     order by p.created_at
     limit 25
  loop
    delete from auth.users where id = u;     -- the profile and its request go with it
    n := n + 1;
  end loop;
  return n;
end;
$$;

-- ---------------------------------------------------------------------------
-- Who may call what (unchanged list, restated in full)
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
