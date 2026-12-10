-- Frostline chat — Wave 2, step 3: announcements (wos129).
--
--   * Who can write: the owner (R5) can make a group or alliance "leaders only". Members
--     then can still read, react and report, but not write. Everything the owner and the
--     leaders (R5/R4) write there is automatically an announcement. Earlier messages stay
--     as they are.
--   * Announce: in any group the owner and leaders can announce a message, like pinning
--     it (10 a day each; taking it back is free). A leader takes back only their own
--     announcements; the owner can take back any.
--   * The card: an announcement is drawn as a card with a "Copy for WoS" button. It counts
--     "for you" on the chats list (and the red count) once, until you open the chat.
--   * One top bar: the newest announcement you have not seen, else the latest pin, else a
--     link to all announcements.
--   * Seen by: the owner and leaders see who opened the chat since it was announced
--     (names only, never times). It is worked out when asked and is never pushed live.
--
-- Apply as ONE request (one transaction): the readers are dropped and made again.


-- ---------------------------------------------------------------------------
-- Columns and indexes
-- ---------------------------------------------------------------------------

alter table public.messages
  add column announced_at timestamptz,
  add column announced_by uuid references public.profiles (id) on delete set null;
alter table public.conversations add column leaders_only boolean not null default false;

create index messages_announced_idx on public.messages (conversation_id, announced_at) where announced_at is not null;
create index messages_announced_by_idx on public.messages (announced_by) where announced_by is not null;

alter table public.group_log drop constraint group_log_action_check;
alter table public.group_log add constraint group_log_action_check
  check (action in ('add', 'remove', 'promote', 'demote', 'handover', 'delete',
                    'approve', 'decline', 'link', 'link_stop', 'start', 'writers'));

-- ---------------------------------------------------------------------------
-- Change numbers and signals
-- ---------------------------------------------------------------------------

-- As before, except that announcing or taking an announcement back always renumbers the
-- message, while removing an account (which only clears announced_by) renumbers nothing.
create or replace function public.chat_bump_seq()
returns trigger language plpgsql set search_path = '' as $$
begin
  if tg_op = 'UPDATE' and new.seq = old.seq
     and (new.sender_id is distinct from old.sender_id or new.pinned_by is distinct from old.pinned_by
          or new.announced_by is distinct from old.announced_by)
     and (new.body, new.art_id, new.art_title, new.art_text, new.deleted_at, new.reply_to,
          new.mentions, new.pinned_at, new.client_id, new.announced_at)
         is not distinct from
         (old.body, old.art_id, old.art_title, old.art_text, old.deleted_at, old.reply_to,
          old.mentions, old.pinned_at, old.client_id, old.announced_at) then
    return new;
  end if;
  perform pg_advisory_xact_lock(hashtext('chat:seq:' || new.conversation_id::text));
  new.seq := nextval('public.message_seq');
  -- an announcement sent in a leaders-only chat gets its time only now, holding the chat's
  -- lock (like announce_message): someone who opens the chat while it is being sent
  -- still counts it as new
  if tg_op = 'INSERT' and new.announced_by is not null then new.announced_at := clock_timestamp(); end if;
  return new;
end;
$$;

-- msg_seq also moves when a message is announced or taken back, so every phone refreshes
-- its chats list and count. A reaction still does not.
create or replace function public.chat_signal()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  -- (removing an account can delete one of its chats in the same moment: skip those)
  insert into public.chat_signals (conversation_id, seq, msg_seq, changed_at)
  select new.conversation_id, new.seq,
         case when tg_op = 'INSERT' or old.deleted_at is distinct from new.deleted_at
                   or old.pinned_at is distinct from new.pinned_at
                   or old.announced_at is distinct from new.announced_at then new.seq else 0 end,
         now()
   where exists (select 1 from public.conversations c where c.id = new.conversation_id)
  on conflict (conversation_id) do update
    set seq = greatest(public.chat_signals.seq, excluded.seq),
        msg_seq = greatest(public.chat_signals.msg_seq, excluded.msg_seq),
        changed_at = now();
  return null;
end;
$$;

-- A deleted message is never an announcement.
create or replace function public.chat_soft_delete(p_message bigint)
returns void language plpgsql security definer set search_path = '' as $$
begin
  update public.messages
     set deleted_at = now(), body = null, art_id = null, art_title = null, art_text = null,
         mentions = null, pinned_at = null, pinned_by = null,
         announced_at = null, announced_by = null
   where id = p_message and deleted_at is null;
  delete from public.message_reactions where message_id = p_message;
  -- replies quote the deleted message: give them new change numbers, so every phone
  -- fetches them again and the quote turns into "Message deleted"
  update public.messages set seq = seq where reply_to = p_message and deleted_at is null;
end;
$$;

-- ---------------------------------------------------------------------------
-- Sending: leaders-only chats
-- ---------------------------------------------------------------------------

create or replace function public.send_message(
  p_conversation uuid, p_body text,
  p_art_id text default null, p_art_title text default null, p_art_text text default null,
  p_reply_to bigint default null, p_client_id uuid default null)
returns bigint language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  cv public.conversations%rowtype;
  other uuid;
  v_body text := nullif(btrim(coalesce(p_body, '')), '');
  v_art text := nullif(p_art_text, '');
  v_id bigint;
  v_mentions uuid[];
  v_announce boolean := false;
  recent int;
  volume bigint;
  rc int;
begin
  -- already arrived (the outbox is re-sending after bad signal): hand back the same message
  if p_client_id is not null then
    select m.id into v_id from public.messages m where m.sender_id = me and m.client_id = p_client_id;
    if found then return v_id; end if;
  end if;
  select * into cv from public.conversations where id = p_conversation;
  perform public.require_can_write(p_conversation, me);
  -- leaders-only: members can't write; whatever the owner and leaders write is an announcement
  if cv.is_group and cv.leaders_only then
    if public.group_rank(p_conversation, me) < 4 then
      raise exception '%', case when cv.is_alliance then 'Only R5/R4 can write here'
                                else 'Only the owner and leaders can write here' end using errcode = '42501';
    end if;
    v_announce := true;
  end if;
  if not cv.is_group then other := public.dm_partner(cv.dm_key, me); end if;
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
  if p_reply_to is not null and not exists (
       select 1 from public.messages r
        where r.id = p_reply_to and r.conversation_id = p_conversation and r.deleted_at is null) then
    raise exception 'The message you are replying to is gone' using errcode = '22023';
  end if;
  perform pg_advisory_xact_lock(hashtext('chat:send:' || me::text));
  if p_client_id is not null then
    select m.id into v_id from public.messages m where m.sender_id = me and m.client_id = p_client_id;
    if found then return v_id; end if;
  end if;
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
  -- "@username" of someone in this chat (not yourself)
  if v_body is not null and position('@' in v_body) > 0 then
    select array_agg(distinct cm.user_id) into v_mentions
      from regexp_matches(lower(v_body), '@([a-z0-9_]{3,20})', 'g') as t (x)
      join public.profiles p on p.username = t.x[1]
      join public.conversation_members cm on cm.conversation_id = p_conversation and cm.user_id = p.id
     where p.id <> me;
    if cardinality(v_mentions) > 50 then v_mentions := v_mentions[1:50]; end if;
  end if;
  insert into public.messages (conversation_id, sender_id, body, art_id, art_title, art_text, reply_to, mentions,
                               client_id, announced_at, announced_by)
  values (p_conversation, me, v_body,
          case when v_art is null then null else p_art_id end,
          case when v_art is null then null else nullif(left(btrim(coalesce(p_art_title, '')), 80), '') end,
          v_art, p_reply_to, v_mentions, p_client_id,
          case when v_announce then now() end, case when v_announce then me end)
  returning id into v_id;
  update public.conversations set last_message_at = now() where id = p_conversation;
  -- (sending no longer counts as reading the chat: only opening it does — mark_read. Art
  -- shared from the gallery or an outbox message sent later must not hide a new
  -- announcement or show you in "Seen by".)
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
-- Readers: two trailing columns, announced_at and announced_by
-- ---------------------------------------------------------------------------

drop function public.get_messages(uuid, bigint, int);
drop function public.get_message_changes(uuid, bigint, int);
drop function public.get_pins(uuid);
drop function public.chat_decorate(bigint[]);

create function public.chat_decorate(p_ids bigint[])
returns table (id bigint, seq bigint, sender_id uuid, sender_username text, sender_display_name text, body text,
               art_id text, art_title text, art_text text, created_at timestamptz, deleted_at timestamptz,
               reply_to bigint, reply_sender_id uuid, reply_sender_name text, reply_preview text, reply_deleted boolean,
               mentions uuid[], pinned_at timestamptz, pinned_by uuid, reactions jsonb, client_id uuid,
               announced_at timestamptz, announced_by uuid)
language sql stable security definer set search_path = '' as $$
  select m.id, m.seq, m.sender_id, p.username, p.display_name, m.body, m.art_id, m.art_title, m.art_text,
         m.created_at, m.deleted_at,
         m.reply_to, r.sender_id, coalesce(rp.display_name, rp.username),
         case when r.id is null or r.deleted_at is not null then null
              when r.body is not null then left(r.body, 140)
              else '🎨 ' || coalesce(r.art_title, 'Art') end,
         m.reply_to is not null and (r.id is null or r.deleted_at is not null),
         m.mentions, m.pinned_at, m.pinned_by,
         coalesce((select jsonb_agg(jsonb_build_object('e', x.emoji, 'n', x.n, 'me', x.mine) order by x.first, x.emoji)
                     from (select q.emoji, count(*)::int as n, bool_or(q.user_id = auth.uid()) as mine,
                                  min(q.created_at) as first
                             from public.message_reactions q where q.message_id = m.id
                              -- people you blocked: their reactions are not shown to you
                              and not exists (select 1 from public.blocks b where b.blocker = auth.uid() and b.blocked = q.user_id)
                            group by q.emoji) x), '[]'::jsonb),
         case when m.sender_id = auth.uid() then m.client_id end,
         m.announced_at, m.announced_by
    from public.messages m
    left join public.profiles p on p.id = m.sender_id
    left join public.messages r on r.id = m.reply_to
    left join public.profiles rp on rp.id = r.sender_id
   where m.id = any (p_ids);
$$;

create function public.get_messages(p_conversation uuid, p_before bigint default null, p_limit int default 50)
returns table (id bigint, seq bigint, sender_id uuid, sender_username text, sender_display_name text, body text,
               art_id text, art_title text, art_text text, created_at timestamptz, deleted_at timestamptz,
               reply_to bigint, reply_sender_id uuid, reply_sender_name text, reply_preview text, reply_deleted boolean,
               mentions uuid[], pinned_at timestamptz, pinned_by uuid, reactions jsonb, client_id uuid,
               announced_at timestamptz, announced_by uuid)
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.is_member(p_conversation) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  return query
    select d.* from public.chat_decorate(array(
      select m.id from public.messages m
       where m.conversation_id = p_conversation and (p_before is null or m.id < p_before)
       order by m.id desc
       limit greatest(1, least(coalesce(p_limit, 50), 100)))) d
     order by d.id desc;
end;
$$;

create function public.get_message_changes(p_conversation uuid, p_after_seq bigint, p_limit int default 100)
returns table (id bigint, seq bigint, sender_id uuid, sender_username text, sender_display_name text, body text,
               art_id text, art_title text, art_text text, created_at timestamptz, deleted_at timestamptz,
               reply_to bigint, reply_sender_id uuid, reply_sender_name text, reply_preview text, reply_deleted boolean,
               mentions uuid[], pinned_at timestamptz, pinned_by uuid, reactions jsonb, client_id uuid,
               announced_at timestamptz, announced_by uuid)
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.is_member(p_conversation) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  return query
    select d.* from public.chat_decorate(array(
      select m.id from public.messages m
       where m.conversation_id = p_conversation and m.seq > coalesce(p_after_seq, 0)
       order by m.seq
       limit greatest(1, least(coalesce(p_limit, 100), 200)))) d
     order by d.seq;
end;
$$;

-- The chat's pinned messages, newest pin first.
create function public.get_pins(p_conversation uuid)
returns table (id bigint, seq bigint, sender_id uuid, sender_username text, sender_display_name text, body text,
               art_id text, art_title text, art_text text, created_at timestamptz, deleted_at timestamptz,
               reply_to bigint, reply_sender_id uuid, reply_sender_name text, reply_preview text, reply_deleted boolean,
               mentions uuid[], pinned_at timestamptz, pinned_by uuid, reactions jsonb, client_id uuid,
               announced_at timestamptz, announced_by uuid)
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.is_member(p_conversation) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  return query
    select d.* from public.chat_decorate(array(
      select m.id from public.messages m
       where m.conversation_id = p_conversation and m.pinned_at is not null and m.deleted_at is null
       order by m.pinned_at desc
       limit 20)) d
     order by d.pinned_at desc;
end;
$$;

-- The chat's announcements, newest first (the latest 30).
create function public.get_announcements(p_conversation uuid)
returns table (id bigint, seq bigint, sender_id uuid, sender_username text, sender_display_name text, body text,
               art_id text, art_title text, art_text text, created_at timestamptz, deleted_at timestamptz,
               reply_to bigint, reply_sender_id uuid, reply_sender_name text, reply_preview text, reply_deleted boolean,
               mentions uuid[], pinned_at timestamptz, pinned_by uuid, reactions jsonb, client_id uuid,
               announced_at timestamptz, announced_by uuid)
language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.is_member(p_conversation) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  return query
    select d.* from public.chat_decorate(array(
      select m.id from public.messages m
       where m.conversation_id = p_conversation and m.announced_at is not null and m.deleted_at is null
       order by m.announced_at desc, m.id desc
       limit 30)) d
     order by d.announced_at desc, d.id desc;
end;
$$;

-- ---------------------------------------------------------------------------
-- Announce, Seen by, Who can write
-- ---------------------------------------------------------------------------

-- The owner and leaders announce a message (or take the announcement back).
create function public.announce_message(p_message bigint, p_on boolean default true)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  m public.messages%rowtype;
  v_group boolean;
  v_ally boolean;
begin
  -- the message row first (as react and pin do)
  select * into m from public.messages where id = p_message for no key update;
  if not found then raise exception 'You are not in this chat' using errcode = '42501'; end if;
  perform public.require_can_write(m.conversation_id, me);
  select c.is_group, c.is_alliance into v_group, v_ally from public.conversations c where c.id = m.conversation_id;
  if not v_group then
    raise exception 'Announcements are only for groups' using errcode = '22023';
  end if;
  if public.group_rank(m.conversation_id, me) < 4 then
    raise exception '%', case when v_ally then 'Only R5/R4 can announce'
                              else 'Only the group''s owner or leaders can announce' end using errcode = '42501';
  end if;
  if coalesce(p_on, true) then
    if m.deleted_at is not null then raise exception 'That message was deleted' using errcode = '22023'; end if;
    if m.announced_at is not null then return; end if;
    begin
      perform public.rate_limit(me, 'announce', 10, interval '1 day');
    exception when sqlstate '54000' then
      raise exception 'Up to 10 announcements a day — try again later' using errcode = '54000';
    end;
    -- the chat's change-number lock first, so the time below is read after any wait
    perform pg_advisory_xact_lock(hashtext('chat:seq:' || m.conversation_id::text));
    update public.messages set announced_at = clock_timestamp(), announced_by = me where id = p_message;
  else
    if m.announced_at is null then return; end if;
    if m.announced_by is not null and m.announced_by <> me
       and public.group_rank(m.conversation_id, me) <= public.group_rank(m.conversation_id, m.announced_by) then
      raise exception 'You can only undo your own announcements' using errcode = '42501';
    end if;
    update public.messages set announced_at = null, announced_by = null where id = p_message;
  end if;
end;
$$;

-- Who opened the chat since this was announced (names only, never times). Owner and leaders only.
create function public.announcement_seen(p_message bigint)
returns table (user_id uuid, username text, display_name text, role text, seen boolean)
language plpgsql stable security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  v public.messages%rowtype;
begin
  select * into v from public.messages where id = p_message;
  if not found or not public.is_member(v.conversation_id) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  perform public.require_group_rank(v.conversation_id, 4);
  if v.announced_at is null or v.deleted_at is not null then
    raise exception 'That is not an announcement any more' using errcode = '22023';
  end if;
  return query
    select cm.user_id, p.username, p.display_name, cm.role,
           (cm.last_read_at >= v.announced_at and cm.last_read_at > cm.joined_at)
      from public.conversation_members cm
      join public.profiles p on p.id = cm.user_id
     where cm.conversation_id = v.conversation_id
       and cm.user_id is distinct from v.sender_id        -- the sender is left out
       and cm.user_id is distinct from v.announced_by     -- so is whoever announced it
       and cm.joined_at <= v.announced_at                 -- only people who were there when it was posted
     order by 5 desc, lower(coalesce(p.display_name, p.username));
end;
$$;

-- The owner switches who can write: everyone, or only the owner and leaders.
create function public.set_who_can_write(p_conversation uuid, p_leaders_only boolean)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_group_rank(p_conversation, 5);
  v_new boolean := coalesce(p_leaders_only, false);
  v_old boolean;
  v_ally boolean;
  u uuid;
begin
  select c.leaders_only, c.is_alliance into v_old, v_ally
    from public.conversations c where c.id = p_conversation for update;
  if v_old = v_new then return; end if;      -- nothing to change: no log, no signal, no cost
  perform public.rate_limit(me, 'writers', 10, interval '1 hour');
  update public.conversations set leaders_only = v_new where id = p_conversation;
  perform public.chat_log(p_conversation, me, 'writers', null,
    case when not v_new then 'Everyone can write'
         when v_ally then 'Only R5/R4 can write'
         else 'Only the owner and leaders can write' end);
  -- members' composers update at once
  for u in select cm.user_id from public.conversation_members cm
            where cm.conversation_id = p_conversation and cm.user_id <> me loop
    perform public.notify(u, 'conversations');
  end loop;
end;
$$;

-- ---------------------------------------------------------------------------
-- The chats list: new announcements count "for you" once
-- ---------------------------------------------------------------------------

drop function public.my_conversations();
create function public.my_conversations()
returns table (
  id uuid, is_group boolean, name text, other_user uuid, other_username text, other_display_name text,
  member_count int, last_message_at timestamptz, last_preview text, last_sender uuid, unread int, my_role text,
  created_at timestamptz, for_me int, my_last_read_at timestamptz, pin_count int,
  is_alliance boolean, alliance_tag text, alliance_state int, people_changed_at timestamptz, pending_requests int,
  leaders_only boolean, new_announcements int, last_announced_at timestamptz)
language sql stable security definer set search_path = '' as $$
  select c.id, c.is_group, c.name,
         o.id, o.username, o.display_name,
         (select count(*)::int from public.conversation_members mm where mm.conversation_id = c.id),
         c.last_message_at,
         lm.preview, lm.sender_id,
         un.unread,
         me.role, c.created_at,
         -- one-to-one: everything is for you; groups: @mentions of you, replies to you and new
         -- announcements (each message once)
         case when not c.is_group then un.unread else
           (select count(*)::int from public.messages x
             where x.conversation_id = c.id and x.created_at > me.last_read_at
               and x.sender_id is distinct from auth.uid() and x.deleted_at is null
               and not exists (select 1 from public.blocks b where b.blocker = auth.uid() and b.blocked = x.sender_id)
               and (auth.uid() = any (x.mentions)
                    or (select r.sender_id from public.messages r where r.id = x.reply_to and r.deleted_at is null) = auth.uid())
               and (x.announced_at is null or x.announced_at <= me.last_read_at
                    or x.announced_by is not distinct from auth.uid())) + an.n
         end,
         me.last_read_at,
         (select count(*)::int from public.messages x
           where x.conversation_id = c.id and x.pinned_at is not null and x.deleted_at is null),
         c.is_alliance, c.alliance_tag, c.alliance_state, c.people_changed_at,
         case when me.role in ('owner', 'leader') then
           (select count(*)::int from public.join_requests r where r.conversation_id = c.id and r.status = 'pending')
         else 0 end,
         c.leaders_only,
         case when c.is_group then an.n else 0 end,
         (select max(x.announced_at) from public.messages x
           where x.conversation_id = c.id and x.announced_at is not null and x.deleted_at is null)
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
    cross join lateral (
      select count(*)::int as n from public.messages x
       where x.conversation_id = c.id and x.announced_at > me.last_read_at and x.deleted_at is null
         and x.sender_id is distinct from auth.uid() and x.announced_by is distinct from auth.uid()
         and not exists (select 1 from public.blocks b where b.blocker = auth.uid() and b.blocked = x.sender_id)
    ) an
   where me.user_id = auth.uid()
   order by coalesce(c.last_message_at, c.created_at) desc;
$$;

-- ---------------------------------------------------------------------------
-- Who may call what (the list of 20261210030000, plus the four new ones)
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
  public.announcement_seen(bigint), public.set_who_can_write(uuid, boolean)
  to authenticated;
grant execute on function public.keepalive() to anon, authenticated;
