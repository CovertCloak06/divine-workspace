-- Frostline chat — Wave 1 ("feels premium").
--
--   * Reactions: one of six per person per message (tap again to take it back).
--   * Replies: a message can answer an earlier one in the same chat.
--   * @mentions: "@username" of someone in the chat is remembered on the message, so
--     the chats list can count what is meant for you (the calm badge).
--   * Pins: up to 20 per chat (in groups only the owner and leaders pin). Pinned art
--     is the alliance's art kit.
--   * Send once: the phone gives each message its own id before sending, so a message
--     re-sent from the outbox after bad signal can never arrive twice.
--   * Your own read position (for opening a chat at your first unread message).
--
-- Every change to a message (a reaction, a pin, a delete) renews its change number, so
-- the small live signal from Wave 0 carries all of it.

-- ---------------------------------------------------------------------------
-- New message fields
-- ---------------------------------------------------------------------------

alter table public.messages
  add column reply_to  bigint references public.messages (id) on delete set null,
  add column mentions  uuid[] check (mentions is null or cardinality(mentions) between 1 and 50),
  add column pinned_at timestamptz,
  add column pinned_by uuid references public.profiles (id) on delete set null,
  add column client_id uuid;
create index messages_reply_to_idx on public.messages (reply_to);
create index messages_pinned_by_idx on public.messages (pinned_by);
create index messages_pinned_idx on public.messages (conversation_id) where pinned_at is not null;
create unique index messages_sender_client_idx on public.messages (sender_id, client_id) where client_id is not null;

-- ---------------------------------------------------------------------------
-- Wave 0 review fixes
-- ---------------------------------------------------------------------------

-- 1. Change numbers in order. Numbers used to be handed out before anything waited, so
--    two changes in one chat could become visible out of order and a phone that was
--    "caught up to N" could miss the lower one for good. Now one chat hands them out one
--    transaction at a time (a lock held until commit), so they become visible in order.
-- 2. A removed account only clears its id on its old messages; that is not a change
--    anyone needs to see again, so it no longer renumbers (and signals) every message
--    the person ever sent.
create or replace function public.chat_bump_seq()
returns trigger language plpgsql set search_path = '' as $$
begin
  if tg_op = 'UPDATE' and new.seq = old.seq
     and (new.sender_id is distinct from old.sender_id or new.pinned_by is distinct from old.pinned_by)
     and (new.body, new.art_id, new.art_title, new.art_text, new.deleted_at, new.reply_to,
          new.mentions, new.pinned_at, new.client_id)
         is not distinct from
         (old.body, old.art_id, old.art_title, old.art_text, old.deleted_at, old.reply_to,
          old.mentions, old.pinned_at, old.client_id) then
    return new;
  end if;
  perform pg_advisory_xact_lock(hashtext('chat:seq:' || new.conversation_id::text));
  new.seq := nextval('public.message_seq');
  return new;
end;
$$;
create trigger chat_bump_seq_insert before insert on public.messages
  for each row execute function public.chat_bump_seq();

drop trigger chat_signal on public.messages;
create trigger chat_signal_insert after insert on public.messages
  for each row execute function public.chat_signal();
create trigger chat_signal_update after update on public.messages
  for each row when (old.seq is distinct from new.seq) execute function public.chat_signal();

-- 3. A code that puts people into a group only works while the person who made it is
--    still an admin AND still that group's owner or a leader; a deleted group's codes
--    are cancelled (they used to turn into plain invites); an admin who is demoted has
--    their unused codes cancelled.
-- 4. The 200-person limit holds even when several people join at the same moment.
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
  if v_inv.group_id is not null then
    if v_inv.created_by is null
       or not exists (select 1 from public.profiles p where p.id = v_inv.created_by and p.is_admin)
       or public.group_rank(v_inv.group_id, v_inv.created_by) < 4 then
      raise exception 'That invite code is not valid' using errcode = '42501';
    end if;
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

create function public.chat_before_group_deleted()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  update public.invites set revoked_at = now()
   where group_id = old.id and revoked_at is null;
  return old;
end;
$$;
create trigger chat_before_group_deleted before delete on public.conversations
  for each row execute function public.chat_before_group_deleted();

create function public.chat_after_admin_removed()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  update public.invites set revoked_at = now()
   where created_by = new.id and revoked_at is null and use_count < max_uses;
  return null;
end;
$$;
create trigger chat_after_admin_removed after update of is_admin on public.profiles
  for each row when (old.is_admin and not new.is_admin) execute function public.chat_after_admin_removed();

create or replace function public.add_group_members(p_conversation uuid, p_members uuid[])
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_group_owner(p_conversation);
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
  foreach u in array people loop perform public.notify(u, 'conversations'); end loop;
end;
$$;

-- 5. Keep-alive only reads unless the last ping is over an hour old.
create or replace function public.keepalive()
returns text language plpgsql security definer set search_path = '' as $$
begin
  if not exists (select 1 from public.chat_meta
                  where key = 'last_ping' and updated_at > now() - interval '1 hour') then
    insert into public.chat_meta (key, value, updated_at) values ('last_ping', now()::text, now())
    on conflict (key) do update set value = excluded.value, updated_at = now()
     where public.chat_meta.updated_at < now() - interval '1 hour';
  end if;
  return 'ok';
end;
$$;

-- ---------------------------------------------------------------------------
-- Reactions
-- ---------------------------------------------------------------------------

create function public.chat_reactions()
returns text[] language sql immutable set search_path = '' as $$
  select array['👍', '❤️', '😂', '😮', '🔥', '🙏']
$$;

create table public.message_reactions (
  message_id bigint not null references public.messages (id) on delete cascade,
  user_id    uuid not null references public.profiles (id) on delete cascade,
  emoji      text not null check (emoji = any (public.chat_reactions())),
  created_at timestamptz not null default now(),
  primary key (message_id, user_id)
);
create index message_reactions_user_idx on public.message_reactions (user_id);
alter table public.message_reactions enable row level security;
revoke all on table public.message_reactions from anon, authenticated;

-- ---------------------------------------------------------------------------
-- Shared helpers (not callable by members directly)
-- ---------------------------------------------------------------------------

-- Raises unless `me` may write in the chat: a member, and in a one-to-one chat still
-- friends with the other person and neither has blocked the other.
create function public.require_can_write(p_conversation uuid, p_me uuid)
returns void language plpgsql stable security definer set search_path = '' as $$
declare
  cv public.conversations%rowtype;
  other uuid;
begin
  select * into cv from public.conversations where id = p_conversation;
  if not found or not exists (select 1 from public.conversation_members m
                               where m.conversation_id = p_conversation and m.user_id = p_me) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  if not cv.is_group then
    other := public.dm_partner(cv.dm_key, p_me);
    if not exists (select 1 from public.profiles where id = other)
       or public.is_blocked_between(p_me, other) or not public.are_friends(p_me, other) then
      raise exception 'You can''t message this member' using errcode = '42501';
    end if;
  end if;
end;
$$;

-- The messages with these ids, as the app shows them: sender, the message replied to,
-- mentions, pin, reaction counts (and which one is yours), and your own send-once id.
create function public.chat_decorate(p_ids bigint[])
returns table (id bigint, seq bigint, sender_id uuid, sender_username text, sender_display_name text, body text,
               art_id text, art_title text, art_text text, created_at timestamptz, deleted_at timestamptz,
               reply_to bigint, reply_sender_id uuid, reply_sender_name text, reply_preview text, reply_deleted boolean,
               mentions uuid[], pinned_at timestamptz, pinned_by uuid, reactions jsonb, client_id uuid)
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
                            group by q.emoji) x), '[]'::jsonb),
         case when m.sender_id = auth.uid() then m.client_id end
    from public.messages m
    left join public.profiles p on p.id = m.sender_id
    left join public.messages r on r.id = m.reply_to
    left join public.profiles rp on rp.id = r.sender_id
   where m.id = any (p_ids);
$$;

-- ---------------------------------------------------------------------------
-- Reading messages
-- ---------------------------------------------------------------------------

drop function public.get_messages(uuid, bigint, int);
create function public.get_messages(p_conversation uuid, p_before bigint default null, p_limit int default 50)
returns table (id bigint, seq bigint, sender_id uuid, sender_username text, sender_display_name text, body text,
               art_id text, art_title text, art_text text, created_at timestamptz, deleted_at timestamptz,
               reply_to bigint, reply_sender_id uuid, reply_sender_name text, reply_preview text, reply_deleted boolean,
               mentions uuid[], pinned_at timestamptz, pinned_by uuid, reactions jsonb, client_id uuid)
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

drop function public.get_message_changes(uuid, bigint, int);
create function public.get_message_changes(p_conversation uuid, p_after_seq bigint, p_limit int default 100)
returns table (id bigint, seq bigint, sender_id uuid, sender_username text, sender_display_name text, body text,
               art_id text, art_title text, art_text text, created_at timestamptz, deleted_at timestamptz,
               reply_to bigint, reply_sender_id uuid, reply_sender_name text, reply_preview text, reply_deleted boolean,
               mentions uuid[], pinned_at timestamptz, pinned_by uuid, reactions jsonb, client_id uuid)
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
               mentions uuid[], pinned_at timestamptz, pinned_by uuid, reactions jsonb, client_id uuid)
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

-- Who reacted with what (long-press on a reaction).
create function public.message_reactors(p_message bigint)
returns table (emoji text, user_id uuid, username text, display_name text)
language plpgsql stable security definer set search_path = '' as $$
declare v_conv uuid;
begin
  select m.conversation_id into v_conv from public.messages m where m.id = p_message;
  if v_conv is null or not public.is_member(v_conv) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  return query
    select q.emoji, q.user_id, p.username, p.display_name
      from public.message_reactions q join public.profiles p on p.id = q.user_id
     where q.message_id = p_message
     order by q.created_at
     limit 500;
end;
$$;

-- ---------------------------------------------------------------------------
-- Sending (replies, mentions, send-once)
-- ---------------------------------------------------------------------------

drop function public.send_message(uuid, text, text, text, text);
create function public.send_message(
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
  insert into public.messages (conversation_id, sender_id, body, art_id, art_title, art_text, reply_to, mentions, client_id)
  values (p_conversation, me, v_body,
          case when v_art is null then null else p_art_id end,
          case when v_art is null then null else nullif(left(btrim(coalesce(p_art_title, '')), 80), '') end,
          v_art, p_reply_to, v_mentions, p_client_id)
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
-- Reacting and pinning
-- ---------------------------------------------------------------------------

-- Set your reaction (one of chat_reactions()), or take it back with null / ''.
create function public.react(p_message bigint, p_emoji text default null)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  v text := nullif(btrim(coalesce(p_emoji, '')), '');
  m public.messages%rowtype;
  rc int;
begin
  select * into m from public.messages where id = p_message;
  if not found then raise exception 'You are not in this chat' using errcode = '42501'; end if;
  perform public.require_can_write(m.conversation_id, me);
  if m.deleted_at is not null then raise exception 'That message was deleted' using errcode = '22023'; end if;
  if v is not null and not (v = any (public.chat_reactions())) then
    raise exception 'Pick one of the reactions' using errcode = '22023';
  end if;
  perform public.rate_limit(me, 'react', 300, interval '1 hour');
  if v is null then
    delete from public.message_reactions where message_id = p_message and user_id = me;
  else
    insert into public.message_reactions (message_id, user_id, emoji) values (p_message, me, v)
    on conflict (message_id, user_id) do update set emoji = excluded.emoji, created_at = now()
     where public.message_reactions.emoji <> excluded.emoji;
  end if;
  get diagnostics rc = row_count;
  -- a new change number, so everyone's screen picks the reaction up
  if rc > 0 then update public.messages set seq = seq where id = p_message; end if;
end;
$$;

-- Pin or unpin. One-to-one: either of you. Groups: the owner and leaders. 20 at most.
create function public.pin_message(p_message bigint, p_on boolean default true)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  m public.messages%rowtype;
  grp boolean;
begin
  select * into m from public.messages where id = p_message;
  if not found then raise exception 'You are not in this chat' using errcode = '42501'; end if;
  perform public.require_can_write(m.conversation_id, me);
  select c.is_group into grp from public.conversations c where c.id = m.conversation_id;
  if grp and public.group_rank(m.conversation_id, me) < 4 then
    raise exception 'Only the group''s owner or leaders can pin messages' using errcode = '42501';
  end if;
  perform public.rate_limit(me, 'pin', 120, interval '1 hour');
  if coalesce(p_on, true) then
    if m.deleted_at is not null then raise exception 'That message was deleted' using errcode = '22023'; end if;
    if m.pinned_at is not null then return; end if;
    perform pg_advisory_xact_lock(hashtext('chat:pins:' || m.conversation_id::text));
    if (select count(*) from public.messages x
         where x.conversation_id = m.conversation_id and x.pinned_at is not null and x.deleted_at is null) >= 20 then
      raise exception 'A chat can have up to 20 pins — unpin one first' using errcode = '54000';
    end if;
    update public.messages set pinned_at = now(), pinned_by = me where id = p_message;
  else
    update public.messages set pinned_at = null, pinned_by = null where id = p_message and pinned_at is not null;
  end if;
end;
$$;

-- Deleting a message also takes away its pin, reactions and mentions.
create or replace function public.delete_message(p_message bigint)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_member_id();
begin
  update public.messages
     set deleted_at = now(), body = null, art_id = null, art_title = null, art_text = null,
         mentions = null, pinned_at = null, pinned_by = null
   where id = p_message and sender_id = me and deleted_at is null;
  if not found then raise exception 'You can only delete your own messages' using errcode = '42501'; end if;
  delete from public.message_reactions where message_id = p_message;
end;
$$;

create or replace function public.admin_delete_message(p_message bigint)
returns void language plpgsql security definer set search_path = '' as $$
begin
  perform public.require_admin();
  update public.messages
     set deleted_at = now(), body = null, art_id = null, art_title = null, art_text = null,
         mentions = null, pinned_at = null, pinned_by = null
   where id = p_message and deleted_at is null;
  delete from public.message_reactions where message_id = p_message;
end;
$$;

-- ---------------------------------------------------------------------------
-- The chats list: what is meant for you, your read position, pins
-- ---------------------------------------------------------------------------

drop function public.my_conversations();
create function public.my_conversations()
returns table (
  id uuid, is_group boolean, name text, other_user uuid, other_username text, other_display_name text,
  member_count int, last_message_at timestamptz, last_preview text, last_sender uuid, unread int, my_role text,
  created_at timestamptz, for_me int, my_last_read_at timestamptz, pin_count int)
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
               and (auth.uid() = any (x.mentions)
                    or exists (select 1 from public.messages r where r.id = x.reply_to and r.sender_id = auth.uid())))
         end,
         me.last_read_at,
         (select count(*)::int from public.messages x
           where x.conversation_id = c.id and x.pinned_at is not null and x.deleted_at is null)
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
    ) un
   where me.user_id = auth.uid()
   order by coalesce(c.last_message_at, c.created_at) desc;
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
