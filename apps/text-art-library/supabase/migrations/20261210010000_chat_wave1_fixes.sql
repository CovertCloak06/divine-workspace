-- Frostline chat — fixes from the independent review of Wave 1.
--
--   * Deleting a message refreshes the replies that quote it (they showed the deleted
--     text until the chat was reopened).
--   * People you blocked: their @mentions and replies no longer light your badge, their
--     messages no longer count as unread for you, and their reactions are not shown to you.
--   * react() and pin_message() lock the message row first (as deleting does), so a
--     delete at the same moment can't leave a reaction or pin behind or deadlock.
--   * Reactions: 100 changes an hour per member (each one signals the whole chat).
--   * The chats list counts unread messages with an index instead of reading the whole
--     history of every chat, and finds "replies to you" by primary key.

create index messages_conversation_created_idx on public.messages (conversation_id, created_at);

create or replace function public.chat_soft_delete(p_message bigint)
returns void language plpgsql security definer set search_path = '' as $$
begin
  update public.messages
     set deleted_at = now(), body = null, art_id = null, art_title = null, art_text = null,
         mentions = null, pinned_at = null, pinned_by = null
   where id = p_message and deleted_at is null;
  delete from public.message_reactions where message_id = p_message;
  -- replies quote the deleted message: give them new change numbers, so every phone
  -- fetches them again and the quote turns into "Message deleted"
  update public.messages set seq = seq where reply_to = p_message and deleted_at is null;
end;
$$;

create or replace function public.react(p_message bigint, p_emoji text default null)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  v text := nullif(btrim(coalesce(p_emoji, '')), '');
  m public.messages%rowtype;
  rc int;
begin
  -- the message row first (as the delete paths do), so a delete at the same moment can't leave
  -- a reaction on a deleted message or deadlock with it
  select * into m from public.messages where id = p_message for no key update;
  if not found then raise exception 'You are not in this chat' using errcode = '42501'; end if;
  perform public.require_can_write(m.conversation_id, me);
  if m.deleted_at is not null then raise exception 'That message was deleted' using errcode = '22023'; end if;
  if v is not null and not (v = any (public.chat_reactions())) then
    raise exception 'Pick one of the reactions' using errcode = '22023';
  end if;
  perform public.rate_limit(me, 'react', 100, interval '1 hour');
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

create or replace function public.pin_message(p_message bigint, p_on boolean default true)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  m public.messages%rowtype;
  grp boolean;
begin
  select * into m from public.messages where id = p_message for no key update;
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

create or replace function public.chat_decorate(p_ids bigint[])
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
                              -- people you blocked: their reactions are not shown to you
                              and not exists (select 1 from public.blocks b where b.blocker = auth.uid() and b.blocked = q.user_id)
                            group by q.emoji) x), '[]'::jsonb),
         case when m.sender_id = auth.uid() then m.client_id end
    from public.messages m
    left join public.profiles p on p.id = m.sender_id
    left join public.messages r on r.id = m.reply_to
    left join public.profiles rp on rp.id = r.sender_id
   where m.id = any (p_ids);
$$;

create or replace function public.my_conversations()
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
               and not exists (select 1 from public.blocks b where b.blocker = auth.uid() and b.blocked = x.sender_id)
               and (auth.uid() = any (x.mentions)
                    or (select r.sender_id from public.messages r where r.id = x.reply_to) = auth.uid()))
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
         and not exists (select 1 from public.blocks b where b.blocker = auth.uid() and b.blocked = x.sender_id)
    ) un
   where me.user_id = auth.uid()
   order by coalesce(c.last_message_at, c.created_at) desc;
$$;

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
