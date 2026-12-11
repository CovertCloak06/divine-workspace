-- Frostline chat — Wave 4, step 4: quick polls and time votes as chat cards (wos132).
--
--   * Who starts a poll: R5/R4 in an alliance, the owner and leaders in an ordinary group (the owner
--     question's recommended answer). Polls are only for groups. A poll is one chat message (its text is
--     "📊 " and the question, so older apps, the chats list, replies and the top bar show it as text)
--     carrying a card: messages gain two trailing columns, card_kind ('poll') and card_id (the poll).
--   * Two kinds: "Vote for a time" (each choice a UTC time of day, optionally with a weekday) and
--     "Quick question" (each choice a short text). 2 to 10 choices.
--   * How people vote: multi = tick every one you can make; otherwise pick up to `winners` (1 = "Pick one",
--     2 = "Choose the 2 best times", for two traps or two legions). Time votes also have "I can't make any".
--     People can change their vote (or take it back) until the poll closes.
--   * Closing: a deadline (the app offers 1 hour, 1 day, 2 days, or none = until a leader closes it).
--     "Closed" is always worked out from the time: chat_poll_closed() (closed_at set, or the deadline
--     passed), so nothing has to run for it to be true. The step 2 tick (push_tick, every minute) also
--     stamps overdue polls closed and sends their card one signal.
--   * Results: the counts are kept on the option rows (a trigger on poll_votes keeps them right on every
--     path: voting, leaving, removal, an account deleted). poll_results gives "X of Y voted", the count per
--     choice and — only to R5/R4 (owner/leaders) — the names, decided here in the database.
--   * Live updates: a vote re-numbers the poll's message (phones then re-read the results) at most once a
--     minute per poll; votes inside that minute are marked and the tick sends them. Closing signals at once.
--   * "Use this time" (R5/R4, a closed time vote): on an existing event it keeps that event's day and
--     repeat and changes only the UTC time of day (through save_event, so its checks, limits and the group
--     log apply, and reminders follow). A new event is made in the app's event editor.
--   * Leaving, removal and bans drop that person's votes in the group's polls (open and closed: a
--     person who left leaves nothing behind that leaders could still read as a name), and the open
--     cards are renumbered by the next tick ("X of Y voted" changed). Deleting the poll's message
--     deletes the poll and its votes — so your own poll message can only be deleted while you could
--     start a poll there (R5/R4; owner/leaders); a leader deleting a lower rank's message is unchanged.
--   * A poll that does not exist and one in a group you are not in get the same answer ("That poll is
--     gone"), and nothing is locked before that check.
--   * Locks, in one order on the poll paths here (so no two of them wait on each other): a member's
--     row, then poll rows (several: in id order), then a poll's message and the chat's change-number
--     lock, then the group's row. Starting a poll takes the change-number lock before the group's row,
--     as sending a message does.
--   * Limits: 10 polls a day per person; 10 open polls per group; 60 vote changes an hour per person
--     (an unchanged vote costs nothing).
--   * chat_decorate, get_messages, get_message_changes, get_pins and get_announcements are dropped and
--     made again with the two trailing card columns. The old app keeps working (it ignores them).
--   * Member functions: 69 → 74 (create_poll, vote_poll, poll_results, close_poll, use_poll_time);
--     delete_message is re-made (same name and arguments) for the poll rule above.
--
-- Apply as ONE request (one transaction). No BEGIN/COMMIT. The grant list is restated at the end.


-- ---------------------------------------------------------------------------
-- Messages carry a card
-- ---------------------------------------------------------------------------

alter table public.messages
  add column card_kind text,
  add column card_id bigint;
-- (NOT VALID: no scan of the messages table and no long lock; every new row is still checked)
alter table public.messages add constraint messages_card_kind_check check (card_kind in ('poll')) not valid;

-- ---------------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------------

create table public.polls (
  id bigint generated always as identity primary key,
  conversation_id uuid not null references public.conversations (id) on delete cascade,
  message_id bigint references public.messages (id) on delete set null,
  created_by uuid references public.profiles (id) on delete set null,
  mode text not null check (mode in ('time', 'text')),
  question text not null check (char_length(question) between 1 and 140),
  multi boolean not null default true,
  winners smallint not null default 1 check (winners in (1, 2)),
  closes_at timestamptz,                         -- null = until a leader closes it
  closed_at timestamptz,
  event_id bigint references public.chat_events (id) on delete set null,
  signal_at timestamptz,                         -- the last time its card was signalled
  signal_due boolean not null default false,     -- a vote came inside that minute: the tick signals it
  created_at timestamptz not null default now(),
  constraint polls_closes_check check (closes_at is null or closes_at > created_at)
);
create index polls_conversation_idx on public.polls (conversation_id);
create index polls_open_idx on public.polls (closes_at) where closed_at is null;
create index polls_signal_idx on public.polls (signal_at) where signal_due;
create index polls_message_idx on public.polls (message_id) where message_id is not null;
create index polls_created_by_idx on public.polls (created_by) where created_by is not null;
create index polls_event_idx on public.polls (event_id) where event_id is not null;

-- One row per choice. A time choice has utc_min (minutes after 00:00 UTC, 5-minute steps) and maybe a
-- weekday (0 = Sunday, as the app's UTC days); a text choice has a label. votes is a kept count.
create table public.poll_options (
  poll_id bigint not null references public.polls (id) on delete cascade,
  idx smallint not null check (idx between 0 and 9),
  label text check (label is null or char_length(label) between 1 and 60),
  utc_min smallint check (utc_min is null or (utc_min between 0 and 1439 and utc_min % 5 = 0)),
  dow smallint check (dow is null or dow between 0 and 6),
  votes int not null default 0 check (votes >= 0),
  primary key (poll_id, idx),
  constraint poll_options_shape_check
    check ((label is not null and utc_min is null and dow is null) or (label is null and utc_min is not null))
);

-- One row per person who voted: the choices ticked, or "I can't make any".
create table public.poll_votes (
  poll_id bigint not null references public.polls (id) on delete cascade,
  user_id uuid not null references public.profiles (id) on delete cascade,
  picks smallint[] not null default '{}',
  cant boolean not null default false,
  voted_at timestamptz not null default now(),
  primary key (poll_id, user_id),
  constraint poll_votes_cant_check check (not (cant and cardinality(picks) > 0)),
  constraint poll_votes_picks_check check (cardinality(picks) <= 10)
);
create index poll_votes_user_idx on public.poll_votes (user_id);

alter table public.polls enable row level security;
alter table public.poll_options enable row level security;
alter table public.poll_votes enable row level security;
revoke all on table public.polls, public.poll_options, public.poll_votes from anon, authenticated;
revoke all on all sequences in schema public from anon, authenticated;

-- ---------------------------------------------------------------------------
-- Change numbers: a card change renumbers the message; deleting it deletes the poll
-- ---------------------------------------------------------------------------

-- As before (20261211000000), with card_kind and card_id in the list of what counts as a change.
create or replace function public.chat_bump_seq()
returns trigger language plpgsql set search_path = '' as $$
begin
  if tg_op = 'UPDATE' and new.seq = old.seq
     and (new.sender_id is distinct from old.sender_id or new.pinned_by is distinct from old.pinned_by
          or new.announced_by is distinct from old.announced_by)
     and (new.body, new.art_id, new.art_title, new.art_text, new.deleted_at, new.reply_to,
          new.mentions, new.pinned_at, new.client_id, new.announced_at, new.card_kind, new.card_id)
         is not distinct from
         (old.body, old.art_id, old.art_title, old.art_text, old.deleted_at, old.reply_to,
          old.mentions, old.pinned_at, old.client_id, old.announced_at, old.card_kind, old.card_id) then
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

-- A deleted message is never an announcement and carries no card; a deleted poll message takes its
-- poll (and the votes) with it. The poll goes first, then the message: voting, closing and the tick
-- take a poll's row before its message too, so a delete and a vote never wait on each other.
create or replace function public.chat_soft_delete(p_message bigint)
returns void language plpgsql security definer set search_path = '' as $$
begin
  delete from public.polls where message_id = p_message;
  update public.messages
     set deleted_at = now(), body = null, art_id = null, art_title = null, art_text = null,
         mentions = null, pinned_at = null, pinned_by = null,
         announced_at = null, announced_by = null, card_kind = null, card_id = null
   where id = p_message and deleted_at is null;
  delete from public.message_reactions where message_id = p_message;
  -- replies quote the deleted message: give them new change numbers, so every phone
  -- fetches them again and the quote turns into "Message deleted"
  update public.messages set seq = seq where reply_to = p_message and deleted_at is null;
end;
$$;

-- As 20261210000000, plus: deleting your own poll message wipes the poll and everyone's votes, so it
-- needs what starting one needs today — R5/R4 in an alliance, the owner or a leader elsewhere (someone
-- who left, was removed or lost the rank is refused). Other messages, and a leader deleting a lower
-- rank's message (a poll too), are as before; the group log line is now written after the delete (the
-- poll, the message, then the group's row: the order leaving takes them in).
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
  elsif m.card_kind = 'poll' and public.group_rank(m.conversation_id, me) < 4 then
    raise exception '%', case when (select c.is_alliance from public.conversations c where c.id = m.conversation_id)
                              then 'Only R5/R4 can delete polls'
                              else 'Only the group''s owner or leaders can delete polls' end using errcode = '42501';
  end if;
  perform public.chat_soft_delete(p_message);
  if m.sender_id is distinct from me then
    perform public.chat_log(m.conversation_id, me, 'delete', m.sender_id,
      coalesce(m.body, '') || case when m.art_text is not null then
        case when m.body is null then '' else E'\n' end || '🎨 ' || coalesce(m.art_title, 'Art') else '' end);
  end if;
end;
$$;

-- ---------------------------------------------------------------------------
-- Readers: two more trailing columns, card_kind and card_id
-- ---------------------------------------------------------------------------

drop function public.get_messages(uuid, bigint, int);
drop function public.get_message_changes(uuid, bigint, int);
drop function public.get_pins(uuid);
drop function public.get_announcements(uuid);
drop function public.chat_decorate(bigint[]);

create function public.chat_decorate(p_ids bigint[])
returns table (id bigint, seq bigint, sender_id uuid, sender_username text, sender_display_name text, body text,
               art_id text, art_title text, art_text text, created_at timestamptz, deleted_at timestamptz,
               reply_to bigint, reply_sender_id uuid, reply_sender_name text, reply_preview text, reply_deleted boolean,
               mentions uuid[], pinned_at timestamptz, pinned_by uuid, reactions jsonb, client_id uuid,
               announced_at timestamptz, announced_by uuid, card_kind text, card_id bigint)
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
         m.announced_at, m.announced_by,
         m.card_kind, m.card_id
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
               announced_at timestamptz, announced_by uuid, card_kind text, card_id bigint)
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
               announced_at timestamptz, announced_by uuid, card_kind text, card_id bigint)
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
               announced_at timestamptz, announced_by uuid, card_kind text, card_id bigint)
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
               announced_at timestamptz, announced_by uuid, card_kind text, card_id bigint)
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
-- Small internal helpers (not granted)
-- ---------------------------------------------------------------------------

-- A question or an answer as it is kept: invisible, direction-changing and formatting characters and
-- control characters out (also variation selectors, interlinear annotation marks and the object
-- replacement character), a no-break space made a plain space, white space collapsed. Null when
-- nothing is left. (The app's poll editor and the test fake strip the same list.)
create function public.chat_poll_text(p_text text)
returns text language plpgsql immutable set search_path = '' as $$
declare v text := coalesce(p_text, '');
begin
  v := regexp_replace(v,
    '[\x0085\x00AD\x034F\x061C\x115F\x1160\x17B4\x17B5\x180B-\x180E\x200B-\x200F\x202A-\x202E\x2060-\x206F\x2800\x3164\xFE00-\xFE0F\xFEFF\xFFA0\xFFF9-\xFFFC\x1D173-\x1D17A\xE0000-\xE007F\xE0100-\xE01EF]',
    '', 'g');
  v := replace(v, chr(160), ' ');
  v := regexp_replace(v, '\s+', ' ', 'g');
  v := regexp_replace(v, '[\x01-\x1F\x7F]', '', 'g');
  return nullif(btrim(v), '');
end;
$$;

-- "Closed" — the one rule everywhere: closed by a leader (or the tick), or past its deadline.
create function public.chat_poll_closed(p_closed_at timestamptz, p_closes_at timestamptz)
returns boolean language sql stable set search_path = '' as $$
  select p_closed_at is not null or coalesce(p_closes_at <= now(), false);
$$;

-- A poll's card changed: its message gets a new change number (every phone in the chat re-reads the
-- results) — at most once a minute per poll. A change inside that minute is marked (signal_due) and
-- sent by the next tick once the minute is over. p_now: now, whatever the minute says (closing).
create function public.chat_poll_signal(p_poll bigint, p_now boolean)
returns void language plpgsql security definer set search_path = '' as $$
declare v_msg bigint;
begin
  update public.polls p set signal_at = now(), signal_due = false
   where p.id = p_poll and (p_now or p.signal_at is null or p.signal_at <= now() - interval '60 seconds')
  returning p.message_id into v_msg;
  if found then
    update public.messages set seq = seq where id = v_msg;
  else
    update public.polls p set signal_due = true where p.id = p_poll and not p.signal_due;
  end if;
end;
$$;

-- The kept counts follow every change of poll_votes (a vote, a changed vote, a vote taken back, and the
-- rows that go when someone leaves or an account is deleted). Security definer: an account deletion
-- runs as Supabase Auth's role.
create function public.chat_poll_count()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if tg_op in ('UPDATE', 'DELETE') then
    update public.poll_options o set votes = o.votes - 1
     where o.poll_id = old.poll_id and o.idx = any (old.picks);
  end if;
  if tg_op in ('INSERT', 'UPDATE') then
    update public.poll_options o set votes = o.votes + 1
     where o.poll_id = new.poll_id and o.idx = any (new.picks);
  end if;
  return null;
end;
$$;
create trigger chat_poll_count after insert or update or delete on public.poll_votes
  for each row execute function public.chat_poll_count();

-- ---------------------------------------------------------------------------
-- Members: start, vote, read, close, use the time
-- ---------------------------------------------------------------------------

-- Starts a poll: the card message is sent at once (an announcement in a leaders-only chat, like
-- everything the owner and leaders write there). p_options: time votes [{ "utc_min": 1140, "dow": 4 }, …]
-- (dow may be left out), quick questions [{ "label": "Yes" }, …]. Time choices are kept in time order
-- (any-day ones first, then Monday to Sunday, as the editor lists days); answers in the order given.
-- p_closes_at: null = until closed (else 1 minute to 14 days ahead). p_event: the group's event this
-- time vote is for (optional). Returns the message id.
create function public.create_poll(p_conversation uuid, p_mode text, p_question text, p_options jsonb,
                                   p_multi boolean, p_winners int, p_closes_at timestamptz,
                                   p_event bigint default null)
returns bigint language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  cv public.conversations%rowtype;
  v_q text := public.chat_poll_text(p_question);
  v_n int;
  o jsonb;
  v_label text;
  v_utc smallint[] := '{}';
  v_dow smallint[] := '{}';
  v_labels text[] := '{}';
  v_poll bigint;
  v_msg bigint;
begin
  -- who may: a plain look first (nothing is locked for someone outside the group)
  select * into cv from public.conversations c where c.id = p_conversation;
  if not found or not public.is_member(p_conversation) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  if not cv.is_group then
    raise exception 'Polls are only for groups' using errcode = '22023';
  end if;
  if public.group_rank(p_conversation, me) < 4 then
    raise exception '%', case when cv.is_alliance then 'Only R5/R4 can start polls'
                              else 'Only the group''s owner or leaders can start polls' end using errcode = '42501';
  end if;
  if p_mode is null or p_mode not in ('time', 'text') then
    raise exception 'Pick the kind of poll' using errcode = '22023';
  end if;
  if v_q is null then
    raise exception 'Write the question' using errcode = '22023';
  end if;
  if char_length(v_q) > 140 then
    raise exception 'Questions can be up to 140 characters' using errcode = '22001';
  end if;
  if p_options is null or jsonb_typeof(p_options) <> 'array' or jsonb_array_length(p_options) not between 2 and 10 then
    raise exception 'Add 2 to 10 choices' using errcode = '22023';
  end if;
  v_n := jsonb_array_length(p_options);
  for o in select x from jsonb_array_elements(p_options) x loop
    if p_mode = 'time' then
      if jsonb_typeof(o) is distinct from 'object' or jsonb_typeof(o -> 'utc_min') is distinct from 'number'
         or (o ->> 'utc_min') !~ '^[0-9]{1,4}$' or (o ->> 'utc_min')::int > 1439
         or (jsonb_typeof(o -> 'dow') is not null and jsonb_typeof(o -> 'dow') <> 'null'
             and (jsonb_typeof(o -> 'dow') <> 'number' or (o ->> 'dow') !~ '^[0-6]$')) then
        raise exception 'Pick a time for every choice' using errcode = '22023';
      end if;
      if (o ->> 'utc_min')::int % 5 <> 0 then
        raise exception 'Times go in 5-minute steps' using errcode = '22023';
      end if;
      v_utc := v_utc || (o ->> 'utc_min')::smallint;
      v_dow := v_dow || case when jsonb_typeof(o -> 'dow') = 'number' then (o ->> 'dow')::smallint end;
    else
      v_label := public.chat_poll_text(case when jsonb_typeof(o) = 'object' and jsonb_typeof(o -> 'label') = 'string'
                                            then o ->> 'label' end);
      if v_label is null then
        raise exception 'Fill in every answer' using errcode = '22023';
      end if;
      if char_length(v_label) > 60 then
        raise exception 'Answers can be up to 60 characters' using errcode = '22001';
      end if;
      v_labels := v_labels || v_label;
    end if;
  end loop;
  if p_mode = 'time' and (select count(distinct (u.a, coalesce(u.b, -1))) from unnest(v_utc, v_dow) u (a, b)) < v_n then
    raise exception 'Each time can only be in the poll once' using errcode = '22023';
  end if;
  if p_mode = 'text' and (select count(distinct lower(l)) from unnest(v_labels) l) < v_n then
    raise exception 'Each answer can only be in the poll once' using errcode = '22023';
  end if;
  -- (tick all you can make, pick one, or choose the 2 best — "tick all" has no second winner)
  if p_multi is null or p_winners is null or p_winners not in (1, 2) or (p_multi and p_winners = 2) then
    raise exception 'Pick how people vote' using errcode = '22023';
  end if;
  if p_winners = 2 and v_n < 3 then
    raise exception 'Add at least 3 choices to pick the 2 best' using errcode = '22023';
  end if;
  if p_closes_at is not null and (p_closes_at <= now() + interval '1 minute' or p_closes_at > now() + interval '14 days') then
    raise exception 'Pick when the poll closes' using errcode = '22023';
  end if;

  -- then the locks, in the order sending a message takes them: the chat's change-number lock, then the
  -- group's row. Polls of one group start one at a time, so the open-poll cap cannot be raced. Looked
  -- at again once they are held (someone removed or demoted meanwhile is refused).
  perform pg_advisory_xact_lock(hashtext('chat:seq:' || p_conversation::text));
  select * into cv from public.conversations c where c.id = p_conversation for no key update;
  if not found or not public.is_member(p_conversation) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  if public.group_rank(p_conversation, me) < 4 then
    raise exception '%', case when cv.is_alliance then 'Only R5/R4 can start polls'
                              else 'Only the group''s owner or leaders can start polls' end using errcode = '42501';
  end if;
  if p_event is not null then
    if p_mode <> 'time' then
      raise exception 'Only a time vote can be for an event' using errcode = '22023';
    end if;
    if not exists (select 1 from public.chat_events e where e.id = p_event and e.conversation_id = p_conversation) then
      raise exception 'That event is gone' using errcode = '22023';
    end if;
  end if;

  -- limits (the locks above: the open-poll cap cannot be raced)
  if (select count(*) from public.polls p
       where p.conversation_id = p_conversation and not public.chat_poll_closed(p.closed_at, p.closes_at)) >= 10 then
    raise exception 'Up to 10 open polls per group — close one first' using errcode = '54000';
  end if;
  begin
    perform public.rate_limit(me, 'poll', 10, interval '1 day');
  exception when sqlstate '54000' then
    raise exception 'Up to 10 polls a day — try again tomorrow' using errcode = '54000';
  end;

  insert into public.polls (conversation_id, created_by, mode, question, multi, winners, closes_at, event_id)
  values (p_conversation, me, p_mode, v_q, p_multi, p_winners::smallint, p_closes_at, p_event)
  returning id into v_poll;
  if p_mode = 'time' then
    insert into public.poll_options (poll_id, idx, utc_min, dow)
    select v_poll, (row_number() over (order by coalesce((u.b + 6) % 7, -1), u.a) - 1)::smallint, u.a, u.b
      from unnest(v_utc, v_dow) u (a, b);
  else
    insert into public.poll_options (poll_id, idx, label)
    select v_poll, (u.n - 1)::smallint, u.l from unnest(v_labels) with ordinality u (l, n);
  end if;
  insert into public.messages (conversation_id, sender_id, body, announced_at, announced_by, card_kind, card_id)
  values (p_conversation, me, '📊 ' || v_q,
          case when cv.leaders_only then now() end, case when cv.leaders_only then me end, 'poll', v_poll)
  returning id into v_msg;
  update public.polls set message_id = v_msg where id = v_poll;
  update public.conversations set last_message_at = now() where id = p_conversation;
  return v_msg;
end;
$$;

-- My vote: the choices I tick (their numbers, idx), or "I can't make any" (time votes only). An empty
-- vote takes mine back. Any member of the group may vote until the poll closes (its deadline is enough,
-- before the tick stamps it); an unchanged vote costs nothing.
create function public.vote_poll(p_poll bigint, p_picks int[], p_cant boolean)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  p public.polls%rowtype;
  v_conv uuid;
  v_picks smallint[];
  v_cant boolean := coalesce(p_cant, false);
  v_old public.poll_votes%rowtype;
begin
  -- at most 10 picks, as a plain list: refused before anything is looked up or locked
  if cardinality(p_picks) > 10 or array_ndims(p_picks) > 1 then
    raise exception 'Pick one of the poll''s answers' using errcode = '22023';
  end if;
  -- a poll that does not exist and one in a group you are not in get the same answer
  select x.conversation_id into v_conv from public.polls x where x.id = p_poll;
  if not found or not public.is_member(v_conv) then
    raise exception 'That poll is gone' using errcode = '22023';
  end if;
  -- then my membership row (key share: a removal waits for this vote, or this vote sees the removal —
  -- no vote is left behind by someone no longer here), then the poll's row (votes on one poll go one
  -- at a time, so the counts never race)
  perform 1 from public.conversation_members m where m.conversation_id = v_conv and m.user_id = me for key share;
  if not found then
    raise exception 'That poll is gone' using errcode = '22023';
  end if;
  select * into p from public.polls x where x.id = p_poll for no key update;
  if not found then
    raise exception 'That poll is gone' using errcode = '22023';
  end if;
  if public.chat_poll_closed(p.closed_at, p.closes_at) then
    raise exception 'This poll is closed' using errcode = '22023';
  end if;
  if exists (select 1 from unnest(coalesce(p_picks, '{}')) x
              where x is null or not exists (select 1 from public.poll_options o where o.poll_id = p.id and o.idx = x)) then
    raise exception 'Pick one of the poll''s answers' using errcode = '22023';
  end if;
  select coalesce(array_agg(distinct x::smallint order by x::smallint), '{}') into v_picks
    from unnest(coalesce(p_picks, '{}')) x;
  if v_cant and p.mode <> 'time' then
    raise exception 'That is only for time votes' using errcode = '22023';
  end if;
  if v_cant and cardinality(v_picks) > 0 then
    raise exception 'Pick times or “I can''t make any” — not both' using errcode = '22023';
  end if;
  if not p.multi and cardinality(v_picks) > p.winners then
    raise exception '%', case when p.winners = 1 then 'Pick just one' else 'Pick up to 2' end using errcode = '22023';
  end if;
  select * into v_old from public.poll_votes v where v.poll_id = p.id and v.user_id = me;
  if (found and v_old.picks = v_picks and v_old.cant = v_cant)
     or (not found and cardinality(v_picks) = 0 and not v_cant) then
    return;                                          -- nothing changed: no cost, no signal
  end if;
  begin
    perform public.rate_limit(me, 'vote', 60, interval '1 hour');
  exception when sqlstate '54000' then
    raise exception 'Up to 60 votes an hour — try again later' using errcode = '54000';
  end;
  if cardinality(v_picks) = 0 and not v_cant then
    delete from public.poll_votes v where v.poll_id = p.id and v.user_id = me;
  else
    insert into public.poll_votes (poll_id, user_id, picks, cant) values (p.id, me, v_picks, v_cant)
    on conflict on constraint poll_votes_pkey do update
      set picks = excluded.picks, cant = excluded.cant, voted_at = now();
  end if;
  perform public.chat_poll_signal(p.id, false);
end;
$$;

-- A poll as the card shows it: one row per choice (in idx order) with its count, and the same poll
-- details on every row: "X of Y voted" (voters, member_count), my own vote, closed and the deadline,
-- the kind of poll, the question, how people vote, "I can't make any" (cant), the event it set (or is
-- for), and seq (the change number of its message when this was read — the app reads again only when
-- the message gets a newer one). names / cant_names: only for R5/R4 (owner/leaders), else null. A poll
-- that does not exist and one in a group you are not in: "That poll is gone", both.
create function public.poll_results(p_poll bigint)
returns table (idx smallint, label text, utc_min smallint, dow smallint, votes int, voters int, member_count int,
               names jsonb, my_picks smallint[], my_cant boolean, closed boolean, closes_at timestamptz,
               mode text, question text, multi boolean, winners smallint, cant int, cant_names jsonb,
               event_id bigint, event_title text, seq bigint)
language plpgsql stable security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  p public.polls%rowtype;
  v_lead boolean;
begin
  select * into p from public.polls x where x.id = p_poll;
  if not found or not public.is_member(p.conversation_id) then
    raise exception 'That poll is gone' using errcode = '22023';
  end if;
  v_lead := public.group_rank(p.conversation_id, me) >= 4;
  return query
    select o.idx, o.label, o.utc_min, o.dow, o.votes,
           (select count(*)::int from public.poll_votes v where v.poll_id = p.id),
           (select count(*)::int from public.conversation_members cm where cm.conversation_id = p.conversation_id),
           case when v_lead then
             coalesce((select jsonb_agg(coalesce(pr.display_name, pr.username)
                                        order by lower(coalesce(pr.display_name, pr.username)), pr.username)
                         from public.poll_votes v join public.profiles pr on pr.id = v.user_id
                        where v.poll_id = p.id and o.idx = any (v.picks)), '[]'::jsonb)
           end,
           mine.picks, coalesce(mine.cant, false),
           public.chat_poll_closed(p.closed_at, p.closes_at), p.closes_at,
           p.mode, p.question, p.multi, p.winners,
           (select count(*)::int from public.poll_votes v where v.poll_id = p.id and v.cant),
           case when v_lead then
             coalesce((select jsonb_agg(coalesce(pr.display_name, pr.username)
                                        order by lower(coalesce(pr.display_name, pr.username)), pr.username)
                         from public.poll_votes v join public.profiles pr on pr.id = v.user_id
                        where v.poll_id = p.id and v.cant), '[]'::jsonb)
           end,
           p.event_id,
           (select e.title from public.chat_events e where e.id = p.event_id),
           (select m.seq from public.messages m where m.id = p.message_id)
      from public.poll_options o
      left join public.poll_votes mine on mine.poll_id = p.id and mine.user_id = me
     where o.poll_id = p.id
     order by o.idx;
end;
$$;

-- R5/R4 (owner/leaders) close a poll now. Closing one that is already closed is fine (and silent).
create function public.close_poll(p_poll bigint)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  p public.polls%rowtype;
  v_conv uuid;
begin
  -- a plain look first (a poll that does not exist and one in a group you are not in look the same)
  select x.conversation_id into v_conv from public.polls x where x.id = p_poll;
  if not found or not public.is_member(v_conv) then
    raise exception 'That poll is gone' using errcode = '22023';
  end if;
  if public.group_rank(v_conv, me) < 4 then
    raise exception '%', case when (select c.is_alliance from public.conversations c where c.id = v_conv)
                              then 'Only R5/R4 can close polls'
                              else 'Only the group''s owner or leaders can close polls' end using errcode = '42501';
  end if;
  -- then the poll's row (as voting takes it)
  select * into p from public.polls x where x.id = p_poll for no key update;
  if not found then
    raise exception 'That poll is gone' using errcode = '22023';
  end if;
  if public.chat_poll_closed(p.closed_at, p.closes_at) then
    return;
  end if;
  update public.polls set closed_at = now() where id = p.id;
  perform public.chat_poll_signal(p.id, true);
end;
$$;

-- R5/R4: a closed time vote's choice p_idx becomes the time of day of an existing event (p_event, else
-- the event the poll is for). The event keeps its day and repeat: its next start (of the main series)
-- moves to the chosen UTC time on the same UTC day, and every later start with it. Goes through
-- save_event (its checks, limits and the group log). Returns the event's id; the poll remembers it —
-- when the event was already at that time (nothing changes, nothing is logged) only a poll for no
-- event takes it on; one for another event keeps its own. (A new event is made in the app's event
-- editor instead.)
create function public.use_poll_time(p_poll bigint, p_idx int, p_event bigint default null)
returns bigint language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  p public.polls%rowtype;
  o public.poll_options%rowtype;
  ev public.chat_events%rowtype;
  v_event bigint;
  v_next timestamptz;
  v_first timestamptz;
begin
  -- a plain look first (a poll that does not exist and one in a group you are not in look the same)
  select * into p from public.polls x where x.id = p_poll;
  if not found or not public.is_member(p.conversation_id) then
    raise exception 'That poll is gone' using errcode = '22023';
  end if;
  perform public.chat_event_guard(p.conversation_id, me, false);
  -- then the poll's row, before save_event locks the group's
  select * into p from public.polls x where x.id = p_poll for no key update;
  if not found then
    raise exception 'That poll is gone' using errcode = '22023';
  end if;
  if p.mode <> 'time' then
    raise exception 'Only a time vote can set an event''s time' using errcode = '22023';
  end if;
  if not public.chat_poll_closed(p.closed_at, p.closes_at) then
    raise exception 'Close the poll first' using errcode = '22023';
  end if;
  select * into o from public.poll_options x where x.poll_id = p.id and x.idx = p_idx;
  if not found then
    raise exception 'Pick one of the poll''s answers' using errcode = '22023';
  end if;
  v_event := coalesce(p_event, p.event_id);
  if v_event is null then
    raise exception 'Pick the event to change' using errcode = '22023';
  end if;
  select * into ev from public.chat_events e where e.id = v_event and e.conversation_id = p.conversation_id;
  if not found then
    raise exception 'That event is gone' using errcode = '22023';
  end if;
  -- the next start of the main series (never an "again N later" one), as the event editor does
  v_next := public.chat_event_next(ev.first_at, ev.every_s, '{}', ev.duration_s, ev.until_at, now());
  if v_next is null then
    raise exception 'That event is over — make a new one instead' using errcode = '22023';
  end if;
  if (extract(hour from v_next at time zone 'UTC') * 60 + extract(minute from v_next at time zone 'UTC'))::int <> o.utc_min then
    v_first := (date_trunc('day', v_next at time zone 'UTC') + make_interval(mins => o.utc_min)) at time zone 'UTC';
    if public.chat_event_next(v_first, ev.every_s, ev.extra_s, ev.duration_s, ev.until_at, now()) is null then
      raise exception 'That would end the event — change its day in the event editor' using errcode = '22023';
    end if;
    perform public.save_event(p.conversation_id, ev.id, ev.kind, ev.title, v_first, ev.every_s, ev.extra_s,
                              ev.duration_s, ev.until_at, ev.note);
    update public.polls set event_id = ev.id where id = p.id and event_id is distinct from ev.id;
  else
    update public.polls set event_id = ev.id where id = p.id and event_id is null;
  end if;
  return ev.id;
end;
$$;

-- ---------------------------------------------------------------------------
-- The tick (step 2) also closes overdue polls and sends held-back vote signals
-- ---------------------------------------------------------------------------

-- As 20261214000000, with the polls part first: overdue polls are stamped closed at their deadline
-- and signalled once; a signal held back by the once-a-minute rule (a vote inside the minute, or
-- someone leaving) goes out once the minute is over. (Both renumber the poll's message, so every
-- phone re-reads the card.) The polls are locked first, in id order, as every path takes a poll's row
-- before its message; a poll busy right now is left for the next tick.
create or replace function public.push_tick()
returns int language plpgsql security definer set search_path = '' as $$
declare
  v_now timestamptz := now();
  v_ver smallint := public.chat_vapid_version();
  v_n int;
  v_polls bigint[];
begin
  -- (no per-run limit on the poll work: it is bounded by 10 open polls per group)
  select coalesce(array_agg(x.id), '{}') into v_polls
    from (select p.id from public.polls p
           where p.closed_at is null
             and (p.closes_at <= v_now
                  or (p.signal_due and (p.signal_at is null or p.signal_at <= v_now - interval '60 seconds')))
           order by p.id
             for no key update skip locked) x;
  with closing as (
    update public.polls p set closed_at = p.closes_at, signal_due = false, signal_at = v_now
     where p.id = any (v_polls) and p.closes_at <= v_now
    returning p.message_id
  ), flushing as (
    update public.polls p set signal_due = false, signal_at = v_now
     where p.id = any (v_polls) and p.signal_due and (p.closes_at is null or p.closes_at > v_now)
    returning p.message_id
  )
  update public.messages m set seq = m.seq
   where m.id in (select c.message_id from closing c union all select f.message_id from flushing f);

  with cand as (
    select r.user_id, e.id as event_id, n.s as occurrence_at, m.m::smallint as minutes,
           n.s - make_interval(mins => m.m) as due_at
      from public.event_reminders r
      join public.chat_events e on e.id = r.event_id
      join public.conversation_members cm on cm.conversation_id = e.conversation_id and cm.user_id = r.user_id
      join public.profiles p on p.id = r.user_id and not p.pending
     cross join lateral unnest(r.minutes) as m(m)
     cross join lateral (select public.chat_event_next(e.first_at, e.every_s, e.extra_s, 0, e.until_at,
                                                       v_now - interval '2 minutes' + make_interval(mins => m.m)) as s) n
     where n.s is not null
       and n.s - make_interval(mins => m.m) > v_now - interval '2 minutes'
       and n.s - make_interval(mins => m.m) <= v_now + interval '30 seconds'
  ), fresh as (                                   -- not decided yet for this person (on any phone)
    select c.* from cand c
     where not exists (select 1 from public.push_queue q
                        where q.user_id = c.user_id and q.event_id = c.event_id
                          and q.occurrence_at = c.occurrence_at and q.minutes = c.minutes)
  ), capped as (
    select f.*,
           row_number() over (partition by f.user_id order by f.due_at, f.event_id, f.minutes) as rn,
           (select count(distinct (q.event_id, q.occurrence_at, q.minutes)) from public.push_queue q
             where q.user_id = f.user_id and q.kind = 'reminder' and q.status <> 'dropped'
               and q.created_at > v_now - interval '1 hour') as used
      from fresh f
  ), todo as (
    select c.user_id, c.event_id, c.occurrence_at, c.minutes, c.due_at,
           case when c.used + c.rn <= 40 then 'queued' else 'dropped' end as status
      from capped c
    union all
    -- already queued for this person's other phones: a phone signed up since gets it too
    select q.user_id, q.event_id, q.occurrence_at, q.minutes, min(q.due_at), 'queued'
      from public.push_queue q
      join public.chat_events e on e.id = q.event_id
      join public.conversation_members cm on cm.conversation_id = e.conversation_id and cm.user_id = q.user_id
      join public.profiles p on p.id = q.user_id and not p.pending
      join public.event_reminders r on r.user_id = q.user_id and r.event_id = q.event_id and q.minutes = any (r.minutes)
     where q.kind = 'reminder' and q.status in ('queued', 'sending', 'sent') and q.occurrence_at > v_now
     group by q.user_id, q.event_id, q.occurrence_at, q.minutes
  ), ins as (
    insert into public.push_queue (user_id, device_id, kind, event_id, occurrence_at, minutes, due_at, status)
    select t.user_id, d.id, 'reminder', t.event_id, t.occurrence_at, t.minutes, t.due_at, t.status
      from todo t
      join public.push_devices d on d.user_id = t.user_id and d.key_version = v_ver
    on conflict on constraint push_queue_once do nothing
    returning status
  )
  select count(*) filter (where ins.status = 'queued')::int into v_n from ins;

  if exists (select 1 from public.push_queue q
              where q.status in ('queued', 'sending') and q.due_at <= v_now + interval '30 seconds'
                and (q.lease_until is null or q.lease_until < v_now)) then
    perform public.push_kick();
  end if;
  return v_n;
end;
$$;

-- ---------------------------------------------------------------------------
-- Leaving, removal and bans drop votes too (the rest of the trigger is unchanged)
-- ---------------------------------------------------------------------------

create or replace function public.chat_after_member_removed()
returns trigger language plpgsql security definer set search_path = '' as $$
declare heir uuid;
begin
  -- reminders are for members only: that person's picks and waiting pushes for this group go
  delete from public.event_reminders r using public.chat_events e
   where e.id = r.event_id and e.conversation_id = old.conversation_id and r.user_id = old.user_id;
  delete from public.push_queue q using public.chat_events e
   where e.id = q.event_id and e.conversation_id = old.conversation_id and q.user_id = old.user_id
     and q.status in ('queued', 'sending');
  -- so are polls: the group's open polls (and any closed one that person voted in) are locked first, in
  -- id order — as voting takes a poll's row before its counts — then that person's votes go (the kept
  -- counts follow)
  perform 1 from public.polls p
   where p.conversation_id = old.conversation_id
     and (p.closed_at is null
          or exists (select 1 from public.poll_votes v where v.poll_id = p.id and v.user_id = old.user_id))
   order by p.id
     for no key update;
  delete from public.poll_votes v using public.polls p
   where p.id = v.poll_id and p.conversation_id = old.conversation_id and v.user_id = old.user_id;
  -- "X of Y voted" changed on every open card: the once-a-minute signal, sent by the next tick (this
  -- trigger never takes a message or the chat's change-number lock — it holds the group's row below,
  -- which sending a message takes after that lock)
  update public.polls p set signal_due = true
   where p.conversation_id = old.conversation_id and not p.signal_due
     and not public.chat_poll_closed(p.closed_at, p.closes_at);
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

-- ---------------------------------------------------------------------------
-- Who may call what (the list of 20261214100000 restated, plus the five new member functions)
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
  public.my_push_devices(), public.set_event_reminder(bigint, int[]), public.push_test(),
  public.create_poll(uuid, text, text, jsonb, boolean, int, timestamptz, bigint),
  public.vote_poll(bigint, int[], boolean), public.poll_results(bigint),
  public.close_poll(bigint), public.use_poll_time(bigint, int, bigint)
  to authenticated;
grant execute on function public.keepalive() to anon, authenticated;
-- the Edge Function (server key) and the cron owner only
grant execute on function public.push_claim(text, int), public.push_settle(text, jsonb), public.push_kick(),
  public.push_bad_token(int), public.push_tick(), public.push_prune(),
  public.push_vapid_get(), public.push_vapid_init(smallint, text, text) to service_role;
