-- Frostline chat — Wave 4, step 5: gift-code cards with a per-person state (wos133).
--
--   * Who shares a code: any member of a group — alliances and ordinary groups (confirmed by the owner).
--     Gift codes are only for groups.
--     In a leaders-only chat only the owner/R5 and leaders/R4 write, so only they share there (and the
--     card is an announcement, like everything they write there).
--   * A code is one chat message (its text is "🎁 " and the code, plus " — " and the note when there is
--     one, so older apps, the chats list, replies and the top bar show it as text) carrying a card:
--     card_kind 'gift', card_id the code. messages_card_kind_check now allows ('poll', 'gift') (NOT VALID
--     again: no scan of the messages table, no long lock; every new row is still checked).
--   * The code must match ^[A-Za-z0-9]{4,24}$ and is kept exactly as typed (only white space around it is
--     dropped). Optional: an end date (a UTC day, today up to 60 days ahead) and a note of up to 140
--     characters, cleaned like poll text (chat_poll_text: invisible and direction-changing characters out).
--   * Each person's own state: nothing yet ("Not done yet"), got ("Redeemed"), failed ("Didn't work", with
--     an optional reason: expired / not_found / limit / had_it) or hidden. 'none' takes my mark back. A tap
--     sends NO live signal (no change number): other phones see new counts when they next read (at most
--     once a minute per card). 'ended' — from the poster, R5/R4 in an alliance, or the owner/leaders of an
--     ordinary group — renumbers the code's message once, so every phone re-reads that card.
--   * "Ended" is always the same rule (chat_gift_ended): marked ended, or its end date (UTC) has passed.
--   * Leaving, removal and bans drop that person's marks on the group's codes, and deleting the code's
--     message deletes the code and its marks — each through a trigger of its own (on conversation_members
--     and on messages): chat_after_member_removed and chat_soft_delete are NOT made again here. The daily
--     clean-up (push_prune, its earlier work unchanged) deletes codes older than 60 days; their messages
--     then show as plain text.
--   * Lock order on every path that touches both: the message row first, then the chat's change-number
--     lock, then the code row (a message delete locks the message, its change-number trigger takes the
--     chat's lock, then its gift trigger deletes the code; 'ended' takes the same three in the same
--     order). Sharing takes the chat's change-number lock before the group's row, as sending a message
--     does (the group's row first could deadlock with a message being sent). One order, so none of them
--     can deadlock.
--   * Limits: 10 codes shared a day per person; the same code in the same group within 14 days is refused
--     ("This code was already shared here"; compared without regard to capitals — lower(code) — under the
--     group's lock, while the code itself is kept, shown and copied exactly as typed; only deleting its
--     message frees it, "ended" does not); 120 taps an hour per person (an unchanged tap costs nothing).
--   * gift_code_status(ids) reads up to 100 codes at once (duplicates ignored; more than 200 ids, or a
--     nested array, is refused before anything else is done); codes of groups I am not in (and codes that
--     are gone) are simply not returned. mark_gift_code answers "That gift code is gone" for both, so it
--     never tells whether a code exists in someone else's group.
--   * my_conversations gains a trailing gift_pending (capped at 9): codes posted in that group after I
--     joined, under 14 days old, not ended, not marked by me, not posted by me, not from someone I blocked.
--     Dropped and made again (grant restated). my_gift_codes() lists the last 14 days of codes in all my
--     groups for the ☰ "Gift codes" sheet (codes still to redeem first, so the cap of 100 never cuts one
--     off), with the same per-code numbers and whether each counts in gift_pending.
--   * Member functions: 74 → 78 (share_gift_code, mark_gift_code, gift_code_status, my_gift_codes).
--     The push token is not rotated and push_tick is not changed.
--
-- Apply as ONE request (one transaction). No BEGIN/COMMIT. The grant list is restated at the end.


-- ---------------------------------------------------------------------------
-- Messages: a card may now be a gift code too
-- ---------------------------------------------------------------------------

alter table public.messages drop constraint messages_card_kind_check;
-- (NOT VALID: no scan of the messages table and no long lock; every new row is still checked)
alter table public.messages add constraint messages_card_kind_check check (card_kind in ('poll', 'gift')) not valid;

-- ---------------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------------

create table public.gift_codes (
  id bigint generated always as identity primary key,
  conversation_id uuid not null references public.conversations (id) on delete cascade,
  message_id bigint references public.messages (id) on delete set null,
  code text not null check (code ~ '^[A-Za-z0-9]{4,24}$'),
  ends_on date,                                  -- the last UTC day it works (null = not said)
  ended_at timestamptz,                          -- marked ended by the poster or R5/R4 (owner/leaders)
  note text check (note is null or char_length(note) between 1 and 140),
  posted_by uuid references public.profiles (id) on delete set null,
  posted_at timestamptz not null default now()
);
create index gift_codes_conversation_idx on public.gift_codes (conversation_id, posted_at desc);
create index gift_codes_message_idx on public.gift_codes (message_id) where message_id is not null;
create index gift_codes_posted_by_idx on public.gift_codes (posted_by) where posted_by is not null;

-- One row per person who marked a code. No row = "Not done yet".
create table public.gift_marks (
  code_id bigint not null references public.gift_codes (id) on delete cascade,
  user_id uuid not null references public.profiles (id) on delete cascade,
  status text not null check (status in ('got', 'failed', 'hidden')),
  reason text,
  marked_at timestamptz not null default now(),
  primary key (code_id, user_id),
  constraint gift_marks_reason_check
    check (reason is null or (status = 'failed' and reason in ('expired', 'not_found', 'limit', 'had_it')))
);
create index gift_marks_user_idx on public.gift_marks (user_id);

alter table public.gift_codes enable row level security;
alter table public.gift_marks enable row level security;
revoke all on table public.gift_codes, public.gift_marks from anon, authenticated;
revoke all on all sequences in schema public from anon, authenticated;

-- ---------------------------------------------------------------------------
-- Small internal helpers (not granted)
-- ---------------------------------------------------------------------------

-- "Ended" — the one rule everywhere: marked ended, or past its end date (the end date is a UTC day and
-- the code still works on that day).
create function public.chat_gift_ended(p_ended_at timestamptz, p_ends_on date)
returns boolean language sql stable set search_path = '' as $$
  select p_ended_at is not null or coalesce(p_ends_on < (now() at time zone 'UTC')::date, false);
$$;

-- The codes p_ids as person p_me sees them: the numbers each card's advice is made from (got; failed by
-- reason — "Already had it" is not a failure of the code; failed_since_got: failures marked after the last
-- "Redeemed"), my own mark, whether I may mark it ended, and the change number of its message.
-- (The callers decide which ids p_me may see.)
create function public.chat_gift_rows(p_me uuid, p_ids bigint[])
returns table (code_id bigint, conversation_id uuid, message_id bigint, code text, ends_on date, ended boolean,
               posted_at timestamptz, note text, posted_by uuid, got int, failed_expired int, failed_not_found int,
               failed_limit int, failed_other int, failed_had_it int, failed_since_got int, mine text, mine_reason text,
               can_end boolean, seq bigint)
language sql stable security definer set search_path = '' as $$
  select g.id, g.conversation_id, g.message_id, g.code, g.ends_on, public.chat_gift_ended(g.ended_at, g.ends_on),
         g.posted_at, g.note, g.posted_by,
         s.got, s.f_expired, s.f_not_found, s.f_limit, s.f_other, s.f_had_it,
         (select count(*)::int from public.gift_marks k
           where k.code_id = g.id and k.status = 'failed' and k.reason is distinct from 'had_it'
             and (s.last_got is null or k.marked_at > s.last_got)),
         mk.status, mk.reason,
         coalesce(g.posted_by = p_me, false) or public.group_rank(g.conversation_id, p_me) >= 4,
         m.seq
    from public.gift_codes g
    cross join lateral (
      select count(*) filter (where k.status = 'got')::int as got,
             count(*) filter (where k.status = 'failed' and k.reason = 'expired')::int as f_expired,
             count(*) filter (where k.status = 'failed' and k.reason = 'not_found')::int as f_not_found,
             count(*) filter (where k.status = 'failed' and k.reason = 'limit')::int as f_limit,
             count(*) filter (where k.status = 'failed' and k.reason is null)::int as f_other,
             count(*) filter (where k.status = 'failed' and k.reason = 'had_it')::int as f_had_it,
             max(k.marked_at) filter (where k.status = 'got') as last_got
        from public.gift_marks k where k.code_id = g.id) s
    left join public.gift_marks mk on mk.code_id = g.id and mk.user_id = p_me
    left join public.messages m on m.id = g.message_id
   where g.id = any (p_ids);
$$;

-- Deleting a code's message (delete_message, a leader's delete, an admin's delete — all through
-- chat_soft_delete, which is not touched here) deletes the code; its marks go with it. It looks the code
-- up by message id (not by card_kind, which the same update may clear).
create function public.chat_gift_message_gone()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  delete from public.gift_codes g where g.message_id = new.id;
  return null;
end;
$$;
create trigger chat_gift_message_gone after update of deleted_at on public.messages
  for each row when (new.deleted_at is not null and old.deleted_at is null)
  execute function public.chat_gift_message_gone();

-- ---------------------------------------------------------------------------
-- Members: share, mark, read
-- ---------------------------------------------------------------------------

-- Shares a gift code in a group: the card message is sent at once. p_ends_on: the last UTC day it works
-- (optional; today up to 60 days ahead). p_note: optional, up to 140 characters. Returns the message id.
create function public.share_gift_code(p_conversation uuid, p_code text, p_ends_on date default null,
                                       p_note text default null)
returns bigint language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  cv public.conversations%rowtype;
  v_code text := btrim(coalesce(p_code, ''), E' \t\r\n');
  v_note text := public.chat_poll_text(p_note);
  v_today date := (now() at time zone 'UTC')::date;
  v_gift bigint;
  v_msg bigint;
begin
  -- who may: a plain look first (nothing is locked for someone outside the group)
  select * into cv from public.conversations c where c.id = p_conversation;
  if not found or not public.is_member(p_conversation) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  if not cv.is_group then
    raise exception 'Gift codes are only for groups' using errcode = '22023';
  end if;
  if cv.leaders_only and public.group_rank(p_conversation, me) < 4 then
    raise exception '%', case when cv.is_alliance then 'Only R5/R4 can write here'
                              else 'Only the owner and leaders can write here' end using errcode = '42501';
  end if;
  if v_code = '' then
    raise exception 'Type the gift code' using errcode = '22023';
  end if;
  if v_code !~ '^[A-Za-z0-9]{4,24}$' then
    raise exception 'A gift code is 4 to 24 letters and numbers (no spaces)' using errcode = '22023';
  end if;
  if p_ends_on is not null and (p_ends_on < v_today or p_ends_on > v_today + 60) then
    raise exception 'Pick an end date from today to 60 days ahead' using errcode = '22023';
  end if;
  if char_length(coalesce(v_note, '')) > 140 then
    raise exception 'Notes can be up to 140 characters' using errcode = '22001';
  end if;

  -- then the locks, in the order sending a message takes them: the chat's change-number lock, then the
  -- group's row (the other order could deadlock with a message being sent at the same moment). Two
  -- people sharing the same code at the same moment go one at a time. Looked at again once they are
  -- held (someone removed meanwhile, or a chat made leaders-only meanwhile, is refused).
  perform pg_advisory_xact_lock(hashtext('chat:seq:' || p_conversation::text));
  select * into cv from public.conversations c where c.id = p_conversation for no key update;
  if not found or not public.is_member(p_conversation) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  if cv.leaders_only and public.group_rank(p_conversation, me) < 4 then
    raise exception '%', case when cv.is_alliance then 'Only R5/R4 can write here'
                              else 'Only the owner and leaders can write here' end using errcode = '42501';
  end if;
  -- the same code without regard to capitals (ABCD1234 and abcd1234 count as one code), under the
  -- locks taken above; the code itself is still kept exactly as typed
  if exists (select 1 from public.gift_codes g
              where g.conversation_id = p_conversation and lower(g.code) = lower(v_code)
                and g.posted_at > now() - interval '14 days') then
    raise exception 'This code was already shared here' using errcode = '23505';
  end if;
  begin
    perform public.rate_limit(me, 'gift', 10, interval '1 day');
  exception when sqlstate '54000' then
    raise exception 'Up to 10 gift codes a day — try again tomorrow' using errcode = '54000';
  end;

  insert into public.gift_codes (conversation_id, code, ends_on, note, posted_by)
  values (p_conversation, v_code, p_ends_on, v_note, me)
  returning id into v_gift;
  insert into public.messages (conversation_id, sender_id, body, announced_at, announced_by, card_kind, card_id)
  values (p_conversation, me, '🎁 ' || v_code || coalesce(' — ' || v_note, ''),
          case when cv.leaders_only then now() end, case when cv.leaders_only then me end, 'gift', v_gift)
  returning id into v_msg;
  update public.gift_codes set message_id = v_msg where id = v_gift;
  update public.conversations set last_message_at = now() where id = p_conversation;
  return v_msg;
end;
$$;

-- My own state of a code: 'got' (Redeemed), 'failed' (Didn't work; p_reason optional: expired,
-- not_found, limit, had_it), 'hidden', or 'none' (back to "Not done yet"). Any member of the group, any
-- time (also after it ended). No live signal. 'ended': the poster, or R5/R4 (the owner/leaders of an
-- ordinary group), marks the code ended for everyone — its message is renumbered once.
create function public.mark_gift_code(p_code bigint, p_status text, p_reason text default null)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  g public.gift_codes%rowtype;
  v_old public.gift_marks%rowtype;
begin
  select * into g from public.gift_codes x where x.id = p_code;
  -- a code that does not exist and a code of a group I am not in get the same answer: nobody learns
  -- which ids exist in other groups (gift_code_status leaves both out the same way)
  if not found or not public.is_member(g.conversation_id) then
    raise exception 'That gift code is gone' using errcode = '22023';
  end if;
  if p_status is null or p_status not in ('got', 'failed', 'hidden', 'none', 'ended') then
    raise exception 'Pick what happened with the code' using errcode = '22023';
  end if;
  if p_reason is not null and p_status <> 'failed' then
    raise exception 'A reason only goes with “Didn''t work”' using errcode = '22023';
  end if;
  if p_reason is not null and p_reason not in ('expired', 'not_found', 'limit', 'had_it') then
    raise exception 'Pick one of the reasons' using errcode = '22023';
  end if;

  if p_status = 'ended' then
    if not (coalesce(g.posted_by = me, false) or public.group_rank(g.conversation_id, me) >= 4) then
      raise exception '%', case when (select c.is_alliance from public.conversations c where c.id = g.conversation_id)
                                then 'Only the poster or R5/R4 can mark a code as ended'
                                else 'Only the poster, the owner or leaders can mark a code as ended' end using errcode = '42501';
    end if;
    -- the message row first, then the chat's change-number lock, then the code — the order a message
    -- delete takes them (it locks the message, its change-number trigger takes the chat's lock, then its
    -- gift trigger deletes the code); a second 'ended' waits here and then finds it ended
    perform 1 from public.messages m where m.id = g.message_id for no key update;
    perform pg_advisory_xact_lock(hashtext('chat:seq:' || g.conversation_id::text));
    update public.gift_codes x set ended_at = now() where x.id = g.id and x.ended_at is null;
    if found then
      -- once: every phone in the chat re-reads this card
      update public.messages set seq = seq where id = g.message_id;
    end if;
    return;
  end if;

  select * into v_old from public.gift_marks k where k.code_id = g.id and k.user_id = me;
  if (found and v_old.status = p_status and v_old.reason is not distinct from p_reason)
     or (not found and p_status = 'none') then
    return;                                          -- nothing changed: no cost
  end if;
  begin
    perform public.rate_limit(me, 'gift_mark', 120, interval '1 hour');
  exception when sqlstate '54000' then
    raise exception 'Up to 120 taps on gift codes an hour — try again later' using errcode = '54000';
  end;
  if p_status = 'none' then
    delete from public.gift_marks k where k.code_id = g.id and k.user_id = me;
  else
    begin
      insert into public.gift_marks (code_id, user_id, status, reason) values (g.id, me, p_status, p_reason)
      on conflict on constraint gift_marks_pkey do update
        set status = excluded.status, reason = excluded.reason, marked_at = now();
    exception when foreign_key_violation then
      -- the code was deleted (its message deleted, or cleaned up) between the read above and now
      raise exception 'That gift code is gone' using errcode = '22023';
    end;
  end if;
  -- (no live signal: nobody else's screen changes at once)
end;
$$;

-- The cards' numbers for up to 100 codes (duplicates and nulls ignored; over 200 ids in all, or a nested
-- array, is refused at once). Only codes of groups I am in
-- come back; a code that is gone (its message deleted, or cleaned up) is simply not in the answer.
-- The plan's columns first (code_id … mine_reason), then the note, the other failure counts, the
-- advice input failed_since_got, can_end (I may mark it ended) and seq (its message's change number when
-- this was read — the app reads again for a newer one).
create function public.gift_code_status(p_ids bigint[])
returns table (code_id bigint, code text, ends_on date, ended boolean, posted_at timestamptz, got int,
               failed_expired int, failed_not_found int, failed_limit int, mine text, mine_reason text,
               note text, failed_other int, failed_had_it int, failed_since_got int, can_end boolean, seq bigint)
language plpgsql stable security definer set search_path = '' as $$
declare
  me uuid;
  v_ids bigint[];
begin
  -- the size first, before any work: a huge array would cost seconds to de-duplicate (the app sends at
  -- most 100 different ids; 200 leaves room for repeats; a nested array is never right)
  if cardinality(coalesce(p_ids, '{}')) > 200 or array_ndims(p_ids) > 1 then
    raise exception 'Up to 100 codes at a time' using errcode = '22023';
  end if;
  me := public.require_member_id();
  select coalesce(array_agg(distinct x), '{}') into v_ids from unnest(coalesce(p_ids, '{}'::bigint[])) x where x is not null;
  if cardinality(v_ids) > 100 then
    raise exception 'Up to 100 codes at a time' using errcode = '22023';
  end if;
  -- members only, code by code
  select coalesce(array_agg(g.id), '{}') into v_ids
    from public.gift_codes g
   where g.id = any (v_ids)
     and exists (select 1 from public.conversation_members cm where cm.conversation_id = g.conversation_id and cm.user_id = me);
  return query
    select r.code_id, r.code, r.ends_on, r.ended, r.posted_at, r.got, r.failed_expired, r.failed_not_found,
           r.failed_limit, r.mine, r.mine_reason, r.note, r.failed_other, r.failed_had_it, r.failed_since_got,
           r.can_end, r.seq
      from public.chat_gift_rows(me, v_ids) r
     order by r.code_id;
end;
$$;

-- The ☰ "Gift codes" sheet: the codes of the last 14 days in all my groups (at most 100, codes still to
-- redeem first so the cap never cuts one off, then newest first; not from people I blocked), with the
-- group, who shared it, the same numbers as gift_code_status, and pending: it counts in
-- my_conversations.gift_pending (posted after I joined, not ended, not marked by me, not posted by me).
create function public.my_gift_codes()
returns table (code_id bigint, conversation_id uuid, group_name text, is_alliance boolean, alliance_tag text,
               message_id bigint, code text, ends_on date, ended boolean, posted_at timestamptz, note text,
               posted_by_name text, got int, failed_expired int, failed_not_found int, failed_limit int,
               failed_other int, failed_had_it int, failed_since_got int, mine text, mine_reason text,
               can_end boolean, pending boolean)
language plpgsql stable security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
begin
  return query
    select r.code_id, r.conversation_id, c.name, c.is_alliance, c.alliance_tag, r.message_id, r.code, r.ends_on,
           r.ended, r.posted_at, r.note, coalesce(p.display_name, p.username),
           r.got, r.failed_expired, r.failed_not_found, r.failed_limit, r.failed_other, r.failed_had_it,
           r.failed_since_got, r.mine, r.mine_reason, r.can_end, pd.pending
      from public.chat_gift_rows(me, array(
             select g.id from public.gift_codes g
               join public.conversation_members x on x.conversation_id = g.conversation_id and x.user_id = me
              where g.posted_at > now() - interval '14 days'
                and not exists (select 1 from public.blocks b where b.blocker = me and b.blocked = g.posted_by)
              -- codes still to redeem (pending, below) first: the cap of 100 never cuts one off
              order by (g.posted_at > x.joined_at and g.posted_by is distinct from me
                        and not public.chat_gift_ended(g.ended_at, g.ends_on)
                        and not exists (select 1 from public.gift_marks k where k.code_id = g.id and k.user_id = me)) desc,
                       g.posted_at desc, g.id desc
              limit 100)) r
      join public.conversations c on c.id = r.conversation_id
      join public.conversation_members cm on cm.conversation_id = r.conversation_id and cm.user_id = me
      left join public.profiles p on p.id = r.posted_by
      cross join lateral (
        select r.posted_at > cm.joined_at and not r.ended and r.mine is null
               and r.posted_by is distinct from me as pending) pd
     order by pd.pending desc, r.posted_at desc, r.code_id desc;
end;
$$;

-- ---------------------------------------------------------------------------
-- The chats list: codes waiting for me (a trailing gift_pending, capped at 9)
-- ---------------------------------------------------------------------------

drop function public.my_conversations();
create function public.my_conversations()
returns table (
  id uuid, is_group boolean, name text, other_user uuid, other_username text, other_display_name text,
  member_count int, last_message_at timestamptz, last_preview text, last_sender uuid, unread int, my_role text,
  created_at timestamptz, for_me int, my_last_read_at timestamptz, pin_count int,
  is_alliance boolean, alliance_tag text, alliance_state int, people_changed_at timestamptz, pending_requests int,
  leaders_only boolean, new_announcements int, last_announced_at timestamptz, gift_pending int)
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
           where x.conversation_id = c.id and x.announced_at is not null and x.deleted_at is null),
         -- gift codes waiting for me: posted here after I joined, under 14 days old, not ended, not
         -- marked by me (Redeemed, Didn't work or hidden), not posted by me, not from someone I blocked —
         -- at most 9 counted
         (select count(*)::int from (
            select 1 from public.gift_codes g
             where g.conversation_id = c.id and g.posted_at > me.joined_at
               and g.posted_by is distinct from auth.uid()
               and g.posted_at > now() - interval '14 days'
               and not public.chat_gift_ended(g.ended_at, g.ends_on)
               and not exists (select 1 from public.gift_marks k where k.code_id = g.id and k.user_id = auth.uid())
               and not exists (select 1 from public.blocks b where b.blocker = auth.uid() and b.blocked = g.posted_by)
             limit 9) gp)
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
-- Leaving, removal and bans drop that person's gift-code marks (a trigger of its own:
-- chat_after_member_removed is not touched)
-- ---------------------------------------------------------------------------

create function public.chat_gift_member_removed()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  delete from public.gift_marks k using public.gift_codes g
   where g.id = k.code_id and g.conversation_id = old.conversation_id and k.user_id = old.user_id;
  return null;
end;
$$;
create trigger chat_gift_member_removed after delete on public.conversation_members
  for each row execute function public.chat_gift_member_removed();

-- ---------------------------------------------------------------------------
-- The daily clean-up also deletes gift codes older than 60 days (their marks go with them; the
-- messages stay and show as plain text). Everything else exactly as 20261214000000.
-- ---------------------------------------------------------------------------

-- Daily (pg_cron, 03:17 UTC): week-old queue rows; phones that failed 10 times in a row and have
-- not worked for 30 days; picks on events that are over (they can no longer be cleared on screen,
-- and they count towards the 100); rate-limit rows older than 2 days (the longest limit window in use is
-- 1 day — re-check this if a longer one is ever added); cron's own run history older than 3 days;
-- gift codes older than 60 days.
create or replace function public.push_prune()
returns void language plpgsql security definer set search_path = '' as $$
begin
  delete from public.push_queue q where q.created_at < now() - interval '7 days';
  delete from public.push_devices d
   where d.fail_count >= 10 and coalesce(d.last_ok_at, d.created_at) < now() - interval '30 days';
  delete from public.event_reminders r using public.chat_events e
   where e.id = r.event_id
     and public.chat_event_next(e.first_at, e.every_s, e.extra_s, e.duration_s, e.until_at, now()) is null;
  delete from public.action_log a where a.created_at < now() - interval '2 days';
  if to_regclass('cron.job_run_details') is not null then
    execute 'delete from cron.job_run_details where end_time < now() - interval ''3 days''';
  end if;
  delete from public.gift_codes g where g.posted_at < now() - interval '60 days';
end;
$$;

-- ---------------------------------------------------------------------------
-- Who may call what (the list of 20261215000000 restated, plus the four new member functions)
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
  public.close_poll(bigint), public.use_poll_time(bigint, int, bigint),
  public.share_gift_code(uuid, text, date, text), public.mark_gift_code(bigint, text, text),
  public.gift_code_status(bigint[]), public.my_gift_codes()
  to authenticated;
grant execute on function public.keepalive() to anon, authenticated;
-- the Edge Function (server key) and the cron owner only
grant execute on function public.push_claim(text, int), public.push_settle(text, jsonb), public.push_kick(),
  public.push_bad_token(int), public.push_tick(), public.push_prune(),
  public.push_vapid_get(), public.push_vapid_init(smallint, text, text) to service_role;
