-- Frostline chat — Wave 4, step 6: the leaders' "When members read the alliance chat" chart (wos134).
--
--   * What it shows: when members READ THE ALLIANCE CHAT (open it or have it on screen: the app calls
--     mark_read then) — not when they play the game, and not the gallery, one-to-one chats or other groups.
--     Only for alliances with at least 10 members who joined at least a week ago, and only R5/R4 of that
--     alliance can read it. (The owner confirms this before go-live; it is the plan's recommended answer.)
--   * What is kept: one row per (alliance, member, UTC day) with a 24-bit mask: bit h = "had the chat open
--     at least once in UTC hour h". No times, no counts, no messages. mark_read decides with plain reads
--     first and writes only when this hour's bit is new, so a member costs at most one small write per hour
--     per alliance (and none in ordinary groups, one-to-one chats or alliances under 10 settled members).
--   * Lock order: only when a write is due, mark_read takes the group's row (FOR KEY SHARE) BEFORE its own
--     member row — the order of every function that locks the group's row and then member rows (joins, the
--     heir rule in chat_after_member_removed, …). The old order (member row, then the group's row through
--     the foreign key) could deadlock with them and roll back the whole mark_read. The activity part also
--     runs inside its own exception block: if its lock or its write fails (deadlock, lock time-out, anything),
--     the chat is still marked read. Opens that need no write take no extra lock.
--   * The chart (alliance_activity): all 168 cells (weekday × UTC hour) over a FIXED window — the 28
--     COMPLETE UTC days before today (today is kept but not shown until tomorrow), so the chart only changes
--     once a day, at 00:00 UTC: a leader looking every few minutes never sees a cell move when one more member
--     opens the chat. There is no window parameter, so two answers can not be compared to single out one
--     person. dow follows the app's UTC days and the polls: 0 = Sunday … 6 = Saturday.
--     people = distinct CURRENT members who had been in the alliance for at least 7 days at the start of today
--     (UTC) and read the chat in that weekday/hour on any day of the window — so new or borrowed accounts can
--     not pad or probe the chart, and that set too only changes at 00:00 UTC. A cell under 5 people is hidden
--     (hidden = true, people null); every other count is rounded to the nearest 5. Days and hours are worked
--     out in UTC on the database (the session's time zone changes nothing).
--   * Refusals, in this order: not in the chat (42501), not an alliance (22023), not R5/R4 (42501), fewer
--     than 10 members who joined at least a week ago (22023). Then a limit: 30 looks an hour per person (54000).
--   * Leaving, removal and bans delete that person's rows for that alliance (a trigger of its own on
--     conversation_members: chat_after_member_removed is NOT made again here). The daily clean-up
--     (push_prune, its earlier work unchanged) deletes rows the window no longer needs (before today - 28).
--   * No live signal, no change number: nothing on anyone's screen moves when a bit is set.
--   * Member functions: 78 → 79 (alliance_activity). The push token is not rotated and push_tick is not
--     changed. chat_soft_delete is not touched.
--
-- Apply as ONE request (one transaction). No BEGIN/COMMIT. The grant list is restated at the end.


-- ---------------------------------------------------------------------------
-- Table
-- ---------------------------------------------------------------------------

-- One row per alliance, member and UTC day. mask: bit h (0..23) set = had the alliance chat open in UTC hour h.
create table public.activity_hours (
  conversation_id uuid not null references public.conversations (id) on delete cascade,
  user_id uuid not null references public.profiles (id) on delete cascade,
  day date not null,                             -- the UTC day
  mask int not null default 0 check (mask between 0 and 16777215),
  primary key (conversation_id, user_id, day)
);
create index activity_hours_day_idx on public.activity_hours (day);          -- the daily clean-up
create index activity_hours_user_idx on public.activity_hours (user_id);     -- an account deleted (cascade)

alter table public.activity_hours enable row level security;
revoke all on table public.activity_hours from anon, authenticated;
revoke all on all sequences in schema public from anon, authenticated;

-- ---------------------------------------------------------------------------
-- mark_read: its work unchanged; around it (alliances of 10+ settled members only) this hour's bit —
-- decided with plain reads first, written only when new, never able to break the read mark
-- ---------------------------------------------------------------------------

create or replace function public.mark_read(p_conversation uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare me uuid := public.require_member_id();
  v_day date := (now() at time zone 'UTC')::date;
  v_bit int := 1 << extract(hour from now() at time zone 'UTC')::int;
  -- "settled": in the alliance for at least 7 days at the start of today (UTC), as alliance_activity counts
  v_settled timestamptz := (v_day - 7)::timestamp at time zone 'UTC';
  v_write boolean := false;
begin
  -- Activity (Wave 4 step 6), decided with plain reads that lock nothing: I am in this alliance, this UTC
  -- hour's bit is not set yet, and the alliance has 10+ settled members (counted only then, capped at 10).
  -- Most opens stop here and take no extra lock.
  if exists (select 1 from public.conversations c
               join public.conversation_members m on m.conversation_id = c.id and m.user_id = me
              where c.id = p_conversation and c.is_alliance)
     and not exists (select 1 from public.activity_hours a
                      where a.conversation_id = p_conversation and a.user_id = me and a.day = v_day
                        and a.mask & v_bit <> 0)
     and (select count(*) from (select 1 from public.conversation_members m
                                 where m.conversation_id = p_conversation and m.joined_at <= v_settled
                                 limit 10) x) >= 10 then
    -- a write is due: the group's row first (key share — what the row's foreign key needs), THEN the member
    -- row below — the order of the functions that lock the group's row and then member rows. If it can not
    -- be had, the hour is simply not kept.
    begin
      perform 1 from public.conversations c where c.id = p_conversation for key share;
      v_write := true;
    exception when deadlock_detected or lock_not_available or others then
      v_write := false;
    end;
  end if;
  update public.conversation_members set last_read_at = now()
   where conversation_id = p_conversation and user_id = me;
  if found and v_write then
    begin
      insert into public.activity_hours as a (conversation_id, user_id, day, mask)
      values (p_conversation, me, v_day, v_bit)
      on conflict (conversation_id, user_id, day) do update set mask = a.mask | excluded.mask;
    exception when deadlock_detected or lock_not_available or others then
      null;                                       -- an optional statistic never breaks marking the chat read
    end;
  end if;
end;
$$;

-- ---------------------------------------------------------------------------
-- The chart (R5/R4 of an alliance of 10+)
-- ---------------------------------------------------------------------------

-- All 168 cells (dow 0 = Sunday … 6, hour 0..23, both UTC) over the 28 complete UTC days before today.
-- people: distinct current members, in the alliance for at least 7 days at the start of today (UTC), who read
-- the chat in that weekday/hour, rounded to the nearest 5; under 5 → hidden (people null).
create function public.alliance_activity(p_conversation uuid)
returns table (dow smallint, hour smallint, people int, hidden boolean)
language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  cv public.conversations%rowtype;
  v_today date := (now() at time zone 'UTC')::date;
  -- settled members: joined at least 7 days before the start of today (UTC). A day boundary, like the window,
  -- so the people counted change only at 00:00 UTC too (a member passing 7 days does not move cells mid-day)
  v_settled timestamptz := (v_today - 7)::timestamp at time zone 'UTC';
begin
  select * into cv from public.conversations c where c.id = p_conversation;
  if not found or not public.is_member(p_conversation) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  if not cv.is_alliance then
    raise exception 'This chart is only for alliances' using errcode = '22023';
  end if;
  if public.group_rank(p_conversation, me) < 4 then
    raise exception 'Only R5/R4 can see when members read the chat' using errcode = '42501';
  end if;
  if (select count(*) from (select 1 from public.conversation_members m
                             where m.conversation_id = p_conversation and m.joined_at <= v_settled limit 10) x) < 10 then
    raise exception 'The chart is for alliances of 10 or more members who joined at least a week ago' using errcode = '22023';
  end if;
  begin
    perform public.rate_limit(me, 'activity', 30, interval '1 hour');
  exception when sqlstate '54000' then
    raise exception 'Up to 30 looks an hour — try again later' using errcode = '54000';
  end;

  return query
    with hits as (
      select extract(dow from a.day)::int as d, b.h, count(distinct a.user_id)::int as n
        from public.activity_hours a
        join public.conversation_members m on m.conversation_id = a.conversation_id and m.user_id = a.user_id
                                          and m.joined_at <= v_settled
        cross join generate_series(0, 23) b(h)
       where a.conversation_id = p_conversation
         and a.day >= v_today - 28 and a.day < v_today          -- 28 complete UTC days; today waits for tomorrow
         and a.mask & (1 << b.h) <> 0
       group by 1, 2
    )
    select g.d::smallint, t.h::smallint,
           case when coalesce(x.n, 0) < 5 then null else (round(x.n / 5.0) * 5)::int end,
           coalesce(x.n, 0) < 5
      from generate_series(0, 6) g(d)
      cross join generate_series(0, 23) t(h)
      left join hits x on x.d = g.d and x.h = t.h
     order by g.d, t.h;
end;
$$;

-- ---------------------------------------------------------------------------
-- Leaving, removal and bans delete that person's rows for the alliance (a trigger of its own:
-- chat_after_member_removed is not touched)
-- ---------------------------------------------------------------------------

create function public.chat_activity_member_removed()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  delete from public.activity_hours a where a.conversation_id = old.conversation_id and a.user_id = old.user_id;
  return null;
end;
$$;
create trigger chat_activity_member_removed after delete on public.conversation_members
  for each row execute function public.chat_activity_member_removed();

-- ---------------------------------------------------------------------------
-- The daily clean-up also deletes activity rows the chart no longer needs (the window is the 28 complete
-- UTC days before today, so today - 28 is kept: it is still in today's window). Everything else exactly as
-- 20261216000000.
-- ---------------------------------------------------------------------------

-- Daily (pg_cron, 03:17 UTC): week-old queue rows; phones that failed 10 times in a row and have
-- not worked for 30 days; picks on events that are over (they can no longer be cleared on screen,
-- and they count towards the 100); rate-limit rows older than 2 days (the longest limit window in use is
-- 1 day — re-check this if a longer one is ever added); cron's own run history older than 3 days;
-- gift codes older than 60 days; activity rows from before today - 28 (the chart's window).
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
  delete from public.activity_hours a where a.day < (now() at time zone 'UTC')::date - 28;
end;
$$;

-- ---------------------------------------------------------------------------
-- Who may call what (the list of 20261216000000 restated, plus the one new member function)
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
  public.gift_code_status(bigint[]), public.my_gift_codes(),
  public.alliance_activity(uuid)
  to authenticated;
grant execute on function public.keepalive() to anon, authenticated;
-- the Edge Function (server key) and the cron owner only
grant execute on function public.push_claim(text, int), public.push_settle(text, jsonb), public.push_kick(),
  public.push_bad_token(int), public.push_tick(), public.push_prune(),
  public.push_vapid_get(), public.push_vapid_init(smallint, text, text) to service_role;
