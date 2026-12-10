-- Frostline chat — Wave 4, step 1: alliance events as repeating cycles (wos130).
--
--   * Events: R5/R4 in alliances, and the owner and leaders of ordinary groups, add, change
--     and remove the group's events (Bear Trap, Crazy Joe, Foundry, Canyon Clash …). Each
--     event is stored as ONE known start plus a repeat rule, never as a list of dates, so
--     it keeps going by itself. Everything is in UTC; the app shows the reader's own time.
--   * Repeat rule: "every N seconds" (1 hour to 56 days, in 5-minute steps), plus up to six
--     extra starts inside each cycle (Crazy Joe's second start), an optional end, how long
--     it lasts, and a short note. Sums are in whole seconds, never "days", so a clock change
--     cannot move anything.
--   * Everyone in the group can read its events. Only the owner and leaders change them.
--   * Limits: 20 events per group; 30 changes an hour per person; 60 changes a day per
--     group (counted from the group log, because the rate-limit table belongs to people).
--   * Changes are written to the group log ("Added", "Changed", "Removed"). No live signal.
--   * chat_event_next (the maths for the next start) is internal and not granted; the
--     phone-reminder step uses it too.
--
-- Apply as ONE request (one transaction): the log check is replaced and the grant list is
-- restated at the end.


-- ---------------------------------------------------------------------------
-- Table
-- ---------------------------------------------------------------------------

create table public.chat_events (
  id bigint generated always as identity primary key,
  conversation_id uuid not null references public.conversations (id) on delete cascade,
  kind text not null default 'other'
    check (kind in ('bear1', 'bear2', 'joe', 'foundry', 'canyon', 'mercenary', 'other')),
  title text not null check (char_length(title) between 1 and 40),
  first_at timestamptz not null,                 -- one known start, 5-minute aligned
  every_s int,                                   -- null = only once
  extra_s int[] not null default '{}',           -- more starts inside each cycle
  duration_s int not null default 1800,
  until_at timestamptz,
  note text check (note is null or char_length(note) <= 200),
  created_by uuid references public.profiles (id) on delete set null,
  updated_by uuid references public.profiles (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint chat_events_every_check
    check (every_s is null or (every_s between 3600 and 4838400 and every_s % 300 = 0)),
  constraint chat_events_extra_check
    check (cardinality(extra_s) <= 6 and (every_s is not null or cardinality(extra_s) = 0)),
  constraint chat_events_duration_check
    check (duration_s between 300 and 43200 and duration_s % 60 = 0),
  constraint chat_events_until_check
    check (until_at is null or until_at > first_at)
);

create index chat_events_conversation_idx on public.chat_events (conversation_id);
create index chat_events_created_by_idx on public.chat_events (created_by) where created_by is not null;
create index chat_events_updated_by_idx on public.chat_events (updated_by) where updated_by is not null;

alter table public.chat_events enable row level security;
revoke all on table public.chat_events from anon, authenticated;
revoke all on all sequences in schema public from anon, authenticated;

alter table public.group_log drop constraint group_log_action_check;
alter table public.group_log add constraint group_log_action_check
  check (action in ('add', 'remove', 'promote', 'demote', 'handover', 'delete',
                    'approve', 'decline', 'link', 'link_stop', 'start', 'writers', 'event'));

-- ---------------------------------------------------------------------------
-- The maths: the earliest start that is still running or coming up at p_after
-- ---------------------------------------------------------------------------

-- Starts are p_first + k * p_every + o (k = 0, 1, 2 …; o = 0 or one of p_extra), all in
-- whole seconds. With p_duration = 0 it means "the first start at or after p_after".
-- (Adding a seconds-only interval does not depend on the time zone, so immutable is true.)
create function public.chat_event_next(p_first timestamptz, p_every int, p_extra int[], p_duration int,
                                       p_until timestamptz, p_after timestamptz)
returns timestamptz language sql immutable set search_path = '' as $$
  select min(q.s)
    from (select case when p_every is null then 0
                      else greatest(0, floor((extract(epoch from p_after) - extract(epoch from p_first)
                                              - coalesce(p_duration, 0)
                                              - coalesce((select max(x) from unnest(p_extra) x), 0)) / p_every))::bigint
                 end as k0) b
    cross join lateral generate_series(b.k0, b.k0 + case when p_every is null then 0 else 2 end) k
    cross join lateral unnest(case when p_every is null then array[0]
                                   else array[0] || coalesce(p_extra, '{}') end) o
    cross join lateral (select p_first + make_interval(secs => (k * coalesce(p_every, 0) + o)::double precision) as s) q
   where (q.s >= p_after or q.s + make_interval(secs => coalesce(p_duration, 0)) > p_after)
     and (p_until is null or q.s <= p_until);
$$;

-- ---------------------------------------------------------------------------
-- Readers
-- ---------------------------------------------------------------------------

-- A group's events: the next one first, ended one-offs last. The name shown is the last
-- editor's, and only while that person is still a leader there.
create function public.group_events(p_conversation uuid)
returns table (id bigint, kind text, title text, first_at timestamptz, every_s int, extra_s int[],
               duration_s int, until_at timestamptz, note text, next_at timestamptz,
               updated_at timestamptz, updated_by_name text)
language plpgsql stable security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  v_group boolean;
begin
  if not public.is_member(p_conversation) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  select c.is_group into v_group from public.conversations c where c.id = p_conversation;
  if not coalesce(v_group, false) then
    raise exception 'Events are only for groups' using errcode = '22023';
  end if;
  return query
    select e.id, e.kind, e.title, e.first_at, e.every_s, e.extra_s, e.duration_s, e.until_at, e.note,
           n.next_at, e.updated_at,
           (select coalesce(p.display_name, p.username) from public.profiles p
             where p.id = e.updated_by and public.group_rank(e.conversation_id, p.id) >= 4)
      from public.chat_events e
     cross join lateral (select public.chat_event_next(e.first_at, e.every_s, e.extra_s, e.duration_s,
                                                       e.until_at, now()) as next_at) n
     where e.conversation_id = p_conversation
     order by n.next_at nulls last, e.id
     limit 20;
end;
$$;

-- The events of all my groups that still have a start to come (or are running).
create function public.my_events()
returns table (id bigint, conversation_id uuid, group_name text, is_alliance boolean, alliance_tag text,
               kind text, title text, first_at timestamptz, every_s int, extra_s int[], duration_s int,
               until_at timestamptz, note text, next_at timestamptz)
language plpgsql stable security definer set search_path = '' as $$
declare me uuid := public.require_member_id();
begin
  return query
    select e.id, e.conversation_id, c.name, c.is_alliance, c.alliance_tag,
           e.kind, e.title, e.first_at, e.every_s, e.extra_s, e.duration_s, e.until_at, e.note, n.next_at
      from public.conversation_members cm
      join public.conversations c on c.id = cm.conversation_id and c.is_group
      join public.chat_events e on e.conversation_id = c.id
     cross join lateral (select public.chat_event_next(e.first_at, e.every_s, e.extra_s, e.duration_s,
                                                       e.until_at, now()) as next_at) n
     where cm.user_id = me and n.next_at is not null
     order by n.next_at, e.id
     limit 50;
end;
$$;

-- ---------------------------------------------------------------------------
-- Writers
-- ---------------------------------------------------------------------------

-- Shared check: a member of a group, with owner or leader rank. With p_lock the group's
-- row is locked first, so the 20-event and daily caps cannot be raced.
create function public.chat_event_guard(p_conversation uuid, p_me uuid, p_lock boolean)
returns void language plpgsql set search_path = '' as $$
declare
  v_group boolean;
  v_ally boolean;
begin
  if not public.is_member(p_conversation) then
    raise exception 'You are not in this chat' using errcode = '42501';
  end if;
  if p_lock then
    select c.is_group, c.is_alliance into v_group, v_ally
      from public.conversations c where c.id = p_conversation for no key update;
  else
    select c.is_group, c.is_alliance into v_group, v_ally
      from public.conversations c where c.id = p_conversation;
  end if;
  if not found then raise exception 'You are not in this chat' using errcode = '42501'; end if;
  if not v_group then
    raise exception 'Events are only for groups' using errcode = '22023';
  end if;
  if public.group_rank(p_conversation, p_me) < 4 then
    raise exception '%', case when v_ally then 'Only R5/R4 can set events'
                              else 'Only the group''s owner or leaders can set events' end using errcode = '42501';
  end if;
end;
$$;

-- Adds an event (p_id null) or changes one. The start is one known start; the app moves it
-- to the next one it picked, so "changing the time" moves every future time.
create function public.save_event(
  p_conversation uuid, p_id bigint, p_kind text, p_title text, p_first_at timestamptz,
  p_every_s int, p_extra_s int[], p_duration_s int,
  p_until_at timestamptz default null, p_note text default null)
returns bigint language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  v_title text := public.chat_clean_name(p_title, false);
  v_extra int[];
  v_note text;
  ev public.chat_events%rowtype;
  v_id bigint;
begin
  perform public.chat_event_guard(p_conversation, me, true);

  if p_kind is null or p_kind not in ('bear1', 'bear2', 'joe', 'foundry', 'canyon', 'mercenary', 'other') then
    raise exception 'Unknown event type' using errcode = '22023';
  end if;
  if v_title is null then
    raise exception 'Give the event a name' using errcode = '22023';
  end if;
  if p_first_at is null or p_first_at < now() - interval '400 days' or p_first_at > now() + interval '400 days' then
    raise exception 'Pick a day within a year' using errcode = '22023';
  end if;
  if extract(epoch from p_first_at) % 300 <> 0 then
    raise exception 'Times go in 5-minute steps' using errcode = '22023';
  end if;
  if p_every_s is not null and not (p_every_s between 3600 and 4838400 and p_every_s % 300 = 0) then
    raise exception 'Pick how often it repeats' using errcode = '22023';
  end if;
  if exists (select 1 from unnest(coalesce(p_extra_s, '{}')) x where x is null) then
    raise exception 'Pick when it happens again' using errcode = '22023';
  end if;
  select coalesce(array_agg(distinct x order by x), '{}') into v_extra from unnest(coalesce(p_extra_s, '{}')) x;
  if cardinality(v_extra) > 6
     or (cardinality(v_extra) > 0 and p_every_s is null)
     or exists (select 1 from unnest(v_extra) x where x <= 0 or x >= p_every_s or x % 300 <> 0) then
    raise exception 'Pick when it happens again' using errcode = '22023';
  end if;
  if p_duration_s is null or p_duration_s not between 300 and 43200 or p_duration_s % 60 <> 0 then
    raise exception 'Pick how long it lasts' using errcode = '22023';
  end if;
  if p_until_at is not null and p_until_at <= p_first_at then
    raise exception 'The end must be after the start' using errcode = '22023';
  end if;
  -- the note: invisible and direction-changing characters out, white space collapsed
  v_note := btrim(regexp_replace(regexp_replace(coalesce(p_note, ''),
    '[\x00AD\x034F\x061C\x115F\x1160\x17B4\x17B5\x180E\x200B-\x200F\x202A-\x202E\x2060-\x2064\x2066-\x206F\x2800\x3164\xFE00-\xFE0F\xFEFF\xFFA0\xE0000-\xE007F]',
    '', 'g'), '\s+', ' ', 'g'));
  if char_length(v_note) > 200 then
    raise exception 'Notes can be up to 200 characters' using errcode = '22001';
  end if;
  v_note := nullif(v_note, '');

  if p_id is not null then
    select * into ev from public.chat_events e
     where e.id = p_id and e.conversation_id = p_conversation for update;
    if not found then raise exception 'That event is gone' using errcode = '22023'; end if;
    -- nothing changed: no cost, no log
    if (ev.kind, ev.title, ev.first_at, ev.every_s, ev.extra_s, ev.duration_s, ev.until_at, ev.note)
       is not distinct from (p_kind, v_title, p_first_at, p_every_s, v_extra, p_duration_s, p_until_at, v_note) then
      return p_id;
    end if;
  end if;

  begin
    perform public.rate_limit(me, 'event', 30, interval '1 hour');
  exception when sqlstate '54000' then
    raise exception 'Up to 30 event changes an hour — try again later' using errcode = '54000';
  end;
  if (select count(*) from public.group_log g
       where g.conversation_id = p_conversation and g.action = 'event'
         and g.created_at > now() - interval '24 hours') >= 60 then
    raise exception 'This group changed its events 60 times today — try again tomorrow' using errcode = '54000';
  end if;

  if p_id is null then
    if (select count(*) from public.chat_events e where e.conversation_id = p_conversation) >= 20 then
      raise exception 'Up to 20 events per group' using errcode = '54000';
    end if;
    insert into public.chat_events (conversation_id, kind, title, first_at, every_s, extra_s, duration_s,
                                    until_at, note, created_by, updated_by)
    values (p_conversation, p_kind, v_title, p_first_at, p_every_s, v_extra, p_duration_s,
            p_until_at, v_note, me, me)
    returning id into v_id;
  else
    update public.chat_events
       set kind = p_kind, title = v_title, first_at = p_first_at, every_s = p_every_s, extra_s = v_extra,
           duration_s = p_duration_s, until_at = p_until_at, note = v_note,
           updated_by = me, updated_at = now()
     where id = p_id;
    v_id := p_id;
  end if;
  perform public.chat_log(p_conversation, me, 'event', null,
    case when p_id is null then 'Added: ' else 'Changed: ' end || v_title || ' · '
    || to_char(p_first_at at time zone 'UTC', 'Dy HH24:MI') || ' UTC');
  return v_id;
end;
$$;

-- Removes an event. Removing one that is already gone is fine. The daily cap of the group
-- does not apply, so cleaning up always works.
create function public.delete_event(p_id bigint)
returns void language plpgsql security definer set search_path = '' as $$
declare
  me uuid := public.require_member_id();
  v_conv uuid;
  ev public.chat_events%rowtype;
begin
  select e.conversation_id into v_conv from public.chat_events e where e.id = p_id;
  if not found then return; end if;
  perform public.chat_event_guard(v_conv, me, false);
  select * into ev from public.chat_events e where e.id = p_id for update;
  if not found then return; end if;
  begin
    perform public.rate_limit(me, 'event', 30, interval '1 hour');
  exception when sqlstate '54000' then
    raise exception 'Up to 30 event changes an hour — try again later' using errcode = '54000';
  end;
  delete from public.chat_events where id = p_id;
  perform public.chat_log(v_conv, me, 'event', null, 'Removed: ' || ev.title);
end;
$$;

-- ---------------------------------------------------------------------------
-- Who may call what (the list of 20261211000000, plus the four new ones)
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
  public.delete_event(bigint)
  to authenticated;
grant execute on function public.keepalive() to anon, authenticated;
