-- Tests for supabase/migrations/*_chat.sql — run with tests/chat-db/run.sh.
-- Every rule is tried from the point of view of the person it should allow AND the
-- people it should stop (signed-out visitors, non-friends, non-members, non-admins).
\set ON_ERROR_STOP on
\set QUIET on
set client_min_messages = notice;
\o /dev/null

create schema t;
grant usage on schema t to anon, authenticated, supabase_auth_admin;

create function t.ok(cond boolean, label text) returns void language plpgsql as $$
begin
  if cond is distinct from true then raise exception 'FAIL: %', label; end if;
  raise notice 'ok - %', label;
end $$;

-- Runs `sql` as the current role and passes only if it fails with a message containing `expect`.
create function t.raises(sql text, expect text, label text) returns void language plpgsql as $$
begin
  begin
    execute sql;
  exception when others then
    if position(lower(expect) in lower(sqlerrm)) = 0 then
      raise exception 'FAIL: % (wrong error: %)', label, sqlerrm;
    end if;
    raise notice 'ok - %', label;
    return;
  end;
  raise exception 'FAIL: % (no error)', label;
end $$;
grant execute on all functions in schema t to anon, authenticated, supabase_auth_admin;

-- Signs up a member the way Supabase Auth does (an INSERT into auth.users as its role).
create function t.signup(p_id uuid, p_username text, p_invite text, p_display text default null)
returns void language plpgsql as $$
begin
  insert into auth.users (id, aud, role, email, raw_user_meta_data, raw_app_meta_data, email_confirmed_at)
  values (p_id, 'authenticated', 'authenticated', p_username || '@frostline.invalid',
          jsonb_build_object('invite', p_invite, 'display_name', p_display),
          '{"provider":"email","providers":["email"]}', now());
end $$;
grant execute on function t.signup(uuid, text, text, text) to supabase_auth_admin;

\set alice '00000000-0000-4000-8000-00000000000a'
\set bob   '00000000-0000-4000-8000-00000000000b'
\set carol '00000000-0000-4000-8000-00000000000c'
\set dave  '00000000-0000-4000-8000-00000000000d'
\set frank '00000000-0000-4000-8000-00000000000f'

\echo '# invite-only sign-up gate'
insert into public.invites (code, note) values ('AAAAAAA1', 'first'), ('AAAAAAA2', null), ('AAAAAAA3', null),
  ('AAAAAAA4', null), ('AAAAAAA5', null), ('REVOKED1', null), ('EXPIRED1', null), ('AAAAAAA6', null);
update public.invites set revoked_at = now() where code = 'REVOKED1';
update public.invites set expires_at = now() - interval '1 day' where code = 'EXPIRED1';

set role supabase_auth_admin;
select t.raises($$insert into auth.users (id, email, raw_user_meta_data) values (gen_random_uuid(), 'x@gmail.com', '{"invite":"AAAAAAA1"}')$$,
                'need an invite', 'a real email address cannot sign up');
select t.raises($$insert into auth.users (id, email, raw_user_meta_data) values (gen_random_uuid(), 'zed@frostline.invalid', '{}')$$,
                'invite-only', 'no invite code: refused');
select t.raises($$select t.signup(gen_random_uuid(), 'zed', 'NOPENOPE')$$, 'not valid', 'unknown invite code: refused');
select t.raises($$select t.signup(gen_random_uuid(), 'zed', 'REVOKED1')$$, 'not valid', 'revoked invite: refused');
select t.raises($$select t.signup(gen_random_uuid(), 'zed', 'EXPIRED1')$$, 'not valid', 'expired invite: refused');
select t.raises($$select t.signup(gen_random_uuid(), 'Bad-Name', 'AAAAAAA1')$$, 'need an invite', 'bad username: refused');
select t.signup(:'alice', 'alice', 'aaaaaaa1', '  Alice W  ');
select t.raises(format('select t.signup(%L, %L, %L)', gen_random_uuid(), 'bob', 'AAAAAAA1'), 'not valid', 'a used invite cannot be reused');
select t.raises(format('select t.signup(%L, %L, %L)', gen_random_uuid(), 'alice', 'AAAAAAA2'), 'taken', 'a taken username is refused');
select t.signup(:'bob', 'bob', 'AAAAAAA2');
select t.signup(:'carol', 'carol', 'AAAAAAA3');
select t.signup(:'dave', 'dave', 'AAAAAAA4');
reset role;
select t.ok((select is_admin from public.profiles where username = 'alice'), 'the first member becomes admin');
select t.ok(not (select is_admin from public.profiles where username = 'bob'), 'later members are not admins');
select t.ok((select display_name from public.profiles where username = 'alice') = 'Alice W', 'display name is trimmed');
select t.ok((select used_by from public.invites where code = 'AAAAAAA1') = :'alice'::uuid, 'the invite is marked used by alice');
select t.ok((select count(*) from public.profiles) = 4, 'four members exist');

\echo '# signed-out visitors (anon) get nothing'
set role anon;
select t.raises('select * from public.profiles', 'permission denied', 'anon cannot read profiles');
select t.raises('select * from public.messages', 'permission denied', 'anon cannot read messages');
select t.raises('select public.my_conversations()', 'permission denied', 'anon cannot call chat functions');
select t.raises($$select public.send_friend_request('bob')$$, 'permission denied', 'anon cannot send friend requests');
reset role;

\echo '# friends'
select set_config('request.jwt.claim.sub', :'alice', false);
set role authenticated;
select t.ok(public.send_friend_request(' BOB ') = 'requested', 'alice asks bob (username is case/space tolerant)');
select t.ok(public.send_friend_request('bob') = 'already_requested', 'asking twice is harmless');
select t.ok(public.send_friend_request('nobody') = 'not_found', 'unknown username (answered, and counted)');
select t.ok(public.send_friend_request('alice') = 'self', 'cannot befriend yourself');
select t.ok((select count(*) from public.profiles) = 4, 'alice is the admin, so she can see every member');
select t.raises($$update public.profiles set is_admin = true$$, 'permission denied', 'members cannot change profiles directly');
select t.raises($$select is_admin from public.profiles$$, 'permission denied', 'members cannot read who is an admin');
select t.ok((select is_admin from public.my_profile()), 'but each member can read their own admin flag');
select t.ok((select count(*) from (select id, username, display_name, created_at from public.profiles) x) >= 1, 'names are still readable');
select t.raises($$insert into public.friendships values (gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), 'accepted')$$,
                'permission denied', 'members cannot write friendships directly');
select public.send_friend_request('carol');
reset role;

select set_config('request.jwt.claim.sub', :'dave', false);
set role authenticated;
select t.ok((select count(*) from public.profiles) = 1, 'dave (no friends, no chats) sees only his own profile');
reset role;

select set_config('request.jwt.claim.sub', :'bob', false);
set role authenticated;
select t.ok((select count(*) from public.profiles where username = 'alice') = 1, 'bob can see alice, who asked him');
select t.ok((select count(*) from public.profiles where username = 'dave') = 0, 'bob cannot see a stranger''s profile');
select t.ok((select incoming and status = 'pending' from public.my_friends() where username = 'alice'), 'bob sees alice''s request as incoming');
select t.ok((select count(*) from public.events where kind = 'friends') >= 1, 'bob got a live "friends" event');
select t.ok((select count(*) from public.events where user_id <> :'bob'::uuid) = 0, 'bob only sees his own events');
select t.ok(public.send_friend_request('alice') = 'accepted', 'asking back accepts');
select t.ok((select status from public.my_friends() where username = 'alice') = 'accepted', 'alice and bob are friends');
reset role;

select set_config('request.jwt.claim.sub', :'carol', false);
set role authenticated;
select t.raises(format('select public.respond_friend_request(%L, true)', :'dave'), 'no request', 'carol cannot accept a request nobody sent');
select public.respond_friend_request(:'alice', true);
select t.ok((select status from public.my_friends() where username = 'alice') = 'accepted', 'carol accepted alice');
select t.ok((select count(*) from public.profiles where username = 'bob') = 0, 'carol cannot see bob (no link)');
reset role;

\echo '# one-to-one chats'
select set_config('request.jwt.claim.sub', :'alice', false);
set role authenticated;
select public.start_dm(:'bob') as dm \gset
select t.ok(public.start_dm(:'bob') = :'dm'::uuid, 'opening the same chat twice gives the same chat');
select t.raises(format('select public.start_dm(%L)', :'dave'), 'only message friends', 'no chat with a non-friend');
select public.send_message(:'dm', 'hi bob') as m1 \gset
select t.raises(format('select public.send_message(%L, %L)', :'dm', '   '), 'write something', 'empty messages are refused');
select t.raises(format('select public.send_message(%L, %L)', :'dm', repeat('x', 2001)), '2000', 'over-long messages are refused');
select t.raises(format('select public.send_message(%L, null, %L, %L, %L)', :'dm', 'id', 't', repeat('x', 20001)), 'too large', 'over-large art is refused');
select t.raises(format('select public.send_message(%L, null, %L, %L, %L)', :'dm', 'bad id!', 't', 'art'), 'bad art id', 'bad art ids are refused');
select public.send_message(:'dm', null, 'piece-1', 'Wolf', E'/\\_/\\\n( o.o )') as m2 \gset
select t.raises($$insert into public.messages (conversation_id, sender_id, body) values (gen_random_uuid(), auth.uid(), 'x')$$,
                'permission denied', 'members cannot insert messages directly');
reset role;

select set_config('request.jwt.claim.sub', :'bob', false);
set role authenticated;
select t.ok((select unread from public.my_conversations() where id = :'dm'::uuid) = 2, 'bob has two unread messages');
select t.ok((select other_username from public.my_conversations() where id = :'dm'::uuid) = 'alice', 'the chat is named after alice for bob');
select t.ok((select last_preview from public.my_conversations() where id = :'dm'::uuid) = 'Shared art: Wolf', 'the preview shows the shared art');
select t.ok((select count(*) from public.get_messages(:'dm')) = 2, 'bob reads both messages');
select t.ok((select sender_username from public.get_messages(:'dm') where id = :m1) = 'alice', 'messages carry the sender''s name');
select t.ok((select art_text from public.get_messages(:'dm') where id = :m2) = E'/\\_/\\\n( o.o )', 'shared art arrives intact');
select t.ok((select count(*) from public.messages where conversation_id = :'dm'::uuid) = 2, 'bob can read the chat table directly (live updates use this)');
select public.mark_read(:'dm');
select t.ok((select unread from public.my_conversations() where id = :'dm'::uuid) = 0, 'marking read clears unread');
select t.raises(format('select public.delete_message(%s)', :m1), 'your own', 'bob cannot delete alice''s message');
reset role;

select set_config('request.jwt.claim.sub', :'carol', false);
set role authenticated;
select t.ok((select count(*) from public.messages where conversation_id = :'dm'::uuid) = 0, 'carol cannot read alice and bob''s chat');
select t.ok((select count(*) from public.conversations where id = :'dm'::uuid) = 0, 'carol cannot see that chat exists');
select t.ok((select count(*) from public.conversation_members where conversation_id = :'dm'::uuid) = 0, 'carol cannot see who is in it');
select t.raises(format('select public.get_messages(%L)', :'dm'), 'not in this chat', 'carol cannot page through it');
select t.raises(format('select public.send_message(%L, %L)', :'dm', 'sneaky'), 'not in this chat', 'carol cannot post in it');
select t.raises(format('select public.conversation_people(%L)', :'dm'), 'not in this chat', 'carol cannot list its people');
select t.raises(format('select public.report(%s)', :m1), 'only report messages in your chats', 'carol cannot report a message she cannot see');
reset role;

select set_config('request.jwt.claim.sub', :'alice', false);
set role authenticated;
select public.delete_message(:m1);
select t.ok((select deleted_at is not null and body is null from public.get_messages(:'dm') where id = :m1), 'a deleted message keeps no text');
reset role;

\echo '# blocking'
select set_config('request.jwt.claim.sub', :'bob', false);
set role authenticated;
select public.block_user(:'alice');
select t.ok((select count(*) from public.my_blocked()) = 1, 'bob sees alice in his blocked list');
reset role;
select set_config('request.jwt.claim.sub', :'alice', false);
set role authenticated;
select t.ok((select count(*) from public.my_friends() where username = 'bob') = 0, 'blocking ends the friendship');
select t.raises(format('select public.send_message(%L, %L)', :'dm', 'hello?'), 'can''t message', 'a blocked member cannot write');
select t.ok(public.send_friend_request('bob') = 'blocked', 'a blocked member cannot ask again');
select t.ok((select count(*) from public.friendships where :'bob'::uuid in (user_a, user_b) and :'alice'::uuid in (user_a, user_b)) = 0,
            'and no request was made');
select t.ok((select count(*) from public.blocks) = 0, 'alice cannot see who blocked her');
reset role;
-- Even if a friendship somehow survived the block (it can't through the app), the block wins.
insert into public.friendships (user_a, user_b, requested_by, status)
values (least(:'alice'::uuid, :'bob'::uuid), greatest(:'alice'::uuid, :'bob'::uuid), :'alice', 'accepted');
select set_config('request.jwt.claim.sub', :'alice', false);
set role authenticated;
select t.raises(format('select public.send_message(%L, %L)', :'dm', 'hello?'), 'can''t message', 'a block beats a leftover friendship');
select t.raises(format('select public.start_dm(%L)', :'bob'), 'can''t message', 'no new chat across a block either');
reset role;
delete from public.friendships where :'alice'::uuid in (user_a, user_b) and :'bob'::uuid in (user_a, user_b);
select set_config('request.jwt.claim.sub', :'bob', false);
set role authenticated;
select public.unblock_user(:'alice');
select t.ok(public.send_friend_request('alice') = 'requested', 'after unblocking, bob can ask again');
reset role;
select set_config('request.jwt.claim.sub', :'alice', false);
set role authenticated;
select public.respond_friend_request(:'bob', true);
select public.send_message(:'dm', 'friends again');
reset role;

\echo '# removing a one-to-one chat from your list, and getting it back'
select set_config('request.jwt.claim.sub', :'bob', false);
set role authenticated;
select public.mark_read(:'dm');
select public.leave_conversation(:'dm');
select t.ok((select count(*) from public.my_conversations() where id = :'dm'::uuid) = 0, 'bob removed the chat from his list');
reset role;
select t.ok((select count(*) from public.conversations where id = :'dm'::uuid) = 1, 'the chat still exists for alice');
select set_config('request.jwt.claim.sub', :'alice', false);
set role authenticated;
select public.send_message(:'dm', 'are you there?');
reset role;
select set_config('request.jwt.claim.sub', :'bob', false);
set role authenticated;
select t.ok((select unread from public.my_conversations() where id = :'dm'::uuid) = 1, 'a new message brings it back with just that one unread');
reset role;

\echo '# groups'
select set_config('request.jwt.claim.sub', :'alice', false);
set role authenticated;
select t.raises(format('select public.create_group(%L, array[%L]::uuid[])', 'Pals', :'dave'), 'only add your friends', 'a group can only start with friends');
select t.raises(format('select public.create_group(%L, array[%L]::uuid[])', '  ', :'bob'), 'name', 'a group needs a name');
select t.raises(format('select public.create_group(%L, array[]::uuid[])', 'Solo'), 'at least one', 'a group needs someone else');
select public.create_group('Family', array[:'bob', :'carol', :'bob', null]::uuid[]) as grp \gset
select t.ok((select count(*) from public.conversation_people(:'grp')) = 3, 'the group has alice, bob and carol (duplicates ignored)');
select t.ok((select role from public.conversation_people(:'grp') where username = 'alice') = 'owner', 'alice owns the group');
reset role;

select set_config('request.jwt.claim.sub', :'bob', false);
set role authenticated;
select t.ok((select count(*) from public.profiles where username = 'carol') = 1, 'bob can now see carol (same group)');
select t.ok((select count(*) from public.events where kind = 'conversations') >= 1, 'bob got a live "conversations" event');
select public.send_message(:'grp', 'hello family') as gm \gset
select t.raises(format('select public.rename_group(%L, %L)', :'grp', 'Mine'), 'owner', 'only the owner renames');
select t.raises(format('select public.add_group_members(%L, array[%L]::uuid[])', :'grp', :'dave'), 'owner', 'only the owner adds people');
select t.raises(format('select public.remove_group_member(%L, %L)', :'grp', :'carol'), 'owner', 'only the owner removes people');
reset role;

select set_config('request.jwt.claim.sub', :'carol', false);
set role authenticated;
select t.ok((select body from public.get_messages(:'grp') where id = :gm) = 'hello family', 'carol reads the group');
select t.ok((select unread from public.my_conversations() where id = :'grp'::uuid) = 1, 'carol has one unread in the group');
reset role;

select set_config('request.jwt.claim.sub', :'alice', false);
set role authenticated;
select public.rename_group(:'grp', 'The Fam');
select t.ok((select name from public.my_conversations() where id = :'grp'::uuid) = 'The Fam', 'the owner renamed the group');
select public.remove_group_member(:'grp', :'carol');
reset role;
select set_config('request.jwt.claim.sub', :'carol', false);
set role authenticated;
select t.raises(format('select public.get_messages(%L)', :'grp'), 'not in this chat', 'a removed member can no longer read the group');
reset role;
select set_config('request.jwt.claim.sub', :'alice', false);
set role authenticated;
select public.add_group_members(:'grp', array[:'carol']::uuid[]);
select t.ok((select count(*) from public.conversation_people(:'grp')) = 3, 'the owner added carol back');
select public.leave_conversation(:'grp');
reset role;
select t.ok((select u.username from public.conversation_members m join public.profiles u on u.id = m.user_id
              where m.conversation_id = :'grp'::uuid and m.role = 'owner') = 'bob',
            'when the owner leaves, the longest-standing member (bob) becomes owner');
select set_config('request.jwt.claim.sub', :'bob', false);
set role authenticated;
select public.rename_group(:'grp', 'Bob''s now');
select public.leave_conversation(:'grp');
reset role;
select set_config('request.jwt.claim.sub', :'carol', false);
set role authenticated;
select t.ok((select role from public.conversation_people(:'grp') where username = 'carol') = 'owner', 'carol inherits the group');
select public.leave_conversation(:'grp');
reset role;
select t.ok((select count(*) from public.conversations where id = :'grp'::uuid) = 0, 'the last one out deletes the group');
select t.ok((select count(*) from public.messages where conversation_id = :'grp'::uuid) = 0, 'and its messages');

\echo '# reports and admin'
select set_config('request.jwt.claim.sub', :'bob', false);
set role authenticated;
select public.send_message(:'dm', 'report me') as bad \gset
reset role;
select set_config('request.jwt.claim.sub', :'alice', false);
set role authenticated;
select public.report(:bad, null, 'rude');
reset role;
select set_config('request.jwt.claim.sub', :'bob', false);
set role authenticated;
select public.delete_message(:bad);
reset role;
select set_config('request.jwt.claim.sub', :'alice', false);
set role authenticated;
select t.ok((select message_body = 'report me' and message_deleted from public.admin_list_reports() where message_id = :bad),
            'the reported message stays visible to admins even after its sender deleted it');
reset role;
select set_config('request.jwt.claim.sub', :'bob', false);
set role authenticated;
select t.raises('select public.admin_list_reports()', 'admins only', 'members cannot read reports');
select t.raises($$select public.admin_create_invite('x')$$, 'admins only', 'members cannot make invites');
select t.raises('select public.admin_list_members()', 'admins only', 'members cannot list everyone');
select t.ok((select count(*) from public.invites) = 0, 'members cannot see invite codes');
select t.ok((select count(*) from public.reports) = 0, 'members cannot see reports');
reset role;
select set_config('request.jwt.claim.sub', :'alice', false);
set role authenticated;
select t.ok((select reported_username from public.admin_list_reports() where message_id = :bad) = 'bob', 'the admin sees the report');
select public.admin_delete_message(:bad);
select t.ok((select message_deleted from public.admin_list_reports() where message_id = :bad), 'the reported message is gone from the chat');
select public.admin_resolve_report((select id from public.admin_list_reports() where message_id = :bad));
select public.admin_create_invite('for frank', 7) as code \gset
select t.ok(:'code' ~ '^[A-HJ-NP-Z2-9]{8}$', 'invite codes are 8 easy-to-read characters');
select t.ok((select count(*) from public.admin_list_invites() where code = :'code' and used_at is null) = 1, 'the new invite is listed as unused');
select public.admin_create_invite('to revoke') as code2 \gset
select public.admin_revoke_invite(:'code2');
select t.ok((select count(*) from public.admin_list_members()) = 4, 'the admin lists every member');
select public.admin_set_admin(:'bob', true);
select public.admin_set_admin(:'bob', false);
select t.raises(format('select public.admin_set_admin(%L, false)', :'alice'), 'at least one admin', 'the last admin cannot step down');
reset role;
set role supabase_auth_admin;
select t.signup(:'frank', 'frank', :'code');
select t.raises(format('select t.signup(%L, %L, %L)', gen_random_uuid(), 'gina', :'code2'), 'not valid', 'a revoked invite no longer works');
reset role;
select t.ok((select used_by from public.invites where code = :'code') = :'frank'::uuid, 'frank joined with the admin''s invite');

\echo '# rate limit'
select set_config('request.jwt.claim.sub', :'alice', false);
set role authenticated;
select count(public.send_message(:'dm', 'msg ' || g)) from generate_series(1, 25) g;
select t.raises(format('select count(public.send_message(%L, %L)) from generate_series(1, 10)', :'dm', 'spam'), 'slow down', 'more than 30 messages a minute is refused');
reset role;

\echo '# removing a member (what the admin "Remove" button does)'
select set_config('request.jwt.claim.sub', :'bob', false);
set role authenticated;
select public.send_friend_request('carol');
reset role;
select set_config('request.jwt.claim.sub', :'carol', false);
set role authenticated;
select public.respond_friend_request(:'bob', true);
reset role;
select set_config('request.jwt.claim.sub', :'bob', false);
set role authenticated;
select public.create_group('Bob crew', array[:'carol']::uuid[]) as bgrp \gset
select public.send_message(:'bgrp', 'bye soon') as bye \gset
reset role;
delete from auth.users where id = :'bob';
select t.ok((select count(*) from public.profiles where id = :'bob'::uuid) = 0, 'the profile is gone');
select t.ok((select count(*) from public.friendships where :'bob'::uuid in (user_a, user_b)) = 0, 'their friendships are gone');
select t.ok((select sender_id is null from public.messages where id = :bye), 'their old messages stay, without a name');
select t.ok((select u.username from public.conversation_members m join public.profiles u on u.id = m.user_id
              where m.conversation_id = :'bgrp'::uuid and m.role = 'owner') = 'carol', 'their group passes to carol');
select set_config('request.jwt.claim.sub', :'alice', false);
set role authenticated;
select t.raises(format('select public.send_message(%L, %L)', :'dm', 'hello?'), 'can''t message', 'no one can write to a removed member');
select t.ok((select other_user is null from public.my_conversations() where id = :'dm'::uuid), 'the old chat shows a removed member');
reset role;
select set_config('request.jwt.claim.sub', :'bob', false);
set role authenticated;
select t.raises($$select public.send_friend_request('carol')$$, 'sign in first', 'a removed member''s leftover login does nothing');
select t.ok((select count(*) from public.profiles) = 0, 'and can see no one');
reset role;

\echo '# hardening: limits that cannot be dodged, bounded feeds, one-time admin bootstrap'
select set_config('request.jwt.claim.sub', :'carol', false);
set role authenticated;
-- asking and cancelling 30 times uses up the hour's friend requests (cancelling does not refund)
select set_config('t.dave', :'dave', false);
do $$ begin
  for i in 1..30 loop
    perform public.send_friend_request('dave');
    perform public.remove_friend(current_setting('t.dave')::uuid);
  end loop;
end $$;
select t.raises($$select public.send_friend_request('dave')$$, 'too many tries', 'cancel-and-resend cannot get around the friend-request limit');
reset role;
select count(*) from public.action_log;    -- (rows exist only while they count)
select set_config('request.jwt.claim.sub', :'frank', false);
set role authenticated;
select t.raises($$select count(public.send_message(gen_random_uuid(), 'x'))$$, 'not in this chat', 'sending into a chat you are not in still fails first');
reset role;
-- the live-update feed keeps at most 200 events per member
select public.notify(:'frank'::uuid, 'friends') from generate_series(1, 260);
select t.ok((select count(*) from public.events where user_id = :'frank'::uuid) = 200, 'the live-update feed is capped at 200 per member');
-- characters per hour are capped too (count limit aside)
insert into public.friendships (user_a, user_b, requested_by, status)
values (least(:'carol'::uuid, :'frank'::uuid), greatest(:'carol'::uuid, :'frank'::uuid), :'carol', 'accepted');
select set_config('request.jwt.claim.sub', :'frank', false);
set role authenticated;
select public.start_dm(:'carol') as fdm \gset
select count(public.send_message(:'fdm', null, 'big', 'Big', repeat('#', 20000))) from generate_series(1, 15);
select t.raises(format('select public.send_message(%L, null, %L, %L, %L)', :'fdm', 'big', 'Big', repeat('#', 20000)),
                'a lot of sending', 'no more than 300,000 characters an hour');
reset role;
-- groups per hour
select set_config('request.jwt.claim.sub', :'frank', false);
set role authenticated;
select count(public.create_group('g' || g, array[:'carol']::uuid[])) from generate_series(1, 20) g;
select t.raises(format('select public.create_group(%L, array[%L]::uuid[])', 'one more', :'carol'), 'too many tries', 'no more than 20 new groups an hour');
reset role;
-- the "first account becomes admin" rule fires once, even if every profile is later removed
delete from auth.users;
insert into public.invites (code) values ('AFTERALL');
set role supabase_auth_admin;
select t.signup(gen_random_uuid(), 'newcomer', 'AFTERALL');
reset role;
select t.ok(not (select is_admin from public.profiles where username = 'newcomer'), 'an empty member list does not make the next person admin');
-- invite codes come from the strong random source (32 letters, 8 long, all different)
insert into public.chat_meta (key, value) values ('test', 'x');
update public.profiles set is_admin = true where username = 'newcomer';
select set_config('request.jwt.claim.sub', (select id::text from public.profiles where username = 'newcomer'), false);
set role authenticated;
select t.ok((select count(distinct c) = 40 and bool_and(c ~ '^[A-HJ-NP-Z2-9]{8}$')
               from (select public.admin_create_invite('batch', 1) as c from generate_series(1, 40)) x),
            'forty fresh invite codes: all different, all readable');
reset role;
select t.ok(not has_table_privilege('authenticated', 'public.action_log', 'select'), 'members cannot see the action log');
select t.ok(not has_table_privilege('authenticated', 'public.chat_meta', 'select'), 'members cannot see chat settings');

\echo '# foundations: change numbers, slim live signals, ranks, bigger groups, multi-use invites, privacy, keep-alive, room meter'
insert into public.invites (code, max_uses) values ('MULTI300', 300), ('THREEUSE', 3);
set role supabase_auth_admin;
select t.signup(gen_random_uuid(), 'tri_' || g, 'THREEUSE') from generate_series(1, 3) g;
select t.raises($$select t.signup(gen_random_uuid(), 'tri_4', 'THREEUSE')$$, 'not valid', 'a 3-use invite stops after 3 people');
select t.signup(gen_random_uuid(), 'm_' || lpad(g::text, 3, '0'), 'MULTI300') from generate_series(1, 201) g;
reset role;
select t.ok((select use_count = 3 from public.invites where code = 'THREEUSE'), 'the invite counted its 3 uses');
select t.ok((select count(*) = 3 from public.invite_uses where code = 'THREEUSE'), 'and remembers who used it');
select t.ok((select use_count = 201 from public.invites where code = 'MULTI300'), 'one code brought in 201 people');

-- a whole alliance: 200 people in one group, and not one more
insert into public.friendships (user_a, user_b, requested_by, status)
select least(a.id, b.id), greatest(a.id, b.id), a.id, 'accepted'
  from public.profiles a, public.profiles b
 where a.username = 'm_001' and b.username like 'm\_%' and b.username <> 'm_001';
select set_config('request.jwt.claim.sub', (select id::text from public.profiles where username = 'm_001'), false);
set role authenticated;
select public.create_group('Alliance', (select array_agg(id) from public.profiles
                                          where username like 'm\_%' and username not in ('m_001', 'm_201'))) as big \gset
select t.ok((select count(*) from public.conversation_people(:'big')) = 200, 'a group can hold 200 people');
select t.raises(format('select public.add_group_members(%L, array[(select id from public.profiles where username = %L)])', :'big', 'm_201'),
                'up to 200 people', 'but not 201');
select public.create_group('Small', array[(select id from public.profiles where username = 'm_002')]) as small \gset
reset role;
update public.profiles set is_admin = true where username = 'm_001';   -- group codes are made by an admin who leads the group
insert into public.invites (code, max_uses, group_id, created_by)
select x.code, 5, x.g, (select id from public.profiles where username = 'm_001')
  from (values ('FULLGRP1', :'big'::uuid), ('JOINGRP1', :'small'::uuid)) x (code, g);
set role supabase_auth_admin;
select t.raises($$select t.signup(gen_random_uuid(), 'latecomer', 'FULLGRP1')$$, 'group is full', 'an invite into a full group is refused');
select t.signup(gen_random_uuid(), 'joiner', 'JOINGRP1');
reset role;
select t.ok((select m.role = 'member' from public.conversation_members m join public.profiles p on p.id = m.user_id
              where m.conversation_id = :'small' and p.username = 'joiner'), 'a group invite drops the new member straight into the group');

-- ranks groundwork: a leaving owner hands over to a leader before an older plain member
select set_config('request.jwt.claim.sub', (select id::text from public.profiles where username = 'm_001'), false);
set role authenticated;
select public.add_group_members(:'small', array[(select id from public.profiles where username = 'm_003')]);
reset role;
update public.conversation_members set role = 'leader'
 where conversation_id = :'small' and user_id = (select id from public.profiles where username = 'm_003');
select t.raises($$update public.conversation_members set role = 'boss'$$, 'violates check constraint', 'only owner, leader or member');
select set_config('request.jwt.claim.sub', (select id::text from public.profiles where username = 'm_001'), false);
set role authenticated;
select public.leave_conversation(:'small');
reset role;
select t.ok((select p.username from public.conversation_members m join public.profiles p on p.id = m.user_id
              where m.conversation_id = :'small' and m.role = 'owner') = 'm_003', 'the group passed to its leader, not the longest-standing member');

-- multi-use, group invites from the app: only the group's owner/leaders, and only admins
update public.profiles set is_admin = true where username = 'm_003';
select set_config('request.jwt.claim.sub', (select id::text from public.profiles where username = 'newcomer'), false);
set role authenticated;
select t.raises(format('select public.admin_create_invite(%L, 7, 5, %L)', 'x', :'small'), 'owner or leaders', 'an admin outside the group cannot invite into it');
select t.raises($$select public.admin_create_invite('x', 7, 0)$$, '1 to 500', 'an invite needs 1 to 500 uses');
reset role;
select set_config('request.jwt.claim.sub', (select id::text from public.profiles where username = 'm_003'), false);
set role authenticated;
select public.admin_create_invite('alliance', 7, 25, :'small') as gcode \gset
select t.ok((select max_uses = 25 and use_count = 0 and group_name = 'Small' from public.admin_list_invites() where code = :'gcode'),
            'the admin list shows uses and the group');
reset role;
select t.ok((select group_id = :'small'::uuid from public.invites where code = :'gcode'), 'the invite points at the group');

-- change numbers and small live signals
select set_config('request.jwt.claim.sub', (select id::text from public.profiles where username = 'm_003'), false);
set role authenticated;
select public.send_message(:'small', 'hello small') as sm \gset
select seq as sm_seq from public.get_messages(:'small') where id = :sm \gset
select t.ok((select seq from public.chat_signals where conversation_id = :'small'::uuid) = :sm_seq, 'the chat''s signal carries the new change number');
select public.delete_message(:sm);
select t.ok((select seq > :sm_seq from public.get_messages(:'small') where id = :sm), 'a change gives the message a higher change number');
select t.ok((select count(*) = 1 and bool_and(deleted_at is not null) from public.get_message_changes(:'small', :sm_seq)),
            'catching up after N returns only what changed since');
select t.ok((select count(*) from public.get_message_changes(:'small', 0)) >= 1, 'and from zero returns everything');
select t.ok((select count(*) > 0 from public.conversation_members where conversation_id = :'small'::uuid), 'members can still see who is in the chat');
select t.raises($$select last_read_at from public.conversation_members$$, 'permission denied', 'but not when others last read it');
reset role;
select set_config('request.jwt.claim.sub', (select id::text from public.profiles where username = 'newcomer'), false);
set role authenticated;
select t.ok((select count(*) from public.chat_signals where conversation_id = :'small'::uuid) = 0, 'outsiders do not get the chat''s signals');
select t.raises(format('select public.get_message_changes(%L, 0)', :'small'), 'not in this chat', 'or its changes');
reset role;

-- keep-alive: public, harmless, writes at most once an hour
set role anon;
select t.ok(public.keepalive() = 'ok', 'anyone can call keep-alive');
reset role;
select updated_at as ping1 from public.chat_meta where key = 'last_ping' \gset
set role anon;
select public.keepalive();
reset role;
select t.ok((select updated_at from public.chat_meta where key = 'last_ping') = :'ping1'::timestamptz, 'a second call within the hour writes nothing');
set role anon;
select t.raises('select * from public.chat_meta', 'permission denied', 'and it reveals nothing');
reset role;

-- room meter
select set_config('request.jwt.claim.sub', (select id::text from public.profiles where username = 'm_003'), false);
set role authenticated;
select t.ok((select members >= 205 and db_bytes > 0 and deliveries_limit = 2000000 and largest_group = 200 and last_ping is not null
               from public.admin_capacity()), 'the admin sees the room left on the free plan');
reset role;
select set_config('request.jwt.claim.sub', (select id::text from public.profiles where username = 'm_002'), false);
set role authenticated;
select t.raises('select * from public.admin_capacity()', 'admins only', 'members do not');
reset role;


\echo '# wave 1: reactions, replies, mentions, pins, send-once, read position'
\set wa '00000000-0000-4000-8000-0000000000a1'
\set wb '00000000-0000-4000-8000-0000000000b1'
\set wc '00000000-0000-4000-8000-0000000000c1'
\set wo '00000000-0000-4000-8000-0000000000d1'
insert into public.invites (code) values ('WAVE1AA1'), ('WAVE1BB1'), ('WAVE1CC1'), ('WAVE1DD1');
set role supabase_auth_admin;
select t.signup(:'wa', 'w_ann', 'WAVE1AA1', 'Ann');
select t.signup(:'wb', 'w_ben', 'WAVE1BB1');
select t.signup(:'wc', 'w_cat', 'WAVE1CC1');
select t.signup(:'wo', 'w_out', 'WAVE1DD1');
reset role;
insert into public.friendships (user_a, user_b, requested_by, status)
values (least(:'wa'::uuid, :'wb'::uuid), greatest(:'wa'::uuid, :'wb'::uuid), :'wa', 'accepted'),
       (least(:'wa'::uuid, :'wc'::uuid), greatest(:'wa'::uuid, :'wc'::uuid), :'wa', 'accepted');

select set_config('request.jwt.claim.sub', :'wa', false);
set role authenticated;
select public.create_group('Wolves', array[:'wb'::uuid, :'wc'::uuid]) as wg \gset
select public.start_dm(:'wb') as wdm \gset
select public.send_message(:'wg', 'rally at 21:00') as r1 \gset
reset role;

-- reactions
select set_config('request.jwt.claim.sub', :'wb', false);
set role authenticated;
select seq as r1_seq from public.get_messages(:'wg') where id = :r1 \gset
select public.react(:r1, '👍');
select t.ok((select reactions = '[{"e":"👍","n":1,"me":true}]'::jsonb from public.get_messages(:'wg') where id = :r1),
            'a reaction shows its count, and that it is yours');
select t.ok((select seq > :r1_seq from public.get_messages(:'wg') where id = :r1), 'reacting gives the message a new change number');
select t.ok((select count(*) = 1 from public.get_message_changes(:'wg', :r1_seq)), 'so the reaction reaches everyone through the live signal');
select public.react(:r1, '🔥');
select t.ok((select reactions = '[{"e":"🔥","n":1,"me":true}]'::jsonb from public.get_messages(:'wg') where id = :r1),
            'one reaction per person: picking another replaces it');
select t.raises(format('select public.react(%s, %L)', :r1, '💩'), 'pick one of the reactions', 'only the six reactions');
select t.raises(format('select public.react(%s, %L)', :r1, '<script>'), 'pick one of the reactions', 'no free text as a reaction');
reset role;
select set_config('request.jwt.claim.sub', :'wc', false);
set role authenticated;
select public.react(:r1, '🔥');
select t.ok((select reactions = '[{"e":"🔥","n":2,"me":true}]'::jsonb from public.get_messages(:'wg') where id = :r1), 'counts add up');
select t.ok((select count(*) = 2 from public.message_reactors(:r1) where emoji = '🔥'), 'members can see who reacted');
select seq as r1_seq2 from public.get_messages(:'wg') where id = :r1 \gset
select public.react(:r1, '🔥');
select t.ok((select seq = :r1_seq2 from public.get_messages(:'wg') where id = :r1), 'the same reaction again changes nothing');
select public.react(:r1, null);
select t.ok((select reactions = '[{"e":"🔥","n":1,"me":false}]'::jsonb from public.get_messages(:'wg') where id = :r1),
            'taking a reaction back');
select t.raises('select * from public.message_reactions', 'permission denied', 'reactions are not readable directly');
select t.raises($$insert into public.message_reactions values (1, auth.uid(), '👍')$$, 'permission denied', 'nor writable');
reset role;
select set_config('request.jwt.claim.sub', :'wo', false);
set role authenticated;
select t.raises(format('select public.react(%s, %L)', :r1, '👍'), 'not in this chat', 'outsiders cannot react');
select t.raises(format('select public.message_reactors(%s)', :r1), 'not in this chat', 'or see who reacted');
select t.raises(format('select public.react(%s, %L)', 999999999, '👍'), 'not in this chat', 'a missing message says nothing more');
reset role;

-- replies
select set_config('request.jwt.claim.sub', :'wb', false);
set role authenticated;
select public.send_message(:'wg', 'I''m in', p_reply_to => :r1) as r2 \gset
select t.ok((select reply_to = :r1 and reply_sender_id = :'wa'::uuid and reply_sender_name = 'Ann'
                and reply_preview = 'rally at 21:00' and not reply_deleted
               from public.get_messages(:'wg') where id = :r2), 'a reply carries a preview of the message it answers');
select public.send_message(:'wdm', 'other chat') as dm1 \gset
select t.raises(format('select public.send_message(%L, %L, p_reply_to => %s)', :'wg', 'x', :dm1), 'replying to is gone',
                'you cannot reply to a message from another chat');
reset role;
select set_config('request.jwt.claim.sub', :'wa', false);
set role authenticated;
select t.ok((select for_me = 1 and unread = 1 from public.my_conversations() where id = :'wg'::uuid),
            'a reply to you counts as meant for you');
select public.send_message(:'wg', null, 'art-1', 'Wolf', 'art here') as r3 \gset
reset role;
select set_config('request.jwt.claim.sub', :'wc', false);
set role authenticated;
select public.send_message(:'wg', 'love it', p_reply_to => :r3) as r4 \gset
select t.ok((select reply_preview = '🎨 Wolf' from public.get_messages(:'wg') where id = :r4), 'a reply to art shows the art''s name');
reset role;
select set_config('request.jwt.claim.sub', :'wa', false);
set role authenticated;
select public.delete_message(:r3);
select t.ok((select reply_deleted and reply_preview is null from public.get_messages(:'wg') where id = :r4),
            'when the original is deleted, the reply says so and shows nothing of it');
select t.raises(format('select public.send_message(%L, %L, p_reply_to => %s)', :'wg', 'x', :r3), 'replying to is gone',
                'no new replies to a deleted message');
reset role;

-- mentions and the calm count (carol opens the chat first: sending alone is not reading)
select set_config('request.jwt.claim.sub', :'wc', false);
set role authenticated;
select public.mark_read(:'wg');
reset role;
select set_config('request.jwt.claim.sub', :'wb', false);
set role authenticated;
select public.mark_read(:'wg');
select public.send_message(:'wg', 'hey @W_CAT and @w_out and @m_002 and @nobody and @w_ben, see @w_cat') as r5 \gset
select t.ok((select mentions = array[:'wc'::uuid] from public.get_messages(:'wg') where id = :r5),
            'only people in the chat are mentioned (not outsiders, unknown names or yourself), once each');
select public.send_message(:'wg', 'just chatting') as r6 \gset
reset role;
select set_config('request.jwt.claim.sub', :'wc', false);
set role authenticated;
select t.ok((select unread = 2 and for_me = 1 from public.my_conversations() where id = :'wg'::uuid),
            'group chatter is unread but only the mention is meant for you');
select my_last_read_at as before_read from public.my_conversations() where id = :'wg'::uuid \gset
select public.mark_read(:'wg');
select t.ok((select my_last_read_at > :'before_read'::timestamptz and for_me = 0 from public.my_conversations() where id = :'wg'::uuid),
            'your own read position moves when you read (and the count clears)');
reset role;
select set_config('request.jwt.claim.sub', :'wb', false);
set role authenticated;
select public.send_message(:'wdm', 'dm for ann') ;
reset role;
select set_config('request.jwt.claim.sub', :'wa', false);
set role authenticated;
select t.ok((select for_me = unread and unread >= 1 from public.my_conversations() where id = :'wdm'::uuid),
            'in a one-to-one chat everything is meant for you');
reset role;

-- send once (outbox)
select set_config('request.jwt.claim.sub', :'wb', false);
set role authenticated;
select public.send_message(:'wg', 'sent twice?', p_client_id => '11111111-2222-4333-8444-555555555555') as once1 \gset
select public.send_message(:'wg', 'sent twice?', p_client_id => '11111111-2222-4333-8444-555555555555') as once2 \gset
select t.ok(:once1 = :once2, 're-sending with the same id hands back the same message');
select t.ok((select count(*) = 1 from public.get_messages(:'wg') where body = 'sent twice?'), 'and it arrives only once');
select t.ok((select client_id = '11111111-2222-4333-8444-555555555555'::uuid from public.get_messages(:'wg') where id = :once1),
            'the sender sees their send-once id');
reset role;
select set_config('request.jwt.claim.sub', :'wc', false);
set role authenticated;
select t.ok((select client_id is null from public.get_messages(:'wg') where id = :once1), 'other members do not');
select public.send_message(:'wg', 'mine, same id', p_client_id => '11111111-2222-4333-8444-555555555555') as once3 \gset
select t.ok(:once3 <> :once1, 'someone else''s id never returns their message');
reset role;

-- pins
select set_config('request.jwt.claim.sub', :'wb', false);
set role authenticated;
select t.raises(format('select public.pin_message(%s)', :r1), 'owner or leaders', 'plain group members cannot pin');
reset role;
select set_config('request.jwt.claim.sub', :'wa', false);
set role authenticated;
select seq as r1_seq3 from public.get_messages(:'wg') where id = :r1 \gset
select public.pin_message(:r1);
select t.ok((select pinned_at is not null and pinned_by = :'wa'::uuid and seq > :r1_seq3 from public.get_messages(:'wg') where id = :r1),
            'the owner pins (and everyone''s screen catches up)');
select t.ok((select count(*) = 1 from public.get_pins(:'wg')), 'the pin list has it');
select t.ok((select pin_count = 1 from public.my_conversations() where id = :'wg'::uuid), 'the chats list counts pins');
select public.pin_message(:r1);
select t.ok((select count(*) = 1 from public.get_pins(:'wg')), 'pinning twice is harmless');
reset role;
update public.conversation_members set role = 'leader' where conversation_id = :'wg' and user_id = :'wb';
select set_config('request.jwt.claim.sub', :'wb', false);
set role authenticated;
select public.pin_message(:r2);
select t.ok((select count(*) = 2 from public.get_pins(:'wg')), 'leaders can pin too');
select public.pin_message(:r2, false);
select t.ok((select count(*) = 1 from public.get_pins(:'wg')), 'and unpin');
select public.send_message(:'wdm', 'pin me') as dmpin \gset
reset role;
select set_config('request.jwt.claim.sub', :'wa', false);
set role authenticated;
select public.pin_message(:dmpin);
select t.ok((select count(*) = 1 from public.get_pins(:'wdm')), 'in a one-to-one chat either person can pin');
reset role;
-- 20 at most
select set_config('t.wg', :'wg', false);
select set_config('request.jwt.claim.sub', :'wa', false);
set role authenticated;
do $$ declare i int; v bigint; begin
  for i in 1..19 loop
    v := public.send_message(current_setting('t.wg')::uuid, 'pin ' || i);
    perform public.pin_message(v);
  end loop;
end $$;
reset role;

select set_config('request.jwt.claim.sub', :'wa', false);
set role authenticated;
select t.ok((select count(*) = 20 from public.get_pins(:'wg')), 'twenty pins fit');
select public.send_message(:'wg', 'one too many') as pin21 \gset
select t.raises(format('select public.pin_message(%s)', :pin21), 'up to 20 pins', 'the 21st is refused');
-- deleting a pinned message takes its pin, reactions and mentions with it
select public.pin_message(:r1, false);
select public.send_message(:'wg', 'ping @w_cat') as r7 \gset
select public.pin_message(:r7);
reset role;
select set_config('request.jwt.claim.sub', :'wc', false);
set role authenticated;
select public.react(:r7, '👍');
reset role;
select set_config('request.jwt.claim.sub', :'wa', false);
set role authenticated;
select public.delete_message(:r7);
select t.ok((select pinned_at is null and mentions is null and reactions = '[]'::jsonb from public.get_messages(:'wg') where id = :r7),
            'a deleted message loses its pin, reactions and mentions');
select t.raises(format('select public.react(%s, %L)', :r7, '👍'), 'was deleted', 'nobody can react to a deleted message');
select t.raises(format('select public.pin_message(%s)', :r7), 'was deleted', 'or pin it');
reset role;
select t.ok((select count(*) = 0 from public.message_reactions where message_id = :r7), 'its reactions are gone from the database');
-- one-to-one rules: no reacting or pinning once you are no longer friends
delete from public.friendships where user_a = least(:'wa'::uuid, :'wb'::uuid) and user_b = greatest(:'wa'::uuid, :'wb'::uuid);
select set_config('request.jwt.claim.sub', :'wa', false);
set role authenticated;
select t.raises(format('select public.react(%s, %L)', :dmpin, '👍'), 'can''t message', 'no reacting in a chat with someone who is no longer a friend');
select t.raises(format('select public.pin_message(%s, false)', :dmpin), 'can''t message', 'or pinning');
reset role;
select set_config('request.jwt.claim.sub', :'wo', false);
set role authenticated;
select t.raises(format('select public.get_pins(%L)', :'wg'), 'not in this chat', 'outsiders cannot read pins');
select t.raises(format('select public.pin_message(%s)', :r1), 'not in this chat', 'or pin');
reset role;
select t.ok(not has_function_privilege('authenticated', 'public.chat_decorate(bigint[])', 'execute'), 'members cannot read messages by id behind the rules');
select t.ok(not has_function_privilege('authenticated', 'public.require_can_write(uuid,uuid)', 'execute'), 'members cannot call the write check directly');

\echo '# wave 0 review fixes'
-- change numbers are handed out under the chat's lock, held until commit
select set_config('request.jwt.claim.sub', :'wc', false);
begin;
set local role authenticated;
select public.react(:r1, '👍');
select t.ok((select count(*) = 1 from pg_locks where locktype = 'advisory' and objsubid = 1 and granted
               and pid = pg_backend_pid()
               and objid::bigint = (hashtext('chat:seq:' || :'wg') & 4294967295::bigint)),
            'a change number is given out under the chat''s lock, held until the change is committed');
rollback;
-- group codes only work while their maker is an admin and the group's owner or a leader
update public.profiles set is_admin = true where id = :'wa';
select set_config('request.jwt.claim.sub', :'wa', false);
set role authenticated;
select public.admin_create_invite('wolves', 7, 5, :'wg') as gi1 \gset
select public.admin_create_invite('plain', 7, 1) as pi1 \gset
reset role;
set role supabase_auth_admin;
select t.signup(gen_random_uuid(), 'w_join1', :'gi1');
reset role;
select t.ok((select count(*) = 1 from public.conversation_members m join public.profiles p on p.id = m.user_id
              where m.conversation_id = :'wg' and p.username = 'w_join1'), 'a group code works while its maker leads the group');
update public.profiles set is_admin = false where id = :'wa';
select t.ok((select count(*) = 2 from public.invites where code in (:'gi1', :'pi1') and revoked_at is not null),
            'demoting an admin cancels their unused codes');
update public.profiles set is_admin = true where id = :'wa';
select set_config('request.jwt.claim.sub', :'wa', false);
set role authenticated;
select public.admin_create_invite('wolves 2', 7, 5, :'wg') as gi2 \gset
select public.create_group('Short-lived', array[:'wc'::uuid]) as g3 \gset
select public.admin_create_invite('short', 7, 5, :'g3') as gi3 \gset
reset role;
update public.conversation_members set role = case when user_id = :'wa' then 'member' else role end where conversation_id = :'wg';
set role supabase_auth_admin;
select t.raises($$select t.signup(gen_random_uuid(), 'w_join2', '$$ || :'gi2' || $$')$$, 'not valid',
                'once its maker no longer leads the group, the group code stops working');
reset role;
delete from public.conversations where id = :'g3';
select t.ok((select revoked_at is not null from public.invites where code = :'gi3'), 'deleting a group cancels its codes (no silent plain invite)');
set role supabase_auth_admin;
select t.raises($$select t.signup(gen_random_uuid(), 'w_join3', '$$ || :'gi3' || $$')$$, 'not valid', 'so they cannot be used');
reset role;
update public.conversation_members set role = 'owner' where conversation_id = :'wg' and user_id = :'wa';
-- removing an account does not renumber (or signal) every message it ever sent
select seq as r4_seq from public.messages where id = :r4 \gset
select seq as wg_sig from public.chat_signals where conversation_id = :'wg' \gset
delete from auth.users where id = :'wc';
select t.ok((select seq = :r4_seq and sender_id is null from public.messages where id = :r4), 'a removed member''s old messages keep their change numbers');
select t.ok((select seq = :wg_sig from public.chat_signals where conversation_id = :'wg'), 'and the chat gets no flood of signals');
select set_config('request.jwt.claim.sub', :'wa', false);
set role authenticated;
select public.send_message(:'wg', 'still numbered') as r8 \gset
select t.ok((select seq > :wg_sig from public.get_messages(:'wg') where id = :r8), 'new messages still get new numbers');
reset role;

\echo '# wave 2, step 1: ranks (owner / leader / member), the group log'
\set ro '00000000-0000-4000-8000-0000000000e1'
\set rl '00000000-0000-4000-8000-0000000000e2'
\set rm '00000000-0000-4000-8000-0000000000e3'
\set rn '00000000-0000-4000-8000-0000000000e4'
\set rx '00000000-0000-4000-8000-0000000000e5'
insert into public.invites (code) values ('RANKS0A1'), ('RANKS0B1'), ('RANKS0C1'), ('RANKS0D1'), ('RANKS0E1');
set role supabase_auth_admin;
select t.signup(:'ro', 'r_owner', 'RANKS0A1', 'Olga');
select t.signup(:'rl', 'r_lead', 'RANKS0B1', 'Leo');
select t.signup(:'rm', 'r_mem', 'RANKS0C1', 'Mia');
select t.signup(:'rn', 'r_new', 'RANKS0D1', 'Ned');
select t.signup(:'rx', 'r_out', 'RANKS0E1');
reset role;
insert into public.friendships (user_a, user_b, requested_by, status)
select least(a, b), greatest(a, b), a, 'accepted'
  from (values (:'ro'::uuid, :'rl'::uuid), (:'ro'::uuid, :'rm'::uuid), (:'rl'::uuid, :'rn'::uuid), (:'rl'::uuid, :'rx'::uuid)) f (a, b);

select set_config('request.jwt.claim.sub', :'ro', false);
set role authenticated;
select public.create_group('Rank test', array[:'rl'::uuid, :'rm'::uuid]) as rg \gset
select public.send_message(:'rg', 'owner speaking') as o1 \gset
reset role;
select set_config('request.jwt.claim.sub', :'rm', false);
set role authenticated;
select public.send_message(:'rg', 'member speaking') as m1 \gset
select t.raises(format('select public.set_group_role(%L, %L, %L)', :'rg', :'rl', 'leader'), 'only the group''s owner', 'a member cannot hand out ranks');
select t.raises(format('select public.add_group_members(%L, array[%L::uuid])', :'rg', :'rn'), 'owner or leaders', 'a member cannot add people');
select t.raises(format('select public.delete_message(%s)', :o1), 'only delete your own', 'a member cannot delete someone else''s message');
reset role;

select set_config('request.jwt.claim.sub', :'ro', false);
set role authenticated;
select public.set_group_role(:'rg', :'rl', 'leader');
select t.ok((select role = 'leader' from public.conversation_people(:'rg') where user_id = :'rl'::uuid), 'the owner makes someone a leader');
select t.raises(format('select public.set_group_role(%L, %L, %L)', :'rg', :'ro', 'member'), 'own rank', 'nobody changes their own rank');
select t.raises(format('select public.set_group_role(%L, %L, %L)', :'rg', :'rx', 'leader'), 'not in this group', 'only people in the group get a rank');
select t.raises(format('select public.set_group_role(%L, %L, %L)', :'rg', :'rl', 'boss'), 'owner, leader or member', 'only the three ranks exist');
reset role;

select set_config('request.jwt.claim.sub', :'rl', false);
set role authenticated;
select public.add_group_members(:'rg', array[:'rn'::uuid]);
select t.ok((select count(*) = 1 from public.conversation_people(:'rg') where user_id = :'rn'::uuid), 'a leader adds a friend to the group');
select t.raises(format('select public.set_group_role(%L, %L, %L)', :'rg', :'rn', 'leader'), 'only the group''s owner', 'a leader cannot make leaders');
select public.delete_message(:m1);
select t.ok((select deleted_at is not null and body is null from public.get_messages(:'rg') where id = :m1), 'a leader deletes a member''s message');
select t.raises(format('select public.delete_message(%s)', :o1), 'only delete your own', 'but never the owner''s');
select t.raises(format('select public.remove_group_member(%L, %L)', :'rg', :'ro'), 'leader rank first', 'a leader cannot remove the owner');
select public.remove_group_member(:'rg', :'rn');
select t.ok((select count(*) = 0 from public.conversation_people(:'rg') where user_id = :'rn'::uuid), 'a leader removes a member');
select t.ok((select count(*) >= 3 from public.group_log_list(:'rg')), 'leaders can read the group log');
select t.ok((select detail = 'member speaking' and actor_username = 'r_lead' and target_username = 'r_mem'
               from public.group_log_list(:'rg') where action = 'delete'), 'a leader''s delete keeps the text in the log, with who did it');
select t.ok((select count(*) = 1 from public.group_log_list(:'rg') where action = 'add' and target_username = 'r_new'), 'adds are logged');
select t.ok((select count(*) = 1 from public.group_log_list(:'rg') where action = 'remove' and target_username = 'r_new'), 'removals are logged');
reset role;

select set_config('request.jwt.claim.sub', :'rm', false);
set role authenticated;
select t.raises(format('select * from public.group_log_list(%L)', :'rg'), 'owner or leaders', 'members cannot read the log');
select t.raises('select * from public.group_log', 'permission denied', 'nor the log table');
reset role;

-- a leader cannot touch another leader; the owner takes the rank away first
select set_config('request.jwt.claim.sub', :'ro', false);
set role authenticated;
select public.set_group_role(:'rg', :'rm', 'leader');
reset role;
select set_config('request.jwt.claim.sub', :'rl', false);
set role authenticated;
select public.send_message(:'rg', 'leader two speaking');
reset role;
select id as l2 from public.messages where body = 'leader two speaking' \gset
select set_config('request.jwt.claim.sub', :'rm', false);
set role authenticated;
select t.raises(format('select public.delete_message(%s)', :l2), 'only delete your own', 'a leader cannot delete another leader''s message');
select t.raises(format('select public.remove_group_member(%L, %L)', :'rg', :'rl'), 'leader rank first', 'nor remove another leader');
reset role;
select set_config('request.jwt.claim.sub', :'ro', false);
set role authenticated;
select t.raises(format('select public.remove_group_member(%L, %L)', :'rg', :'rm'), 'leader rank first', 'even the owner takes the rank away before removing a leader');
select public.set_group_role(:'rg', :'rm', 'member');
select public.remove_group_member(:'rg', :'rm');
select t.ok((select count(*) = 0 from public.conversation_people(:'rg') where user_id = :'rm'::uuid), 'then removes them');
-- hand-over: exactly one owner, the old one becomes a leader
select public.set_group_role(:'rg', :'rl', 'owner');
select t.ok((select string_agg(role, ',' order by role) = 'leader,owner' from public.conversation_people(:'rg')), 'hand-over: the old owner becomes a leader');
select t.ok((select user_id = :'rl'::uuid from public.conversation_people(:'rg') where role = 'owner'), 'and the new owner is who was chosen');
select t.raises(format('select public.set_group_role(%L, %L, %L)', :'rg', :'rl', 'member'), 'only the group''s owner', 'the old owner has no owner powers left');
reset role;
select t.raises(format('update public.conversation_members set role = %L where conversation_id = %L', 'owner', :'rg'), 'duplicate key', 'the database never allows two owners');
select t.ok((select count(*) = 1 from public.group_log where conversation_id = :'rg' and action = 'handover'), 'the hand-over is logged');
-- a removed account's messages can be cleaned up by leaders
select set_config('request.jwt.claim.sub', :'rl', false);
set role authenticated;
select t.ok(not has_function_privilege('authenticated', 'public.chat_soft_delete(bigint)', 'execute'), 'members cannot call the delete helper directly');
select t.ok(not has_function_privilege('authenticated', 'public.chat_log(uuid,uuid,text,uuid,text)', 'execute'), 'or write the log');
reset role;
-- admins can read any group's log (for escalations), without being in it
update public.profiles set is_admin = true where id = :'rx';
select set_config('request.jwt.claim.sub', :'rx', false);
set role authenticated;
select t.ok((select count(*) >= 5 from public.group_log_list(:'rg')), 'a site admin can read a group''s log');
reset role;
update public.profiles set is_admin = false where id = :'rx';

\echo '# wave 1 review fixes'
\set ba '00000000-0000-4000-8000-0000000000f1'
\set bb '00000000-0000-4000-8000-0000000000f2'
\set bc '00000000-0000-4000-8000-0000000000f3'
insert into public.invites (code) values ('FIXES0A1'), ('FIXES0B1'), ('FIXES0C1');
set role supabase_auth_admin;
select t.signup(:'ba', 'f_ann', 'FIXES0A1');
select t.signup(:'bb', 'f_bob', 'FIXES0B1');
select t.signup(:'bc', 'f_cat', 'FIXES0C1');
reset role;
insert into public.friendships (user_a, user_b, requested_by, status)
select least(a, b), greatest(a, b), a, 'accepted'
  from (values (:'bc'::uuid, :'ba'::uuid), (:'bc'::uuid, :'bb'::uuid)) f (a, b);
select set_config('request.jwt.claim.sub', :'bc', false);
set role authenticated;
select public.create_group('Fix test', array[:'ba'::uuid, :'bb'::uuid]) as fg \gset
reset role;
-- deleting a message refreshes the replies that quote it
select set_config('request.jwt.claim.sub', :'ba', false);
set role authenticated;
select public.send_message(:'fg', 'original text') as orig \gset
reset role;
select set_config('request.jwt.claim.sub', :'bb', false);
set role authenticated;
select public.send_message(:'fg', 'my answer', p_reply_to => :orig) as ans \gset
select seq as ans_seq from public.get_messages(:'fg') where id = :ans \gset
reset role;
select set_config('request.jwt.claim.sub', :'ba', false);
set role authenticated;
select public.delete_message(:orig);
select t.ok((select seq > :ans_seq and reply_deleted and reply_preview is null from public.get_messages(:'fg') where id = :ans),
            'deleting a message gives its replies a new change number, so phones drop the quoted text');
select t.ok((select count(*) = 1 from public.get_message_changes(:'fg', :ans_seq) where id = :ans), 'and the reply comes back as a change');
-- people you blocked do not light your badge, count as unread, or show their reactions to you
select public.send_message(:'fg', 'ann says hi') as hi \gset
select public.block_user(:'bb');
select public.mark_read(:'fg');
reset role;
select set_config('request.jwt.claim.sub', :'bb', false);
set role authenticated;
select public.send_message(:'fg', '@f_ann look at me', p_reply_to => :hi);
select public.react(:hi, '😂');
reset role;
select set_config('request.jwt.claim.sub', :'bc', false);
set role authenticated;
select public.react(:hi, '👍');
reset role;
select set_config('request.jwt.claim.sub', :'ba', false);
set role authenticated;
select t.ok((select for_me = 0 and unread = 0 from public.my_conversations() where id = :'fg'::uuid),
            'a blocked member''s @mention and reply do not count for you (or as unread)');
select t.ok((select reactions = '[{"e":"👍","n":1,"me":false}]'::jsonb from public.get_messages(:'fg') where id = :hi),
            'and their reactions are not shown to you (other people''s still are)');
reset role;
select set_config('request.jwt.claim.sub', :'bc', false);
set role authenticated;
select t.ok((select jsonb_array_length(reactions) = 2 from public.get_messages(:'fg') where id = :hi), 'people who did not block them still see both reactions');
select t.ok((select for_me = 0 and unread >= 1 from public.my_conversations() where id = :'fg'::uuid), 'and their messages still count as unread for others');
reset role;
-- the unread count uses an index on (chat, time)
select t.ok(exists (select 1 from pg_indexes where indexname = 'messages_conversation_created_idx'), 'unread counting has its index');

\echo '# wave 2, step 2: alliances, join links, waiting accounts, approvals'
\set ka '00000000-0000-4000-8000-0000000000a9'
\set k5 '00000000-0000-4000-8000-0000000000b9'
\set k4 '00000000-0000-4000-8000-0000000000c9'
\set km '00000000-0000-4000-8000-0000000000d9'
\set kx '00000000-0000-4000-8000-0000000000e9'
\set kw '00000000-0000-4000-8000-0000000000f9'
\set kv '00000000-0000-4000-8000-0000000000a8'
insert into public.invites (code) values ('ALLY00A1'), ('ALLY00B1'), ('ALLY00C1'), ('ALLY00D1'), ('ALLY00Z9');
set role supabase_auth_admin;
select t.signup(:'ka', 'k_boss', 'ALLY00A1', 'Kay Boss');
select t.signup(:'k4', 'k_four', 'ALLY00B1', 'Four');
select t.signup(:'km', 'k_member', 'ALLY00C1', 'Mem');
select t.signup(:'kx', 'k_other', 'ALLY00D1', 'Other');
reset role;
update public.profiles set is_admin = true where id = :'ka';

-- starting an alliance: one admin code, used by a new account
select set_config('request.jwt.claim.sub', :'km', false);
set role authenticated;
select t.raises($$select public.admin_create_alliance('Wolves', 'ICE', 1234)$$, 'admins only', 'only admins start alliances');
reset role;
select set_config('request.jwt.claim.sub', :'ka', false);
set role authenticated;
select public.admin_create_alliance('Wolves', 'iCe', 1234) as acode \gset
select t.raises($$select public.admin_create_alliance('Bad tag', 'TOOLONG')$$, '3 letters', 'a tag is 3 letters or numbers');
select t.ok((select count(*) = 1 from public.admin_list_alliances() where start_code = :'acode' and tag = 'iCe'),
            'the unused "New alliance" code is listed for the admin (tag kept as typed)');
select t.ok((select count(*) = 0 from public.admin_list_invites() where code = :'acode'), 'and is not mixed into the admin invite list');
reset role;
select * from public.chat_link_info(:'acode') \gset li_
select t.ok(:'li_kind' = 'alliance' and :'li_name' = 'Wolves', 'link info names the alliance a start code is for');
set role supabase_auth_admin;
select t.signup(:'k5', 'k_five', :'acode', 'Fiver');
reset role;
select c.id as ag from public.conversations c join public.conversation_members m on m.conversation_id = c.id
 where m.user_id = :'k5' and c.is_alliance \gset
select t.ok((select is_alliance and alliance_tag = 'iCe' and alliance_state = 1234 and name = 'Wolves' from public.conversations where id = :'ag'),
            'whoever uses the code gets a new alliance, with its name, tag and state');
select t.ok((select role = 'owner' from public.conversation_members where conversation_id = :'ag' and user_id = :'k5'), 'and is its R5');
select t.ok((select count(*) = 1 from public.conversation_members where conversation_id = :'ag'), 'the admin never joins it');
select set_config('request.jwt.claim.sub', :'ka', false);
set role authenticated;
select t.raises($$select public.admin_create_alliance('Wolves 2', 'ICE', 1234)$$, 'already uses that tag', 'two alliances in one state cannot share a tag');
select public.admin_create_alliance('Bears', null, null) as acode2 \gset
reset role;
select set_config('request.jwt.claim.sub', :'kx', false);
set role authenticated;
select t.ok((select status = 'owner' from public.request_join(:'acode2')), 'a signed-in member can use a start code too');
select t.raises(format('select * from public.request_join(%L)', :'acode2'), 'not valid', 'start codes work once');
reset role;

-- R5/R4 and the join link
insert into public.friendships (user_a, user_b, requested_by, status)
values (least(:'k5'::uuid, :'k4'::uuid), greatest(:'k5'::uuid, :'k4'::uuid), :'k5', 'accepted');
select set_config('request.jwt.claim.sub', :'k5', false);
set role authenticated;
select public.add_group_members(:'ag', array[:'k4'::uuid]);
select public.set_group_role(:'ag', :'k4', 'leader');
select public.make_join_link(:'ag', 100, 0, true) as jl1 \gset
reset role;
select set_config('request.jwt.claim.sub', :'k4', false);
set role authenticated;
select t.raises(format('select public.make_join_link(%L, 10, 1, false)', :'ag'), 'only the r5', 'an R4 cannot make a link without approval');
select public.make_join_link(:'ag', 100, 0, true) as jl \gset
select t.ok((select code = :'jl' and approval and expires_at is null and people = 100 from public.get_join_link(:'ag')),
            'an R4 makes the alliance''s link: approval on, until stopped');
reset role;
select t.ok((select revoked_at is not null from public.invites where code = :'jl1'), 'one live link per alliance: the old one stops');
select set_config('request.jwt.claim.sub', :'k5', false);
set role authenticated;
select t.raises(format('select public.make_join_link(%L, 21, 1, false)', :'ag'), 'at most 20 people', 'a link without approval: at most 20 people');
select t.raises(format('select public.make_join_link(%L, 20, 3, false)', :'ag'), '2 days', 'and at most 2 days');
select t.raises(format('select public.make_join_link(%L, 201, 7, true)', :'ag'), '1 to 200', 'any link is for 1 to 200 people');
reset role;
select set_config('request.jwt.claim.sub', :'km', false);
set role authenticated;
select t.raises(format('select * from public.get_join_link(%L)', :'ag'), 'owner or leaders', 'members don''t see the link controls');
reset role;
select t.ok((select approval and kind = 'join' and name = 'Wolves' and tag = 'iCe' from public.chat_link_info(:'jl')), 'link info for a live join link');
select t.ok((select count(*) = 0 from public.chat_link_info(:'jl1')), 'nothing for a stopped link');
select t.ok((select count(*) = 0 from public.chat_link_info('ALLY00Z9')), 'nothing for an unused admin invite (no group names leak)');
select t.ok((select count(*) = 0 from public.chat_link_info('NOPE9999')), 'nothing for an unknown code');
select t.ok(not has_function_privilege('anon', 'public.chat_link_info(text)', 'execute')
            and not has_function_privilege('authenticated', 'public.chat_link_info(text)', 'execute'), 'link info is for the server key only');
select t.ok(not has_function_privilege('authenticated', 'public.edge_hit(text,integer,interval)', 'execute')
            and not has_function_privilege('authenticated', 'public.chat_sweep()', 'execute'), 'so are the rate limits and the clean-up');

-- a new account from an approval link waits, with no rows anywhere
set role supabase_auth_admin;
select t.signup(:'kw', 'k_wait', :'jl', 'Waity');
reset role;
select t.ok((select pending from public.profiles where id = :'kw'), 'the new account is waiting');
select t.ok((select count(*) = 0 from public.conversation_members where user_id = :'kw'), 'it is in no chat');
select t.ok((select status = 'pending' from public.join_requests where user_id = :'kw' and conversation_id = :'ag'), 'its request waits');
select set_config('request.jwt.claim.sub', :'kw', false);
set role authenticated;
select t.ok((select pending from public.my_profile()), 'it can read that it is waiting');
select t.ok((select status = 'pending' and name = 'Wolves' from public.my_join_requests()), 'and for which alliance');
select t.ok((select count(*) = 0 from public.my_conversations()), 'no chats');
select t.ok((select count(*) = 0 from public.messages), 'no messages');
select t.ok((select count(*) = 0 from public.chat_signals), 'no live signals');
select t.ok((select count(*) = 1 from public.profiles), 'only its own profile');
select t.raises(format('select * from public.get_messages(%L)', :'ag'), 'not in this chat', 'it cannot read the alliance''s messages');
select t.raises($$select public.send_friend_request('k_five')$$, 'waiting for an r5/r4', 'it cannot add friends');
select t.raises($$select public.create_group('x', array[]::uuid[])$$, 'waiting for an r5/r4', 'or make groups');
select public.set_display_name('Waity Fixed');
select t.ok((select display_name = 'Waity Fixed' from public.my_profile()), 'it can fix its in-game name');
reset role;
select t.raises(format('insert into public.friendships (user_a, user_b, requested_by, status) values (least(%L::uuid, %L::uuid), greatest(%L::uuid, %L::uuid), %L, %L)',
                       :'kw', :'kx', :'kw', :'kx', :'kx', 'accepted'), 'waiting for an r5/r4', 'the database itself refuses friendships for waiting accounts');
select set_config('request.jwt.claim.sub', :'kx', false);
set role authenticated;
select t.ok(public.send_friend_request('k_wait') = 'not_found', 'nobody can find a waiting account by username');
reset role;
select set_config('request.jwt.claim.sub', :'k5', false);
set role authenticated;
select t.ok((select pending_requests = 1 from public.my_conversations() where id = :'ag'::uuid), 'the R5 sees 1 waiting in the chats list');
select t.ok((select count(*) = 1 and bool_and(status = 'pending') from public.group_join_requests(:'ag')), 'and in the requests list');
select t.ok((select waiting = 1 from public.get_join_link(:'ag')), 'and on the link');
-- decline, then "let in after all"
select t.ok(public.decide_join_requests(:'ag', array[:'kw'::uuid], false) = 1, 'decline');
reset role;
select set_config('request.jwt.claim.sub', :'kw', false);
set role authenticated;
select t.ok((select status = 'declined' from public.my_join_requests()), 'the person sees "not accepted"');
select t.raises(format('select * from public.request_join(%L)', :'jl'), 'said no', 'and can''t just ask again for 14 days');
reset role;
select set_config('request.jwt.claim.sub', :'k4', false);
set role authenticated;
select t.ok(public.decide_join_requests(:'ag', array[:'kw'::uuid], true) = 1, 'an R4 lets them in after all');
reset role;
select t.ok((select not pending from public.profiles where id = :'kw'), 'the account is a normal member now');
select t.ok((select role = 'member' from public.conversation_members where conversation_id = :'ag' and user_id = :'kw'), 'in the alliance');
select t.ok((select count(*) = 2 from public.group_log where conversation_id = :'ag' and action in ('approve', 'decline')), 'both decisions are logged');

-- signed-in members: request, waiting, no second seat; approve all
select use_count as seats_before from public.invites where code = :'jl' \gset
select set_config('request.jwt.claim.sub', :'km', false);
set role authenticated;
select t.ok((select status = 'waiting' from public.request_join(:'jl')), 'a member asks to join');
select t.ok((select status = 'waiting' from public.request_join(:'jl')), 'asking twice is harmless');
reset role;
select t.ok((select use_count = :seats_before + 1 from public.invites where code = :'jl'), 'and uses one seat, not two');
select set_config('request.jwt.claim.sub', :'km', false);
set role authenticated;
select public.cancel_join_request(:'ag');
select t.ok((select count(*) = 0 from public.my_join_requests()), 'a request can be cancelled');
select t.ok((select status = 'waiting' from public.request_join(:'jl')), 'and made again');
reset role;
select t.ok((select use_count = :seats_before + 1 from public.invites where code = :'jl'), 'still one seat for that person');
set role supabase_auth_admin;
select t.signup(:'kv', 'k_wait2', :'jl', 'Second');
reset role;
select set_config('request.jwt.claim.sub', :'k5', false);
set role authenticated;
select t.ok(public.decide_join_requests(:'ag', null, true) = 2, 'Approve all lets everyone waiting in');
reset role;
select t.ok((select count(*) = 2 from public.conversation_members where conversation_id = :'ag' and user_id in (:'km', :'kv')), 'both are in');
select set_config('request.jwt.claim.sub', :'km', false);
set role authenticated;
select t.ok((select status = 'member' and conversation_id = :'ag'::uuid from public.request_join(:'jl')), 'a member using the link again just opens the alliance');
reset role;

-- removed people and links without approval
select set_config('request.jwt.claim.sub', :'k4', false);
set role authenticated;
select public.remove_group_member(:'ag', :'km');
reset role;
select set_config('request.jwt.claim.sub', :'kx', false);
set role authenticated;
select t.ok((select status = 'waiting' from public.request_join(:'jl')), 'someone waiting on the approval link…');
reset role;
select set_config('request.jwt.claim.sub', :'k5', false);
set role authenticated;
select public.make_join_link(:'ag', 5, 1, false) as open1 \gset
reset role;
select set_config('request.jwt.claim.sub', :'km', false);
set role authenticated;
select t.raises(format('select * from public.request_join(%L)', :'open1'), 'let you back in', 'a removed person can''t walk back in through a link without approval');
reset role;
select set_config('request.jwt.claim.sub', :'kx', false);
set role authenticated;
select t.ok((select status = 'member' from public.request_join(:'open1')), '…walks straight in with a link without approval');
reset role;
select t.ok((select status = 'approved' from public.join_requests where conversation_id = :'ag' and user_id = :'kx'), 'and is no longer waiting');
select set_config('request.jwt.claim.sub', :'k5', false);
set role authenticated;
select public.make_join_link(:'ag', 100, 7, true) as jl2 \gset
reset role;
select set_config('request.jwt.claim.sub', :'km', false);
set role authenticated;
select t.ok((select status = 'waiting' from public.request_join(:'jl2')), 'with approval, a removed person may ask');
reset role;
select set_config('request.jwt.claim.sub', :'k5', false);
set role authenticated;
select t.ok((select removed_at is not null and removed_by_name = 'Four' from public.group_join_requests(:'ag') where user_id = :'km'::uuid),
            'and the R5/R4 see who removed them and when');
reset role;

-- the R5 hands over before leaving; an R5 who vanishes anyway is flagged
select set_config('request.jwt.claim.sub', :'k5', false);
set role authenticated;
select t.raises(format('select public.leave_conversation(%L)', :'ag'), 'hand the alliance over first', 'the R5 cannot just leave');
reset role;
delete from auth.users where id = :'k5';
select t.ok((select owner_changed_auto_at is not null from public.conversations where id = :'ag'), 'an R5 who vanishes leaves the alliance flagged for the admins');
select t.ok((select role = 'owner' from public.conversation_members where conversation_id = :'ag' and user_id = :'k4'), 'the R4 became R5');
select set_config('request.jwt.claim.sub', :'ka', false);
set role authenticated;
select public.admin_set_owner(:'ag', :'kw');
select t.ok((select count(*) >= 1 from public.group_log_list(:'ag')), 'admins read the alliance log');
select t.ok((select count(*) = 0 from public.conversation_members where conversation_id = :'ag'), 'but not who is in it (they are not a member)');
reset role;
select t.ok((select role = 'owner' from public.conversation_members where conversation_id = :'ag' and user_id = :'kw'), 'an admin can set the R5');
select t.ok((select role = 'leader' from public.conversation_members where conversation_id = :'ag' and user_id = :'k4'), 'the old R5 becomes an R4');
select t.ok((select owner_changed_auto_at is null from public.conversations where id = :'ag'), 'and the flag clears');

-- kinds stay apart: demoting an admin who leads an alliance keeps the alliance's link
update public.profiles set is_admin = true where id = :'k4';
select set_config('request.jwt.claim.sub', :'k4', false);
set role authenticated;
select public.make_join_link(:'ag', 50, 0, true) as jl3 \gset
reset role;
update public.profiles set is_admin = false where id = :'k4';
select t.ok((select revoked_at is null from public.invites where code = :'jl3'), 'an alliance link survives its maker losing site-admin rights');

-- clean-up: waiting accounts nobody let in delete themselves
\set kz '00000000-0000-4000-8000-0000000000aa'
set role supabase_auth_admin;
select t.signup(:'kz', 'k_spam', :'jl3', 'Spammer');
reset role;
select set_config('request.jwt.claim.sub', :'k4', false);
set role authenticated;
select public.decide_join_requests(:'ag', array[:'kz'::uuid], false);
reset role;
update public.profiles set created_at = now() - interval '20 days' where id in (:'kz', :'kw');
update public.join_requests set decided_at = now() - interval '8 days' where user_id = :'kz';
select public.chat_sweep();
select t.ok((select count(*) = 1 from auth.users where id = :'kz'), 'a declined waiting account is kept while the decline can still be undone (14 days)');
update public.join_requests set decided_at = now() - interval '15 days' where user_id = :'kz';
select t.ok(public.chat_sweep() >= 1, 'the clean-up removes declined waiting accounts after 14 days');
select t.ok((select count(*) = 0 from auth.users where id = :'kz'), 'the login is gone too');
select t.ok((select count(*) = 1 from public.profiles where id = :'kw'), 'normal members are never touched');

-- the waiting cap per link
select set_config('request.jwt.claim.sub', :'k4', false);
set role authenticated;
select public.make_join_link(:'ag', 200, 0, true) as capl \gset
reset role;
select set_config('t.capl', :'capl', false);
set role supabase_auth_admin;
do $$ declare i int; begin
  for i in 1..20 loop perform t.signup(gen_random_uuid(), 'k_cap' || i, current_setting('t.capl')); end loop;
end $$;
select t.raises($$select t.signup(gen_random_uuid(), 'k_cap21', current_setting('t.capl'))$$, 'many people waiting', 'at most 20 people wait on one link');
reset role;

-- names
select set_config('request.jwt.claim.sub', :'kx', false);
set role authenticated;
select t.raises($$select public.set_display_name('Frostline Admin')$$, 'isn''t allowed', 'members can''t call themselves admin');
select public.set_display_name(E'[ICE] Wolf\u200B\u202E ✓');
select t.ok((select display_name = 'Wolf' from public.my_profile()), 'tags, invisible characters and ticks are taken out of names');
reset role;
select set_config('request.jwt.claim.sub', :'ka', false);
set role authenticated;
select public.set_display_name('Frostline Admin');
select t.ok((select display_name = 'Frostline Admin' from public.my_profile()), 'admins may');
reset role;

-- live signals: reactions don't move the list number; new messages do
select set_config('request.jwt.claim.sub', :'kw', false);
set role authenticated;
select public.send_message(:'ag', 'signal test') as sigm \gset
reset role;
select msg_seq as ms1 from public.chat_signals where conversation_id = :'ag' \gset
select set_config('request.jwt.claim.sub', :'k4', false);
set role authenticated;
select public.react(:sigm, '👍');
reset role;
select t.ok((select msg_seq = :ms1 and seq > :ms1 from public.chat_signals where conversation_id = :'ag'), 'a reaction moves the change number, not the list number');
select set_config('request.jwt.claim.sub', :'k4', false);
set role authenticated;
select public.send_message(:'ag', 'another');
reset role;
select t.ok((select msg_seq > :ms1 from public.chat_signals where conversation_id = :'ag'), 'a new message moves both');
select people_changed_at as pc1 from public.conversations where id = :'ag' \gset
select set_config('request.jwt.claim.sub', :'kw', false);
set role authenticated;
select public.set_group_role(:'ag', :'kv', 'leader');
reset role;
select t.ok((select people_changed_at > :'pc1'::timestamptz from public.conversations where id = :'ag'), 'a rank change marks the people as changed');

-- admin: stop an alliance
select set_config('request.jwt.claim.sub', :'ka', false);
set role authenticated;
select public.admin_stop_alliance(:'ag');
reset role;
select t.ok((select not is_alliance from public.conversations where id = :'ag'), 'an admin can stop an alliance (the group stays)');
select t.ok((select count(*) = 0 from public.invites where group_id = :'ag' and kind = 'join' and revoked_at is null), 'its links stop');
select t.ok((select count(*) = 0 from public.join_requests where conversation_id = :'ag' and status = 'pending'), 'and nobody is left waiting');

\echo '# wave 2, step 2: review fixes'
\set o5 '00000000-0000-4000-8000-0000000001a1'
\set o4 '00000000-0000-4000-8000-0000000001a2'
\set p1 '00000000-0000-4000-8000-0000000001a3'
\set p2 '00000000-0000-4000-8000-0000000001a4'
\set p3 '00000000-0000-4000-8000-0000000001a5'
\set p4 '00000000-0000-4000-8000-0000000001a6'
\set p5 '00000000-0000-4000-8000-0000000001a7'
select set_config('request.jwt.claim.sub', :'ka', false);
set role authenticated;
select public.admin_create_alliance('Owls', 'OWL', 77) as ocode \gset
select public.admin_create_alliance('Late Owls', 'LTO', 78) as ocode2 \gset
reset role;
insert into public.invites (code) values ('OWLS00A1');
set role supabase_auth_admin;
select t.signup(:'o5', 'o_five', :'ocode', 'Owl Five');
select t.signup(:'o4', 'o_four', 'OWLS00A1', 'Owl Four');
select t.raises($$select t.signup(gen_random_uuid(), 'frostline_boss', 'OWLS00A1')$$, 'isn''t allowed', 'new sign-in names can''t use the reserved words either');
reset role;
select c.id as og from public.conversations c join public.conversation_members m on m.conversation_id = c.id
 where m.user_id = :'o5' and c.is_alliance \gset
insert into public.friendships (user_a, user_b, requested_by, status)
values (least(:'o5'::uuid, :'o4'::uuid), greatest(:'o5'::uuid, :'o4'::uuid), :'o5', 'accepted');
select set_config('request.jwt.claim.sub', :'o5', false);
set role authenticated;
select public.add_group_members(:'og', array[:'o4'::uuid]);
select public.set_group_role(:'og', :'o4', 'leader');
select public.make_join_link(:'og', 100, 0, true) as ol \gset
reset role;
set role supabase_auth_admin;
select t.signup(:'p1', 'o_p1', :'ol', 'P One');
select t.signup(:'p2', 'o_p2', :'ol', 'P Two');
reset role;

-- "Let all in" never lets in the declined
select set_config('request.jwt.claim.sub', :'o4', false);
set role authenticated;
select public.decide_join_requests(:'og', array[:'p1'::uuid], false);
select t.ok(public.decide_join_requests(:'og', null, true) = 1, '"let all in" lets in only the people waiting');
reset role;
select t.ok((select count(*) = 0 from public.conversation_members where conversation_id = :'og' and user_id = :'p1'), 'not the one declined');
select t.ok((select status = 'declined' from public.join_requests where conversation_id = :'og' and user_id = :'p1'), 'who stays declined');
select set_config('request.jwt.claim.sub', :'o4', false);
set role authenticated;
select t.ok(public.decide_join_requests(:'og', array[:'p1'::uuid], true) = 1, 'a declined person is let in when picked by name');
reset role;
select t.ok((select count(*) = 1 from public.conversation_members where conversation_id = :'og' and user_id = :'p1'), 'and is in');

-- letting in someone already in marks their request done; approval clears "removed"
insert into public.join_requests (conversation_id, user_id, status) values (:'og', :'o4', 'pending');
select set_config('request.jwt.claim.sub', :'o5', false);
set role authenticated;
select t.ok(public.decide_join_requests(:'og', array[:'o4'::uuid], true) = 1, 'approving someone already in works');
reset role;
select t.ok((select status = 'approved' from public.join_requests where conversation_id = :'og' and user_id = :'o4'), 'and their request is done (not left waiting)');
select set_config('request.jwt.claim.sub', :'o4', false);
set role authenticated;
select public.remove_group_member(:'og', :'p2');
reset role;
select t.ok((select removed_at is not null from public.join_requests where conversation_id = :'og' and user_id = :'p2'), 'a removed person is marked');
select set_config('request.jwt.claim.sub', :'p2', false);
set role authenticated;
select t.ok((select status = 'waiting' from public.request_join(:'ol')), 'asks again with the approval link');
reset role;
select set_config('request.jwt.claim.sub', :'o4', false);
set role authenticated;
select public.decide_join_requests(:'og', array[:'p2'::uuid], true);
reset role;
select t.ok((select removed_at is null and removed_by is null from public.join_requests where conversation_id = :'og' and user_id = :'p2'),
            'being let in again clears the "removed" mark');

-- a nearly full alliance: as many as fit are let in, the rest keep waiting
set role supabase_auth_admin;
select t.signup(:'p3', 'o_p3', :'ol', 'P Three');
select t.signup(:'p4', 'o_p4', :'ol', 'P Four');
reset role;
select count(*) + 1 as cap_now from public.conversation_members where conversation_id = :'og' \gset
select set_config('t.cap', :'cap_now', false);
do $$ begin execute format('create or replace function public.chat_group_cap() returns int language sql immutable set search_path = %L as %L', '', 'select ' || current_setting('t.cap')); end $$;
select set_config('request.jwt.claim.sub', :'o5', false);
set role authenticated;
select t.ok(public.decide_join_requests(:'og', null, true) = 1, 'a nearly full alliance lets in the ones who fit');
select t.raises(format('select public.decide_join_requests(%L, null, true)', :'og'), 'full', 'and says so when nobody fits');
reset role;
select t.ok((select count(*) = 1 from public.join_requests where conversation_id = :'og' and status = 'pending'), 'the rest keep waiting');
create or replace function public.chat_group_cap() returns int language sql immutable set search_path = '' as $$ select 200 $$;

-- a link without approval stops looking live when its maker is no longer the R5
select set_config('request.jwt.claim.sub', :'o5', false);
set role authenticated;
select public.make_join_link(:'og', 5, 1, false) as oopen \gset
select t.ok((select count(*) = 1 from public.get_join_link(:'og')), 'the R5''s link without approval is shown');
select public.set_group_role(:'og', :'o4', 'owner');
reset role;
select set_config('request.jwt.claim.sub', :'o4', false);
set role authenticated;
select t.ok((select count(*) = 0 from public.get_join_link(:'og')), 'after a hand-over the old R5''s link without approval is no longer shown');
reset role;
select set_config('request.jwt.claim.sub', :'ka', false);
set role authenticated;
select t.ok((select not link_live from public.admin_list_alliances() where id = :'og'::uuid), 'nor counted live for the admins');
-- admin tools: groups only
reset role;
insert into public.friendships (user_a, user_b, requested_by, status)
values (least(:'ka'::uuid, :'o5'::uuid), greatest(:'ka'::uuid, :'o5'::uuid), :'ka', 'accepted') on conflict do nothing;
select set_config('request.jwt.claim.sub', :'ka', false);
set role authenticated;
select public.start_dm(:'o5') as admdm \gset
select t.raises(format('select public.admin_set_owner(%L, %L)', :'admdm', :'o5'), 'not a group', 'admins can''t set an owner on a one-to-one chat');
select t.raises(format('select public.admin_remove_from_group(%L, %L)', :'admdm', :'o5'), 'not a group', 'or remove people from one');
select public.create_group('Plain', array[:'o5'::uuid]) as plaing \gset
select t.raises(format('select public.admin_stop_alliance(%L)', :'plaing'), 'not an alliance', '"stop alliance" needs an alliance');
reset role;

-- a "New alliance" code still works when its tag was taken meanwhile
select set_config('request.jwt.claim.sub', :'o4', false);
set role authenticated;
select public.set_alliance_tag(:'og', 'LTO', 78);
reset role;
set role supabase_auth_admin;
select t.signup(:'p5', 'o_p5', :'ocode2', 'Late');
reset role;
select t.ok((select alliance_tag is null and name = 'Late Owls' from public.conversations c join public.conversation_members m on m.conversation_id = c.id
             where m.user_id = :'p5' and c.is_alliance), 'a start code whose tag was taken meanwhile starts the alliance without a tag');

-- a waiting account that starts an alliance stops waiting for any other
\set pw '00000000-0000-4000-8000-0000000001a8'
select set_config('request.jwt.claim.sub', :'o4', false);
set role authenticated;
select public.make_join_link(:'og', 100, 0, true) as ol2 \gset
reset role;
set role supabase_auth_admin;
select t.signup(:'pw', 'o_pw', :'ol2', 'Waits');
reset role;
select set_config('request.jwt.claim.sub', :'ka', false);
set role authenticated;
select public.admin_create_alliance('Third Owls') as ocode3 \gset
reset role;
select set_config('request.jwt.claim.sub', :'pw', false);
set role authenticated;
select t.ok((select status = 'owner' from public.request_join(:'ocode3')), 'a waiting account can start an alliance');
reset role;
select t.ok((select not pending from public.profiles where id = :'pw'), 'it is no longer waiting');
select t.ok((select count(*) = 0 from public.join_requests where user_id = :'pw' and status = 'pending'), 'and its old request is gone');

-- names: look-alike ticks, check boxes, fillers, nested tags
select set_config('request.jwt.claim.sub', :'p1', false);
set role authenticated;
select t.raises(format('select public.set_display_name(%L)', 'ad' || chr(12644) || 'min'), 'isn''t allowed', 'a blank filler can''t hide a reserved word');
select public.set_display_name('[A] [B] ' || chr(12304) || 'ICE' || chr(12305) || 'Wolf ' || chr(128504) || chr(10004) || chr(65039));
select t.ok((select display_name = 'Wolf' from public.my_profile()), 'nested tags, other ticks and emoji variation marks come out');
select public.set_display_name('김철수 ' || chr(10240) || chr(12644));
select t.ok((select display_name = '김철수' from public.my_profile()), 'braille blanks and Hangul fillers come out; real names stay');
reset role;

\echo '# wave 2, step 3: announcements, who can write, seen by'
\set an5  '00000000-0000-4000-8000-0000000002a1'
\set an4  '00000000-0000-4000-8000-0000000002a2'
\set an4b '00000000-0000-4000-8000-0000000002a3'
\set anm  '00000000-0000-4000-8000-0000000002a4'
\set anl  '00000000-0000-4000-8000-0000000002a5'
\set anx  '00000000-0000-4000-8000-0000000002a6'
insert into public.invites (code) values ('ANNCE0A1'), ('ANNCE0B1'), ('ANNCE0C1'), ('ANNCE0D1'), ('ANNCE0E1'), ('ANNCE0F1');
set role supabase_auth_admin;
select t.signup(:'an5', 'n_owner', 'ANNCE0A1', 'Nora');
select t.signup(:'an4', 'n_lead', 'ANNCE0B1', 'Leif');
select t.signup(:'an4b', 'n_lead2', 'ANNCE0C1', 'Lena');
select t.signup(:'anm', 'n_mem', 'ANNCE0D1', 'Max');
select t.signup(:'anl', 'n_late', 'ANNCE0E1', 'Lars');
select t.signup(:'anx', 'n_out', 'ANNCE0F1', 'Olga');
reset role;
insert into public.friendships (user_a, user_b, requested_by, status)
select least(:'an5'::uuid, f), greatest(:'an5'::uuid, f), :'an5', 'accepted'
  from unnest(array[:'an4'::uuid, :'an4b'::uuid, :'anm'::uuid, :'anl'::uuid]) f;

-- shapes
select t.ok(pg_get_function_result(p) like '%client_id uuid, announced_at timestamp with time zone, announced_by uuid, card_kind text, card_id bigint)',
            'the message readers have announced_at, announced_by (then the poll step''s card_kind, card_id): ' || p)
  from unnest(array['public.get_messages(uuid,bigint,integer)', 'public.get_message_changes(uuid,bigint,integer)',
                    'public.get_pins(uuid)', 'public.get_announcements(uuid)', 'public.chat_decorate(bigint[])']::regprocedure[]) p;
select t.ok(pg_get_function_result('public.my_conversations()'::regprocedure)
              like '%pending_requests integer, leaders_only boolean, new_announcements integer, last_announced_at timestamp with time zone, gift_pending integer)',
            'the chats list has leaders_only, new_announcements, last_announced_at (then the gift step''s gift_pending)');
select t.ok(pg_get_function_result('public.announcement_seen(bigint)'::regprocedure)
              = 'TABLE(user_id uuid, username text, display_name text, role text, seen boolean)'
            and pg_get_function_result('public.announcement_seen(bigint)'::regprocedure) not like '%timestamp%',
            'Seen by returns names and a seen flag, never times');

select set_config('request.jwt.claim.sub', :'an5', false);
set role authenticated;
select public.create_group('Announce test', array[:'an4'::uuid, :'an4b'::uuid, :'anm'::uuid]) as ang \gset
select public.set_group_role(:'ang', :'an4', 'leader');
select public.set_group_role(:'ang', :'an4b', 'leader');
select public.start_dm(:'anm') as andm \gset
select t.ok((select count(*) = 0 from public.get_announcements(:'ang')), 'no announcements yet');
reset role;

-- a member cannot announce
select set_config('request.jwt.claim.sub', :'anm', false);
set role authenticated;
select public.send_message(:'ang', 'member news') as am1 \gset
select t.raises(format('select public.announce_message(%s)', :am1), 'owner or leaders can announce', 'a member cannot announce');
reset role;

-- a leader announces a member's message
select seq as am1_seq from public.messages where id = :am1 \gset
select seq as g_seq, msg_seq as g_msg from public.chat_signals where conversation_id = :'ang' \gset
select last_message_at as g_lma from public.conversations where id = :'ang' \gset
select set_config('request.jwt.claim.sub', :'an4', false);
set role authenticated;
select public.announce_message(:am1);
select t.ok((select m.announced_at is not null and m.announced_by = :'an4'::uuid and m.seq > :am1_seq
               from public.get_messages(:'ang') m where m.id = :am1),
            'a leader announced the member''s message: announced_at, announced_by and a higher change number');
select t.ok((select count(*) = 1 from public.get_message_changes(:'ang', :am1_seq) m where m.id = :am1 and m.announced_at is not null),
            'the change feed carries the announcement');
select t.ok((select count(*) = 1 from public.get_announcements(:'ang') m where m.id = :am1), 'it is listed as an announcement');
reset role;
select t.ok((select msg_seq > :g_msg from public.chat_signals where conversation_id = :'ang'),
            'announcing reaches every phone and refreshes the chats list (msg_seq moved)');
select t.ok((select last_message_at = :'g_lma'::timestamptz from public.conversations where id = :'ang'),
            'announcing does not reorder the chats list');

-- for you: not the sender, not the announcer; the owner yes
select set_config('request.jwt.claim.sub', :'anm', false);
select t.ok((select for_me = 0 and new_announcements = 0 from public.my_conversations() where id = :'ang'),
            'the sender of an announced message gets nothing for it');
select set_config('request.jwt.claim.sub', :'an4', false);
select t.ok((select for_me = 0 and new_announcements = 0 from public.my_conversations() where id = :'ang'),
            'nor does the announcer');
select set_config('request.jwt.claim.sub', :'an5', false);
select t.ok((select for_me = 1 and new_announcements = 1
                    and last_announced_at = (select announced_at from public.messages where id = :am1)
               from public.my_conversations() where id = :'ang'),
            'an announcement counts for you');

-- people you blocked do not light your count (they still show as announcements)
select set_config('request.jwt.claim.sub', :'an4b', false);
select new_announcements as bl0, for_me as bl_for0 from public.my_conversations() where id = :'ang' \gset
insert into public.blocks (blocker, blocked) values (:'an4b', :'anm');
select t.ok((select new_announcements = :bl0 - 1 and for_me = :bl_for0 - 1 from public.my_conversations() where id = :'ang'),
            'an announcement from someone you blocked does not count for you');
delete from public.blocks where blocker = :'an4b' and blocked = :'anm';
select t.ok((select new_announcements = :bl0 and for_me = :bl_for0 from public.my_conversations() where id = :'ang'), 'and counts again when unblocked');

-- Seen by: owner and leaders only
set role authenticated;
select t.ok((select count(*) = 0 from public.my_conversations() where id = :'andm' and (new_announcements <> 0 or leaders_only)),
            'a one-to-one chat has no announcements');
reset role;
select set_config('request.jwt.claim.sub', :'an4', false);
set role authenticated;
select t.ok((select count(*) = 2 and bool_and(not seen) and bool_and(user_id in (:'an5'::uuid, :'an4b'::uuid))
               from public.announcement_seen(:am1)),
            'Seen by lists the owner and the other leader (not seen yet), not the sender or the announcer');
reset role;
select set_config('request.jwt.claim.sub', :'anm', false);
set role authenticated;
select t.raises(format('select * from public.announcement_seen(%s)', :am1), 'owner or leaders', 'a member cannot see who has seen it');
reset role;
select set_config('request.jwt.claim.sub', :'an5', false);
set role authenticated;
select public.mark_read(:'ang');
reset role;
select set_config('request.jwt.claim.sub', :'an4', false);
set role authenticated;
select t.ok((select seen from public.announcement_seen(:am1) where user_id = :'an5'::uuid)
            and (select not seen from public.announcement_seen(:am1) where user_id = :'an4b'::uuid),
            'after the owner opens the chat: seen for the owner, not for the other leader');
reset role;
select set_config('request.jwt.claim.sub', :'an5', false);
select t.ok((select for_me = 0 and new_announcements = 0 from public.my_conversations() where id = :'ang'), 'and the owner''s count is cleared');

-- seen counts are never pushed live
select seq as sg1 from public.chat_signals where conversation_id = :'ang' \gset
select set_config('request.jwt.claim.sub', :'anm', false);
set role authenticated;
select public.mark_read(:'ang');
reset role;
select t.ok((select seq = :sg1 from public.chat_signals where conversation_id = :'ang'), 'opening the chat sends no signal (Seen by is never pushed live)');

-- an old message announced later counts for you, not as unread
select set_config('request.jwt.claim.sub', :'an5', false);
set role authenticated;
select public.send_message(:'ang', 'old news') as am2 \gset
reset role;
select set_config('request.jwt.claim.sub', :'anm', false);
set role authenticated;
select public.mark_read(:'ang');
reset role;
select set_config('request.jwt.claim.sub', :'an4', false);
set role authenticated;
select public.announce_message(:am2);
reset role;
select set_config('request.jwt.claim.sub', :'anm', false);
select t.ok((select for_me = 1 and unread = 0 and new_announcements = 1 from public.my_conversations() where id = :'ang'),
            'announced later counts for you, not as unread');
set role authenticated;
select set_config('request.jwt.claim.sub', :'an4', false);
select t.ok((select count(*) = 2 and bool_and(not seen) and bool_and(user_id in (:'anm'::uuid, :'an4b'::uuid)) from public.announcement_seen(:am2)),
            'someone who opened the chat before it was announced has not seen the announcement');
reset role;

-- counted once
select set_config('request.jwt.claim.sub', :'an5', false);
set role authenticated;
select public.send_message(:'ang', '@n_mem rally') as am3 \gset
reset role;
select set_config('request.jwt.claim.sub', :'an4', false);
set role authenticated;
select public.announce_message(:am3);
reset role;
select set_config('request.jwt.claim.sub', :'anm', false);
select t.ok((select for_me = 2 and new_announcements = 2 and unread = 1 from public.my_conversations() where id = :'ang'),
            'a mention that is also an announcement counts once');

-- undo rules
select set_config('request.jwt.claim.sub', :'an4b', false);
set role authenticated;
select t.raises(format('select public.announce_message(%s, false)', :am3), 'only undo your own', 'a leader cannot undo another leader''s announcement');
reset role;
select seq as am3_seq from public.messages where id = :am3 \gset
select msg_seq as g_msg2 from public.chat_signals where conversation_id = :'ang' \gset
select set_config('request.jwt.claim.sub', :'an4', false);
set role authenticated;
select public.announce_message(:am3, false);
reset role;
select t.ok((select announced_at is null and announced_by is null and seq > :am3_seq from public.messages where id = :am3),
            'the leader undid their own announcement (and the message got a new change number)');
select t.ok((select msg_seq > :g_msg2 from public.chat_signals where conversation_id = :'ang'), 'undoing refreshes every phone too');
select set_config('request.jwt.claim.sub', :'anm', false);
select t.ok((select new_announcements = 1 and for_me = 2 from public.my_conversations() where id = :'ang'),
            'after the undo the mention still counts for you');
select set_config('request.jwt.claim.sub', :'an5', false);
set role authenticated;
select public.announce_message(:am3);
reset role;
select set_config('request.jwt.claim.sub', :'an4', false);
set role authenticated;
select t.raises(format('select public.announce_message(%s, false)', :am3), 'only undo your own', 'a leader cannot undo the owner''s announcement');
reset role;
select set_config('request.jwt.claim.sub', :'anm', false);
set role authenticated;
select public.send_message(:'ang', 'member news 2') as am4 \gset
reset role;
select set_config('request.jwt.claim.sub', :'an4', false);
set role authenticated;
select public.announce_message(:am4);
reset role;
select set_config('request.jwt.claim.sub', :'an5', false);
set role authenticated;
select public.announce_message(:am4, false);
reset role;
select t.ok((select announced_at is null from public.messages where id = :am4), 'the owner can undo a leader''s announcement');
select seq as am4_seq from public.messages where id = :am4 \gset
set role authenticated;
select public.announce_message(:am4, false);
reset role;
select t.ok((select seq = :am4_seq from public.messages where id = :am4), 'undoing something that is not announced does nothing');

-- limit: 10 a day for each leader (counted across all their groups)
select t.ok((select count(*) = 4 from public.action_log where user_id = :'an4'::uuid and action = 'announce'), 'the leader has used 4 announcements');
select set_config('t.ang', :'ang', false);
select set_config('request.jwt.claim.sub', :'an4', false);
set role authenticated;
do $$
declare v bigint; i int;
begin
  for i in 1..6 loop
    v := public.send_message(current_setting('t.ang')::uuid, 'fresh ' || i);
    perform public.announce_message(v);
  end loop;
end $$;
select public.send_message(:'ang', 'one too many') as am11 \gset
select t.raises(format('select public.announce_message(%s)', :am11), 'up to 10 announcements a day', 'the 11th announcement in a day is refused');
select t.ok((select announced_at is null from public.get_messages(:'ang') where id = :am11), 'and it did not announce');
reset role;
select t.ok((select count(*) = 10 from public.action_log where user_id = :'an4'::uuid and action = 'announce'), 'the leader is at the limit');
select set_config('request.jwt.claim.sub', :'an4', false);
set role authenticated;
select public.announce_message(:am1);
reset role;
select t.ok((select count(*) = 10 from public.action_log where user_id = :'an4'::uuid and action = 'announce'),
            'announcing an announced message again costs nothing');
select m.id as fresh1 from public.messages m where m.conversation_id = :'ang' and m.body = 'fresh 1' \gset
set role authenticated;
select public.announce_message(:fresh1, false);
reset role;
select t.ok((select announced_at is null from public.messages where id = :fresh1), 'at the limit a leader can still undo their own announcement');

-- deleted announcements
select set_config('request.jwt.claim.sub', :'an4b', false);
select new_announcements as mem_new from public.my_conversations() where id = :'ang' \gset
select set_config('request.jwt.claim.sub', :'an5', false);
set role authenticated;
select public.delete_message(:am2);
select t.ok((select count(*) = 0 from public.get_announcements(:'ang') where id = :am2), 'a deleted message is no longer listed as an announcement');
select t.raises(format('select public.announce_message(%s)', :am2), 'was deleted', 'a deleted message cannot be announced');
reset role;
select t.ok((select announced_at is null and announced_by is null and deleted_at is not null from public.messages where id = :am2),
            'deleting a message clears its announcement');
select set_config('request.jwt.claim.sub', :'an4b', false);
select t.ok((select new_announcements = :mem_new - 1 and new_announcements > 0 from public.my_conversations() where id = :'ang'), 'and it no longer counts for the people who had not opened the chat');
select set_config('request.jwt.claim.sub', :'an4', false);
set role authenticated;
select t.raises(format('select * from public.announcement_seen(%s)', :am2), 'not an announcement', 'Seen by on a deleted message is refused');
reset role;

-- one-to-one chats and outsiders
select set_config('request.jwt.claim.sub', :'an5', false);
set role authenticated;
select public.send_message(:'andm', 'dm hi') as amd \gset
select t.raises(format('select public.announce_message(%s)', :amd), 'only for groups', 'a one-to-one chat has no announcements');
reset role;
select set_config('request.jwt.claim.sub', :'anx', false);
set role authenticated;
select t.raises(format('select public.announce_message(%s)', :am1), 'not in this chat', 'an outsider cannot announce');
select t.raises(format('select * from public.get_announcements(%L)', :'ang'), 'not in this chat', 'an outsider cannot list announcements');
select t.raises(format('select * from public.announcement_seen(%s)', :am1), 'not in this chat', 'an outsider cannot see who has seen it');
reset role;

-- people who join later are not counted
select set_config('request.jwt.claim.sub', :'an5', false);
set role authenticated;
select public.add_group_members(:'ang', array[:'anl'::uuid]);
reset role;
select set_config('request.jwt.claim.sub', :'an4', false);
set role authenticated;
select t.ok((select count(*) = 0 from public.announcement_seen(:am1) where user_id = :'anl'::uuid), 'someone who joined later is not counted');
reset role;
select set_config('request.jwt.claim.sub', :'anl', false);
set role authenticated;
select public.mark_read(:'ang');
reset role;
select t.ok((select new_announcements = 0 from public.my_conversations() where id = :'ang'), 'a new member has no new announcements');
select set_config('request.jwt.claim.sub', :'an4', false);
set role authenticated;
select t.ok((select count(*) = 0 from public.announcement_seen(:am1) where user_id = :'anl'::uuid), 'and not after opening the chat either');
reset role;
-- joined at the very moment it was announced and never opened since
update public.conversation_members
   set joined_at = (select announced_at from public.messages where id = :am1),
       last_read_at = (select announced_at from public.messages where id = :am1)
 where conversation_id = :'ang' and user_id = :'anl';
set role authenticated;
select t.ok((select count(*) = 1 and bool_and(not seen) from public.announcement_seen(:am1) where user_id = :'anl'::uuid),
            'someone who joined at that moment and never opened the chat is listed as not seen');
reset role;

-- pins and order
select set_config('request.jwt.claim.sub', :'an5', false);
set role authenticated;
select public.pin_message(:am1);
select t.ok((select count(*) = 1 from public.get_pins(:'ang') where id = :am1 and announced_at is not null), 'pins carry announced_at');
select t.ok(array(select id from public.get_announcements(:'ang'))
              = array(select m.id from public.messages m where m.conversation_id = :'ang' and m.announced_at is not null
                       and m.deleted_at is null order by m.announced_at desc, m.id desc),
            'announcements come newest-announced first');
reset role;

-- belt and braces: a deleted message never shows as an announcement, even if its announcement were left behind
select m.id as fresh2 from public.messages m where m.conversation_id = :'ang' and m.body = 'fresh 2' \gset
select set_config('request.jwt.claim.sub', :'an4b', false);
select new_announcements as dl0 from public.my_conversations() where id = :'ang' \gset
select max(announced_at) as dl_max from public.messages where conversation_id = :'ang' and announced_at is not null and deleted_at is null and id <> :fresh2 \gset
update public.messages set announced_at = announced_at + interval '1 hour' where id = :fresh2;
update public.messages set deleted_at = now() where id = :fresh2;
select t.ok((select new_announcements = :dl0 - 1 and last_announced_at <> (select announced_at from public.messages where id = :fresh2)
               from public.my_conversations() where id = :'ang'), 'a deleted message does not count, nor set the last announcement time');
set role authenticated;
select t.ok((select count(*) = 0 from public.get_announcements(:'ang') where id = :fresh2), 'and is not listed');
reset role;

-- who can write
select set_config('request.jwt.claim.sub', :'an4', false);
set role authenticated;
select t.raises(format('select public.set_who_can_write(%L, true)', :'ang'), 'only the group''s owner can do that', 'a leader cannot change who can write');
reset role;
select set_config('request.jwt.claim.sub', :'an5', false);
set role authenticated;
select t.raises(format('select public.set_who_can_write(%L, true)', :'andm'), 'only the group''s owner can do that', 'a one-to-one chat has no such switch');
reset role;
select count(*) as ev0 from public.events where user_id = :'anm'::uuid and kind = 'conversations' \gset
set role authenticated;
select public.set_who_can_write(:'ang', true);
reset role;
select set_config('request.jwt.claim.sub', :'anm', false);
select t.ok((select leaders_only from public.my_conversations() where id = :'ang'), 'members see that the chat is leaders-only');
select t.ok((select count(*) = :ev0 + 1 from public.events where user_id = :'anm'::uuid and kind = 'conversations'), 'members get one live update');
select set_config('request.jwt.claim.sub', :'an5', false);
set role authenticated;
select t.ok((select count(*) = 1 and bool_and(detail = 'Only the owner and leaders can write' and actor = :'an5'::uuid)
               from public.group_log_list(:'ang') where action = 'writers'), 'the change is in the group log');
reset role;
select t.ok((select count(*) = 1 from public.action_log where user_id = :'an5'::uuid and action = 'writers'), 'and costs one try');
set role authenticated;
select public.set_who_can_write(:'ang', true);
reset role;
select t.ok((select count(*) = 1 from public.group_log where conversation_id = :'ang' and action = 'writers')
            and (select count(*) = :ev0 + 1 from public.events where user_id = :'anm'::uuid and kind = 'conversations')
            and (select count(*) = 1 from public.action_log where user_id = :'an5'::uuid and action = 'writers'),
            'setting it to what it already is logs nothing, signals nothing and costs nothing');

-- leaders-only chats
select count(*) as rep0 from public.reports where reporter = :'anm'::uuid \gset
select set_config('request.jwt.claim.sub', :'anm', false);
set role authenticated;
select t.raises(format('select public.send_message(%L, %L)', :'ang', 'hello'), 'only the owner and leaders can write here', 'a member cannot write in a leaders-only chat');
select t.raises(format('select public.send_message(%L, %L, p_reply_to => %s)', :'ang', 'hello', :am1), 'only the owner and leaders can write here', 'nor reply');
select public.react(:am1, '👍');
select public.report(p_message => :am1, p_reason => 'test');
reset role;
select t.ok((select count(*) = 1 from public.message_reactions where message_id = :am1 and user_id = :'anm'::uuid), 'a member can still react');
select t.ok((select count(*) = :rep0 + 1 from public.reports where reporter = :'anm'::uuid), 'and report a message');
select set_config('request.jwt.claim.sub', :'an4', false);
set role authenticated;
select public.send_message(:'ang', 'leader says') as lm1 \gset
reset role;
select t.ok((select announced_at >= created_at and announced_by = :'an4'::uuid from public.messages where id = :lm1),
            'whatever a leader writes there is an announcement');
select t.ok((select count(*) = 10 from public.action_log where user_id = :'an4'::uuid and action = 'announce'),
            'and does not use the 10 a day');
select set_config('request.jwt.claim.sub', :'an5', false);
set role authenticated;
select public.send_message(:'ang', 'owner says') as om1 \gset
reset role;
select t.ok((select announced_at >= created_at and announced_by = :'an5'::uuid from public.messages where id = :om1), 'the owner''s messages too');
-- its time is taken when it is written (holding the chat's lock), not when the send began:
-- someone who opens the chat while it is being sent still counts it as new
select set_config('request.jwt.claim.sub', :'an4', false);
begin;
set local role authenticated;
select pg_sleep(0.05);
select public.send_message(:'ang', 'late stamp') as lm2 \gset
commit;
select t.ok((select announced_at > created_at + interval '40 milliseconds' from public.messages where id = :lm2),
            'an announcement sent in a leaders-only chat gets its time when it is written, not when the send began');
update public.conversations set is_alliance = true where id = :'ang';
select set_config('request.jwt.claim.sub', :'anm', false);
set role authenticated;
select t.raises(format('select public.send_message(%L, %L)', :'ang', 'hello'), 'only r5/r4 can write here', 'an alliance says R5/R4');
reset role;
update public.conversations set is_alliance = false where id = :'ang';

-- back to everyone
select set_config('request.jwt.claim.sub', :'an5', false);
set role authenticated;
select public.set_who_can_write(:'ang', false);
select t.ok((select count(*) = 2 and count(*) filter (where detail = 'Everyone can write') = 1
               from public.group_log_list(:'ang') where action = 'writers'), 'switching back is logged too');
reset role;
select set_config('request.jwt.claim.sub', :'anm', false);
set role authenticated;
select public.send_message(:'ang', 'hello again') as mm1 \gset
reset role;
select t.ok((select announced_at is null and announced_by is null from public.messages where id = :mm1), 'members can write again, as plain messages');
select t.ok((select announced_at is not null from public.messages where id = :am1)
            and (select announced_at is not null from public.messages where id = :lm1), 'earlier announcements stay');

-- removing an account renumbers nothing
select string_agg(id::text, ',' order by id) as lids from public.messages where announced_by = :'an4'::uuid \gset
select md5(string_agg(id || ':' || seq || ':' || announced_at, ',' order by id)) as lhash from public.messages where announced_by = :'an4'::uuid \gset
select seq as gs_before from public.chat_signals where conversation_id = :'ang' \gset
delete from auth.users where id = :'an4';
select t.ok((select count(*) = 8 and bool_and(announced_by is null and announced_at is not null)
               from public.messages where id = any (string_to_array(:'lids', ',')::bigint[])), 'the announcements of a removed account stay, without the announcer');
select t.ok((select count(*) = 0 from public.messages where announced_by = :'an4'::uuid), 'only the announcer is cleared');
select t.ok((select md5(string_agg(id || ':' || seq || ':' || announced_at, ',' order by id)) = :'lhash'
               from public.messages where id = any (string_to_array(:'lids', ',')::bigint[])),
            'their change numbers and times are unchanged');
select t.ok((select seq = :gs_before from public.chat_signals where conversation_id = :'ang'), 'removing an announcer floods no signals');

-- a leader can undo an announcement whose announcer is gone, or has lost their rank
select split_part(:'lids', ',', 1)::bigint as gone1 \gset
select set_config('request.jwt.claim.sub', :'an4b', false);
set role authenticated;
select public.announce_message(:gone1, false);
reset role;
select t.ok((select announced_at is null and announced_by is null from public.messages where id = :gone1),
            'a leader can undo an announcement whose announcer''s account is gone');
set role authenticated;
select public.announce_message(:mm1);
reset role;
select set_config('request.jwt.claim.sub', :'an5', false);
set role authenticated;
select public.set_group_role(:'ang', :'an4b', 'member');
select public.set_group_role(:'ang', :'anm', 'leader');
reset role;
select set_config('request.jwt.claim.sub', :'anm', false);
set role authenticated;
select public.announce_message(:mm1, false);
reset role;
select t.ok((select announced_at is null from public.messages where id = :mm1),
            'a leader can undo the announcement of someone who has lost their leader rank');

-- structure and privileges
select t.ok((select count(*) = 2 from pg_indexes where schemaname = 'public' and indexname in ('messages_announced_idx', 'messages_announced_by_idx')),
            'the announcement indexes exist');
select t.ok(has_function_privilege('authenticated', f, 'execute') and not has_function_privilege('anon', f, 'execute'), 'members, not visitors, can call ' || f)
  from unnest(array['public.announce_message(bigint,boolean)', 'public.get_announcements(uuid)',
                    'public.announcement_seen(bigint)', 'public.set_who_can_write(uuid,boolean)']) f;
select t.ok(not has_function_privilege('authenticated', 'public.chat_decorate(bigint[])', 'execute'), 'members cannot call chat_decorate');
select t.ok(not has_function_privilege('authenticated', 'public.chat_soft_delete(bigint)', 'execute'), 'members cannot call chat_soft_delete');
select t.ok((select count(*) from pg_proc p where p.pronamespace = 'public'::regnamespace
              and has_function_privilege('authenticated', p.oid, 'execute')) = 79,
            'members can call exactly 79 functions (60 before the events step + 4 for events + 5 for reminders + 5 for polls + 4 for gift codes + 1 for the activity chart): no stale grant list');

-- sending is not reading: a new announcement stays new until you open the chat, and
-- "Seen by" does not count you (art shared from the gallery, an outbox message sent later)
select set_config('request.jwt.claim.sub', :'an5', false);
set role authenticated;
select public.create_group('Send is not read', array[:'an4b'::uuid, :'anm'::uuid]) as sng \gset
select public.set_group_role(:'sng', :'an4b', 'leader');
select public.set_who_can_write(:'sng', true);
reset role;
select set_config('request.jwt.claim.sub', :'anm', false);
set role authenticated;
select public.mark_read(:'sng');
reset role;
select set_config('request.jwt.claim.sub', :'an4b', false);
set role authenticated;
select public.send_message(:'sng', 'bear at 20:00') as snm \gset
reset role;
select set_config('request.jwt.claim.sub', :'an5', false);
set role authenticated;
select public.set_who_can_write(:'sng', false);
reset role;
select set_config('request.jwt.claim.sub', :'anm', false);
set role authenticated;
select public.send_message(:'sng', 'sharing some art', 'art-1', 'Wolf', 'art here');
select t.ok((select new_announcements = 1 and for_me >= 1 from public.my_conversations() where id = :'sng'::uuid),
            'sending a message does not count as having read the announcement');
reset role;
select set_config('request.jwt.claim.sub', :'an4b', false);
set role authenticated;
select t.ok((select not seen from public.announcement_seen(:snm) where user_id = :'anm'::uuid),
            'and Seen by does not list someone who only sent a message');
reset role;
select set_config('request.jwt.claim.sub', :'anm', false);
set role authenticated;
select public.mark_read(:'sng');
select t.ok((select new_announcements = 0 from public.my_conversations() where id = :'sng'::uuid), 'opening the chat does');
reset role;

\echo '# wave 4, step 1: events'
\set ev5  '00000000-0000-4000-8000-0000000003a1'
\set ev4  '00000000-0000-4000-8000-0000000003a2'
\set evm  '00000000-0000-4000-8000-0000000003a3'
\set evx  '00000000-0000-4000-8000-0000000003a4'
\set evw  '00000000-0000-4000-8000-0000000003a5'
\set ev4b '00000000-0000-4000-8000-0000000003a6'
\set evg  '00000000-0000-4000-8000-0000000003a7'
insert into public.invites (code) values ('EVNT0A01'), ('EVNT0B01'), ('EVNT0C01'), ('EVNT0D01'), ('EVNT0E01'), ('EVNT0F01'), ('EVNT0G01');
set role supabase_auth_admin;
select t.signup(:'ev5', 'v_owner', 'EVNT0A01', 'Vera');
select t.signup(:'ev4', 'v_lead', 'EVNT0B01', 'Eli');
select t.signup(:'evm', 'v_mem', 'EVNT0C01', 'Mo');
select t.signup(:'evx', 'v_out', 'EVNT0D01', 'Otto');
select t.signup(:'evw', 'v_wait', 'EVNT0E01', 'Wanda');
select t.signup(:'ev4b', 'v_lead2', 'EVNT0F01');                 -- no display name: the sign-in name is shown
select t.signup(:'evg', 'v_gone', 'EVNT0G01', 'Gus');
reset role;
insert into public.friendships (user_a, user_b, requested_by, status)
select least(:'ev5'::uuid, f), greatest(:'ev5'::uuid, f), :'ev5', 'accepted'
  from unnest(array[:'ev4'::uuid, :'evm'::uuid, :'ev4b'::uuid, :'evg'::uuid]) f;

-- helpers: save as whoever is signed in; the second one returns "message|sqlstate" instead of failing
create function t.sv(p_conv uuid, p_id bigint, p_title text, p_first timestamptz, p_every int default 172800,
                     p_extra int[] default '{}', p_dur int default 1800, p_until timestamptz default null,
                     p_note text default null, p_kind text default 'bear1')
returns bigint language sql as $$
  select public.save_event(p_conv, p_id, p_kind, p_title, p_first, p_every, p_extra, p_dur, p_until, p_note);
$$;
create function t.sv_err(p_conv uuid, p_id bigint, p_title text, p_first timestamptz, p_every int default 172800,
                         p_extra int[] default '{}', p_dur int default 1800, p_until timestamptz default null,
                         p_note text default null, p_kind text default 'bear1')
returns text language plpgsql as $$
begin
  perform t.sv(p_conv, p_id, p_title, p_first, p_every, p_extra, p_dur, p_until, p_note, p_kind);
  return 'no error';
exception when others then
  return sqlerrm || '|' || sqlstate;
end $$;
grant execute on function t.sv(uuid, bigint, text, timestamptz, int, int[], int, timestamptz, text, text),
  t.sv_err(uuid, bigint, text, timestamptz, int, int[], int, timestamptz, text, text) to authenticated;

select date_trunc('hour', now()) as eh \gset

-- the maths ---------------------------------------------------------------------------
select t.ok(public.chat_event_next('2026-06-01 19:00+00', null, '{}', 1800, null, '2026-06-01 18:00+00') = '2026-06-01 19:00+00',
            'a one-off before it starts: the start');
select t.ok(public.chat_event_next('2026-06-01 19:00+00', null, '{}', 1800, null, '2026-06-01 19:29:59+00') = '2026-06-01 19:00+00',
            'a one-off while it is running: still that start');
select t.ok(public.chat_event_next('2026-06-01 19:00+00', null, '{}', 1800, null, '2026-06-01 19:30+00') is null,
            'a one-off at the second it ends: nothing');
select t.ok(public.chat_event_next('2026-06-01 19:00+00', null, '{}', 1800, null, '2026-07-01 00:00+00') is null,
            'a one-off long after: nothing');
select t.ok(public.chat_event_next('2026-06-01 19:00+00', null, '{9000}', 1800, null, '2026-06-01 19:30+00') is null,
            'a one-off ignores extra starts');
select t.ok(public.chat_event_next('2026-12-01 19:00+00', 172800, '{}', 1800, null, '2026-11-01 00:00+00') = '2026-12-01 19:00+00',
            'a series that has not started yet: its first start');
set timezone = 'Europe/Berlin';
select t.ok(public.chat_event_next('2026-03-27 19:00+00', 172800, '{}', 1800, null, '2026-03-28 12:00+00') = '2026-03-29 19:00+00',
            'every 2 days across the clock change: exactly 48 hours later, in UTC');
select t.ok(public.chat_event_next('2026-01-01 19:00+00', 172800, '{}', 1800, null, '2026-04-10 00:00+00') = '2026-04-11 19:00+00',
            'every 2 days for 100 days, with the clock change in between: still 19:00 UTC');
select t.ok(public.chat_event_next('2026-01-01 19:00+00', 172800, '{}', 1800, null, '2026-11-01 00:00+00') = '2026-11-01 19:00+00'
            and public.chat_event_next('2026-01-01 19:00+00', 172800, '{}', 1800, null, '2026-11-02 00:00+00') = '2026-11-03 19:00+00',
            'and across the autumn clock change too');
select t.ok(public.chat_event_next('2026-01-01 00:00+00', 4838400, '{}', 1800, null, '2026-03-01 00:00+00') = '2026-04-23 00:00+00',
            'every 56 days (the longest) is plain seconds, not months');
reset timezone;
select t.ok(public.chat_event_next('2026-01-01 19:00+00', 172800, '{}', 1800, null, '2026-04-11 19:10+00') = '2026-04-11 19:00+00'
            and public.chat_event_next('2026-01-01 19:00+00', 172800, '{}', 1800, null, '2026-04-11 19:30+00') = '2026-04-13 19:00+00',
            'a running start counts until it ends, then the next one');
-- Crazy Joe: a start, and another 2 days later, every 14 days
select t.ok(public.chat_event_next('2026-12-01 02:00+00', 1209600, '{172800}', 2400, null, '2026-12-02 00:00+00') = '2026-12-03 02:00+00',
            'Joe: once the first day has passed, the start 2 days later');
select t.ok(public.chat_event_next('2026-12-01 02:00+00', 1209600, '{172800}', 2400, null, '2026-12-03 02:30+00') = '2026-12-03 02:00+00',
            'Joe: while that second start is running, it still counts');
select t.ok(public.chat_event_next('2026-12-01 02:00+00', 1209600, '{172800}', 2400, null, '2026-12-03 03:00+00') = '2026-12-15 02:00+00',
            'Joe: after both, the next cycle');
select t.ok(public.chat_event_next('2026-12-01 02:00+00', 1209600, '{172800}', 2400, null, '2026-12-16 00:00+00') = '2026-12-17 02:00+00',
            'Joe: and again the second start of that cycle');
select t.ok(public.chat_event_next('2026-12-01 02:00+00', 604800, '{86400,172800,259200}', 600, null, '2027-03-05 05:00+00')
              = '2027-03-09 02:00+00'
            and public.chat_event_next('2026-12-01 02:00+00', 604800, '{86400,172800,259200}', 600, null, '2027-03-05 01:00+00')
              = '2027-03-05 02:00+00',
            'several extra starts, far from the first one');
-- until
select t.ok(public.chat_event_next('2026-01-01 19:00+00', 86400, '{}', 1800, '2026-01-05 19:00+00', '2026-01-05 19:10+00') = '2026-01-05 19:00+00',
            'until: the last start still counts while it runs');
select t.ok(public.chat_event_next('2026-01-01 19:00+00', 86400, '{}', 1800, '2026-01-05 19:00+00', '2026-01-05 19:40+00') is null
            and public.chat_event_next('2026-01-01 19:00+00', 86400, '{}', 1800, '2026-01-05 19:00+00', '2026-02-01 00:00+00') is null,
            'until: the series stops');
select t.ok(public.chat_event_next('2026-01-01 19:00+00', 86400, '{}', 1800, '2026-01-04 18:00+00', '2026-01-03 19:10+00') = '2026-01-03 19:00+00',
            'until: an end date after the running start changes nothing');
select t.ok(public.chat_event_next('2026-01-01 19:00+00', 86400, '{}', 1800, '2026-01-04 18:00+00', '2026-01-03 20:00+00') is null,
            'until: an end date before the next start leaves nothing');
-- duration 0: "the first start at or after"
select t.ok(public.chat_event_next('2026-06-01 00:00+00', 3600, '{}', 0, null, '2026-06-01 10:00:00+00') = '2026-06-01 10:00+00',
            'duration 0: a start exactly now counts');
select t.ok(public.chat_event_next('2026-06-01 00:00+00', 3600, '{}', 0, null, '2026-06-01 10:00:01+00') = '2026-06-01 11:00+00',
            'duration 0: one second later it is the next one');
select t.ok(public.chat_event_next('2026-06-01 00:00+00', 3600, '{}', 1800, null, '2026-06-01 10:00:01+00') = '2026-06-01 10:00+00',
            'with a duration the same moment is still running');
select t.ok(public.chat_event_next('2026-06-01 00:00+00', 3600, '{1800}', 300, null, '2026-06-01 10:10+00') = '2026-06-01 10:30+00',
            'hourly with a half-hour extra start');
select t.ok(public.chat_event_next('2026-06-01 00:00+00', 3600, '{}', 7200, null, '2026-06-01 10:30+00') = '2026-06-01 09:00+00',
            'a start that lasts longer than the repeat: the oldest one still running');
select t.ok(public.chat_event_next('2026-06-01 00:00+00', 3600, '{3000}', 1800, null, '2026-06-01 10:10+00') = '2026-06-01 09:50+00',
            'an extra start still running across the next cycle''s start');
select t.ok(public.chat_event_next('2026-01-01 00:00+00', 3600, '{}', 0, null, '2030-01-01 00:00:01+00') = '2030-01-01 01:00+00',
            'years later (a large count of cycles) still lands exactly');
select t.ok(public.chat_event_next('2026-06-01 19:00+00', null, '{}', 0, null, '2026-06-01 19:00+00') = '2026-06-01 19:00+00'
            and public.chat_event_next('2026-06-01 19:00+00', null, '{}', 0, null, '2026-06-01 19:00:01+00') is null,
            'duration 0 on a one-off');
select t.ok((select provolatile = 'i' from pg_proc where oid = 'public.chat_event_next(timestamptz,int,int[],int,timestamptz,timestamptz)'::regprocedure),
            'the maths is immutable');

-- groups: an alliance and an ordinary group with the same people
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select public.create_group('Events alliance', array[:'ev4'::uuid, :'evm'::uuid, :'ev4b'::uuid]) as g1 \gset
select public.create_group('Events plain', array[:'ev4'::uuid, :'evm'::uuid, :'ev4b'::uuid]) as g2 \gset
select public.set_group_role(:'g1', :'ev4', 'leader');
select public.set_group_role(:'g1', :'ev4b', 'leader');
select public.set_group_role(:'g2', :'ev4', 'leader');
select public.set_group_role(:'g2', :'ev4b', 'leader');
select public.start_dm(:'evm') as evdm \gset
reset role;
update public.conversations set is_alliance = true, alliance_tag = 'EVT' where id = :'g1';
update public.profiles set pending = true where id = :'evw';
insert into public.join_requests (conversation_id, user_id, status) values (:'g1', :'evx', 'pending');

-- what must not move when events change: no live signal
select (select count(*) from public.chat_signals) as sig0, (select count(*) from public.events) as evt0,
       (select coalesce(sum(seq), 0) from public.chat_signals) as sigsum0 \gset
-- who may set events ----------------------------------------------------------------------
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select t.sv(:'g1', null, 'Bear Trap 1', :'eh'::timestamptz + interval '48 hours') as e_own_a \gset
select t.sv(:'g2', null, 'Bear Trap 1', :'eh'::timestamptz + interval '48 hours') as e_own_p \gset
select t.ok(:e_own_a > 0 and :e_own_p > 0, 'the R5 sets an event in an alliance, the owner in an ordinary group');
reset role;
select set_config('request.jwt.claim.sub', :'ev4', false);
set role authenticated;
select t.sv(:'g1', null, 'Foundry', :'eh'::timestamptz + interval '72 hours', 1209600, '{}', 3600, null, null, 'foundry') as e_lead_a \gset
select t.sv(:'g2', null, 'Foundry', :'eh'::timestamptz + interval '72 hours', 1209600, '{}', 3600, null, null, 'foundry') as e_lead_p \gset
select t.ok(:e_lead_a > 0 and :e_lead_p > 0, 'an R4 and a leader set events too');
reset role;
select t.ok((select created_by = :'ev4'::uuid and updated_by = :'ev4'::uuid from public.chat_events where id = :e_lead_a), 'created_by and updated_by are the signed-in person');
reset role;
select set_config('request.jwt.claim.sub', :'evm', false);
set role authenticated;
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '48 hours') = 'Only R5/R4 can set events|42501', 'a member of an alliance: R5/R4 wording');
select t.ok(t.sv_err(:'g2', null, 'Bear', :'eh'::timestamptz + interval '48 hours') = 'Only the group''s owner or leaders can set events|42501', 'a member of an ordinary group: owner/leaders wording');
select t.ok(t.sv_err(:'g1', :e_own_a, 'Hijack', :'eh'::timestamptz + interval '48 hours') like 'Only R5/R4 can set events%', 'and cannot change an existing one');
select t.raises(format('select public.delete_event(%s)', :e_own_a), 'Only R5/R4 can set events', 'a member cannot remove an alliance event');
select t.raises(format('select public.delete_event(%s)', :e_own_p), 'owner or leaders can set events', 'or a plain group event');
select t.ok(t.sv_err(:'evdm', null, 'Bear', :'eh'::timestamptz + interval '48 hours') = 'Events are only for groups|22023', 'not in a one-to-one chat');
select t.raises(format('select * from public.group_events(%L)', :'evdm'), 'only for groups', 'one-to-one chats have no event list');
select t.ok((select count(*) = 2 from public.group_events(:'g1')), 'but a member reads the group''s events');
reset role;
select set_config('request.jwt.claim.sub', :'evx', false);
set role authenticated;
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '48 hours') = 'You are not in this chat|42501', 'an outsider cannot set events');
select t.raises(format('select * from public.group_events(%L)', :'g1'), 'not in this chat', 'or read them');
select t.raises(format('select public.delete_event(%s)', :e_own_a), 'not in this chat', 'or remove them');
select t.ok(t.sv_err(:'g1', :e_own_a, 'Hijack', :'eh'::timestamptz + interval '48 hours') = 'You are not in this chat|42501', 'or change one');
select t.ok((select count(*) = 0 from public.my_events()), 'a pending join request is not a seat: nothing in my events');
reset role;
select set_config('request.jwt.claim.sub', :'evw', false);
set role authenticated;
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '48 hours') like 'Waiting for an R5/R4%', 'a waiting account is refused');
select t.raises(format('select * from public.group_events(%L)', :'g1'), 'Waiting for an R5/R4', 'a waiting account cannot read events');
select t.raises('select * from public.my_events()', 'Waiting for an R5/R4', 'or list its own');
select t.raises(format('select public.delete_event(%s)', :e_own_a), 'Waiting for an R5/R4', 'or remove one');
reset role;
set role anon;
select t.raises(format('select * from public.group_events(%L)', :'g1'), 'permission denied', 'signed-out visitors cannot read events');
select t.raises(format('select public.save_event(%L, null, ''bear1'', ''x'', now(), null, ''{}'', 1800)', :'g1'), 'permission denied', 'or save them');
reset role;
select t.ok(not has_table_privilege('anon', 'public.chat_events', 'select'), 'no direct table reads for anon');

-- checks on what is saved ----------------------------------------------------------------
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '48 hours', p_kind => 'dragon') = 'Unknown event type|22023', 'unknown event type');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '48 hours', p_kind => null) = 'Unknown event type|22023', 'no event type');
select t.ok(t.sv_err(:'g1', null, '   ', :'eh'::timestamptz + interval '48 hours') = 'Give the event a name|22023', 'a blank name');
select t.ok(t.sv_err(:'g1', null, chr(8203) || chr(8238) || chr(12644), :'eh'::timestamptz + interval '48 hours') = 'Give the event a name|22023', 'a name of only invisible characters');
select t.ok(t.sv_err(:'g1', null, null, :'eh'::timestamptz + interval '48 hours') = 'Give the event a name|22023', 'no name');
select t.ok(t.sv_err(:'g1', null, 'Bear', null) = 'Pick a day within a year|22023', 'no day');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '9700 hours') = 'Pick a day within a year|22023', 'a day 400 days ahead');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz - interval '9700 hours') = 'Pick a day within a year|22023', 'a day over 400 days back');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '9500 hours', null, '{}', 1800) = 'no error', '395 days ahead is fine (a one-off)');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '48 hours 1 minute') = 'Times go in 5-minute steps|22023', 'a start not on a 5-minute mark');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '48 hours 30 seconds') = 'Times go in 5-minute steps|22023', 'seconds are refused too');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '48 hours 5 minutes', 172800, '{}', 1800) = 'no error', 'a 5-minute step is fine');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '49 hours', 3300) = 'Pick how often it repeats|22023', 'a repeat under an hour');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '49 hours', 4838700) = 'Pick how often it repeats|22023', 'a repeat over 56 days');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '49 hours', 5000) = 'Pick how often it repeats|22023', 'a repeat not in 5-minute steps');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '49 hours', 3600) = 'no error'
            and t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '49 hours', 4838400) = 'no error', 'an hour and 56 days are both fine');
select t.ok(t.sv_err(:'g1', null, 'Joe', :'eh'::timestamptz + interval '50 hours', 1209600, '{0}') = 'Pick when it happens again|22023', 'an extra start of 0');
select t.ok(t.sv_err(:'g1', null, 'Joe', :'eh'::timestamptz + interval '50 hours', 1209600, '{-300}') = 'Pick when it happens again|22023', 'a negative extra start');
select t.ok(t.sv_err(:'g1', null, 'Joe', :'eh'::timestamptz + interval '50 hours', 1209600, '{1209600}') = 'Pick when it happens again|22023', 'an extra start as late as the repeat');
select t.ok(t.sv_err(:'g1', null, 'Joe', :'eh'::timestamptz + interval '50 hours', 1209600, '{2000000}') = 'Pick when it happens again|22023', 'an extra start after the repeat');
select t.ok(t.sv_err(:'g1', null, 'Joe', :'eh'::timestamptz + interval '50 hours', 1209600, '{172900}') = 'Pick when it happens again|22023', 'an extra start not in 5-minute steps');
select t.ok(t.sv_err(:'g1', null, 'Joe', :'eh'::timestamptz + interval '50 hours', 1209600, '{300,600,900,1200,1500,1800,2100}') = 'Pick when it happens again|22023', 'seven extra starts');
select t.ok(t.sv_err(:'g1', null, 'Joe', :'eh'::timestamptz + interval '50 hours', 1209600, array[300, null]::int[]) = 'Pick when it happens again|22023', 'an empty extra start');
select t.ok(t.sv_err(:'g1', null, 'Joe', :'eh'::timestamptz + interval '50 hours', null, '{172800}') = 'Pick when it happens again|22023', 'extra starts need a repeat');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '50 hours', 172800, '{300,600,900,1200,1500,1800}') = 'no error', 'six extra starts are fine');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '50 hours', 172800, '{300,300,300,300,300,300,300,300}') = 'no error', 'repeated values count once');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '50 hours', 172800, '{}', 299) = 'Pick how long it lasts|22023', 'a duration under 5 minutes');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '50 hours', 172800, '{}', 43260) = 'Pick how long it lasts|22023', 'a duration over 12 hours');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '50 hours', 172800, '{}', 240) = 'Pick how long it lasts|22023', 'a duration of 4 minutes');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '50 hours', 172800, '{}', 330) = 'Pick how long it lasts|22023', 'a duration not in whole minutes');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '50 hours', 172800, '{}', null) = 'Pick how long it lasts|22023', 'no duration');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '50 hours', 172800, '{}', 300) = 'no error'
            and t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '50 hours', 172800, '{}', 43200) = 'no error', '5 minutes and 12 hours both fine');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '50 hours', 172800, '{}', 1800, :'eh'::timestamptz + interval '50 hours') = 'The end must be after the start|22023', 'an end equal to the start');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '50 hours', 172800, '{}', 1800, :'eh'::timestamptz + interval '49 hours') = 'The end must be after the start|22023', 'an end before the start');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '50 hours', 172800, '{}', 1800, :'eh'::timestamptz + interval '51 hours') = 'no error', 'an end after the start is fine');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '50 hours', p_note => repeat('x', 201)) = 'Notes can be up to 200 characters|22001', 'a 201-character note');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '50 hours', p_note => repeat('x', 200)) = 'no error', 'a 200-character note');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '50 hours', p_note => repeat('x', 150) || repeat(chr(8203), 80)) = 'no error',
            'invisible characters do not count towards the note');
select t.ok(t.sv_err(:'g1', null, 'Bear', :'eh'::timestamptz + interval '50 hours', p_note => repeat(' ', 300) || 'x') = 'no error', 'white space is collapsed before counting');
reset role;
-- what was stored: cleaned and normalised
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select t.sv(:'g2', null, '  Bear' || chr(8238) || '   Trap  2 ', :'eh'::timestamptz + interval '60 hours', 172800, '{86400,43200,43200}'::int[], 1800, null,
            E'  line one\n\n  line' || chr(8203) || E'\ttwo  ') as e_clean \gset
reset role;
select t.ok((select title = 'Bear Trap 2' and extra_s = '{43200,86400}' and note = 'line one line two' from public.chat_events where id = :e_clean),
            'the name and note are cleaned, the extra starts sorted and de-duplicated');
select t.sv(:'g2', null, 'Empty note', :'eh'::timestamptz + interval '61 hours', null, '{}', 1800, null, '   ') as e_en \gset
select t.ok((select note is null and every_s is null and extra_s = '{}' from public.chat_events where id = :e_en), 'a blank note is stored as nothing');

-- update path, no-change, log ---------------------------------------------------------
select count(*) as lg0 from public.group_log where conversation_id = :'g1' and action = 'event' \gset
select count(*) as al0 from public.action_log where user_id = :'ev5' and action = 'event' \gset
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select t.ok(t.sv(:'g1', :e_own_a, 'Bear Trap 1', :'eh'::timestamptz + interval '48 hours') = :e_own_a, 'saving the same event unchanged hands back its id');
reset role;
select t.ok((select count(*) = :lg0 from public.group_log where conversation_id = :'g1' and action = 'event')
            and (select count(*) = :al0 from public.action_log where user_id = :'ev5' and action = 'event'),
            'an unchanged save costs nothing and is not logged');
select set_config('request.jwt.claim.sub', :'ev4', false);
set role authenticated;
select t.ok(t.sv(:'g1', :e_own_a, 'Bear Trap 1 (new time)', :'eh'::timestamptz + interval '49 hours', 172800, '{}', 2700, null, 'Leaders can adjust') = :e_own_a,
            'a leader changes the owner''s event');
reset role;
select t.ok((select title = 'Bear Trap 1 (new time)' and first_at = :'eh'::timestamptz + interval '49 hours' and duration_s = 2700
                    and note = 'Leaders can adjust' and updated_by = :'ev4'::uuid and created_by = :'ev5'::uuid and updated_at >= created_at
               from public.chat_events where id = :e_own_a), 'every field changed; updated_by moved, created_by did not');
select t.ok((select count(*) = :lg0 + 1 from public.group_log where conversation_id = :'g1' and action = 'event'), 'the change is logged');
select t.ok((select detail = 'Changed: Bear Trap 1 (new time) · ' || to_char((:'eh'::timestamptz + interval '49 hours') at time zone 'UTC', 'Dy HH24:MI') || ' UTC'
                    and actor = :'ev4'::uuid and target is null
               from public.group_log where conversation_id = :'g1' and action = 'event' order by id desc limit 1), 'the log line says what and when, in UTC');
select t.ok((select detail like 'Added: Foundry · % UTC' from public.group_log where conversation_id = :'g1' and action = 'event' and actor = :'ev4'::uuid order by id limit 1), 'an Added line exists');
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select t.ok(t.sv_err(:'g2', :e_own_a, 'Bear', :'eh'::timestamptz + interval '48 hours') = 'That event is gone|22023', 'an event of another group cannot be changed through this one');
select t.ok(t.sv_err(:'g1', 999999999, 'Bear', :'eh'::timestamptz + interval '48 hours') = 'That event is gone|22023', 'an event that does not exist');
select t.ok(t.sv(:'g1', :e_own_a, 'Bear Trap 1', :'eh'::timestamptz + interval '48 hours', 172800, '{}', 1800, null, null) = :e_own_a, 'the owner changes it back');
select t.ok(t.sv_err(:'g1', :e_own_a, 'Bear Trap 1', :'eh'::timestamptz + interval '48 hours', 172800, '{}', 1800, null, 'x') = 'no error', 'a note alone is a change');
select t.ok(t.sv_err(:'g1', :e_own_a, 'Bear Trap 1', :'eh'::timestamptz + interval '48 hours', 172800, '{}', 1800, null, null) = 'no error', 'and so is taking it away');
reset role;
select t.ok((select kind = 'bear1' from public.chat_events where id = :e_own_a), 'the event type is kept');
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select t.sv(:'g1', :e_own_a, 'Bear Trap 1', :'eh'::timestamptz + interval '48 hours', 172800, '{}', 1800, null, null, 'bear2');
reset role;
select t.ok((select kind = 'bear2' from public.chat_events where id = :e_own_a), 'the type can change');
select t.ok((select count(*) from public.chat_signals) = :sig0 and (select coalesce(sum(seq), 0) from public.chat_signals) = :sigsum0
            and (select count(*) from public.events) = :evt0, 'events send no live signal');

-- readers: order, next time, who edited ---------------------------------------------------------
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select public.create_group('Events readers', array[:'ev4'::uuid, :'ev4b'::uuid, :'evm'::uuid]) as g3 \gset
select public.set_group_role(:'g3', :'ev4', 'leader');
select public.set_group_role(:'g3', :'ev4b', 'leader');
select t.sv(:'g3', null, 'Late one-off', :'eh'::timestamptz + interval '30 hours', null, '{}', 1800, null, null, 'other') as r_late \gset
select t.sv(:'g3', null, 'Soon one-off', :'eh'::timestamptz + interval '2 hours', null, '{}', 1800, null, null, 'other') as r_soon \gset
select t.sv(:'g3', null, 'Cycle', :'eh'::timestamptz - interval '216 hours', 172800, '{}', 1800, null, null, 'bear1') as r_cycle \gset
select t.sv(:'g3', null, 'Ended', :'eh'::timestamptz - interval '120 hours', null, '{}', 1800, null, null, 'other') as r_ended \gset
reset role;
select set_config('request.jwt.claim.sub', :'evm', false);
set role authenticated;
select t.ok((select string_agg(title, ',' order by o) = 'Soon one-off,Cycle,Late one-off,Ended' from public.group_events(:'g3') with ordinality as x(id, kind, title, first_at, every_s, extra_s, duration_s, until_at, note, next_at, updated_at, updated_by_name, o)),
            'sorted by next start, ended ones last');
select t.ok((select next_at = :'eh'::timestamptz + interval '24 hours' from public.group_events(:'g3') where id = :r_cycle), 'the cycle''s next start is worked out');
select t.ok((select next_at = :'eh'::timestamptz + interval '2 hours' from public.group_events(:'g3') where id = :r_soon), 'a one-off''s next start is its start');
select t.ok((select next_at is null from public.group_events(:'g3') where id = :r_ended), 'an ended one-off has none');
select t.ok((select first_at = :'eh'::timestamptz - interval '216 hours' and every_s = 172800 and duration_s = 1800 and kind = 'bear1' from public.group_events(:'g3') where id = :r_cycle),
            'the stored rule comes back as saved');
reset role;
-- updated_by_name: only while the editor is still a leader here
select set_config('request.jwt.claim.sub', :'ev4', false);
set role authenticated;
select t.sv(:'g3', :r_soon, 'Soon one-off', :'eh'::timestamptz + interval '3 hours', null, '{}', 1800, null, null, 'other');
select t.ok((select updated_by_name = 'Eli' from public.group_events(:'g3') where id = :r_soon), 'the last editor''s name is shown');
select t.ok((select updated_by_name is not null from public.group_events(:'g3') where id = :r_late) and (select updated_by_name = 'Vera' from public.group_events(:'g3') where id = :r_late),
            'the owner counts as a leader for this');
reset role;
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select public.set_group_role(:'g3', :'ev4', 'member');
reset role;
select set_config('request.jwt.claim.sub', :'evm', false);
set role authenticated;
select t.ok((select updated_by_name is null from public.group_events(:'g3') where id = :r_soon), 'no name once that person is no longer a leader');
reset role;
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select public.set_group_role(:'g3', :'ev4', 'leader');
reset role;
select set_config('request.jwt.claim.sub', :'evm', false);
set role authenticated;
select t.ok((select updated_by_name = 'Eli' from public.group_events(:'g3') where id = :r_soon), 'and the name is back when they are made a leader again');
reset role;
select set_config('request.jwt.claim.sub', :'ev4b', false);
set role authenticated;
select t.sv(:'g3', :r_late, 'Late one-off', :'eh'::timestamptz + interval '31 hours', null, '{}', 1800, null, null, 'other');
select t.ok((select updated_by_name = 'v_lead2' from public.group_events(:'g3') where id = :r_late), 'without a display name the sign-in name is shown');
select public.leave_conversation(:'g3');
reset role;
select set_config('request.jwt.claim.sub', :'evm', false);
set role authenticated;
select t.ok((select updated_by_name is null from public.group_events(:'g3') where id = :r_late), 'no name once they have left the group');
select t.ok((select count(*) = 4 from public.group_events(:'g3')), 'their event stays');
reset role;
select t.ok((select updated_by = :'ev4b'::uuid from public.chat_events where id = :r_late), 'and still records who changed it');

-- my events -----------------------------------------------------------------------------
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select t.ok((select count(distinct conversation_id) >= 3 from public.my_events()), 'my events cover all my groups');
select t.ok((select count(*) = 0 from public.my_events() where title = 'Ended'), 'ended one-offs are left out');
select t.ok((select is_alliance and alliance_tag = 'EVT' and group_name = 'Events alliance' from public.my_events() where id = :e_own_a), 'with the group name, alliance flag and tag');
select t.ok((select not is_alliance and alliance_tag is null and group_name = 'Events plain' from public.my_events() where id = :e_own_p), 'and plain groups have none');
select t.ok((select next_at is not null and next_at >= now() - interval '12 hours' from public.my_events() where id = :r_cycle), 'each has its next start');
select t.ok((select array_agg(next_at order by o) = array_agg(next_at order by next_at, o) from public.my_events() with ordinality as x(id, conversation_id, group_name, is_alliance, alliance_tag, kind, title, first_at, every_s, extra_s, duration_s, until_at, note, next_at, o)),
            'in order of the next start');
reset role;
select set_config('request.jwt.claim.sub', :'ev4b', false);
set role authenticated;
select t.ok((select count(*) = 0 from public.my_events() where conversation_id = :'g3'), 'a group I left drops out of my events');
reset role;
select set_config('request.jwt.claim.sub', :'evm', false);
set role authenticated;
select t.ok((select count(*) >= 3 from public.my_events()) and (select count(*) = 0 from public.my_events() where conversation_id not in (:'g1', :'g2', :'g3')), 'a plain member sees their groups'' events');
reset role;
select set_config('request.jwt.claim.sub', :'evx', false);
set role authenticated;
select t.ok((select count(*) = 0 from public.my_events()), 'an outsider sees none');
reset role;
-- no more than 50
insert into public.chat_events (conversation_id, title, first_at)
select :'g2', 'bulk ' || i, :'eh'::timestamptz + interval '5 hours' + i * interval '1 hour' from generate_series(1, 60) i;
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select t.ok((select count(*) = 50 from public.my_events()), 'my events are capped at 50');
select t.ok((select count(*) = 20 from public.group_events(:'g2')), 'and a group''s list at 20');
reset role;
delete from public.chat_events where title like 'bulk %';

-- removing --------------------------------------------------------------------------------
select count(*) as lg1 from public.group_log where conversation_id = :'g1' and action = 'event' \gset
select set_config('request.jwt.claim.sub', :'ev4', false);
set role authenticated;
select public.delete_event(:e_own_a);
reset role;
select t.ok(not exists (select 1 from public.chat_events where id = :e_own_a), 'a leader removes an event');
select t.ok((select detail = 'Removed: Bear Trap 1' and actor = :'ev4'::uuid from public.group_log where conversation_id = :'g1' and action = 'event' order by id desc limit 1), 'and it is logged');
select set_config('request.jwt.claim.sub', :'ev4', false);
set role authenticated;
select public.delete_event(:e_own_a);
select public.delete_event(999999999);
reset role;
select t.ok((select count(*) = :lg1 + 1 from public.group_log where conversation_id = :'g1' and action = 'event'), 'removing it twice, or one that never existed, is silent and not logged again');

-- limits: 20 events per group -------------------------------------------------------------
delete from public.action_log where user_id in (:'ev5', :'ev4') and action = 'event';   -- fresh hourly allowance
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select public.create_group('Events cap', array[:'ev4'::uuid]) as g4 \gset
select public.set_group_role(:'g4', :'ev4', 'leader');
select t.sv(:'g4', null, 'Event ' || i, :'eh'::timestamptz + (i + 1) * interval '1 hour', null, '{}', 1800, null, null, 'other') from generate_series(1, 20) i;
reset role;
select t.ok((select count(*) = 20 from public.chat_events where conversation_id = :'g4'), 'a group can hold 20 events');
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select t.ok(t.sv_err(:'g4', null, 'Event 21', :'eh'::timestamptz + interval '40 hours', null) = 'Up to 20 events per group|54000', 'the 21st is refused');
reset role;
select set_config('request.jwt.claim.sub', :'ev4', false);
set role authenticated;
select t.ok(t.sv_err(:'g4', null, 'Event 21', :'eh'::timestamptz + interval '40 hours', null) = 'Up to 20 events per group|54000', 'also for a leader');
reset role;
select id as g4e from public.chat_events where conversation_id = :'g4' order by id limit 1 \gset
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select t.ok(t.sv_err(:'g4', :g4e, 'Event 1 changed', :'eh'::timestamptz + interval '41 hours', null) = 'no error', 'changing one of the 20 still works');
select public.delete_event(:g4e);
select t.ok(t.sv_err(:'g4', null, 'Event 21', :'eh'::timestamptz + interval '40 hours', null) = 'no error', 'after removing one there is room again');
reset role;

-- limits: 30 changes an hour per person ----------------------------------------------------
delete from public.action_log where user_id = :'ev5' and action = 'event';
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select public.create_group('Events rate', array[:'ev4'::uuid]) as g5 \gset
select public.set_group_role(:'g5', :'ev4', 'leader');
select t.sv(:'g5', null, 'Rate', :'eh'::timestamptz + interval '48 hours', null, '{}', 1800, null, null, 'other') as rt_e \gset
select t.sv(:'g5', :rt_e, 'Rate ' || i, :'eh'::timestamptz + interval '48 hours', null, '{}', 1800, null, null, 'other') from generate_series(1, 29) i;
reset role;
select t.ok((select count(*) = 30 from public.action_log where user_id = :'ev5' and action = 'event'), 'thirty changes in an hour are counted');
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select t.ok(t.sv_err(:'g5', :rt_e, 'Rate 31', :'eh'::timestamptz + interval '48 hours', null, '{}', 1800, null, null, 'other') = 'Up to 30 event changes an hour — try again later|54000', 'the 31st is refused');
select t.ok(t.sv_err(:'g5', null, 'Another', :'eh'::timestamptz + interval '48 hours', null, '{}', 1800, null, null, 'other') = 'Up to 30 event changes an hour — try again later|54000', 'also a new event');
select t.ok(t.sv(:'g5', :rt_e, 'Rate 29', :'eh'::timestamptz + interval '48 hours', null, '{}', 1800, null, null, 'other') = :rt_e, 'saving it unchanged still works at the limit');
select t.raises(format('select public.delete_event(%s)', :rt_e), 'Up to 30 event changes an hour', 'removing counts in the same hour');
reset role;
select t.ok((select count(*) = 30 from public.action_log where user_id = :'ev5' and action = 'event'), 'refused and unchanged saves did not add to the count');
select set_config('request.jwt.claim.sub', :'ev4', false);
set role authenticated;
select t.ok(t.sv_err(:'g5', :rt_e, 'By the leader', :'eh'::timestamptz + interval '48 hours', null, '{}', 1800, null, null, 'other') = 'no error', 'the limit is per person: another leader is not affected');
reset role;
update public.action_log set created_at = now() - interval '2 hours' where user_id = :'ev5' and action = 'event';
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select t.ok(t.sv_err(:'g5', :rt_e, 'After the hour', :'eh'::timestamptz + interval '48 hours', null, '{}', 1800, null, null, 'other') = 'no error', 'an hour later the person can change again');
reset role;

-- limits: 60 changes a day per group (counted from the group log) --------------------------------
delete from public.action_log where user_id in (:'ev5', :'ev4') and action = 'event';
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select public.create_group('Events day', array[:'ev4'::uuid]) as g6 \gset
select public.set_group_role(:'g6', :'ev4', 'leader');
select t.sv(:'g6', null, 'Day', :'eh'::timestamptz + interval '48 hours', null, '{}', 1800, null, null, 'other') as dy_e \gset
reset role;
delete from public.group_log where conversation_id = :'g6' and action = 'event';
insert into public.group_log (conversation_id, actor, action, detail, created_at)
select :'g6', :'ev5', 'event', 'Changed: seeded', now() - interval '1 hour' from generate_series(1, 58);
insert into public.group_log (conversation_id, actor, action, detail, created_at)
select :'g6', :'ev5', 'event', 'Changed: old', now() - interval '25 hours' from generate_series(1, 20);
insert into public.group_log (conversation_id, actor, action, detail, created_at)
select :'g6', :'ev5', 'add', null, now() - interval '1 hour' from generate_series(1, 20);
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select t.ok(t.sv(:'g6', :dy_e, 'Day 1', :'eh'::timestamptz + interval '48 hours', null, '{}', 1800, null, null, 'other') = :dy_e,
            '58 recent changes (older ones and other log lines do not count): one more is fine');
select t.ok(t.sv_err(:'g6', :dy_e, 'Day 2', :'eh'::timestamptz + interval '48 hours', null, '{}', 1800, null, null, 'other') = 'no error', 'the 60th is fine');
select t.ok(t.sv_err(:'g6', :dy_e, 'Day 3', :'eh'::timestamptz + interval '48 hours', null, '{}', 1800, null, null, 'other')
              = 'This group changed its events 60 times today — try again tomorrow|54000', 'the 61st in a day is refused');
select t.ok(t.sv_err(:'g6', null, 'Day new', :'eh'::timestamptz + interval '48 hours', null, '{}', 1800, null, null, 'other')
              = 'This group changed its events 60 times today — try again tomorrow|54000', 'also a new event');
select t.ok(t.sv(:'g6', :dy_e, 'Day 2', :'eh'::timestamptz + interval '48 hours', null, '{}', 1800, null, null, 'other') = :dy_e, 'an unchanged save still works');
reset role;
select set_config('request.jwt.claim.sub', :'ev4', false);
set role authenticated;
select t.ok(t.sv_err(:'g6', :dy_e, 'Day 4', :'eh'::timestamptz + interval '48 hours', null, '{}', 1800, null, null, 'other') like 'This group changed its events 60 times today%', 'the daily limit is for the whole group, not one leader');
select public.delete_event(:dy_e);
reset role;
select t.ok(not exists (select 1 from public.chat_events where id = :dy_e), 'removing still works at the group''s daily limit');
update public.group_log set created_at = now() - interval '25 hours' where conversation_id = :'g6' and action = 'event';
select set_config('request.jwt.claim.sub', :'ev4', false);
set role authenticated;
select t.ok(t.sv_err(:'g6', null, 'Next day', :'eh'::timestamptz + interval '48 hours', null, '{}', 1800, null, null, 'other') = 'no error', 'a day later the group can change events again');
reset role;

-- cascades and accounts ------------------------------------------------------------------
select set_config('request.jwt.claim.sub', :'ev5', false);
set role authenticated;
select public.create_group('Events gone', array[:'evg'::uuid]) as g7 \gset
select public.set_group_role(:'g7', :'evg', 'leader');
reset role;
select set_config('request.jwt.claim.sub', :'evg', false);
set role authenticated;
select t.sv(:'g7', null, 'Gus event', :'eh'::timestamptz + interval '48 hours', null, '{}', 1800, null, null, 'other') as gus_e \gset
reset role;
delete from auth.users where id = :'evg';
select t.ok((select created_by is null and updated_by is null from public.chat_events where id = :gus_e), 'deleting an account keeps the event and clears who made and changed it');
select count(*) as ge0 from public.chat_events where conversation_id = :'g7' \gset
delete from public.conversations where id = :'g7';
select t.ok(:ge0 = 1 and (select count(*) = 0 from public.chat_events where conversation_id = :'g7'), 'deleting the group deletes its events');
select t.ok((select count(*) = 0 from public.chat_events e where not exists (select 1 from public.conversations c where c.id = e.conversation_id)), 'no event is left without a group');

-- structure and privileges ---------------------------------------------------------------
select t.ok(pg_get_function_result('public.group_events(uuid)'::regprocedure)
              = 'TABLE(id bigint, kind text, title text, first_at timestamp with time zone, every_s integer, extra_s integer[], duration_s integer, until_at timestamp with time zone, note text, next_at timestamp with time zone, updated_at timestamp with time zone, updated_by_name text, my_minutes smallint[])',
            'group_events has the planned columns, in order (my_minutes added by the reminders step)');
select t.ok(pg_get_function_result('public.my_events()'::regprocedure)
              = 'TABLE(id bigint, conversation_id uuid, group_name text, is_alliance boolean, alliance_tag text, kind text, title text, first_at timestamp with time zone, every_s integer, extra_s integer[], duration_s integer, until_at timestamp with time zone, note text, next_at timestamp with time zone, my_minutes smallint[])',
            'my_events has the planned columns, in order (my_minutes added by the reminders step)');
select t.ok((select string_agg(attname || ' ' || format_type(atttypid, atttypmod), ', ' order by attnum) from pg_attribute where attrelid = 'public.chat_events'::regclass and attnum > 0 and not attisdropped)
              = 'id bigint, conversation_id uuid, kind text, title text, first_at timestamp with time zone, every_s integer, extra_s integer[], duration_s integer, until_at timestamp with time zone, note text, created_by uuid, updated_by uuid, created_at timestamp with time zone, updated_at timestamp with time zone',
            'the table has the planned columns, in order');
select t.ok(has_function_privilege('authenticated', f, 'execute') and not has_function_privilege('anon', f, 'execute'), 'members, not visitors, can call ' || f)
  from unnest(array['public.group_events(uuid)', 'public.my_events()',
                    'public.save_event(uuid,bigint,text,text,timestamptz,integer,integer[],integer,timestamptz,text)',
                    'public.delete_event(bigint)']) f;
select t.ok(not has_function_privilege('authenticated', f, 'execute') and not has_function_privilege('anon', f, 'execute'), 'nobody outside can call ' || f)
  from unnest(array['public.chat_event_next(timestamptz,integer,integer[],integer,timestamptz,timestamptz)',
                    'public.chat_event_guard(uuid,uuid,boolean)']) f;
select t.ok(not has_function_privilege('public', f, 'execute'), 'and the public cannot call ' || f)
  from unnest(array['public.chat_event_next(timestamptz,integer,integer[],integer,timestamptz,timestamptz)',
                    'public.chat_event_guard(uuid,uuid,boolean)', 'public.save_event(uuid,bigint,text,text,timestamptz,integer,integer[],integer,timestamptz,text)']) f;
select t.ok(coalesce(array_to_string(proconfig, ',') like '%search_path=""%', false), 'an empty search_path is pinned on ' || proname)
  from pg_proc where pronamespace = 'public'::regnamespace
   and proname in ('chat_event_next', 'chat_event_guard', 'group_events', 'my_events', 'save_event', 'delete_event');
select t.ok((select relrowsecurity from pg_class where oid = 'public.chat_events'::regclass), 'the events table has row level security on');
select t.ok(not has_table_privilege('authenticated', 'public.chat_events', 'select') and not has_table_privilege('authenticated', 'public.chat_events', 'insert')
            and not has_table_privilege('authenticated', 'public.chat_events', 'update') and not has_table_privilege('authenticated', 'public.chat_events', 'delete')
            and not has_table_privilege('anon', 'public.chat_events', 'insert'), 'members cannot touch the events table directly');
select t.ok(not has_sequence_privilege('authenticated', pg_get_serial_sequence('public.chat_events', 'id'), 'usage'), 'nor its id sequence');
select t.ok((select count(*) = 0 from pg_policy where polrelid = 'public.chat_events'::regclass), 'there are no row policies: reads go through the readers');
select t.ok((select count(*) = 3 from pg_indexes where schemaname = 'public' and tablename = 'chat_events'
                and indexname in ('chat_events_conversation_idx', 'chat_events_created_by_idx', 'chat_events_updated_by_idx')), 'the indexes exist');
select t.ok(pg_get_constraintdef(oid) like '%''event''%', 'the group log accepts event lines')
  from pg_constraint where conname = 'group_log_action_check';
select t.ok(not exists (select 1 from pg_trigger where tgrelid = 'public.chat_events'::regclass and not tgisinternal), 'saving an event runs no trigger (no live signal)');
-- the table's own rules, below the functions
select t.raises($$insert into public.chat_events (conversation_id, title, first_at, every_s) select id, 'x', now(), 3600 + 1 from public.conversations limit 1$$, 'chat_events_every_check', 'the table refuses a repeat off the 5-minute grid');
select t.raises($$insert into public.chat_events (conversation_id, title, first_at, every_s, extra_s) select id, 'x', now(), null, '{300}' from public.conversations limit 1$$, 'chat_events_extra_check', 'the table refuses extra starts without a repeat');
select t.raises($$insert into public.chat_events (conversation_id, title, first_at, duration_s) select id, 'x', now(), 90 from public.conversations limit 1$$, 'chat_events_duration_check', 'the table refuses a short duration');
select t.raises($$insert into public.chat_events (conversation_id, title, first_at, until_at) select id, 'x', now(), now() from public.conversations limit 1$$, 'chat_events_until_check', 'the table refuses an end that is not after the start');
select t.raises($$insert into public.chat_events (conversation_id, title, first_at, kind) select id, 'x', now(), 'zzz' from public.conversations limit 1$$, 'chat_events_kind_check', 'the table refuses an unknown type');
select t.raises($$insert into public.chat_events (conversation_id, title, first_at) select id, repeat('x', 41), now() from public.conversations limit 1$$, 'chat_events_title_check', 'the table refuses a long title');

\echo '# wave 4, step 2: phone reminders'
\set rm5 '00000000-0000-4000-8000-0000000004a1'
\set rm4 '00000000-0000-4000-8000-0000000004a2'
\set rmm '00000000-0000-4000-8000-0000000004a3'
\set rmx '00000000-0000-4000-8000-0000000004a4'
\set rmw '00000000-0000-4000-8000-0000000004a5'
\set rmo '00000000-0000-4000-8000-0000000004a6'
\set rmg '00000000-0000-4000-8000-0000000004a7'
\set rma '00000000-0000-4000-8000-0000000004a8'
insert into public.invites (code) values ('REMD0A01'), ('REMD0B01'), ('REMD0C01'), ('REMD0D01'), ('REMD0E01'), ('REMD0F01'), ('REMD0G01'), ('REMD0H01');
set role supabase_auth_admin;
select t.signup(:'rm5', 'pu_owner', 'REMD0A01', 'Rita');
select t.signup(:'rm4', 'pu_lead', 'REMD0B01', 'Leo');
select t.signup(:'rmm', 'pu_mem', 'REMD0C01', 'Mia');
select t.signup(:'rmx', 'pu_out', 'REMD0D01', 'Oskar');
select t.signup(:'rmw', 'pu_wait', 'REMD0E01', 'Wim');
select t.signup(:'rmo', 'pu_other', 'REMD0F01', 'Ola');
select t.signup(:'rmg', 'pu_gone', 'REMD0G01', 'Gil');
select t.signup(:'rma', 'pu_boss', 'REMD0H01', 'Ada');
reset role;
update public.profiles set is_admin = true where id = :'rma';
insert into public.friendships (user_a, user_b, requested_by, status)
select least(:'rm5'::uuid, f), greatest(:'rm5'::uuid, f), :'rm5', 'accepted'
  from unnest(array[:'rm4'::uuid, :'rmm'::uuid, :'rmo'::uuid, :'rmg'::uuid]) f;
grant usage on schema t to service_role;

-- helpers: a Google push address, a sign-up with good keys, and "message|sqlstate" instead of failing
create function t.ep(p text) returns text language sql immutable as $$
  select 'https://fcm.googleapis.com/fcm/send/' || p || ':APA91bH-' || md5(p);
$$;
create function t.sub(p_ep text, p_platform text default 'android', p_old text default null, p_ver int default 1)
returns int language sql as $$
  select public.push_subscribe(p_ep, repeat('B', 87), repeat('A', 22), p_ver, p_platform, p_old);
$$;
create function t.err(p_sql text) returns text language plpgsql as $$
begin
  execute p_sql;
  return 'no error';
exception when others then
  return sqlerrm || '|' || sqlstate;
end $$;
-- one result for push_settle, with the row's current lease (its try count)
create function t.r(p_id bigint, p_status int, p_retry int default null) returns jsonb language sql as $$
  select jsonb_strip_nulls(jsonb_build_object('id', p_id, 'lease', (select q.tries from public.push_queue q where q.id = p_id),
                                              'status', p_status, 'retry_after', p_retry));
$$;
-- one push to a phone, out for sending, and the push service's answer to it
create function t.answer(p_tok text, p_dev bigint, p_status int) returns int language plpgsql as $$
declare v bigint;
begin
  insert into public.push_queue (user_id, device_id, kind, due_at, status, tries, lease_until)
  select d.user_id, d.id, 'test', now(), 'sending', 1, now() + interval '1 minute' from public.push_devices d where d.id = p_dev
  returning id into v;
  return public.push_settle(p_tok, jsonb_build_array(jsonb_build_object('id', v, 'lease', 1, 'status', p_status)));
end $$;
grant execute on function t.ep(text), t.sub(text, text, text, int), t.err(text), t.r(bigint, int, int), t.answer(text, bigint, int)
  to anon, authenticated, service_role;

select set_config('request.jwt.claim.sub', :'rm5', false);
set role authenticated;
select public.create_group('Reminders alliance', array[:'rm4'::uuid, :'rmm'::uuid, :'rmo'::uuid, :'rmg'::uuid]) as rg \gset
select public.create_group('Reminders plain', array[:'rmm'::uuid]) as rg2 \gset
select public.set_group_role(:'rg', :'rm4', 'leader');
reset role;
update public.conversations set is_alliance = true, alliance_tag = 'RMD' where id = :'rg';
update public.profiles set pending = true where id = :'rmw';
select value as ptok from public.chat_meta where key = 'push_token' \gset

-- the setup: token, address, schedule ---------------------------------------------------
select t.ok(:'ptok' ~ '^[0-9a-f]{64}$', 'the push token is 64 hex characters, made in the database');
select t.ok((select value = 'https://rqfmlniwobkvlenrqfjr.supabase.co/functions/v1/chat-push' from public.chat_meta where key = 'push_url'), 'the sender''s address is stored');
select t.ok((select value = '1' from public.chat_meta where key = 'vapid_version'), 'phones start on key version 1');
select t.ok((select count(*) = 1 from cron.calls where fn = 'schedule' and args = '{"job_name": "frostline-push-tick", "schedule": "* * * * *", "command": "select public.push_tick()"}'::jsonb),
            'the tick is scheduled every minute, by name');
select t.ok((select count(*) = 1 from cron.calls where fn = 'schedule' and args = '{"job_name": "frostline-prune", "schedule": "17 3 * * *", "command": "select public.push_prune()"}'::jsonb),
            'the daily clean-up is scheduled at 03:17 UTC, by name');
set role authenticated;
select t.raises('select value from public.chat_meta where key = ''push_token''', 'permission denied', 'members cannot read the push token');
reset role;
set role anon;
select t.raises('select value from public.chat_meta', 'permission denied', 'nor can visitors');
reset role;

-- the allow-list -------------------------------------------------------------------------
select t.ok(public.chat_push_endpoint_ok(e), 'a known push service is allowed: ' || e)
  from unnest(array[
    t.ep('one'),
    'https://fcm.googleapis.com/wp/dGVzdA:APA91b_x-y',
    'https://updates.push.services.mozilla.com/wpush/v2/gAAAAABkZ-x_y=',
    'https://web.push.apple.com/QGx2Zm9yLXRlc3Q',
    'https://wns2-par02p.notify.windows.com/w/?token=BQYAAAD%2bx%2fy'
  ]) e;
select t.ok(not public.chat_push_endpoint_ok(e), 'refused: ' || coalesce(left(replace(e, chr(10), '\n'), 60), 'nothing'))
  from unnest(array[
    'http://fcm.googleapis.com/fcm/send/x',
    'https://fcm.googleapis.com:443/fcm/send/x',
    'https://evil.example.com/fcm/send/x',
    'https://fcm.googleapis.com.evil.example/x',
    'https://user@fcm.googleapis.com/x',
    'https://fcm.googleapis.com@evil.example/x',
    'https://fcm.googleapis.com/x#frag',
    'https://fcm.googleapis.com/',
    'https://fcm.googleapis.com',
    'https://push.apple.com/x',
    'https://evilpush.apple.com/x',
    'https://FCM.googleapis.com/x',
    'https://fcm.googleapis.com/a b',
    'https://fcm.googleapis.com/x' || chr(10) || 'Host: evil',
    'https://fcm.googleapis.com/' || repeat('x', 980),
    null
  ]) e;
select t.raises(format('insert into public.push_devices (user_id, endpoint, p256dh, auth) values (%L, %L, repeat(''B'', 87), repeat(''A'', 22))', :'rmm', 'https://evil.example.com/x'),
                'push_devices_endpoint_check', 'the table itself refuses an address off the list');

-- signing a phone up ------------------------------------------------------------------------
set role anon;
select t.raises(format('select public.push_subscribe(%L, repeat(''B'', 87), repeat(''A'', 22))', t.ep('anon')), 'permission denied', 'visitors cannot sign a phone up');
reset role;
select set_config('request.jwt.claim.sub', :'rmw', false);
set role authenticated;
select t.ok(t.err(format('select t.sub(%L)', t.ep('wait'))) like 'Waiting for an R5/R4%', 'a waiting account cannot sign a phone up');
reset role;
select set_config('request.jwt.claim.sub', :'rmm', false);
set role authenticated;
select t.ok(t.err(format('select t.sub(%L)', 'https://evil.example.com/push/x')) = 'Reminders don''t work in this browser yet — try Chrome|22023', 'an unknown push service: refused, in plain words');
select t.ok(t.err(format('select public.push_subscribe(%L, %L, %L)', t.ep('k'), repeat('B', 86), repeat('A', 22))) = 'This phone sent a broken reminder key — turn reminders off and on again|22023', 'a short key');
select t.ok(t.err(format('select public.push_subscribe(%L, %L, %L)', t.ep('k'), repeat('B', 87), repeat('A', 21) || '=')) like 'This phone sent a broken reminder key%', 'a padded auth key');
select t.ok(t.err(format('select public.push_subscribe(%L, %L, %L)', t.ep('k'), repeat('B', 86) || '/', repeat('A', 22))) like 'This phone sent a broken reminder key%', 'a key that is not base64url');
select t.ok(t.err(format('select public.push_subscribe(%L, null, %L)', t.ep('k'), repeat('A', 22))) like 'This phone sent a broken reminder key%', 'no key');
select t.ok(t.err(format('select t.sub(%L, null, null, 0)', t.ep('k'))) = 'This copy of Frostline is out of date — reload the page and try again|22023', 'key version 0');
reset role;
select t.ok(not exists (select 1 from public.push_devices where user_id = :'rmm'::uuid), 'nothing was saved by any of them');
set role authenticated;
select t.ok(t.sub(t.ep('m1'), 'android') = 0, 'a member signs a phone up (nothing dropped)');
select t.ok(t.sub(t.ep('m1'), 'android') = 0, 'signing the same phone up again is fine');
reset role;
select t.ok((select count(*) = 1 from public.push_devices where endpoint = t.ep('m1')), 'still one row for that phone');
select t.ok((select user_id = :'rmm'::uuid and platform = 'android' and key_version = 1 and fail_count = 0 and last_ok_at is null
               from public.push_devices where endpoint = t.ep('m1')), 'it is saved with its owner, platform and key version');
select set_config('request.jwt.claim.sub', :'rmm', false);
set role authenticated;
select t.ok(t.sub(t.ep('m2'), 'spaceship') = 0, 'an unknown platform is fine');
reset role;
select t.ok((select platform is null from public.push_devices where endpoint = t.ep('m2')), '… and stored as nothing');
-- the browser changed the address: the old one goes, in the same call
select set_config('request.jwt.claim.sub', :'rmm', false);
set role authenticated;
select t.ok(t.sub(t.ep('m2b'), 'android', t.ep('m2')) = 0, 'a changed address is saved with the old one');
reset role;
select t.ok(not exists (select 1 from public.push_devices where endpoint = t.ep('m2'))
            and exists (select 1 from public.push_devices where endpoint = t.ep('m2b')), 'the old address is gone, the new one saved');
-- someone else's old address cannot be removed that way
select set_config('request.jwt.claim.sub', :'rmo', false);
set role authenticated;
select t.ok(t.sub(t.ep('o1'), 'ios', t.ep('m1')) = 0, 'another member names my address as "old"');
reset role;
select t.ok(exists (select 1 from public.push_devices where endpoint = t.ep('m1') and user_id = :'rmm'::uuid), '… and mine stays');

-- five phones at most: the one used least recently goes
select set_config('request.jwt.claim.sub', :'rmm', false);
set role authenticated;
select t.sub(t.ep('m3')); select t.sub(t.ep('m4')); select t.sub(t.ep('m5'));
reset role;
update public.push_devices set created_at = now() - interval '10 days' where user_id = :'rmm' and endpoint <> t.ep('m5');
update public.push_devices set created_at = now() - interval '20 days' where endpoint = t.ep('m1');
update public.push_devices set last_ok_at = now() - interval '1 hour' where endpoint = t.ep('m1');
update public.push_devices set created_at = now() - interval '30 days' where endpoint = t.ep('m3');
select t.ok((select count(*) = 5 from public.push_devices where user_id = :'rmm'), 'five phones');
select set_config('request.jwt.claim.sub', :'rmm', false);
set role authenticated;
select t.ok(t.sub(t.ep('m6')) = 1, 'a sixth phone: one is turned off, and the app is told');
reset role;
select t.ok((select count(*) = 5 from public.push_devices where user_id = :'rmm'), 'still five');
select t.ok(not exists (select 1 from public.push_devices where endpoint = t.ep('m3'))
            and exists (select 1 from public.push_devices where endpoint = t.ep('m1'))
            and exists (select 1 from public.push_devices where endpoint = t.ep('m6')),
            'the oldest unused one went; an old one that got a reminder an hour ago stayed; the new one is in');
-- the limit on sign-ups
insert into public.action_log (user_id, action) select :'rmo', 'push_sub' from generate_series(1, 19);
select set_config('request.jwt.claim.sub', :'rmo', false);
set role authenticated;
select t.ok(t.err(format('select t.sub(%L)', t.ep('o2'))) = 'Too many tries — wait an hour and try again|54000', '20 sign-ups an hour, then a plain refusal');
reset role;
delete from public.action_log where user_id = :'rmo' and action = 'push_sub';

-- my phones, without their addresses
select set_config('request.jwt.claim.sub', :'rmm', false);
set role authenticated;
select t.ok((select count(*) = 5 from public.my_push_devices()), 'I see my five phones');
select t.ok((select endpoint_hash = encode(sha256(convert_to(t.ep('m6'), 'UTF8')), 'hex') from public.my_push_devices() order by created_at desc, id desc limit 1),
            'each with the hash of its address (the page finds its own)');
reset role;
select t.ok(pg_get_function_result('public.my_push_devices()'::regprocedure)
              = 'TABLE(id bigint, platform text, created_at timestamp with time zone, last_ok_at timestamp with time zone, key_version smallint, endpoint_hash text)',
            'my_push_devices never returns an address');
select set_config('request.jwt.claim.sub', :'rmo', false);
set role authenticated;
select t.ok((select count(*) = 1 from public.my_push_devices()), 'another member sees only their own');
select t.raises('select * from public.push_devices', 'permission denied', 'and nobody reads the table directly');
reset role;
insert into public.push_queue (user_id, device_id, kind, due_at) select :'rmm', d.id, 'test', now() from public.push_devices d where d.endpoint = t.ep('m4');
select set_config('request.jwt.claim.sub', :'rmo', false);
set role authenticated;
select t.ok(t.err(format('select public.push_subscribe(%L, %L, %L)', t.ep('m5'), repeat('C', 87), repeat('A', 22)))
              = 'This phone gets reminders for another account — turn them off there first|42501',
            'Mia''s phone address with OTHER keys: refused (it is not that browser)');
select t.ok(t.err(format('select public.push_subscribe(%L, %L, %L)', t.ep('m5'), repeat('B', 87), repeat('D', 22))) like 'This phone gets reminders for another account%',
            '(the auth key counts too)');
reset role;
select t.ok((select user_id = :'rmm'::uuid and p256dh = repeat('B', 87) and auth = repeat('A', 22) from public.push_devices where endpoint = t.ep('m5')), '… it stays Mia''s, keys unchanged');
set role authenticated;
-- the same browser, another account: it moves over
select t.ok(t.sub(t.ep('m4'), 'android') = 0, 'a phone that was Mia''s is signed up by Ola (a shared phone, the same keys)');
reset role;
select t.ok((select user_id = :'rmo'::uuid from public.push_devices where endpoint = t.ep('m4')), 'the phone is Ola''s now');
select t.ok(not exists (select 1 from public.push_queue q join public.push_devices d on d.id = q.device_id where d.endpoint = t.ep('m4')),
            'and Mia''s pushes still waiting for it are dropped (Ola never sees them)');

-- turning a phone off
select set_config('request.jwt.claim.sub', :'rmo', false);
set role authenticated;
select public.push_unsubscribe(t.ep('m1'));
reset role;
select t.ok(exists (select 1 from public.push_devices where endpoint = t.ep('m1')), 'nobody can turn off another person''s phone');
select set_config('request.jwt.claim.sub', :'rmm', false);
set role authenticated;
select public.push_unsubscribe(t.ep('m1'));
select public.push_unsubscribe(t.ep('m1'));
select public.push_unsubscribe('not an address');
reset role;
select t.ok(not exists (select 1 from public.push_devices where endpoint = t.ep('m1')), 'my own phone is turned off; twice, or a junk address, is silent');
insert into public.push_devices (user_id, endpoint, p256dh, auth) values (:'rmw', t.ep('w1'), repeat('B', 87), repeat('A', 22));
select set_config('request.jwt.claim.sub', :'rmw', false);
set role authenticated;
select public.push_unsubscribe(t.ep('w1'));
reset role;
select t.ok(not exists (select 1 from public.push_devices where endpoint = t.ep('w1')), 'a waiting account can still turn its phone off (signing out always cleans up)');

-- picks per event ----------------------------------------------------------------------------
insert into public.chat_events (conversation_id, kind, title, first_at, every_s, duration_s)
values (:'rg', 'bear1', 'Bear Trap 1', date_trunc('hour', now()) + interval '48 hours', 172800, 1800) returning id as rev1 \gset
insert into public.chat_events (conversation_id, kind, title, first_at, every_s, duration_s)
values (:'rg2', 'other', 'Plain thing', date_trunc('hour', now()) + interval '50 hours', null, 1800) returning id as rev2 \gset
select set_config('request.jwt.claim.sub', :'rmm', false);
set role authenticated;
select t.ok(t.err(format('select public.set_event_reminder(%s, %L)', :rev1, '{10,60,10}')) = 'no error', 'a member picks 60 and 10 minutes');
reset role;
select t.ok((select minutes = '{60,10}' from public.event_reminders where user_id = :'rmm' and event_id = :rev1), 'stored sorted and once each');
select set_config('request.jwt.claim.sub', :'rmm', false);
set role authenticated;
select t.ok((select my_minutes = '{60,10}' from public.group_events(:'rg') where id = :rev1), 'group_events shows my picks');
select t.ok((select my_minutes = '{60,10}' from public.my_events() where id = :rev1), 'and so does my_events');
select t.ok((select my_minutes is null from public.my_events() where id = :rev2), 'an event without picks: nothing');
reset role;
select count(*) as ral0 from public.action_log where user_id = :'rmm' and action = 'reminder' \gset
set role authenticated;
select public.set_event_reminder(:rev1, '{60,10}');
select public.set_event_reminder(:rev1, '{10,60}');
reset role;
select t.ok((select count(*) = :ral0 from public.action_log where user_id = :'rmm' and action = 'reminder'), 'the same picks again cost nothing');
select set_config('request.jwt.claim.sub', :'rm4', false);
set role authenticated;
select t.ok((select my_minutes is null from public.group_events(:'rg') where id = :rev1), 'another member does not see my picks');
select t.ok(t.err(format('select public.set_event_reminder(%s, %L)', :rev1, '{0}')) = 'no error', '"when it starts" (0) is accepted');
select t.ok(t.err(format('select public.set_event_reminder(%s, %L)', :rev1, '{5}')) = 'Pick when to be reminded|22023', '5 minutes is not a choice');
select t.ok(t.err(format('select public.set_event_reminder(%s, %L)', :rev1, '{10,90}')) = 'Pick when to be reminded|22023', 'nor 90');
select t.ok(t.err(format('select public.set_event_reminder(%s, array[10, null]::int[])', :rev1)) = 'Pick when to be reminded|22023', 'nor an empty pick');
select t.ok(t.err(format('select public.set_event_reminder(%s, %L)', 999999999, '{10}')) = 'That event is gone|22023', 'an event that does not exist');
select t.ok(t.err(format('select public.set_event_reminder(%s, %L)', :rev2, '{10}')) = 'You are not in this chat|42501', 'an event of a group I am not in');
reset role;
select t.ok((select minutes = '{0}' from public.event_reminders where user_id = :'rm4' and event_id = :rev1), 'the leader''s own pick, 0, is kept');
select set_config('request.jwt.claim.sub', :'rmx', false);
set role authenticated;
select t.ok(t.err(format('select public.set_event_reminder(%s, %L)', :rev1, '{10}')) = 'You are not in this chat|42501', 'an outsider cannot pick');
reset role;
select set_config('request.jwt.claim.sub', :'rmw', false);
set role authenticated;
select t.ok(t.err(format('select public.set_event_reminder(%s, %L)', :rev1, '{10}')) like 'Waiting for an R5/R4%', 'nor a waiting account');
reset role;
set role anon;
select t.raises(format('select public.set_event_reminder(%s, %L)', :rev1, '{10}'), 'permission denied', 'nor a visitor');
reset role;
select set_config('request.jwt.claim.sub', :'rm4', false);
set role authenticated;
select public.set_event_reminder(:rev1, '{}');
reset role;
select t.ok(not exists (select 1 from public.event_reminders where user_id = :'rm4' and event_id = :rev1), 'no picks: the reminder is gone');
select set_config('request.jwt.claim.sub', :'rm4', false);
set role authenticated;
select public.set_event_reminder(:rev1, null);
reset role;
select t.ok(not exists (select 1 from public.event_reminders where user_id = :'rm4' and event_id = :rev1), 'nothing (null) is the same, and silent');
-- 100 events with reminders at most
insert into public.chat_events (conversation_id, title, first_at)
select :'rg2', 'Filler ' || g, now() + interval '3 days' from generate_series(1, 100) g;
insert into public.event_reminders (user_id, event_id, minutes)
select :'rmm', e.id, '{10}' from public.chat_events e where e.title like 'Filler %' and e.conversation_id = :'rg2' order by e.id limit 99;
select t.ok((select count(*) = 100 from public.event_reminders where user_id = :'rmm'), '100 events with reminders');
select max(id) as rfill from public.chat_events where title like 'Filler %' and conversation_id = :'rg2' \gset
select set_config('request.jwt.claim.sub', :'rmm', false);
set role authenticated;
select t.ok(t.err(format('select public.set_event_reminder(%s, %L)', :rfill, '{10}')) = 'You can have reminders on up to 100 events|54000', 'the 101st is refused, in plain words');
select t.ok(t.err(format('select public.set_event_reminder(%s, %L)', :rev1, '{30}')) = 'no error', 'changing one I have is still fine');
select t.ok(t.err(format('select public.set_event_reminder(%s, %L)', :rev1, '{60,10}')) = 'no error', '(and back)');
reset role;
delete from public.chat_events where title like 'Filler %';
select t.ok((select count(*) = 1 from public.event_reminders where user_id = :'rmm'), 'removing events removes their reminders');
-- 60 changes an hour
delete from public.action_log where user_id = :'rm4' and action = 'reminder';
insert into public.action_log (user_id, action) select :'rm4', 'reminder' from generate_series(1, 59);
select set_config('request.jwt.claim.sub', :'rm4', false);
set role authenticated;
select t.ok(t.err(format('select public.set_event_reminder(%s, %L)', :rev1, '{10}')) = 'no error', 'the 60th change in an hour is fine');
select t.ok(t.err(format('select public.set_event_reminder(%s, %L)', :rev1, '{30}')) = 'Up to 60 reminder changes an hour — try again later|54000', 'the 61st change in an hour is refused');
reset role;
delete from public.event_reminders where user_id = :'rm4';
delete from public.action_log where user_id = :'rm4' and action = 'reminder';

-- the test button ----------------------------------------------------------------------------
select count(*) as nk0 from net.calls \gset
select set_config('request.jwt.claim.sub', :'rm4', false);
set role authenticated;
select t.ok(t.err('select public.push_test()') = 'Turn on reminders on this phone first|22023', 'no phone yet: told to turn reminders on first');
select t.sub(t.ep('l1'), 'android');
select t.sub(t.ep('l2'), 'desktop');
select public.push_test();
reset role;
select t.ok((select count(*) = 2 from public.push_queue where user_id = :'rm4' and kind = 'test' and status = 'queued' and due_at <= now()),
            'a test is queued for each of my phones, due now');
select t.ok((select count(*) = :nk0 + 1 from net.calls), 'and the sender is woken at once (one call)');
select t.ok((select url = 'https://rqfmlniwobkvlenrqfjr.supabase.co/functions/v1/chat-push' and headers ->> 'x-push-token' = :'ptok'
                    and timeout_milliseconds = 5000 and body = '{}'::jsonb
               from net.calls order by id desc limit 1), 'the call goes to chat-push with the token, a 5 s timeout and an empty body');
select set_config('request.jwt.claim.sub', :'rm4', false);
set role authenticated;
select public.push_test(); select public.push_test(); select public.push_test(); select public.push_test();
select t.ok(t.err('select public.push_test()') = 'You can send 5 tests an hour — try again later|54000', 'the 6th test in an hour is refused, in plain words');
reset role;
delete from public.action_log where user_id = :'rm4' and action = 'push_test';
update public.chat_meta set value = '2' where key = 'vapid_version';
select set_config('request.jwt.claim.sub', :'rm4', false);
set role authenticated;
select t.ok(t.err('select public.push_test()') = 'Turn on reminders on this phone first|22023', 'phones signed up with an old key version do not count');
reset role;
update public.chat_meta set value = '1' where key = 'vapid_version';
delete from public.push_queue;
delete from public.action_log where action = 'push_test';

-- the tick: due exactly once, members only ----------------------------------------------------
-- (times relative to now; the window is (now − 2 min, now + 30 s])
delete from public.event_reminders;
select set_config('request.jwt.claim.sub', :'rmm', false);
set role authenticated;
select t.sub(t.ep('m6'));
reset role;
select count(*) as mdev from public.push_devices where user_id = :'rmm' \gset
insert into public.chat_events (conversation_id, kind, title, first_at, every_s, duration_s)
values (:'rg', 'bear2', 'Due now', now() + interval '10 minutes 10 seconds', null, 1800) returning id as tev \gset
insert into public.event_reminders (user_id, event_id, minutes) values (:'rmm', :tev, '{30,10}');
select count(*) as nk1 from net.calls \gset
select t.ok(public.push_tick() = :mdev, 'the tick queues the 10-minute reminder once per phone (not the 30-minute one: not due)');
select t.ok((select count(*) = :mdev from public.push_queue where event_id = :tev and minutes = 10 and status = 'queued'
               and occurrence_at = (select first_at from public.chat_events where id = :tev)
               and due_at = occurrence_at - interval '10 minutes' and user_id = :'rmm'::uuid), 'one row per phone, for that start and pick');
select t.ok((select count(*) = :nk1 + 1 from net.calls), 'and wakes the sender once');
select t.ok(public.push_tick() = 0, 'a second tick queues nothing more');
select t.ok((select count(*) = :mdev from public.push_queue where event_id = :tev), 'still once per phone');
-- (still due, unleased: the tick keeps waking the sender until it claims them)
select t.ok((select count(*) = :nk1 + 2 from net.calls), 'an unclaimed due row wakes the sender again');
insert into public.push_devices (user_id, endpoint, p256dh, auth) values (:'rmm', t.ep('late'), repeat('B', 87), repeat('A', 22)) returning id as d_late \gset
select t.ok(public.push_tick() = 1, 'a phone signed up after the reminder was queued gets it too');
select t.ok((select count(*) = 1 from public.push_queue where device_id = :d_late and event_id = :tev and minutes = 10), '(once)');
delete from public.push_devices where id = :d_late;
update public.push_queue set status = 'sending', lease_until = now() + interval '90 seconds' where event_id = :tev;
select count(*) as nk2 from net.calls \gset
select public.push_tick();
select t.ok((select count(*) = :nk2 from net.calls), 'all due rows leased: no call');
update public.push_queue set lease_until = now() - interval '1 second' where id = (select min(id) from public.push_queue where event_id = :tev);
select public.push_tick();
select t.ok((select count(*) = :nk2 + 1 from net.calls), 'one lease ran out: the sender is woken (a stuck lease does not block the rest)');
delete from public.push_queue;
update public.chat_events set first_at = now() + interval '3 hours' where id = :tev;
select count(*) as nk3 from net.calls \gset
select t.ok(public.push_tick() = 0, 'nothing due: no row');
select t.ok((select count(*) = :nk3 from net.calls), '… and no call at all');
-- a phone signed up 20 minutes after a 60-minute reminder went out (the start still to come) gets it then
insert into public.chat_events (conversation_id, title, first_at) values (:'rg', 'In 40 minutes', now() + interval '40 minutes') returning id as lev \gset
insert into public.event_reminders (user_id, event_id, minutes) values (:'rmm', :lev, '{60}');
insert into public.push_queue (user_id, device_id, kind, event_id, occurrence_at, minutes, due_at, status)
select :'rmm', d.id, 'reminder', :lev, now() + interval '40 minutes', 60, now() - interval '20 minutes', 'sent' from public.push_devices d where d.user_id = :'rmm';
insert into public.push_devices (user_id, endpoint, p256dh, auth) values (:'rmm', t.ep('late2'), repeat('B', 87), repeat('A', 22)) returning id as d_late \gset
select t.ok(public.push_tick() = 1, 'a phone signed up after a reminder went out gets it too, until the start');
select t.ok((select status = 'queued' and due_at < now() from public.push_queue where device_id = :d_late and event_id = :lev), '(due now)');
delete from public.chat_events where id = :lev;
delete from public.push_devices where id = :d_late;
delete from public.push_queue;
-- the window edges
update public.chat_events set first_at = now() + interval '10 minutes' - interval '100 seconds' where id = :tev;
select t.ok(public.push_tick() = :mdev, 'due 100 s ago (a late tick): still sent');
delete from public.push_queue;
update public.chat_events set first_at = now() + interval '10 minutes' - interval '130 seconds' where id = :tev;
select t.ok(public.push_tick() = 0, 'due over 2 minutes ago: too late, dropped');
update public.chat_events set first_at = now() + interval '10 minutes 40 seconds' where id = :tev;
select t.ok(public.push_tick() = 0, 'due in 40 s: not yet');
-- repeating events, extra starts and "when it starts"
update public.chat_events set first_at = now() - interval '5 days' + interval '10 seconds', every_s = 3600 where id = :tev;
select t.ok(public.push_tick() = 0, 'an hourly series starting now has no 10-minute reminder due right now');
update public.event_reminders set minutes = '{0}' where event_id = :tev;
select t.ok(public.push_tick() = :mdev, '… but "when it starts" is due');
select t.ok((select count(*) = :mdev from public.push_queue where event_id = :tev and minutes = 0
               and occurrence_at = (select first_at + interval '5 days' from public.chat_events where id = :tev)), 'for this hour''s start, counted in whole seconds');
delete from public.push_queue;
-- an hourly event that lasts the whole hour: while one start is still running, the NEXT start's
-- 10-minute reminder is due (the maths asks for the next start, not the one still on)
update public.chat_events set first_at = now() - interval '5 days' + interval '10 minutes 10 seconds', every_s = 3600, duration_s = 3600 where id = :tev;
update public.event_reminders set minutes = '{10}' where event_id = :tev;
select t.ok(public.push_tick() = :mdev, 'a start still running does not hide the next start''s reminder');
select t.ok((select count(*) = :mdev from public.push_queue where event_id = :tev and minutes = 10
               and occurrence_at = (select first_at + interval '5 days' from public.chat_events where id = :tev)), '(the next start, due in 10 minutes)');
update public.chat_events set duration_s = 1800 where id = :tev;
update public.event_reminders set minutes = '{0}' where event_id = :tev;
delete from public.push_queue;
update public.chat_events set first_at = now() - interval '14 days' + interval '20 seconds' - interval '2 days', every_s = 1209600, extra_s = '{172800}' where id = :tev;
select t.ok(public.push_tick() = :mdev, 'Crazy Joe''s second start (2 days into a 2-week cycle) is due too');
delete from public.push_queue;
update public.chat_events set first_at = now() + interval '10 seconds', every_s = null, extra_s = '{}' where id = :tev;
-- members only
insert into public.event_reminders (user_id, event_id, minutes) values (:'rmx', :tev, '{0}');      -- left over: not a member
insert into public.push_devices (user_id, endpoint, p256dh, auth) values (:'rmx', t.ep('x1'), repeat('B', 87), repeat('A', 22));
update public.profiles set pending = true where id = :'rmo';                                        -- a member made to wait
insert into public.event_reminders (user_id, event_id, minutes) values (:'rmo', :tev, '{0}');
select public.push_tick();
select t.ok((select count(*) = 0 from public.push_queue where user_id = :'rmx'), 'a reminder row of someone not in the group is never queued');
select t.ok((select count(*) = 0 from public.push_queue where user_id = :'rmo'), 'nor one of a waiting account');
select t.ok((select count(*) = :mdev from public.push_queue where user_id = :'rmm'), 'the member''s is');
insert into public.push_queue (user_id, device_id, kind, event_id, occurrence_at, minutes, due_at, status)
select :'rmx', d.id, 'reminder', :tev, (select first_at from public.chat_events where id = :tev), 0, now(), 'sent' from public.push_devices d where d.endpoint = t.ep('x1');
insert into public.push_devices (user_id, endpoint, p256dh, auth) values (:'rmx', t.ep('x2'), repeat('B', 87), repeat('A', 22));
select public.push_tick();
select t.ok((select count(*) = 0 from public.push_queue where user_id = :'rmx' and status <> 'sent'), '(not even for a new phone of theirs, after one was sent)');
delete from public.push_devices where endpoint = t.ep('x2');
delete from public.push_queue where user_id = :'rmx';
update public.profiles set pending = false where id = :'rmo';
delete from public.event_reminders where user_id in (:'rmx', :'rmo');
delete from public.push_queue;
-- phones with an old key version are skipped
update public.push_devices set key_version = 2 where endpoint = t.ep('m6');
select t.ok(public.push_tick() = :mdev - 1, 'a phone signed up with another key version gets nothing (it signs up again by itself)');
update public.push_devices set key_version = 1 where endpoint = t.ep('m6');
delete from public.push_queue;
-- at most 40 reminder pushes an hour per person; the rest are kept as 'dropped' and counted
insert into public.chat_events (conversation_id, title, first_at)
select :'rg', 'Flood ' || g, now() + interval '10 seconds' from generate_series(1, 42) g;
insert into public.event_reminders (user_id, event_id, minutes)
select :'rm4', e.id, '{0}' from public.chat_events e where e.title like 'Flood %';
select count(*) as ldev from public.push_devices where user_id = :'rm4' \gset
update public.chat_events set first_at = now() + interval '3 hours' where id = :tev;     -- (out of the way)
select t.ok(public.push_tick() = 40 * :ldev, '42 events at once: 40 reminders an hour are queued (to every phone)');
select t.ok((select count(distinct event_id) = 40 from public.push_queue where user_id = :'rm4' and status = 'queued'), '(40 different ones)');
select t.ok((select count(distinct event_id) = 2 and count(*) = 2 * :ldev from public.push_queue where user_id = :'rm4' and status = 'dropped'),
            'the other 2 are kept as dropped, never sent');
select t.ok(public.push_tick() = 0, 'the next tick adds nothing');
insert into public.chat_events (conversation_id, title, first_at) values (:'rg', 'Flood 43', now() + interval '10 seconds') returning id as f43 \gset
insert into public.event_reminders (user_id, event_id, minutes) values (:'rm4', :f43, '{0}');
select t.ok(public.push_tick() = 0, 'one more in the same hour: dropped too');
select t.ok((select bool_and(status = 'dropped') from public.push_queue where event_id = :f43), '(kept as dropped)');
select set_config('request.jwt.claim.sub', :'rma', false);
set role authenticated;
select t.ok((select push_dropped_7d = 3 from public.admin_capacity()), 'Admin → Room counts the dropped ones (once per reminder, not per phone)');
reset role;
insert into public.push_devices (user_id, endpoint, p256dh, auth) values (:'rm4', t.ep('l3'), repeat('B', 87), repeat('A', 22)) returning id as d_l3 \gset
select t.ok(public.push_tick() = 40, 'a phone signed up now gets the 40 queued ones…');
select t.ok(not exists (select 1 from public.push_queue q join public.chat_events e on e.id = q.event_id
                         where q.device_id = :d_l3 and e.title in ('Flood 41', 'Flood 42', 'Flood 43')), '… never the dropped ones');
delete from public.push_devices where id = :d_l3;
-- picks taken away free the hour's budget: their waiting pushes go, dropped ones do not count
select array_agg(id) as f123 from public.chat_events where title in ('Flood 1', 'Flood 2', 'Flood 3') \gset
select set_config('request.jwt.claim.sub', :'rm4', false);
set role authenticated;
select public.set_event_reminder(x, '{}') from unnest(:'f123'::bigint[]) x;
reset role;
insert into public.chat_events (conversation_id, title, first_at)
select :'rg', 'Flood b' || g, now() + interval '10 seconds' from generate_series(1, 3) g;
insert into public.event_reminders (user_id, event_id, minutes)
select :'rm4', e.id, '{0}' from public.chat_events e where e.title like 'Flood b%';
select t.ok(public.push_tick() = 3 * :ldev, 'three picks taken away: three new ones fit in the hour again (the dropped ones never counted)');
set role service_role;
select t.ok((select count(*) = 40 * :ldev from public.push_claim(:'ptok', 100)), 'dropped ones are never handed out');
reset role;
delete from public.chat_events where title like 'Flood %';
delete from public.push_queue;

-- claiming and settling (the Edge Function, with the server key) --------------------------------
update public.chat_events set title = 'Bear' || chr(8238) || ' Trap' || chr(8203) || ' 2', first_at = now() + interval '10 minutes 5 seconds' where id = :tev;
update public.event_reminders set minutes = '{10}' where event_id = :tev and user_id = :'rmm';
select public.push_tick();
set role authenticated;
select t.raises(format('select * from public.push_claim(%L)', :'ptok'), 'permission denied', 'members cannot claim pushes');
select t.raises(format('select public.push_settle(%L, ''[]'')', :'ptok'), 'permission denied', 'or settle them');
select t.raises('select public.push_tick()', 'permission denied', 'or run the tick');
select t.raises('select public.push_kick()', 'permission denied', 'or wake the sender');
select t.raises('select public.push_prune()', 'permission denied', 'or the clean-up');
reset role;
set role anon;
select t.raises(format('select * from public.push_claim(%L)', :'ptok'), 'permission denied', 'nor can visitors');
reset role;
delete from public.chat_meta where key = 'push_bad_token';
set role service_role;
select t.raises(format('select * from public.push_claim(%L, 40)', repeat('0', 64)), 'Not allowed', 'a wrong token is refused');
select t.raises('select * from public.push_claim(null, 40)', 'Not allowed', 'and so is none');
select t.raises(format('select public.push_settle(%L, ''[]'')', repeat('0', 64)), 'Not allowed', 'settling with a wrong token too');
reset role;
select t.ok(not exists (select 1 from public.chat_meta where key = 'push_bad_token'), 'a refusal writes nothing (no write a caller could set off)');
set role service_role;
select public.push_bad_token(2);
select public.push_bad_token(1);
reset role;
select t.ok((select value = '3' from public.chat_meta where key = 'push_bad_token'), 'chat-push''s batched reports of wrong tokens are added up');
set role authenticated;
select t.raises('select public.push_bad_token(5)', 'permission denied', 'members cannot touch that count');
reset role;
select set_config('request.jwt.claim.sub', :'rma', false);
set role authenticated;
select t.ok((select push_bad_token_24h = 3 from public.admin_capacity()), 'and Admin → Room shows the count');
reset role;
select t.ok((select count(*) = :mdev from public.push_queue where status = 'queued' and lease_until is null and tries = 0), 'the rows were not touched');
set role service_role;
create temp table claimed as select * from public.push_claim(:'ptok', 40);
reset role;
select t.ok((select count(*) = :mdev from claimed), 'the right token claims every due row');
select t.ok((select count(*) = :mdev from public.push_queue where status = 'sending' and tries = 1
               and lease_until between now() + interval '80 seconds' and now() + interval '100 seconds'), 'leased for 90 s, one try each');
select t.ok((select bool_and(c.endpoint = d.endpoint and c.p256dh = d.p256dh and c.auth = d.auth)
               from claimed c join public.push_queue q on q.id = c.queue_id join public.push_devices d on d.id = q.device_id), 'with each phone''s address and keys');
select t.ok((select bool_and(lease = 1) from claimed), 'and its lease (this claim is try 1)');
select t.ok((select bool_and((select array_agg(k order by k) from jsonb_object_keys(payload) k) = '{c,e,min,start,t,title,u}') from claimed),
            'the payload holds exactly the checked fields (no text beyond them)');
select t.ok((select bool_and(payload ->> 't' = 'r' and (payload ->> 'e')::bigint = :tev and payload ->> 'c' = :'rg'
                              and (payload ->> 'min')::int = 10 and payload ->> 'title' = 'Bear Trap 2'
                              and payload ->> 'u' = left(encode(sha256(convert_to(:'rmm', 'UTF8')), 'hex'), 8)
                              and (payload ->> 'start')::timestamptz = (select date_trunc('second', first_at) from public.chat_events where id = :tev)
                              and payload ->> 'start' ~ '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$') from claimed),
            'event, group, minutes, the start in UTC, a short user tag, and the title without direction or invisible characters');
select t.ok((select bool_and(ttl between 590 and 610) from claimed), 'TTL: the seconds until the start');
select t.ok((select bool_and(topic ~ '^[A-Za-z0-9_-]{1,32}$') and count(distinct topic) = :mdev from claimed), 'a short base64url topic, one per phone');
set role service_role;
select t.ok((select count(*) = 0 from public.push_claim(:'ptok', 40)), 'leased rows are not claimed twice');
reset role;
update public.push_queue set lease_until = now() - interval '1 second' where id = (select min(queue_id) from claimed);
set role service_role;
select t.ok((select count(*) = 1 from public.push_claim(:'ptok', 40)), 'a run-out lease can be claimed again');
reset role;
select t.ok((select tries = 2 from public.push_queue where id = (select min(queue_id) from claimed)), '… which counts as another try');
update public.push_queue set lease_until = now() - interval '1 second', status = 'queued';
set role service_role;
select t.ok((select count(*) = 1 from public.push_claim(:'ptok', 1)), 'the limit is kept');
reset role;
update public.push_queue set lease_until = null, status = 'queued';
-- what never goes out
insert into public.push_queue (user_id, device_id, kind, event_id, occurrence_at, minutes, due_at)
select :'rmm', d.id, 'reminder', :tev, now() - interval '1 second', 10, now() - interval '1 minute'
  from public.push_devices d where d.endpoint = t.ep('m6') returning id as q_started \gset
update public.push_queue set tries = 4 where id = (select min(queue_id) from claimed) returning id as q_tired \gset
insert into public.push_queue (user_id, device_id, kind, due_at, created_at)
select :'rmm', d.id, 'test', now() - interval '11 minutes', now() - interval '11 minutes' from public.push_devices d where d.endpoint = t.ep('m6') returning id as q_oldtest \gset
insert into public.push_queue (user_id, device_id, kind, event_id, occurrence_at, minutes, due_at)
select :'rmx', d.id, 'reminder', :tev, (select first_at from public.chat_events where id = :tev), 10, now()
  from public.push_devices d where d.endpoint = t.ep('x1') returning id as q_outsider \gset
insert into public.event_reminders (user_id, event_id, minutes) values (:'rmx', :tev, '{10}');   -- (a stale pick, too)
insert into public.push_queue (user_id, device_id, kind, event_id, occurrence_at, minutes, due_at)
select :'rmm', d.id, 'reminder', :tev, (select first_at from public.chat_events where id = :tev), 30, now()
  from public.push_devices d where d.endpoint = t.ep('m6') returning id as q_unpicked \gset
set role service_role;
create temp table claimed2 as select * from public.push_claim(:'ptok', 40);
reset role;
select t.ok((select status = 'failed' from public.push_queue where id = :q_started), 'a start that has begun: failed, never sent');
select t.ok((select status = 'failed' from public.push_queue where id = :q_tired), 'a row tried 4 times: failed');
select t.ok((select status = 'failed' from public.push_queue where id = :q_oldtest), 'a test older than 10 minutes: failed');
select t.ok((select status = 'gone' from public.push_queue where id = :q_outsider), 'someone no longer in the group: gone (checked again when sending)');
select t.ok((select status = 'gone' from public.push_queue where id = :q_unpicked), 'a pick that was taken away: gone');
select t.ok((select count(*) = 0 from claimed2 where queue_id in (:q_started, :q_tired, :q_oldtest, :q_outsider, :q_unpicked)), 'none of them is handed out');
select t.ok((select count(*) = :mdev - 1 from claimed2), 'the rest are');
delete from public.event_reminders where user_id = :'rmx';
update public.push_queue set status = 'queued', lease_until = null where id in (select queue_id from claimed2);
update public.chat_events set first_at = first_at + interval '5 minutes' where id = :tev;
set role service_role;
select t.ok((select count(*) = 0 from public.push_claim(:'ptok', 40)), 'the leaders moved the event: the old start is not sent');
reset role;
select t.ok((select count(*) = :mdev - 1 from public.push_queue where id in (select queue_id from claimed2) and status = 'gone'), '… it is marked gone');
update public.chat_events set first_at = first_at - interval '5 minutes' where id = :tev;
delete from public.push_queue;
-- "when it starts": the tick that queues it runs just after the start, so it still goes out
-- (for 2 minutes); later than that it is dropped
insert into public.chat_events (conversation_id, title, first_at) values (:'rg', 'Starting now', now() - interval '20 seconds') returning id as zev \gset
insert into public.chat_events (conversation_id, title, first_at) values (:'rg', 'Started a while ago', now() - interval '150 seconds') returning id as zev2 \gset
insert into public.event_reminders (user_id, event_id, minutes) values (:'rmm', :zev, '{0}'), (:'rmm', :zev2, '{0}');
update public.chat_events set first_at = first_at + interval '1 hour' where id = :tev;    -- (out of the way)
select t.ok(public.push_tick() = :mdev, 'a start 20 s ago: its "when it starts" reminder is queued');
select t.ok((select count(*) = :mdev from public.push_queue where event_id = :zev and minutes = 0), '(for that start)');
insert into public.push_queue (user_id, device_id, kind, event_id, occurrence_at, minutes, due_at)
select :'rmm', d.id, 'reminder', :zev2, now() - interval '150 seconds', 0, now() - interval '150 seconds'
  from public.push_devices d where d.endpoint = t.ep('m6') returning id as q_zlate \gset
set role service_role;
create temp table claimed_z as select * from public.push_claim(:'ptok', 40);
reset role;
select t.ok((select count(*) = :mdev from claimed_z) and (select bool_and((payload ->> 'min')::int = 0 and ttl = 60) from claimed_z),
            '… and sent (TTL one minute)');
select t.ok((select status = 'failed' from public.push_queue where id = :q_zlate), 'over 2 minutes after the start: dropped');
delete from public.chat_events where id in (:zev, :zev2);
update public.chat_events set first_at = first_at - interval '1 hour' where id = :tev;
delete from public.push_queue;
-- a pick taken away takes back its waiting pushes (the ones already sent stay)
update public.chat_events set first_at = first_at + interval '1 hour' where id = :tev;
insert into public.push_queue (user_id, device_id, kind, event_id, occurrence_at, minutes, due_at, status)
select :'rmm', d.id, 'reminder', :tev, (select first_at from public.chat_events where id = :tev), m, now() + interval '1 hour', s
  from public.push_devices d, (values (30::smallint, 'queued'), (10::smallint, 'queued'), (60::smallint, 'sent')) v(m, s) where d.endpoint = t.ep('m6');
update public.event_reminders set minutes = '{60,30,10}' where user_id = :'rmm' and event_id = :tev;
select set_config('request.jwt.claim.sub', :'rmm', false);
set role authenticated;
select public.set_event_reminder(:tev, '{10,60}');
reset role;
select t.ok((select array_agg(minutes order by minutes) = '{10,60}' from public.push_queue where user_id = :'rmm' and event_id = :tev),
            'taking 30 away drops its waiting push; 10 stays, and the 60 already sent stays');
update public.chat_events set first_at = first_at - interval '1 hour' where id = :tev;
delete from public.push_queue;
-- a test push's payload
select set_config('request.jwt.claim.sub', :'rmm', false);
set role authenticated;
select public.push_test();
reset role;
set role service_role;
create temp table claimed3 as select * from public.push_claim(:'ptok', 40);
reset role;
select t.ok((select count(*) = :mdev and bool_and(payload = jsonb_build_object('t', 'test', 'u', left(encode(sha256(convert_to(:'rmm', 'UTF8')), 'hex'), 8)))
                    and bool_and(ttl = 600) from claimed3), 'a test push carries only its kind and the user tag');
-- settling
select (array_agg(queue_id order by queue_id))[1] as s_ok, (array_agg(queue_id order by queue_id))[2] as s_gone,
       (array_agg(queue_id order by queue_id))[3] as s_busy from claimed3 \gset
select device_id as d_gone from public.push_queue where id = :s_gone \gset
select device_id as d_ok from public.push_queue where id = :s_ok \gset
update public.push_devices set fail_count = 3 where id = :d_ok;
set role service_role;
select t.ok(public.push_settle(:'ptok', jsonb_build_array(jsonb_build_object('id', :s_ok, 'status', 201))) = 0
            and public.push_settle(:'ptok', jsonb_build_array(jsonb_build_object('id', :s_ok, 'lease', 7, 'status', 201))) = 0,
            'a result without the current lease (or from an earlier claim) is ignored');
select t.ok(public.push_settle(:'ptok', jsonb_build_array(t.r(:s_ok, 201), t.r(:s_gone, 410), t.r(:s_busy, 429, 120))) = 3,
            'three results settled');
reset role;
select t.ok((select status = 'sent' and last_status = 201 and lease_until is null from public.push_queue where id = :s_ok), '201: sent');
select t.ok((select last_ok_at > now() - interval '1 minute' and fail_count = 0 from public.push_devices where id = :d_ok), '… the phone''s last good send is noted and its failures reset');
select t.ok(not exists (select 1 from public.push_devices where id = :d_gone) and not exists (select 1 from public.push_queue where id = :s_gone),
            '410: the phone''s address is dead — the phone and its rows are removed');
select t.ok((select status = 'queued' and lease_until is null and last_status = 429 and due_at between now() + interval '110 seconds' and now() + interval '130 seconds'
               from public.push_queue where id = :s_busy), '429 with Retry-After: tried again after that');
select t.ok((select fail_count = 1 from public.push_devices d join public.push_queue q on q.device_id = d.id where q.id = :s_busy), '… and the phone''s failures counted');
set role service_role;
select t.ok(public.push_settle(:'ptok', jsonb_build_array(t.r(:s_busy, 201))) = 0, 'a row that is not out for sending is left alone');
reset role;
-- more answers
delete from public.push_queue;
select set_config('request.jwt.claim.sub', :'rmm', false);
set role authenticated;
select t.sub(t.ep('m7')); select t.sub(t.ep('m8')); select t.sub(t.ep('m9'));
select public.push_test();
reset role;
update public.push_queue set tries = 1;
update public.push_queue set tries = 3 where id = (select max(id) from public.push_queue);
update public.push_queue set tries = 2 where id = (select min(id) from public.push_queue);
set role service_role;
create temp table claimed4 as select * from public.push_claim(:'ptok', 40);
reset role;
select (array_agg(q.id order by q.tries, q.id)) as ids from public.push_queue q where q.id in (select queue_id from claimed4) \gset
select t.ok((select count(*) >= 5 from claimed4), '(five or more phones to answer for)');
select (string_to_array(trim(both '{}' from :'ids'), ','))[1]::bigint as a1, (string_to_array(trim(both '{}' from :'ids'), ','))[2]::bigint as a2,
       (string_to_array(trim(both '{}' from :'ids'), ','))[3]::bigint as a3, (string_to_array(trim(both '{}' from :'ids'), ','))[4]::bigint as a4 \gset
select max(id) as a5 from public.push_queue where id in (select queue_id from claimed4) \gset
set role service_role;
-- a late report from an earlier run (run A's lease) lands after run B claimed the row again: ignored
select t.ok(public.push_settle(:'ptok', jsonb_build_array(jsonb_build_object('id', :a1, 'lease', (select tries - 1 from public.push_queue where id = :a1), 'status', 201))) = 0
            and (select status = 'sending' from public.push_queue where id = :a1), 'a late report under an old lease does not settle the re-claimed row');
select public.push_settle(:'ptok', jsonb_build_array(t.r(:a1, 503), t.r(:a2, 0), t.r(:a3, 404), t.r(:a4, 413), t.r(:a5, 500))
                                   || '[{"id": "junk", "status": "x"}, 7, null]'::jsonb);
select t.ok(public.push_settle(:'ptok', '{"not": "a list"}') = 0 and public.push_settle(:'ptok', null) = 0, 'junk input settles nothing and breaks nothing');
reset role;
select t.ok((select status = 'queued' and last_status = 503 and due_at between now() + interval '110 seconds' and now() + interval '130 seconds' from public.push_queue where id = :a1),
            '503 on the 2nd try: again in 2 minutes');
select t.ok((select status = 'queued' and last_status = 0 and due_at between now() + interval '110 seconds' and now() + interval '130 seconds' from public.push_queue where id = :a2),
            'no answer at all: tried again later too');
select t.ok(not exists (select 1 from public.push_queue where id = :a3), '404: the phone is removed as well');
select t.ok((select status = 'failed' and last_status = 413 from public.push_queue where id = :a4), '413: failed, not tried again');
select t.ok((select status = 'failed' and last_status = 500 from public.push_queue where id = :a5), 'a server error on the 4th try: failed for good');
update public.push_queue set status = 'sending', lease_until = now() + interval '1 minute' where id = :a1;
set role service_role;
select public.push_settle(:'ptok', jsonb_build_array(t.r(:a1, 403)));
reset role;
select t.ok((select status = 'failed' and last_status = 403 from public.push_queue where id = :a1), '403 (a set-up problem): failed, not tried again');
update public.push_queue set status = 'sending', lease_until = now() + interval '1 minute', tries = 1 where id = :a2;
set role service_role;
select public.push_settle(:'ptok', jsonb_build_array(t.r(:a2, 429, 99999)));
reset role;
select t.ok((select due_at between now() + interval '890 seconds' and now() + interval '910 seconds' from public.push_queue where id = :a2), 'a huge Retry-After is cut to 15 minutes');
-- refused three times in a row (400/401/403) and never reached: the phone goes; one that once worked stays
insert into public.push_devices (user_id, endpoint, p256dh, auth) values (:'rmm', t.ep('r1'), repeat('B', 87), repeat('A', 22)) returning id as d_r1 \gset
insert into public.push_devices (user_id, endpoint, p256dh, auth, last_ok_at) values (:'rmm', t.ep('r2'), repeat('B', 87), repeat('A', 22), now() - interval '1 day') returning id as d_r2 \gset
set role service_role;
select t.answer(:'ptok', :d_r1, 403); select t.answer(:'ptok', :d_r1, 401);
reset role;
select t.ok((select rejects = 2 from public.push_devices where id = :d_r1), 'two refusals: still there');
set role service_role;
select t.answer(:'ptok', :d_r1, 503);
reset role;
select t.ok((select rejects = 0 from public.push_devices where id = :d_r1), 'another answer in between starts the count again');
set role service_role;
select t.answer(:'ptok', :d_r1, 400); select t.answer(:'ptok', :d_r1, 403); select t.answer(:'ptok', :d_r1, 413); select t.answer(:'ptok', :d_r1, 403);
reset role;
select t.ok((select rejects = 1 from public.push_devices where id = :d_r1), 'a 413 (our message, not the phone) in between starts the count again too');
set role service_role;
select t.answer(:'ptok', :d_r1, 403);
reset role;
select t.ok(exists (select 1 from public.push_devices where id = :d_r1), '(two in a row again)');
set role service_role;
select t.answer(:'ptok', :d_r1, 403);
reset role;
select t.ok(not exists (select 1 from public.push_devices where id = :d_r1), 'the third in a row: a phone that never got a reminder is removed');
set role service_role;
select t.answer(:'ptok', :d_r2, 403); select t.answer(:'ptok', :d_r2, 403); select t.answer(:'ptok', :d_r2, 403); select t.answer(:'ptok', :d_r2, 403);
reset role;
select t.ok((select rejects = 4 from public.push_devices where id = :d_r2), 'one that worked before is kept (a set-up problem on our side must not wipe phones)');
set role service_role;
select t.answer(:'ptok', :d_r2, 201);
reset role;
select t.ok((select rejects = 0 and fail_count = 0 from public.push_devices where id = :d_r2), 'a good answer clears the count');
delete from public.push_devices where id = :d_r2;
select (select count(*) from public.push_devices) as n_dev, (select count(*) from public.push_queue where status = 'sent') as n_sent,
       (select count(*) from public.push_queue where status = 'failed') as n_failed \gset
select set_config('request.jwt.claim.sub', :'rma', false);
set role authenticated;
select t.ok((select push_devices = :n_dev and push_sent_7d = :n_sent and push_failed_7d = :n_failed and push_failed_7d >= 2 from public.admin_capacity()),
            'Admin → Room counts phones, pushes sent and failed in the last 7 days');
reset role;
select t.ok(pg_get_function_result('public.admin_capacity()'::regprocedure) like '%last_ping timestamp with time zone, push_devices integer, push_sent_7d integer, push_failed_7d integer, push_bad_token_24h integer, push_dropped_7d integer)',
            'admin_capacity gains its five columns at the end');
update public.chat_meta set updated_at = now() - interval '25 hours' where key = 'push_bad_token';
select set_config('request.jwt.claim.sub', :'rma', false);
set role authenticated;
select t.ok((select push_bad_token_24h = 0 from public.admin_capacity()), 'wrong tokens older than a day are not shown');
reset role;
set role service_role;
select public.push_bad_token(1);
reset role;
select t.ok((select value = '1' from public.chat_meta where key = 'push_bad_token'), '… and the count starts again');

-- leaving, removal and bans drop reminders --------------------------------------------------------
delete from public.push_queue;
insert into public.chat_events (conversation_id, title, first_at) values (:'rg2', 'Plain later', now() + interval '1 day') returning id as rev3 \gset
insert into public.event_reminders (user_id, event_id, minutes) values (:'rmm', :rev3, '{10}');
select t.ok((select count(*) = 2 from public.event_reminders where user_id = :'rmm'), 'Mia has picks in two groups');
insert into public.push_devices (user_id, endpoint, p256dh, auth) values (:'rmm', t.ep('lv'), repeat('B', 87), repeat('A', 22)) returning id as d_lv \gset
insert into public.push_queue (user_id, device_id, kind, event_id, occurrence_at, minutes, due_at, status)
select :'rmm', :d_lv, 'reminder', :tev, (select first_at from public.chat_events where id = :tev), m, now(), s
  from (values (10::smallint, 'queued'), (30::smallint, 'sent')) v(m, s);
select set_config('request.jwt.claim.sub', :'rmm', false);
set role authenticated;
select public.leave_conversation(:'rg');
reset role;
select t.ok(not exists (select 1 from public.event_reminders where user_id = :'rmm' and event_id = :tev), 'leaving drops my picks for that group');
select t.ok(exists (select 1 from public.event_reminders where user_id = :'rmm' and event_id = :rev3), 'but not for my other groups');
select t.ok(not exists (select 1 from public.push_queue where user_id = :'rmm' and status = 'queued'), 'and my waiting pushes for it');
select t.ok(exists (select 1 from public.push_queue where user_id = :'rmm' and status = 'sent'), '(what was already sent stays, for the numbers)');
select t.ok(exists (select 1 from public.push_devices where user_id = :'rmm'), 'my phones stay (they are mine, not the group''s)');
insert into public.event_reminders (user_id, event_id, minutes) values (:'rmo', :tev, '{10}'), (:'rmg', :tev, '{10}'), (:'rm4', :tev, '{10}');
select set_config('request.jwt.claim.sub', :'rm5', false);
set role authenticated;
select public.remove_group_member(:'rg', :'rmo');
reset role;
select t.ok(not exists (select 1 from public.event_reminders where user_id = :'rmo'), 'being removed by the R5 drops them');
select set_config('request.jwt.claim.sub', :'rma', false);
set role authenticated;
select public.admin_remove_from_group(:'rg', :'rm4');
reset role;
select t.ok(not exists (select 1 from public.event_reminders where user_id = :'rm4'), 'so does a Frostline admin removing someone');
select t.ok((select role = 'owner' from public.conversation_members where conversation_id = :'rg' and user_id = :'rm5'), '(the rest of the trigger still works: the owner is still the owner)');
select set_config('request.jwt.claim.sub', :'rmg', false);
set role authenticated;
select t.sub(t.ep('g1'));
reset role;
delete from auth.users where id = :'rmg';
select t.ok(not exists (select 1 from public.event_reminders where user_id = :'rmg') and not exists (select 1 from public.push_devices where endpoint = t.ep('g1')),
            'a removed account (a ban) loses its picks and phones');
delete from public.chat_events where id = :tev;
select t.ok(not exists (select 1 from public.push_queue where event_id = :tev), 'removing an event removes its pushes');

-- the daily clean-up ----------------------------------------------------------------------------
delete from public.push_queue;
insert into public.push_queue (user_id, device_id, kind, due_at, status, created_at)
values (:'rmm', :d_lv, 'test', now() - interval '8 days', 'sent', now() - interval '8 days'),
       (:'rmm', :d_lv, 'test', now() - interval '6 days', 'sent', now() - interval '6 days');
insert into public.push_devices (user_id, endpoint, p256dh, auth, fail_count, last_ok_at)
values (:'rmm', t.ep('p1'), repeat('B', 87), repeat('A', 22), 10, now() - interval '31 days'),
       (:'rmm', t.ep('p2'), repeat('B', 87), repeat('A', 22), 10, now() - interval '29 days');
insert into public.action_log (user_id, action, created_at) values (:'rmm', 'prune-old', now() - interval '3 days'), (:'rmm', 'prune-new', now() - interval '1 hour');
insert into cron.job_run_details (jobid, status, end_time) values (1, 'succeeded', now() - interval '4 days'), (1, 'succeeded', now() - interval '1 day');
insert into public.chat_events (conversation_id, title, first_at, duration_s) values (:'rg2', 'Over (one-off)', now() - interval '2 hours', 1800) returning id as pe1 \gset
insert into public.chat_events (conversation_id, title, first_at, every_s, until_at) values (:'rg2', 'Over (series)', now() - interval '10 days', 86400, now() - interval '3 days') returning id as pe2 \gset
insert into public.chat_events (conversation_id, title, first_at, duration_s) values (:'rg2', 'Running', now() - interval '10 minutes', 1800) returning id as pe3 \gset
insert into public.chat_events (conversation_id, title, first_at, every_s) values (:'rg2', 'Every day', now() - interval '10 days', 86400) returning id as pe4 \gset
insert into public.event_reminders (user_id, event_id, minutes) values (:'rmm', :pe1, '{10}'), (:'rmm', :pe2, '{10}'), (:'rmm', :pe3, '{10}'), (:'rmm', :pe4, '{10}');
select public.push_prune();
select t.ok((select array_agg(event_id order by event_id) = array[:pe3, :pe4]::bigint[] from public.event_reminders where event_id in (:pe1, :pe2, :pe3, :pe4)),
            'picks on events that are over go (a one-off that ended, a series past its end); running and coming ones stay');
delete from public.chat_events where id in (:pe1, :pe2, :pe3, :pe4);
select t.ok((select count(*) = 1 from public.push_queue), 'queue rows older than 7 days go, newer ones stay');
select t.ok(not exists (select 1 from public.push_devices where endpoint = t.ep('p1')) and exists (select 1 from public.push_devices where endpoint = t.ep('p2')),
            'a phone that kept failing and has not worked for 30 days goes; one that worked 29 days ago stays');
select t.ok(not exists (select 1 from public.action_log where action = 'prune-old') and exists (select 1 from public.action_log where action = 'prune-new'),
            'rate-limit rows older than 2 days go (the longest window in use is 1 day)');
select t.ok((select count(*) = 1 from cron.job_run_details), 'cron''s run history older than 3 days goes');

-- structure and privileges ------------------------------------------------------------------------
select t.ok(has_function_privilege('authenticated', f, 'execute') and not has_function_privilege('anon', f, 'execute'), 'members, not visitors, can call ' || f)
  from unnest(array['public.push_subscribe(text,text,text,integer,text,text)', 'public.push_unsubscribe(text)', 'public.my_push_devices()',
                    'public.set_event_reminder(bigint,integer[])', 'public.push_test()']) f;
select t.ok(not has_function_privilege('authenticated', f, 'execute') and not has_function_privilege('anon', f, 'execute')
            and not has_function_privilege('public', f, 'execute'), 'members and visitors cannot call ' || f)
  from unnest(array['public.push_tick()', 'public.push_kick()', 'public.push_claim(text,integer)', 'public.push_settle(text,jsonb)', 'public.push_prune()', 'public.push_bad_token(integer)',
                    'public.chat_push_token_ok(text)', 'public.chat_vapid_version()', 'public.chat_push_endpoint_ok(text)']) f;
select t.ok(has_function_privilege('service_role', f, 'execute'), 'the server key can call ' || f)
  from unnest(array['public.push_claim(text,integer)', 'public.push_settle(text,jsonb)', 'public.push_kick()', 'public.push_bad_token(integer)']) f;
select t.ok(not has_schema_privilege(r, sc, 'usage') and not has_schema_privilege(r, sc, 'create'), r || ' cannot use the ' || sc || ' schema')
  from unnest(array['anon', 'authenticated']) r, unnest(array['net', 'cron']) sc;
select t.ok(coalesce(array_to_string(proconfig, ',') like '%search_path=""%', false), 'an empty search_path is pinned on ' || proname)
  from pg_proc where pronamespace = 'public'::regnamespace
   and proname in ('chat_push_endpoint_ok', 'chat_vapid_version', 'chat_push_token_ok', 'push_subscribe', 'push_unsubscribe', 'my_push_devices',
                   'set_event_reminder', 'push_test', 'push_kick', 'push_tick', 'push_claim', 'push_settle', 'push_prune', 'push_bad_token', 'chat_after_member_removed');
select t.ok((select relrowsecurity from pg_class where oid = ('public.' || tb)::regclass), 'row level security is on for ' || tb)
  from unnest(array['push_devices', 'event_reminders', 'push_queue']) tb;
select t.ok(not has_table_privilege(r, 'public.' || tb, p), r || ' cannot ' || p || ' ' || tb)
  from unnest(array['push_devices', 'event_reminders', 'push_queue']) tb, unnest(array['anon', 'authenticated']) r, unnest(array['select', 'insert', 'update', 'delete']) p;
select t.ok(not has_sequence_privilege('authenticated', pg_get_serial_sequence('public.' || tb, 'id'), 'usage'), 'nor use the id numbers of ' || tb)
  from unnest(array['push_devices', 'push_queue']) tb;
select t.ok((select count(*) = 0 from pg_policy where polrelid in ('public.push_devices'::regclass, 'public.event_reminders'::regclass, 'public.push_queue'::regclass)),
            'no row policies: everything goes through the functions');
select t.ok((select string_agg(attname || ' ' || format_type(atttypid, atttypmod), ', ' order by attnum) from pg_attribute where attrelid = 'public.push_queue'::regclass and attnum > 0 and not attisdropped)
              = 'id bigint, user_id uuid, device_id bigint, kind text, event_id bigint, occurrence_at timestamp with time zone, minutes smallint, due_at timestamp with time zone, status text, lease_until timestamp with time zone, tries smallint, last_status integer, created_at timestamp with time zone',
            'the queue has the planned columns, in order');
select t.ok((select count(*) = 4 from pg_indexes where schemaname = 'public'
              and indexname in ('push_devices_user_idx', 'event_reminders_event_idx', 'push_queue_due_idx', 'push_queue_user_idx')), 'the indexes exist');
select t.raises($$insert into public.event_reminders (user_id, event_id, minutes) select p.id, e.id, '{15}' from public.profiles p, public.chat_events e limit 1$$,
                'event_reminders_minutes_check', 'the table refuses a pick that is not offered');
select t.raises($$insert into public.event_reminders (user_id, event_id, minutes) select p.id, e.id, '{}' from public.profiles p, public.chat_events e limit 1$$,
                'event_reminders_minutes_check', 'and an empty pick list');
select t.raises($$insert into public.push_queue (user_id, device_id, kind, due_at) select d.user_id, d.id, 'reminder', now() from public.push_devices d limit 1$$,
                'push_queue_shape_check', 'a reminder row needs its event, start and minutes');

\echo '# wave 4, step 2: reminder keys in the database'
-- (made-up key shapes: the database checks the shape; chat-push checks that a pair works)
\set pubA 'BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
\set prvA 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
\set pubB 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB'
\set prvB 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
select t.ok(char_length(:'pubA') = 87 and char_length(:'prvA') = 43, '(the made-up keys have the real lengths)');
delete from public.push_queue;
set role service_role;
select t.ok((select count(*) = 1 from public.push_vapid_get()), 'no pair yet: one row all the same');
select t.ok((select version = 1 and public_key is null and private_key is null from public.push_vapid_get()), '… the current version, with no keys');
select t.ok((select version = 1 and public_key = :'pubA' and private_key = :'prvA' from public.push_vapid_init(1::smallint, :'pubA', :'prvA')),
            'the first pair stored for the version is handed back');
select t.ok((select public_key = :'pubA' and private_key = :'prvA' from public.push_vapid_init(1::smallint, :'pubB', :'prvB')),
            'a second copy storing another pair gets the FIRST one back (first writer wins: everyone signs with the same pair)');
select t.ok((select public_key = :'pubA' from public.push_vapid_init(1::smallint, :'pubA', :'prvA')), 'storing the same pair again changes nothing');
select t.ok((select public_key = :'pubA' and private_key = :'prvA' and version = 1 from public.push_vapid_get()), 'and that is the pair read back');
select t.raises(format('select * from public.push_vapid_init(2::smallint, %L, %L)', :'pubB', :'prvB'), 'not the current key version', 'a pair for a version that is not the current one is refused');
select t.raises(format('select * from public.push_vapid_init(null, %L, %L)', :'pubB', :'prvB'), 'not the current key version', 'and one with no version');
select t.raises(format('select * from public.push_vapid_init(1::smallint, %L, %L)', 'A' || repeat('A', 86), :'prvB'), 'not reminder keys', 'a public key that is not an uncompressed point (no leading B)');
select t.raises(format('select * from public.push_vapid_init(1::smallint, %L, %L)', 'B' || repeat('A', 85), :'prvB'), 'not reminder keys', 'a public key one character short');
select t.raises(format('select * from public.push_vapid_init(1::smallint, %L, %L)', 'B' || repeat('A', 85) || '+', :'prvB'), 'not reminder keys', 'a public key that is not base64url');
select t.raises(format('select * from public.push_vapid_init(1::smallint, %L, %L)', :'pubB', repeat('b', 42)), 'not reminder keys', 'a private key one character short');
select t.raises(format('select * from public.push_vapid_init(1::smallint, %L, %L)', :'pubB', repeat('b', 44)), 'not reminder keys', 'or one too long');
select t.raises(format('select * from public.push_vapid_init(1::smallint, %L, %L)', :'pubB', repeat('b', 42) || '/'), 'not reminder keys', 'or not base64url');
select t.raises(format('select * from public.push_vapid_init(1::smallint, null, %L)', :'prvB'), 'not reminder keys', 'or missing');
reset role;
select t.ok((select count(*) = 1 from public.push_vapid_keys), 'only the first pair is in the table');
-- a new version: nothing until chat-push makes its pair; the old one is no longer handed out
update public.chat_meta set value = '2' where key = 'vapid_version';
set role service_role;
select t.ok((select version = 2 and public_key is null and private_key is null from public.push_vapid_get()), 'after `vapid_version = 2`: version 2, no keys yet (the old pair is not handed out)');
select t.raises(format('select * from public.push_vapid_init(1::smallint, %L, %L)', :'pubB', :'prvB'), 'not the current key version', 'the old version cannot be written any more');
select t.ok((select version = 2 and public_key = :'pubB' from public.push_vapid_init(2::smallint, :'pubB', :'prvB')), 'the new pair is stored for version 2');
select t.ok((select version = 2 and public_key = :'pubB' and private_key = :'prvB' from public.push_vapid_get()), 'and handed out');
reset role;
-- push_claim says which key each phone signed up with; phones on another version are closed
insert into public.push_devices (user_id, endpoint, p256dh, auth, key_version) values (:'rmm', t.ep('kv2'), repeat('B', 87), repeat('A', 22), 2) returning id as d_kv2 \gset
insert into public.push_devices (user_id, endpoint, p256dh, auth, key_version) values (:'rmm', t.ep('kv1'), repeat('B', 87), repeat('A', 22), 1) returning id as d_kv1 \gset
insert into public.push_queue (user_id, device_id, kind, due_at) values (:'rmm', :d_kv2, 'test', now()), (:'rmm', :d_kv1, 'test', now());
set role service_role;
create temp table claimed_kv as select * from public.push_claim(:'ptok', 40);
reset role;
select t.ok((select count(*) = 1 and bool_and(key_version = 2) from claimed_kv), 'a phone on the current version is handed out with its key version');
select t.ok((select status = 'gone' from public.push_queue where device_id = :d_kv1), 'a row for a phone on an older version is closed (no key for it any more)');
update public.chat_meta set value = '1' where key = 'vapid_version';
delete from public.push_devices where id in (:d_kv1, :d_kv2);
delete from public.push_queue;
-- structure and privileges
select t.ok((select relrowsecurity from pg_class where oid = 'public.push_vapid_keys'::regclass), 'row level security is on for the key table');
select t.ok(not has_table_privilege(r, 'public.push_vapid_keys', p), r || ' cannot ' || p || ' the key table')
  from unnest(array['anon', 'authenticated']) r, unnest(array['select', 'insert', 'update', 'delete', 'truncate', 'references']) p;
select t.ok((select count(*) = 0 from pg_policy where polrelid = 'public.push_vapid_keys'::regclass), 'no row policies on it');
set role authenticated;
select t.raises('select * from public.push_vapid_keys', 'permission denied', 'members cannot read the keys');
select t.raises('select * from public.push_vapid_get()', 'permission denied', 'or get them');
select t.raises(format('select * from public.push_vapid_init(1::smallint, %L, %L)', :'pubB', :'prvB'), 'permission denied', 'or store some');
reset role;
set role anon;
select t.raises('select * from public.push_vapid_get()', 'permission denied', 'nor can visitors');
reset role;
select t.ok(has_function_privilege('service_role', f, 'execute') and not has_function_privilege('authenticated', f, 'execute')
            and not has_function_privilege('anon', f, 'execute') and not has_function_privilege('public', f, 'execute'), 'only the server key can call ' || f)
  from unnest(array['public.push_vapid_get()', 'public.push_vapid_init(smallint,text,text)']) f;
select t.ok(coalesce(array_to_string(proconfig, ',') like '%search_path=""%', false) and prosecdef, 'security definer with an empty search_path: ' || proname)
  from pg_proc where pronamespace = 'public'::regnamespace and proname in ('push_vapid_get', 'push_vapid_init', 'push_claim');
select t.ok(pg_get_function_result('public.push_claim(text,integer)'::regprocedure) like '%lease integer, key_version smallint)', 'push_claim ends with lease and key_version');
select t.raises(format('insert into public.push_vapid_keys (version, public_key, private_key) values (9, %L, %L)', 'nope', :'prvA'), 'push_vapid_keys_public_key_check', 'the table itself refuses a bad public key');
select t.raises(format('insert into public.push_vapid_keys (version, public_key, private_key) values (9, %L, %L)', :'pubA', 'short'), 'push_vapid_keys_private_key_check', 'and a bad private key');
select t.raises(format('insert into public.push_vapid_keys (version, public_key, private_key) values (0, %L, %L)', :'pubA', :'prvA'), 'push_vapid_keys_version_check', 'and version 0');
delete from public.push_vapid_keys;

\echo '# wave 4, step 4: polls and time votes'
\set pl5  '00000000-0000-4000-8000-0000000005a1'
\set pl4  '00000000-0000-4000-8000-0000000005a2'
\set plm  '00000000-0000-4000-8000-0000000005a3'
\set plm2 '00000000-0000-4000-8000-0000000005a4'
\set plx  '00000000-0000-4000-8000-0000000005a5'
\set plw  '00000000-0000-4000-8000-0000000005a6'
\set plg  '00000000-0000-4000-8000-0000000005a7'
insert into public.invites (code) values ('POLL0A01'), ('POLL0B01'), ('POLL0C01'), ('POLL0D01'), ('POLL0E01'), ('POLL0F01'), ('POLL0G01');
set role supabase_auth_admin;
select t.signup(:'pl5', 'q_owner', 'POLL0A01', 'Pia');
select t.signup(:'pl4', 'q_lead', 'POLL0B01', 'Lou');
select t.signup(:'plm', 'q_mem', 'POLL0C01', 'Mei');
select t.signup(:'plm2', 'q_mem2', 'POLL0D01');                    -- no display name: the sign-in name is shown
select t.signup(:'plx', 'q_out', 'POLL0E01', 'Oz');
select t.signup(:'plw', 'q_wait', 'POLL0F01', 'Wes');
select t.signup(:'plg', 'q_gone', 'POLL0G01', 'Gia');
reset role;
insert into public.friendships (user_a, user_b, requested_by, status)
select least(:'pl5'::uuid, f), greatest(:'pl5'::uuid, f), :'pl5', 'accepted'
  from unnest(array[:'pl4'::uuid, :'plm'::uuid, :'plm2'::uuid, :'plg'::uuid]) f;

-- helpers: start a poll as whoever is signed in (sensible defaults), the poll of a message, and every
-- option's kept count next to the real count of ticks (they must always agree)
create function t.cp(p_conv uuid, p_q text default 'Which time for Bear?',
                     p_opts jsonb default '[{"utc_min": 720}, {"utc_min": 1140}, {"utc_min": 1260}]',
                     p_mode text default 'time', p_multi boolean default true, p_win int default 1,
                     p_closes timestamptz default now() + interval '2 days', p_event bigint default null)
returns bigint language sql as $$
  select public.create_poll(p_conv, p_mode, p_q, p_opts, p_multi, p_win, p_closes, p_event);
$$;
create function t.pid(p_msg bigint) returns bigint language sql security definer set search_path = '' as $$
  select m.card_id from public.messages m where m.id = p_msg;
$$;
create function t.counts_ok(p_poll bigint) returns boolean language sql security definer set search_path = '' as $$
  select coalesce(bool_and(o.votes = (select count(*) from public.poll_votes v where v.poll_id = o.poll_id and o.idx = any (v.picks))), true)
    from public.poll_options o where o.poll_id = p_poll;
$$;
grant execute on function t.cp(uuid, text, jsonb, text, boolean, int, timestamptz, bigint), t.pid(bigint), t.counts_ok(bigint) to authenticated;

select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select public.create_group('Polls alliance', array[:'pl4'::uuid, :'plm'::uuid, :'plm2'::uuid, :'plg'::uuid]) as pa \gset
select public.create_group('Polls plain', array[:'pl4'::uuid, :'plm'::uuid]) as pp \gset
select public.set_group_role(:'pa', :'pl4', 'leader');
select public.set_group_role(:'pp', :'pl4', 'leader');
select public.start_dm(:'plm') as pdm \gset
reset role;
update public.conversations set is_alliance = true, alliance_tag = 'PLL' where id = :'pa';
update public.profiles set pending = true where id = :'plw';

-- shapes ------------------------------------------------------------------------------------------
select t.ok(pg_get_function_result('public.poll_results(bigint)'::regprocedure)
              = 'TABLE(idx smallint, label text, utc_min smallint, dow smallint, votes integer, voters integer, member_count integer, names jsonb, my_picks smallint[], my_cant boolean, closed boolean, closes_at timestamp with time zone, mode text, question text, multi boolean, winners smallint, cant integer, cant_names jsonb, event_id bigint, event_title text, seq bigint)',
            'poll_results: the planned columns, then the poll''s details');
select t.ok(pg_get_function_result('public.create_poll(uuid,text,text,jsonb,boolean,integer,timestamptz,bigint)'::regprocedure) = 'bigint'
            and pg_get_function_result('public.use_poll_time(bigint,integer,bigint)'::regprocedure) = 'bigint'
            and pg_get_function_result('public.vote_poll(bigint,integer[],boolean)'::regprocedure) = 'void'
            and pg_get_function_result('public.close_poll(bigint)'::regprocedure) = 'void',
            'create_poll and use_poll_time return an id; vote_poll and close_poll nothing');
select t.ok((select string_agg(attname || ' ' || format_type(atttypid, atttypmod), ', ' order by attnum) from pg_attribute
               where attrelid = 'public.polls'::regclass and attnum > 0 and not attisdropped)
              = 'id bigint, conversation_id uuid, message_id bigint, created_by uuid, mode text, question text, multi boolean, winners smallint, closes_at timestamp with time zone, closed_at timestamp with time zone, event_id bigint, signal_at timestamp with time zone, signal_due boolean, created_at timestamp with time zone',
            'polls has the planned columns, in order');
select t.ok((select string_agg(attname || ' ' || format_type(atttypid, atttypmod), ', ' order by attnum) from pg_attribute
               where attrelid = 'public.poll_options'::regclass and attnum > 0 and not attisdropped)
              = 'poll_id bigint, idx smallint, label text, utc_min smallint, dow smallint, votes integer',
            'poll_options has the planned columns, in order');
select t.ok((select string_agg(attname || ' ' || format_type(atttypid, atttypmod), ', ' order by attnum) from pg_attribute
               where attrelid = 'public.poll_votes'::regclass and attnum > 0 and not attisdropped)
              = 'poll_id bigint, user_id uuid, picks smallint[], cant boolean, voted_at timestamp with time zone',
            'poll_votes has the planned columns, in order');
select t.ok((select string_agg(attname, ',' order by attnum) from pg_attribute
               where attrelid = 'public.messages'::regclass and attnum > 0 and not attisdropped) like '%,card_kind,card_id',
            'messages end with card_kind, card_id');
select t.ok((select not convalidated from pg_constraint where conname = 'messages_card_kind_check'),
            'the card check is NOT VALID (no table scan, no long lock) …');
select t.raises($$insert into public.messages (conversation_id, sender_id, body, card_kind) select c.id, null, 'x', 'quiz' from public.conversations c limit 1$$,
                'messages_card_kind_check', '… and still refuses an unknown card on new rows');
select t.ok((select count(*) = 6 from pg_indexes where schemaname = 'public' and indexname in
              ('polls_conversation_idx', 'polls_open_idx', 'polls_signal_idx', 'polls_message_idx', 'polls_created_by_idx', 'poll_votes_user_idx')),
            'the poll indexes exist');

-- who may start one -------------------------------------------------------------------------------
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select t.cp(:'pa') as pm1 \gset
select t.pid(:pm1) as p1 \gset
reset role;
select t.ok((select m.card_kind = 'poll' and m.card_id = :p1 and m.body = '📊 Which time for Bear?' and m.sender_id = :'pl5'::uuid
               and m.announced_at is null from public.messages m where m.id = :pm1),
            'the R5 starts a time vote: one chat message with a poll card, its text "📊 " and the question');
select t.ok((select p.message_id = :pm1 and p.created_by = :'pl5'::uuid and p.mode = 'time' and p.multi and p.winners = 1
               and p.closes_at > now() + interval '47 hours' and p.closed_at is null and p.signal_at is null and not p.signal_due
             from public.polls p where p.id = :p1), 'the poll row points back at its message');
select t.ok((select array_agg(utc_min order by idx) = '{720,1140,1260}' and bool_and(votes = 0) and bool_and(label is null)
             from public.poll_options where poll_id = :p1), 'three time choices, no votes yet');
select set_config('request.jwt.claim.sub', :'plm', false);
set role authenticated;
select t.ok((select last_preview = '📊 Which time for Bear?' from public.my_conversations() where id = :'pa'::uuid), 'the chats list shows it as its text');
reset role;
select set_config('request.jwt.claim.sub', :'pl4', false);
set role authenticated;
select t.ok(t.err(format('select t.cp(%L)', :'pa')) = 'no error' and t.err(format('select t.cp(%L)', :'pp')) = 'no error',
            'an R4, and a leader of an ordinary group, start polls too');
select t.ok((select card_kind = 'poll' and card_id is not null from public.get_messages(:'pa') order by id desc limit 1),
            'get_messages carries card_kind and card_id');
reset role;
select set_config('request.jwt.claim.sub', :'plm', false);
set role authenticated;
select t.ok(t.err(format('select t.cp(%L)', :'pa')) = 'Only R5/R4 can start polls|42501', 'a member of an alliance: R5/R4 wording');
select t.ok(t.err(format('select t.cp(%L)', :'pp')) = 'Only the group''s owner or leaders can start polls|42501', 'a member of an ordinary group: owner/leaders wording');
select t.ok(t.err(format('select t.cp(%L)', :'pdm')) = 'Polls are only for groups|22023', 'not in a one-to-one chat');
reset role;
select set_config('request.jwt.claim.sub', :'plx', false);
set role authenticated;
select t.ok(t.err(format('select t.cp(%L)', :'pa')) = 'You are not in this chat|42501', 'an outsider cannot start one');
select t.ok(t.err(format('select t.cp(%L)', gen_random_uuid())) = 'You are not in this chat|42501', 'nor in a chat that does not exist');
reset role;
select set_config('request.jwt.claim.sub', :'plw', false);
set role authenticated;
select t.ok(t.err(format('select t.cp(%L)', :'pa')) like 'Waiting for an R5/R4%', 'a waiting account is refused');
reset role;
set role anon;
select t.raises(format('select public.create_poll(%L, ''time'', ''x'', ''[]'', true, 1, null)', :'pa'), 'permission denied', 'signed-out visitors cannot start polls');
select t.raises(format('select * from public.poll_results(%s)', :p1), 'permission denied', 'or read them');
select t.raises(format('select public.vote_poll(%s, ''{0}'', false)', :p1), 'permission denied', 'or vote');
reset role;

-- what is checked -----------------------------------------------------------------------------------
delete from public.action_log where action = 'poll';
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select t.ok(t.err(format('select t.cp(%L, p_mode => %L)', :'pa', 'vote')) = 'Pick the kind of poll|22023', 'an unknown kind of poll');
select t.ok(t.err(format('select t.cp(%L, p_mode => null)', :'pa')) = 'Pick the kind of poll|22023', 'no kind');
select t.ok(t.err(format('select t.cp(%L, %L)', :'pa', '   ')) = 'Write the question|22023', 'a blank question');
select t.ok(t.err(format('select t.cp(%L, %L)', :'pa', chr(8203) || chr(8238) || chr(12644) || chr(10))) = 'Write the question|22023', 'a question of only invisible characters');
select t.ok(t.err(format('select t.cp(%L, null)', :'pa')) = 'Write the question|22023', 'no question');
select t.ok(t.err(format('select t.cp(%L, %L)', :'pa', repeat('q', 141))) = 'Questions can be up to 140 characters|22001', 'a 141-character question');
select t.ok(t.err(format('select t.cp(%L, %L)', :'pa', repeat('q', 140) || chr(8203))) = 'no error', '140 is fine (invisible characters do not count)');
select t.ok(t.err(format('select t.cp(%L, p_opts => %L)', :'pa', '{"utc_min": 720}')) = 'Add 2 to 10 choices|22023', 'choices that are not a list');
select t.ok(t.err(format('select t.cp(%L, p_opts => %L)', :'pa', '[{"utc_min": 720}]')) = 'Add 2 to 10 choices|22023', 'one choice');
select t.ok(t.err(format('select t.cp(%L, p_opts => %L)', :'pa', (select jsonb_agg(jsonb_build_object('utc_min', i * 5)) from generate_series(0, 10) i)))
              = 'Add 2 to 10 choices|22023', 'eleven choices');
select t.ok(t.err(format('select t.cp(%L, p_opts => null)', :'pa')) = 'Add 2 to 10 choices|22023', 'no choices');
select t.ok(t.err(format('select t.cp(%L, p_opts => %L)', :'pa', o)) = 'Pick a time for every choice|22023', 'a time choice refused: ' || o)
  from unnest(array['[{"utc_min": 720}, {}]', '[{"utc_min": 720}, {"utc_min": "1140"}]', '[{"utc_min": 720}, {"utc_min": 1440}]',
                    '[{"utc_min": 720}, {"utc_min": -5}]', '[{"utc_min": 720}, {"utc_min": 1137.5}]', '[{"utc_min": 720}, {"utc_min": null}]',
                    '[{"utc_min": 720}, {"utc_min": 1140, "dow": 7}]', '[{"utc_min": 720}, {"utc_min": 1140, "dow": "Thu"}]',
                    '[{"utc_min": 720}, 1140]', '[{"utc_min": 720}, {"label": "19:00"}]']) o;
select t.ok(t.err(format('select t.cp(%L, p_opts => %L)', :'pa', '[{"utc_min": 720}, {"utc_min": 1141}]')) = 'Times go in 5-minute steps|22023', 'a time not on a 5-minute mark');
select t.ok(t.err(format('select t.cp(%L, p_opts => %L)', :'pa', '[{"utc_min": 720}, {"utc_min": 720}]')) = 'Each time can only be in the poll once|22023', 'the same time twice');
select t.ok(t.err(format('select t.cp(%L, p_opts => %L)', :'pa', '[{"utc_min": 720, "dow": 2}, {"utc_min": 720, "dow": 2}]')) = 'Each time can only be in the poll once|22023', 'the same day and time twice');
select t.ok(t.err(format('select t.cp(%L, p_opts => %L)', :'pa', '[{"utc_min": 720, "dow": 2}, {"utc_min": 720, "dow": 4}, {"utc_min": 720}, {"utc_min": 720, "dow": null, "label": "x"}]'))
              = 'Each time can only be in the poll once|22023', 'a missing day and a null day are the same');
select t.ok(t.err(format('select t.cp(%L, p_opts => %L)', :'pa', '[{"utc_min": 720, "dow": 2}, {"utc_min": 720, "dow": 4}, {"utc_min": 720}]')) = 'no error',
            'one time on different days (and on any day) is fine');
select t.ok(t.err(format('select t.cp(%L, p_mode => %L, p_opts => %L)', :'pa', 'text', o)) = 'Fill in every answer|22023', 'an answer refused: ' || o)
  from unnest(array['[{"label": "Yes"}, {"label": "   "}]', '[{"label": "Yes"}, {}]', '[{"label": "Yes"}, {"label": 5}]',
                    '[{"label": "Yes"}, "No"]', jsonb_build_array(jsonb_build_object('label', 'Yes'), jsonb_build_object('label', chr(8203) || chr(8238)))::text]) o;
select t.ok(t.err(format('select t.cp(%L, p_mode => %L, p_opts => %L)', :'pa', 'text', jsonb_build_array(jsonb_build_object('label', 'Yes'), jsonb_build_object('label', repeat('a', 61)))))
              = 'Answers can be up to 60 characters|22001', 'a 61-character answer');
select t.ok(t.err(format('select t.cp(%L, p_mode => %L, p_opts => %L)', :'pa', 'text', '[{"label": "Yes"}, {"label": " yes "}]')) = 'Each answer can only be in the poll once|22023',
            'the same answer twice (any case, any spaces)');
select t.ok(t.err(format('select t.cp(%L, p_multi => null)', :'pa')) = 'Pick how people vote|22023', 'no voting rule');
select t.ok(t.err(format('select t.cp(%L, p_win => 3)', :'pa')) = 'Pick how people vote|22023'
            and t.err(format('select t.cp(%L, p_win => 0)', :'pa')) = 'Pick how people vote|22023'
            and t.err(format('select t.cp(%L, p_win => null)', :'pa')) = 'Pick how people vote|22023', 'one or two winners only');
select t.ok(t.err(format('select t.cp(%L, p_opts => %L, p_multi => true, p_win => 2)', :'pa', '[{"utc_min": 720}, {"utc_min": 1140}, {"utc_min": 1260}]'))
              = 'Pick how people vote|22023', '"tick every time" has no second winner: multi with 2 winners is refused');
select t.ok(t.err(format('select t.cp(%L, p_opts => %L, p_multi => false, p_win => 2)', :'pa', '[{"utc_min": 720}, {"utc_min": 1140}]'))
              = 'Add at least 3 choices to pick the 2 best|22023', '"the 2 best" needs at least 3 times');
select t.ok(t.err(format('select t.cp(%L, p_closes => now() + interval ''30 seconds'')', :'pa')) = 'Pick when the poll closes|22023', 'a deadline in 30 seconds');
select t.ok(t.err(format('select t.cp(%L, p_closes => now() - interval ''1 hour'')', :'pa')) = 'Pick when the poll closes|22023', 'a deadline in the past');
select t.ok(t.err(format('select t.cp(%L, p_closes => now() + interval ''14 days 1 minute'')', :'pa')) = 'Pick when the poll closes|22023', 'a deadline over 14 days ahead');
reset role;
delete from public.action_log where action = 'poll';
delete from public.polls where conversation_id = :'pa' and id <> :p1;
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select t.ok(t.err(format('select t.cp(%L, p_closes => now() + interval ''13 days 23 hours'')', :'pa')) = 'no error'
            and t.err(format('select t.cp(%L, p_closes => null)', :'pa')) = 'no error', 'almost 14 days, or no deadline at all, are fine');
reset role;
-- events: a time vote may be for one of the group's events
insert into public.chat_events (conversation_id, kind, title, first_at, every_s) values (:'pa', 'bear1', 'Bear Trap 1', date_trunc('day', now()) + interval '2 days 19 hours', 172800) returning id as pev \gset
insert into public.chat_events (conversation_id, kind, title, first_at, every_s) values (:'pp', 'bear1', 'Plain bear', date_trunc('day', now()) + interval '2 days 19 hours', 172800) returning id as pev2 \gset
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select t.ok(t.err(format('select t.cp(%L, p_mode => %L, p_opts => %L, p_event => %s)', :'pa', 'text', '[{"label": "a"}, {"label": "b"}]', :pev))
              = 'Only a time vote can be for an event|22023', 'a quick question cannot be for an event');
select t.ok(t.err(format('select t.cp(%L, p_event => %s)', :'pa', :pev2)) = 'That event is gone|22023', 'an event of another group');
select t.ok(t.err(format('select t.cp(%L, p_event => %s)', :'pa', 999999999)) = 'That event is gone|22023', 'an event that does not exist');
select t.cp(:'pa', 'Bear Trap 1 time', '[{"utc_min": 1140}, {"utc_min": 120, "dow": 4}, {"utc_min": 720}]', p_event => :pev) as pm2 \gset
select t.pid(:pm2) as p2 \gset
select t.cp(:'pa', ' Who  joins' || chr(8203) || ' Canyon? ', '[{"label": " Me "}, {"label": "Not me"}, {"label": "Maybe" }]', 'text', false) as pm3 \gset
select t.pid(:pm3) as p3 \gset
reset role;
select t.ok((select event_id = :pev from public.polls where id = :p2), 'the time vote remembers its event');
select t.ok((select array_agg(coalesce(dow::text, '-') || '@' || utc_min order by idx) = '{-@720,-@1140,4@120}' from public.poll_options where poll_id = :p2),
            'time choices are kept in time order, any-day ones first');
select t.ok((select question = 'Who joins Canyon?' from public.polls where id = :p3)
            and (select array_agg(label order by idx) = '{Me,"Not me",Maybe}' from public.poll_options where poll_id = :p3),
            'questions and answers are cleaned (invisible characters out, spaces collapsed); answers keep their order');
-- every invisible character on the list goes (both ends of each range); its neighbours stay; a
-- no-break space is a plain space
select t.ok(public.chat_poll_text('a' || chr(c) || 'b') = 'ab', 'chat_poll_text strips U+' || upper(to_hex(c)))
  from unnest(array[x'85'::int, x'180B'::int, x'180C'::int, x'180D'::int, x'2065'::int, x'FFF9'::int, x'FFFA'::int, x'FFFB'::int,
                    x'FFFC'::int, x'1D173'::int, x'1D17A'::int, x'E0100'::int, x'E01EF'::int]) c;
select t.ok(public.chat_poll_text('a' || chr(c) || 'b') = 'a' || chr(c) || 'b', 'and keeps U+' || upper(to_hex(c)))
  from unnest(array[x'180A'::int, x'FFFD'::int, x'1D172'::int, x'1D17B'::int, x'E01F0'::int]) c;
select t.ok(public.chat_poll_text(' Not' || chr(160) || chr(160) || 'me' || chr(160)) = 'Not me', 'a no-break space is a plain space (collapsed, trimmed)');
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select t.ok(t.err(format('select t.cp(%L, %L, %L, %L)', :'pa', 'Dupes?',
                         jsonb_build_array(jsonb_build_object('label', 'Yes'), jsonb_build_object('label', 'Ye' || chr(c) || 's')), 'text'))
              = 'Each answer can only be in the poll once|22023', 'the same answer twice once U+' || upper(to_hex(c)) || ' is out: refused')
  from unnest(array[x'85'::int, x'180B'::int, x'2065'::int, x'FFF9'::int, x'FFFC'::int, x'1D173'::int, x'E0100'::int, x'E01EF'::int]) c;
select t.ok(t.err(format('select t.cp(%L, %L, %L, %L)', :'pa', 'Dupes?',
                         jsonb_build_array(jsonb_build_object('label', 'Not me'), jsonb_build_object('label', 'Not' || chr(160) || 'me')), 'text'))
              = 'Each answer can only be in the poll once|22023', 'and once a no-break space is a plain space');
select t.ok(t.err(format('select t.cp(%L, %L)', :'pa', chr(x'180B'::int) || chr(x'E0100'::int) || chr(x'FFFC'::int) || chr(x'1D17A'::int)
                                                      || chr(x'2065'::int) || chr(x'85'::int) || chr(160)))
              = 'Write the question|22023', 'a question of only those characters is empty');
-- days go Monday to Sunday, as the editor lists them (any day first)
select t.cp(:'pa', 'Which day?', '[{"utc_min": 720, "dow": 0}, {"utc_min": 600, "dow": 6}, {"utc_min": 720, "dow": 1}, {"utc_min": 1140}]') as pmd \gset
reset role;
select t.ok((select array_agg(coalesce(dow::text, '-') || '@' || utc_min order by idx) = '{-@1140,1@720,6@600,0@720}' from public.poll_options where poll_id = t.pid(:pmd)),
            'weekday choices go Monday to Sunday: any day, Mon, Sat, Sun');
update public.polls set closed_at = now() where id = t.pid(:pmd);

-- a leaders-only chat: a poll is an announcement there, like everything leaders write
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select public.set_who_can_write(:'pp', true);
select t.cp(:'pp', 'Leaders only?') as pm4 \gset
select public.set_who_can_write(:'pp', false);
reset role;
select t.ok((select announced_at is not null and announced_by = :'pl5'::uuid from public.messages where id = :pm4), 'in a leaders-only chat a poll is an announcement');

-- voting --------------------------------------------------------------------------------------------
-- (no reminders waiting from earlier blocks: the ticks below must only do poll work)
delete from public.event_reminders;
delete from public.push_queue;
delete from public.action_log where action = 'vote';
select seq as s0 from public.messages where id = :pm1 \gset
select coalesce(msg_seq, 0) as ms0 from public.chat_signals where conversation_id = :'pa' \gset
select set_config('request.jwt.claim.sub', :'plm', false);
set role authenticated;
select t.ok(t.err(format('select public.vote_poll(%s, ''{0,1}'', false)', :p1)) = 'no error', 'a member ticks two times');
select t.ok((select array_agg(votes order by idx) = '{1,1,0}' and bool_and(my_picks = '{0,1}') and bool_and(not my_cant)
               and bool_and(voters = 1) and bool_and(member_count = 5) and bool_and(names is null) and bool_and(cant_names is null)
             from public.poll_results(:p1)), 'the counts, my own picks, "1 of 5 voted" — and no names for a member');
reset role;
select t.ok((select seq > :s0 from public.messages where id = :pm1), 'the first vote renumbers the card''s message (phones re-read it)');
select t.ok((select msg_seq = :ms0 from public.chat_signals where conversation_id = :'pa'), '… without touching the chats list (msg_seq stays)');
select t.ok((select signal_at is not null and not signal_due from public.polls where id = :p1), 'and stamps the signal time');
select seq as s1 from public.messages where id = :pm1 \gset
select count(*) as al1 from public.action_log where action = 'vote' \gset
select set_config('request.jwt.claim.sub', :'plm', false);
set role authenticated;
select public.vote_poll(:p1, '{1,0,1}', false);
reset role;
select t.ok((select count(*) = :al1 from public.action_log where action = 'vote')
            and (select seq = :s1 from public.messages where id = :pm1), 'the same vote again costs nothing and signals nothing (duplicates are one tick)');
select set_config('request.jwt.claim.sub', :'plm', false);
set role authenticated;
select public.vote_poll(:p1, '{1}', false);
reset role;
select t.ok((select array_agg(votes order by idx) = '{0,1,0}' from public.poll_options where poll_id = :p1) and t.counts_ok(:p1),
            'changing my vote moves the counts');
select t.ok((select seq = :s1 from public.messages where id = :pm1) and (select signal_due from public.polls where id = :p1),
            'a second vote inside the minute is held back (marked for the tick), not signalled');
select count(*) as nk from net.calls \gset
select public.push_tick();
select t.ok((select seq = :s1 from public.messages where id = :pm1) and (select signal_due from public.polls where id = :p1),
            'the tick keeps it back while the minute is not over');
update public.polls set signal_at = now() - interval '61 seconds' where id = :p1;
select public.push_tick();
select t.ok((select seq > :s1 from public.messages where id = :pm1) and (select not signal_due and signal_at > now() - interval '5 seconds' from public.polls where id = :p1),
            'once the minute is over the tick sends it (one renumber)');
select seq as s2 from public.messages where id = :pm1 \gset
select public.push_tick();
select t.ok((select seq = :s2 from public.messages where id = :pm1), 'and only once');
select t.ok((select count(*) = :nk from net.calls), 'poll work never wakes the reminder sender');
select set_config('request.jwt.claim.sub', :'plm2', false);
set role authenticated;
select public.vote_poll(:p1, '{}', true);
select t.ok((select bool_and(cant = 1) and bool_and(my_cant) and bool_and(my_picks = '{}') and bool_and(voters = 2) from public.poll_results(:p1)),
            '"I can''t make any" counts as voting, with no tick');
select t.ok(t.err(format('select public.vote_poll(%s, ''{0}'', true)', :p1)) = 'Pick times or “I can''t make any” — not both|22023', 'not both');
select public.vote_poll(:p1, '{2}', false);
select t.ok((select bool_and(cant = 0) and bool_and(not my_cant) and bool_and(my_picks = '{2}') from public.poll_results(:p1)), 'and back to a time');
select public.vote_poll(:p1, '{}', false);
select t.ok((select bool_and(voters = 1) and bool_and(my_picks is null) from public.poll_results(:p1)), 'an empty vote takes mine back');
select t.ok(t.err(format('select public.vote_poll(%s, ''{3}'', false)', :p1)) = 'Pick one of the poll''s answers|22023', 'a choice the poll does not have');
select t.ok(t.err(format('select public.vote_poll(%s, ''{40000}'', false)', :p1)) = 'Pick one of the poll''s answers|22023', 'a number far out of range');
select t.ok(t.err(format('select public.vote_poll(%s, %L, false)', :p1, '{0,0,0,0,0,0,0,0,0,0,0}')) = 'Pick one of the poll''s answers|22023',
            'eleven picks are refused (even eleven of the same one)');
select t.ok(t.err(format('select public.vote_poll(%s, %L, false)', :p1, '{{0,1},{1,2}}')) = 'Pick one of the poll''s answers|22023', 'a list of lists is refused');
select t.ok(t.err(format('select public.vote_poll(%s, %L, false)', 999999999, (select array_agg(i)::text from generate_series(1, 100000) i)))
              = 'Pick one of the poll''s answers|22023', 'a huge list is refused before the poll is even looked up');
reset role;
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select t.cp(:'pa', 'Ten?', (select jsonb_agg(jsonb_build_object('label', 'A' || i)) from generate_series(1, 10) i), 'text') as pmten \gset
reset role;
select set_config('request.jwt.claim.sub', :'plm', false);
set role authenticated;
select t.ok(t.err(format('select public.vote_poll(%s, %L, false)', t.pid(:pmten), '{0,1,2,3,4,5,6,7,8,9}')) = 'no error', 'ten picks (every answer of a 10-answer poll) are fine');
reset role;
update public.polls set closed_at = now() where id = t.pid(:pmten);
select set_config('request.jwt.claim.sub', :'plm', false);
set role authenticated;
select t.ok(t.err(format('select public.vote_poll(%s, array[0, null]::int[], false)', :p1)) = 'Pick one of the poll''s answers|22023', 'an empty pick');
select t.ok(t.err(format('select public.vote_poll(%s, ''{0}'', false)', 999999999)) = 'That poll is gone|22023', 'a poll that does not exist');
select t.ok(t.err(format('select public.vote_poll(%s, ''{0}'', true)', :p3)) = 'That is only for time votes|22023', '"I can''t make any" is only for time votes');
select t.ok(t.err(format('select public.vote_poll(%s, ''{0,1}'', false)', :p3)) = 'Pick just one|22023', '"Pick one": just one');
select t.ok(t.err(format('select public.vote_poll(%s, ''{1}'', false)', :p3)) = 'no error', 'one is fine');
reset role;
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select t.cp(:'pa', 'Two traps', '[{"utc_min": 120}, {"utc_min": 720}, {"utc_min": 1140}]', p_multi => false, p_win => 2) as pm5 \gset
select t.pid(:pm5) as p5 \gset
reset role;
select set_config('request.jwt.claim.sub', :'plm', false);
set role authenticated;
select t.ok(t.err(format('select public.vote_poll(%s, ''{0,1,2}'', false)', :p5)) = 'Pick up to 2|22023', '"Choose the 2 best": not three');
select t.ok(t.err(format('select public.vote_poll(%s, ''{0,2}'', false)', :p5)) = 'no error', 'two are fine');
reset role;
select set_config('request.jwt.claim.sub', :'plx', false);
set role authenticated;
select t.ok(t.err(format('select public.vote_poll(%s, ''{0}'', false)', :p1)) = 'That poll is gone|22023', 'an outsider cannot vote');
select t.ok(t.err(format('select * from public.poll_results(%s)', :p1)) = 'That poll is gone|22023', 'or read the results');
select t.ok(t.err(format('select * from public.poll_results(%s)', 999999999)) = 'That poll is gone|22023', 'a poll that does not exist');
select t.ok(t.err(format('select public.vote_poll(%s, ''{0}'', false)', :p1)) = t.err(format('select public.vote_poll(%s, ''{0}'', false)', 999999999))
            and t.err(format('select * from public.poll_results(%s)', :p1)) = t.err(format('select * from public.poll_results(%s)', 999999999))
            and t.err(format('select public.close_poll(%s)', :p1)) = t.err(format('select public.close_poll(%s)', 999999999))
            and t.err(format('select public.use_poll_time(%s, 0)', :p1)) = t.err(format('select public.use_poll_time(%s, 0)', 999999999)),
            'a poll in a group you are not in and one that does not exist get the same answer (vote, read, close, use the time)');
reset role;
select xmax::text as px0 from public.polls where id = :p1 \gset
select xmax::text as cx0 from public.conversations where id = :'pa' \gset
select set_config('request.jwt.claim.sub', :'plx', false);
set role authenticated;
select t.err(format('select public.vote_poll(%s, ''{0}'', false)', :p1)), t.err(format('select public.close_poll(%s)', :p1)),
       t.err(format('select public.use_poll_time(%s, 0)', :p1)), t.err(format('select t.cp(%L)', :'pa'));
select t.ok(t.err(format('select public.vote_poll(%s, %L, false)', :p1, '{0,0,0,0,0,0,0,0,0,0,0}')) = 'Pick one of the poll''s answers|22023',
            'eleven picks are refused before the membership check');
reset role;
select t.ok((select xmax::text from public.polls where id = :p1) = :'px0' and (select xmax::text from public.conversations where id = :'pa') = :'cx0',
            'an outsider''s vote, close, "use this time" or new poll locks nothing first (the poll''s and the group''s rows are untouched)');
select set_config('request.jwt.claim.sub', :'plw', false);
set role authenticated;
select t.ok(t.err(format('select public.vote_poll(%s, ''{0}'', false)', :p1)) like 'Waiting for an R5/R4%', 'a waiting account cannot vote');
select t.ok(t.err(format('select * from public.poll_results(%s)', :p1)) like 'Waiting for an R5/R4%', 'or read');
reset role;
-- 60 vote changes an hour
delete from public.action_log where action = 'vote';
insert into public.action_log (user_id, action) select :'plm2', 'vote' from generate_series(1, 59);
select set_config('request.jwt.claim.sub', :'plm2', false);
set role authenticated;
select t.ok(t.err(format('select public.vote_poll(%s, ''{0}'', false)', :p1)) = 'no error', 'the 60th vote change in an hour is fine');
select t.ok(t.err(format('select public.vote_poll(%s, ''{1}'', false)', :p1)) = 'Up to 60 votes an hour — try again later|54000', 'the 61st is refused');
select t.ok(t.err(format('select public.vote_poll(%s, ''{0}'', false)', :p1)) = 'no error', 'but the same vote again still works (it costs nothing)');
reset role;
delete from public.action_log where action = 'vote';

-- names: R5/R4 only --------------------------------------------------------------------------------
select set_config('request.jwt.claim.sub', :'pl4', false);
set role authenticated;
select public.vote_poll(:p1, '{0,1}', false);
reset role;
select set_config('request.jwt.claim.sub', :'plg', false);
set role authenticated;
select public.vote_poll(:p1, '{}', true);
reset role;
select set_config('request.jwt.claim.sub', :'pl4', false);
set role authenticated;
select t.ok((select names from public.poll_results(:p1) where idx = 0) = '["Lou", "q_mem2"]'::jsonb
            and (select names from public.poll_results(:p1) where idx = 1) = '["Lou", "Mei"]'::jsonb
            and (select names from public.poll_results(:p1) where idx = 2) = '[]'::jsonb
            and (select bool_and(cant_names = '["Gia"]'::jsonb) from public.poll_results(:p1)),
            'an R4 sees who ticked each time (display name, else sign-in name; sorted) and who can''t make any');
reset role;
select set_config('request.jwt.claim.sub', :'plm', false);
set role authenticated;
select t.ok((select bool_and(names is null and cant_names is null) and count(*) = 3 from public.poll_results(:p1)), 'a member sees counts only, never names');
reset role;
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select public.set_group_role(:'pa', :'pl4', 'member');
reset role;
select set_config('request.jwt.claim.sub', :'pl4', false);
set role authenticated;
select t.ok((select bool_and(names is null) from public.poll_results(:p1)), 'an R4 who lost the rank no longer sees names');
reset role;
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select public.set_group_role(:'pa', :'pl4', 'leader');
select t.ok((select bool_and(mode = 'time' and question = 'Which time for Bear?' and multi and winners = 1 and not closed and event_id is null and event_title is null
                             and seq = (select m.seq from public.get_messages(:'pa') m where m.id = :pm1)) from public.poll_results(:p1))
            and (select bool_and(event_id = :pev and event_title = 'Bear Trap 1') from public.poll_results(:p2)),
            'every row carries the poll''s details, its event and its message''s change number');
reset role;
select t.ok(t.counts_ok(:p1) and t.counts_ok(:p2) and t.counts_ok(:p3) and t.counts_ok(:p5), 'the kept counts match the votes');

-- deadlines: "closed" is worked out from the time -------------------------------------------------
select t.ok(not public.chat_poll_closed(null, null), 'no deadline, not closed: open');
select t.ok(not public.chat_poll_closed(null, now() + interval '1 second'), 'a deadline still ahead: open');
select t.ok(public.chat_poll_closed(null, now()), 'the deadline is now: closed');
select t.ok(public.chat_poll_closed(null, now() - interval '1 second'), 'a deadline passed: closed, with nothing having run');
select t.ok(public.chat_poll_closed(now(), null) and public.chat_poll_closed(now(), now() + interval '1 day'), 'closed by a leader: closed');
update public.polls set created_at = now() - interval '2 hours', closes_at = now() - interval '1 second' where id = :p5;
select seq as s5 from public.messages where id = :pm5 \gset
select set_config('request.jwt.claim.sub', :'plm', false);
set role authenticated;
select t.ok((select bool_and(closed) from public.poll_results(:p5)), 'past its deadline the poll reads closed before any tick ran');
select t.ok(t.err(format('select public.vote_poll(%s, ''{1}'', false)', :p5)) = 'This poll is closed|22023', 'and takes no more votes');
reset role;
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select public.close_poll(:p5);
reset role;
select t.ok((select closed_at is null from public.polls where id = :p5) and (select seq = :s5 from public.messages where id = :pm5),
            'closing it again by hand changes nothing');
select closes_at as c5 from public.polls where id = :p5 \gset
select public.push_tick();
select t.ok((select closed_at = :'c5'::timestamptz and not signal_due from public.polls where id = :p5), 'the tick stamps it closed at its deadline');
select t.ok((select seq > :s5 from public.messages where id = :pm5), 'and signals its card once');
select seq as s5b from public.messages where id = :pm5 \gset
select public.push_tick();
select t.ok((select seq = :s5b from public.messages where id = :pm5), 'a second tick does nothing more');
select public.push_tick();
select t.ok((select closed_at is null from public.polls where conversation_id = :'pa' and closes_at is null limit 1), 'a poll with no deadline is never closed by the tick');

-- closing by hand -----------------------------------------------------------------------------------
select set_config('request.jwt.claim.sub', :'plm', false);
set role authenticated;
select t.ok(t.err(format('select public.close_poll(%s)', :p1)) = 'Only R5/R4 can close polls|42501', 'a member of an alliance cannot close a poll');
select t.ok(t.err(format('select public.close_poll(%s)', t.pid(:pm4))) = 'Only the group''s owner or leaders can close polls|42501', 'nor in an ordinary group');
select t.ok(t.err(format('select public.close_poll(%s)', 999999999)) = 'That poll is gone|22023', 'a poll that does not exist');
reset role;
select set_config('request.jwt.claim.sub', :'plx', false);
set role authenticated;
select t.ok(t.err(format('select public.close_poll(%s)', :p1)) = 'That poll is gone|22023', 'an outsider cannot close one');
reset role;
select seq as s1c from public.messages where id = :pm1 \gset
update public.polls set signal_at = now(), signal_due = true where id = :p1;
select set_config('request.jwt.claim.sub', :'pl4', false);
set role authenticated;
select public.close_poll(:p1);
select t.ok((select bool_and(closed) from public.poll_results(:p1)), 'an R4 closes it');
reset role;
select t.ok((select closed_at is not null and not signal_due from public.polls where id = :p1)
            and (select seq > :s1c from public.messages where id = :pm1), 'closing signals at once (the once-a-minute rule does not hold it back)');
select seq as s1d from public.messages where id = :pm1 \gset
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select public.close_poll(:p1);
reset role;
select t.ok((select seq = :s1d from public.messages where id = :pm1), 'closing twice is silent');
select set_config('request.jwt.claim.sub', :'plm', false);
set role authenticated;
select t.ok(t.err(format('select public.vote_poll(%s, ''{2}'', false)', :p1)) = 'This poll is closed|22023', 'no votes after closing');
reset role;

-- limits: 10 open polls per group, 10 polls a day per person ----------------------------------------
delete from public.action_log where action = 'poll';
delete from public.polls where conversation_id = :'pp';
select set_config('request.jwt.claim.sub', :'pl4', false);
set role authenticated;
select t.ok((select bool_and(t.err(format('select t.cp(%L)', :'pp')) = 'no error') from generate_series(1, 9)), 'nine polls by one leader');
reset role;
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select t.ok(t.err(format('select t.cp(%L)', :'pp')) = 'no error', 'the 10th open poll of the group');
select t.ok(t.err(format('select t.cp(%L)', :'pp')) = 'Up to 10 open polls per group — close one first|54000', 'an 11th open poll in the group is refused');
reset role;
update public.polls set created_at = now() - interval '2 hours', closes_at = now() - interval '1 minute'
 where id = (select min(id) from public.polls where conversation_id = :'pp');
select set_config('request.jwt.claim.sub', :'pl4', false);
set role authenticated;
select t.ok(t.err(format('select t.cp(%L)', :'pp')) = 'no error', 'once one is past its deadline there is room again');
select t.ok(t.err(format('select t.cp(%L)', :'pa')) = 'Up to 10 polls a day — try again tomorrow|54000', 'and one person starts at most 10 polls a day');
reset role;

-- leaving, removal and bans drop votes ----------------------------------------------------------------
delete from public.action_log where action = 'poll';
update public.polls set closed_at = now() where conversation_id = :'pp' and closed_at is null;
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select t.cp(:'pa', 'Leaving test', p_closes => null) as pm6 \gset
select t.pid(:pm6) as p6 \gset
reset role;
select set_config('request.jwt.claim.sub', :'pl4', false);
set role authenticated;
select t.cp(:'pp', 'Plain leaving test', p_closes => null) as pm7 \gset
select t.pid(:pm7) as p7 \gset
reset role;
delete from public.action_log where action = 'vote';
select set_config('request.jwt.claim.sub', :'plm', false);
set role authenticated;
select public.vote_poll(:p6, '{0,2}', false);
select public.vote_poll(:p7, '{1}', false);
reset role;
select set_config('request.jwt.claim.sub', :'plm2', false);
set role authenticated;
select public.vote_poll(:p6, '{0}', false);
reset role;
select set_config('request.jwt.claim.sub', :'plg', false);
set role authenticated;
select public.vote_poll(:p6, '{2}', false);
reset role;
select t.ok((select array_agg(votes order by idx) = '{2,0,2}' from public.poll_options where poll_id = :p6), 'three people voted');
begin;
select set_config('request.jwt.claim.sub', :'plg', true);
set local role authenticated;
select public.vote_poll(:p6, '{2}', false);
reset role;
select t.ok((select m.xmax = pg_current_xact_id()::xid from public.conversation_members m where m.conversation_id = :'pa' and m.user_id = :'plg'::uuid),
            'a vote holds the voter''s membership row (key share) until it is done: a removal at that moment waits for it, or the vote sees the removal');
commit;
-- the group's cards as they are before anyone leaves (none marked for a renumber)
update public.polls set signal_due = false where conversation_id = :'pa';
create table t.seq_before as
  select p.id, m.seq, public.chat_poll_closed(p.closed_at, p.closes_at) as closed
    from public.polls p join public.messages m on m.id = p.message_id where p.conversation_id = :'pa';
select set_config('request.jwt.claim.sub', :'plm', false);
set role authenticated;
select public.leave_conversation(:'pa');
reset role;
select t.ok(not exists (select 1 from public.poll_votes v join public.polls p on p.id = v.poll_id where p.conversation_id = :'pa' and v.user_id = :'plm'::uuid),
            'leaving drops my votes in that group''s polls — the closed ones too');
select t.ok((select array_agg(votes order by idx) = '{1,0,1}' from public.poll_options where poll_id = :p6) and t.counts_ok(:p6) and t.counts_ok(:p1) and t.counts_ok(:p3),
            'and the counts follow');
select t.ok(exists (select 1 from public.poll_votes where poll_id = :p7 and user_id = :'plm'::uuid), 'but not my votes in my other groups');
select t.ok((select bool_and(p.signal_due = not b.closed) and count(*) filter (where not b.closed) >= 2 and count(*) filter (where b.closed) >= 1
               from public.polls p join t.seq_before b on b.id = p.id),
            'leaving marks every open card of the group for a renumber ("X of Y voted" changed); closed ones stay as they are');
select t.ok((select bool_and(m.seq = b.seq) from t.seq_before b join public.polls p on p.id = b.id join public.messages m on m.id = p.message_id),
            '… sent by the tick: leaving touches no message (and takes no chat lock)');
select t.ok((select not signal_due from public.polls where id = :p7), 'the cards of my other groups are left alone');
begin;
select set_config('request.jwt.claim.sub', :'pl5', true);
set local role authenticated;
select public.remove_group_member(:'pa', :'plm2');
reset role;
select t.ok((select bool_and(p.xmax = pg_current_xact_id()::xid) from public.polls p join t.seq_before b on b.id = p.id where not b.closed),
            'a removal locks the group''s open polls before the votes go (as voting takes a poll before its counts) …');
select t.ok((select xmax = pg_current_xact_id()::xid from public.polls where id = :p1) and (select xmax <> pg_current_xact_id()::xid from public.polls where id = :p5),
            '… and the closed polls the person voted in, not the other closed ones');
commit;
select t.ok(not exists (select 1 from public.poll_votes v join public.polls p on p.id = v.poll_id where p.conversation_id = :'pa' and v.user_id = :'plm2'::uuid)
            and (select array_agg(votes order by idx) = '{0,0,1}' from public.poll_options where poll_id = :p6), 'being removed drops them too');
update public.polls set signal_at = now() - interval '61 seconds' where conversation_id = :'pa' and signal_at is not null;
select public.push_tick();
select t.ok((select bool_and(m.seq > b.seq) and bool_and(not p.signal_due)
               from t.seq_before b join public.polls p on p.id = b.id join public.messages m on m.id = p.message_id where not b.closed),
            'the next tick renumbers every open card once, also one never signalled before (phones re-read the counts)');
select t.ok((select bool_and(m.seq = b.seq) from t.seq_before b join public.polls p on p.id = b.id join public.messages m on m.id = p.message_id where b.closed),
            'and leaves the closed cards alone');
set role supabase_auth_admin;
delete from auth.users where id = :'plg';
reset role;
select t.ok(not exists (select 1 from public.poll_votes where user_id = :'plg'::uuid)
            and (select bool_and(votes = 0) from public.poll_options where poll_id = :p6) and t.counts_ok(:p1),
            'a removed account (a ban) loses its votes, and the counts follow (even when Supabase Auth deletes it)');
select t.ok((select bool_and(p.signal_due) from public.polls p join t.seq_before b on b.id = p.id where not b.closed),
            'and marks the open cards for a renumber too');
drop table t.seq_before;
select t.ok((select created_by is not null from public.polls where id = :p6), '(a poll outlives its voters)');

-- deleting the poll's message deletes the poll ------------------------------------------------------------
-- (what the message and the group log look like when a poll goes: the poll must go first, before the
-- message is touched and before a leader's delete is logged — the group's row comes last)
create table t.poll_gone_seen (msg_deleted boolean, msg_locked boolean, logged boolean);
create function t.poll_gone() returns trigger language plpgsql as $$
begin
  insert into t.poll_gone_seen
  select m.deleted_at is not null, m.xmax = pg_current_xact_id()::xid,
         exists (select 1 from public.group_log g where g.conversation_id = m.conversation_id and g.action = 'delete' and g.created_at = now())
    from public.messages m where m.id = old.message_id;
  return old;
end $$;
create trigger t_poll_gone before delete on public.polls for each row execute function t.poll_gone();
select set_config('request.jwt.claim.sub', :'pl4', false);
set role authenticated;
select public.vote_poll(:p7, '{0}', false);
select public.delete_message(:pm7);
select t.ok((select deleted_at is not null and body is null and card_kind is null and card_id is null from public.get_messages(:'pp') where id = :pm7),
            'a deleted poll message carries no card');
reset role;
select t.ok(not exists (select 1 from public.polls where id = :p7) and not exists (select 1 from public.poll_options where poll_id = :p7)
            and not exists (select 1 from public.poll_votes where poll_id = :p7), 'and its poll, choices and votes are gone');
select t.ok((select count(*) = 1 and bool_and(not msg_deleted and not msg_locked) from t.poll_gone_seen),
            'the poll goes before its message is touched (voting, closing and the tick take a poll, then its message)');
select set_config('request.jwt.claim.sub', :'plm', false);
set role authenticated;
select t.ok(t.err(format('select * from public.poll_results(%s)', :p7)) = 'That poll is gone|22023', 'asking for it says so');
reset role;
-- deleting your own poll message needs what starting a poll needs today (it wipes everyone's votes)
select set_config('request.jwt.claim.sub', :'pl4', false);
set role authenticated;
select t.cp(:'pa', 'R4 poll', p_closes => null) as pmr \gset
select t.cp(:'pp', 'Leader poll', p_closes => null) as pml \gset
select public.send_message(:'pa', 'just a message') as pmt \gset
reset role;
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select public.set_group_role(:'pa', :'pl4', 'member');
select public.set_group_role(:'pp', :'pl4', 'member');
reset role;
select set_config('request.jwt.claim.sub', :'pl4', false);
set role authenticated;
select t.ok(t.err(format('select public.delete_message(%s)', :pmr)) = 'Only R5/R4 can delete polls|42501', 'an R4 who lost the rank cannot delete their poll (and wipe its votes)');
select t.ok(t.err(format('select public.delete_message(%s)', :pml)) = 'Only the group''s owner or leaders can delete polls|42501',
            'nor a leader who lost the rank in an ordinary group');
select t.ok(t.err(format('select public.delete_message(%s)', :pmt)) = 'no error', 'other messages: deleting your own is as before');
select public.leave_conversation(:'pp');
select t.ok(t.err(format('select public.delete_message(%s)', :pml)) = 'Only the group''s owner or leaders can delete polls|42501',
            'nor someone who left the group');
reset role;
select t.ok((select count(*) = 2 from public.polls where message_id in (:pmr, :pml))
            and (select bool_and(deleted_at is null and card_kind = 'poll') from public.messages where id in (:pmr, :pml)), 'both polls are still there');
select count(*) as gl0 from public.group_log where conversation_id = :'pa' and action = 'delete' \gset
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select t.ok(t.err(format('select public.delete_message(%s)', :pmr)) = 'no error' and t.err(format('select public.delete_message(%s)', :pml)) = 'no error',
            'the R5 / owner still deletes them (a lower rank''s message, as before)');
reset role;
select t.ok(not exists (select 1 from public.polls where message_id in (:pmr, :pml))
            and (select count(*) = :gl0 + 1 from public.group_log where conversation_id = :'pa' and action = 'delete' and target = :'pl4'::uuid and detail = '📊 R4 poll'),
            'the polls are gone, and the group log has its line (written after the delete)');
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select public.add_group_members(:'pp', array[:'pl4'::uuid]);
select public.set_group_role(:'pp', :'pl4', 'leader');
select public.set_group_role(:'pa', :'pl4', 'leader');
reset role;
select set_config('request.jwt.claim.sub', :'pl4', false);
set role authenticated;
select t.cp(:'pa', 'R4 poll again', p_closes => null) as pmr2 \gset
select t.ok(t.err(format('select public.delete_message(%s)', :pmr2)) = 'no error', 'an R4 deletes their own poll');
reset role;
select t.ok(not exists (select 1 from public.polls where message_id = :pmr2), '(and it is gone)');
select t.ok((select count(*) = 4 and bool_and(not msg_deleted and not msg_locked and not logged) from t.poll_gone_seen),
            'every time: the poll first, then the message, and a leader''s log line last (the order leaving takes them in)');
drop trigger t_poll_gone on public.polls;
drop function t.poll_gone();
drop table t.poll_gone_seen;

-- "Use this time" -----------------------------------------------------------------------------------------
-- (an event every 2 days whose next start is the day after tomorrow at 19:00 UTC; the phone is in Berlin:
-- the maths must be in UTC whatever the session's time zone)
set timezone = 'Europe/Berlin';
select date_trunc('day', now() at time zone 'UTC') at time zone 'UTC' as d0 \gset
update public.chat_events set first_at = :'d0'::timestamptz - interval '20 days' + interval '19 hours', every_s = 172800, extra_s = '{}', duration_s = 1800
 where id = :pev;
select public.chat_event_next(first_at, every_s, '{}', duration_s, until_at, now()) as evnext from public.chat_events where id = :pev \gset
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select t.cp(:'pa', 'Bear Trap 1 time', '[{"utc_min": 720}, {"utc_min": 1170, "dow": 2}, {"utc_min": 1140}]', p_event => :pev) as pm8 \gset
select t.pid(:pm8) as p8 \gset
select t.cp(:'pa', 'Bear Trap 1 time, no event', '[{"utc_min": 720}, {"utc_min": 1140}]') as pm9 \gset
select t.pid(:pm9) as p9 \gset
reset role;
select set_config('request.jwt.claim.sub', :'plm2', false);
set role authenticated;
select t.ok(t.err(format('select public.use_poll_time(%s, 0)', :p8)) = 'That poll is gone|22023', 'someone removed from the group cannot');
reset role;
select set_config('request.jwt.claim.sub', :'pl4', false);
set role authenticated;
select t.ok(t.err(format('select public.use_poll_time(%s, 0)', :p8)) = 'Close the poll first|22023', 'an open poll: close it first');
select public.close_poll(:p8);
select public.close_poll(:p9);
select t.ok(t.err(format('select public.use_poll_time(%s, 5)', :p8)) = 'Pick one of the poll''s answers|22023', 'a choice the poll does not have');
select t.ok(t.err(format('select public.use_poll_time(%s, 0)', :p3)) = 'Only a time vote can set an event''s time|22023', 'a quick question cannot set a time');
select t.ok(t.err(format('select public.use_poll_time(%s, 0)', :p9)) = 'Pick the event to change|22023', 'a poll for no event needs the event');
select t.ok(t.err(format('select public.use_poll_time(%s, 0, %s)', :p9, :pev2)) = 'That event is gone|22023', 'an event of another group');
select t.ok(t.err(format('select public.use_poll_time(%s, 0)', 999999999)) = 'That poll is gone|22023', 'a poll that does not exist');
reset role;
-- a member: the events wording (it is an event change)
insert into public.conversation_members (conversation_id, user_id) values (:'pa', :'plx');
select set_config('request.jwt.claim.sub', :'plx', false);
set role authenticated;
select t.ok(t.err(format('select public.use_poll_time(%s, 0)', :p8)) = 'Only R5/R4 can set events|42501', 'a member of an alliance: the events wording');
reset role;
delete from public.conversation_members where conversation_id = :'pa' and user_id = :'plx';
select count(*) as glog0 from public.group_log where conversation_id = :'pa' and action = 'event' \gset
select set_config('request.jwt.claim.sub', :'pl4', false);
set role authenticated;
select t.ok(public.use_poll_time(:p8, 0) = :pev, 'an R4 uses 12:00 UTC for the poll''s own event');
reset role;
select t.ok((select first_at = date_trunc('day', :'evnext'::timestamptz at time zone 'UTC') at time zone 'UTC' + interval '12 hours'
                    and every_s = 172800 and extra_s = '{}' and duration_s = 1800 and title = 'Bear Trap 1' and updated_by = :'pl4'::uuid
             from public.chat_events where id = :pev),
            'the event keeps its day (the UTC day of its next start) and repeat; only the time of day changes (in UTC, in a Berlin session)');
select t.ok((select count(*) = :glog0 + 1 from public.group_log where conversation_id = :'pa' and action = 'event' and detail like 'Changed: Bear Trap 1 · % 12:00 UTC'),
            'it goes through save_event: one "Changed" line in the group log');
select t.ok((select event_id = :pev from public.polls where id = :p8), 'the poll remembers the event');
select set_config('request.jwt.claim.sub', :'pl4', false);
set role authenticated;
select t.ok(public.use_poll_time(:p8, 0) = :pev, 'the same time again …');
reset role;
select t.ok((select count(*) = :glog0 + 1 from public.group_log where conversation_id = :'pa' and action = 'event'), '… changes nothing and logs nothing');
-- a Joe-like event: the extra start moves with it; choosing via another poll and an explicit event
update public.chat_events set first_at = :'d0'::timestamptz - interval '20 days' + interval '2 hours', every_s = 1209600, extra_s = '{172800}', duration_s = 2400
 where id = :pev;
select public.chat_event_next(first_at, every_s, '{}', duration_s, until_at, now()) as evnext2 from public.chat_events where id = :pev \gset
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select t.ok(public.use_poll_time(:p9, 1, :pev) = :pev, 'the R5 uses 19:00 UTC from a poll that was for no event, naming the event');
reset role;
select t.ok((select first_at = date_trunc('day', :'evnext2'::timestamptz at time zone 'UTC') at time zone 'UTC' + interval '19 hours'
                    and every_s = 1209600 and extra_s = '{172800}' and duration_s = 2400 from public.chat_events where id = :pev),
            'a repeat with an "again 2 days later" keeps both, and the next main start''s day');
select t.ok((select event_id = :pev from public.polls where id = :p9), 'that poll now remembers the event too');
-- an event already at the chosen time: nothing changes and nothing is logged — so a vote for another
-- event keeps its own (no silent relink); a vote for no event takes it on
insert into public.chat_events (conversation_id, kind, title, first_at, every_s)
values (:'pa', 'bear2', 'Bear Trap 2', :'d0'::timestamptz - interval '20 days' + interval '12 hours', 172800) returning id as pev3 \gset
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select t.cp(:'pa', 'No event yet', '[{"utc_min": 720}, {"utc_min": 1140}]') as pm10 \gset
select t.pid(:pm10) as p10 \gset
select public.close_poll(:p10);
reset role;
select count(*) as glog2 from public.group_log where conversation_id = :'pa' and action = 'event' \gset
select first_at as e3first from public.chat_events where id = :pev3 \gset
select set_config('request.jwt.claim.sub', :'pl4', false);
set role authenticated;
select t.ok(public.use_poll_time(:p8, 0, :pev3) = :pev3, 'a vote for one event, used for another already at 12:00 UTC …');
select t.ok(public.use_poll_time(:p10, 0, :pev3) = :pev3, 'a vote for no event, used for that one too');
reset role;
select t.ok((select event_id = :pev from public.polls where id = :p8), '… keeps its own event (no silent relink)');
begin;
select set_config('request.jwt.claim.sub', :'pl4', true);
set local role authenticated;
select public.use_poll_time(:p8, 0, :pev3);
reset role;
select t.ok((select xmax = pg_current_xact_id()::xid from public.polls where id = :p8),
            '"use this time" holds the poll''s row (taken before save_event locks the group''s: the order leaving takes them in)');
commit;
select t.ok((select event_id = :pev3 from public.polls where id = :p10), 'the vote for no event takes it on');
select t.ok((select first_at = :'e3first'::timestamptz from public.chat_events where id = :pev3)
            and (select count(*) = :glog2 from public.group_log where conversation_id = :'pa' and action = 'event'), 'and the event and the group log are untouched');
delete from public.chat_events where id = :pev3;
-- an event that is over; a time that would end a series (after its last start)
insert into public.chat_events (conversation_id, title, first_at, duration_s) values (:'pa', 'Over', now() - interval '3 hours', 1800) returning id as pov \gset
insert into public.chat_events (conversation_id, title, first_at, every_s) values (:'pa', 'Last one soon', :'d0'::timestamptz - interval '5 days' + interval '19 hours', 86400)
returning id as plt \gset
update public.chat_events set until_at = public.chat_event_next(first_at, every_s, '{}', duration_s, null, now()) where id = :plt;
select set_config('request.jwt.claim.sub', :'pl5', false);
set role authenticated;
select t.ok(t.err(format('select public.use_poll_time(%s, 0, %s)', :p9, :pov)) = 'That event is over — make a new one instead|22023', 'an event that is over');
select t.ok(t.err(format('select public.use_poll_time(%s, 2, %s)', :p8, :plt)) = 'That would end the event — change its day in the event editor|22023',
            'a later time on the day of a series'' last start would end it: refused');
reset role;
reset timezone;
delete from public.chat_events where id in (:pov, :plt);
delete from public.chat_events where id = :pev;
select t.ok((select event_id is null from public.polls where id = :p8), 'removing the event unlinks the poll (it stays)');

-- structure and privileges ---------------------------------------------------------------------------
select t.ok(has_function_privilege('authenticated', f, 'execute') and not has_function_privilege('anon', f, 'execute'), 'members, not visitors, can call ' || f)
  from unnest(array['public.create_poll(uuid,text,text,jsonb,boolean,integer,timestamptz,bigint)', 'public.vote_poll(bigint,integer[],boolean)',
                    'public.poll_results(bigint)', 'public.close_poll(bigint)', 'public.use_poll_time(bigint,integer,bigint)']) f;
select t.ok(not has_function_privilege('authenticated', f, 'execute') and not has_function_privilege('anon', f, 'execute')
            and not has_function_privilege('public', f, 'execute'), 'members and visitors cannot call ' || f)
  from unnest(array['public.chat_poll_text(text)', 'public.chat_poll_closed(timestamptz,timestamptz)', 'public.chat_poll_signal(bigint,boolean)',
                    'public.chat_poll_count()', 'public.push_tick()']) f;
select t.ok(has_function_privilege('service_role', f, 'execute'), 'the server key can still call ' || f)
  from unnest(array['public.push_tick()', 'public.push_prune()', 'public.push_claim(text,integer)', 'public.push_settle(text,jsonb)',
                    'public.push_kick()', 'public.push_bad_token(integer)', 'public.push_vapid_get()', 'public.push_vapid_init(smallint,text,text)']) f;
select t.ok(coalesce(array_to_string(proconfig, ',') like '%search_path=""%', false), 'an empty search_path is pinned on ' || proname)
  from pg_proc where pronamespace = 'public'::regnamespace
   and proname in ('create_poll', 'vote_poll', 'poll_results', 'close_poll', 'use_poll_time', 'chat_poll_text', 'chat_poll_closed',
                   'chat_poll_signal', 'chat_poll_count', 'push_tick', 'chat_after_member_removed', 'chat_soft_delete', 'chat_bump_seq', 'chat_decorate');
select t.ok(prosecdef, 'security definer: ' || proname)
  from pg_proc where pronamespace = 'public'::regnamespace
   and proname in ('create_poll', 'vote_poll', 'poll_results', 'close_poll', 'use_poll_time', 'chat_poll_signal', 'chat_poll_count');
select t.ok((select relrowsecurity from pg_class where oid = ('public.' || tb)::regclass), 'row level security is on for ' || tb)
  from unnest(array['polls', 'poll_options', 'poll_votes']) tb;
select t.ok(not has_table_privilege(r, 'public.' || tb, p), r || ' cannot ' || p || ' ' || tb)
  from unnest(array['polls', 'poll_options', 'poll_votes']) tb, unnest(array['anon', 'authenticated']) r, unnest(array['select', 'insert', 'update', 'delete']) p;
select t.ok(not has_sequence_privilege('authenticated', pg_get_serial_sequence('public.polls', 'id'), 'usage'), 'nor use the poll id numbers');
select t.ok((select count(*) = 0 from pg_policy where polrelid in ('public.polls'::regclass, 'public.poll_options'::regclass, 'public.poll_votes'::regclass)),
            'no row policies: everything goes through the functions');
-- the change-number rule knows about cards: clearing a card renumbers the message even when the sender
-- goes in the same update (only "the sender alone went" is skipped, as before)
insert into public.messages (conversation_id, sender_id, body, card_kind, card_id) values (:'pa', :'pl5', '📊 x', 'poll', 999999) returning id as cm1 \gset
select seq as cms from public.messages where id = :cm1 \gset
update public.messages set sender_id = null, card_kind = null, card_id = null where id = :cm1;
select t.ok((select seq > :cms from public.messages where id = :cm1), 'a card change renumbers the message (phones see it)');
select seq as cms2 from public.messages where id = :cm1 \gset
update public.messages set sender_id = :'pl4' where id = :cm1;
select t.ok((select seq = :cms2 from public.messages where id = :cm1), 'the sender alone changing still renumbers nothing');
delete from public.messages where id = :cm1;
select t.raises($$insert into public.poll_votes (poll_id, user_id, picks, cant) select p.id, pr.id, '{0}', true from public.polls p, public.profiles pr limit 1$$,
                'poll_votes_cant_check', 'the table refuses a vote with ticks and "can''t make any"');
select t.raises($$insert into public.poll_options (poll_id, idx, label, utc_min) select p.id, 9, 'x', 60 from public.polls p limit 1$$,
                'poll_options_shape_check', 'and a choice that is both a text and a time');
select t.raises($$insert into public.poll_options (poll_id, idx, utc_min) select p.id, 9, 62 from public.polls p limit 1$$,
                'poll_options_utc_min_check', 'and a time off the 5-minute steps');

\echo '# privileges and live updates'
select t.ok(not has_function_privilege('anon', 'public.send_message(uuid,text,text,text,text,bigint,uuid)', 'execute'), 'anon cannot call send_message');
select t.ok(not has_function_privilege('anon', 'public.get_message_changes(uuid,bigint,integer)', 'execute'), 'anon cannot read changes');
select t.ok(has_function_privilege('anon', 'public.keepalive()', 'execute'), 'anon can call keep-alive (and only that)');
select t.ok((select count(*) from pg_proc p where p.pronamespace = 'public'::regnamespace
              and has_function_privilege('anon', p.oid, 'execute')) = 1, 'keep-alive is the only function open to signed-out visitors');
select t.ok(has_function_privilege('authenticated', 'public.send_message(uuid,text,text,text,text,bigint,uuid)', 'execute'), 'members can call send_message');
select t.ok(not has_function_privilege('authenticated', 'public.are_friends(uuid,uuid)', 'execute'), 'members cannot probe other people''s friendships');
select t.ok(not has_function_privilege('authenticated', 'public.is_blocked_between(uuid,uuid)', 'execute'), 'members cannot probe other people''s blocks');
select t.ok(not has_function_privilege('authenticated', 'public.notify(uuid,text)', 'execute'), 'members cannot fake events');
select t.ok(not has_function_privilege('authenticated', 'public.chat_handle_new_user()', 'execute'), 'members cannot call the sign-up trigger');
select t.ok(not has_table_privilege('authenticated', 'public.messages', 'insert'), 'no direct inserts');
select t.ok(not has_table_privilege('authenticated', 'public.profiles', 'update'), 'no direct updates');
select t.ok(not has_table_privilege('anon', 'public.profiles', 'select'), 'anon reads nothing');
select t.ok((select count(*) from pg_publication_tables where pubname = 'supabase_realtime'
              and tablename in ('chat_signals', 'events')) = 2, 'chat signals and events are live');
select t.ok((select count(*) from pg_publication_tables where pubname = 'supabase_realtime'
              and tablename = 'messages') = 0, 'whole messages are no longer broadcast (only small signals)');
select t.ok((select count(*) from pg_publication_tables where pubname = 'supabase_realtime'
              and tablename in ('friendships', 'conversation_members')) = 0, 'friendships are not broadcast');
select t.ok((select bool_and(relrowsecurity) from pg_class where relnamespace = 'public'::regnamespace and relkind = 'r'),
            'every table has row level security on');
select t.ok((select count(*) from pg_proc where pronamespace = 'public'::regnamespace and prosecdef
              and not coalesce(array_to_string(proconfig, ',') like '%search_path=""%', false)) = 0,
            'every security definer function pins an empty search_path');


-- Gift codes (Wave 4 step 5) ------------------------------------------------------------------------
-- supabase/migrations/20261216000000_chat_gift_codes.sql: share_gift_code, mark_gift_code,
-- gift_code_status, my_gift_codes, my_conversations.gift_pending, and the clean-ups.
\echo '# wave 4, step 5: gift codes'
\set gf5  '00000000-0000-4000-8000-0000000006a1'
\set gf4  '00000000-0000-4000-8000-0000000006a2'
\set gfm  '00000000-0000-4000-8000-0000000006a3'
\set gfm2 '00000000-0000-4000-8000-0000000006a4'
\set gfx  '00000000-0000-4000-8000-0000000006a5'
\set gfw  '00000000-0000-4000-8000-0000000006a6'
\set gfb  '00000000-0000-4000-8000-0000000006a7'
\set gfl  '00000000-0000-4000-8000-0000000006a8'
insert into public.invites (code) values ('GIFT0A01'), ('GIFT0B01'), ('GIFT0C01'), ('GIFT0D01'), ('GIFT0E01'), ('GIFT0F01'), ('GIFT0G01'), ('GIFT0H01');
set role supabase_auth_admin;
select t.signup(:'gf5', 'g_owner', 'GIFT0A01', 'Gus');
select t.signup(:'gf4', 'g_lead', 'GIFT0B01', 'Fay');
select t.signup(:'gfm', 'g_mem', 'GIFT0C01', 'Mo');
select t.signup(:'gfm2', 'g_mem2', 'GIFT0D01');                    -- no display name: the sign-in name is shown
select t.signup(:'gfx', 'g_out', 'GIFT0E01', 'Xia');
select t.signup(:'gfw', 'g_wait', 'GIFT0F01', 'Wyn');
select t.signup(:'gfb', 'g_ban', 'GIFT0G01', 'Bo');
select t.signup(:'gfl', 'g_late', 'GIFT0H01', 'Lee');
reset role;
insert into public.friendships (user_a, user_b, requested_by, status)
select least(:'gf5'::uuid, f), greatest(:'gf5'::uuid, f), :'gf5', 'accepted'
  from unnest(array[:'gf4'::uuid, :'gfm'::uuid, :'gfm2'::uuid, :'gfb'::uuid, :'gfl'::uuid]) f;

-- helpers: share a code as whoever is signed in, the code of a message, my gift_pending in a chat
create function t.gs(p_conv uuid, p_code text default 'WOS2024', p_ends date default null, p_note text default null)
returns bigint language sql as $$
  select public.share_gift_code(p_conv, p_code, p_ends, p_note);
$$;
create function t.gid(p_msg bigint) returns bigint language sql security definer set search_path = '' as $$
  select m.card_id from public.messages m where m.id = p_msg;
$$;
create function t.gp(p_conv uuid) returns int language sql as $$
  select c.gift_pending from public.my_conversations() c where c.id = p_conv;
$$;
grant execute on function t.gs(uuid, text, date, text), t.gid(bigint), t.gp(uuid) to authenticated;

select set_config('request.jwt.claim.sub', :'gf5', false);
set role authenticated;
select public.create_group('Gift alliance', array[:'gf4'::uuid, :'gfm'::uuid, :'gfm2'::uuid, :'gfb'::uuid]) as ga \gset
select public.create_group('Gift plain', array[:'gf4'::uuid, :'gfm'::uuid]) as gpl \gset
select public.set_group_role(:'ga', :'gf4', 'leader');
select public.set_group_role(:'gpl', :'gf4', 'leader');
select public.start_dm(:'gfm') as gdm \gset
reset role;
update public.conversations set is_alliance = true, alliance_tag = 'GFT' where id = :'ga';
update public.profiles set pending = true where id = :'gfw';
select (now() at time zone 'UTC')::date as gtoday \gset

-- shapes ----------------------------------------------------------------------------------------------
select t.ok((select string_agg(attname || ' ' || format_type(atttypid, atttypmod), ', ' order by attnum) from pg_attribute
               where attrelid = 'public.gift_codes'::regclass and attnum > 0 and not attisdropped)
              = 'id bigint, conversation_id uuid, message_id bigint, code text, ends_on date, ended_at timestamp with time zone, note text, posted_by uuid, posted_at timestamp with time zone',
            'gift_codes has the planned columns, in order');
select t.ok((select string_agg(attname || ' ' || format_type(atttypid, atttypmod), ', ' order by attnum) from pg_attribute
               where attrelid = 'public.gift_marks'::regclass and attnum > 0 and not attisdropped)
              = 'code_id bigint, user_id uuid, status text, reason text, marked_at timestamp with time zone',
            'gift_marks has the planned columns, in order');
select t.ok(pg_get_function_result('public.gift_code_status(bigint[])'::regprocedure)
              = 'TABLE(code_id bigint, code text, ends_on date, ended boolean, posted_at timestamp with time zone, got integer, failed_expired integer, failed_not_found integer, failed_limit integer, mine text, mine_reason text, note text, failed_other integer, failed_had_it integer, failed_since_got integer, can_end boolean, seq bigint)',
            'gift_code_status: the planned columns, then the note, the advice inputs, can_end and seq');
select t.ok(pg_get_function_result('public.my_gift_codes()'::regprocedure)
              = 'TABLE(code_id bigint, conversation_id uuid, group_name text, is_alliance boolean, alliance_tag text, message_id bigint, code text, ends_on date, ended boolean, posted_at timestamp with time zone, note text, posted_by_name text, got integer, failed_expired integer, failed_not_found integer, failed_limit integer, failed_other integer, failed_had_it integer, failed_since_got integer, mine text, mine_reason text, can_end boolean, pending boolean)',
            'my_gift_codes: the code, its group, the same numbers, and pending');
select t.ok(pg_get_function_result('public.share_gift_code(uuid,text,date,text)'::regprocedure) = 'bigint'
            and pg_get_function_result('public.mark_gift_code(bigint,text,text)'::regprocedure) = 'void',
            'share_gift_code returns the message id; mark_gift_code nothing');
select t.ok(pg_get_function_result('public.my_conversations()'::regprocedure) like '%, last_announced_at timestamp with time zone, gift_pending integer)',
            'the chats list ends with gift_pending');
select t.ok((select not convalidated and pg_get_constraintdef(oid) like '%poll%gift%' from pg_constraint where conname = 'messages_card_kind_check'),
            'the card check allows poll and gift and is still NOT VALID (no table scan, no long lock) …');
select t.raises($$insert into public.messages (conversation_id, sender_id, body, card_kind) select c.id, null, 'x', 'quiz' from public.conversations c limit 1$$,
                'messages_card_kind_check', '… and still refuses an unknown card on new rows');
select t.ok((select count(*) = 4 from pg_indexes where schemaname = 'public' and indexname in
              ('gift_codes_conversation_idx', 'gift_codes_message_idx', 'gift_codes_posted_by_idx', 'gift_marks_user_idx')),
            'the gift-code indexes exist');

-- who may share one -----------------------------------------------------------------------------------
select set_config('request.jwt.claim.sub', :'gf5', false);
set role authenticated;
select t.gs(:'ga', 'WoS2024xMas') as gm1 \gset
select t.gid(:gm1) as g1 \gset
reset role;
select t.ok((select m.card_kind = 'gift' and m.card_id = :g1 and m.body = '🎁 WoS2024xMas' and m.sender_id = :'gf5'::uuid and m.announced_at is null
             from public.messages m where m.id = :gm1),
            'the R5 shares a code: one chat message with a gift card, its text "🎁 " and the code (kept exactly as typed)');
select t.ok((select g.message_id = :gm1 and g.code = 'WoS2024xMas' and g.posted_by = :'gf5'::uuid and g.conversation_id = :'ga'::uuid
                    and g.ends_on is null and g.note is null and g.ended_at is null
             from public.gift_codes g where g.id = :g1), 'the code row points back at its message');
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select t.ok((select last_preview = '🎁 WoS2024xMas' from public.my_conversations() where id = :'ga'::uuid), 'the chats list shows it as its text');
select t.ok((select card_kind = 'gift' and card_id = :g1 from public.get_messages(:'ga') where id = :gm1), 'get_messages carries the card');
select t.ok(t.err(format('select t.gs(%L, %L)', :'ga', 'MEMBER01')) = 'no error', 'any member of an alliance shares one');
select t.ok(t.err(format('select t.gs(%L, %L)', :'gpl', 'MEMBER01')) = 'no error', 'and any member of an ordinary group');
select t.ok(t.err(format('select t.gs(%L)', :'gdm')) = 'Gift codes are only for groups|22023', 'not in a one-to-one chat');
reset role;
select xmax::text as gx0 from public.conversations where id = :'ga' \gset
select set_config('request.jwt.claim.sub', :'gfx', false);
set role authenticated;
select t.ok(t.err(format('select t.gs(%L)', :'ga')) = 'You are not in this chat|42501', 'an outsider cannot share one');
select t.ok(t.err(format('select t.gs(%L)', gen_random_uuid())) = 'You are not in this chat|42501', 'nor in a chat that does not exist');
reset role;
-- (a lock taken and then dropped by the error still leaves its transaction id in the row's xmax)
select t.ok((select xmax::text = :'gx0' from public.conversations where id = :'ga'),
            'the outsider''s try took no lock on the group''s row: membership is checked before the lock');
-- lock order (the coordinator's deadlock check): sharing takes the chat's change-number lock BEFORE the
-- group's row, as send_message does (it inserts the message, whose trigger takes the change-number lock,
-- then updates the group's row); 'ended' takes the code's message row, then the change-number lock, then
-- the code row, as a message delete does. Read from the function text here; shown with a second
-- connection below when the server has dblink.
select t.ok((select position('chat:seq' in d) > 0 and position('chat:seq' in d) < position('for no key update' in d)
             from pg_get_functiondef('public.share_gift_code(uuid,text,date,text)'::regprocedure) d),
            'share_gift_code: the change-number lock comes before the group''s row lock');
select t.ok((select position('for no key update' in d) > 0 and position('for no key update' in d) < position('chat:seq' in d)
                    and position('chat:seq' in d) < position('update public.gift_codes' in d)
             from pg_get_functiondef('public.mark_gift_code(bigint,text,text)'::regprocedure) d),
            'mark_gift_code ''ended'': the message row, then the change-number lock, then the code row');
select exists (select 1 from pg_available_extensions where name = 'dblink') as gdbl \gset
\if :gdbl
create schema t_dbl;
create extension dblink schema t_dbl;
-- a second connection signed in as p_uid; its backend pid (null when it cannot connect)
create function t.dbl_open(p_name text, p_uid uuid) returns int language plpgsql as $$
declare v_pid int;
begin
  perform t_dbl.dblink_connect(p_name, format('dbname=%s port=%s host=%s user=%s', current_database(), current_setting('port'),
                                              split_part(current_setting('unix_socket_directories'), ',', 1), current_user));
  perform t_dbl.dblink_exec(p_name, format('set request.jwt.claim.sub = %L', p_uid));
  perform t_dbl.dblink_exec(p_name, 'set role authenticated');
  select x.pid into v_pid from t_dbl.dblink(p_name, 'select pg_backend_pid()') as x(pid int);
  return v_pid;
exception when others then
  raise notice 'no second connection: %', sqlerrm;
  return null;
end $$;
-- true once that connection is waiting for a lock (up to 10 s)
create function t.dbl_waits(p_pid int) returns boolean language plpgsql as $$
begin
  for i in 1..1000 loop
    if exists (select 1 from pg_locks where pid = p_pid and not granted) then return true; end if;
    perform pg_sleep(0.01);
  end loop;
  return false;
end $$;
select coalesce(t.dbl_open('gsh', :'gf5'), 0) as gshpid \gset
select (:gshpid > 0) as gdblok \gset
\if :gdblok
-- sharing: the other connection waits for the change-number lock while holding nothing else
begin;
select pg_advisory_xact_lock(hashtext('chat:seq:' || :'ga'));
select t_dbl.dblink_send_query('gsh', format('select public.share_gift_code(%L, %L)', :'ga', 'LOCKORD1'));
select t.ok(t.dbl_waits(:gshpid), '(a share waits while the chat''s change-number lock is held elsewhere …)');
select t.ok(t.err(format('select 1 from public.conversations where id = %L for no key update nowait', :'ga')) = 'no error',
            '… without having locked the group''s row first: a message being sent (change-number lock, then the row) cannot deadlock with it');
commit;
select r.id as glomsg from t_dbl.dblink_get_result('gsh') as r(id bigint) \gset
select count(*) from t_dbl.dblink_get_result('gsh') as r(id bigint);
select t.gid(:glomsg) as glo \gset
select t.ok((select code = 'LOCKORD1' from public.gift_codes where id = :glo), '(and then the code is shared)');
-- 'ended': the message row, then the change-number lock — the code row is still free while it waits
begin;
select pg_advisory_xact_lock(hashtext('chat:seq:' || :'ga'));
select t_dbl.dblink_send_query('gsh', format('select public.mark_gift_code(%s, %L)', :glo, 'ended'));
select t.ok(t.dbl_waits(:gshpid), '(ending a code waits while the chat''s change-number lock is held elsewhere …)');
select t.ok(t.err(format('select 1 from public.messages where id = %s for no key update nowait', :glomsg)) like '%|55P03',
            '… holding its message row …');
select t.ok(t.err(format('select 1 from public.gift_codes where id = %s for no key update nowait', :glo)) = 'no error',
            '… but not yet the code row: message row, change-number lock, code row — a message delete''s order');
commit;
select count(*) from t_dbl.dblink_get_result('gsh') as r(x text);
select count(*) from t_dbl.dblink_get_result('gsh') as r(x text);
select t.ok((select ended_at is not null from public.gift_codes where id = :glo), '(and then the code is ended)');
select t_dbl.dblink_disconnect('gsh');
\else
\echo '(lock order with a second connection skipped: dblink could not connect)'
\endif
drop function t.dbl_open(text, uuid), t.dbl_waits(int);
drop extension dblink;
drop schema t_dbl;
\else
\echo '(lock order with a second connection skipped: no dblink on this server)'
\endif
select set_config('request.jwt.claim.sub', :'gfw', false);
set role authenticated;
select t.ok(t.err(format('select t.gs(%L)', :'ga')) like 'Waiting for an R5/R4%', 'a waiting account is refused');
reset role;
set role anon;
select t.raises(format('select public.share_gift_code(%L, ''ABCD'')', :'ga'), 'permission denied', 'signed-out visitors cannot share codes');
select t.raises(format('select public.mark_gift_code(%s, ''got'')', :g1), 'permission denied', 'or mark them');
select t.raises(format('select * from public.gift_code_status(array[%s]::bigint[])', :g1), 'permission denied', 'or read them');
select t.raises('select * from public.my_gift_codes()', 'permission denied', 'or list them');
reset role;
-- a leaders-only chat: only the owner/R5 and leaders/R4 write there — and their code is an announcement
select set_config('request.jwt.claim.sub', :'gf5', false);
set role authenticated;
select public.set_who_can_write(:'ga', true);
select public.set_who_can_write(:'gpl', true);
reset role;
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select t.ok(t.err(format('select t.gs(%L, %L)', :'ga', 'QUIET001')) = 'Only R5/R4 can write here|42501', 'a member of a leaders-only alliance: refused (R5/R4 wording)');
select t.ok(t.err(format('select t.gs(%L, %L)', :'gpl', 'QUIET001')) = 'Only the owner and leaders can write here|42501', 'and of a leaders-only ordinary group (owner/leaders wording)');
reset role;
select set_config('request.jwt.claim.sub', :'gf4', false);
set role authenticated;
select t.gs(:'ga', 'LEADONLY1') as gmq \gset
reset role;
select t.ok((select announced_at is not null and announced_by = :'gf4'::uuid from public.messages where id = :gmq), 'an R4''s code in a leaders-only chat is an announcement');
select set_config('request.jwt.claim.sub', :'gf5', false);
set role authenticated;
select public.set_who_can_write(:'ga', false);
select public.set_who_can_write(:'gpl', false);
reset role;

-- what is checked --------------------------------------------------------------------------------------
delete from public.action_log where action = 'gift';
select set_config('request.jwt.claim.sub', :'gf4', false);
set role authenticated;
select t.ok(t.err(format('select t.gs(%L, %L)', :'gpl', c)) = 'Type the gift code|22023', 'no code: ' || coalesce(quote_literal(c), 'null'))
  from unnest(array['', '   ', E'\t\n', null]) c;
select t.ok(t.err(format('select t.gs(%L, %L)', :'gpl', c)) = 'A gift code is 4 to 24 letters and numbers (no spaces)|22023', 'refused code: ' || replace(quote_literal(c), chr(10), '\n'))
  from unnest(array['abc', repeat('A', 25), 'AB CD', 'ABCD!', 'ÄBCD1', 'WOS-2024', 'AB' || chr(8203) || 'CD', '１２３４', 'abc' || chr(10) || 'def']) c;
select t.ok(t.err(format('select t.gs(%L, %L)', :'gpl', 'Ab12')) = 'no error' and t.err(format('select t.gs(%L, %L)', :'gpl', repeat('Z', 24))) = 'no error',
            '4 and 24 characters are fine');
select t.gs(:'gpl', E'  Frost2025 \n') as gmt \gset
reset role;
select t.ok((select code = 'Frost2025' and body = '🎁 Frost2025' from public.gift_codes g join public.messages m on m.id = g.message_id where m.id = :gmt),
            'white space around the code is dropped; nothing else changes');
select set_config('request.jwt.claim.sub', :'gf4', false);
set role authenticated;
select t.ok(t.err(format('select t.gs(%L, %L, %L)', :'gpl', 'DATE0001', (:'gtoday'::date - 1)::text)) = 'Pick an end date from today to 60 days ahead|22023', 'an end date yesterday (UTC)');
select t.ok(t.err(format('select t.gs(%L, %L, %L)', :'gpl', 'DATE0002', (:'gtoday'::date + 61)::text)) = 'Pick an end date from today to 60 days ahead|22023', 'an end date 61 days ahead');
reset role;
-- (today and +60 are UTC days, whatever the session's time zone: one far east, one far west, so the
-- local day differs from the UTC day in at least one of them at any hour)
set timezone = 'Pacific/Kiritimati';
select set_config('request.jwt.claim.sub', :'gf4', false);
set role authenticated;
select t.ok(t.err(format('select t.gs(%L, %L, %L)', :'gpl', 'DATE0003', :'gtoday')) = 'no error'
            and t.err(format('select t.gs(%L, %L, %L)', :'gpl', 'DATE0004', (:'gtoday'::date + 60)::text)) = 'no error', 'today and 60 days ahead (UTC) are fine, far east');
reset role;
set timezone = 'Pacific/Pago_Pago';
select set_config('request.jwt.claim.sub', :'gf4', false);
set role authenticated;
select t.ok(t.err(format('select t.gs(%L, %L, %L)', :'gpl', 'DATE0005', :'gtoday')) = 'no error'
            and t.err(format('select t.gs(%L, %L, %L)', :'gpl', 'DATE0006', (:'gtoday'::date + 60)::text)) = 'no error', '… and far west');
reset role;
reset timezone;
delete from public.action_log where action = 'gift';
select set_config('request.jwt.claim.sub', :'gf4', false);
set role authenticated;
select t.ok(t.err(format('select t.gs(%L, %L, null, %L)', :'gpl', 'NOTE0001', repeat('n', 141))) = 'Notes can be up to 140 characters|22001', 'a 141-character note');
select t.ok(t.err(format('select t.gs(%L, %L, null, %L)', :'gpl', 'NOTE0002', repeat('n', 140) || chr(8203))) = 'no error', '140 is fine (invisible characters do not count)');
select t.gs(:'gpl', 'NOTE0003', null, ' Use  before' || chr(8238) || ' Friday ' || chr(8203)) as gmn \gset
select t.gs(:'gpl', 'NOTE0004', :'gtoday', chr(8203) || chr(8238) || '  ') as gmn2 \gset
reset role;
select t.ok((select g.note = 'Use before Friday' and m.body = '🎁 NOTE0003 — Use before Friday' from public.gift_codes g join public.messages m on m.id = g.message_id where m.id = :gmn),
            'the note is cleaned like poll text and follows the code in the message text');
select t.ok((select g.note is null and g.ends_on = :'gtoday'::date and m.body = '🎁 NOTE0004' from public.gift_codes g join public.messages m on m.id = g.message_id where m.id = :gmn2),
            'a note of only invisible characters is no note');

-- the same code in the same group within 14 days ---------------------------------------------------------
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select t.ok(t.err(format('select t.gs(%L, %L)', :'ga', 'WoS2024xMas')) = 'This code was already shared here|23505', 'someone else shares the same code in the group: refused');
select t.ok(t.err(format('select t.gs(%L, %L)', :'ga', ' WoS2024xMas ')) = 'This code was already shared here|23505', '(white space around it does not make it new)');
select t.ok(t.err(format('select t.gs(%L, %L)', :'gpl', 'WoS2024xMas')) = 'no error', 'the same code in another group is fine');
select t.ok(t.err(format('select t.gs(%L, %L)', :'ga', 'WOS2024XMAS')) = 'This code was already shared here|23505', 'other capitals are the same code (compared as lower(code)): refused');
select t.ok(t.err(format('select t.gs(%L, %L)', :'ga', 'wos2024xmas')) = 'This code was already shared here|23505', '(all small letters too)');
select t.gs(:'ga', 'ABCD1234') as gmc1 \gset
select t.ok(t.err(format('select t.gs(%L, %L)', :'ga', 'abcd1234')) = 'This code was already shared here|23505', 'ABCD1234, then abcd1234: refused');
select t.ok(t.err(format('select t.gs(%L, %L)', :'gpl', 'abcd1234')) = 'no error', '(in another group it is fine)');
reset role;
select t.ok((select g.code = 'ABCD1234' and m.body = '🎁 ABCD1234' from public.gift_codes g join public.messages m on m.id = g.message_id where m.id = :gmc1),
            'the stored code keeps its capitals exactly as typed');
select t.ok((select count(*) = 1 from public.gift_codes where conversation_id = :'ga' and lower(code) = 'abcd1234'), '(and the refused one was not stored)');
select t.ok((select code = 'abcd1234' from public.gift_codes where conversation_id = :'gpl' and lower(code) = 'abcd1234'), '(the other group''s keeps its small letters)');
-- "ended" does not free a code (only deleting its message does: see below)
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select public.mark_gift_code(t.gid(t.gs(:'ga', 'EndFree1')), 'ended');
select t.ok(t.err(format('select t.gs(%L, %L)', :'ga', 'ENDFREE1')) = 'This code was already shared here|23505', 'a code marked ended still blocks the same code for 14 days');
reset role;
update public.gift_codes set posted_at = now() - interval '14 days 1 minute' where id = :g1;
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select t.ok(t.err(format('select t.gs(%L, %L)', :'ga', 'WoS2024xMas')) = 'no error', 'after 14 days it can be shared again');
select t.ok(t.err(format('select t.gs(%L, %L)', :'ga', 'WoS2024xMas')) = 'This code was already shared here|23505', '(and then not again for 14 days)');
reset role;
update public.gift_codes set posted_at = now() where id = :g1;

-- limits: 10 codes a day per person ------------------------------------------------------------------------
delete from public.action_log where action = 'gift';
select set_config('request.jwt.claim.sub', :'gfm2', false);
set role authenticated;
select t.ok((select bool_and(t.err(format('select t.gs(%L, %L)', :'ga', 'LIMIT0' || lpad(i::text, 2, '0'))) = 'no error') from generate_series(1, 9) i), 'nine codes');
select t.ok(t.err(format('select t.gs(%L, %L)', :'ga', 'LIMIT001')) = 'This code was already shared here|23505', 'a refused one …');
select t.ok(t.err(format('select t.gs(%L, %L)', :'ga', 'LIMIT010')) = 'no error', '… does not count: the 10th');
select t.ok(t.err(format('select t.gs(%L, %L)', :'ga', 'LIMIT011')) = 'Up to 10 gift codes a day — try again tomorrow|54000', 'an 11th in a day is refused');
select t.ok(t.err(format('select t.gs(%L, %L)', :'ga', 'LIMIT005')) = 'This code was already shared here|23505', '(the other checks still come first)');
reset role;
select t.ok((select count(*) = 10 from public.action_log where action = 'gift' and user_id = :'gfm2'::uuid), 'exactly the ten shared ones were counted');
delete from public.gift_codes where code like 'LIMIT0%';

-- marking: my own state, no signal ----------------------------------------------------------------------------
delete from public.action_log where action = 'gift_mark';
select seq as gs0 from public.messages where id = :gm1 \gset
select seq as gcs0, coalesce(msg_seq, 0) as gms0 from public.chat_signals where conversation_id = :'ga' \gset
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select t.ok(t.err(format('select public.mark_gift_code(%s, ''got'')', :g1)) = 'no error', 'a member marks the code Redeemed');
select t.ok((select got = 1 and mine = 'got' and mine_reason is null and failed_expired + failed_not_found + failed_limit + failed_other + failed_had_it = 0
                    and failed_since_got = 0 and not ended and not can_end and code = 'WoS2024xMas' and note is null and seq = :gs0
             from public.gift_code_status(array[:g1]::bigint[])), 'the numbers: worked for 1, mine is Redeemed; a member may not end it');
select public.mark_gift_code(:g1, 'failed', 'expired');
select t.ok((select got = 0 and failed_expired = 1 and mine = 'failed' and mine_reason = 'expired' from public.gift_code_status(array[:g1]::bigint[])),
            'changed to Didn''t work · Expired');
select public.mark_gift_code(:g1, 'failed', 'not_found');
select t.ok((select failed_expired = 0 and failed_not_found = 1 and mine_reason = 'not_found' from public.gift_code_status(array[:g1]::bigint[])), 'another reason');
select public.mark_gift_code(:g1, 'failed', 'limit');
select t.ok((select failed_not_found = 0 and failed_limit = 1 and mine_reason = 'limit' from public.gift_code_status(array[:g1]::bigint[])), 'Limit reached');
select public.mark_gift_code(:g1, 'failed');
select t.ok((select failed_limit = 0 and failed_other = 1 and mine = 'failed' and mine_reason is null from public.gift_code_status(array[:g1]::bigint[])), 'Didn''t work with no reason');
select public.mark_gift_code(:g1, 'failed', 'had_it');
select t.ok((select failed_other = 0 and failed_had_it = 1 and failed_since_got = 0 and mine_reason = 'had_it' from public.gift_code_status(array[:g1]::bigint[])),
            'Already had it: counted apart, never as the code failing');
select public.mark_gift_code(:g1, 'hidden');
select t.ok((select mine = 'hidden' and failed_had_it = 0 and got = 0 from public.gift_code_status(array[:g1]::bigint[])), 'hidden');
select public.mark_gift_code(:g1, 'none');
select t.ok((select mine is null and mine_reason is null from public.gift_code_status(array[:g1]::bigint[])), '"none" takes my mark back (Not done yet)');
reset role;
select t.ok((select count(*) = 0 from public.gift_marks where code_id = :g1 and user_id = :'gfm'::uuid), '(the row is gone)');
select t.ok((select seq = :gs0 from public.messages where id = :gm1), 'no tap renumbered the message: no live signal');
select t.ok((select seq = :gcs0 and coalesce(msg_seq, 0) = :gms0 from public.chat_signals where conversation_id = :'ga'), 'and the chat''s signal did not move');
select count(*) as gal1 from public.action_log where action = 'gift_mark' and user_id = :'gfm'::uuid \gset
select t.ok(:gal1 = 8, 'each of the eight changes counted once');
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select public.mark_gift_code(:g1, 'none');
select public.mark_gift_code(:g1, 'got');
select public.mark_gift_code(:g1, 'got');
reset role;
select t.ok((select count(*) = :gal1 + 1 from public.action_log where action = 'gift_mark' and user_id = :'gfm'::uuid),
            'an unchanged mark (and "none" with nothing marked) costs nothing');
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select t.ok(t.err(format('select public.mark_gift_code(%s, %L)', :g1, s)) = 'Pick what happened with the code|22023', 'a status refused: ' || coalesce(s, 'null'))
  from unnest(array['nope', 'GOT', '', null]) s;
select t.ok(t.err(format('select public.mark_gift_code(%s, %L, %L)', :g1, s, 'expired')) = 'A reason only goes with “Didn''t work”|22023', 'no reason with ' || s)
  from unnest(array['got', 'hidden', 'none', 'ended']) s;
select t.ok(t.err(format('select public.mark_gift_code(%s, ''failed'', %L)', :g1, r)) = 'Pick one of the reasons|22023', 'a reason refused: ' || r)
  from unnest(array['nope', 'Expired', '']) r;
select t.ok(t.err('select public.mark_gift_code(999999999, ''got'')') = 'That gift code is gone|22023', 'a code that does not exist');
reset role;
select set_config('request.jwt.claim.sub', :'gfx', false);
set role authenticated;
select t.ok(t.err(format('select public.mark_gift_code(%s, ''got'')', :g1)) = 'That gift code is gone|22023', 'an outsider cannot mark it');
select t.ok(t.err(format('select public.mark_gift_code(%s, ''ended'')', :g1)) = 'That gift code is gone|22023', 'or end it');
select t.ok(t.err(format('select public.mark_gift_code(%s, ''got'')', :g1)) = t.err('select public.mark_gift_code(999999999, ''got'')')
            and t.err(format('select public.mark_gift_code(%s, ''hidden'')', :g1)) = t.err('select public.mark_gift_code(999999999, ''hidden'')'),
            'another group''s code and a code that does not exist get the very same words and code: no telling which ids exist');
reset role;
-- the code is deleted between mark_gift_code's read and its insert (its message deleted at that moment):
-- the friendly words, not a raw foreign-key error
select set_config('request.jwt.claim.sub', :'gf4', false);
set role authenticated;
select t.gid(t.gs(:'ga', 'RACE0001')) as grc \gset
reset role;
create function t.gift_vanish() returns trigger language plpgsql as $$
begin
  delete from public.gift_codes g where g.id = new.code_id;
  return new;
end $$;
create trigger t_gift_vanish before insert on public.gift_marks for each row execute function t.gift_vanish();
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select t.ok(t.err(format('select public.mark_gift_code(%s, ''got'')', :grc)) = 'That gift code is gone|22023',
            'a code deleted between the read and the insert: "That gift code is gone", not a raw foreign-key error');
reset role;
drop trigger t_gift_vanish on public.gift_marks;
drop function t.gift_vanish();
select t.ok(exists (select 1 from public.gift_codes where id = :grc) and not exists (select 1 from public.gift_marks where code_id = :grc),
            '(the refused tap changed nothing)');
-- 120 taps an hour
insert into public.action_log (user_id, action) select :'gfm2', 'gift_mark' from generate_series(1, 120);
select set_config('request.jwt.claim.sub', :'gfm2', false);
set role authenticated;
select t.ok(t.err(format('select public.mark_gift_code(%s, ''got'')', :g1)) = 'Up to 120 taps on gift codes an hour — try again later|54000', 'the 121st tap in an hour is refused');
select t.ok(t.err(format('select public.mark_gift_code(%s, ''none'')', :g1)) = 'no error', '(taking back a mark I never made is no tap)');
reset role;
delete from public.action_log where action = 'gift_mark';

-- "ended": the poster, R5/R4 in an alliance, the owner/leaders in an ordinary group ------------------------------
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select t.gs(:'ga', 'ENDA0001') as gme1 \gset
select t.gid(:gme1) as ge1 \gset
select t.gs(:'ga', 'ENDA0002') as gme2 \gset
select t.gid(:gme2) as ge2 \gset
select t.gs(:'gpl', 'ENDP0001') as gme3 \gset
select t.gid(:gme3) as ge3 \gset
reset role;
select set_config('request.jwt.claim.sub', :'gf5', false);
set role authenticated;
select t.gs(:'gpl', 'ENDP0002') as gme4 \gset
select t.gid(:gme4) as ge4 \gset
reset role;
select set_config('request.jwt.claim.sub', :'gfm2', false);
set role authenticated;
select t.ok(t.err(format('select public.mark_gift_code(%s, ''ended'')', :ge1)) = 'Only the poster or R5/R4 can mark a code as ended|42501', 'another member of an alliance: R5/R4 wording');
select t.ok((select not can_end from public.gift_code_status(array[:ge1]::bigint[])), '(and the card says so: can_end is false)');
reset role;
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select t.ok(t.err(format('select public.mark_gift_code(%s, ''ended'')', :ge4)) = 'Only the poster, the owner or leaders can mark a code as ended|42501', 'a member of an ordinary group: owner/leaders wording');
select t.ok((select array_agg(can_end order by code_id) = '{t,t,t,f}' from public.gift_code_status(array[:ge1, :ge2, :ge3, :ge4]::bigint[])),
            'the poster may end their own codes (in both kinds of group), not someone else''s');
reset role;
select seq as ges0 from public.messages where id = :gme1 \gset
select coalesce(msg_seq, 0) as gems0 from public.chat_signals where conversation_id = :'ga' \gset
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select t.ok(t.err(format('select public.mark_gift_code(%s, ''ended'')', :ge1)) = 'no error', 'the poster (a member) ends their own code');
reset role;
select t.ok((select ended_at is not null from public.gift_codes where id = :ge1), 'it is ended');
select t.ok((select seq > :ges0 from public.messages where id = :gme1), 'and its message is renumbered (every phone re-reads that card) …');
select t.ok((select coalesce(msg_seq, 0) = :gems0 from public.chat_signals where conversation_id = :'ga'), '… without touching the chats list (msg_seq stays)');
select seq as ges1 from public.messages where id = :gme1 \gset
select set_config('request.jwt.claim.sub', :'gf5', false);
set role authenticated;
select t.ok(t.err(format('select public.mark_gift_code(%s, ''ended'')', :ge1)) = 'no error', 'ending it again is fine …');
select t.ok((select ended and can_end from public.gift_code_status(array[:ge1]::bigint[])), '(the R5 sees it ended, and may end codes)');
reset role;
select t.ok((select seq = :ges1 from public.messages where id = :gme1), '… and renumbers nothing: once only');
select set_config('request.jwt.claim.sub', :'gf4', false);
set role authenticated;
select t.ok(t.err(format('select public.mark_gift_code(%s, ''ended'')', :ge2)) = 'no error', 'an R4 ends a member''s code');
select t.ok(t.err(format('select public.mark_gift_code(%s, ''ended'')', :ge4)) = 'no error', 'a leader of an ordinary group ends the owner''s code');
reset role;
select set_config('request.jwt.claim.sub', :'gf5', false);
set role authenticated;
select t.ok(t.err(format('select public.mark_gift_code(%s, ''ended'')', :ge3)) = 'no error', 'the owner of an ordinary group ends a member''s code');
select t.ok((select bool_and(ended) from public.gift_code_status(array[:ge1, :ge2, :ge3, :ge4]::bigint[])), 'all four ended');
select t.ok(t.err(format('select public.mark_gift_code(%s, ''got'')', :ge2)) = 'no error', 'people can still mark an ended code (it may have worked for them)');
reset role;
-- ended by its end date: the code still works on its last UTC day
update public.gift_codes set ends_on = :'gtoday'::date where id = :g1;
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select t.ok((select not ended and ends_on = :'gtoday'::date from public.gift_code_status(array[:g1]::bigint[])), 'an end date of today (UTC): not ended yet');
reset role;
update public.gift_codes set ends_on = :'gtoday'::date - 1 where id = :g1;
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select t.ok((select ended from public.gift_code_status(array[:g1]::bigint[])), 'an end date that has passed: ended (worked out from the date)');
reset role;
update public.gift_codes set ends_on = null where id = :g1;

-- the advice numbers: failures after the last "Redeemed" ---------------------------------------------------------
select set_config('request.jwt.claim.sub', :'gf5', false);
set role authenticated;
select t.gs(:'ga', 'ADVICE01') as gma \gset
select t.gid(:gma) as ga1 \gset
reset role;
insert into public.gift_marks (code_id, user_id, status, reason, marked_at) values
  (:ga1, :'gf4', 'failed', 'not_found', now() - interval '50 minutes'),
  (:ga1, :'gfm', 'failed', 'expired', now() - interval '40 minutes'),
  (:ga1, :'gfm2', 'failed', 'had_it', now() - interval '30 minutes'),
  (:ga1, :'gfb', 'failed', null, now() - interval '20 minutes');
select set_config('request.jwt.claim.sub', :'gf5', false);
set role authenticated;
select t.ok((select got = 0 and failed_since_got = 3 and failed_not_found = 1 and failed_expired = 1 and failed_had_it = 1 and failed_other = 1
             from public.gift_code_status(array[:ga1]::bigint[])), 'three failures and nobody redeemed it ("Already had it" is no failure)');
select public.mark_gift_code(:ga1, 'got');
select t.ok((select got = 1 and failed_since_got = 0 from public.gift_code_status(array[:ga1]::bigint[])), 'someone redeemed it after them: no failures since');
reset role;
update public.gift_marks set marked_at = now() + interval '1 minute' where code_id = :ga1 and user_id = :'gfb';
select set_config('request.jwt.claim.sub', :'gf5', false);
set role authenticated;
select t.ok((select failed_since_got = 1 from public.gift_code_status(array[:ga1]::bigint[])), 'a failure after that counts again');
reset role;

-- reading: members only, up to 100, duplicates ignored ----------------------------------------------------
select set_config('request.jwt.claim.sub', :'gf4', false);
set role authenticated;
select t.gs(:'gpl', 'OTHER001') as gmo \gset
select t.gid(:gmo) as go1 \gset
reset role;
select set_config('request.jwt.claim.sub', :'gfm2', false);
set role authenticated;
select t.ok((select array_agg(code_id order by code_id) = array[:g1, :ga1]::bigint[] from public.gift_code_status(array[:go1, :g1, :ga1, :g1, null, 999999999]::bigint[])),
            'only codes of my groups come back, once each (another group''s, a missing one and nulls are left out)');
select t.ok((select count(*) = 0 from public.gift_code_status(null)) and (select count(*) = 0 from public.gift_code_status('{}')), 'nothing asked, nothing back');
select t.ok(t.err('select * from public.gift_code_status((select array_agg(i) from generate_series(1, 101) i)::bigint[])') = 'Up to 100 codes at a time|22023', '101 codes at a time are refused');
select t.ok(t.err(format('select * from public.gift_code_status(array_fill(%s::bigint, array[201]))', :g1)) = 'Up to 100 codes at a time|22023',
            'over 200 ids in all are refused before de-duplicating (201 copies of one code)');
select t.ok(t.err('select * from public.gift_code_status(array_fill(1::bigint, array[2000000]))') = 'Up to 100 codes at a time|22023',
            '(two million copies: refused at once, not de-duplicated first)');
select t.ok(t.err(format('select * from public.gift_code_status(array[[%s, %s]]::bigint[])', :g1, :ga1)) = 'Up to 100 codes at a time|22023',
            'a nested array is refused');
select t.ok((select count(*) = 1 from public.gift_code_status(array_fill(:g1::bigint, array[200]))), '(200 copies of one code are fine: it comes back once)');
select t.ok(t.err('select * from public.gift_code_status((select array_agg(i) from generate_series(1, 100) i)::bigint[] || (select array_agg(i) from generate_series(1, 100) i)::bigint[])') = 'no error',
            '100 (each twice) are fine');
reset role;
select set_config('request.jwt.claim.sub', :'gfx', false);
set role authenticated;
select t.ok((select count(*) = 0 from public.gift_code_status(array[:g1, :ga1, :go1]::bigint[])), 'an outsider gets nothing back');
reset role;
select set_config('request.jwt.claim.sub', :'gfw', false);
set role authenticated;
select t.ok(t.err(format('select * from public.gift_code_status(array[%s]::bigint[])', :g1)) like 'Waiting for an R5/R4%', 'a waiting account is refused');
select t.ok(t.err('select * from public.my_gift_codes()') like 'Waiting for an R5/R4%', '(the list too)');
reset role;
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select t.ok((select seq = (select m.seq from public.messages m where m.id = :gm1) from public.gift_code_status(array[:g1]::bigint[])), 'seq is the message''s change number');
reset role;

-- gift_pending: the ☰ count ------------------------------------------------------------------------------------
-- (a fresh alliance: Gus shares; Lee joins later; codes before Lee joined never count for Lee)
select set_config('request.jwt.claim.sub', :'gf5', false);
set role authenticated;
select public.create_group('Gift count', array[:'gfm'::uuid, :'gfm2'::uuid]) as gc \gset
select t.gs(:'gc', 'BEFORE01') as gcb \gset
reset role;
update public.conversations set is_alliance = true, alliance_tag = 'CNT' where id = :'gc';
update public.gift_codes set posted_at = now() - interval '1 hour' where message_id = :gcb;
insert into public.conversation_members (conversation_id, user_id, joined_at) values (:'gc', :'gfl', now() - interval '30 minutes');
select set_config('request.jwt.claim.sub', :'gfl', false);
set role authenticated;
select t.ok(t.gp(:'gc') = 0, 'a code shared before I joined does not count');
reset role;
select set_config('request.jwt.claim.sub', :'gf5', false);
set role authenticated;
select t.gs(:'gc', 'COUNT001') as gc1 \gset
select t.gs(:'gc', 'COUNT002') as gc2 \gset
select t.gs(:'gc', 'COUNT003', null, 'Old one') as gc3 \gset
select t.gs(:'gc', 'COUNT004') as gc4 \gset
select t.gs(:'gc', 'COUNT005', :'gtoday') as gc5 \gset
reset role;
select set_config('request.jwt.claim.sub', :'gfl', false);
set role authenticated;
select t.ok(t.gp(:'gc') = 5, 'five codes shared since I joined');
reset role;
select set_config('request.jwt.claim.sub', :'gf5', false);
set role authenticated;
select t.ok(t.gp(:'gc') = 0, 'the codes I shared myself never wait for me');
select t.ok((select count(*) = 6 and bool_and(not pending) from public.my_gift_codes() where conversation_id = :'gc'::uuid),
            '(and are not "to redeem" in my list either)');
reset role;
update public.gift_codes set posted_at = now() - interval '14 days 1 minute' where message_id = :gc3;
update public.gift_codes set ended_at = now() where message_id = :gc4;
update public.gift_codes set ends_on = :'gtoday'::date - 1 where message_id = :gc5;
select set_config('request.jwt.claim.sub', :'gfl', false);
set role authenticated;
select t.ok(t.gp(:'gc') = 2, 'not one over 14 days old, one marked ended, or one past its end date');
select public.mark_gift_code(t.gid(:gc1), 'got');
select t.ok(t.gp(:'gc') = 1, 'Redeemed takes it off');
select public.mark_gift_code(t.gid(:gc2), 'failed', 'expired');
select t.ok(t.gp(:'gc') = 0, 'so does Didn''t work');
select public.mark_gift_code(t.gid(:gc2), 'hidden');
select t.ok(t.gp(:'gc') = 0, 'and hidden');
select public.mark_gift_code(t.gid(:gc2), 'none');
select t.ok(t.gp(:'gc') = 1, '"none" puts it back');
reset role;
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select t.ok(t.gp(:'gc') = 2, 'someone else''s marks do not change my count');
select t.ok(t.gp(:'gdm') = 0, 'a one-to-one chat counts nothing');
reset role;
-- capped at 9
delete from public.action_log where action = 'gift';
select set_config('request.jwt.claim.sub', :'gfm2', false);
set role authenticated;
select t.gs(:'gc', 'MANY' || lpad(i::text, 4, '0')) from generate_series(1, 10) i;
select t.ok(t.gp(:'gc') = 2, '(my own ten codes do not count for me: only Gus''s two)');
reset role;
select set_config('request.jwt.claim.sub', :'gfl', false);
set role authenticated;
select t.ok(t.gp(:'gc') = 9, 'eleven waiting: the count stops at 9 (the app shows "9+")');
reset role;
-- not from someone I blocked
select set_config('request.jwt.claim.sub', :'gfl', false);
set role authenticated;
select public.block_user(:'gfm2');
select t.ok(t.gp(:'gc') = 1, 'codes from someone I blocked do not count');
select t.ok((select count(*) = 0 from public.my_gift_codes() where code like 'MANY%'), 'and are not in my list');
select public.unblock_user(:'gfm2');
select t.ok(t.gp(:'gc') = 9, '(unblocked: back)');
reset role;

-- my_gift_codes: the ☰ sheet ---------------------------------------------------------------------------------
select set_config('request.jwt.claim.sub', :'gfl', false);
set role authenticated;
-- (the order the function returns, taken with ordinality: a bare array_agg beside an ordered one may be
-- fed rows already sorted for the other)
select t.ok((select array_agg(f.code order by f.ordinality) = array_agg(f.code order by not f.pending, f.posted_at desc, f.code_id desc)
               from public.my_gift_codes() with ordinality f),
            'codes still to redeem first, then newest first');
select t.ok((select array_agg(f.code order by f.ordinality) <> array_agg(f.code order by f.posted_at desc, f.code_id desc)
               from public.my_gift_codes() with ordinality f),
            '(which is not simply newest first here: COUNT002 is older than COUNT004/005 and comes before them)');
select t.ok((select count(*) = 15 from public.my_gift_codes()), 'the codes of the last 14 days in my group: BEFORE01, COUNT001/002/004/005 and ten more (not the old one)');
select t.ok((select bool_and(group_name = 'Gift count' and is_alliance and alliance_tag = 'CNT' and conversation_id = :'gc'::uuid) from public.my_gift_codes()), 'each with its group');
select t.ok((select string_agg(code || ':' || pending::text || ':' || coalesce(mine, '-') || ':' || ended::text, ',' order by code) from public.my_gift_codes() where code not like 'MANY%')
              = 'BEFORE01:false:-:false,COUNT001:false:got:false,COUNT002:true:-:false,COUNT004:false:-:true,COUNT005:false:-:true',
            'pending is the menu''s rule: after I joined, not ended, not marked by me');
select t.ok((select count(*) filter (where pending) = 11 from public.my_gift_codes()), '(eleven pending; the menu shows 9)');
select t.ok((select posted_by_name = 'Gus' and message_id = :gc1 and note is null and not can_end from public.my_gift_codes() where code = 'COUNT001'),
            'who shared it, its message, and whether I may end it');
reset role;
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select t.ok((select count(distinct conversation_id) = 3 from public.my_gift_codes()), 'a member of three groups sees the codes of all three');
select t.ok((select posted_by_name = 'g_mem2' from public.my_gift_codes() where code = 'MANY0001'), 'no display name: the sign-in name');
reset role;
-- at most 100 — and the codes still to redeem are never the ones cut off (a hundred newer codes of my
-- own, which never wait for me, come after them)
insert into public.gift_codes (conversation_id, code, posted_by, posted_at)
select :'gc', 'BULK' || lpad(i::text, 4, '0'), :'gfl', now() from generate_series(1, 100) i;
select set_config('request.jwt.claim.sub', :'gfl', false);
set role authenticated;
select t.ok((select count(*) = 100 from public.my_gift_codes()), 'at most 100 codes');
select t.ok((select count(*) filter (where pending) = 11 from public.my_gift_codes()), 'all eleven codes still to redeem are in the hundred');
select t.ok((select array_agg(f.pending order by f.ordinality) = array_fill(true, array[11]) || array_fill(false, array[89])
               from public.my_gift_codes() with ordinality f), '… first, then the newest of the rest');
reset role;
delete from public.gift_codes where code like 'BULK%';

-- leaving, removal and bans drop that person's marks --------------------------------------------------------------
select set_config('request.jwt.claim.sub', :'gfb', false);
set role authenticated;
select public.mark_gift_code(:g1, 'got');
select t.gs(:'ga', 'BANNED01');
reset role;
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select public.mark_gift_code(:go1, 'failed', 'limit');
select public.mark_gift_code(:g1, 'got');
reset role;
select set_config('request.jwt.claim.sub', :'gfm2', false);
set role authenticated;
select public.mark_gift_code(:g1, 'hidden');
reset role;
select t.ok((select count(*) = 3 from public.gift_marks where code_id = :g1), 'three people marked the alliance''s code');
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select public.leave_conversation(:'ga');
select t.ok(t.err(format('select public.mark_gift_code(%s, ''got'')', :g1)) = 'That gift code is gone|22023', 'someone who left cannot mark it (to them it is gone)');
select t.ok((select count(*) = 0 from public.gift_code_status(array[:g1]::bigint[])), 'or read it');
reset role;
select t.ok(not exists (select 1 from public.gift_marks k join public.gift_codes g on g.id = k.code_id where g.conversation_id = :'ga' and k.user_id = :'gfm'::uuid),
            'leaving drops my marks on that group''s codes');
select t.ok(exists (select 1 from public.gift_marks where code_id = :go1 and user_id = :'gfm'::uuid), 'but not my marks in my other groups');
select set_config('request.jwt.claim.sub', :'gf5', false);
set role authenticated;
select public.remove_group_member(:'ga', :'gfm2');
reset role;
select t.ok(not exists (select 1 from public.gift_marks k join public.gift_codes g on g.id = k.code_id where g.conversation_id = :'ga' and k.user_id = :'gfm2'::uuid),
            'being removed drops them too');
set role supabase_auth_admin;
delete from auth.users where id = :'gfb';
reset role;
select t.ok(not exists (select 1 from public.gift_marks where user_id = :'gfb'::uuid), 'a removed account (a ban) loses its marks');
select t.ok((select posted_by is null and message_id is not null from public.gift_codes where code = 'BANNED01'), '(a code they shared stays, without its poster)');
select t.ok(exists (select 1 from public.gift_codes where id = :g1), '(and the codes they marked stay)');
select t.ok((select count(*) = 1 from pg_trigger where tgrelid = 'public.conversation_members'::regclass and tgname = 'chat_gift_member_removed'),
            'it is a trigger of its own on conversation_members …');
select t.ok(position('gift' in pg_get_functiondef('public.chat_after_member_removed()'::regprocedure)) = 0,
            '… so chat_after_member_removed was not made again by the gift step');

-- deleting the message deletes the code --------------------------------------------------------------------------
select set_config('request.jwt.claim.sub', :'gf4', false);
set role authenticated;
select t.gs(:'gpl', 'GONE0001') as gmd1 \gset
select t.gid(:gmd1) as gd1 \gset
reset role;
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select public.mark_gift_code(:gd1, 'got');
select t.gs(:'gpl', 'GONE0002') as gmd2 \gset
select t.gid(:gmd2) as gd2 \gset
select t.gs(:'gpl', 'GONE0003') as gmd3 \gset
select t.gid(:gmd3) as gd3 \gset
reset role;
select set_config('request.jwt.claim.sub', :'gf4', false);
set role authenticated;
select public.delete_message(:gmd1);
select t.ok((select deleted_at is not null and body is null and card_kind is null and card_id is null from public.get_messages(:'gpl') where id = :gmd1),
            'a deleted code message carries no card');
reset role;
select t.ok(not exists (select 1 from public.gift_codes where id = :gd1) and not exists (select 1 from public.gift_marks where code_id = :gd1),
            'and its code and marks are gone');
select set_config('request.jwt.claim.sub', :'gfm', false);
set role authenticated;
select t.ok((select count(*) = 0 from public.gift_code_status(array[:gd1]::bigint[])), 'reading it gets nothing back');
select t.ok(t.err(format('select public.mark_gift_code(%s, ''got'')', :gd1)) = 'That gift code is gone|22023', 'marking it says so');
reset role;
select set_config('request.jwt.claim.sub', :'gf4', false);
set role authenticated;
select t.ok(t.err(format('select t.gs(%L, %L)', :'gpl', 'GONE0001')) = 'no error', 'once deleted, the code can be shared again');
select public.delete_message(:gmd2);                 -- a leader deletes a member's code
reset role;
select t.ok(not exists (select 1 from public.gift_codes where id = :gd2), 'a leader''s delete takes the code too');
select p.id as gadm from public.profiles p where p.is_admin order by p.created_at limit 1 \gset
select set_config('request.jwt.claim.sub', :'gadm', false);
set role authenticated;
select public.admin_delete_message(:gmd3);
reset role;
select t.ok(not exists (select 1 from public.gift_codes where id = :gd3), 'and an admin''s');
select set_config('request.jwt.claim.sub', :'gf4', false);
set role authenticated;
select public.send_message(:'gpl', 'just words') as gmw \gset
select public.delete_message(:gmw);
reset role;
select t.ok((select count(*) = 1 from public.gift_codes where code = 'OTHER001'), 'deleting another message touches no code');
select t.ok(position('gift' in pg_get_functiondef('public.chat_soft_delete(bigint)'::regprocedure)) = 0,
            'chat_soft_delete was not made again by the gift step (a trigger of its own does it)');

-- the daily clean-up: codes older than 60 days ----------------------------------------------------------------
select set_config('request.jwt.claim.sub', :'gf5', false);
set role authenticated;
select t.gs(:'ga', 'PRUNE001') as gpr1 \gset
select t.gs(:'ga', 'PRUNE002') as gpr2 \gset
select public.mark_gift_code(t.gid(:gpr1), 'got');
reset role;
update public.gift_codes set posted_at = now() - interval '60 days 1 minute' where message_id = :gpr1;
update public.gift_codes set posted_at = now() - interval '59 days' where message_id = :gpr2;
set role service_role;
select public.push_prune();
reset role;
select t.ok(not exists (select 1 from public.gift_codes where message_id = :gpr1) and not exists (select 1 from public.gift_marks where code_id = t.gid(:gpr1)),
            'push_prune deletes codes older than 60 days, with their marks');
select t.ok(exists (select 1 from public.gift_codes where message_id = :gpr2), 'and keeps younger ones');
select t.ok((select card_kind = 'gift' and body = '🎁 PRUNE001' from public.messages where id = :gpr1), '(the message stays: older apps and this one show its text)');

-- structure and privileges ------------------------------------------------------------------------------------------
select t.ok(has_function_privilege('authenticated', f, 'execute') and not has_function_privilege('anon', f, 'execute'), 'members, not visitors, can call ' || f)
  from unnest(array['public.share_gift_code(uuid,text,date,text)', 'public.mark_gift_code(bigint,text,text)',
                    'public.gift_code_status(bigint[])', 'public.my_gift_codes()', 'public.my_conversations()']) f;
select t.ok(not has_function_privilege('authenticated', f, 'execute') and not has_function_privilege('anon', f, 'execute')
            and not has_function_privilege('public', f, 'execute'), 'members and visitors cannot call ' || f)
  from unnest(array['public.chat_gift_ended(timestamptz,date)', 'public.chat_gift_rows(uuid,bigint[])', 'public.chat_gift_message_gone()',
                    'public.chat_gift_member_removed()', 'public.push_prune()']) f;
select t.ok(has_function_privilege('service_role', 'public.push_prune()', 'execute'), 'the server key can still call push_prune');
select t.ok(coalesce(array_to_string(proconfig, ',') like '%search_path=""%', false), 'an empty search_path is pinned on ' || proname)
  from pg_proc where pronamespace = 'public'::regnamespace
   and proname in ('share_gift_code', 'mark_gift_code', 'gift_code_status', 'my_gift_codes', 'my_conversations', 'chat_gift_ended',
                   'chat_gift_rows', 'chat_gift_message_gone', 'chat_gift_member_removed', 'push_prune');
select t.ok(prosecdef, 'security definer: ' || proname)
  from pg_proc where pronamespace = 'public'::regnamespace
   and proname in ('share_gift_code', 'mark_gift_code', 'gift_code_status', 'my_gift_codes', 'chat_gift_rows', 'chat_gift_message_gone',
                   'chat_gift_member_removed', 'push_prune');
select t.ok((select count(*) = 4 from pg_proc where pronamespace = 'public'::regnamespace
              and proname in ('share_gift_code', 'mark_gift_code', 'gift_code_status', 'my_gift_codes')), 'one of each new function (no stray overloads)');
select t.ok((select relrowsecurity from pg_class where oid = ('public.' || tb)::regclass), 'row level security is on for ' || tb)
  from unnest(array['gift_codes', 'gift_marks']) tb;
select t.ok(not has_table_privilege(r, 'public.' || tb, p), r || ' cannot ' || p || ' ' || tb)
  from unnest(array['gift_codes', 'gift_marks']) tb, unnest(array['anon', 'authenticated']) r, unnest(array['select', 'insert', 'update', 'delete']) p;
select t.ok(not has_sequence_privilege('authenticated', pg_get_serial_sequence('public.gift_codes', 'id'), 'usage'), 'nor use the gift-code id numbers');
select t.ok((select count(*) = 0 from pg_policy where polrelid in ('public.gift_codes'::regclass, 'public.gift_marks'::regclass)),
            'no row policies: everything goes through the functions');
select t.ok((select count(*) from pg_proc p where p.pronamespace = 'public'::regnamespace
              and has_function_privilege('authenticated', p.oid, 'execute')) = 79, 'members can call exactly 79 functions (78 + alliance_activity)');
select t.ok((select count(*) from pg_proc p where p.pronamespace = 'public'::regnamespace
              and has_function_privilege('anon', p.oid, 'execute')) = 1, 'visitors still only keep-alive');
select t.raises($$insert into public.gift_codes (conversation_id, code) select c.id, 'AB CD' from public.conversations c limit 1$$,
                'gift_codes_code_check', 'the table itself refuses a code off the pattern');
select t.raises($$insert into public.gift_codes (conversation_id, code, note) select c.id, 'ABCD', repeat('n', 141) from public.conversations c limit 1$$,
                'gift_codes_note_check', 'and a long note');
select t.raises(format('insert into public.gift_marks (code_id, user_id, status, reason) values (%s, %L, ''got'', ''expired'')', :ga1, :'gf4'),
                'gift_marks_reason_check', 'a reason only with failed');
select t.raises(format('insert into public.gift_marks (code_id, user_id, status) values (%s, %L, ''ended'')', :ga1, :'gf4'),
                'gift_marks_status_check', 'and only the three states');

-- Activity (Wave 4 step 6) ---------------------------------------------------------------------------
-- supabase/migrations/20261217000000_chat_activity.sql: activity_hours, mark_read's hour bit (its lock order
-- and its safety net), alliance_activity (28 complete UTC days, settled members only), the leave trigger,
-- push_prune's extra line, and the grants (79 / 1).
\echo '# wave 4, step 6: when members read the alliance chat'
\set ac5  '00000000-0000-4000-8000-0000000007a1'
\set ac4  '00000000-0000-4000-8000-0000000007a2'
\set acm  '00000000-0000-4000-8000-0000000007a3'
\set acx  '00000000-0000-4000-8000-0000000007a4'
\set acw  '00000000-0000-4000-8000-0000000007a5'
\set ac01 '00000000-0000-4000-8000-0000000007b1'
\set ac02 '00000000-0000-4000-8000-0000000007b2'
\set ac03 '00000000-0000-4000-8000-0000000007b3'
\set ac04 '00000000-0000-4000-8000-0000000007b4'
\set ac05 '00000000-0000-4000-8000-0000000007b5'
\set ac06 '00000000-0000-4000-8000-0000000007b6'
\set ac07 '00000000-0000-4000-8000-0000000007b7'
\set ac08 '00000000-0000-4000-8000-0000000007b8'
\set ac09 '00000000-0000-4000-8000-0000000007b9'
insert into public.invites (code) select 'ACTIV' || lpad(n::text, 3, '0') from generate_series(1, 14) n;
set role supabase_auth_admin;
select t.signup(:'ac5', 'a_owner', 'ACTIV001', 'Ava');
select t.signup(:'ac4', 'a_lead', 'ACTIV002', 'Lou');
select t.signup(:'acm', 'a_mem', 'ACTIV003', 'Max');
select t.signup(:'acx', 'a_out', 'ACTIV004', 'Oz');
select t.signup(:'acw', 'a_wait', 'ACTIV005', 'Wes');
select t.signup(u, 'a_m' || n, 'ACTIV' || lpad((n + 5)::text, 3, '0'))
  from unnest(array[:'ac01'::uuid, :'ac02'::uuid, :'ac03'::uuid, :'ac04'::uuid, :'ac05'::uuid, :'ac06'::uuid,
                    :'ac07'::uuid, :'ac08'::uuid, :'ac09'::uuid]) with ordinality x(u, n);
reset role;
insert into public.friendships (user_a, user_b, requested_by, status)
select least(:'ac5'::uuid, f), greatest(:'ac5'::uuid, f), :'ac5', 'accepted'
  from unnest(array[:'ac4'::uuid, :'acm'::uuid, :'ac01'::uuid, :'ac02'::uuid, :'ac03'::uuid, :'ac04'::uuid, :'ac05'::uuid,
                    :'ac06'::uuid, :'ac07'::uuid, :'ac08'::uuid, :'ac09'::uuid]) f;

-- helpers: the bit of a UTC hour; "what the chart says for this cell" from a saved answer; a weekday worked
-- out without extract() (13 Dec 2026 is a Sunday): 0 = Sunday … 6 = Saturday
create function t.dow(p_day date) returns int language sql immutable as $$
  select (((p_day - date '2026-12-13') % 7) + 7) % 7;
$$;
-- looks at the chart p_n times (each one a real call: the rate limit counts them)
create function t.looks(p_conv uuid, p_n int) returns void language plpgsql as $$
begin
  for i in 1 .. p_n loop
    perform count(*) from public.alliance_activity(p_conv);
  end loop;
end $$;
grant execute on function t.dow(date), t.looks(uuid, int) to authenticated;

select set_config('request.jwt.claim.sub', :'ac5', false);
set role authenticated;
-- the alliance: R5, an R4, a member and 9 more = 12 people
select public.create_group('Activity alliance', array[:'ac4'::uuid, :'acm'::uuid, :'ac01'::uuid, :'ac02'::uuid, :'ac03'::uuid,
                           :'ac04'::uuid, :'ac05'::uuid, :'ac06'::uuid, :'ac07'::uuid, :'ac08'::uuid, :'ac09'::uuid]) as aa \gset
select public.set_group_role(:'aa', :'ac4', 'leader');
-- a small alliance: 9 people
select public.create_group('Activity small', array[:'ac4'::uuid, :'acm'::uuid, :'ac01'::uuid, :'ac02'::uuid, :'ac03'::uuid,
                           :'ac04'::uuid, :'ac05'::uuid, :'ac06'::uuid]) as ab \gset
-- an ordinary group of 12
select public.create_group('Activity plain', array[:'ac4'::uuid, :'acm'::uuid, :'ac01'::uuid, :'ac02'::uuid, :'ac03'::uuid,
                           :'ac04'::uuid, :'ac05'::uuid, :'ac06'::uuid, :'ac07'::uuid, :'ac08'::uuid, :'ac09'::uuid]) as ap \gset
select public.start_dm(:'acm') as adm \gset
reset role;
update public.conversations set is_alliance = true, alliance_tag = 'ACT' where id = :'aa';
update public.conversations set is_alliance = true, alliance_tag = 'ACS' where id = :'ab';
update public.profiles set pending = true where id = :'acw';
-- everyone joined a month ago (only members in for at least a week count: the "settled" tests move single joins)
update public.conversation_members set joined_at = now() - interval '30 days' where conversation_id in (:'aa', :'ab', :'ap', :'adm');
select (now() at time zone 'UTC')::date as atoday \gset
-- the settled line: the start of the UTC day 7 days before today (members who joined by then count)
select ((now() at time zone 'UTC')::date - 7)::timestamp at time zone 'UTC' as asettled \gset

-- shapes ----------------------------------------------------------------------------------------------
select t.ok((select string_agg(attname || ' ' || format_type(atttypid, atttypmod), ', ' order by attnum) from pg_attribute
               where attrelid = 'public.activity_hours'::regclass and attnum > 0 and not attisdropped)
              = 'conversation_id uuid, user_id uuid, day date, mask integer',
            'activity_hours has the planned columns, in order');
select t.ok((select pg_get_constraintdef(oid) = 'PRIMARY KEY (conversation_id, user_id, day)' from pg_constraint
              where conrelid = 'public.activity_hours'::regclass and contype = 'p'),
            'one row per alliance, member and UTC day');
select t.ok((select count(*) = 2 from pg_constraint where conrelid = 'public.activity_hours'::regclass and contype = 'f'
               and pg_get_constraintdef(oid) like '%ON DELETE CASCADE%'),
            'its rows go with the group and with the account');
select t.ok((select count(*) = 2 from pg_indexes where schemaname = 'public' and indexname in ('activity_hours_day_idx', 'activity_hours_user_idx')),
            'the clean-up and account-delete indexes exist');
select t.raises(format('insert into public.activity_hours (conversation_id, user_id, day, mask) values (%L, %L, %L, %s)', :'aa', :'ac5', :'atoday', 1 << 24),
                'activity_hours_mask_check', 'the mask only has the 24 hour bits');
select t.ok(pg_get_function_result('public.alliance_activity(uuid)'::regprocedure)
              = 'TABLE(dow smallint, hour smallint, people integer, hidden boolean)',
            'alliance_activity: dow, hour, people, hidden');
select t.ok(pg_get_function_result('public.mark_read(uuid)'::regprocedure) = 'void'
            and pg_get_function_identity_arguments('public.mark_read(uuid)'::regprocedure) = 'p_conversation uuid',
            'mark_read keeps its signature and return type');

-- mark_read: this UTC hour's bit, written only when new ----------------------------------------------------
-- (each check runs in one transaction, so now() — and with it the hour — cannot move between the calls)
begin;
select set_config('request.jwt.claim.sub', :'acm', false);
set local role authenticated;
select public.mark_read(:'aa');
reset role;
select t.ok((select mask = 1 << extract(hour from now() at time zone 'UTC')::int and day = (now() at time zone 'UTC')::date
               from public.activity_hours where conversation_id = :'aa' and user_id = :'acm'),
            'opening an alliance chat of 12 sets the bit of this UTC hour, on this UTC day');
select t.ok((select last_read_at = now() from public.conversation_members where conversation_id = :'aa' and user_id = :'acm'),
            '… and still marks the chat read (its old work)');
select ctid as act_ctid, xmin as act_xmin from public.activity_hours where conversation_id = :'aa' and user_id = :'acm' \gset
select pg_stat_get_xact_tuples_inserted('public.activity_hours'::regclass) + pg_stat_get_xact_tuples_updated('public.activity_hours'::regclass)
       + pg_stat_get_xact_tuples_deleted('public.activity_hours'::regclass) as act_writes \gset
set local role authenticated;
select public.mark_read(:'aa');
select public.mark_read(:'aa');
reset role;
select t.ok((select ctid = :'act_ctid'::tid from public.activity_hours where conversation_id = :'aa' and user_id = :'acm'),
            'opening it again in the same hour writes nothing (the row was not rewritten) …');
select t.ok(pg_stat_get_xact_tuples_inserted('public.activity_hours'::regclass) + pg_stat_get_xact_tuples_updated('public.activity_hours'::regclass)
            + pg_stat_get_xact_tuples_deleted('public.activity_hours'::regclass) = :act_writes,
            '… not one insert or update');
commit;
select t.ok((select count(*) = 1 from public.activity_hours where conversation_id = :'aa' and user_id = :'acm'), 'still one row');

-- a new bit joins the day's earlier ones
begin;
insert into public.activity_hours (conversation_id, user_id, day, mask)
values (:'aa', :'ac4', (now() at time zone 'UTC')::date, 1 << ((extract(hour from now() at time zone 'UTC')::int + 5) % 24));
select set_config('request.jwt.claim.sub', :'ac4', false);
set local role authenticated;
select public.mark_read(:'aa');
reset role;
select t.ok((select mask = (1 << ((extract(hour from now() at time zone 'UTC')::int + 5) % 24)) | (1 << extract(hour from now() at time zone 'UTC')::int)
               from public.activity_hours where conversation_id = :'aa' and user_id = :'ac4' and day = (now() at time zone 'UTC')::date),
            'a new hour''s bit is added to the day''s earlier bits (mask | bit)');
commit;

-- the session's time zone changes nothing: day and hour are UTC (+14 and -11 between them are on another
-- calendar day than UTC at every hour, and always on another hour)
begin;
set local timezone = 'Pacific/Kiritimati';
select set_config('request.jwt.claim.sub', :'ac01', false);
set local role authenticated;
select public.mark_read(:'aa');
reset role;
select t.ok((select day = (now() at time zone 'UTC')::date and mask = 1 << extract(hour from now() at time zone 'UTC')::int
               from public.activity_hours where conversation_id = :'aa' and user_id = :'ac01'),
            'with the session at UTC+14 the bit and the day are still UTC''s');
commit;
begin;
set local timezone = 'Pacific/Pago_Pago';
select set_config('request.jwt.claim.sub', :'ac02', false);
set local role authenticated;
select public.mark_read(:'aa');
reset role;
select t.ok((select day = (now() at time zone 'UTC')::date and mask = 1 << extract(hour from now() at time zone 'UTC')::int
               from public.activity_hours where conversation_id = :'aa' and user_id = :'ac02'),
            'and at UTC-11 too');
commit;

-- only alliances of 10 or more
select set_config('request.jwt.claim.sub', :'acm', false);
set role authenticated;
select public.mark_read(:'ap');
select public.mark_read(:'ab');
select public.mark_read(:'adm');
reset role;
select t.ok(not exists (select 1 from public.activity_hours where conversation_id = :'ap'), 'an ordinary group of 12 keeps nothing …');
select t.ok(not exists (select 1 from public.activity_hours where conversation_id = :'ab'), '… nor an alliance of 9 …');
select t.ok(not exists (select 1 from public.activity_hours where conversation_id = :'adm'), '… nor a one-to-one chat');
select t.ok((select bool_and(last_read_at > now() - interval '1 minute') from public.conversation_members
              where user_id = :'acm' and conversation_id in (:'ap', :'ab', :'adm')),
            'all three are still marked read (the old behaviour)');
select set_config('request.jwt.claim.sub', :'ac5', false);
set role authenticated;
select public.add_group_members(:'ab', array[:'ac07'::uuid]);     -- the small alliance reaches 10 people …
reset role;
select set_config('request.jwt.claim.sub', :'acm', false);
set role authenticated;
select public.mark_read(:'ab');
reset role;
select t.ok(not exists (select 1 from public.activity_hours where conversation_id = :'ab'),
            '… but its 10th joined just now: 9 members who joined at least a week ago — nothing kept');
update public.conversation_members set joined_at = now() - interval '6 days' where conversation_id = :'ab' and user_id = :'ac07';
set role authenticated;
select public.mark_read(:'ab');
reset role;
select t.ok(not exists (select 1 from public.activity_hours where conversation_id = :'ab'),
            'the 10th joined 6 days ago: still nothing kept (the 10-member rule counts members in for a week)');
update public.conversation_members set joined_at = now() - interval '8 days' where conversation_id = :'ab' and user_id = :'ac07';
set role authenticated;
select public.mark_read(:'ab');
reset role;
select t.ok(exists (select 1 from public.activity_hours where conversation_id = :'ab' and user_id = :'acm'),
            'the 10th joined 8 days ago: at exactly 10 such members it counts');
select set_config('request.jwt.claim.sub', :'acx', false);
set role authenticated;
select t.ok(t.err(format('select public.mark_read(%L)', :'aa')) = 'no error', 'someone outside the alliance: no error (as before) …');
reset role;
select t.ok(not exists (select 1 from public.activity_hours where user_id = :'acx'), '… and nothing kept');
select set_config('request.jwt.claim.sub', :'acw', false);
set role authenticated;
select t.ok(t.err(format('select public.mark_read(%L)', :'aa')) like 'Waiting for an R5/R4%', 'a waiting account is refused as before');
reset role;

-- mark_read's lock order and its safety net. The old order (its member row, then the group's row through
-- activity_hours' foreign key) could deadlock with the functions that hold the group's row and then lock a
-- member row (joins, the heir rule when an owner is removed) and roll back the whole mark_read (40P01).
select t.ok((select position('for key share' in d) > 0
                    and position('for key share' in d) < position('update public.conversation_members' in d)
                    and position('activity_hours' in d) < position('update public.conversation_members' in d)
             from pg_get_functiondef('public.mark_read(uuid)'::regprocedure) d),
            'mark_read decides with plain reads and takes the group''s row (key share) BEFORE its member row');
-- opens that need no write take no lock at all: every hour of today and tomorrow already kept for acm, so
-- whatever the clock says now, its bit is set (a lock, even one given back, leaves its transaction in xmax)
insert into public.activity_hours as a (conversation_id, user_id, day, mask)
select :'aa', :'acm', (now() at time zone 'UTC')::date + d, 16777215 from generate_series(0, 1) d
on conflict (conversation_id, user_id, day) do update set mask = 16777215;
select xmax::text as acx0 from public.conversations where id = :'aa' \gset
select xmax::text as apx0 from public.conversations where id = :'ap' \gset
select set_config('request.jwt.claim.sub', :'acm', false);
set role authenticated;
select public.mark_read(:'aa');
select public.mark_read(:'ap');
reset role;
select set_config('request.jwt.claim.sub', :'acx', false);
set role authenticated;
select public.mark_read(:'aa');
reset role;
select t.ok((select xmax::text = :'acx0' from public.conversations where id = :'aa'),
            'an open whose hour is already kept takes no lock on the group''s row (nor does an outsider''s)');
select t.ok((select xmax::text = :'apx0' from public.conversations where id = :'ap'), '… and neither does opening an ordinary group');
select t.ok((select last_read_at > now() - interval '1 minute' from public.conversation_members where conversation_id = :'aa' and user_id = :'acm'),
            '(it still marks the chat read)');
delete from public.activity_hours where conversation_id = :'aa' and user_id = :'acm' and day > (now() at time zone 'UTC')::date;

-- the safety net: the activity write fails (a deadlock, a lock time-out, anything) — mark_read still
-- succeeds and marks the chat read; only the hour is not kept
create function t.act_fail() returns trigger language plpgsql as $$
begin
  raise exception 'the activity write failed (test)' using errcode = current_setting('act.fail');
end $$;
create trigger t_act_fail before insert on public.activity_hours for each row execute function t.act_fail();
delete from public.activity_hours where conversation_id = :'aa' and user_id = :'ac03';
update public.conversation_members set last_read_at = now() - interval '1 day' where conversation_id = :'aa' and user_id = :'ac03';
begin;
select set_config('request.jwt.claim.sub', :'ac03', true);
set local role authenticated;
select set_config('act.fail', '40P01', true);
select t.ok(t.err(format('select public.mark_read(%L)', :'aa')) = 'no error', 'the activity write deadlocks (40P01): mark_read still succeeds …');
select set_config('act.fail', '55P03', true);
select t.ok(t.err(format('select public.mark_read(%L)', :'aa')) = 'no error', '… it times out on a lock (55P03): still succeeds …');
select set_config('act.fail', 'P0001', true);
select t.ok(t.err(format('select public.mark_read(%L)', :'aa')) = 'no error', '… any other error: still succeeds …');
reset role;
select t.ok((select last_read_at = now() from public.conversation_members where conversation_id = :'aa' and user_id = :'ac03'),
            '… and the chat is marked read (the read position moved)');
select t.ok(not exists (select 1 from public.activity_hours where conversation_id = :'aa' and user_id = :'ac03'), '… only the hour was not kept');
commit;
drop trigger t_act_fail on public.activity_hours;
drop function t.act_fail();
select set_config('request.jwt.claim.sub', :'ac03', false);
set role authenticated;
select public.mark_read(:'aa');
reset role;
select t.ok(exists (select 1 from public.activity_hours where conversation_id = :'aa' and user_id = :'ac03'), '(the next open keeps it again)');

-- the order shown with a second connection (when the server has dblink): the group's row is held for an
-- update here, as a join or the heir rule holds it; the other connection opens the chat with its hour not yet
-- kept and waits for the group's row WITHOUT having locked its member row, so the holder can go on to member
-- rows. And when the group's row can not be had in time, the chat is still marked read.
select exists (select 1 from pg_available_extensions where name = 'dblink') as adbl \gset
\if :adbl
create schema t_dbl;
create extension dblink schema t_dbl;
create function t.dbl_open(p_name text, p_uid uuid) returns int language plpgsql as $$
declare v_pid int;
begin
  perform t_dbl.dblink_connect(p_name, format('dbname=%s port=%s host=%s user=%s', current_database(), current_setting('port'),
                                              split_part(current_setting('unix_socket_directories'), ',', 1), current_user));
  perform t_dbl.dblink_exec(p_name, format('set request.jwt.claim.sub = %L', p_uid));
  perform t_dbl.dblink_exec(p_name, 'set role authenticated');
  select x.pid into v_pid from t_dbl.dblink(p_name, 'select pg_backend_pid()') as x(pid int);
  return v_pid;
exception when others then
  raise notice 'no second connection: %', sqlerrm;
  return null;
end $$;
create function t.dbl_waits(p_pid int) returns boolean language plpgsql as $$
begin
  for i in 1..1000 loop
    if exists (select 1 from pg_locks where pid = p_pid and not granted) then return true; end if;
    perform pg_sleep(0.01);
  end loop;
  return false;
end $$;
select coalesce(t.dbl_open('ash', :'ac04'), 0) as ashpid \gset
select (:ashpid > 0) as adblok \gset
\if :adblok
delete from public.activity_hours where conversation_id = :'aa' and user_id = :'ac04';
begin;
select 1 from public.conversations where id = :'aa' for update;
select t_dbl.dblink_send_query('ash', format('select public.mark_read(%L)', :'aa'));
select t.ok(t.dbl_waits(:ashpid), '(opening the chat waits while the group''s row is held for an update elsewhere …)');
select t.ok(t.err(format('select 1 from public.conversation_members where conversation_id = %L and user_id = %L for update nowait', :'aa', :'ac04')) = 'no error',
            '… without having locked its member row first: the group''s row, then the member row — no deadlock');
commit;
select count(*) from t_dbl.dblink_get_result('ash') as r(x text);
select count(*) from t_dbl.dblink_get_result('ash') as r(x text);
select t.ok(exists (select 1 from public.activity_hours where conversation_id = :'aa' and user_id = :'ac04')
            and (select last_read_at > now() - interval '1 minute' from public.conversation_members where conversation_id = :'aa' and user_id = :'ac04'),
            '(and then it marks the chat read and keeps the hour)');
delete from public.activity_hours where conversation_id = :'aa' and user_id = :'ac04';
update public.conversation_members set last_read_at = now() - interval '1 day' where conversation_id = :'aa' and user_id = :'ac04';
select t_dbl.dblink_exec('ash', 'set lock_timeout = ''200ms''');
begin;
select 1 from public.conversations where id = :'aa' for update;
select t.ok(t.err(format('select * from t_dbl.dblink(%L, %L) as r(x text)', 'ash', format('select public.mark_read(%L)', :'aa'))) = 'no error',
            'the group''s row can not be had in time (55P03 on its key share): mark_read still succeeds …');
select t.ok((select last_read_at > now() - interval '1 minute' from public.conversation_members where conversation_id = :'aa' and user_id = :'ac04'),
            '… and marks the chat read while the group''s row is still held …');
select t.ok(not exists (select 1 from public.activity_hours where conversation_id = :'aa' and user_id = :'ac04'), '… only the hour was not kept');
commit;
select t_dbl.dblink_exec('ash', 'reset lock_timeout');
select t_dbl.dblink_disconnect('ash');
\else
\echo '(mark_read lock order with a second connection skipped: dblink could not connect)'
\endif
drop function t.dbl_open(text, uuid), t.dbl_waits(int);
drop extension dblink;
drop schema t_dbl;
\else
\echo '(mark_read lock order with a second connection skipped: no dblink on this server)'
\endif

-- alliance_activity: who may look -------------------------------------------------------------------------------
select set_config('request.jwt.claim.sub', :'acx', false);
set role authenticated;
select t.ok(t.err(format('select * from public.alliance_activity(%L)', :'aa')) = 'You are not in this chat|42501', 'not in the alliance: refused');
select t.ok(t.err(format('select * from public.alliance_activity(%L)', gen_random_uuid())) = 'You are not in this chat|42501', 'a chat that does not exist: the same words');
reset role;
select set_config('request.jwt.claim.sub', :'ac5', false);
set role authenticated;
select t.ok(t.err(format('select * from public.alliance_activity(%L)', :'ap')) = 'This chart is only for alliances|22023', 'the owner of an ordinary group: only for alliances');
select t.ok(t.err(format('select * from public.alliance_activity(%L)', :'adm')) = 'This chart is only for alliances|22023', 'a one-to-one chat: the same');
reset role;
select set_config('request.jwt.claim.sub', :'acm', false);
set role authenticated;
select t.ok(t.err(format('select * from public.alliance_activity(%L)', :'aa')) = 'Only R5/R4 can see when members read the chat|42501', 'a member of the alliance: R5/R4 only');
reset role;
select t.ok(not exists (select 1 from public.action_log where user_id in (:'acm', :'acx', :'ac5') and action = 'activity'), 'a refused look costs nothing');
select set_config('request.jwt.claim.sub', :'acw', false);
set role authenticated;
select t.ok(t.err(format('select * from public.alliance_activity(%L)', :'aa')) like 'Waiting for an R5/R4%', 'a waiting account: refused');
reset role;
set role anon;
select t.raises(format('select * from public.alliance_activity(%L)', :'aa'), 'permission denied', 'a visitor cannot call it at all');
reset role;
select set_config('request.jwt.claim.sub', :'ac5', false);
set role authenticated;
select public.remove_group_member(:'ab', :'ac07');                 -- the small alliance back to 9
select t.ok(t.err(format('select * from public.alliance_activity(%L)', :'ab')) = 'The chart is for alliances of 10 or more members who joined at least a week ago|22023',
            'the R5 of an alliance of 9: too small');
select t.ok(t.err(format('select count(*) from public.alliance_activity(%L)', :'aa')) = 'no error', 'the R5 of an alliance of 12 may look');
-- the 10-member rule counts members who joined at least a week ago (before the start of the UTC day 7 days back)
select public.add_group_members(:'ab', array[:'ac07'::uuid]);      -- 10 people again: the 10th joined just now
select t.ok(t.err(format('select * from public.alliance_activity(%L)', :'ab')) = 'The chart is for alliances of 10 or more members who joined at least a week ago|22023',
            'an alliance of 10 whose 10th joined just now: refused (a new account can not make up the 10)');
reset role;
update public.conversation_members set joined_at = now() - interval '6 days' where conversation_id = :'ab' and user_id = :'ac07';
set role authenticated;
select t.ok(t.err(format('select * from public.alliance_activity(%L)', :'ab')) like 'The chart is for alliances of 10 or more members%|22023', '… joined 6 days ago: still refused');
reset role;
update public.conversation_members set joined_at = :'asettled'::timestamptz + interval '1 second' where conversation_id = :'ab' and user_id = :'ac07';
set role authenticated;
select t.ok(t.err(format('select * from public.alliance_activity(%L)', :'ab')) like 'The chart is for alliances of 10 or more members%|22023',
            '… a second after the start of the UTC day 7 days back: still refused (the line is a UTC day, so the answer changes only at 00:00 UTC)');
reset role;
update public.conversation_members set joined_at = :'asettled' where conversation_id = :'ab' and user_id = :'ac07';
set role authenticated;
select t.ok(t.err(format('select count(*) from public.alliance_activity(%L)', :'ab')) = 'no error', '… right at the start of that day: 10 settled members, it may look');
reset role;
update public.conversation_members set joined_at = now() - interval '8 days' where conversation_id = :'ab' and user_id = :'ac07';
set role authenticated;
select t.ok(t.err(format('select count(*) from public.alliance_activity(%L)', :'ab')) = 'no error', '… joined 8 days ago: it may look');
select public.remove_group_member(:'ab', :'ac07');                 -- back to 9
reset role;
select set_config('request.jwt.claim.sub', :'ac4', false);
set role authenticated;
select t.ok(t.err(format('select count(*) from public.alliance_activity(%L)', :'aa')) = 'no error', 'and its R4');
reset role;

-- the cells: 168, distinct people, hide under 5, round to 5, current members in for a week only, the fixed
-- window of 28 complete UTC days, UTC --------------------------------------------------------------------------
delete from public.activity_hours where conversation_id = :'aa';
-- day d0 is today; the window is today - 28 … today - 1 (today is kept but not shown until tomorrow)
\set d0 'current_setting(''act.today'')::date'
select set_config('act.today', :'atoday', false);
-- cell A (day today-3, 19:00): 7 people → about 5; cell B (day today-4, 19:00 and 20:00 in one mask): 8 people → about 10
insert into public.activity_hours (conversation_id, user_id, day, mask)
select :'aa', u, :d0 - 3, 1 << 19 from unnest(array[:'ac5'::uuid, :'ac4'::uuid, :'acm'::uuid, :'ac01'::uuid, :'ac02'::uuid, :'ac03'::uuid, :'ac04'::uuid]) u;
insert into public.activity_hours (conversation_id, user_id, day, mask)
select :'aa', u, :d0 - 4, (1 << 19) | (1 << 20) from unnest(array[:'ac5'::uuid, :'ac4'::uuid, :'acm'::uuid, :'ac01'::uuid, :'ac02'::uuid, :'ac03'::uuid, :'ac04'::uuid, :'ac05'::uuid]) u;
-- cell C (day today-5, 07:00): 4 people → hidden; cell D (day today-6, 08:00): exactly 5 → 5; cell E (day today-1, 12:00): all 12 → about 10
insert into public.activity_hours (conversation_id, user_id, day, mask)
select :'aa', u, :d0 - 5, 1 << 7 from unnest(array[:'ac5'::uuid, :'ac4'::uuid, :'acm'::uuid, :'ac01'::uuid]) u;
insert into public.activity_hours (conversation_id, user_id, day, mask)
select :'aa', u, :d0 - 6, 1 << 8 from unnest(array[:'ac5'::uuid, :'ac4'::uuid, :'acm'::uuid, :'ac01'::uuid, :'ac02'::uuid]) u;
insert into public.activity_hours (conversation_id, user_id, day, mask)
select :'aa', m.user_id, :d0 - 1, 1 << 12 from public.conversation_members m where m.conversation_id = :'aa';
-- cell F (the weekday of today-2, 09:00): 4 people, one of them also a week earlier (5 person-days, 4 people) → hidden
insert into public.activity_hours (conversation_id, user_id, day, mask)
select :'aa', u, :d0 - 2, 1 << 9 from unnest(array[:'ac5'::uuid, :'ac4'::uuid, :'acm'::uuid, :'ac01'::uuid]) u;
insert into public.activity_hours (conversation_id, user_id, day, mask) values (:'aa', :'ac5', :d0 - 9, 1 << 9);
-- cell G (day today-10, 10:00): 4 members and someone who is not in the alliance → hidden
insert into public.activity_hours (conversation_id, user_id, day, mask)
select :'aa', u, :d0 - 10, 1 << 10 from unnest(array[:'ac5'::uuid, :'ac4'::uuid, :'acm'::uuid, :'ac01'::uuid, :'acx'::uuid]) u;
-- the window: 5 people on its first day (today-28, 03:00 — the same weekday as today) count; 5 on the day before
-- it (today-29, 04:00) do not; 5 today (05:00) do not YET (shown from tomorrow); 5 tomorrow (06:00) never
insert into public.activity_hours (conversation_id, user_id, day, mask)
select :'aa', u, :d0 - 28, 1 << 3 from unnest(array[:'ac01'::uuid, :'ac02'::uuid, :'ac03'::uuid, :'ac04'::uuid, :'ac05'::uuid]) u;
insert into public.activity_hours (conversation_id, user_id, day, mask)
select :'aa', u, :d0 - 29, 1 << 4 from unnest(array[:'ac01'::uuid, :'ac02'::uuid, :'ac03'::uuid, :'ac04'::uuid, :'ac05'::uuid]) u;
insert into public.activity_hours (conversation_id, user_id, day, mask)
select :'aa', u, :d0, 1 << 5 from unnest(array[:'ac01'::uuid, :'ac02'::uuid, :'ac03'::uuid, :'ac04'::uuid, :'ac05'::uuid]) u;
insert into public.activity_hours (conversation_id, user_id, day, mask)
select :'aa', u, :d0 + 1, 1 << 6 from unnest(array[:'ac01'::uuid, :'ac02'::uuid, :'ac03'::uuid, :'ac04'::uuid, :'ac05'::uuid]) u;
-- (the small alliance's rows never count here)
insert into public.activity_hours (conversation_id, user_id, day, mask)
select :'ab', u, :d0 - 3, 1 << 7 from unnest(array[:'ac5'::uuid, :'ac4'::uuid, :'acm'::uuid, :'ac01'::uuid, :'ac02'::uuid]) u;
-- members in for a week only: ac08 joined 6 days ago, ac09 8 days ago. Cell H (day today-11, 11:00): 4 settled
-- members and ac08 → hidden; cell I (day today-12, 13:00): 4 settled members and ac09 → 5
update public.conversation_members set joined_at = now() - interval '6 days' where conversation_id = :'aa' and user_id = :'ac08';
update public.conversation_members set joined_at = now() - interval '8 days' where conversation_id = :'aa' and user_id = :'ac09';
insert into public.activity_hours (conversation_id, user_id, day, mask)
select :'aa', u, :d0 - 11, 1 << 11 from unnest(array[:'ac5'::uuid, :'ac4'::uuid, :'acm'::uuid, :'ac01'::uuid, :'ac08'::uuid]) u;
insert into public.activity_hours (conversation_id, user_id, day, mask)
select :'aa', u, :d0 - 12, 1 << 13 from unnest(array[:'ac5'::uuid, :'ac4'::uuid, :'acm'::uuid, :'ac01'::uuid, :'ac09'::uuid]) u;
delete from public.action_log where action = 'activity';

select set_config('request.jwt.claim.sub', :'ac5', false);
set role authenticated;
create temp table act_utc as select * from public.alliance_activity(:'aa');
set timezone = 'Pacific/Kiritimati';
create temp table act_east as select * from public.alliance_activity(:'aa');
set timezone = 'Pacific/Pago_Pago';
create temp table act_west as select * from public.alliance_activity(:'aa');
reset timezone;
reset role;
create function t.cell(p_dow int, p_hour int) returns text language sql as $$
  select case when hidden then 'hidden' else people::text end from act_utc where dow = p_dow and hour = p_hour;
$$;

select t.ok((select count(*) = 168 and count(distinct (dow, hour)) = 168 and min(dow) = 0 and max(dow) = 6 and min(hour) = 0 and max(hour) = 23
               from act_utc), 'all 168 cells, every weekday (0 = Sunday … 6) and every hour once');
select t.ok((select array_agg(dow * 24 + hour order by ord) = array(select generate_series(0, 167))::int[]
               from (select dow, hour, row_number() over () ord from act_utc) x), 'in order: Sunday 00:00 first, Saturday 23:00 last');
select t.ok(t.cell(t.dow(:d0 - 3), 19) = '5', '7 people → "about 5" (rounded to the nearest 5)');
select t.ok(t.cell(t.dow(:d0 - 4), 19) = '10' and t.cell(t.dow(:d0 - 4), 20) = '10', '8 people → "about 10"; every bit of a mask counts in its own hour');
select t.ok(t.cell(t.dow(:d0 - 5), 7) = 'hidden', '4 people → hidden');
select t.ok((select people is null and hidden from act_utc where dow = t.dow(:d0 - 5) and hour = 7), '(a hidden cell carries no number at all)');
select t.ok(t.cell(t.dow(:d0 - 6), 8) = '5', 'exactly 5 people → 5, shown');
select t.ok(t.cell(t.dow(:d0 - 1), 12) = '10', 'all 12 (11 of them in for a week) → "about 10"');
select t.ok(t.cell(t.dow(:d0 - 2), 9) = 'hidden', 'people, not visits: 4 people on 5 days of the same weekday stay hidden');
select t.ok(t.cell(t.dow(:d0 - 10), 10) = 'hidden', 'only current members count: 4 members and an outsider stay hidden');
select t.ok(t.cell(t.dow(:d0 - 28), 3) = '5', 'the window''s first day (today - 28) counts');
select t.ok(t.cell(t.dow(:d0 - 29), 4) = 'hidden', 'the day before it (today - 29) does not: a fixed window of 28 complete days');
select t.ok(t.cell(t.dow(:d0), 5) = 'hidden', 'today does not count yet: the chart only changes at 00:00 UTC …');
select t.ok((select count(*) = 5 from public.activity_hours where conversation_id = :'aa' and day = :d0 and mask = 1 << 5),
            '… though today''s rows are kept (shown from tomorrow)');
select t.ok(t.cell(t.dow(:d0 + 1), 6) = 'hidden', 'a day after today never does');
select t.ok(t.cell(t.dow(:d0 - 3), 7) = 'hidden', 'another group''s rows never count');
select t.ok(t.cell(t.dow(:d0 - 11), 11) = 'hidden', 'a member who joined 6 days ago is not counted: 4 members and them stay hidden');
select t.ok(t.cell(t.dow(:d0 - 12), 13) = '5', 'one who joined 8 days ago is: 4 members and them → 5');
select t.ok((select count(*) = 7 from act_utc where not hidden), 'and nothing else is shown (7 cells)');
select t.ok((select count(*) = 0 from act_utc where not hidden and (people % 5 <> 0 or people < 5)), 'every shown number is a multiple of 5, at least 5');
select t.ok((select count(*) = 0 from (select * from act_utc except select * from act_east) x)
            and (select count(*) = 0 from (select * from act_east except select * from act_utc) x),
            'a session at UTC+14 gets exactly the same cells (weekdays, hours and the window are UTC) …');
select t.ok((select count(*) = 0 from (select * from act_utc except select * from act_west) x)
            and (select count(*) = 0 from (select * from act_west except select * from act_utc) x),
            '… and one at UTC-11 too');
drop table act_utc, act_east, act_west;
drop function t.cell(int, int);
update public.conversation_members set joined_at = now() - interval '30 days' where conversation_id = :'aa' and user_id in (:'ac08', :'ac09');

-- mark_read feeds the chart, from tomorrow: 4 members open the alliance this hour → hidden; a 5th → STILL
-- hidden (a leader looking every few minutes sees nothing move today); the next UTC day it shows "about 5"
-- (one transaction: the hour cannot move between the opens and the looks)
delete from public.activity_hours where conversation_id = :'aa';
delete from public.action_log where action = 'activity';
begin;
set local role authenticated;
select set_config('request.jwt.claim.sub', :'ac01', false);
select public.mark_read(:'aa');
select set_config('request.jwt.claim.sub', :'ac02', false);
select public.mark_read(:'aa');
select set_config('request.jwt.claim.sub', :'ac03', false);
select public.mark_read(:'aa');
select set_config('request.jwt.claim.sub', :'ac04', false);
select public.mark_read(:'aa');
select set_config('request.jwt.claim.sub', :'ac5', false);
select t.ok((select hidden and people is null from public.alliance_activity(:'aa')
              where dow = t.dow((now() at time zone 'UTC')::date) and hour = extract(hour from now() at time zone 'UTC')),
            '4 people opened it this hour: hidden');
select set_config('request.jwt.claim.sub', :'ac05', false);
select public.mark_read(:'aa');
select set_config('request.jwt.claim.sub', :'ac5', false);
select t.ok((select bool_and(hidden) from public.alliance_activity(:'aa')),
            'a 5th the same hour: the cell does NOT flip today (today is kept, not shown) — every cell still hidden');
reset role;
select t.ok((select count(*) = 5 from public.activity_hours where conversation_id = :'aa' and day = (now() at time zone 'UTC')::date),
            '(all five are kept)');
-- the next UTC day: the same rows are yesterday's
update public.activity_hours set day = day - 1 where conversation_id = :'aa';
set local role authenticated;
select t.ok((select people = 5 and not hidden from public.alliance_activity(:'aa')
              where dow = t.dow((now() at time zone 'UTC')::date - 1) and hour = extract(hour from now() at time zone 'UTC')),
            'the next UTC day: "about 5" in that UTC weekday and hour');
select t.ok((select count(*) = 167 from public.alliance_activity(:'aa') where hidden), '(every other cell hidden)');
reset role;
commit;

-- the limit: 30 looks an hour per person ------------------------------------------------------------------------
delete from public.action_log where action = 'activity';
select set_config('request.jwt.claim.sub', :'ac4', false);
set role authenticated;
select t.looks(:'aa', 30);
select t.ok(t.err(format('select * from public.alliance_activity(%L)', :'aa')) = 'Up to 30 looks an hour — try again later|54000', 'the 31st look in an hour is refused');
reset role;
select set_config('request.jwt.claim.sub', :'ac5', false);
set role authenticated;
select t.ok(t.err(format('select count(*) from public.alliance_activity(%L)', :'aa')) = 'no error', '(each person has their own 30)');
reset role;

-- leaving, removal and bans delete that person's rows for that alliance -------------------------------------------
delete from public.activity_hours where conversation_id = :'aa';
insert into public.activity_hours (conversation_id, user_id, day, mask)
select :'aa', u, :d0 - d, 1 << 19 from unnest(array[:'ac07'::uuid, :'ac08'::uuid, :'ac09'::uuid, :'acm'::uuid]) u, generate_series(0, 3) d;
insert into public.activity_hours (conversation_id, user_id, day, mask) values (:'ab', :'acm', :d0 - 1, 1);
select set_config('request.jwt.claim.sub', :'ac09', false);
set role authenticated;
select public.leave_conversation(:'aa');
reset role;
select t.ok(not exists (select 1 from public.activity_hours where conversation_id = :'aa' and user_id = :'ac09'), 'leaving deletes my rows for that alliance');
select set_config('request.jwt.claim.sub', :'ac4', false);
set role authenticated;
select public.remove_group_member(:'aa', :'ac08');
reset role;
select t.ok(not exists (select 1 from public.activity_hours where conversation_id = :'aa' and user_id = :'ac08'), 'so does being removed by an R4');
select p.id as aadm from public.profiles p where p.is_admin order by p.created_at limit 1 \gset
select set_config('request.jwt.claim.sub', :'aadm', false);
set role authenticated;
select public.admin_remove_from_group(:'aa', :'acm');
reset role;
select t.ok(not exists (select 1 from public.activity_hours where conversation_id = :'aa' and user_id = :'acm'), 'and an admin''s removal');
select t.ok(exists (select 1 from public.activity_hours where conversation_id = :'ab' and user_id = :'acm'), '… but not their rows for another alliance');
select t.ok((select count(*) = 4 from public.activity_hours where conversation_id = :'aa' and user_id = :'ac07'), 'and nobody else''s');
select t.ok(position('activity' in pg_get_functiondef('public.chat_after_member_removed()'::regprocedure)) = 0,
            'chat_after_member_removed was not made again by this step (a trigger of its own does it) …');
select t.ok(position('activity' in pg_get_functiondef('public.chat_soft_delete(bigint)'::regprocedure)) = 0, '… nor chat_soft_delete');
select t.ok((select count(*) = 1 from pg_trigger where tgrelid = 'public.conversation_members'::regclass and tgname = 'chat_activity_member_removed'
               and tgfoid = 'public.chat_activity_member_removed()'::regprocedure),
            'the leave trigger is on conversation_members');
select t.ok((select relrowsecurity from pg_class where oid = 'public.activity_hours'::regclass), 'row level security is on for activity_hours');

-- the daily clean-up: rows from before the window's first day go --------------------------------------------------
insert into public.activity_hours (conversation_id, user_id, day, mask) values
  (:'aa', :'ac01', :d0, 1), (:'aa', :'ac01', :d0 - 28, 1), (:'aa', :'ac01', :d0 - 29, 1), (:'aa', :'ac01', :d0 - 40, 1);
set role service_role;
select public.push_prune();
reset role;
select t.ok(exists (select 1 from public.activity_hours where user_id = :'ac01' and day = :d0 - 28), 'push_prune keeps the window''s first day (today - 28) …');
select t.ok(exists (select 1 from public.activity_hours where user_id = :'ac01' and day = :d0), '… and today (shown from tomorrow) …');
select t.ok(not exists (select 1 from public.activity_hours where user_id = :'ac01' and day < :d0 - 28), '… and deletes everything older (today - 29 and before)');
select t.ok((select count(*) = 4 from public.activity_hours where conversation_id = :'aa' and user_id = :'ac07'), '(this month''s rows stay)');
-- push_prune is the gift step's version, byte for byte, plus exactly one line
select t.ok(position($prev$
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
$prev$ in prosrc) = 1, 'push_prune still holds the gift step''s whole body, unchanged')
  from pg_proc where oid = 'public.push_prune()'::regprocedure;
select t.ok(replace(prosrc, E'  delete from public.activity_hours a where a.day < (now() at time zone ''UTC'')::date - 28;\n', '') = $prev$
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
$prev$, '… and only one line was added (the activity clean-up)')
  from pg_proc where oid = 'public.push_prune()'::regprocedure;

-- structure and privileges ------------------------------------------------------------------------------------------
select t.ok(has_function_privilege('authenticated', f, 'execute') and not has_function_privilege('anon', f, 'execute'), 'members, not visitors, can call ' || f)
  from unnest(array['public.alliance_activity(uuid)', 'public.mark_read(uuid)']) f;
select t.ok(not has_function_privilege('authenticated', f, 'execute') and not has_function_privilege('anon', f, 'execute')
            and not has_function_privilege('public', f, 'execute'), 'members and visitors cannot call ' || f)
  from unnest(array['public.chat_activity_member_removed()', 'public.push_prune()', 'public.push_tick()']) f;
select t.ok(has_function_privilege('service_role', f, 'execute'), 'the server key can still call ' || f)
  from unnest(array['public.push_prune()', 'public.push_tick()', 'public.push_claim(text,integer)', 'public.push_settle(text,jsonb)',
                    'public.push_kick()', 'public.push_bad_token(integer)', 'public.push_vapid_get()', 'public.push_vapid_init(smallint,text,text)']) f;
select t.ok(coalesce(array_to_string(proconfig, ',') like '%search_path=""%', false), 'an empty search_path is pinned on ' || proname)
  from pg_proc where pronamespace = 'public'::regnamespace
   and proname in ('mark_read', 'alliance_activity', 'chat_activity_member_removed', 'push_prune');
select t.ok(prosecdef, 'security definer: ' || proname)
  from pg_proc where pronamespace = 'public'::regnamespace
   and proname in ('mark_read', 'alliance_activity', 'chat_activity_member_removed', 'push_prune');
select t.ok((select count(*) = 1 from pg_proc where pronamespace = 'public'::regnamespace and proname = f), 'one ' || f || ' (no stray overloads)')
  from unnest(array['mark_read', 'alliance_activity', 'chat_activity_member_removed', 'push_prune']) f;
select t.ok(not has_table_privilege(r, 'public.activity_hours', p), r || ' cannot ' || p || ' activity_hours')
  from unnest(array['anon', 'authenticated']) r, unnest(array['select', 'insert', 'update', 'delete']) p;
select t.ok((select count(*) = 0 from pg_policy where polrelid = 'public.activity_hours'::regclass), 'no row policies: everything goes through the functions');
select t.ok((select count(*) from pg_proc p where p.pronamespace = 'public'::regnamespace
              and has_function_privilege('authenticated', p.oid, 'execute')) = 79, 'members can call exactly 79 functions (78 + alliance_activity)');
select t.ok((select count(*) from pg_proc p where p.pronamespace = 'public'::regnamespace
              and has_function_privilege('anon', p.oid, 'execute')) = 1, 'visitors still only keep-alive');
select t.ok(not exists (select 1 from pg_publication_tables where tablename = 'activity_hours'), 'no live updates for activity (not in the Realtime publication)');

\echo 'ALL CHAT DATABASE TESTS PASSED'
