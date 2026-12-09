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
insert into public.invites (code, max_uses, group_id) values ('FULLGRP1', 5, :'big'), ('JOINGRP1', 5, :'small');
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

\echo '# privileges and live updates'
select t.ok(not has_function_privilege('anon', 'public.send_message(uuid,text,text,text,text)', 'execute'), 'anon cannot call send_message');
select t.ok(not has_function_privilege('anon', 'public.get_message_changes(uuid,bigint,integer)', 'execute'), 'anon cannot read changes');
select t.ok(has_function_privilege('anon', 'public.keepalive()', 'execute'), 'anon can call keep-alive (and only that)');
select t.ok((select count(*) from pg_proc p where p.pronamespace = 'public'::regnamespace
              and has_function_privilege('anon', p.oid, 'execute')) = 1, 'keep-alive is the only function open to signed-out visitors');
select t.ok(has_function_privilege('authenticated', 'public.send_message(uuid,text,text,text,text)', 'execute'), 'members can call send_message');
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

\echo 'ALL CHAT DATABASE TESTS PASSED'
