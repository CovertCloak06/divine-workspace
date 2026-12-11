-- A stand-in for the parts of a Supabase database the chat migration relies on, so
-- the migration and its rules can be tested on any plain Postgres (see run.sh).
-- Mirrors Supabase: the anon / authenticated / service_role roles, default grants
-- on the public schema, the auth.users table, auth.uid(), and the Realtime publication.

do $$
begin   -- roles belong to the whole server, so a second run finds them already there
  if not exists (select 1 from pg_roles where rolname = 'anon') then create role anon nologin noinherit; end if;
  if not exists (select 1 from pg_roles where rolname = 'authenticated') then create role authenticated nologin noinherit; end if;
  if not exists (select 1 from pg_roles where rolname = 'service_role') then create role service_role nologin noinherit bypassrls; end if;
  -- the role Supabase Auth writes new users as
  if not exists (select 1 from pg_roles where rolname = 'supabase_auth_admin') then create role supabase_auth_admin nologin noinherit; end if;
end $$;

create schema auth;
create table auth.users (
  instance_id        uuid,
  id                 uuid primary key default gen_random_uuid(),
  aud                varchar(255),
  role               varchar(255),
  email              varchar(255),
  encrypted_password varchar(255),
  email_confirmed_at timestamptz,
  raw_app_meta_data  jsonb,
  raw_user_meta_data jsonb,
  created_at         timestamptz default now(),
  updated_at         timestamptz default now(),
  is_anonymous       boolean not null default false
);
create unique index users_email_key on auth.users (email);

create function auth.uid() returns uuid language sql stable as $$
  select coalesce(
    nullif(current_setting('request.jwt.claim.sub', true), ''),
    (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')
  )::uuid
$$;

grant usage on schema auth to anon, authenticated, service_role, supabase_auth_admin;
grant execute on function auth.uid() to anon, authenticated, service_role;
grant select, insert, update, delete on auth.users to supabase_auth_admin;

grant usage on schema public to anon, authenticated, service_role, supabase_auth_admin;
alter default privileges in schema public grant all on tables to anon, authenticated, service_role;
alter default privileges in schema public grant all on functions to anon, authenticated, service_role;
alter default privileges in schema public grant all on sequences to anon, authenticated, service_role;

create publication supabase_realtime;

-- pg_cron and pg_net (Wave 4 step 2, phone reminders) are not in a plain Postgres. These
-- stand-ins have the same names and arguments and only RECORD each call, so the tests can see
-- which jobs the migration scheduled and whether push_tick() asked for an HTTP call. (A test
-- server that does offer pg_cron / pg_net is fine too: the migration does not create an
-- extension whose schema already exists.)
create schema cron;
create table cron.calls (id bigserial primary key, fn text not null, args jsonb not null, at timestamptz not null default clock_timestamp());
create table cron.job_run_details (runid bigserial primary key, jobid bigint, status text, end_time timestamptz);
create function cron.schedule(job_name text, schedule text, command text) returns bigint language sql as $$
  insert into cron.calls (fn, args) values ('schedule', jsonb_build_object('job_name', job_name, 'schedule', schedule, 'command', command))
  returning id;
$$;
create function cron.unschedule(job_name text) returns boolean language sql as $$
  insert into cron.calls (fn, args) values ('unschedule', jsonb_build_object('job_name', job_name)) returning true;
$$;

create schema net;
create table net.calls (id bigserial primary key, url text, body jsonb, params jsonb, headers jsonb, timeout_milliseconds int,
                        at timestamptz not null default clock_timestamp());
create function net.http_post(url text, body jsonb default '{}'::jsonb, params jsonb default '{}'::jsonb,
                              headers jsonb default '{"Content-Type": "application/json"}'::jsonb,
                              timeout_milliseconds int default 5000) returns bigint language sql as $$
  insert into net.calls (url, body, params, headers, timeout_milliseconds) values (url, body, params, headers, timeout_milliseconds)
  returning id;
$$;
-- (Supabase lets anon / authenticated / service_role use the net schema; the reminders migration
-- takes that away from anon and authenticated — the tests check it does)
grant usage on schema net, cron to anon, authenticated, service_role;
