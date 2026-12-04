-- TELECAST database for Supabase.
-- Paste this whole file into Supabase > SQL Editor > New query > Run. Safe to run again.
-- All access goes through the functions below; the tables themselves are locked.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.admins (
  id uuid primary key default gen_random_uuid(),
  email text unique not null,
  pw_hash text not null
);
create table if not exists public.teachers (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  email text unique not null,
  pw_hash text not null,
  status text not null default 'Not Available'
);
create table if not exists public.requests (
  id uuid primary key default gen_random_uuid(),
  teacher_id uuid references public.teachers(id) on delete set null,
  teacher_name text not null,
  student text not null,
  message text not null default '',
  type text not null,
  state text not null default 'new',
  reply text not null default '',
  created_at timestamptz not null default now(),
  ack_at timestamptz
);
create index if not exists requests_created_idx on public.requests (created_at desc);
create table if not exists public.settings (
  id int primary key default 1 check (id = 1),
  announce_seconds int not null default 30,
  voice_repeats int not null default 2
);
insert into public.settings (id) values (1) on conflict do nothing;
create table if not exists public.sessions (
  token text primary key,
  role text not null,
  user_id uuid not null,
  expires_at timestamptz not null
);
create table if not exists public.login_fails (email text not null, at timestamptz not null default now());

-- Lock the tables: nobody can read or write them directly from the website.
alter table public.admins enable row level security;
alter table public.teachers enable row level security;
alter table public.requests enable row level security;
alter table public.settings enable row level security;
alter table public.sessions enable row level security;
alter table public.login_fails enable row level security;
revoke all on public.admins, public.teachers, public.requests, public.settings, public.sessions, public.login_fails from anon, authenticated;

-- ---------- internal helpers (not callable from the website) ----------
create or replace function public._auth(p_token text, p_role text) returns uuid
language plpgsql security definer set search_path = public, extensions as $$
declare u uuid;
begin
  select user_id into u from sessions where token = p_token and role = p_role and expires_at > now();
  if u is null then raise exception 'unauthorized'; end if;
  return u;
end $$;

create or replace function public._req(r public.requests) returns jsonb
language sql immutable set search_path = public as $$
  select jsonb_build_object('id', r.id, 'teacherId', r.teacher_id, 'teacherName', r.teacher_name, 'student', r.student,
    'message', r.message, 'type', r.type, 'state', r.state, 'reply', r.reply,
    'time', (extract(epoch from r.created_at) * 1000)::bigint,
    'ackTime', case when r.ack_at is null then null else (extract(epoch from r.ack_at) * 1000)::bigint end)
$$;

create or replace function public._status_ok(s text) returns boolean
language sql immutable as $$ select s in ('Available', 'Busy', 'Not Available', 'Off Campus') $$;

-- ---------- logins ----------
create or replace function public.login(p_role text, p_email text, p_password text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare e text := lower(trim(p_email)); u uuid; h text; tok text;
begin
  delete from login_fails where at < now() - interval '1 day';
  if (select count(*) from login_fails where email = e and at > now() - interval '10 minutes') >= 10 then
    raise exception 'too_many';
  end if;
  if p_role = 'admin' then select id, pw_hash into u, h from admins where email = e;
  elsif p_role = 'teacher' then select id, pw_hash into u, h from teachers where email = e;
  else raise exception 'bad_role'; end if;
  if u is null or h <> crypt(p_password, h) then
    insert into login_fails (email) values (e);
    return jsonb_build_object('ok', false);
  end if;
  tok := encode(gen_random_bytes(24), 'hex');
  delete from sessions where expires_at < now();
  insert into sessions (token, role, user_id, expires_at) values (tok, p_role, u, now() + interval '30 days');
  return jsonb_build_object('ok', true, 'token', tok);
end $$;

create or replace function public.logout(p_token text) returns void
language sql security definer set search_path = public as $$ delete from sessions where token = p_token $$;

-- Run once by you in the SQL editor (see SETUP.md). Not callable from the website.
create or replace function public.create_admin(p_email text, p_password text) returns text
language plpgsql security definer set search_path = public, extensions as $$
begin
  if length(p_password) < 8 then raise exception 'Password must be 8+ characters'; end if;
  insert into admins (email, pw_hash) values (lower(trim(p_email)), crypt(p_password, gen_salt('bf')))
    on conflict (email) do update set pw_hash = excluded.pw_hash;
  return 'Admin ready: ' || lower(trim(p_email));
end $$;

-- ---------- students and TV (no login) ----------
create or replace function public.list_teachers() returns jsonb
language sql security definer set search_path = public as $$
  select coalesce(jsonb_agg(jsonb_build_object('id', id, 'name', name, 'status', status) order by name), '[]'::jsonb) from teachers
$$;

create or replace function public.get_settings() returns jsonb
language sql security definer set search_path = public as $$
  select jsonb_build_object('announceSeconds', announce_seconds, 'voiceRepeats', voice_repeats) from settings where id = 1
$$;

create or replace function public.create_request(p_teacher_id uuid, p_student text, p_message text, p_type text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare t teachers; s text := trim(coalesce(p_student, '')); m text := trim(coalesce(p_message, '')); rid uuid;
begin
  if p_type not in ('page', 'message') then raise exception 'bad_input'; end if;
  if length(s) < 1 or length(s) > 60 or length(m) > 300 then raise exception 'bad_input'; end if;
  if p_type = 'message' and m = '' then raise exception 'bad_input'; end if;
  if (select count(*) from requests where created_at > now() - interval '1 minute') >= 40 then raise exception 'busy'; end if;
  select * into t from teachers where id = p_teacher_id;
  if t.id is null then raise exception 'no_teacher'; end if;
  if p_type = 'page' and t.status <> 'Available' then raise exception 'not_available'; end if;
  insert into requests (teacher_id, teacher_name, student, message, type) values (t.id, t.name, s, m, p_type) returning id into rid;
  return jsonb_build_object('id', rid);
end $$;

create or replace function public.get_request(p_id uuid) returns jsonb
language sql security definer set search_path = public as $$
  select jsonb_build_object('state', state, 'reply', reply, 'teacherName', teacher_name) from requests where id = p_id
$$;

-- What the faculty TV listens to: teacher names only, no student names or messages.
create or replace function public.tv_pages() returns jsonb
language sql security definer set search_path = public as $$
  select jsonb_build_object('settings', public.get_settings(), 'pages', coalesce((
    select jsonb_agg(jsonb_build_object('id', id, 'teacher', teacher_name, 'state', state,
      'time', (extract(epoch from created_at) * 1000)::bigint) order by created_at)
    from requests where type = 'page' and created_at > now() - interval '90 seconds'), '[]'::jsonb))
$$;

-- ---------- teachers ----------
create or replace function public.t_data(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u uuid := public._auth(p_token, 'teacher'); t teachers;
begin
  select * into t from teachers where id = u;
  if t.id is null then raise exception 'unauthorized'; end if;
  return jsonb_build_object('name', t.name, 'status', t.status, 'requests', coalesce((
    select jsonb_agg(public._req(r) order by r.created_at desc)
    from requests r where r.id in (select id from requests where teacher_id = u order by created_at desc limit 50)), '[]'::jsonb));
end $$;

create or replace function public.t_set_status(p_token text, p_status text) returns void
language plpgsql security definer set search_path = public as $$
declare u uuid := public._auth(p_token, 'teacher');
begin
  if not public._status_ok(p_status) then raise exception 'bad_input'; end if;
  update teachers set status = p_status where id = u;
end $$;

create or replace function public.t_reply(p_token text, p_id uuid, p_reply text) returns void
language plpgsql security definer set search_path = public as $$
declare u uuid := public._auth(p_token, 'teacher');
begin
  update requests set state = 'ack', reply = left(trim(p_reply), 200), ack_at = now()
    where id = p_id and teacher_id = u and state = 'new';
end $$;

-- ---------- admin ----------
create or replace function public.a_data(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u uuid := public._auth(p_token, 'admin');
begin
  return jsonb_build_object(
    'teachers', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'name', name, 'email', email, 'status', status) order by name) from teachers), '[]'::jsonb),
    'requests', coalesce((select jsonb_agg(public._req(r) order by r.created_at desc)
      from requests r where r.id in (select id from requests order by created_at desc limit 300)), '[]'::jsonb),
    'settings', public.get_settings());
end $$;

create or replace function public.a_set_status(p_token text, p_teacher uuid, p_status text) returns void
language plpgsql security definer set search_path = public as $$
declare u uuid := public._auth(p_token, 'admin');
begin
  if not public._status_ok(p_status) then raise exception 'bad_input'; end if;
  update teachers set status = p_status where id = p_teacher;
end $$;

create or replace function public.a_reply(p_token text, p_id uuid, p_reply text) returns void
language plpgsql security definer set search_path = public as $$
declare u uuid := public._auth(p_token, 'admin');
begin
  update requests set state = 'ack', reply = left(trim(p_reply), 200), ack_at = now() where id = p_id and state = 'new';
end $$;

create or replace function public.a_add_teacher(p_token text, p_name text, p_email text, p_password text) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare u uuid := public._auth(p_token, 'admin');
begin
  if length(trim(p_name)) < 1 or length(trim(p_email)) < 3 or length(p_password) < 8 then raise exception 'bad_input'; end if;
  if exists (select 1 from teachers where email = lower(trim(p_email))) then raise exception 'email_taken'; end if;
  insert into teachers (name, email, pw_hash) values (trim(p_name), lower(trim(p_email)), crypt(p_password, gen_salt('bf')));
end $$;

create or replace function public.a_remove_teacher(p_token text, p_teacher uuid) returns void
language plpgsql security definer set search_path = public as $$
declare u uuid := public._auth(p_token, 'admin');
begin
  delete from sessions where user_id = p_teacher;
  delete from teachers where id = p_teacher;
end $$;

create or replace function public.a_set_password(p_token text, p_teacher uuid, p_password text) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare u uuid := public._auth(p_token, 'admin');
begin
  if length(p_password) < 8 then raise exception 'bad_input'; end if;
  update teachers set pw_hash = crypt(p_password, gen_salt('bf')) where id = p_teacher;
  delete from sessions where user_id = p_teacher;
end $$;

create or replace function public.a_save_settings(p_token text, p_seconds int, p_repeats int) returns void
language plpgsql security definer set search_path = public as $$
declare u uuid := public._auth(p_token, 'admin');
begin
  update settings set announce_seconds = least(120, greatest(10, p_seconds)), voice_repeats = least(5, greatest(1, p_repeats)) where id = 1;
end $$;

-- ---------- who may call what ----------
revoke execute on function public._auth(text, text), public._req(public.requests), public._status_ok(text), public.create_admin(text, text) from public, anon, authenticated;
grant execute on function
  public.login(text, text, text), public.logout(text), public.list_teachers(), public.get_settings(),
  public.create_request(uuid, text, text, text), public.get_request(uuid), public.tv_pages(),
  public.t_data(text), public.t_set_status(text, text), public.t_reply(text, uuid, text),
  public.a_data(text), public.a_set_status(text, uuid, text), public.a_reply(text, uuid, text),
  public.a_add_teacher(text, text, text, text), public.a_remove_teacher(text, uuid),
  public.a_set_password(text, uuid, text), public.a_save_settings(text, int, int)
to anon, authenticated;
