-- Difficile Libreria: schema iniziale (solo sviluppo; non contiene dati reali)
create extension if not exists pgcrypto;

create type public.app_role as enum ('admin', 'visitor');
create type public.content_status as enum ('draft', 'published', 'archived');
create type public.project_status as enum ('planning', 'active', 'completed');
create type public.request_status as enum ('new', 'in_progress', 'answered');
create type public.registration_status as enum ('pending', 'confirmed', 'waitlisted', 'cancelled');

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null,
  role public.app_role not null default 'visitor',
  birth_year smallint,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create or replace function public.is_admin()
returns boolean language sql stable security definer
set search_path = public
as $$ select exists (select 1 from public.profiles p where p.id = auth.uid() and p.role = 'admin'); $$;

create or replace function public.handle_new_user()
returns trigger language plpgsql security definer
set search_path = public
as $$
begin
  insert into public.profiles (id, display_name)
  values (new.id, coalesce(nullif(new.raw_user_meta_data->>'display_name',''), 'Lettore'));
  return new;
end;
$$;

create trigger on_auth_user_created
after insert on auth.users
for each row execute procedure public.handle_new_user();

create table public.site_pages (
  id uuid primary key default gen_random_uuid(),
  slug text not null unique,
  title text not null,
  content jsonb not null default '[]'::jsonb,
  status public.content_status not null default 'draft',
  sort_order integer not null default 0,
  updated_at timestamptz not null default now()
);

create table public.books (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  author text,
  publisher text,
  isbn text,
  description text,
  keywords text[] not null default '{}',
  cover_url text,
  status public.content_status not null default 'draft',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.events (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  description text,
  starts_at timestamptz,
  ends_at timestamptz,
  location text,
  capacity integer check (capacity is null or capacity >= 0),
  registration_mode text not null default 'manual' check (registration_mode in ('manual','automatic','none')),
  registration_opens_at timestamptz,
  registration_closes_at timestamptz,
  status public.content_status not null default 'draft',
  created_at timestamptz not null default now()
);

create table public.projects (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  description text,
  status public.project_status not null default 'planning',
  partners text[] not null default '{}',
  created_at timestamptz not null default now()
);

create table public.trainings (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  description text,
  audience text[] not null default '{}',
  topics text[] not null default '{}',
  starts_at timestamptz,
  ends_at timestamptz,
  status public.content_status not null default 'draft',
  created_at timestamptz not null default now()
);

create table public.reading_requests (
  id uuid primary key default gen_random_uuid(),
  email text not null,
  display_name text,
  answers jsonb not null default '{}'::jsonb,
  literary_profile text,
  suggestions jsonb not null default '[]'::jsonb,
  status public.request_status not null default 'new',
  created_at timestamptz not null default now(),
  answered_at timestamptz
);

create table public.event_registrations (
  id uuid primary key default gen_random_uuid(),
  event_id uuid not null references public.events(id) on delete cascade,
  profile_id uuid references public.profiles(id) on delete set null,
  name text not null,
  email text not null,
  status public.registration_status not null default 'pending',
  created_at timestamptz not null default now()
);

create table public.comments (
  id uuid primary key default gen_random_uuid(),
  profile_id uuid not null references public.profiles(id) on delete cascade,
  parent_id uuid references public.comments(id) on delete cascade,
  target_type text not null check (target_type in ('book','event','project','training','page')),
  target_id uuid not null,
  body text not null check (char_length(body) between 1 and 5000),
  is_hidden boolean not null default false,
  created_at timestamptz not null default now()
);

create table public.comment_reports (
  id uuid primary key default gen_random_uuid(),
  comment_id uuid not null references public.comments(id) on delete cascade,
  reporter_id uuid references public.profiles(id) on delete set null,
  reason text,
  created_at timestamptz not null default now(),
  resolved_at timestamptz
);

create table public.newsletter_subscribers (
  id uuid primary key default gen_random_uuid(),
  email text not null unique,
  list_type text not null default 'general' check (list_type in ('general','maggese')),
  confirmed_at timestamptz,
  created_at timestamptz not null default now()
);

create table public.certificates (
  id uuid primary key default gen_random_uuid(),
  profile_id uuid not null references public.profiles(id) on delete cascade,
  training_id uuid references public.trainings(id) on delete set null,
  file_path text not null,
  title text not null,
  created_at timestamptz not null default now()
);

create table public.activity_participation (
  id uuid primary key default gen_random_uuid(),
  profile_id uuid not null references public.profiles(id) on delete cascade,
  event_id uuid references public.events(id) on delete cascade,
  training_id uuid references public.trainings(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','confirmed','rejected')),
  source text not null default 'self_report' check (source in ('self_report','admin')),
  created_at timestamptz not null default now(),
  check (num_nonnulls(event_id, training_id) = 1)
);

-- RLS is enabled on every table. Admin policies are added below.
do $$
declare t text;
begin
  foreach t in array array['profiles','site_pages','books','events','projects','trainings','reading_requests','event_registrations','comments','comment_reports','newsletter_subscribers','certificates','activity_participation']
  loop execute format('alter table public.%I enable row level security', t); end loop;
end $$;

create policy "profiles read own or admin" on public.profiles for select to authenticated
using (id = auth.uid() or public.is_admin());
create policy "profiles update own or admin" on public.profiles for update to authenticated
using (id = auth.uid() or public.is_admin()) with check (id = auth.uid() or public.is_admin());
-- Prevent visitors from promoting themselves to administrator.
revoke update on public.profiles from authenticated;
grant update (display_name, birth_year, updated_at) on public.profiles to authenticated;

create policy "published pages are public" on public.site_pages for select to anon, authenticated
using (status = 'published' or public.is_admin());
create policy "published books are public" on public.books for select to anon, authenticated
using (status = 'published' or public.is_admin());
create policy "published events are public" on public.events for select to anon, authenticated
using (status = 'published' or public.is_admin());
create policy "projects are public" on public.projects for select to anon, authenticated
using (true);
create policy "published trainings are public" on public.trainings for select to anon, authenticated
using (status = 'published' or public.is_admin());

create policy "admin manages pages" on public.site_pages for all to authenticated
using (public.is_admin()) with check (public.is_admin());
create policy "admin manages books" on public.books for all to authenticated
using (public.is_admin()) with check (public.is_admin());
create policy "admin manages events" on public.events for all to authenticated
using (public.is_admin()) with check (public.is_admin());
create policy "admin manages projects" on public.projects for all to authenticated
using (public.is_admin()) with check (public.is_admin());
create policy "admin manages trainings" on public.trainings for all to authenticated
using (public.is_admin()) with check (public.is_admin());
create policy "admin manages reading requests" on public.reading_requests for all to authenticated
using (public.is_admin()) with check (public.is_admin());
create policy "public can submit reading requests" on public.reading_requests for insert to anon, authenticated
with check (true);
create policy "admin manages registrations" on public.event_registrations for all to authenticated
using (public.is_admin()) with check (public.is_admin());
create policy "visitor can submit registration" on public.event_registrations for insert to anon, authenticated
with check (status = 'pending');
create policy "published comments visible" on public.comments for select to anon, authenticated
using ((not is_hidden) or public.is_admin() or profile_id = auth.uid());
create policy "signed-in visitors can comment" on public.comments for insert to authenticated
with check (profile_id = auth.uid());
create policy "authors can edit own comments or admin" on public.comments for update to authenticated
using (profile_id = auth.uid() or public.is_admin()) with check (profile_id = auth.uid() or public.is_admin());
create policy "authors or admin can report" on public.comment_reports for insert to authenticated
with check (reporter_id = auth.uid());
create policy "admin reads reports" on public.comment_reports for select to authenticated
using (public.is_admin());
create policy "admin manages reports" on public.comment_reports for update to authenticated
using (public.is_admin()) with check (public.is_admin());
create policy "public can subscribe newsletter" on public.newsletter_subscribers for insert to anon, authenticated
with check (list_type = 'general');
create policy "admin manages newsletter" on public.newsletter_subscribers for all to authenticated
using (public.is_admin()) with check (public.is_admin());
create policy "users read own certificates" on public.certificates for select to authenticated
using (profile_id = auth.uid() or public.is_admin());
create policy "admin manages certificates" on public.certificates for all to authenticated
using (public.is_admin()) with check (public.is_admin());
create policy "users read own participation" on public.activity_participation for select to authenticated
using (profile_id = auth.uid() or public.is_admin());
create policy "users request own participation" on public.activity_participation for insert to authenticated
with check (profile_id = auth.uid() and status = 'pending');
create policy "admin manages participation" on public.activity_participation for all to authenticated
using (public.is_admin()) with check (public.is_admin());

-- The first administrator must be promoted manually after signup by a trusted database owner.
-- Do not expose service-role keys or database passwords in the website.
