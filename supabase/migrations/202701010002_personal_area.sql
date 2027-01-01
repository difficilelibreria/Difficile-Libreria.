-- Difficile Libreria: funzioni e dati aggiuntivi per lo spazio personale
create table public.maggese_memberships (
  id uuid primary key default gen_random_uuid(),
  profile_id uuid references public.profiles(id) on delete set null,
  email text not null,
  display_name text,
  membership_year smallint not null,
  status text not null default 'pending' check (status in ('pending','active','expired','cancelled')),
  requested_at timestamptz not null default now(),
  activated_at timestamptz,
  expires_at timestamptz,
  unique (email, membership_year)
);

create table public.saved_items (
  id uuid primary key default gen_random_uuid(),
  profile_id uuid not null references public.profiles(id) on delete cascade,
  item_type text not null check (item_type in ('book','event','project','training','page')),
  item_id uuid not null,
  created_at timestamptz not null default now(),
  unique (profile_id, item_type, item_id)
);

create table public.notifications (
  id uuid primary key default gen_random_uuid(),
  profile_id uuid not null references public.profiles(id) on delete cascade,
  kind text not null,
  title text not null,
  body text,
  target_type text,
  target_id uuid,
  read_at timestamptz,
  created_at timestamptz not null default now()
);

create table public.media_assets (
  id uuid primary key default gen_random_uuid(),
  storage_path text not null unique,
  file_name text not null,
  mime_type text not null,
  alt_text text,
  uploaded_by uuid references public.profiles(id) on delete set null,
  created_at timestamptz not null default now()
);

alter table public.maggese_memberships enable row level security;
alter table public.saved_items enable row level security;
alter table public.notifications enable row level security;
alter table public.media_assets enable row level security;

create policy "admin manages maggese" on public.maggese_memberships for all to authenticated
using (public.is_admin()) with check (public.is_admin());
create policy "members read own maggese" on public.maggese_memberships for select to authenticated
using (profile_id = auth.uid());

create policy "users manage own saved items" on public.saved_items for all to authenticated
using (profile_id = auth.uid()) with check (profile_id = auth.uid());

create policy "users read own notifications" on public.notifications for select to authenticated
using (profile_id = auth.uid() or public.is_admin());
create policy "users update own notifications" on public.notifications for update to authenticated
using (profile_id = auth.uid()) with check (profile_id = auth.uid());
create policy "admin creates notifications" on public.notifications for insert to authenticated
with check (public.is_admin());

create policy "admin manages media" on public.media_assets for all to authenticated
using (public.is_admin()) with check (public.is_admin());

drop policy if exists "authors can edit own comments or admin" on public.comments;
create policy "admin hides and moderates comments" on public.comments for update to authenticated
using (public.is_admin()) with check (public.is_admin());
create policy "authors delete own comments" on public.comments for delete to authenticated
using (profile_id = auth.uid() or public.is_admin());

-- Restrict public inserts to new, unprocessed requests.
drop policy if exists "public can submit reading requests" on public.reading_requests;
create policy "public can submit reading requests" on public.reading_requests for insert to anon, authenticated
with check (status = 'new' and literary_profile is null and suggestions = '[]'::jsonb and answered_at is null);

-- Storage buckets must be created separately; keep private documents private.
