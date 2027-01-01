-- Difficile Libreria: hardening delle scritture pubbliche e delle iscrizioni.
-- Questa migrazione va applicata solo dopo revisione e test sul progetto Supabase.

-- I progetti hanno uno stato editoriale distinto dallo stato operativo.
alter table public.projects
  add column if not exists visibility public.content_status not null default 'draft';

drop policy if exists "projects are public" on public.projects;
create policy "published projects are public" on public.projects
  for select to anon, authenticated
  using (visibility = 'published' or public.is_admin());

-- Le attività possono richiedere un pagamento, ma la verifica resta manuale
-- e non viene creato alcun registro contabile.
alter table public.events
  add column if not exists payment_required boolean not null default false,
  add column if not exists payment_instructions text;

-- Le richieste di lettura devono entrare solo attraverso una funzione con
-- parametri limitati: il visitatore non può impostare stato o risposta.
drop policy if exists "public can submit reading requests" on public.reading_requests;
revoke insert on public.reading_requests from anon, authenticated;

create or replace function public.submit_reading_request(
  p_email text,
  p_display_name text,
  p_answers jsonb
) returns uuid
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare new_id uuid;
begin
  if p_email is null or length(trim(p_email)) < 5 or length(trim(p_email)) > 320
     or position('@' in p_email) < 2 then
    raise exception 'Indirizzo email non valido';
  end if;
  if p_answers is null or jsonb_typeof(p_answers) <> 'object' then
    raise exception 'Risposte non valide';
  end if;
  insert into public.reading_requests(email, display_name, answers)
  values (lower(trim(p_email)), nullif(trim(p_display_name), ''), p_answers)
  returning id into new_id;
  return new_id;
end;
$$;
revoke all on function public.submit_reading_request(text,text,jsonb) from public;
grant execute on function public.submit_reading_request(text,text,jsonb) to anon, authenticated;

-- L'iscrizione newsletter pubblica non può auto-confermarsi né iscriversi
-- alla lista riservata Maggese.
revoke insert on public.newsletter_subscribers from anon, authenticated;
create or replace function public.subscribe_newsletter(p_email text)
returns uuid
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare new_id uuid;
begin
  if p_email is null or length(trim(p_email)) < 5 or length(trim(p_email)) > 320
     or position('@' in p_email) < 2 then
    raise exception 'Indirizzo email non valido';
  end if;
  insert into public.newsletter_subscribers(email, list_type, confirmed_at)
  values (lower(trim(p_email)), 'general', null)
  on conflict (email) do update
    set list_type = 'general'
    where newsletter_subscribers.list_type = 'general'
  returning id into new_id;
  if new_id is null then
    raise exception 'Indirizzo già presente in una lista riservata';
  end if;
  return new_id;
end;
$$;
revoke all on function public.subscribe_newsletter(text) from public;
grant execute on function public.subscribe_newsletter(text) to anon, authenticated;

-- Le richieste di iscrizione agli incontri passano da una funzione che
-- controlla pubblicazione, apertura/chiusura e capienza. Non verifica pagamenti.
revoke insert on public.event_registrations from anon, authenticated;
create or replace function public.register_for_event(
  p_event_id uuid,
  p_name text,
  p_email text
) returns table(registration_id uuid, registration_state public.registration_status)
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare ev public.events%rowtype;
declare occupied integer;
declare new_state public.registration_status;
declare new_id uuid;
begin
  if p_name is null or length(trim(p_name)) < 2 or length(trim(p_name)) > 160 then
    raise exception 'Nome non valido';
  end if;
  if p_email is null or length(trim(p_email)) < 5 or length(trim(p_email)) > 320
     or position('@' in p_email) < 2 then
    raise exception 'Indirizzo email non valido';
  end if;

  perform pg_advisory_xact_lock(hashtext(p_event_id::text));
  select * into ev from public.events
    where id = p_event_id and status = 'published'
    for update;
  if not found then raise exception 'Incontro non disponibile'; end if;
  if ev.registration_mode = 'none' then raise exception 'Iscrizioni non previste'; end if;
  if ev.registration_opens_at is not null and now() < ev.registration_opens_at then
    raise exception 'Iscrizioni non ancora aperte';
  end if;
  if ev.registration_closes_at is not null and now() > ev.registration_closes_at then
    raise exception 'Iscrizioni chiuse';
  end if;

  if ev.capacity is null then
    new_state := 'pending';
  else
    select count(*) into occupied from public.event_registrations
      where event_id = p_event_id and status in ('pending','confirmed');
    new_state := case when occupied < ev.capacity then 'pending' else 'waitlisted' end;
  end if;

  insert into public.event_registrations(event_id, profile_id, name, email, status)
  values (p_event_id, auth.uid(), trim(p_name), lower(trim(p_email)), new_state)
  returning id into new_id;

  return query select new_id, new_state;
end;
$$;
revoke all on function public.register_for_event(uuid,text,text) from public;
grant execute on function public.register_for_event(uuid,text,text) to anon, authenticated;

-- Evita che un utente autenticato inserisca una partecipazione per un altro profilo.
drop policy if exists "users request own participation" on public.activity_participation;
create policy "users request own participation" on public.activity_participation
  for insert to authenticated
  with check (profile_id = auth.uid() and status = 'pending' and source = 'self_report');

-- Gli amministratori gestiscono il profilo; i visitatori possono modificare
-- solo nome visualizzato e anno di nascita attraverso i permessi a colonne già concessi.
