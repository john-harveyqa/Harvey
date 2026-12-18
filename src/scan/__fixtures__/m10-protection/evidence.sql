-- GitLab #3099: the M10 protection checks' answer key, applied to a fresh PostgreSQL (PGlite in the pg-controls lane,
-- src/pii-protection-review-evidence.pg.test.ts; the real server in the opt-in src/pii-protection-review.postgres.test.ts).
-- Every planted object says what it is: a name starting p_ (or a bucket p-) is a positive the check must flag, n_ (n-) a
-- negative it must clear. No value in it is real. app.patients holds the classified columns (email, ssn).
create role anon nologin;
create role authenticated nologin;
create schema auth;
create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;
create function auth.role() returns text language sql stable as $$ select current_setting('request.jwt.claim.role', true) $$;
create schema app;
grant usage on schema app, auth to anon, authenticated;

create table app.patients (id uuid primary key, tenant_id uuid not null, owner_id uuid, email text, ssn text);
alter table app.patients enable row level security;
grant select on app.patients to authenticated;
create table app.widgets (id int primary key, label text);
alter table app.widgets enable row level security;
grant select on app.widgets to anon, authenticated;
create function app.current_tenant() returns uuid language sql stable security definer as $$ select tenant_id from app.patients where owner_id = auth.uid() $$;

-- Views.
create view app.p_patient_directory as select id, email, ssn from app.patients;
grant select on app.p_patient_directory to anon;
create materialized view app.p_patient_snapshot as select id, ssn from app.patients;
grant select on app.p_patient_snapshot to authenticated;
create view app.n_patient_invoker with (security_invoker = true) as select id, email from app.patients;
grant select on app.n_patient_invoker to anon;
create view app.n_patient_mine as select id, email from app.patients where owner_id = auth.uid();
grant select on app.n_patient_mine to authenticated;
create view app.n_patient_internal as select id, ssn from app.patients;
create view app.n_widget_list as select id, label from app.widgets;
grant select on app.n_widget_list to anon;

-- Functions callable as RPCs (EXECUTE is granted to PUBLIC by default).
create function app.p_lookup_patient(p_email text) returns setof app.patients language plpgsql security definer as $$
begin
  return query select * from app.patients where email = p_email;
end $$;
create function app.p_run_report(q text) returns json language plpgsql security definer as $$
declare r json;
begin
  execute 'select json_agg(t) from (' || q || ') t' into r;
  return r;
end $$;
create function app.n_my_patient() returns setof app.patients language sql stable security definer as $$ select * from app.patients where owner_id = auth.uid() $$;
create function app.n_invoker_lookup(p_email text) returns setof app.patients language sql stable as $$ select * from app.patients where email = p_email $$;
create function app.n_internal_lookup(p_email text) returns setof app.patients language sql stable security definer as $$ select * from app.patients where email = p_email $$;
revoke execute on function app.n_internal_lookup(text) from public;
create function app.n_widget_count() returns bigint language sql stable security definer as $$ select count(*) from app.widgets $$;

-- Row policies on the classified table.
create policy n_patients_own on app.patients for select to authenticated using (owner_id = auth.uid());
create policy n_patients_tenant on app.patients for select to authenticated using (tenant_id = app.current_tenant());
create policy p_patients_header on app.patients for select to anon using (tenant_id::text = (current_setting('request.headers', true)::json ->> 'x-tenant-id'));
create policy p_patients_setting on app.patients for update to authenticated using (tenant_id::text = current_setting('app.tenant', true));
create policy p_patients_role on app.patients for select to authenticated using (auth.role() = 'authenticated');
create policy n_patients_insert_role on app.patients for insert to authenticated with check (auth.role() = 'authenticated');
create policy n_widgets_open on app.widgets for select using (true);

-- Supabase Storage, as its migrations create it (the columns the check reads).
create schema storage;
create table storage.buckets (id text primary key, name text not null, public boolean default false);
create table storage.objects (id uuid primary key, bucket_id text references storage.buckets (id), name text, owner uuid);
alter table storage.buckets enable row level security;
alter table storage.objects enable row level security;
insert into storage.buckets (id, name, public) values ('p-avatars', 'p-avatars', true), ('n-private', 'n-private', false), ('p-exports', 'p-exports', false);
create policy p_exports_read_anon on storage.objects for select to anon using (bucket_id = 'p-exports');
create policy n_private_read_own on storage.objects for select to anon using (bucket_id = 'n-private' and owner = auth.uid());
create policy n_private_upload on storage.objects for insert to authenticated with check (bucket_id = 'n-private');
