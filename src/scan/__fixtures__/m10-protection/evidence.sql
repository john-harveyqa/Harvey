-- GitLab #3099: the M10 protection checks' answer key, applied to a fresh PostgreSQL (PGlite in the pg-controls lane,
-- src/pii-protection-review-evidence.pg.test.ts; the real server in the opt-in src/pii-protection-review.postgres.test.ts).
-- Every planted object says what it is: a name starting p_ (or a bucket p-) is a positive the check must flag, n_ (n-) a
-- negative it must clear. No value in it is real. app.patients holds the classified columns (email, ssn).
create role anon nologin;
create role authenticated nologin;
create schema auth;
create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;
create function auth.role() returns text language sql stable as $$ select current_setting('request.jwt.claim.role', true) $$;
create function auth.jwt() returns jsonb language sql stable as $$ select coalesce(nullif(current_setting('request.jwt.claims', true), ''), '{}')::jsonb $$;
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
create function storage.foldername(name text) returns text[] language sql immutable as $$ select pg_catalog.string_to_array(name, '/') $$;
alter table storage.buckets enable row level security;
alter table storage.objects enable row level security;
insert into storage.buckets (id, name, public) values ('p-avatars', 'p-avatars', true), ('n-private', 'n-private', false), ('p-exports', 'p-exports', false);
create policy p_exports_read_anon on storage.objects for select to anon using (bucket_id = 'p-exports');
create policy n_private_read_own on storage.objects for select to anon using (bucket_id = 'n-private' and owner = auth.uid());
create policy n_private_upload on storage.objects for insert to authenticated with check (bucket_id = 'n-private');

-- PR 164 review round 1 (164-R1-1, 164-R1-4, 164-R1-5). A schema the product allowlist names but the API does not serve.
create schema internal;
grant usage on schema internal to anon, authenticated;
-- Not callable as an RPC: a trigger function (PostgreSQL refuses a direct call) and a definer helper outside the API schemas.
create function app.n_handle_new_user() returns trigger language plpgsql security definer as $$
begin
  insert into app.patients (id, tenant_id, email) values (new.id, new.id, new.email);
  return new;
end $$;
create function internal.n_lookup_internal(p_email text) returns setof app.patients language sql stable security definer as $$ select * from app.patients where email = p_email $$;
-- Checks that do not identify the caller: the owner's current_user inside a definer body, a mention in a comment, a
-- signed-in test that compares nothing.
create function app.p_dump_current_user() returns setof app.patients language sql stable security definer as $$ select * from app.patients where current_user is not null $$;
create function app.p_dump_commented() returns setof app.patients language plpgsql stable security definer as $$
begin
  -- the caller is checked with auth.uid() elsewhere
  return query select * from app.patients;
end $$;
create function app.p_dump_signed_in() returns setof app.patients language plpgsql stable security definer as $$
begin
  if auth.uid() is null then raise exception 'sign in first'; end if;
  return query select * from app.patients;
end $$;
-- Policies that read only a role, or a setting beside a role, and one that compares the subject claim.
create policy p_patients_claims_role on app.patients for select to authenticated using ((current_setting('request.jwt.claims', true)::json ->> 'role') = 'authenticated');
create policy p_patients_db_role on app.patients for select to authenticated using (current_user = 'authenticated');
create policy p_patients_setting_and_role on app.patients for delete to authenticated using (tenant_id::text = current_setting('app.tenant', true) and current_user <> 'anon');
create policy n_patients_sub_claim on app.patients for select to authenticated using (owner_id = (current_setting('request.jwt.claims', true)::json ->> 'sub')::uuid);
-- Nested views: an owner-rights view over a security_invoker view of the classified table, two and three levels deep.
create view app.n_inner_invoker with (security_invoker = true) as select id, email from app.patients;
create view app.n_mid_invoker with (security_invoker = true) as select id, email from app.n_inner_invoker;
create view app.p_outer_two as select id, email from app.n_inner_invoker;
grant select on app.p_outer_two to anon;
create view app.p_outer_three as select id, email from app.n_mid_invoker;
grant select on app.p_outer_three to anon;

-- PR 164 review round 2 (164-R2-1): ordinary caller checks written other ways, each cleared (n_), and a user_metadata claim,
-- which the user can edit, flagged (p_).
create table app.team_user (user_id uuid, team_id uuid);
create policy n_patients_team on app.patients for select to authenticated using (auth.uid() in (select tu.user_id from app.team_user tu where tu.team_id = tenant_id));
create policy n_patients_team_initplan on app.patients for select to authenticated using ((select auth.uid()) in (select user_id from app.team_user));
create policy n_patients_not_distinct on app.patients for select to authenticated using (owner_id is not distinct from auth.uid());
create policy n_patients_app_metadata on app.patients for select to authenticated using (tenant_id = ((auth.jwt() -> 'app_metadata') ->> 'tenant_id')::uuid);
create function app.n_dump_into() returns setof app.patients language plpgsql stable security definer as $$
declare v_uid uuid;
begin
  select auth.uid() into v_uid;
  return query select * from app.patients where owner_id = v_uid;
end $$;
create function app.n_dump_default() returns setof app.patients language plpgsql stable security definer as $$
declare v_uid uuid default auth.uid();
begin
  return query select * from app.patients where owner_id = v_uid;
end $$;
create function app.n_dump_assign() returns setof app.patients language plpgsql stable security definer as $$
declare v_uid uuid;
begin
  v_uid := auth.uid();
  return query select * from app.patients where owner_id = v_uid;
end $$;
create function app.n_dump_app_metadata() returns setof app.patients language sql stable security definer as $$ select * from app.patients where tenant_id = ((auth.jwt() -> 'app_metadata') ->> 'tenant_id')::uuid $$;
create function app.n_dump_member() returns setof app.patients language sql stable security definer as $$ select * from app.patients where auth.uid() in (select user_id from app.team_user) $$;
create function app.n_is_owner(p_owner uuid, p_user uuid) returns boolean language sql stable as $$ select p_owner = p_user $$;
create function app.n_dump_via_helper() returns setof app.patients language sql stable security definer as $$ select * from app.patients where app.n_is_owner(owner_id, auth.uid()) $$;
create function app.n_guarded_read(p_owner uuid) returns setof app.patients language plpgsql stable security definer as $$
begin
  if p_owner <> auth.uid() then raise exception 'not yours'; end if;
  return query select * from app.patients where owner_id = p_owner;
end $$;
create function app.p_dump_user_metadata() returns setof app.patients language sql stable security definer as $$ select * from app.patients where tenant_id = ((auth.jwt() -> 'user_metadata') ->> 'tenant_id')::uuid $$;

-- PR 164 review round 3 (164-R3-1): the forms PostgreSQL stores for a select-wrapped claim (`( SELECT auth.jwt() AS jwt)`,
-- the form Supabase's initplan lint asks for), a built-in call around the operand (lower, coalesce) and `(select auth.uid())`:
-- each cleared (n_); a user_metadata claim through the same wrapper flagged (p_).
create view app.n_view_jwt_sub as select id, email from app.patients where owner_id = ((select auth.jwt()) ->> 'sub')::uuid;
grant select on app.n_view_jwt_sub to anon;
create view app.p_view_jwt_user_metadata as select id, email from app.patients where tenant_id = (((select auth.jwt()) -> 'user_metadata') ->> 'tenant_id')::uuid;
grant select on app.p_view_jwt_user_metadata to anon;
create policy n_patients_jwt_email on app.patients for select to authenticated using (email = ((select auth.jwt()) ->> 'email'));
create policy n_patients_claims_wrapped on app.patients for select to authenticated using (owner_id = ((select current_setting('request.jwt.claims', true))::jsonb ->> 'sub')::uuid);
create policy n_patients_lower_email on app.patients for select to authenticated using (lower(email) = lower(auth.jwt() ->> 'email'));
create policy n_patients_coalesce on app.patients for select to authenticated using (coalesce(auth.uid(), '00000000-0000-0000-0000-000000000000'::uuid) = owner_id);
create policy n_patients_select_uid on app.patients for select to authenticated using (owner_id = (select auth.uid()));
create function app.n_dump_lower_email() returns setof app.patients language sql stable security definer as $$ select * from app.patients where lower(email) = lower(auth.jwt() ->> 'email') $$;
create policy n_tenant_files on storage.objects for select using (bucket_id = 'n-private' and (storage.foldername(name))[1] = (((select auth.jwt()) -> 'app_metadata') ->> 'tenant_id'));

-- PR 164 review round 4 (164-R4-1): a call is judged by the function the catalog records for it, never by another function
-- of the same name. Beside each helper in a schema the run does not audit (private) sits an unrelated same-named function in
-- the audited schema (app): one that reads a request header, one that checks only the role, one that does compare the user.
create schema private;
create function private.current_tenant() returns uuid language sql stable security definer as $$ select tenant_id from app.patients where owner_id = auth.uid() $$;
create function app.current_tenant(p_fallback uuid) returns uuid language sql stable as $$ select coalesce((current_setting('request.headers', true)::json ->> 'x-tenant-id')::uuid, p_fallback) $$;
create policy n_patients_private_tenant on app.patients for select to authenticated using (tenant_id = private.current_tenant());
-- The same function in USING and WITH CHECK: pg_depend names it twice, and it is still the one function.
create policy n_patients_tenant_write on app.patients for update to authenticated using (tenant_id = private.current_tenant()) with check (tenant_id = private.current_tenant());
create function private.default_org() returns uuid language sql immutable as $$ select '00000000-0000-0000-0000-000000000001'::uuid $$;
create function app.default_org(p_org uuid) returns uuid language sql stable as $$ select case when auth.role() = 'service_role' then p_org end $$;
create policy n_patients_default_org on app.patients for select to authenticated using (tenant_id = private.default_org());
create function private.staff() returns boolean language sql stable as $$ select current_user = 'authenticated' $$;
create function app.staff() returns boolean language sql stable as $$ select exists (select 1 from app.team_user where user_id = auth.uid()) $$;
create policy p_patients_private_staff on app.patients for select to authenticated using (private.staff());
create view app.p_view_private_staff as select id, email from app.patients where private.staff();
grant select on app.p_view_private_staff to anon;
-- Overloads: each call is the one taking its number of arguments.
create function private.gate() returns boolean language sql stable as $$ select auth.role() = 'authenticated' $$;
create function private.gate(p_owner uuid) returns boolean language sql stable as $$ select p_owner = auth.uid() $$;
create policy p_patients_gate_role on app.patients for select to authenticated using (private.gate());
create policy n_patients_gate_owner on app.patients for select to authenticated using (private.gate(owner_id));
create function app.who() returns boolean language sql stable as $$ select current_user = 'authenticated' $$;
create function app.who(p_owner uuid) returns boolean language sql stable as $$ select p_owner = auth.uid() $$;
create function app.p_dump_who() returns setof app.patients language sql stable security definer as $$ select * from app.patients where app.who() $$;
-- A definer body calling a helper outside the audited schemas by its qualified name: read by that name, so it clears.
create function app.n_dump_private_tenant() returns setof app.patients language sql stable security definer as $$ select * from app.patients where tenant_id = private.current_tenant() $$;
