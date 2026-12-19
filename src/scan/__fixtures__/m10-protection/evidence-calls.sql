-- GitLab #3099: the functions of the database's own that the objects planted one at a time by
-- src/pii-protection-review-evidence.pg.test.ts ("objects that call a function of the database's own") call. Applied on top
-- of evidence.sql. Only a policy or view follows a call, and only to the function pg_depend records for it, when exactly
-- one function in the database has its name, none in pg_catalog, and its body is readable and reads no value the caller
-- controls. A function body follows nothing. The same-named pairs, overloads (164-R5-1) and the helper named like a
-- pg_catalog function below are never followed, whatever they do; the unique helpers at the end are, from a policy or view.
-- The one definer helper in an API-exposed schema (app.current_tenant()) compares the user itself.
create schema private;
create schema "Private";
create function app.current_tenant() returns uuid language sql stable security definer as $$ select tenant_id from app.patients where owner_id = auth.uid() $$;
create function app.current_tenant(p_fallback uuid) returns uuid language sql stable as $$ select coalesce((current_setting('request.headers', true)::json ->> 'x-tenant-id')::uuid, p_fallback) $$;
create function app.n_is_owner(p_owner uuid, p_user uuid) returns boolean language sql stable as $$ select p_owner = p_user $$;
create function private.current_tenant() returns uuid language sql stable security definer as $$ select tenant_id from app.patients where owner_id = auth.uid() $$;
create function private.default_org() returns uuid language sql immutable as $$ select '00000000-0000-0000-0000-000000000001'::uuid $$;
create function app.default_org(p_org uuid) returns uuid language sql stable as $$ select case when auth.role() = 'service_role' then p_org end $$;
create function private.staff() returns boolean language sql stable as $$ select current_user = 'authenticated' $$;
create function app.staff() returns boolean language sql stable as $$ select exists (select 1 from app.team_user where user_id = auth.uid()) $$;
create function app.who() returns boolean language sql stable as $$ select current_user = 'authenticated' $$;
create function app.who(p_owner uuid) returns boolean language sql stable as $$ select p_owner = auth.uid() $$;
-- 164-R5-1: PostgreSQL runs the two-parameter overload for a one-argument call (the second has a default).
create function private.gate(p_owner uuid, p_strict boolean default true) returns boolean language sql stable as $$ select p_owner = auth.uid() $$;
create function private.gate(p_role text) returns boolean language sql stable as $$ select p_role = 'authenticated' $$;
create function private.chk(p_owner uuid, p_strict boolean default true) returns boolean language sql stable as $$ select auth.role() = 'authenticated' $$;
create function private.chk(p_user text) returns boolean language sql stable as $$ select p_user = auth.uid()::text $$;
-- 164-S5-1: quoted names are compared as written. Only the mixed-case spellings exist, so a reader that folded them to lower
-- case would find no function of that name, take the call for a built-in, and judge the body without it.
create function private."Audit"() returns boolean language sql stable as $$ select exists (select 1 from app.team_user where user_id = auth.uid()) $$;
create function "Private".audit() returns boolean language sql stable as $$ select current_user = 'authenticated' $$;
-- Unique names (followed, one level, on their own text). A lookup that compares the user itself (the sample's
-- current_tenant_id() shape), and bodies that are nothing but the caller's value (GitLab #3131's shape).
create function private.tenant_of_user() returns uuid language sql stable security definer as $$ select tenant_id from app.patients where owner_id = (select auth.uid()) $$;
create function private.jwt_tenant() returns uuid language sql stable as $$ select ((auth.jwt() -> 'app_metadata') ->> 'tenant_id')::uuid $$;
create function private.me() returns uuid language plpgsql stable as $$ begin return auth.uid(); end $$;
-- Unique names that add no caller check: the role claim, a user_metadata claim, the user id beside a FROM, a parameter.
create function private.my_role() returns text language sql stable as $$ select auth.jwt() ->> 'role' $$;
create function private.my_meta_tenant() returns uuid language sql stable as $$ select ((auth.jwt() -> 'user_metadata') ->> 'tenant_id')::uuid $$;
create function private.me_logged() returns uuid language sql stable as $$ select auth.uid() from app.team_user limit 1 $$;
-- Not followed though unique in its schemas: pg_catalog has a function of the same name; and a SQL-standard body.
create function private.age() returns uuid language sql stable security definer as $$ select tenant_id from app.patients where owner_id = auth.uid() $$;
create function private.atomic_tenant() returns uuid language sql stable begin atomic select tenant_id from app.patients where owner_id = auth.uid(); end;
-- 164-R6-1: unique functions named like a table, a CTE and an alias column list a definer body writes with a column list
-- (`insert into audit_access(who)`, `with mine(id) as`, `as cur(a, b)`), each comparing the user. The body calls none.
create table app.audit_access (who uuid);
create function private.audit_access() returns boolean language sql stable as $$ select exists (select 1 from app.team_user where user_id = auth.uid()) $$;
create function private.mine() returns boolean language sql stable as $$ select exists (select 1 from app.team_user where user_id = auth.uid()) $$;
create function private.cur() returns boolean language sql stable as $$ select exists (select 1 from app.team_user where user_id = auth.uid()) $$;
-- 164-S6-1: unique helpers that compare the user and also read a value the caller controls.
create function private.allowed(o uuid) returns boolean language sql stable as $$ select o = auth.uid() or (current_setting('request.headers', true)::json ->> 'x-admin') = 'yes' $$;
create function private.allowed_setting(o uuid) returns boolean language sql stable as $$ select o = auth.uid() or current_setting('app.bypass', true) = 'on' $$;
create function private.allowed_metadata(o uuid) returns boolean language sql stable as $$ select o = auth.uid() or ((auth.jwt() -> 'user_metadata') ->> 'admin') = 'yes' $$;
-- 164-R6-2 / 164-S6-2: names PostgreSQL resolves differently from a naive reading. ÉTAT is stored as État (only A to Z are
-- folded); U&"\0075audit" is uaudit; a name over 63 bytes is cut to 63. Each ignores its argument.
create function private.ÉTAT(u uuid) returns uuid language sql stable as $$ select '00000000-0000-0000-0000-000000000000'::uuid $$;
create function private.uaudit(u uuid) returns uuid language sql stable as $$ select '00000000-0000-0000-0000-000000000000'::uuid $$;
create function private.a_name_of_exactly_sixty_three_bytes_used_to_show_truncation_xyz(u uuid) returns uuid language sql stable as $$ select '00000000-0000-0000-0000-000000000000'::uuid $$;
