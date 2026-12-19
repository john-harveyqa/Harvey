-- GitLab #3099: the functions of the database's own that the objects planted one at a time by
-- src/pii-protection-review-evidence.pg.test.ts ("objects that call a function of the database's own") call. Applied on top
-- of evidence.sql. A call is followed only when it is unambiguous (operator ruling 2026-12-18): exactly one function in the
-- database has its name, none in pg_catalog, and its body is readable. The same-named pairs, overloads (164-R5-1) and the
-- helper named like a pg_catalog function below are never followed, whatever they do; the unique helpers at the end are.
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
