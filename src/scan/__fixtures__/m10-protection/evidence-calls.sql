-- GitLab #3099 (the fallback the operator ruled for review finding 164-R5-1): the functions of the database's own that the
-- objects planted one at a time by src/pii-protection-review-evidence.pg.test.ts ("objects that call the database's own
-- functions") call. Applied on top of evidence.sql. No function a text calls is read, so what each helper does is there
-- only to show it makes no difference: a helper that compares the user, one that reads a request header, one that checks
-- only the role, a constant, same-named functions in two schemas, overloads with a defaulted argument (164-R5-1) and quoted
-- mixed-case names. The one definer helper in an API-exposed schema (app.current_tenant()) compares the user itself.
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
