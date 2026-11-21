-- vuln-seam-app schema. The seams under app/api are the fixture's point (they need only a booted
-- Next app), but the M2 live stand-up also provisions a local Supabase and seeds two tenants, so we
-- ship a minimal but real two-tenant, RLS-scoped schema for the introspection-driven seed to bind to
-- and for the Tier-1 PostgREST cross-tenant matrix to have a surface. No planted RLS bug here — the
-- planted vulnerabilities live in the seam routes, enumerated in the answer key.

create table public.tenants (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  created_at timestamptz not null default now()
);

-- #1278: `role` carries a THREE-value CHECK allow-list on purpose. resolveGuestSurface
-- (src/pentest/guest-probe.ts) refuses to invent a third principal — it needs the schema to
-- enumerate a legal role the two-tenant seed did not already use for its admin and member, and a
-- column with no allow-list is a disclosed not-applicable. Without a third value here the guest
-- seeding block in live-standup.ts is unreachable, which is how it shipped never having executed as
-- written. 'guest' is the value; the seed uses 'admin' (A) and 'member' (B).
create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  email text,
  role text not null default 'member' check (role in ('admin', 'member', 'guest')),
  created_at timestamptz not null default now()
);

create table public.documents (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  title text not null,
  body text,
  created_at timestamptz not null default now()
);

alter table public.tenants enable row level security;
alter table public.profiles enable row level security;
alter table public.documents enable row level security;

-- GitLab #1580: the caller's tenant, read through a SECURITY DEFINER function. A policy on
-- public.profiles that selects from public.profiles re-enters its own policy, and Postgres refuses
-- the read with 42P17 "infinite recursion detected in policy for relation profiles": every
-- authenticated read of profiles and documents failed, so the live Tier-1 matrix and guest probe had
-- nothing to compare. The function runs as its owner, which bypasses RLS on profiles, so the lookup
-- does not recurse. It lives in a schema PostgREST does not expose, so it is no RPC, and only
-- `authenticated` may run it; the policies are scoped `to authenticated` to match, so an anon read
-- still finds no applicable policy and returns no rows rather than a permission error.
create schema private;
grant usage on schema private to authenticated;

create function private.current_tenant_id() returns uuid
  language sql stable security definer set search_path = ''
  as $$ select tenant_id from public.profiles where id = auth.uid() $$;

revoke execute on function private.current_tenant_id() from public;
grant execute on function private.current_tenant_id() to authenticated;

-- Tenant-scoped policies keyed on the caller's profile row (the standard multi-tenant shape).
create policy tenants_self on public.tenants for select to authenticated
  using (id = private.current_tenant_id());

create policy profiles_same_tenant on public.profiles for select to authenticated
  using (tenant_id = private.current_tenant_id());

create policy documents_same_tenant on public.documents for all to authenticated
  using (tenant_id = private.current_tenant_id())
  with check (tenant_id = private.current_tenant_id());

-- GitLab #1580: Realtime streams postgres_changes only for a table in the supabase_realtime
-- publication. Without this the service refused every subscription, so the Realtime probe could only
-- ever read NOT ASSESSED on this fixture.
alter publication supabase_realtime add table public.documents;
