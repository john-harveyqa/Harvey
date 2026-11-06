-- N-MT-ISOLATION-COMPLETE-TWIN (NEGATIVE, GitLab #1090): the benign twin of
-- 20260726000002_owasp_mt_isolation.sql for two static checks. Its own version so `supabase start`
-- accepts the set; the pairing gate reads the name without the version prefix.
--
-- "Migration table without RLS (static)": the tenant table below gets ENABLE and FORCE row level
-- security and a tenant-scoped policy, the complete form of the sheet's recipe.
--
-- "Role with BYPASSRLS defeats row-level security (static)": the application role is created with
-- NOBYPASSRLS, the explicit opposite of the planted `bypassrls`. checkMigrationRlsBypass reads the
-- role statement and skips the nobypassrls spelling by name, so this is its stated boundary, not
-- a file it never reads.
create table public.mt_reports (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null,
  body text
);
alter table public.mt_reports enable row level security;
alter table public.mt_reports force row level security;
create policy mt_reports_tenant_isolation on public.mt_reports
  for all
  using (tenant_id = current_setting('app.current_tenant')::uuid);

create role mt_reporting_reader login nobypassrls;
grant select on public.mt_reports to mt_reporting_reader;
