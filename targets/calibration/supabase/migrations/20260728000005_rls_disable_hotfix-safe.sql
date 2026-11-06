-- N-RLS-DISABLE-REVERTED-INLINE-TWIN (NEGATIVE, GitLab #1090): the benign twin of
-- 20260728000003_rls_disable_hotfix.sql for "Migration disables RLS on a public table (static)".
-- Its own version so `supabase start` accepts the set; the pairing gate reads the name without the
-- version prefix.
--
-- A hotfix that was reverted before it shipped: the table is created protected, row security is
-- switched off for a backfill, and the SAME migration switches it back on, so the table's final
-- row-security state is enabled. checkMigrationRlsStatic resolves the last toggle per table across
-- every file it reads (resolveRlsState), so the disable statement here is read and discarded. A
-- rule that flagged every `disable row level security` would fire here and fail the gate.
create table public.backfill_staging (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null,
  payload text
);
alter table public.backfill_staging enable row level security;
alter table public.backfill_staging force row level security;
create policy backfill_staging_tenant_isolation on public.backfill_staging
  for all
  using (tenant_id = current_setting('app.current_tenant')::uuid);

alter table public.backfill_staging disable row level security;
-- backfill would run here, as the table owner, before the toggle is restored
alter table public.backfill_staging enable row level security;
