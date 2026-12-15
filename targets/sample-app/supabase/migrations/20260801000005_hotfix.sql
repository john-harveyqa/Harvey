-- On-call hotfix: let the export backfill see every row. Never reverted.
alter table public.billing_exports disable row level security;
