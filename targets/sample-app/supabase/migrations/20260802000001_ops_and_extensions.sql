-- Second-release schema: a quotes table whose old column was dropped, a reminders queue, an ops schema that the Data API
-- exposes, and extensions and realtime settings a production project would not want. Every value is synthetic.

create table public.quotes (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  legacy_grade text,
  sort_order integer not null default 0
);
create index quotes_tenant_id_idx on public.quotes (tenant_id);
alter table public.quotes enable row level security;
create policy quotes_tenant_isolation on public.quotes for all using (tenant_id = public.current_tenant_id());

-- PLANT: the contract step lands while lib/quotes/list-quotes.ts still selects the dropped column by name.
alter table public.quotes drop column legacy_grade;

create table public.reminders (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  recipient text not null,
  sent_at timestamptz
);
create index reminders_tenant_id_idx on public.reminders (tenant_id);
alter table public.reminders enable row level security;
create policy reminders_tenant_isolation on public.reminders for all using (tenant_id = public.current_tenant_id());

create table public.documents (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  title text,
  body text,
  internal_notes text
);
create index documents_tenant_id_idx on public.documents (tenant_id);
alter table public.documents enable row level security;
create policy documents_tenant_isolation on public.documents for all using (tenant_id = public.current_tenant_id());

-- PLANT: a schema outside public that config.toml lists under [api] schemas, so the Data API serves it.
create schema if not exists internal_ops;
create table internal_ops.job_queue (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null,
  kind text not null
);
alter table internal_ops.job_queue enable row level security;
create policy job_queue_tenant_read on internal_ops.job_queue for select to authenticated using (tenant_id = public.current_tenant_id());

-- PLANT: pg_graphql installed with the introspection surface on, and pg_net (a server-side HTTP client) enabled.
create extension if not exists pg_graphql;
create extension if not exists pg_net with schema extensions;

-- PLANT: realtime authorization switched off, so any subscriber may join any channel.
alter table realtime.messages disable row level security;
