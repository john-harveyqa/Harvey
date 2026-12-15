-- Row-level security.

create function public.current_tenant_id() returns uuid
language sql stable security definer set search_path = ''
as $$ select tenant_id from public.profiles where id = (select auth.uid()) $$;

alter table public.tenants enable row level security;
alter table public.profiles enable row level security;
alter table public.projects enable row level security;
alter table public.tasks enable row level security;
alter table public.invoices enable row level security;
alter table public.orders enable row level security;
alter table public.subscriptions enable row level security;
alter table public.counters enable row level security;
alter table public.budgets enable row level security;
alter table public.contacts enable row level security;
alter table public.employee_health enable row level security;
alter table public.payment_methods enable row level security;
alter table public.newsletter_subscribers enable row level security;
alter table public.support_tickets enable row level security;
alter table public.billing_exports enable row level security;
alter table public.comments enable row level security;
alter table public.messages enable row level security;

create policy tenants_own on public.tenants for select
  using (id = (select public.current_tenant_id()));

-- Bare auth.uid(): re-evaluated for every row.
create policy profiles_select_self on public.profiles for select
  using (id = auth.uid());

-- Correct, tenant-scoped, with the function call wrapped so it runs once.
create policy projects_own_tenant on public.projects for all
  using (tenant_id = (select public.current_tenant_id()))
  with check (tenant_id = (select public.current_tenant_id()));

-- Readable by everyone: the read policy is `using (true)`.
create policy tasks_select_all on public.tasks for select using (true);
create policy tasks_write_own_tenant on public.tasks for insert
  with check (tenant_id = (select public.current_tenant_id()));

-- Checks that the caller is logged in, not which tenant they belong to.
create policy invoices_select_authenticated on public.invoices for select
  using (auth.role() = 'authenticated');

create policy orders_own_tenant on public.orders for select
  using (tenant_id = (select public.current_tenant_id()));
create policy subscriptions_own_tenant on public.subscriptions for select
  using (tenant_id = (select public.current_tenant_id()));
create policy counters_own_tenant on public.counters for select
  using (tenant_id = (select public.current_tenant_id()));
create policy budgets_own_tenant on public.budgets for select
  using (tenant_id = (select public.current_tenant_id()));
create policy contacts_own_tenant on public.contacts for select
  using (tenant_id = (select public.current_tenant_id()));
create policy payment_methods_own_tenant on public.payment_methods for select
  using (tenant_id = (select public.current_tenant_id()));
create policy support_tickets_own_tenant on public.support_tickets for select
  using (tenant_id = (select public.current_tenant_id()));
create policy comments_own_tenant on public.comments for select
  using (tenant_id = (select public.current_tenant_id()));
create policy messages_own_tenant on public.messages for select
  using (tenant_id = (select public.current_tenant_id()));
create policy billing_exports_own_tenant on public.billing_exports for select
  using (tenant_id = (select public.current_tenant_id()));

-- Health records readable by anyone.
create policy employee_health_select_all on public.employee_health for select using (true);

-- Subscriber emails readable by anyone holding the anon key.
create policy newsletter_subscribers_select_all on public.newsletter_subscribers for select using (true);

-- Writes are policed and nothing grants a read.
alter table public.device_pings enable row level security;
create policy device_pings_insert_own_tenant on public.device_pings
  for insert to authenticated with check (tenant_id = (select public.current_tenant_id()));
create policy device_pings_update_own_tenant on public.device_pings
  for update to authenticated using (tenant_id = (select public.current_tenant_id()));
create policy device_pings_delete_own_tenant on public.device_pings
  for delete to authenticated using (tenant_id = (select public.current_tenant_id()));
