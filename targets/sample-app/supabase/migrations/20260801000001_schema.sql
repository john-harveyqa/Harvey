-- Tideboard schema: tenants, their people, and the work and billing records they own.

create table public.tenants (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  created_at timestamptz not null default now()
);

create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  email text,
  full_name text,
  date_of_birth date,
  phone text,
  home_address text,
  bio text,
  password_hash text,
  stripe_customer_id text,
  role text not null default 'member' check (role in ('owner', 'admin', 'member')),
  created_at timestamptz not null default now()
);

create table public.projects (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  name text not null,
  archived boolean not null default false,
  created_at timestamptz not null default now()
);

create table public.tasks (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  project_id uuid not null references public.projects (id) on delete cascade,
  title text not null,
  status text not null default 'open',
  archived boolean not null default false,
  created_at timestamptz not null default now()
);

create table public.invoices (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  amount_cents bigint not null,
  status text not null default 'open',
  created_at timestamptz not null default now()
);

create table public.orders (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  total_cents bigint not null,
  status text not null default 'new'
);

create table public.subscriptions (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid references public.tenants (id) on delete cascade,
  customer_id text,
  customer_ref text,
  status text not null default 'active'
);

create table public.counters (
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  name text not null,
  value bigint not null default 0,
  primary key (tenant_id, name)
);

create table public.budgets (
  tenant_id uuid primary key references public.tenants (id) on delete cascade,
  remaining_cents bigint not null default 0
);

create table public.batches (
  id uuid primary key default gen_random_uuid(),
  label text not null
);

create table public.contacts (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  external_ref text not null
);

create table public.webhook_events (
  event_id text primary key,
  kind text,
  received_at bigint
);

create table public.sessions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null
);

-- Written by the app for every sensitive action. Never given row-level security.
create table public.audit_logs (
  id uuid primary key default gen_random_uuid(),
  action text not null,
  actor uuid,
  detail text,
  created_at timestamptz not null default now()
);

create table public.employee_health (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  profile_id uuid not null references public.profiles (id) on delete cascade,
  diagnosis text,
  medication text,
  insurance_member_id text
);

create table public.payment_methods (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  card_number text,
  card_expiry text,
  card_cvv text
);

create table public.newsletter_subscribers (
  id uuid primary key default gen_random_uuid(),
  email text not null unique,
  subscribed_at timestamptz not null default now()
);

create table public.device_pings (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id),
  emitted_at timestamptz not null default now(),
  payload jsonb
);

create table public.support_tickets (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  subject text not null,
  requester_email text,
  customer_ssn text
);

create table public.billing_exports (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  file_path text not null
);

create table public.comments (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  content text not null
);

create table public.messages (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  conversation_id uuid not null,
  body text
);
