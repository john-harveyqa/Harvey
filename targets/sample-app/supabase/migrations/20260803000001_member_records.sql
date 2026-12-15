-- Member records and admin metrics. Every column is a synthetic placeholder; the table exists so the data-classification
-- pass has one column of each sensitive kind to find.

create table public.admin_metrics (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  value numeric not null default 0
);
alter table public.admin_metrics enable row level security;

create table public.member_records (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.tenants (id) on delete cascade,
  age integer,
  api_key text,
  access_token text,
  iban text,
  fingerprint text,
  blood_type text,
  salary numeric,
  wallet_address text,
  device_id text,
  driver_license text,
  fax text,
  genome text,
  latitude double precision,
  health_plan text,
  ip_address text,
  maiden_name text,
  medical_record_number text,
  nationality text,
  national_id text,
  passport text,
  photo_url text,
  pin_block text,
  political_party text,
  security_question text,
  gender text,
  tax_id text,
  mag_stripe text,
  username text,
  license_plate text
);
create index member_records_tenant_id_idx on public.member_records (tenant_id);
alter table public.member_records enable row level security;
create policy member_records_tenant_isolation on public.member_records for all using (tenant_id = (select public.current_tenant_id()));
