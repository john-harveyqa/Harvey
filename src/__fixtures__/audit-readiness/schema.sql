CREATE TABLE public.audit_people (
  id uuid PRIMARY KEY,
  email text,
  tenant_id uuid NOT NULL
);
