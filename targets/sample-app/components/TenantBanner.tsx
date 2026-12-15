"use client";

export const tenantClient = {
  tenantId: "tenant_acme-prod-4821",
  label: "Acme Marine Services",
};

export default function TenantBanner() {
  return <p>{tenantClient.label}</p>;
}
