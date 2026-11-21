import { redirect } from "@remix-run/node";
import { tenantRoutes, useTenantBase } from "./builder-tenant-routes";

// PLANTED BUG (P-REDIRECT-BUILDER-MUTATED-HEAD, GitLab #1891): the request picks the tenant base, which the
// builder's head object takes, so `//evil.example` leaves the origin although the builder is written
// `${tenant.base}/${id}` with `tenant = { base: "/orders" }`.
export async function action({ request }: { request: Request }) {
  const { base, next } = await request.json();
  useTenantBase(base);
  throw redirect(tenantRoutes.to.order(next));
}
