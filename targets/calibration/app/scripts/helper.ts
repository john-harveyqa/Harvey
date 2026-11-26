// TRUE POSITIVE (P-SECRET-ROUTE-CONFIG-APP-ROUTER-MODULE, GitLab #1993): a non-convention module under
// the App Router app/ folder of the calibration root's Next.js project (next.config.js). The route
// beside it (app/scripts/route.ts) imports it, so Next.js bundles it into the deployed /scripts route
// although `scripts/` reads as dev tooling. FAKE value.

export const AUDIT_DATABASE_URL = "postgresql://audit_reader:Ls9cWb4nYt2rFk7@audit-db.internal:5432/audit";
