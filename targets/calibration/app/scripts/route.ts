// TRUE POSITIVE (P-SECRET-ROUTE-TREE-SEGMENT, GitLab #1871): a committed database credential in an
// App Router route whose URL segment is `scripts`. The shared shipping-path classifier reads a
// `scripts/` folder as dev tooling, but this file is served at /scripts by its path, so the secret
// ships with the application and must read at full severity, not the non-shipping Low. FAKE value.
import { AUDIT_DATABASE_URL } from "./helper"; // GitLab #1993: bundles app/scripts/helper.ts (P-SECRET-ROUTE-CONFIG-APP-ROUTER-MODULE)
const REPORTS_DATABASE_URL = "postgresql://reports_reader:Rq7vLx2mWp9sKd4@reports-db.internal:5432/reports";

export async function GET() {
  return Response.json({ configured: REPORTS_DATABASE_URL.length > 0 && AUDIT_DATABASE_URL.length > 0 });
}
