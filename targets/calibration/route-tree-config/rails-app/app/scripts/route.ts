// Imports helper.ts in an app/ folder with no Next.js evidence (P-SECRET-ROUTE-CONFIG-APP-ROUTER-MODULE-NOCONFIG-LOW, GitLab #1993).
import { AUDIT_DATABASE_URL } from "./helper";

export async function GET(): Promise<Response> {
  return Response.json({ configured: AUDIT_DATABASE_URL.length > 0 });
}
