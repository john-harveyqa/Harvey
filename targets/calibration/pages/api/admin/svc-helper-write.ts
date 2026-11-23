import type { NextApiRequest, NextApiResponse } from "next";
import { AdminApiAuthService } from "../../../lib/admin-api-auth-service";
import { resetDemoTenant } from "../../../lib/demo-tenant";

// TRUE POSITIVE (P-SENSITIVE-ROUTE-HELPER-WRITE, GitLab #1981): the guard is correct, but a helper
// imported from another module runs first. Its name carries no write verb, so the old method-name test
// did not see it; whatever it does, it does for every caller, signed in or not.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  await resetDemoTenant();
  if (!AdminApiAuthService.handleAdminAuth(req, res)) return;
  res.status(200).json({ reset: true });
}
