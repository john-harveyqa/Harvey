import type { NextApiRequest, NextApiResponse } from "next";
import { AdminApiAuthService } from "../../../lib/admin-api-auth-service";

// TRUE POSITIVE (P-SENSITIVE-ROUTE-SERVICE-IGNORED, GitLab #1716): svc-guarded.ts with the denial
// thrown away. The call happens, nothing consumes its answer, so a failed check still serves the
// route. A name containing "Auth" is not a guard (#1701).
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  AdminApiAuthService.handleAdminAuth(req, res);
  res.status(200).json({ keys: [] });
}
