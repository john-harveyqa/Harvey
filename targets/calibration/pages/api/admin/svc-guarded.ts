import type { NextApiRequest, NextApiResponse } from "next";
import { AdminApiAuthService } from "../../../lib/admin-api-auth-service";

// TRUE NEGATIVE (N-SENSITIVE-ROUTE-SERVICE-GUARD, GitLab #1716): the Langfuse
// web/src/pages/api/admin/* shape. The route's guard is a call on a service object whose falsy
// result is consumed and returns before any work, so leftover-auth's sensitive-route check must not
// call it unauthenticated.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!AdminApiAuthService.handleAdminAuth(req, res)) return;
  res.status(200).json({ keys: [] });
}
