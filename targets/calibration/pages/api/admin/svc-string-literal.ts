import type { NextApiRequest, NextApiResponse } from "next";
import { AdminApiAuthService } from "../../../lib/admin-api-auth-service";
import { queue } from "../../../lib/queue";

// TRUE POSITIVE (P-SENSITIVE-ROUTE-STRING-GUARD, GitLab #1805): the guard exists only as text inside
// a template literal the route returns as documentation. Nothing calls it, so the purge is open.
// The detector reads the syntax tree, where a string is never a call.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const usage = `Protect this route with: if (!AdminApiAuthService.handleAdminAuth(req, res)) return;`;
  await queue.enqueue({ job: "purge-user", id: String(req.query.id) });
  res.status(200).json({ usage, service: AdminApiAuthService.name });
}
