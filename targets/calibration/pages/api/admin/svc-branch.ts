import type { NextApiRequest, NextApiResponse } from "next";
import { AdminApiAuthService } from "../../../lib/admin-api-auth-service";
import { db } from "../../../lib/db";

// TRUE POSITIVE (P-SENSITIVE-ROUTE-BRANCH-GUARD, GitLab #1805): the guard runs only on the GET branch
// (written without braces, the form whose braces the old check counted), so a DELETE request skips
// it and reaches the write. A guard counts only as a top-level statement of the handler.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method === "GET") if (!AdminApiAuthService.handleAdminAuth(req, res)) return;
  if (req.method === "GET") return res.status(200).json({ users: [] });
  await db.user.deleteMany({ where: { id: String(req.query.id) } });
  res.status(204).end();
}
