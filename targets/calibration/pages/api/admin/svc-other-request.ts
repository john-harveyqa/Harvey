import type { NextApiRequest, NextApiResponse } from "next";
import { AdminApiAuthService } from "../../../lib/admin-api-auth-service";
import { queue } from "../../../lib/queue";

// TRUE POSITIVE (P-SENSITIVE-ROUTE-OTHER-REQUEST, GitLab #1805): the real guard of svc-guarded.ts,
// asked about a request object the route built itself instead of the caller's. It always answers
// for that synthetic request, so the caller's own credentials are never checked.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const otherReq = { headers: { authorization: `Bearer ${process.env.ADMIN_API_KEY}` } };
  if (!AdminApiAuthService.handleAdminAuth(otherReq, res)) return;
  await queue.enqueue({ job: "purge-user", id: String(req.query.id) });
  res.status(204).end();
}
