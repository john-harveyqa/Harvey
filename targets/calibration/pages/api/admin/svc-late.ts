import type { NextApiRequest, NextApiResponse } from "next";
import { AdminApiAuthService } from "../../../lib/admin-api-auth-service";
import { queue } from "../../../lib/queue";

// TRUE POSITIVE (P-SENSITIVE-ROUTE-SERVICE-LATE, GitLab #1716): the guard is correct but runs after
// the side effect, so the job is already enqueued when an unauthorized caller is turned away.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  await queue.enqueue({ job: "replay" });
  if (!AdminApiAuthService.handleAdminAuth(req, res)) return;
  res.status(202).json({ queued: true });
}
