import type { NextApiRequest, NextApiResponse } from "next";
import { logger } from "../../../lib/logger";
import { db, Seed } from "../../../lib/seed";
import { queue } from "../../../lib/queue";

// TRUE POSITIVE (P-SENSITIVE-ROUTE-VERB-ONLY-GUARD, GitLab #1805): the awaited assert/require/ensure
// verb shape, on objects that are not guards. Seeding an admin row and a log call named
// `requireAdmin` throw on neither an anonymous nor a non-admin caller, so the route is open.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  await Seed.ensureAdminExists(db);
  await logger.requireAdmin(req);
  await queue.enqueue({ job: "purge-user", id: String(req.query.id) });
  res.status(204).end();
}
