import type { NextApiRequest, NextApiResponse } from "next";
import { cache } from "../../../lib/cache";
import { featureFlags } from "../../../lib/feature-flags";
import { db, Stats } from "../../../lib/stats";
import { queue } from "../../../lib/queue";

// TRUE POSITIVE (P-SENSITIVE-ROUTE-NAME-ONLY-GUARD, GitLab #1805): three checks whose method names
// hold an auth word, none of them an auth check. A feature flag, a row count and a cache-warm test
// decide nothing about the caller, so anyone reaches the purge. A name is not proof of a guard: the
// object must be imported from an authentication module and the call must take the request.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!featureFlags.adminDashboardEnabled()) return;
  if (!Stats.adminCount(db)) return;
  if (!cache.permissionsLoaded()) return;
  await queue.enqueue({ job: "purge-user", id: String(req.query.id) });
  res.status(204).end();
}
