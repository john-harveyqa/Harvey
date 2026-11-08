import type { NextApiRequest, NextApiResponse } from "next";
import { AdminApiAuthService } from "../../../lib/admin-api-auth-service";
import { store } from "../../../lib/store";

// TRUE POSITIVE (P-SENSITIVE-ROUTE-SERVICE-SWALLOWED, GitLab #1716): the guard throws on a denial,
// but the surrounding catch only sets a flag nothing reads (a log-only or empty catch would also draw an M1EXC row and shift the dry-run's positional ids), so a denied caller falls through to the write. An assert
// guard counts only when its throw reaches the caller of the handler.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  let denied = false;
  try {
    await AdminApiAuthService.assertAdmin(req);
  } catch {
    denied = true;
  }
  await store.remove({ id: req.query.id });
  res.status(204).end();
}
