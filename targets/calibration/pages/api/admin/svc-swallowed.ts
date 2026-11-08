import type { NextApiRequest, NextApiResponse } from "next";
import { AdminApiAuthService } from "../../../lib/admin-api-auth-service";
import { store } from "../../../lib/store";

// TRUE POSITIVE (P-SENSITIVE-ROUTE-SERVICE-SWALLOWED, GitLab #1716): the guard throws on a denial,
// but the surrounding catch only logs, so a denied caller falls through to the write. An assert
// guard counts only when its throw reaches the caller of the handler.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    await AdminApiAuthService.assertAdmin(req);
  } catch (e) {
    console.log(e);
  }
  await store.remove({ id: req.query.id });
  res.status(204).end();
}
