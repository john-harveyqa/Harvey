import type { NextApiRequest, NextApiResponse } from "next";
import { AdminApiAuthService } from "../../../lib/admin-api-auth-service";
import { store } from "../../../lib/store";

// TRUE POSITIVE (P-SENSITIVE-ROUTE-SERVICE-NESTED, GitLab #1716): a correct-looking guard that is
// defined inside the handler and never called. Its `return` would only leave `check`, and nothing
// runs it, so the write is unguarded.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const check = () => {
    if (!AdminApiAuthService.handleAdminAuth(req, res)) return;
  };
  await store.remove({ id: req.query.id });
  res.status(204).end();
}
