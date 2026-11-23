import type { NextApiRequest, NextApiResponse } from "next";
import { AdminApiAuthService } from "../../../lib/admin-api-auth-service";
import { resetDemoTenant } from "../../../lib/demo-tenant";

function allowedMethod(req: NextApiRequest): boolean {
  return req.method === "POST";
}

// TRUE NEGATIVE (N-SENSITIVE-ROUTE-HELPER-PURE, GitLab #1981): twin of svc-helper-write.ts. Before
// the guard the handler only reads the request, through a helper this file defines whose body makes
// no other call, and answers a wrong method. The reset helper runs after the guard.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const { tenant } = req.query;
  if (!allowedMethod(req)) {
    res.status(405).json({ error: "Method Not Allowed" });
    return;
  }
  if (!AdminApiAuthService.handleAdminAuth(req, res)) return;
  await resetDemoTenant();
  res.status(200).json({ reset: true, tenant: JSON.stringify(tenant) });
}
