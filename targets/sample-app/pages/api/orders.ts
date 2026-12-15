import type { NextApiRequest, NextApiResponse } from "next";
import { getServerSession } from "../../lib/auth/session";
import { listOrdersForTenant } from "../../lib/repo/orders";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const session = await getServerSession(req.headers.authorization);
  if (!session) return res.status(401).json({ error: "unauthorized" });

  const orders = await listOrdersForTenant(req.body.tenantId);
  res.status(200).json({ orders });
}
