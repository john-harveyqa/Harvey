import type { NextApiRequest, NextApiResponse } from "next";
import { getServerSession } from "../../../lib/auth/session";
import { admin } from "../../../lib/supabase/admin";

// Returns the invoices a billing screen shows. The caller is signed in, but the query is scoped by the tenant id the
// request body names rather than the one on the session.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const session = await getServerSession(req.headers.authorization);
  if (!session) return res.status(401).json({ error: "unauthorized" });

  const { data } = await admin.from("invoices").select("*").eq("tenant_id", req.body.tenantId);
  res.status(200).json({ invoice: data });
}
