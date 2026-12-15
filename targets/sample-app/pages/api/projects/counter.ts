import type { NextApiRequest, NextApiResponse } from "next";
import { getServerSession } from "../../../lib/auth/session";
import { admin } from "../../../lib/supabase/admin";

// Hands out the next ticket number for a project.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const session = await getServerSession(req.headers.authorization);
  if (!session) return res.status(401).json({ error: "unauthorized" });
  const { name } = req.body;

  const { data: current } = await admin.from("counters").select("value").eq("tenant_id", session.tenantId).eq("name", name).single();

  const next = (current?.value ?? 0) + 1;

  const { data } = await admin.from("counters").update({ value: next }).eq("tenant_id", session.tenantId).eq("name", name).select().single();

  res.status(200).json(data);
}
