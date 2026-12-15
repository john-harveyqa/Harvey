import type { NextApiRequest, NextApiResponse } from "next";
import { getServerSession } from "../../../lib/auth/session";
import { admin } from "../../../lib/supabase/admin";

// The request body is spread whole into the update, so a caller can set any column, role included.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const session = await getServerSession(req.headers.authorization);
  if (!session) return res.status(401).json({ error: "unauthorized" });
  const { data } = await admin.from("profiles").update({ ...req.body }).eq("id", session.userId).select().single();
  res.status(200).json({ profile: data });
}
