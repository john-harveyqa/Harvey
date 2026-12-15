import type { NextApiRequest, NextApiResponse } from "next";
import { admin } from "../../../lib/supabase/admin";

// Password sign-in with no limit on attempts.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const { data, error } = await admin.auth.signInWithPassword({ email: req.body.email, password: req.body.password });
  if (error) return res.status(401).json({ error: "invalid credentials" });
  res.status(200).json({ session: data.session });
}
