import type { NextApiRequest, NextApiResponse } from "next";
import { memoryRateLimit } from "../../../lib/rate-limit";
import { admin } from "../../../lib/supabase/admin";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!memoryRateLimit(String(req.body.email))) return res.status(429).end();
  await admin.auth.signInWithOtp({ email: req.body.email });
  res.status(202).json({ sent: true });
}
