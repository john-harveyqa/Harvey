import type { NextApiRequest, NextApiResponse } from "next";
import { admin } from "../../lib/supabase/admin";

// Starts a browser session. The cookie carries no HttpOnly, Secure or SameSite attribute.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const { data } = await admin.from("sessions").insert({ user_id: req.body.userId }).select("id").single();
  res.setHeader("Set-Cookie", "sid=" + data?.id);
  res.status(200).json({ ok: true });
}
