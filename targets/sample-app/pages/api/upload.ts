import type { NextApiRequest, NextApiResponse } from "next";
import { admin } from "../../lib/supabase/admin";

// Stores an attachment. The body goes to storage as-is: no size cap, no content-type allowlist, and the object path has
// no tenant prefix.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const buffer = Buffer.from(req.body);
  await admin.storage.from("attachments").upload(String(req.query.name), buffer);
  res.status(200).json({ ok: true });
}
