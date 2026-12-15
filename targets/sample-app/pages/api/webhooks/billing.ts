import { createHmac, timingSafeEqual } from "node:crypto";
import type { NextApiRequest, NextApiResponse } from "next";
import { admin } from "../../../lib/supabase/admin";

// The HMAC is checked in constant time, but the signed payload carries no timestamp and no event id is remembered, so a
// captured request can be replayed indefinitely.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const body = JSON.stringify(req.body);
  const given = Buffer.from(String(req.headers["x-signature"] ?? ""), "hex");
  const expected = createHmac("sha256", process.env.BILLING_WEBHOOK_SECRET ?? "").update(body).digest();
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) return res.status(400).end();

  await admin.from("audit_logs").insert({ action: "billing.webhook", detail: body });
  res.status(200).json({ ok: true });
}
