import type { NextApiRequest, NextApiResponse } from "next";
import { admin } from "../../../lib/supabase/admin";

// Subscription status updates pushed by the payment provider.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const event = req.body;
  await admin.from("subscriptions").update({ status: event.status }).eq("customer_id", event.customerId);
  res.status(200).json({ received: true });
}
