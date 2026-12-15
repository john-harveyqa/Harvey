import type { NextApiRequest, NextApiResponse } from "next";
import { admin } from "../../../lib/supabase/admin";

// Nightly usage rollup, triggered by the scheduler over HTTP. Any anonymous request can trigger it.
export default async function handler(_req: NextApiRequest, res: NextApiResponse) {
  const { data } = await admin.from("invoices").select("amount_cents");
  res.json({ total: data?.length ?? 0 });
}
