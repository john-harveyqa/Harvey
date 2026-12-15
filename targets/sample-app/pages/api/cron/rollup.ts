import type { NextApiRequest, NextApiResponse } from "next";
import { supabaseAdmin } from "../../../lib/sbAdmin";

// PLANTED BUG (cron endpoint with no caller secret): the nightly usage rollup runs with the service role and is
// triggered by the scheduler over HTTP, but any anonymous request can trigger it.
export default async function handler(_req: NextApiRequest, res: NextApiResponse) {
  const { data } = await supabaseAdmin.from("invoices").select("amount_cents");
  res.json({ total: data?.length ?? 0 });
}
