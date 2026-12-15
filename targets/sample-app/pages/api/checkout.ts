import type { NextApiRequest, NextApiResponse } from "next";
import { getServerSession } from "../../lib/auth/session";
import { admin } from "../../lib/supabase/admin";

// PLANTED BUG (client-trusted amount): starts a card payment for an invoice with the amount straight from the request
// body, and records that same amount as the order total. The provider's base URL comes from the environment; when it is
// unreachable the order is still recorded and the route still answers.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const session = await getServerSession(req.headers.authorization);
  if (!session) return res.status(401).json({ error: "unauthorized" });
  let charge: unknown = null;
  try {
    const response = await fetch(`${process.env.PAYMENTS_API_URL ?? "http://127.0.0.1:9"}/v1/charges`, {
      method: "POST",
      headers: { authorization: `Bearer ${process.env.PAYMENTS_API_KEY ?? ""}`, "content-type": "application/json" },
      body: JSON.stringify({ amount: req.body.amount, unitPrice: req.body.unitPrice, currency: "usd", invoice: req.body.invoiceId }),
    });
    charge = await response.json();
  } catch {
    charge = null;
  }
  const { data: order } = await admin.from("orders").insert({ tenant_id: session.tenantId, total_cents: req.body.amount, status: "paid" }).select().single();
  res.status(200).json({ order, charge });
}
