import type { NextApiRequest, NextApiResponse } from "next";

// Starts a card payment for an invoice. The amount comes straight from the request body.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const response = await fetch("https://payments.example.test/v1/charges", {
    method: "POST",
    headers: { authorization: `Bearer ${process.env.PAYMENTS_API_KEY ?? ""}`, "content-type": "application/json" },
    body: JSON.stringify({ amount: req.body.amount, currency: "usd", invoice: req.body.invoiceId }),
  });
  res.status(200).json(await response.json());
}
