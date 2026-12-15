import type { NextApiRequest, NextApiResponse } from "next";

// PLANT: a wildcard Access-Control-Allow-Origin with no credentials. Correct for a deliberately public feed; the check asks
// the owner to confirm that this one is.
export default function handler(_req: NextApiRequest, res: NextApiResponse) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.json({ items: [] });
}
