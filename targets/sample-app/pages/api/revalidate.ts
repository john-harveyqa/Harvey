import type { NextApiRequest, NextApiResponse } from "next";

// On-demand revalidation guarded by one static shared secret: there is no second accepted value, so rotating it means downtime.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.query.secret !== process.env.REVALIDATE_SECRET) {
    return res.status(401).json({ message: "invalid token" });
  }
  await res.revalidate(String(req.query.path));
  res.json({ revalidated: true });
}
