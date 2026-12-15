import type { NextApiRequest, NextApiResponse } from "next";

// PLANT: the request's Origin is echoed back verbatim with credentials allowed, so any site can read the response with
// the visitor's cookies.
export default function handler(req: NextApiRequest, res: NextApiResponse) {
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin as string);
  res.setHeader("Access-Control-Allow-Credentials", "true");
  res.json({ ok: true });
}
