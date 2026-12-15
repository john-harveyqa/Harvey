import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";

const target = z.string().url();

// Sends the browser back to wherever it came from after sign-in.
export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const url = target.parse(req.query.url);
  res.redirect(302, url);
}
