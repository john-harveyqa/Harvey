import merge from "lodash/merge";
import type { NextApiRequest, NextApiResponse } from "next";

// Applies a user's display settings over the defaults. A __proto__ key in the body reaches Object.prototype.
export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const defaults = { theme: "light", limits: { rows: 100 } };
  const merged = merge(defaults, req.body);
  res.status(200).json(merged);
}
