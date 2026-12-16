import defaultsDeep from "lodash/defaultsDeep";
import type { NextApiRequest, NextApiResponse } from "next";

// Applies a user's display settings over the defaults. A constructor.prototype key in the body reaches Object.prototype.
export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const defaults = { theme: "light", limits: { rows: 100 } };
  const merged = defaultsDeep({}, req.body, defaults);
  res.status(200).json(merged);
}
