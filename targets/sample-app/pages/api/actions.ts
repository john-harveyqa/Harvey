import type { NextApiRequest, NextApiResponse } from "next";

const actions: Record<string, (payload: unknown) => unknown> = {
  create: (p) => ({ created: p }),
  remove: (p) => ({ removed: p }),
};

// Dispatches to the action named in the body with no allowlist.
export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const result = actions[req.body.action](req.body.payload);
  res.json(result);
}
