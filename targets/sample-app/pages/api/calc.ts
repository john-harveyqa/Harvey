import type { NextApiRequest, NextApiResponse } from "next";

// Quote calculator: the expression from the request body goes straight to eval.
export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const { expr } = req.body;

  const result = eval(expr);

  res.status(200).json({ result });
}
