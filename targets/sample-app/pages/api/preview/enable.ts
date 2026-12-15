import { draftMode } from "next/headers";
import type { NextApiRequest, NextApiResponse } from "next";

// Turns on Draft Mode for any caller: nothing checks a secret first.
export default function handler(_req: NextApiRequest, res: NextApiResponse) {
  draftMode().enable();
  res.status(200).json({ preview: true });
}
