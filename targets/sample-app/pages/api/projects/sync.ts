import type { NextApiRequest, NextApiResponse } from "next";

declare function doWork(body: unknown): Promise<void>;

// Echoes the stack trace of a failed sync to the client.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    await doWork(req.body);
    res.status(200).json({ ok: true });
  } catch (err) {
    res.status(500).json({ ok: false, stack: (err as Error).stack });
  }
}
