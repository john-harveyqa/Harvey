import type { NextApiRequest, NextApiResponse } from "next";

export const config = { api: { bodyParser: false } };

// PLANT: the request body is accumulated chunk by chunk with no size limit, so one request can exhaust the process's memory.
export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const chunks: Buffer[] = [];
  req.on("data", (chunk: Buffer) => chunks.push(chunk));
  req.on("end", () => res.json({ bytes: Buffer.concat(chunks).length }));
}
