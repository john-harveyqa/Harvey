import type { NextApiRequest, NextApiResponse } from "next";

// Greeting page used by the invite email preview.
export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const name = String(req.query.name ?? "");
  res.setHeader("Content-Type", "text/html");
  res.send(`<html><body><h1>Welcome, ${name}</h1></body></html>`);
}
