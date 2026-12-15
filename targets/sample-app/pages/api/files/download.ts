import fs from "node:fs";
import path from "node:path";
import type { NextApiRequest, NextApiResponse } from "next";

// Serves an exported report. The name joins straight into the path, so ../ climbs out of the exports folder.
export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const { name } = req.query;

  const target = path.join("/var/data/exports", String(name));
  const body = fs.readFileSync(target, "utf8");

  res.status(200).send(body);
}
