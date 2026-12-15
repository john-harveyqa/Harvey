import type { NextApiRequest, NextApiResponse } from "next";
import { Pool } from "pg";

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

// Task search for the command palette.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const q = String(req.query.q ?? "");
  const result = await pool.query(`SELECT id, title FROM public.tasks WHERE title ILIKE '%${q}%' LIMIT 20`);
  res.status(200).json({ rows: result.rows });
}
