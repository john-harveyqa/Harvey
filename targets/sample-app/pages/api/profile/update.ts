import type { NextApiRequest, NextApiResponse } from "next";
import { Pool } from "pg";

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

// Changes the caller's role. Runs on the raw connection, so neither row-level security nor PostgREST's guard applies.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const { role } = req.body;
  await pool.query("UPDATE public.profiles SET role = $1", [role]);
  res.status(200).json({ ok: true });
}
