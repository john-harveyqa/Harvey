import type { NextApiRequest, NextApiResponse } from "next";
import { admin } from "../../lib/supabase/admin";

// Finds projects by name. The name goes into a PostgREST filter expression, so extra filter clauses can be injected.
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const { n } = req.query;

  const { data } = await admin.from("projects").select("id, name").or(`name.eq.${n}`);

  res.status(200).json(data);
}
