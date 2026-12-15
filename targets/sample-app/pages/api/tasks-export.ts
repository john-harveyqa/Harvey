import type { NextApiRequest, NextApiResponse } from "next";
import { admin } from "../../lib/supabase/admin";

// Hands the database's own error object back to the caller.
export default async function handler(_req: NextApiRequest, res: NextApiResponse) {
  const { data, error } = await admin.from("tasks").select("*");
  if (error) {
    return res.status(500).json(error);
  }
  res.status(200).json(data);
}
