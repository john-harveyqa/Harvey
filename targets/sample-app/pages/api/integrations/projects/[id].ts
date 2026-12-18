import type { NextApiRequest, NextApiResponse } from "next";
import { admin } from "../../../../lib/supabase/admin";

// Tideboard's integration API. A tenant's integration authenticates with the api_key of one of its member records, sent in the
// x-api-key header, instead of a browser session.
async function keyTenant(req: NextApiRequest): Promise<string | null> {
  const apiKey = req.headers["x-api-key"];
  if (typeof apiKey !== "string" || !apiKey) return null;
  const { data } = await admin.from("member_records").select("tenant_id").eq("api_key", apiKey).maybeSingle();
  if (!data) return null;
  return data.tenant_id as string;
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const tenant = await keyTenant(req);
  if (!tenant) return res.status(401).json({ error: "invalid api key" });
  if (req.method === "GET") {
    // PLANTED BUG (service-credential cross-tenant read): the key is resolved to its tenant, but the project is then read by its
    // id alone, so any tenant's integration key reads every tenant's projects.
    const { data } = await admin.from("projects").select("id, tenant_id, name, archived").eq("id", String(req.query.id)).maybeSingle();
    if (!data) return res.status(404).json({ error: "not found" });
    return res.status(200).json({ project: data });
  }
  if (req.method === "PATCH") {
    // The clean control: the rename is scoped to the key's tenant, so another tenant's project is not found.
    const name = (req.body as { name?: unknown } | undefined)?.name;
    if (typeof name !== "string") return res.status(400).json({ error: "name must be text" });
    const { data } = await admin.from("projects").update({ name }).eq("id", String(req.query.id)).eq("tenant_id", tenant).select("id").maybeSingle();
    if (!data) return res.status(404).json({ error: "not found" });
    return res.status(200).json({ project: data });
  }
  return res.status(405).json({ error: "method not allowed" });
}
