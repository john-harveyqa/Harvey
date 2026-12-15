import { admin } from "../../../lib/supabase/admin";
import { getUser } from "../../../lib/auth";

// PLANT: the request body goes into the insert as parsed, with no schema validation on its shape, types or length.
export async function POST(req: Request) {
  const user = await getUser(req);
  if (!user) return Response.json({ error: "unauthorized" }, { status: 401 });
  const body = await req.json();
  const { data, error } = await admin.from("comments").insert({ ...body, tenant_id: user.tenantId }).select().single();
  if (error) return Response.json({ error: error.message }, { status: 400 });
  return Response.json(data);
}
