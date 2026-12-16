import { admin } from "../../lib/supabaseAdmin";

// PLANTED BUG: `status` is untrusted and interpolated into a raw SQL string that is
// then run via the exec_sql RPC — SQL injection. The value is executed as SQL text, not
// bound as a parameter. e.g. status=x' or '1'='1
export default async function handler(req, res) {
  const { status } = req.query;

  const sql = `select id, tenant_id, amount_cents from invoices where status = '${status}'`;
  const { data } = await admin.rpc("exec_sql", { query: sql });

  res.status(200).json(data);
}
