import { admin } from "../../../lib/supabaseAdmin";
import { getSession } from "../../../lib/auth";

// TRUE NEGATIVE (N-IDOR-OWNER-SCOPED-TWIN, GitLab #1090): the benign twin of pages/api/order/get.js
// for harvey-idor-param. The request id is still the lookup key, but the chain carries a second
// predicate scoping the row to the caller's own user_id, so the request-controlled id is no longer
// the ONLY predicate. The rule's sink is the exact `select(...).eq("id", $ID)` chain; the owner
// predicate changes the chain shape, which is what the rule keys on.
export default async function handler(req, res) {
  const session = await getSession(req);
  if (!session) return res.status(401).json({ error: "unauthorized" });
  const { data } = await admin.from("orders").select("id, status, total_cents").eq("id", req.query.id).eq("user_id", session.user.id);
  res.status(200).json({ order: data });
}
