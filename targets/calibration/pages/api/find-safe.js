import { admin } from "../../lib/supabaseAdmin";

// TRUE NEGATIVE (N-POSTGREST-BOUND-FILTER-TWIN, GitLab #1090): the benign twin of pages/api/find.js
// for harvey-postgrest-filter-injection. The same untrusted `n` filters the same table, but through
// .eq("name", n) — a bound filter value PostgREST encodes as a parameter — instead of being
// interpolated into a string .or()/.filter()/.textSearch() expression, the three sinks the rule
// names. No filter-expression string is built from request input.
export default async function handler(req, res) {
  const { n } = req.query;

  const { data } = await admin
    .from("documents")
    .select("id, title")
    .eq("name", n);

  res.status(200).json(data);
}
