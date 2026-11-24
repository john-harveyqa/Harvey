import { kdb } from "../../../lib/kdb";

// PLANTED BUG (P-MW-SOLE-AUTHZ-KYSELY-SCHEMA-PREFIX, GitLab #1972): the console middleware is the only
// check in front of this page, which reads every tenant's report rows through a Kysely query that
// starts with `withSchema(...)`. mw-sole-authz recognized only queries that START with selectFrom and
// its siblings, so this read was neither judged nor named. Twin: ../report-draft/page.tsx.
export default async function ReportSchemaPage() {
  const rows = await kdb.withSchema("reporting").selectFrom("reports").selectAll().execute();
  return <pre>{JSON.stringify(rows)}</pre>;
}
