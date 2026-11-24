import { sql } from "kysely";

// TRUE NEGATIVE (N-MW-SOLE-AUTHZ-KYSELY-SQL-UNEXECUTED, GitLab #1972): the benign twin of
// ../report-schema/page.tsx. It builds a Kysely `sql` template for display and never executes it
// against a client, so it reads no data and is no privileged read.
export default function ReportDraftPage() {
  const draft = sql`select count(*) from reports`;
  return <pre>{String(draft)}</pre>;
}
