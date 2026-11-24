import { Kysely, PostgresDialect } from "kysely";
import { Pool } from "pg";

// The console's Kysely client (GitLab #1972 fixtures: ../app/admin/report-schema/page.tsx and
// ../app/admin/report-draft/page.tsx).
export const kdb = new Kysely<Record<string, Record<string, unknown>>>({ dialect: new PostgresDialect({ pool: new Pool({ connectionString: process.env.REPORTS_DATABASE_URL }) }) });
