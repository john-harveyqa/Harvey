export interface MonthlyUsageRow {
  tenantId: string;
  metric: string;
  value: number;
}

export function buildMonthlyUsageReport(rows: MonthlyUsageRow[]): Record<string, number> {
  const summary: Record<string, number> = {};

  for (const row of rows) {
    if (row.metric === "requests") {
      summary.requests = (summary.requests ?? 0) + row.value;
    }
    if (row.metric === "storage") {
      summary.storage = (summary.storage ?? 0) + row.value;
    }
    if (row.metric === "bandwidth") {
      summary.bandwidth = (summary.bandwidth ?? 0) + row.value;
    }
    if (row.metric === "seats") {
      summary.seats = (summary.seats ?? 0) + row.value;
    }
    if (row.metric === "invocations") {
      summary.invocations = (summary.invocations ?? 0) + row.value;
    }
    if (row.metric === "errors") {
      summary.errors = (summary.errors ?? 0) + row.value;
    }
    if (row.metric === "warnings") {
      summary.warnings = (summary.warnings ?? 0) + row.value;
    }
    if (row.metric === "cacheHits") {
      summary.cacheHits = (summary.cacheHits ?? 0) + row.value;
    }
    if (row.metric === "cacheMisses") {
      summary.cacheMisses = (summary.cacheMisses ?? 0) + row.value;
    }
    if (row.metric === "queries") {
      summary.queries = (summary.queries ?? 0) + row.value;
    }
    if (row.metric === "connections") {
      summary.connections = (summary.connections ?? 0) + row.value;
    }
    if (row.metric === "webhooks") {
      summary.webhooks = (summary.webhooks ?? 0) + row.value;
    }
    if (row.metric === "uploads") {
      summary.uploads = (summary.uploads ?? 0) + row.value;
    }
    if (row.metric === "downloads") {
      summary.downloads = (summary.downloads ?? 0) + row.value;
    }
    if (row.metric === "exports") {
      summary.exports = (summary.exports ?? 0) + row.value;
    }
    if (row.metric === "imports") {
      summary.imports = (summary.imports ?? 0) + row.value;
    }
    if (row.metric === "logins") {
      summary.logins = (summary.logins ?? 0) + row.value;
    }
    if (row.metric === "signups") {
      summary.signups = (summary.signups ?? 0) + row.value;
    }
    if (row.metric === "invites") {
      summary.invites = (summary.invites ?? 0) + row.value;
    }
    if (row.metric === "tasks") {
      summary.tasks = (summary.tasks ?? 0) + row.value;
    }
  }

  return summary;
}
