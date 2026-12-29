// M7 (performance) — pulls the Supabase performance advisor for a client project via the
// Management API and shapes the "lints" into Finding[] for §3b of the report. Merge the
// result into the engagement's findings.json alongside the other modules' findings and meta,
// then `pnpm validate:findings`.
//
//   SUPABASE_ACCESS_TOKEN=sbp_... pnpm perf-scan <project-ref> [--out findings.perf.json]
//
// Requires a Supabase personal access token (https://supabase.com/dashboard/account/tokens)
// with read access to the client's project — ask the client to mint a scoped token for the
// engagement.
//
// Endpoint: GET https://api.supabase.com/v1/projects/{ref}/advisors/performance. The
// /advisors/security path is documented (https://supabase.com/docs/guides/database/database-
// advisors); /performance is the sibling advisor type returning the same { lints: [...] }
// shape (same family the `get_advisors` MCP tool calls with `type: "performance"`). Verified
// live against real Supabase projects (#815): parseAdvisorFindings() successfully parsed
// 220-lint payload, endpoint path confirmed via published OpenAPI spec.

import "./sync-stdio.js";
import { writeFileSync } from "node:fs";
import { credentialRefusal } from "../credential-value.js";
import { boundedFetch, MANAGEMENT_API_LIMITS } from "../scan/bounded-fetch.js";
import type { Finding } from "../findings.js";
import { parseAdvisorFindings, type AdvisorReport } from "../perf-scan.js";
import { redactConfiguredSecrets } from "../secret-redact.js";

const args = process.argv.slice(2);
const projectRef = args.find((a) => !a.startsWith("--"));
const outIdx = args.indexOf("--out");
const outPath = outIdx >= 0 ? args[outIdx + 1] : undefined;

if (!projectRef) {
  console.error("usage: SUPABASE_ACCESS_TOKEN=sbp_... pnpm perf-scan <project-ref> [--out findings.perf.json]");
  process.exit(2);
}

const token = process.env.SUPABASE_ACCESS_TOKEN;
if (!token) {
  console.error("missing SUPABASE_ACCESS_TOKEN (a Supabase personal access token scoped to the client's project)");
  process.exit(2);
}
const refusal = credentialRefusal("SUPABASE_ACCESS_TOKEN", token);
if (refusal) {
  console.error(refusal);
  process.exit(2);
}

async function fetchPerformanceAdvisors(ref: string, accessToken: string): Promise<AdvisorReport> {
  const res = await boundedFetch(fetch, `https://api.supabase.com/v1/projects/${ref}/advisors/performance`, {
    headers: { Authorization: `Bearer ${accessToken}` },
  }, MANAGEMENT_API_LIMITS);
  if (!res.ok) {
    // Hidden before the cut: a token the cut splits no longer matches by value (GitLab #3890).
    throw new Error(`Supabase advisors API returned ${res.status}: ${redactConfiguredSecrets(res.text, [accessToken]).slice(0, 500)}`);
  }
  try {
    return JSON.parse(res.text) as AdvisorReport;
  } catch {
    // The parser's own message quotes the body.
    throw new Error("Supabase advisors API returned a body that is not valid JSON");
  }
}

// Node leaves an AggregateError's message empty when every address of a host refuses, so the text falls through to
// its errors (one per resolved address; the first 8 are printed) and then to the code.
function causeText(cause: unknown): string {
  if (!(cause instanceof Error)) return "";
  const each = cause instanceof AggregateError ? (cause.errors as Error[]).slice(0, 8).map((e) => e.message).filter(Boolean).join("; ") : "";
  return cause.message || each || (cause as NodeJS.ErrnoException).code || "";
}

// GitLab #3890: the audit runner quotes this output in a coverage row, so a failure is printed as a message with
// the token hidden by value, never as a stack trace or an error object.
const report = await fetchPerformanceAdvisors(projectRef, token).catch((e: unknown) => {
  const cause = causeText(e instanceof Error ? e.cause : undefined);
  console.error(redactConfiguredSecrets(`${e instanceof Error ? e.message : String(e)}${cause && ` (${cause})`}`, [token]));
  process.exit(1);
});
const findings: Finding[] = parseAdvisorFindings(report);

console.error(`M7 performance advisor: ${report.lints.length} lint(s) -> ${findings.length} grouped finding(s)`);

const json = JSON.stringify(findings, null, 2);
if (outPath) {
  writeFileSync(outPath, json + "\n");
  console.error(`wrote ${findings.length} findings to ${outPath}`);
} else {
  console.log(json);
}
