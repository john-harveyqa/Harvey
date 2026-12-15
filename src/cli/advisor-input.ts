// M7 database-advisor tier from a recorded advisor response (a file), for an audit with no hosted Supabase project.
//
//   tools/harvey-tsx src/cli/advisor-input.ts --advisors <recorded-response.json> --out <findings.json>
//
// The file holds the `{ lints: [...] }` object the hosted performance advisor returns. Its lints go through the same
// `parseAdvisorFindings` as `perf-scan`, so a row in the output is one Harvey's own code shaped from that input. The
// output is a recorded sample input, not a measurement of a hosted project, and must be described that way wherever
// the tier is reported. Record it with `record-pass --module M7 --pass advisors --findings <out>`.
import "./sync-stdio.js";
import { readFileSync, writeFileSync } from "node:fs";
import { arg, assertKnownFlags } from "./args.js";
import { parseAdvisorFindings, readRecordedAdvisorReport, RECORDED_ADVISOR_INPUT } from "../perf-scan.js";
import type { RecordedAdvisorInput } from "../triage-findings.js";

assertKnownFlags(["--advisors", "--out"]);
const advisors = arg("--advisors");
const out = arg("--out");
if (advisors === undefined || out === undefined) {
  console.error("usage: tools/harvey-tsx src/cli/advisor-input.ts --advisors <recorded-response.json> --out <findings.json>");
  process.exit(2);
}
try {
  const report = readRecordedAdvisorReport(readFileSync(advisors, "utf8"));
  const findings = parseAdvisorFindings(report);
  const recorded: RecordedAdvisorInput = { schema: 1, provenance: { kind: RECORDED_ADVISOR_INPUT, statement: report.recordedSample! }, findings };
  writeFileSync(out, `${JSON.stringify(recorded, null, 2)}\n`);
  console.error(`M7 advisor input: ${report.lints.length} lint(s) -> ${findings.length} grouped finding(s) in ${out}`);
} catch (error) {
  console.error(`advisor-input: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
}
