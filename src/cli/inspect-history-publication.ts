import "./sync-stdio.js";
// GitLab #1378: refuse a history publication unless every reachable object, including decoded
// gzip/ZIP payloads, was inspected and every scanner candidate is narrowly adjudicated.
//
//   tools/harvey-tsx src/cli/inspect-history-publication.ts --repo <git dir> \
//     --ref refs/heads/main=<oid> [--ref ...] --gitleaks <path> --gitleaks-version <version> \
//     [--adjudications <json>] [--out <report.json>]
//
// Exit 0 only when the verdict is publishable; 1 when refused; 2 on a usage error. Nothing printed
// or written here contains a candidate value — only hashes, rule ids and object ids.
import { readFileSync, writeFileSync } from "node:fs";
import { arg, assertKnownFlags } from "./args.js";
import { inspectHistoryPublication, type Adjudication, type ProposedRef } from "../history-publication-inspection.js";

const argv = process.argv.slice(2);
assertKnownFlags(["--repo", "--ref", "--gitleaks", "--gitleaks-version", "--adjudications", "--out"], argv, { repeatable: ["--ref"] });
const repo = arg("--repo");
const scannerPath = arg("--gitleaks");
const scannerVersion = arg("--gitleaks-version");
const refs: ProposedRef[] = argv.flatMap((value, index) => (argv[index - 1] === "--ref" ? [value] : [])).map((pair) => {
  const at = pair.lastIndexOf("=");
  return { name: pair.slice(0, at), oid: pair.slice(at + 1) };
});
if (!repo || !scannerPath || !scannerVersion || refs.length === 0) {
  console.error("inspect-history-publication: --repo, at least one --ref name=oid, --gitleaks and --gitleaks-version are required");
  process.exit(2);
}
const adjudicationsPath = arg("--adjudications");
const adjudications = adjudicationsPath ? (JSON.parse(readFileSync(adjudicationsPath, "utf8")) as Adjudication[]) : [];
const report = await inspectHistoryPublication({ repo, refs, scanner: { path: scannerPath, version: scannerVersion }, adjudications });
const out = arg("--out");
if (out) writeFileSync(out, `${JSON.stringify(report, null, 2)}\n`);
console.log(`HISTORY PUBLICATION ${report.verdict.toUpperCase()}: ${report.refs.length} ref(s), ${report.objects.total} object(s), ${report.objects.blobs} blob(s), ${report.payloads.length} payload(s) scanned, ${report.unsupported.length} unsupported, ${report.candidates.length} candidate(s) (${report.candidates.filter((c) => c.adjudication).length} adjudicated)`);
const SHOWN = 25;
for (const refusal of report.refusals.slice(0, SHOWN)) console.log(`  REFUSED: ${refusal}`);
if (report.refusals.length > SHOWN) console.log(`  … ${report.refusals.length - SHOWN} more refusal(s)${out ? ` in ${out}` : "; pass --out for the full report"}`);
process.exit(report.verdict === "publishable" ? 0 : 1);
