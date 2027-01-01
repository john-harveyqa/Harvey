// Dry-run the fix-implementation intake: screen the client-approved subset of a
// findings doc against an engagement manifest and print what *would* happen.
// Zero worktrees, zero pushes — the mandatory first run of every engagement (§3.1 rule 5).
//
//   tools/harvey-tsx src/cli/fix-dry-run.ts <findings.json> <manifest.json>

import "./sync-stdio.js";
import { readFileSync } from "node:fs";
import { admitStoredFindings, type FindingsDocument } from "../findings.js";
import { intake, type EngagementManifest, type ScreenedFinding } from "../fix/pipeline.js";
import { printedNames } from "../scan/evidence-label.js";
import { redactTerminalLine } from "../terminal-controls.js";

const [findingsPath, manifestPath] = process.argv.slice(2);
if (!findingsPath || !manifestPath) {
  console.error("usage: tools/harvey-tsx src/cli/fix-dry-run.ts <findings.json> <manifest.json>");
  process.exit(2);
}

const admission = admitStoredFindings(JSON.parse(readFileSync(findingsPath, "utf8")));
if (admission.notice) console.error(admission.notice);
const doc = admission.document as FindingsDocument;
const { ok, errors } = admission;
if (!ok) {
  console.error(`✗ ${findingsPath} is not a valid findings document:`);
  for (const e of errors) console.error(`  ${redactTerminalLine(e)}`);
  process.exit(1);
}

const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as EngagementManifest;
const result = intake(doc, manifest);

const line = (e: ScreenedFinding) =>
  `  ${redactTerminalLine(e.finding.id)}  [${e.screen.tier}]  ${e.finding.severity}/${e.finding.category}  — ${redactTerminalLine(printedNames([], doc.maskedNames)(e.finding.title))}` +
  (e.screen.reason ? `\n      ↳ ${redactTerminalLine(e.screen.reason)}` : "");

console.log(`Fix dry-run — ${manifest.client} @ ${manifest.baselineCommit}`);
if (!result.baselineMatches) {
  console.log(`⚠ baseline mismatch: findings meta.commit=${doc.meta.commit} ≠ manifest.baselineCommit — re-baseline before running`);
}
console.log(`\nAUTO (${result.auto.length}) — enter the automated worktree path:`);
result.auto.forEach((e) => console.log(line(e)));
console.log(`\nMANUAL (${result.manual.length}) — plan drafted for operator, no subagent writes code:`);
result.manual.forEach((e) => console.log(line(e)));
console.log(`\nRECOMMEND-ONLY (${result.recommendOnly.length}) — recommendation in the report, no PR:`);
result.recommendOnly.forEach((e) => console.log(line(e)));

if (result.notApproved.length) {
  console.log(`\nNot client-approved (skipped): ${result.notApproved.map((id) => redactTerminalLine(id)).join(", ")}`);
}
if (result.unknownApprovedIds.length) {
  console.log(`\n⚠ approved ids absent from findings doc: ${result.unknownApprovedIds.map((id) => redactTerminalLine(id)).join(", ")}`);
}
console.log(`\nNo worktrees created, no branches pushed, no PRs opened (dry run).`);
