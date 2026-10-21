import "./sync-stdio.js";
// refs #1398 — the committed, re-runnable admission measurement for the pinned direct-response-write
// Semgrep rule. Before this the 2026-10-15 re-pin was MEASURED with a scratchpad harness that no
// longer exists, so the admitted SHA-256 list could not be re-derived from the repo.
//
//   tools/harvey-tsx src/cli/semgrep-pin-admission.ts --candidate <receipt.json> --target <dir> \
//     [--target <dir> ...] [--baseline <receipt.json>] [--out <report.json>]
//
// --candidate is a registry receipt (materialize-current-semgrep writes one to <dir>/receipt.json);
// --baseline defaults to the committed dry-run receipt. For every target both objects run through
// `measurePinnedRuleAdmission` (the production singleton family, paired cold -j 1). Exit 0 only when
// every target is admissible; 1 when any is not; the report names each reason.
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { loadValidatedSemgrepRegistryReceipt, materializeSemgrepRegistryExecution } from "../semgrep-registry-input.js";
import { measurePinnedRuleAdmission, pinnedRuleAdmissionVerdict } from "../scan/semgrep.js";

const args = process.argv.slice(2);
const values = (name: string): string[] => args.flatMap((arg, index) => arg === name && args[index + 1] ? [args[index + 1]!] : []);
const candidatePath = values("--candidate")[0];
const targets = values("--target").map((target) => resolve(target));
if (!candidatePath || targets.length === 0) {
  console.error("usage: semgrep-pin-admission --candidate <receipt.json> --target <dir> [--target <dir> ...] [--baseline <receipt.json>] [--out <report.json>]");
  process.exit(2);
}
const baselinePath = values("--baseline")[0] ?? resolve(import.meta.dirname, "../scan/__fixtures__/dry-run-semgrep-registry-receipt.json");
const baseline = materializeSemgrepRegistryExecution(loadValidatedSemgrepRegistryReceipt(resolve(baselinePath)));
const candidate = materializeSemgrepRegistryExecution(loadValidatedSemgrepRegistryReceipt(resolve(candidatePath)));
let admissible = false;
try {
  const report = targets.map((target) => {
    const old = measurePinnedRuleAdmission(baseline.files, target);
    const observed = measurePinnedRuleAdmission(candidate.files, target);
    return { target, baseline: old, candidate: observed, ...pinnedRuleAdmissionVerdict(old, observed) };
  });
  const out = values("--out")[0];
  if (out) writeFileSync(resolve(out), `${JSON.stringify(report, null, 2)}\n`);
  for (const row of report) {
    console.log(`${row.admissible ? "ADMISSIBLE" : "NOT ADMISSIBLE"} ${row.target}: candidate ${row.candidate.semanticSha256}${row.candidate.alreadyAdmitted ? " (already admitted)" : ""}${row.reasons.length ? ` — ${row.reasons.join("; ")}` : ""}`);
  }
  admissible = report.every((row) => row.admissible);
} finally {
  baseline.cleanup();
  candidate.cleanup();
}
process.exit(admissible ? 0 : 1);
