import "./sync-stdio.js";
// GitLab #1036: capture osv-scanner's live answer over every lockfile a target's OSV inventory
// selects, so the deterministic dry-run can replay it instead of asking the moving database. The
// capture runs the same inventory and runner the dry-run uses, keeps the execution receipt (so
// requireOsvExecution still proves every live call completed), and is refused if any call failed.
// The expiry is the policy bound in src/dry-run-advisory-snapshot.ts, not a flag.
//
//   tools/harvey-tsx src/cli/dry-run-advisory-snapshot.ts                        # targets/calibration
//   tools/harvey-tsx src/cli/dry-run-advisory-snapshot.ts --target <dir> --out <manifest.json>
//
// After recapturing the calibration snapshot, regenerate the dry-run artifact family: its lockfile
// OSV rows are built from these bytes.
import { relative, resolve } from "node:path";
import { arg, assertKnownFlags } from "./args.js";
import { CALIBRATION_DRY_RUN_OSV_SNAPSHOT, writeDryRunAdvisorySnapshot } from "../dry-run-advisory-snapshot.js";
import { inventoryOsvInputs, runOsvScanner } from "../scan/dependencies.js";
import { MechanicalScanContext } from "../scan/mechanical-context.js";
import { binaryVersion } from "../scan/mechanical-phase-cache.js";

assertKnownFlags(["--target", "--out"]);
const repoRoot = resolve(import.meta.dirname, "../..");
const target = resolve(arg("--target") ?? resolve(repoRoot, "targets/calibration"));
const out = resolve(arg("--out") ?? resolve(repoRoot, CALIBRATION_DRY_RUN_OSV_SNAPSHOT));

const context = new MechanicalScanContext(target);
try {
  const inventory = inventoryOsvInputs(target, context.paths);
  const selected = inventory.inputs.filter((input) => input.disposition === "selected");
  if (selected.length === 0) {
    console.error(`${target} selects no lockfile for osv-scanner; there is nothing to snapshot.`);
    process.exit(1);
  }
  const capturedAt = new Date();
  const run = runOsvScanner(target, inventory);
  const manifest = writeDryRunAdvisorySnapshot(out, {
    target: relative(repoRoot, target).replaceAll("\\", "/"),
    result: run.result,
    assessment: run.assessment,
    execution: run.execution,
    osvScannerVersion: binaryVersion("osv-scanner"),
    capturedAt,
  });
  const vulnerabilities = (run.result.results ?? []).reduce((sum, row) => sum + (row.packages ?? []).reduce((packageSum, pkg) => packageSum + (pkg.vulnerabilities?.length ?? 0), 0), 0);
  console.log(`Captured ${vulnerabilities} advisory rows over ${selected.length} selected lockfile(s) (OSV ${run.assessment.status}; inventory ${manifest.subject.inventorySha256}) with ${manifest.osvScannerVersion.split("\n")[0]} -> ${out}; payload ${manifest.file}; expires ${manifest.expiresAt}`);
} finally {
  context.dispose();
}
