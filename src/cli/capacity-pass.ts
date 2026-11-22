// M7 capacity tier (GitLab #1151): record what a capacity run established as the M7 `capacity`
// pass, so the next `run-audit --artifacts-dir <dir>` delivers it through the M7 row and the report.
//
//   tools/harvey-tsx src/cli/capacity-pass.ts --target <audited-dir> --artifacts-dir <dir> --evidence <directory capacity-scan --out wrote>
//       Reads evidence.json and the five raw files beside it, checks the schema version and each raw
//       file's recorded digest, and records one finding per over-budget measurement, one disclosure
//       per reason a measurement was not assessed, and the scope row.
//
//   tools/harvey-tsx src/cli/capacity-pass.ts --target <audited-dir> --artifacts-dir <dir> --refused-contract <capacity-contract.json>
//       For a contract capacity-scan refused (exit 2, nothing sent): records that the tier was asked
//       for and not authorized, with the refusal as the reason.
//
// The tier is opt-in. With no recorded pass, run-audit's M7 row says the capacity tier was not run.
//
// Exit 0: accepted evidence was recorded. Exit 1: the M7CAP-00 disclosure was recorded (the evidence
// was refused, or the contract was), so the report states the gap. Exit 2: nothing was recorded.
import "./sync-stdio.js";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { arg, assertKnownFlags } from "./args.js";
import { writePassArtifact } from "../audit-pass-artifact.js";
import { capacityPassFromEvidence, capacityPassFromRefusedContract } from "../capacity-findings.js";
import { redactSecrets } from "../secret-redact.js";

const USAGE = "usage: tools/harvey-tsx src/cli/capacity-pass.ts --target <audited-dir> --artifacts-dir <dir> (--evidence <capacity-scan-out-dir> | --refused-contract <capacity-contract.json>)";
assertKnownFlags(["--target", "--artifacts-dir", "--evidence", "--refused-contract"]);

const target = arg("--target");
const artifactsDir = arg("--artifacts-dir");
const evidenceDir = arg("--evidence");
const refusedContract = arg("--refused-contract");

if (target === undefined || artifactsDir === undefined || (evidenceDir === undefined) === (refusedContract === undefined)) {
  console.error(USAGE);
  process.exitCode = 2;
} else {
  try {
    const now = new Date();
    const pass = evidenceDir !== undefined
      ? capacityPassFromEvidence(resolve(evidenceDir), resolve(target), now)
      : capacityPassFromRefusedContract(JSON.parse(readFileSync(refusedContract!, "utf8")) as unknown, resolve(target), now);
    const path = writePassArtifact(resolve(artifactsDir), pass.artifact);
    const findings = pass.artifact.findings ?? [];
    console.log(JSON.stringify({ recorded: path, measured: pass.measured, counts: pass.counts, findings: findings.map(({ id, title }) => ({ id, title })) }, null, 2));
    if (!pass.measured) {
      console.error(`capacity pass recorded WITHOUT a measurement: ${findings[0]?.evidence ?? "no accepted evidence"}`);
      process.exitCode = 1;
    }
  } catch (error) {
    // A JSON.parse error can quote the start of the contract file it read (294-S1-1).
    console.error(`capacity pass not recorded: ${redactSecrets(error instanceof Error ? error.message : String(error))}`);
    process.exitCode = 2;
  }
}
