// #448 — record that an out-of-orchestrator pass ran, by writing the durable artifact the #416
// orchestrator reads (docs/design/audit-pass-artifacts.md).
//
//   pnpm record-pass --module M1 --target <audited-dir> --pass semantic \
//       [--findings triage.json] [--summary "42 findings, 7 high"] --out <artifacts-dir>
//
// This is the universal write path for the passes that have no orchestrator seam — the LLM semantic
// scan (`/vuln-scan → /triage`), the M6 reviewed verdict, a captured vitals report, a live pen-test
// run. It stamps generatedAt from the real clock and target from --target (no hand-editing), loads
// report-schema findings from --findings if given, and writes <out>/<module>.pass.json.
//
// What the next `run-audit --artifacts-dir <out>` does with it (#1042 — every module this CLI
// accepts now has a consumer; before it, six of the ten were written and silently discarded):
//   M1/M2/M3/M6  the pass IS the module's missing tier, so the row derives `ran` from it.
//   M7           the pass IS the named Lighthouse/CWV tier, so the row stops asserting it did not
//                run and merges its findings. The capacity tier has its own writer,
//                src/cli/capacity-pass.ts (GitLab #1151), which checks the evidence it records.
//   M4/M5/M8/M9/M10  the findings are merged and the pass is named on the row, but the status is
//                NOT upgraded to `ran`: the pass covers one tier and the orchestrator has no
//                evidence about the rest (the #229 derive-don't-assert rule).
// A stale, wrong-target or malformed artifact is named on the row as rejected, never ignored.
//
// Thin I/O wrapper per the repo convention — the schema/validation lives in src/audit-pass-artifact.ts.
import "./sync-stdio.js";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { AUDIT_MODULES, type AuditModule } from "../audit-coverage.js";
import { buildPassArtifact, type PassArtifact, realFolder, writePassArtifact } from "../audit-pass-artifact.js";
import type { Finding } from "../findings.js";
import { assertUniqueProducerExecutionReceipts, type ProducerExecutionReceipt } from "../producer-execution-receipt.js";
import { findingsFromRecordPassInput, recordedAdvisorInput } from "../triage-findings.js";
import { testQualityFromArtifact } from "../mutation-scan.js";
import { readPacketOmissions } from "../simplify-scan.js";

const args = process.argv.slice(2);
const flag = (name: string): string | undefined => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};

const module = flag("--module");
const target = flag("--target");
const pass = flag("--pass");
const out = flag("--out");
const summary = flag("--summary");
const findingsPath = flag("--findings");
const executionReceiptsPath = flag("--execution-receipts");
const mutationArtifactPath = flag("--mutation-artifact");
// GitLab #2942: for an M6 verdict, the file simplify-scan wrote beside the reviewed packet, naming what it left out.
const omissionsPath = flag("--packet-omissions");
// #502: for an M1 semantic pass, record whether an M3 hotspot focus brief (scan-focus) was supplied
// to /vuln-scan. Presence of the flag ⇒ true; absence ⇒ left unrecorded (surfaced as "no focus").
const hotspotFocus = args.includes("--hotspot-focus") ? true : undefined;
// #530: for an M3 vitals pass, the worst-first top-K hotspot ranking (a JSON array of file paths).
// Surfaced by the m3 probe so cross-module enrichment (#515) fires from a captured-vitals pass too.
const hotspotsPath = flag("--hotspots");

if (!module || !target || !pass || !out) {
  console.error("usage: pnpm record-pass --module <M1..M10> --target <dir> --pass <name> --out <artifacts-dir> [--findings Finding[].json|TRIAGE.json] [--execution-receipts receipts.json] [--require-effectiveness-receipts] [--packet-omissions <file> (M6)]");
  process.exit(2);
}
if (!AUDIT_MODULES.includes(module as AuditModule)) {
  console.error(`--module must be one of ${AUDIT_MODULES.join(", ")}, got ${module}`);
  process.exit(2);
}

let findings: Finding[] | undefined;
let inputKind: "recorded-advisor-input" | undefined;
if (findingsPath) {
  if (!existsSync(findingsPath)) {
    console.error(`--findings file not found: ${findingsPath}`);
    process.exit(1);
  }
  const parsed = JSON.parse(readFileSync(findingsPath, "utf8")) as unknown;
  try {
    // The interactive triage skill writes a completed object so every dropped/duplicate candidate
    // remains auditable. The pass contains only its confirmed true positives; the legacy bare-array
    // path remains for mechanical/live producers that already emit report-schema findings.
    findings = findingsFromRecordPassInput(parsed);
    inputKind = recordedAdvisorInput(parsed) ? "recorded-advisor-input" : undefined;
    if (inputKind && module !== "M7") throw new Error(`a recorded advisor input is M7's, not ${module}'s`);
  } catch (error) {
    console.error(`--findings is neither a report-schema Finding[] nor a completed TRIAGE.json: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  }
}

let hotspots: string[] | undefined;
if (hotspotsPath) {
  if (!existsSync(hotspotsPath)) {
    console.error(`--hotspots file not found: ${hotspotsPath}`);
    process.exit(1);
  }
  const parsed = JSON.parse(readFileSync(hotspotsPath, "utf8"));
  if (!Array.isArray(parsed) || !parsed.every((h) => typeof h === "string")) {
    console.error(`--hotspots must be a JSON array of file-path strings (the top-K hotspot ranking): ${hotspotsPath}`);
    process.exit(1);
  }
  hotspots = parsed as string[];
}

let producerExecutionReceipts: ProducerExecutionReceipt[] | undefined;
if (executionReceiptsPath) {
  if (!existsSync(executionReceiptsPath)) {
    console.error(`--execution-receipts file not found: ${executionReceiptsPath}`);
    process.exit(1);
  }
  const parsed = JSON.parse(readFileSync(executionReceiptsPath, "utf8")) as unknown;
  if (!Array.isArray(parsed)) {
    console.error(`--execution-receipts must be a JSON array: ${executionReceiptsPath}`);
    process.exit(1);
  }
  try { assertUniqueProducerExecutionReceipts(parsed); } catch (error) {
    console.error(`--execution-receipts is invalid: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  }
  producerExecutionReceipts = parsed;
}
if (args.includes("--require-effectiveness-receipts") && !producerExecutionReceipts?.length) {
  console.error("record-pass: actual producer execution receipts are required for effectiveness liveness");
  process.exit(1);
}

try {
  const testQuality = mutationArtifactPath ? testQualityFromArtifact(JSON.parse(readFileSync(mutationArtifactPath, "utf8"))) : undefined;
  if (mutationArtifactPath && !testQuality) throw new Error("--mutation-artifact contains no measured M8 test-quality table");
  if (args.includes("--packet-omissions") && (!omissionsPath || module !== "M6")) throw new Error("--packet-omissions needs a file, and is M6's only");
  const folder = realFolder(resolve(target));
  const packetOmissions = omissionsPath ? readPacketOmissions(omissionsPath, folder) : undefined;
  const artifact = buildPassArtifact({
    module: module as AuditModule,
    target: folder,
    pass,
    generatedAt: new Date().toISOString(),
    summary,
    findings,
    hotspotFocus,
    hotspots,
    producerExecutionReceipts,
    testQuality,
    inputKind,
    packetOmissions,
  });
  const path = writePassArtifact(resolve(out), artifact);
  console.error(`Recorded ${module} ${pass} pass for ${resolve(target)}${findings ? ` (${findings.length} finding(s))` : ""} → ${path}`);
  // #1522: the slot accumulates, so say which tiers it now holds. Recording one tier used to delete
  // another's — silently, since the write said only what it had just written.
  const slot = JSON.parse(readFileSync(path, "utf8")) as PassArtifact;
  if (module === "M6" && !packetOmissions) console.error("  No --packet-omissions given: the report will say that what the reviewed packet left out is unknown.");
  console.error(`  ${module} slot now holds: ${[slot, ...(slot.priorPasses ?? [])].map((p) => `${p.pass} (${p.generatedAt})`).join(", ")}`);
} catch (err) {
  console.error(`record-pass: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
}
