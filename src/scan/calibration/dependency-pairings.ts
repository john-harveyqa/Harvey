import { readFileSync } from "node:fs";
import { join } from "node:path";
import { assertOsvExecution, type OsvAssessment, type OsvExecutionReceipt } from "../dependencies.js";
import { CALIBRATION_MANIFEST_OSV_SNAPSHOT, committedManifestAdvisorySource, type ManifestAdvisorySource } from "../manifest-osv.js";
import { MechanicalScanContext } from "../mechanical-context.js";
import { observeOsvInputs, runRegisteredDependencyDetectors } from "../mechanical-dependency-registry.js";
import type { ExecutedCorpusPair } from "../rule-corpus-pairing.js";

interface DependencyCorpusPair extends ExecutedCorpusPair {
  positive: ExecutedCorpusPair["positive"] & { assessment: OsvAssessment; execution: OsvExecutionReceipt };
  negative: ExecutedCorpusPair["negative"] & { assessment: OsvAssessment; execution: OsvExecutionReceipt };
}

type ScannedRoot = Awaited<ReturnType<typeof scanRoot>>;

async function scanRoot(targetDir: string, fixture: string, manifestAdvisories?: ManifestAdvisorySource) {
  const scanDir = join(targetDir, fixture);
  const context = new MechanicalScanContext(scanDir);
  try {
    const pkg = JSON.parse(readFileSync(join(scanDir, "package.json"), "utf8")) as {
      dependencies?: Record<string, string>; devDependencies?: Record<string, string>;
    };
    const osv = observeOsvInputs(context);
    assertOsvExecution(osv.assessment, osv.execution);
    const input = { context, pkg, osv, skipNetworkChecks: true, ...(manifestAdvisories ? { manifestAdvisories } : {}) };
    const early = await runRegisteredDependencyDetectors(input, "early");
    const supply = await runRegisteredDependencyDetectors({ ...input, priorFindings: early.findingsByDetector }, "supply");
    // The calibration root has no fixture directory; its tracked manifest stands for it in the pairing receipt.
    return { fixture: fixture === "." ? "package.json" : fixture, osv, findingsByDetector: { ...early.findingsByDetector, ...supply.findingsByDetector }, records: [...early.records, ...supply.records] };
  } finally { context.dispose(); }
}

function pair(testCase: { unit: string; detector: string; positive: string; negative: string; location: string; note: string }, positive: ScannedRoot, negative: ScannedRoot): DependencyCorpusPair {
  const positiveReceipt = positive.records.find((record) => record.detector === testCase.detector);
  const negativeReceipt = negative.records.find((record) => record.detector === testCase.detector);
  if (!positiveReceipt || !negativeReceipt) throw new Error(`Missing dependency pairing producer receipt: ${testCase.detector}`);
  return {
    unit: testCase.unit, detector: testCase.detector,
    positive: {
      entry: testCase.positive, fixture: positive.fixture, findings: positive.findingsByDetector[testCase.detector]!, receipt: positiveReceipt,
      assessment: positive.osv.assessment, execution: positive.osv.execution!,
    },
    negative: {
      entry: { id: testCase.negative, kind: "negative", cls: `Completed dependency root: ${testCase.unit}`, location: testCase.location, match: [testCase.unit], note: testCase.note },
      fixture: negative.fixture, findings: negative.findingsByDetector[testCase.detector]!, receipt: negativeReceipt,
      assessment: negative.osv.assessment, execution: negative.osv.execution!,
    },
  };
}

// These existing roots exercise missing input and complete package examination.
// supported-app holds only root lockfile metadata; test-quality supplies resolved packages.
// GitLab #1503: the declared-range disclosure pairs two lockfile-less b29 roots, both replaying the
// committed OSV snapshot: one declares a dist-tag the check has no range for, the other declares
// only assessable ranges and must draw no disclosure.
export async function observeDependencyCorpusPairs(targetDir: string): Promise<DependencyCorpusPair[]> {
  const positive = await scanRoot(targetDir, "fixtures/legacy-app");
  const negative = await scanRoot(targetDir, "test-quality");
  if (!positive.osv.assessment.inventory.inputs.some((input) => input.path === "package.json" && input.disposition === "missing-input")) {
    throw new Error("The dependency pairing positive no longer has its missing resolved input");
  }
  if (negative.osv.assessment.status !== "assessed" || !negative.osv.assessment.invocations.length ||
      negative.osv.assessment.invocations.some((input) => input.status !== "assessed" || input.examinedPackages.length === 0)) {
    throw new Error("The dependency pairing negative did not complete its selected package examination");
  }
  // GitLab #1719: the calibration root itself is the executed positive. Its manifest declares
  // dependencies its committed package-lock.json does not record (P-LOCKFILE-DRIFT-*); test-quality,
  // whose lockfile records everything its manifest declares, is the benign twin. Adding a fixture root
  // for this would change the pinned dry-run OSV capture's input inventory, so none is added.
  const drifted = await scanRoot(targetDir, ".");
  const testQualityNote ="Scored only against the independently executed test-quality root, whose selected lockfile resolves a nonempty package population. Absence of this taxonomy requires a completed producer receipt; it is not inferred from another root's aggregate output.";
  const snapshot = committedManifestAdvisorySource(CALIBRATION_MANIFEST_OSV_SNAPSHOT);
  const unassessed = await scanRoot(targetDir, "fixtures/b29-declared-range-unassessed", snapshot);
  const assessed = await scanRoot(targetDir, "fixtures/b29-next-patched-transitive", snapshot);
  return [
    pair({ unit: "Known-vulnerable dependency — coverage not assessed", detector: "osv-advisories", positive: "P-DEP-OSV-COVERAGE-NOT-ASSESSED", negative: "N-DEP-OSV-ASSESSMENT-COMPLETE", location: "(repo-wide)", note: testQualityNote }, positive, negative),
    pair({ unit: "Missing lockfile", detector: "lockfile-presence", positive: "P-MISSING-LOCKFILE", negative: "N-LOCKFILE-RESOLVED", location: "test-quality", note: testQualityNote }, positive, negative),
    pair({ unit: "Lockfile out of sync with manifest", detector: "lockfile-sync", positive: "P-LOCKFILE-DRIFT-JSONWEBTOKEN", negative: "N-LOCKFILE-IN-SYNC", location: "test-quality", note: "Scored only against the independently executed test-quality root, whose manifest dependencies are all recorded in its selected lockfile and whose producer receipt shows a nonzero examination. The positive is the calibration root, whose package.json declares dependencies package-lock.json does not record." }, drifted, negative),
    pair({ unit: "Known-vulnerable dependency — declared range not assessed", detector: "manifest-osv-advisories", positive: "P-DEP-OSVQ-COVERAGE", negative: "N-DEP-OSVQ-ASSESSMENT-COMPLETE", location: "(repo-wide)", note: "Scored only against the independently executed b29-next-patched-transitive root: a lockfile-less manifest whose every declared range, and next@16.4.1's own dependency specs, were checked against the committed OSV snapshot. Absence of the disclosure requires that completed, nonzero producer receipt." }, unassessed, assessed),
    // GitLab #1090: "Unpinned dependency" is a whole-manifest unit whose findings carry manifest
    // coordinates, not fixture paths, so the filename-stem derivation can never twin it. The
    // test-quality root's caret-ranged devDependencies draw the finding; the b29 patched root's
    // single exact pin (next@16.4.1) is the benign twin, observed with its own producer receipt.
    // GitLab #1768: "Copyleft license conflict" findings sit at a manifest coordinate, so no fixture path can
    // extend their name. The calibration root is the executed positive, as for the lockfile-sync row above:
    // its lockfile resolves @img/sharp-libvips-linux-riscv64 (LGPL-3.0-or-later), which no manifest declares
    // (P-LICENSE-COPYLEFT-TRANSITIVE). test-quality's lockfile records a license for each package it resolves
    // and none is copyleft, so it is the benign twin, observed with its own producer receipt. No lockfile
    // is added: a new root would change the pinned dry-run OSV capture's input inventory.
    pair({ unit: "Copyleft license conflict", detector: "dependency-license", positive: "P-LICENSE-COPYLEFT-TRANSITIVE", negative: "N-LICENSE-PERMISSIVE-ROOT", location: "test-quality", note: "Scored only against the independently executed test-quality root, whose selected lockfile records a license for every package it resolves and none of them is copyleft. Absence of this taxonomy requires a completed producer receipt; it is not inferred from a missing file." }, drifted, negative),
    pair({ unit: "Unpinned dependency", detector: "dependency-pinning", positive: "P-UNPINNED-DEP", negative: "N-DEP-PINNED-ROOT", location: "fixtures/b29-next-patched-transitive", note: "Scored only against the independently executed b29-next-patched-transitive root, whose one declaration is an exact pin. Absence of this taxonomy requires a completed producer receipt with a nonzero examination; it is not inferred from the root target's aggregate output." }, negative, assessed),
  ];
}
