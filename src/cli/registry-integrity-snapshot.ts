import "./sync-stdio.js";
// GitLab #1544: capture the npm registry's published dist.integrity for every integrity-bearing entry
// of every lockfile a target's OSV inventory selects, keyed by name@version, so a deterministic
// caller (the calibration dry-run, validate-calibration) can replay the tier rule's registry lookups.
// Every entry is captured, not only today's vulnerable ones: osv-scanner's own pass reads OSV live,
// and an advisory published tomorrow for another calibration package must not abort the dry-run for
// want of a snapshot answer. Any failed lookup aborts the capture.
//
//   tools/harvey-tsx src/cli/registry-integrity-snapshot.ts                       # targets/calibration
//   tools/harvey-tsx src/cli/registry-integrity-snapshot.ts --target <dir> --out <file.json>
//
// After recapturing the calibration snapshot, regenerate the dry-run artifact family: its lockfile
// OSV rows' tiers are decided from these bytes.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { arg, assertKnownFlags } from "./args.js";
import { inventoryOsvInputs } from "../scan/dependencies.js";
import { lockfileArtifactSources } from "../scan/lockfile-artifact-source.js";
import { MechanicalScanContext } from "../scan/mechanical-context.js";
import { CALIBRATION_REGISTRY_INTEGRITY_SNAPSHOT, liveRegistryIntegritySource, recordingRegistryIntegritySource } from "../scan/registry-integrity.js";

assertKnownFlags(["--target", "--out"]);
const repoRoot = resolve(import.meta.dirname, "../..");
const target = resolve(arg("--target") ?? resolve(repoRoot, "targets/calibration"));
const out = resolve(arg("--out") ?? resolve(repoRoot, CALIBRATION_REGISTRY_INTEGRITY_SNAPSHOT));

const context = new MechanicalScanContext(target);
try {
  const selected = inventoryOsvInputs(target, context.paths).inputs.filter((input) => input.kind === "lockfile" && input.disposition === "selected");
  const identities = new Set<string>();
  for (const input of selected) {
    const sources = lockfileArtifactSources(input.path, readFileSync(join(target, input.path), "utf8"));
    if (!sources) throw new Error(`${input.path} did not parse; a snapshot without its entries would replay as a degraded artifact`);
    for (const [identity, evidence] of sources) if (evidence.some((entry) => entry.kind === "integrity")) identities.add(identity);
  }
  const recorder = recordingRegistryIntegritySource(liveRegistryIntegritySource(), new Date().toISOString());
  await Promise.all([...identities].map((identity) => {
    const at = identity.lastIndexOf("@");
    return recorder.source.publishedIntegrity(identity.slice(0, at), identity.slice(at + 1));
  }));
  const snapshot = recorder.snapshot();
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, `${JSON.stringify(snapshot, null, 2)}\n`);
  const unpublished = Object.values(snapshot.integrity).filter((answer) => answer === null).length;
  console.log(`Captured ${Object.keys(snapshot.integrity).length} npm registry answers (${unpublished} not published) for ${selected.length} selected lockfile(s) -> ${out}`);
} finally {
  context.dispose();
}
