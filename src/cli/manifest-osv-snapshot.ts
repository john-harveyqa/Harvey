import "./sync-stdio.js";
// GitLab #1503: capture the OSV (and npm registry) answers the declared-range dependency check
// needs for one target, keyed by query, so a deterministic caller can replay them. The capture runs
// the real producer against a recording live source, so the snapshot holds exactly the queries a
// scan of that target makes — no more, no fewer — and any failed query aborts the capture.
//
//   tools/harvey-tsx src/cli/manifest-osv-snapshot.ts                       # targets/calibration
//   tools/harvey-tsx src/cli/manifest-osv-snapshot.ts --target <dir> --out <file.json>
//
// After recapturing the calibration snapshot, regenerate the dry-run artifact family: its
// declared-range rows are built from these bytes.
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { arg, assertKnownFlags } from "./args.js";
import { inventoryOsvInputs } from "../scan/dependencies.js";
import { MechanicalScanContext } from "../scan/mechanical-context.js";
import { CALIBRATION_MANIFEST_OSV_SNAPSHOT, checkManifestOsvAdvisories, liveManifestAdvisorySource, lockfileLessManifests, recordingManifestAdvisorySource } from "../scan/manifest-osv.js";

assertKnownFlags(["--target", "--out"]);
const repoRoot = resolve(import.meta.dirname, "../..");
const target = resolve(arg("--target") ?? resolve(repoRoot, "targets/calibration"));
const out = resolve(arg("--out") ?? resolve(repoRoot, CALIBRATION_MANIFEST_OSV_SNAPSHOT));

const context = new MechanicalScanContext(target);
try {
  const { manifests } = lockfileLessManifests(target, inventoryOsvInputs(target, context.paths));
  if (manifests.length === 0) {
    console.error(`${target} has no lockfile-less manifest; there is nothing to snapshot.`);
    process.exit(1);
  }
  const recorder = recordingManifestAdvisorySource(liveManifestAdvisorySource(), new Date().toISOString());
  await checkManifestOsvAdvisories({ manifests, source: recorder.source, curatedFindings: [] });
  const snapshot = recorder.snapshot();
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, `${JSON.stringify(snapshot, null, 2)}\n`);
  console.log(`Captured ${Object.keys(snapshot.osv).length} OSV package queries and ${Object.keys(snapshot.registry).length} npm registry manifests for ${manifests.length} lockfile-less manifest(s) -> ${out}`);
} finally {
  context.dispose();
}
