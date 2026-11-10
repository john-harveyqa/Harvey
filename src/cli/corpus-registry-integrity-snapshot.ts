import "./sync-stdio.js";
// GitLab #1556: capture the npm registry's published dist.integrity for every integrity-bearing
// lockfile entry of each pinned corpus target, so corpus snapshot-mode runs (corpus-drift,
// replay-current-mechanical) can replay the tier rule's registry lookups instead of leaving every
// lockfile DEP-OSV row at review. Run it alongside src/cli/corpus-advisory-snapshot.ts: the pin is
// the same, and a pin bump needs both recaptured.
//
//   tools/harvey-tsx src/cli/corpus-registry-integrity-snapshot.ts [--target <slug>] [--out <dir>]
//
// It queries registry.npmjs.org for public package versions only. A target whose pin does not
// clone or whose lookup fails is reported, skipped and leaves its committed capture untouched;
// the targets that did capture are still written, and the run exits 1 if any target failed. A
// failed target never overwrites a payload the committed manifest still references. The loop and
// manifest merge live in src/corpus-registry-integrity-refresh.ts (GitLab #1742).
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { assertKnownFlags, arg } from "./args.js";
import { assertPreparedTargetUnchanged, prepareCurrentMechanicalTarget } from "../corpus-mechanical-readiness.js";
import { CORPUS_REGISTRY_INTEGRITY_DIR } from "../corpus-registry-integrity.js";
import { refreshCorpusRegistryIntegrity } from "../corpus-registry-integrity-refresh.js";
import { EXTERNAL_CORPUS } from "../scan/external-corpus.js";
import { captureRegistryIntegrity } from "../scan/registry-integrity-capture.js";

assertKnownFlags(["--target", "--out"]);
const outDir = arg("--out") ?? CORPUS_REGISTRY_INTEGRITY_DIR;
const onlyTarget = arg("--target");
const targets = EXTERNAL_CORPUS.filter((target) => !onlyTarget || target.slug === onlyTarget);
if (targets.length === 0) {
  console.error(`corpus-registry-integrity-snapshot: no corpus target ${onlyTarget ?? "(all)"}`);
  process.exit(2);
}

mkdirSync(outDir, { recursive: true });
const { exitCode } = await refreshCorpusRegistryIntegrity({
  targets,
  outDir,
  capture: async (target, capturedAt) => {
    const dir = mkdtempSync(join(tmpdir(), `harvey-registry-integrity-${target.slug}-`));
    try {
      const prepared = prepareCurrentMechanicalTarget({ target, checkoutDir: join(dir, "checkout"), preparedDir: join(dir, "prepared"), cloneCacheDir: process.env.HARVEY_CORPUS_CACHE_DIR });
      const captured = await captureRegistryIntegrity(prepared.preparedDir, capturedAt);
      assertPreparedTargetUnchanged(prepared);
      return captured;
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
});
if (exitCode !== 0) process.exitCode = exitCode;
