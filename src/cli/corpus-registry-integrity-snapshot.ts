import "./sync-stdio.js";
// GitLab #1556: capture the npm registry's published dist.integrity for every integrity-bearing
// lockfile entry of each pinned corpus target, so corpus snapshot-mode runs (corpus-drift,
// replay-current-mechanical) can replay the tier rule's registry lookups instead of leaving every
// lockfile DEP-OSV row at review. Run it alongside src/cli/corpus-advisory-snapshot.ts: the pin is
// the same, and a pin bump needs both recaptured.
//
//   tools/harvey-tsx src/cli/corpus-registry-integrity-snapshot.ts [--target <slug>] [--out <dir>]
//
// It queries registry.npmjs.org for public package versions only. A target whose pin cannot be
// cloned or whose lookup fails is reported, skipped and leaves its committed capture untouched;
// the targets that did capture are still written, and the run exits 1 if any target failed. A
// failed target never overwrites a payload the committed manifest still references.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { assertKnownFlags, arg } from "./args.js";
import { assertPreparedTargetUnchanged, prepareCurrentMechanicalTarget } from "../corpus-mechanical-readiness.js";
import { CORPUS_REGISTRY_INTEGRITY_DIR, parseCorpusRegistryIntegrityManifest, type CorpusRegistryIntegrityEntry, type CorpusRegistryIntegrityManifest } from "../corpus-registry-integrity.js";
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
const priorPath = join(outDir, "manifest.json");
const prior: CorpusRegistryIntegrityManifest | undefined = existsSync(priorPath)
  ? parseCorpusRegistryIntegrityManifest(JSON.parse(readFileSync(priorPath, "utf8")))
  : undefined;
const refreshed: Record<string, CorpusRegistryIntegrityEntry> = {};
const failed: string[] = [];
const staging = mkdtempSync(join(outDir, ".registry-integrity-refresh-"));

try {
  for (const target of targets) {
    const dir = mkdtempSync(join(tmpdir(), `harvey-registry-integrity-${target.slug}-`));
    try {
      const prepared = prepareCurrentMechanicalTarget({ target, checkoutDir: join(dir, "checkout"), preparedDir: join(dir, "prepared"), cloneCacheDir: process.env.HARVEY_CORPUS_CACHE_DIR });
      const capturedAt = new Date().toISOString();
      const { snapshot, selectedLockfiles } = await captureRegistryIntegrity(prepared.preparedDir, capturedAt);
      assertPreparedTargetUnchanged(prepared);
      const bytes = gzipSync(`${JSON.stringify(snapshot)}\n`, { level: 9 });
      const digest = createHash("sha256").update(bytes).digest("hex");
      const file = `${target.slug}.${digest}.registry-integrity.json.gz`;
      writeFileSync(join(staging, file), bytes);
      refreshed[target.slug] = { file, sha256: digest, targetCommit: target.commit, capturedAt };
      const unpublished = Object.values(snapshot.integrity).filter((answer) => answer === null).length;
      console.error(`${target.slug}: ${Object.keys(snapshot.integrity).length} registry answer(s) (${unpublished} not published) over ${selectedLockfiles} selected lockfile(s); ${bytes.length} compressed byte(s)`);
    } catch (error) {
      failed.push(target.slug);
      console.error(`${target.slug}: NOT CAPTURED, ${error instanceof Error ? error.message : String(error)}`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
  if (Object.keys(refreshed).length === 0) {
    console.error(`corpus-registry-integrity-snapshot: no target captured (${failed.join(", ")}); ${outDir} is unchanged`);
    process.exitCode = 1;
  } else {
    const manifest: CorpusRegistryIntegrityManifest = { schema: 1, targets: { ...(prior?.targets ?? {}), ...refreshed } };
    for (const entry of Object.values(refreshed)) {
      const path = join(outDir, entry.file);
      if (existsSync(path)) {
        const existing = createHash("sha256").update(readFileSync(path)).digest("hex");
        if (existing !== entry.sha256) throw new Error(`existing registry integrity payload ${entry.file} has an unexpected digest`);
      } else renameSync(join(staging, entry.file), path);
    }
    const sorted = { schema: 1, targets: Object.fromEntries(Object.entries(manifest.targets).sort(([a], [b]) => a.localeCompare(b))) };
    const temporary = `${priorPath}.${process.pid}.tmp`;
    writeFileSync(temporary, `${JSON.stringify(sorted, null, 2)}\n`);
    renameSync(temporary, priorPath);
    console.error(`corpus-registry-integrity-snapshot: wrote ${Object.keys(refreshed).length} target(s) to ${outDir}${failed.length > 0 ? `; ${failed.length} not captured (${failed.join(", ")}), their committed captures are unchanged` : ""}`);
    if (failed.length > 0) process.exitCode = 1;
  }
} finally {
  rmSync(staging, { recursive: true, force: true });
}
