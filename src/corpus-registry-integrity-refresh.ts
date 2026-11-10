// GitLab #1742: the capture loop and manifest merge of
// src/cli/corpus-registry-integrity-snapshot.ts, taking the per-target capture as a callback so a
// test can drive a reachable and an unreachable target without a network or a forged upstream pin.
// A failed target is reported and skipped; the targets that did capture are still written, and a
// failed target never overwrites a payload the committed manifest still references.
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { parseCorpusRegistryIntegrityManifest, type CorpusRegistryIntegrityEntry, type CorpusRegistryIntegrityManifest } from "./corpus-registry-integrity.js";
import type { RegistryIntegritySnapshot } from "./scan/registry-integrity.js";

interface RegistryIntegrityRefreshTarget {
  slug: string;
  commit: string;
}

export async function refreshCorpusRegistryIntegrity<T extends RegistryIntegrityRefreshTarget>(options: {
  targets: readonly T[];
  outDir: string;
  /** Clones, prepares and captures one target; throws when its pin does not clone or a lookup fails. */
  capture: (target: T, capturedAt: string) => Promise<{ snapshot: RegistryIntegritySnapshot; selectedLockfiles: number; derivedFrom?: CorpusRegistryIntegrityEntry["derivedFrom"] }>;
}): Promise<{ exitCode: 0 | 1 }> {
  const { targets, outDir, capture } = options;
  const priorPath = join(outDir, "manifest.json");
  const prior: CorpusRegistryIntegrityManifest | undefined = existsSync(priorPath)
    ? parseCorpusRegistryIntegrityManifest(JSON.parse(readFileSync(priorPath, "utf8")))
    : undefined;
  const refreshed: Record<string, CorpusRegistryIntegrityEntry> = {};
  const failed: string[] = [];
  const staging = mkdtempSync(join(outDir, ".registry-integrity-refresh-"));
  try {
    for (const target of targets) {
      try {
        const capturedAt = new Date().toISOString();
        const { snapshot, selectedLockfiles, derivedFrom } = await capture(target, capturedAt);
        const bytes = gzipSync(`${JSON.stringify(snapshot)}\n`, { level: 9 });
        const digest = createHash("sha256").update(bytes).digest("hex");
        const file = `${target.slug}.${digest}.registry-integrity.json.gz`;
        writeFileSync(join(staging, file), bytes);
        refreshed[target.slug] = { file, sha256: digest, targetCommit: target.commit, capturedAt, ...(derivedFrom ? { derivedFrom } : {}) };
        const unpublished = Object.values(snapshot.integrity).filter((answer) => answer === null).length;
        console.error(`${target.slug}: ${Object.keys(snapshot.integrity).length} registry answer(s) (${unpublished} not published) over ${selectedLockfiles} selected lockfile(s); ${bytes.length} compressed byte(s)`);
      } catch (error) {
        failed.push(target.slug);
        console.error(`${target.slug}: NOT CAPTURED, ${error instanceof Error ? error.message : String(error)}`);
      }
    }
    if (Object.keys(refreshed).length === 0) {
      console.error(`corpus-registry-integrity-snapshot: no target captured (${failed.join(", ")}); ${outDir} is unchanged`);
      return { exitCode: 1 };
    }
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
    return { exitCode: failed.length > 0 ? 1 : 0 };
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
}
