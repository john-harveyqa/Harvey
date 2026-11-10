// GitLab #1556: the per-target npm registry integrity capture a corpus snapshot-mode run replays,
// taken alongside the corpus advisory snapshot (src/corpus-advisory-snapshot.ts) for the same pin.
// Without it a snapshot-mode run has no registry source and every lockfile DEP-OSV row on a corpus
// target stays review (GitLab #1544), so the corpus could not show how the high-tier rule behaves
// on real repositories.
//
// Unlike the advisory snapshot it has no expiry: a published npm version's dist.integrity does not
// change, so the recorded answer for a version that was published stays what the registry served.
// That is all the capture protects. A `null` (not published) is only true as of capturedAt: a
// name@version the registry did not publish can be published later (the dependency-confusion
// shape), and a published version can be removed, so a replay says what the registry answered on
// that day, not what it answers now. Recapture when that difference matters. What can go stale
// is the lockfile, which the pin fixes, so a capture is bound to its pin and replay refuses a
// payload whose bytes or pin differ from the manifest.

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { gunzipSync } from "node:zlib";
import { parseRegistryIntegritySnapshot, snapshotRegistryIntegritySource, type RegistryIntegritySource } from "./scan/registry-integrity.js";

export const CORPUS_REGISTRY_INTEGRITY_DIR = resolve(import.meta.dirname, "scan/__fixtures__/corpus-registry-integrity");

export interface CorpusRegistryIntegrityEntry {
  file: string;
  sha256: string;
  targetCommit: string;
  capturedAt: string;
  /** Present only when the capture was NOT read from the pinned lockfile: it was built from the committed
   *  advisory payload's name@version list because the pin's tree could not be fetched (GitLab #1399). */
  derivedFrom?: { source: "advisory-payload"; advisorySha256: string; note: string };
}

export interface CorpusRegistryIntegrityManifest {
  schema: 1;
  targets: Record<string, CorpusRegistryIntegrityEntry>;
}

interface LoadedCorpusRegistryIntegrity {
  /** Replays the capture; an answer it lacks aborts the run (RegistryIntegrityAbort). */
  source: RegistryIntegritySource;
  digest: string;
  capturedAt: string;
  answers: number;
}

export function parseCorpusRegistryIntegrityManifest(value: unknown): CorpusRegistryIntegrityManifest {
  const bad = (reason: string): never => { throw new Error(`corpus registry integrity manifest ${reason}`); };
  if (typeof value !== "object" || value === null || Array.isArray(value) || (value as { schema?: unknown }).schema !== 1) return bad("has an unsupported or incomplete schema");
  const targets = (value as { targets?: unknown }).targets;
  if (typeof targets !== "object" || targets === null || Array.isArray(targets)) return bad("has no targets object");
  for (const [slug, entry] of Object.entries(targets)) {
    for (const field of ["file", "sha256", "targetCommit", "capturedAt"] as const) {
      if (typeof (entry as Record<string, unknown> | null)?.[field] !== "string" || (entry as Record<string, string>)[field]!.length === 0) return bad(`entry for ${slug} has an invalid ${field}`);
    }
    const derived = (entry as { derivedFrom?: unknown }).derivedFrom;
    if (derived !== undefined) {
      const fields = derived as { source?: unknown; advisorySha256?: unknown; note?: unknown } | null;
      if (fields?.source !== "advisory-payload" || typeof fields.advisorySha256 !== "string" || !/^[a-f0-9]{64}$/.test(fields.advisorySha256) || typeof fields.note !== "string" || fields.note.length === 0) return bad(`entry for ${slug} has an invalid derivedFrom`);
    }
  }
  return value as CorpusRegistryIntegrityManifest;
}

export function loadCorpusRegistryIntegrity(slug: string, expectedCommit: string, options: { dir?: string } = {}): LoadedCorpusRegistryIntegrity {
  const dir = options.dir ?? CORPUS_REGISTRY_INTEGRITY_DIR;
  const manifestPath = join(dir, "manifest.json");
  if (!existsSync(manifestPath)) throw new Error(`corpus registry integrity manifest is missing: ${manifestPath}`);
  const entry = parseCorpusRegistryIntegrityManifest(JSON.parse(readFileSync(manifestPath, "utf8"))).targets[slug];
  const recapture = "recapture it with tools/harvey-tsx src/cli/corpus-registry-integrity-snapshot.ts";
  if (!entry) throw new Error(`corpus registry integrity capture has no entry for ${slug}; ${recapture}`);
  if (entry.targetCommit !== expectedCommit) throw new Error(`corpus registry integrity capture for ${slug} covers ${entry.targetCommit}, not pinned target ${expectedCommit}; ${recapture}`);
  if (!/^[a-f0-9]{64}$/.test(entry.sha256)) throw new Error(`corpus registry integrity capture for ${slug} has an invalid digest`);
  const path = join(dir, entry.file);
  if (!existsSync(path)) throw new Error(`corpus registry integrity payload is missing: ${path}`);
  const bytes = readFileSync(path);
  const actual = createHash("sha256").update(bytes).digest("hex");
  if (actual !== entry.sha256) throw new Error(`corpus registry integrity payload for ${slug} hashes to ${actual}, not ${entry.sha256}`);
  const label = `the corpus registry integrity capture for ${slug}${entry.derivedFrom ? " (built from the advisory payload's name@version list, not read from the pinned lockfile)" : ""}`;
  let snapshot;
  try {
    snapshot = parseRegistryIntegritySnapshot(JSON.parse(gunzipSync(bytes).toString("utf8")), label);
  } catch (error) {
    throw new Error(`corpus registry integrity payload for ${slug} is corrupt: ${error instanceof Error ? error.message : String(error)}`);
  }
  return { source: snapshotRegistryIntegritySource(snapshot, label, "tools/harvey-tsx src/cli/corpus-registry-integrity-snapshot.ts"), digest: entry.sha256, capturedAt: snapshot.capturedAt, answers: Object.keys(snapshot.integrity).length };
}
