// GitLab #1544 / #1556: capture the npm registry's published dist.integrity for every
// integrity-bearing entry of every lockfile a tree's OSV inventory selects, keyed by name@version.
// Every entry is captured, not only today's vulnerable ones: osv-scanner's own pass reads OSV live,
// and an advisory published tomorrow for another package must not abort a deterministic replay for
// want of a snapshot answer. Any failed lookup aborts the capture.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { inventoryOsvInputs, type OsvScanResult } from "./dependencies.js";
import { lockfileArtifactSources } from "./lockfile-artifact-source.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { liveRegistryIntegritySource, recordingRegistryIntegritySource, type RegistryIntegritySnapshot, type RegistryIntegritySource } from "./registry-integrity.js";

export async function captureRegistryIntegrity(
  dir: string,
  capturedAt: string,
  live: RegistryIntegritySource = liveRegistryIntegritySource(),
): Promise<{ snapshot: RegistryIntegritySnapshot; selectedLockfiles: number }> {
  const context = new MechanicalScanContext(dir);
  try {
    const selected = inventoryOsvInputs(dir, context.paths).inputs.filter((input) => input.kind === "lockfile" && input.disposition === "selected");
    const identities = new Set<string>();
    for (const input of selected) {
      const sources = lockfileArtifactSources(input.path, readFileSync(join(dir, input.path), "utf8"));
      if (!sources) throw new Error(`${input.path} did not parse; a snapshot without its entries would replay as a degraded artifact`);
      for (const [identity, evidence] of sources) if (evidence.some((entry) => entry.kind === "integrity")) identities.add(identity);
    }
    return { snapshot: await askRegistry(identities, capturedAt, live), selectedLockfiles: selected.length };
  } finally {
    context.dispose();
  }
}

async function askRegistry(identities: Iterable<string>, capturedAt: string, live: RegistryIntegritySource): Promise<RegistryIntegritySnapshot> {
  const recorder = recordingRegistryIntegritySource(live, capturedAt);
  await Promise.all([...identities].map((identity) => {
    const at = identity.lastIndexOf("@");
    return recorder.source.publishedIntegrity(identity.slice(0, at), identity.slice(at + 1));
  }));
  return recorder.snapshot();
}

/** The npm name@version identities an OSV result's package inventory lists, one entry per distinct identity. */
function osvNpmIdentities(result: OsvScanResult): string[] {
  const identities = new Set<string>();
  for (const input of result.results ?? []) {
    for (const entry of input.packages ?? []) {
      const { name, version, ecosystem } = entry.package ?? {};
      if (ecosystem === "npm" && name && version) identities.add(`${name}@${version}`);
    }
  }
  return [...identities];
}

/**
 * GitLab #1556 fallback for a pin whose tree is not fetchable (GitLab #1399): ask the registry about
 * every npm name@version a committed advisory payload lists, instead of the lockfile's integrity-bearing
 * entries. It is a superset of what a clone-built capture holds (git and tarball dependencies have no
 * integrity hash, so the registry answers null for them), which never makes a replay abort for want of an
 * answer; it does not show whether a lockfile's own hashes match, so the caller records where it came from.
 */
export async function captureRegistryIntegrityFromAdvisoryPayload(
  result: OsvScanResult,
  capturedAt: string,
  live: RegistryIntegritySource = liveRegistryIntegritySource(),
): Promise<{ snapshot: RegistryIntegritySnapshot; selectedLockfiles: number }> {
  const identities = osvNpmIdentities(result);
  if (identities.length === 0) throw new Error("the advisory payload lists no npm name@version; a snapshot built from it would be empty");
  return { snapshot: await askRegistry(identities, capturedAt, live), selectedLockfiles: (result.results ?? []).filter((input) => (input.packages ?? []).length > 0).length };
}
