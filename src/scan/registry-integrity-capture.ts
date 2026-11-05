// GitLab #1544 / #1556: capture the npm registry's published dist.integrity for every
// integrity-bearing entry of every lockfile a tree's OSV inventory selects, keyed by name@version.
// Every entry is captured, not only today's vulnerable ones: osv-scanner's own pass reads OSV live,
// and an advisory published tomorrow for another package must not abort a deterministic replay for
// want of a snapshot answer. Any failed lookup aborts the capture.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { inventoryOsvInputs } from "./dependencies.js";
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
    const recorder = recordingRegistryIntegritySource(live, capturedAt);
    await Promise.all([...identities].map((identity) => {
      const at = identity.lastIndexOf("@");
      return recorder.source.publishedIntegrity(identity.slice(0, at), identity.slice(at + 1));
    }));
    return { snapshot: recorder.snapshot(), selectedLockfiles: selected.length };
  } finally {
    context.dispose();
  }
}
