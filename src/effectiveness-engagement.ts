// The engagement's side of effectiveness delivery (GitLab #1168): ask the upstream producer for its
// artifact, at the revision of the checkout that is producing the report, and hand the serialized
// artifact to the delivery projection. Kept apart from src/effectiveness-report.ts so the renderer,
// which loads that file, does not load the calibration corpus with it.

import { fileURLToPath } from "node:url";
import { buildEffectivenessSection, type EffectivenessSectionV1 } from "./effectiveness-report.js";
import { buildEffectivenessResult, serializeEffectivenessResult } from "./effectiveness-result.js";
import { readSourceRevision } from "./source-revision.js";

const REPO_ROOT = fileURLToPath(new URL("../", import.meta.url));

/** The serialized upstream artifact for this checkout, exactly as `effectiveness-result.ts --json` writes it. */
function currentArtifact(root: string, revision: string | undefined): string {
  return serializeEffectivenessResult(buildEffectivenessResult({ root, ...(revision ? { sourceRevision: revision } : {}) }));
}

/**
 * The effectiveness section for an engagement assembled by this checkout. A producer or a revision read that throws
 * yields a section that says so for all ten modules: the audit's own findings are still delivered,
 * and the report never shows a score that was not measured for it.
 */
export function engagementEffectiveness(produce: (root: string, revision: string | undefined) => string = currentArtifact, root: string = REPO_ROOT): EffectivenessSectionV1 {
  let revision: string | undefined;
  let serialized: string;
  try {
    // Inside the handling too: a checkout whose HEAD does not read as a revision must cost the
    // section, with its reason, and not the export of a finished audit.
    revision = readSourceRevision(root);
    serialized = produce(root, revision);
  } catch (error) {
    // The message can name local paths, so only the error's class reaches the document.
    serialized = `effectiveness result producer failed: ${error instanceof Error ? error.name : "error"}`;
  }
  return buildEffectivenessSection(serialized, revision ? { expectedRevision: revision } : {});
}
