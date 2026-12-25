// GitLab #3515, #3532: a client's own file or folder name can hold a credential, and client text prints such names in
// coverage rows. The name is judged as written, because percent-encoding hides a credential's shape from every later
// redactor. Only the segment that reads as a credential is withheld, so the client keeps the folder it sits in; where a
// folder holds several such names each is numbered, so two files never read as one.

import { join } from "node:path";
import { readEntriesSafe } from "./fs-walk.js";
import { redactArtifact } from "./pentest/report.js";
import { encodedTargetPath } from "./scan/target-path-identity.js";
import { environmentCredentialValues, redactSecrets } from "./secret-redact.js";

export const CREDENTIAL_SHAPED_NAME = "(a file whose name looks like a credential, not named)";

// The pentest CLI's redactor knows shapes the shared one does not (a signed link's parameter, a Basic or Cookie value).
const artifactMask = (text: string): string => redactArtifact(text);

/** Whether a printed name has a withheld part. */
export const isWithheld = (printed: string): boolean => printed.includes(CREDENTIAL_SHAPED_NAME.slice(0, -1));

/** Whether a name, as written, is one client text withholds. */
export function redactorChanges(raw: string, alsoMasks: (text: string) => string = artifactMask): boolean {
  return redactSecrets(raw, environmentCredentialValues(process.env)) !== raw || alsoMasks(raw) !== raw;
}

function namesIn(folder: string): string[] {
  if (!folder) return []; // a caller with no folder to read numbers nothing, rather than reading Harvey's own
  try {
    const { entries, dangling } = readEntriesSafe(folder);
    return [...entries.map((entry) => entry.name), ...dangling].sort();
  } catch {
    return [];
  }
}

/**
 * `rel`, a `/`-separated name below `root`, as client text may print it: each segment a redactor would change (alone, or
 * beside the folders before it) is replaced. `write` spells every segment that is kept.
 */
export function withheldName(root: string, rel: string, alsoMasks?: (text: string) => string, write: (segment: string) => string = (segment) => segment): string {
  const segments = rel.split("/");
  const judged: string[] = [];
  const printed: string[] = [];
  for (const [at, segment] of segments.entries()) {
    const withheld = (name: string): boolean => redactorChanges([...judged, name].join("/"), alsoMasks);
    if (segment === "" || segment === "." || segment === ".." || !withheld(segment)) {
      judged.push(segment);
      printed.push(segment === "" ? "" : write(segment));
      continue;
    }
    const alike = namesIn(root && join(root, ...segments.slice(0, at))).filter(withheld);
    const number = alike.indexOf(segment) + 1;
    const text = number > 0 && alike.length > 1 ? `${CREDENTIAL_SHAPED_NAME.slice(0, -1)}, number ${number} of ${alike.length} such names in its folder, in name order)` : CREDENTIAL_SHAPED_NAME;
    judged.push(text);
    printed.push(text);
  }
  return printed.join("/");
}

/** A name as a coverage row lists it: percent-encoded as written, or withheld where a redactor would change it. */
export function listedName(root: string, path: string): string {
  return redactorChanges(path) ? withheldName(root, path, undefined, encodedTargetPath) : encodedTargetPath(path);
}
