// GitLab #3515, #3532: a client's own file or folder name can hold a credential, and client text prints such names in
// coverage rows. The path is judged as written, because percent-encoding hides a credential's shape from every later
// redactor, and it is withheld WHOLE when any of it reads as a credential: a credential can itself hold a slash, so the
// parts beside the one that matched can be the rest of the value (334-S1-2).

import { encodedTargetPath } from "./scan/target-path-identity.js";
import { environmentCredentialValues, redactSecrets } from "./secret-redact.js";

export const CREDENTIAL_SHAPED_NAME = "(a file whose name looks like a credential, not named)";

/** Whether a printed name is the placeholder, for a folder with its trailing `/`. */
export const isWithheld = (printed: string): boolean => printed === CREDENTIAL_SHAPED_NAME || printed === `${CREDENTIAL_SHAPED_NAME}/`;

export interface NameCheck {
  /** A further redactor the text's route passes through, for one whose rules the shared redactor does not hold. */
  readonly alsoMasks?: (text: string) => string;
  /** The same for each name in the path alone, where a caller's `alsoMasks` is asked once per path. Default: the shared redactor only. */
  readonly partMasks?: (text: string) => string;
  /** The environment's credential values, read once by a caller that checks many names: reading them is most of a check's cost. */
  readonly held?: readonly string[];
}

/** Whether a path, as written, holds a part a redactor would change: read whole, and each name in it alone. */
export function redactorChanges(raw: string, { alsoMasks = (text) => text, partMasks = (text) => text, held = environmentCredentialValues(process.env) }: NameCheck = {}): boolean {
  const changes = (text: string, masks: (text: string) => string): boolean => redactSecrets(text, held) !== text || masks(text) !== text;
  return changes(raw, alsoMasks) || (raw.includes("/") && raw.split("/").some((name) => name !== "" && changes(name, partMasks)));
}

/** `path` as client text may print it: as `write` spells it, or the placeholder. A folder's trailing `/` is kept, as Harvey's own mark. */
export function withheldName(path: string, check?: NameCheck, write: (path: string) => string = (written) => written): string {
  if (!redactorChanges(path, check)) return write(path);
  return path.endsWith("/") ? `${CREDENTIAL_SHAPED_NAME}/` : CREDENTIAL_SHAPED_NAME;
}

/** A path as a coverage row lists it: percent-encoded, or withheld. */
export const listedName = (path: string): string => withheldName(path, undefined, encodedTargetPath);
