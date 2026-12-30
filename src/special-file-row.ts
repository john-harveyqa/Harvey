// GitLab #4000: the row a module that reads the target in place writes for the entries it did not read because they are
// not regular files. Outside src/scan because each name is the client's and is redacted against the values the caller
// holds before it is encoded.

import { printedTreeName } from "./client-path-text.js";
import type { Finding } from "./findings.js";
import { checkUnreadablePaths } from "./scan/path-identity-coverage.js";

const NAMED = 10;

/** `checks` names what therefore did not read them. */
export function specialFileRow(paths: readonly string[], id: string, checks: string, held: readonly string[]): Finding | undefined {
  const evidenceLead = `These entries are not regular files (a FIFO, a socket or a device, or a link to one), so ${checks} did not read them:`;
  const [row] = checkUnreadablePaths(paths, id, {
    evidenceLead,
    impact: "What they hold or point to was not assessed by these checks, so an absence of findings in them is not clean.",
    fix: "Replace each with a regular file or remove it, then rerun the audit. This row is wrong once `test -f <path>` succeeds at the target root for every path named, or the path no longer exists.",
  });
  const listed = [...paths].sort().slice(0, NAMED).map((path) => printedTreeName(path, held)).join("; ");
  const more = paths.length > NAMED ? `; and ${paths.length - NAMED} more` : "";
  return row && { ...row, evidence: `${evidenceLead} ${listed}${more}.` };
}
