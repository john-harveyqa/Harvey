// GitLab #4000: the row a module that reads the target in place writes for the entries it did not read because they are
// not regular files. Outside src/scan because each name is the client's and is redacted against the values the caller
// holds before it is encoded.

import { printedTreeName } from "./client-path-text.js";
import type { Finding } from "./findings.js";
import { checkUnreadablePaths } from "./scan/path-identity-coverage.js";

const NAMED = 10;

/**
 * `checks` names what therefore did not read them. `above` holds manifests outside the target (in a folder over it, or in a
 * package it links to from elsewhere), each named without its folder names (GitLab #4041): they are not paths in the
 * target, so they get a sentence and a check of their own.
 */
export function specialFileRow(paths: readonly string[], id: string, checks: string, held: readonly string[], above: readonly string[] = []): Finding | undefined {
  const evidenceLead = `These entries are not regular files (a FIFO, a socket or a device, or a link to one), so ${checks} did not read them:`;
  const [row] = checkUnreadablePaths(paths.length ? paths : above, id, {
    evidenceLead,
    impact: "What they hold or point to was not assessed by these checks, so an absence of findings in them is not clean.",
    fix: "Replace each with a regular file or remove it, then rerun the audit.",
  });
  if (!row) return undefined;
  const sentences: string[] = [];
  if (paths.length) {
    const listed = [...paths].sort().slice(0, NAMED).map((path) => printedTreeName(path, held)).join("; ");
    const more = paths.length > NAMED ? `; and ${paths.length - NAMED} more` : "";
    sentences.push(`${evidenceLead} ${listed}${more}.`, "This is wrong once `test -f <path>` succeeds at the target root for every path named, or the path no longer exists.");
  }
  if (above.length) {
    const named = [...above].sort().slice(0, NAMED).map((path) => `\`${printedTreeName(path, held)}\``).join("; ");
    sentences.push(`Outside the target: a folder over it, a package the target links to, or a folder over that package, holds ${named} that is not a regular file, so ${checks} did not resolve that package. This is wrong once \`test -f\` succeeds on each named path in every folder over the target, and in every folder over the linked package, that has it, and every \`package.json\` inside the linked package is a regular file.`);
  }
  return { ...row, ...(paths.length ? {} : { title: "A package manifest outside the target is not a regular file, so it was not read" }), evidence: sentences.join(" ") };
}
