// GitLab #4000: the row a module that reads the target in place writes for the entries it did not read because they are
// not regular files. Outside src/scan because each name is the client's and is redacted against the values the caller
// holds before it is encoded.

import { printedTreeName } from "./client-path-text.js";
import type { Finding } from "./findings.js";
import { LINK_STEP_LIMIT } from "./fs-walk.js";
import { checkUnreadablePaths } from "./scan/path-identity-coverage.js";

const NAMED = 10;

/**
 * `checks` names what therefore did not read them. `above` holds manifests found in folders over the target, each as a
 * path from its package folder on: they are not paths in the target, so they get a sentence and a check of their own.
 * `longLinks` are those of either list that are links too long to follow (GitLab#4079): what they lead to was not asked.
 */
export function specialFileRow(paths: readonly string[], id: string, checks: string, held: readonly string[], above: readonly string[] = [], longLinks: ReadonlySet<string> = new Set()): Finding | undefined {
  const evidenceLead = `These entries are not regular files (a FIFO, a socket or a device, or a link to one), so ${checks} did not read them:`;
  const [row] = checkUnreadablePaths(paths.length ? paths : above, id, {
    evidenceLead,
    impact: "What they hold or point to was not assessed by these checks, so an absence of findings in them is not clean.",
    fix: "Replace each with a regular file or remove it, then rerun the audit.",
  });
  if (!row) return undefined;
  const sentences: string[] = [];
  const list = (names: readonly string[]): string => `${[...names].sort().slice(0, NAMED).map((path) => printedTreeName(path, held)).join("; ")}${names.length > NAMED ? `; and ${names.length - NAMED} more` : ""}`;
  const special = paths.filter((path) => !longLinks.has(path));
  if (special.length) sentences.push(`${evidenceLead} ${list(special)}.`, "This is wrong once `test -f <path>` succeeds at the target root for every path named, or the path no longer exists.");
  const long = [...paths, ...above].filter((path) => longLinks.has(path));
  if (long.length) sentences.push(`These are links whose chain is longer than ${LINK_STEP_LIMIT} path steps, the most Harvey follows, so what they lead to was not asked and ${checks} did not open them: ${list(long)}. This is wrong once each path named is a regular file, not a link, or no longer exists.`);
  const overTarget = above.filter((path) => !longLinks.has(path));
  if (overTarget.length) {
    const named = [...overTarget].sort().slice(0, NAMED).map((path) => `\`${printedTreeName(path, held)}\``).join("; ");
    sentences.push(`Above the target: a folder over it holds ${named} that is not a regular file, so ${checks} did not resolve that package. This is wrong once \`test -f\` succeeds on that path in every folder over the target that has it.`);
  }
  const why = above.some((path) => longLinks.has(path)) ? "a link too long to follow" : "not a regular file";
  return { ...row, ...(paths.length ? {} : { title: `A package manifest above the target is ${why}, so it was not read` }), evidence: sentences.join(" ") };
}
