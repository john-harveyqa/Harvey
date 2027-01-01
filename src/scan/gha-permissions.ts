// #1212 — GITHUB_TOKEN permission scope in GitHub Actions workflows.
//
// GitHub Actions IS already scanned: MEASURED 2026-07-27 against a deliberately hostile workflow,
// Harvey's own six-pack + custom invocation produced four registry classes from p/security-audit
// (mutable action tag, pull_request_target code checkout, run-shell injection, curl|sh). What it
// produced ZERO of, on the same run, was anything about the token's own scope — and that is the
// half that turns `pull_request_target` + a PR-head checkout from a nuisance into repository
// compromise. This closes that half.
//
// Two shapes, and only one of them is a pattern:
//   1. `permissions: write-all` — an explicit grant of every scope to GITHUB_TOKEN, at workflow or
//      job level. A fact in the file.
//   2. NO `permissions:` block anywhere in the workflow. In a repository whose default workflow
//      permissions are still "Read and write" (GitHub's setting for repos created before Feb 2023,
//      and for any org that has not changed it), the token then gets write scope on every job
//      implicitly. This is the more common shape by far and there is nothing in the file to match
//      on — it needs an ABSENCE check per workflow file, which is why this is a TS pass and not a
//      semgrep rule.
//
// Routing (#996): findings land in CI_PIPELINE_CATEGORY, reported in full but non-grading, exactly
// like the other GHA classes — a CI token scope is not app-surface exploitability. Shape 1 is an
// exact fact (`high`); shape 2 depends on a repository setting this scan cannot read, so it asks
// rather than asserts (`review`).

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { readNamesSafe } from "../fs-walk.js";
import type { Finding } from "../findings.js";
import { mechanicalFinding } from "./common.js";
import type { AdmittedFiles, MechanicalScanContext } from "./mechanical-context.js";
import { distinctPrinted, printedPath, redactedPath } from "./evidence-label.js";
import { CI_PIPELINE_CATEGORY } from "./semgrep.js";

const WORKFLOW_FILE = /\.ya?ml$/i;
// `permissions: write-all` at any indentation — top-level (whole workflow) or under a job.
const WRITE_ALL = /^(\s*)permissions:\s*write-all\s*$/;
// Any `permissions:` key at all, at any indentation, including the mapping form that opens a block.
const ANY_PERMISSIONS = /^\s*permissions:/;
// A workflow must declare jobs; a file under .github/workflows that has none is a reusable
// fragment or a stray, and has no token to scope.
const JOBS_KEY = /^jobs:/m;

export const WRITE_ALL_TAXONOMY = "GitHub Actions workflow grants write-all token permissions";
export const NO_PERMISSIONS_TAXONOMY = "GitHub Actions workflow declares no token permissions";

const WORKFLOW_PATH = /^\.github\/workflows\/([^/]+)$/;
const NESTED_WORKFLOW_PATH = /^\.github\/workflows\/.+\/[^/]+\.ya?ml$/i;
const SHOWN = 10;

const isWorkflowPath = (path: string): boolean => WORKFLOW_FILE.test(WORKFLOW_PATH.exec(path)?.[1] ?? "");

/**
 * The workflow files the check below opens. The producer's examined-unit receipt selects through this too, so the
 * number a client reads is the number of files read (GitLab #3520).
 */
export function admittedWorkflowPaths(context: AdmittedFiles): string[] {
  return context.paths.filter((path) => isWorkflowPath(path) && context.admittedFileSize(path) !== undefined).sort();
}

// GitLab #2116: in a mechanical scan the workflows come from the scan context's admitted files, so a
// workflow whose name the target-path identity contract refuses (and M1-PATH-00 discloses as not
// assessed) is never opened. A directory is listed only for a direct caller with no scan context.
function workflowFiles(target: string | AdmittedFiles): string[] {
  if (typeof target !== "string") return admittedWorkflowPaths(target).map((path) => path.slice(".github/workflows/".length));
  const wf = join(target, ".github", "workflows");
  if (!existsSync(wf)) return [];
  return readNamesSafe(wf).filter((f) => WORKFLOW_FILE.test(f)).sort();
}

function readWorkflow(target: string | AdmittedFiles, rel: string): string {
  if (typeof target === "string") return readFileSync(join(target, rel), "utf8");
  const text = target.readAdmittedText(rel);
  if (text === undefined) throw new Error(`${rel}: admitted workflow file could not be read`);
  return text;
}

export function checkWorkflowPermissions(target: string | AdmittedFiles): Finding[] {
  const findings: Finding[] = [];
  const names = workflowFiles(target);
  // GitLab #2800: a row's id, title, location and evidence carry the masked name; only the read below uses the file's own.
  // Two names that mask alike are numbered, so their rows are not collapsed as one finding.
  const shownNames = distinctPrinted(names, redactedPath);
  for (const [index, name] of names.entries()) {
    const shown = shownNames[index]!;
    const rel = `.github/workflows/${shown}`;
    const lines = readWorkflow(target, `.github/workflows/${name}`).split("\n");
    const raw = lines.join("\n");
    if (!JOBS_KEY.test(raw)) continue;

    const writeAll = lines.findIndex((l) => WRITE_ALL.test(l));
    if (writeAll >= 0) {
      const scope = WRITE_ALL.exec(lines[writeAll]!)![1] === "" ? "the whole workflow" : "a job";
      findings.push(
        mechanicalFinding({
          id: `CI-GHA-WRITE-ALL-${shown}`,
          title: `${rel} grants GITHUB_TOKEN write-all`,
          severity: "High",
          category: CI_PIPELINE_CATEGORY,
          taxonomy: WRITE_ALL_TAXONOMY,
          location: `${rel}:${writeAll + 1}`,
          evidence: `\`permissions: write-all\` is declared for ${scope} in ${rel}, giving GITHUB_TOKEN every scope GitHub offers — contents, packages, deployments, id-token, and write access to issues, pull requests and actions.`,
          impact:
            "Any code that runs in this workflow — a build script, a third-party action, an injected string from a pull-request title — acts with full write access to the repository. Combined with a pull_request_target trigger that checks out the PR head, this is the standard path from an untrusted PR to a repository takeover.",
          fix: "Replace write-all with the narrowest block the jobs actually need (`permissions: { contents: read }` at the top of the workflow, widened per job only where a job genuinely writes). Set the repository default workflow permissions to read-only so an omitted block is safe too.",
          precisionTier: "high",
        }),
      );
      continue;
    }

    if (lines.some((l) => ANY_PERMISSIONS.test(l))) continue;
    findings.push(
      mechanicalFinding({
        id: `CI-GHA-NO-PERMISSIONS-${shown}`,
        title: `${rel} declares no GITHUB_TOKEN permissions`,
        severity: "Medium",
        category: CI_PIPELINE_CATEGORY,
        taxonomy: NO_PERMISSIONS_TAXONOMY,
        location: rel,
        evidence: `${rel} defines jobs but has no \`permissions:\` block at workflow or job level, so GITHUB_TOKEN inherits the repository's DEFAULT workflow permissions. That default is a repository/organisation setting this scan cannot read.`,
        impact:
          "Where the default is still 'Read and write' — GitHub's setting for repositories created before February 2023, and for any organisation that has not changed it — every job in this workflow runs with a token that can push commits, publish packages and edit pull requests, whether or not it needs to.",
        fix: "Add an explicit least-privilege block (`permissions: { contents: read }`) at the top of the workflow and widen it per job where a job genuinely writes. Independently, set the repository/organisation default workflow permissions to read-only.",
        precisionTier: "review",
      }),
    );
  }
  return findings;
}

type WorkflowInventory = AdmittedFiles & Pick<MechanicalScanContext, "unadmittedPaths" | "unreadablePaths" | "unassessedAliases" | "unfollowedLinks" | "wideDirectories">;

const listed = (entries: readonly string[]): string =>
  `${entries.slice(0, SHOWN).join("; ")}${entries.length > SHOWN ? `; and ${entries.length - SHOWN} more` : ""}`;

/**
 * GitLab #3520: the workflow files the scan found and checkWorkflowPermissions did not open, on M11's own rows. The
 * M1 path, link, unreadable and wide-directory rows name them too, and none of those rows moves M11's status.
 */
export function checkUnreadWorkflows(context: WorkflowInventory): Finding[] {
  // The entry itself, or the folder that holds the workflows: either way a workflow file may be there unread.
  const concerns = (path: string): boolean => {
    const entry = path.replace(/\/$/, "");
    return entry === ".github" || entry === ".github/workflows" || isWorkflowPath(entry);
  };
  // Each line is printed as it is collected, and no raw path is kept: the source-text check (GitLab #1959) follows a
  // collection's receiver through `.map`, so a path masked inside one would still read as quoted.
  const unread: string[] = [];
  const name = (paths: readonly string[], why: string): void => {
    for (const path of paths) if (concerns(path)) unread.push(`${printedPath(path)} (${why})`);
  };
  name(context.unadmittedPaths, "its name is outside the path identity contract");
  name(context.unreadablePaths, "the audit was not permitted to read it");
  // A link above the workflows folder, or in it, can be named in the scope's rows by another path (GitLab #3908).
  const above = context.unfollowedLinks?.at(".github/workflows");
  const inside = context.unfollowedLinks?.below(".github/workflows", () => false) ?? [];
  name([...new Set([...context.unassessedAliases, ...(above ? [above] : []), ...inside].map((alias) => alias.path))], "a link or special file the scan does not follow or open");
  name(context.wideDirectories.map((directory) => directory.path), "a directory wider than the per-directory bound");
  unread.sort();
  const nested: string[] = [];
  for (const path of context.paths) if (NESTED_WORKFLOW_PATH.test(path) && context.admittedFileSize(path) !== undefined) nested.push(printedPath(path));
  nested.sort();
  const row = { severity: "Info", category: CI_PIPELINE_CATEGORY, location: ".github/workflows", status: "Open", value: 1, ease: 4, safety: 5, mechanical: true } as const;
  const findings: Finding[] = [];
  if (unread.length > 0) {
    findings.push({
      ...row,
      id: "M11-WORKFLOW-UNREAD-00",
      confidence: "N/A",
      title: `${unread.length} workflow ${unread.length === 1 ? "path" : "paths"} under .github/workflows found and NOT read`,
      taxonomy: "Coverage — workflow file not read",
      coverageClass: "core-not-run",
      evidence: `The scan found these and did not read them: ${listed(unread)}. They are not in the count of workflow files read.`,
      impact: "Any token permission these workflows grant or leave to the repository default was not checked, so an absence of findings for them is not assessed, not clean.",
      fix: "Make each one a readable regular file with a printable name inside the repository, then rerun the audit; or review it by hand.",
    });
  }
  if (nested.length > 0) {
    findings.push({
      ...row,
      id: "M11-WORKFLOW-NESTED-00",
      confidence: "N/A",
      title: `${nested.length} YAML ${nested.length === 1 ? "file" : "files"} in a subfolder of .github/workflows left out of the workflow files read`,
      taxonomy: "Coverage — YAML in a workflow subfolder not read as a workflow",
      coverageClass: "method-limit",
      evidence: `GitHub Actions runs workflows only from files directly inside .github/workflows, so the token-permission check does not read these and the count of workflow files read leaves them out: ${listed(nested)}.`,
      impact: "GitHub starts no workflow from these files. One that was meant to run as a workflow does not; if it is moved up a level it starts to run with permissions this check has not looked at.",
      fix: "Move a workflow that should run directly into .github/workflows, or move other YAML out of that folder, then rerun the audit.",
    });
  }
  return findings;
}
