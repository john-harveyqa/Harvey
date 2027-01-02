// M11 — Delivery pipeline security (GitLab #3498; registered as a module by GitLab #3499).
//
// The module answers one question for the client: can someone outside the team tamper with what is built and
// released? Until #3499 its rows were delivered by M1 under the "CI/CD pipeline hygiene" category. They are the same
// rows now, with the same ids, bodies and taxonomies, so a re-audit diff against an earlier findings.json pairs them;
// what changed is the module that owns and delivers them. The rule that says a row is M11's is here, once, and
// report-template/dispositions.mjs holds the same category string for the renderer (src/pipeline-security.test.ts
// fails when the two differ).
//
// Scope (operator rulings 2026-12-24): the pipeline only, GitHub Actions only. Dependency checks stay under M1.

import { createHash } from "node:crypto";
import { printedTreeName } from "./audit-coverage.js";
import type { Finding } from "./findings.js";
import { CI_PIPELINE_CATEGORY } from "./scan/semgrep.js";
import type { SemgrepDiagnosticEvidence, SemgrepExecutionOutcomeReceipt } from "./scan/semgrep-family-cache.js";
import { heldCredentials } from "./secret-redact.js";

/**
 * Whether a finding is M11's. Every producer routes by this category: the token-permission pass
 * (src/scan/gha-permissions.ts) and the outsider-chain check (src/scan/gha-outsider-chain.ts) set it on every row, and
 * the Semgrep adapter sets it on a rule match located in a file under `.github/workflows/` (src/scan/semgrep.ts).
 */
export const isPipelineFinding = (finding: Pick<Finding, "category">): boolean => finding.category === CI_PIPELINE_CATEGORY;

/** GitHub reads a workflow only from a file directly inside `.github/workflows`; a nested folder holds none. */
const WORKFLOW_FILE = /^\.github\/workflows\/[^/]+\.ya?ml$/i;

/** The id of the row the Semgrep adapter emits when its pass did not run (semgrepUnavailableFinding, src/scan/semgrep.ts). */
export const SEMGREP_NOT_RUN_ID = "SEM-00";

/** The row that counts the files Semgrep errored on or skipped (semgrepErrorFinding), and the ids of a rule family's unresolved-run row. */
const SEMGREP_ERROR_ID = "SEM-ERR-00";
const FAMILY_UNRESOLVED_PREFIX = "SEM-APPLICABILITY-UNRESOLVED-";
const SEMGREP_GAP_MEANING = "An absence of the Semgrep workflow classes there is not assessed, not clean.";

/** The mechanical configuration producer that reads workflow files (src/scan/mechanical-configuration-registry.ts). */
export const WORKFLOW_PRODUCER = "workflow-permissions";

/**
 * The workflow files one scan read, counted from that scan's own producer receipt and never from a second walk, and what
 * its Semgrep half left unread. `semgrepGap` is null when that half has no gap and is never left out, so a receipt that
 * does not say reads as malformed rather than as complete.
 */
export interface PipelineWorkflowPopulation {
  schema: 1;
  workflowFiles: { files: number; pathsSha256: string };
  semgrepGap: string | null;
}

interface ProducerUnits {
  detector: string;
  status?: string;
  examinedUnitIdentities: readonly { identity: string }[];
}

/** What M11 reads of one mechanical scan (MechanicalScanResult, src/scan/mechanical.ts). */
interface PipelineScan {
  phases: readonly { producers?: readonly ProducerUnits[] }[];
  findings: readonly Pick<Finding, "id" | "coverageClass">[];
  semgrepDiagnostics: Pick<SemgrepDiagnosticEvidence, "errors" | "skipped">;
  semgrepOutcome?: Pick<SemgrepExecutionOutcomeReceipt, "families">;
}

/**
 * A path whose Semgrep rows are M11's (the adapter's own category test, src/scan/semgrep.ts), or a folder that holds one:
 * the target root, `.github` and `.github/workflows`, which a skip record can name in place of the files.
 */
const PIPELINE_PATH = /(?:^|\/)\.github(?:\/workflows(?:\/.*)?)?\/?$/s;
const coversWorkflows = (path: string): boolean => path === "" || PIPELINE_PATH.test(path);

const NAMED_PATHS = 25;
const namedPaths = (paths: readonly string[]): string => {
  const held = heldCredentials();
  return paths.slice(0, NAMED_PATHS).map((path) => (path === "" ? "the whole target" : printedTreeName(path, held))).join(", ")
    + (paths.length > NAMED_PATHS ? `, and ${paths.length - NAMED_PATHS} more` : "");
};

/**
 * The one answer to "did Semgrep's workflow rules read every workflow file?", for the M11 probe and the free scorecard
 * alike: null when nothing says otherwise. The file names come from the scan's own diagnostic records and never from the
 * SEM-ERR-00 row, whose text stops at 25 identities, so a workflow file past that point is still named here.
 *
 * A family that ran with a language selector Harvey's table does not resolve is a method note (coverageClass
 * `method-limit`), and two registry packs carry one on every scan, so it is no gap here, as it is none on M1.
 */
export function pipelineSemgrepGap(scan: Omit<PipelineScan, "phases">): string | null {
  if (scan.findings.some((finding) => finding.id === SEMGREP_NOT_RUN_ID)) {
    return `The Semgrep rules that read workflow files did not run in this scan (${SEMGREP_NOT_RUN_ID}, listed under M1, states why), so only the token-permission pass and the outsider-chain check read them. ${SEMGREP_GAP_MEANING}`;
  }
  const gaps: string[] = [];
  const relative = (path: string): string => path.replace(/^<SEMGREP_TARGET_ROOT>\/?/, "");
  const records = [...scan.semgrepDiagnostics.errors, ...scan.semgrepDiagnostics.skipped];
  const unread = [...new Set(records.flatMap((row) => (row.path ? [relative(row.path)] : [])).filter(coversWorkflows))].sort();
  if (unread.length > 0) {
    gaps.push(`Semgrep reported an error on or skipped ${unread.length} path(s) that are or hold workflow files, so its workflow rules did not fully read them: ${namedPaths(unread)}. ${SEMGREP_ERROR_ID}, listed under M1, gives the counts for the whole scan.`);
  }
  const unnamed = records.filter((row) => !row.path).length;
  if (unnamed > 0) gaps.push(`${unnamed} Semgrep error or skip record(s) name no file, so a workflow file may be among those not fully read (${SEMGREP_ERROR_ID}, listed under M1).`);

  for (const family of scan.semgrepOutcome?.families ?? []) {
    if (family.status === "succeeded" && family.taintCoverage === "not-assessed") {
      const timedOut = [...new Set(family.attempts.flatMap((attempt) => attempt.diagnosticCensus.fixpointTimeoutPaths).map(relative).filter(coversWorkflows))].sort();
      if (timedOut.length > 0) gaps.push(`A data-flow rule of Semgrep rule family ${family.id} did not finish on ${namedPaths(timedOut)} (SEM-TAINT-NA-${family.id}, listed under M1).`);
    }
    if (family.status !== "not-assessed") continue;
    const { candidatePaths, unresolvedLanguages } = family.applicability.population;
    const covers = candidatePaths.some(coversWorkflows);
    if (!covers && unresolvedLanguages.length === 0) continue;
    // The row's id ends with this digest of the family's id (semgrepApplicabilityFindings); a family with no row is a gap.
    const digest = createHash("sha256").update(family.id).digest("hex").slice(0, 8).toUpperCase();
    const row = scan.findings.find((finding) => finding.id.startsWith(FAMILY_UNRESOLVED_PREFIX) && finding.id.endsWith(`-${digest}`));
    if (row?.coverageClass === "method-limit") continue;
    gaps.push(`Semgrep rule family ${family.id}, ${covers ? "whose rules apply to workflow files," : `whose rules may apply to workflow files (language selector(s) ${unresolvedLanguages.join(", ")} are not resolved),`} has no completed run in this scan (${row?.id ?? FAMILY_UNRESOLVED_PREFIX}, listed under M1).`);
  }
  return gaps.length > 0 ? `${gaps.join(" ")} ${SEMGREP_GAP_MEANING}` : null;
}

/** Absent when the scan carries no receipt for the workflow producer: the caller then reports not assessed, not zero. */
export function pipelineWorkflowPopulation(scan: PipelineScan): PipelineWorkflowPopulation | undefined {
  const record = scan.phases.flatMap((phase) => phase.producers ?? []).find((producer) => producer.detector === WORKFLOW_PRODUCER);
  // GitLab #4138: a stopped pass examined nothing, which is not a target with no workflow file.
  if (!record || record.status === "not-assessed") return undefined;
  const paths = [...new Set(record.examinedUnitIdentities.map((unit) => unit.identity).filter((path) => WORKFLOW_FILE.test(path)))].sort();
  return { schema: 1, workflowFiles: { files: paths.length, pathsSha256: createHash("sha256").update(JSON.stringify(paths)).digest("hex") }, semgrepGap: pipelineSemgrepGap(scan) };
}

/** Reads the receipt back from quick-scan's JSON report; anything malformed is no receipt. */
export function readPipelineWorkflowPopulation(report: unknown): PipelineWorkflowPopulation | undefined {
  if (!report || typeof report !== "object") return undefined;
  const population = (report as { m11WorkflowPopulation?: Partial<PipelineWorkflowPopulation> }).m11WorkflowPopulation;
  const files = population?.workflowFiles;
  if (!population || population.schema !== 1 || !files || !Number.isSafeInteger(files.files) || files.files < 0 || typeof files.pathsSha256 !== "string" || !/^[a-f0-9]{64}$/.test(files.pathsSha256)) return undefined;
  const semgrepGap = population.semgrepGap;
  if (semgrepGap !== null && (typeof semgrepGap !== "string" || semgrepGap === "")) return undefined;
  return { schema: 1, workflowFiles: { files: files.files, pathsSha256: files.pathsSha256 }, semgrepGap };
}

// The sentences a client reads. They cite no tracker number: the grading rule and the settings check are separate work.

/** Why M11 rows are outside every grade and severity headline in this version (GitLab #3499, criterion 7). */
export const PIPELINE_UNGRADED_REASON =
  "Delivery pipeline findings are reported in full and are not counted toward any grade or headline severity count in this version of the audit. " +
  "Whether a workflow can be reached and misused by someone outside the team depends on repository settings this audit did not read: " +
  "who may open pull requests, the default permissions of the workflow token, and whether a workflow run from an outside contributor needs approval.";

export const PIPELINE_SCOPE =
  "GitHub Actions workflow files directly inside .github/workflows were read from source; the number of workflow files read does not include local action definitions (action.yml). Pipeline definitions of other systems are not read by this module.";

/** The shapes the outsider-chain check has no reading of (GitLab #3523): stated on every examined row, found or not. */
export const PIPELINE_CHAIN_LIMITS =
  "The check that joins an outsider's event, the contributor's code and write access or secrets in one job reads jobs started by pull_request_target, workflow_run or issue_comment, and code fetched by actions/checkout, git or gh pr checkout. " +
  "It does not read a job started by another event an outsider can cause (such as issues or discussion_comment) or code fetched another way (curl, the archive download API, a github-script step), and it lists a personal or app access token as a secret, not as write access. " +
  "It reads a run: script as a POSIX shell script, reports a chain as review-level unless a command it knows runs the fetched files outside any shell condition, does not check a known tool pointed at another directory (make -C), and does not look for an access check inside a package script or make target. " +
  "It sees the base branch checked out again only in plain forms (actions/checkout of this repository into the same folder, or git checkout, switch or reset --hard naming main, master, or the default or base branch or commit); any other spelling is not recognised and does not lower the finding.";

export const PIPELINE_NO_WORKFLOWS =
  "No GitHub Actions workflow file was found directly inside .github/workflows (the folder is absent, or holds no .yml or .yaml file the scan admitted), " +
  "so there was no pipeline definition for this module to read. This is not a clean result for a pipeline defined in another system, which this module does not read.";

export const PIPELINE_SETTINGS_NOT_READ =
  "The repository's GitHub settings were not read: this version of the audit has no check of the default permissions of the workflow token, the approval rule for workflow runs from outside contributors, or branch protection. " +
  "A finding that depends on one of those settings is reported from the workflow file alone.";

/** What the connected tier lacks, with its provenance and what would show the reason is no longer true. */
export const PIPELINE_SETTINGS_NOT_ASSESSED = {
  instance: "repository settings",
  reason: PIPELINE_SETTINGS_NOT_READ,
  provenance: "MEASURED" as const,
  falsifier:
    "git grep -q default_workflow_permissions -- src ':!src/pipeline-security.ts' ':!src/pipeline-security.test.ts' exits 0 once code that reads the setting exists (1 while none does, 127 where git cannot run); a connected run-audit then replaces this row with that check's result",
};
