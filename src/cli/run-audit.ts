// The full-audit runner (#229) — runs all ten modules against a target and DERIVES the coverage
// ledger from what actually executed.
//
//   tools/harvey-tsx src/cli/run-audit.ts <target-dir> [--connected] [--dynamic] [--llm]
//       [--out coverage.json] [--findings-out engagement.json] [--sarif-out findings.sarif]
//       [--sbom-out sbom.json] [--meta meta.json]
//       [--semgrep-registry-dir <restored-snapshot>]
//       [--verify-credentials]   the client agreed to live testing of found credentials (GitLab #2898); off without it
//       [--readiness-plan-out readiness-plan.json]
//       [--readiness-execute-out readiness-execution.json --readiness-authorizations authority.json --readiness-allow-target-install]
//       [--artifacts-dir dir] [--supabase <project-ref>]... [--allow-target-install]
//       [--journey-run run-dir | --journey-authorization authority.json] [--journey-confirmation journeys.json]
//       [--schema <path>]... | [--schema <app-name>=<path>]...
//
// --schema (#529, per-app form #538): an explicit schema location for M10's schema tier (a
// migrations dir or a single .sql file), tried ahead of the conventional-location probe. For a
// target whose schema is not at supabase/migrations, prisma/migrations, drizzle/, db/, or
// schema.sql. REPEATABLE, two forms:
//   --schema <path>              a single-target hint (applies when the target enumerates ≤1 app —
//                                 back-compat with #529's original single-value behavior).
//   --schema <app-name>=<path>   a per-app hint on a monorepo, keyed by the app name run-audit
//                                 discovers (printed at startup when apps are enumerated — see
//                                 "Monorepo apps enumerated" below). One pair per app whose layout
//                                 the conventional-location probe would not find; other apps still
//                                 fall back to that probe.
// Both forms may appear in the same invocation (bare paths and app=path pairs are independent), but
// mixing them for the SAME app is not meaningful — the bare path never applies once >1 app is
// enumerated.
//
// #770: when neither a hint nor the conventional-location probe finds anything, the schema tier
// falls back to discovering schema DDL itself — a bounded, CREATE-TABLE-filtered search for a
// schema.sql living somewhere unconventional (a project root under an unrelated name, or nested
// under a directory the probe doesn't know to look in). No flag needed; this only ever narrows the
// "nothing to classify" gap, never overrides a hint or a conventional match.
//
// Per-DB M10 live classification (#520): on a multi-project connected run, each --supabase project's
// live DB is classified against its own connection URL, read from `SUPABASE_DB_URL_<REF>` (the ref
// uppercased, non-alphanumerics → `_`; the first ref also falls back to plain SUPABASE_DB_URL). A
// project with no URL supplied keeps an honest requires-live-run row rather than being skipped.
//
// --supabase (#434): the connected project ref for M7's DB advisor tier (`pnpm perf-scan <ref>`).
// Only meaningful alongside --connected; SUPABASE_ACCESS_TOKEN still comes from the environment
// (perf-scan reads it itself, and it travels through the inherited child-process env unchanged).
// Without it, --connected is recorded intent but M7's advisor call has no project to reach, so M7
// stays partial on the code tier. REPEATABLE (#506): pass it once per Supabase project on a
// monorepo — M7's advisor tier fans out over all of them, one ledger row each.
//
// --allow-target-install (#523): consent for M8's mutation tier to provision missing Stryker
// packages into the target via `npm install --no-save` (which runs the target's npm lifecycle
// scripts). Default off — a real trust-boundary decision, so it must be explicit; without it a cold
// client target degrades to the loud "re-run with --install" partial instead of installing silently.
//
// --journey-run / --journey-authorization / --journey-confirmation (GitLab #1160): inputs to M8's
// journey tier. With none of them the tier plans a run over the target and starts no target
// process, so every discovered end-to-end test is reported present and not run. --journey-run
// grades a directory run-journeys already wrote; --journey-authorization is the operator grant
// that lets the tier run the suites itself; --journey-confirmation is the client's confirmed
// journeys, without which every discovered test stays an unconfirmed candidate.
//
// --readiness-allow-target-install: permits plan-bound readiness installation inside the
// existing disposable containment. This flag cannot authorize M8's source installation.
// Stage grants are still required; the flag itself supplies no stage authority.
//
// --artifacts-dir (#416): where the out-of-orchestrator passes leave their dated results artifact
// (<module>.pass.json — see docs/design/audit-pass-artifacts.md). When a fresh, target-matching
// artifact is present, the M1/M2/M3/M6 probes DERIVE `ran` from it instead of reporting partial/
// requires-live-run (M6 also runs its indicator layer and reads `ran` only when that scanned fully, else partial). Omit it and those passes stay honestly not-run under the orchestrator.
//
// (No `pnpm run-audit` alias yet — adding one edits package.json, which is operator-owned.)
//
// --findings-out (#312): assemble ONE engagement findings.json — each emitting module's captured
// findings plus the derived coverage ledger — in the shape report-template/ and `pnpm
// validate:findings` consume. Removes the manual "collect every module's output by hand" step.
// --meta points at the engagement metadata (client, health, headline); omit it and the file carries
// a placeholder meta with a loud warning to fill it before the report ships.
//
// --sarif-out (#867): the same findings AND the derived coverage ledger as SARIF 2.1.0, for
// GitHub code scanning / an ASPM the client already runs. The ledger rides as warning-level
// toolExecutionNotifications so a module that did not run cannot vanish into "no results" — see
// the decision recorded at the top of src/sarif.ts. It is a standalone deliverable: given alone it
// turns findings capture on by itself (#1061), no --findings-out required.
//
// --sbom-out (#887): a CycloneDX 1.5 SBOM of the target's dependencies, for the buyer's
// procurement/questionnaire process. It is an inventory, not an assessment — its completeness is
// stated in the document itself and printed here when the tree could not be fully resolved.
//
// --baseline (#457): a prior engagement findings.json for the SAME client. When given (with
// --findings-out), each current finding is classified resolved/persistent/new by stable finding
// identity (src/audit-diff.ts) and the deliverable leads with a progress view. Omit it and behaviour
// is unchanged.
//
// The tier flags declare which environments the engagement HAS, not which modules to run: every
// module is always attempted, and a module whose environment is absent is recorded
// requires-live-run with that reason. There is no flag that skips a module — that is the point.
//
// Contrast with `pnpm audit-coverage --coverage <file>`, which gates a ledger a human wrote by
// hand: it enforces bookkeeping discipline, but cannot detect that you skipped M5. This command
// needs no such trust — every row is a probe's return value.
//
// Exit 1 on any coverage gap, never-run module, or crashed runner.

import "./sync-stdio.js";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { mkdtempRemovedOnExit } from "../capture-dir.js";
import { basename, delimiter, join, resolve } from "node:path";
import { assembleEngagementDocument, coverageLedger, deriveCoverage, modulesRanInReport, printedCoverage, recordedWithDerivedStatuses, withDerivedStatuses } from "../audit-report.js";
import { applyCoverageClasses } from "../coverage-notices.js";
import { rewriteCapturedOutputPaths } from "../captured-output-paths.js";
import { beginFreshAuditContext, auditContextDigest } from "../audit-context.js";
import { discoverReadinessPlan, serializeReadinessPlanV1, type ReadinessPlanV1 } from "../audit-readiness.js";
import { bindReadinessPlanV1, type ReadinessPlanBindingV1 } from "../audit-readiness-authority.js";
import { createReadinessArtifactsV1 } from "../audit-readiness-artifacts.js";
import { assembleReadinessDelivery, createReadinessDisclosureV1, validateReadinessDeliveryV1, type ReadinessDeliveryBindingsV1, type ReadinessDeliveryV1, type ReadinessRawPlanExportV1 } from "../audit-readiness-delivery.js";
import { closeReadinessExecutionV1, createReadinessNotAssessedReceipt, createReadinessReceiptContext, prepareReadinessPlanExportV1 } from "../audit-readiness-receipts.js";
import { readinessConservationLedger } from "../readiness-conservation.js";
import {
  assertDistinctArtifactDestinations,
  captureReadinessAuthorization,
  installCliConsoleRedaction,
  describeBoundaryFailure,
  isCurrentArtifact,
  writeCurrentArtifact,
  type RequestedArtifactDestination,
} from "../audit-readiness-cli-boundary.js";
import { discloseReadinessSetupFailure, executeBoundReadinessPlan, parseReadinessAuthorizations } from "../audit-readiness-run.js";
import { captureSourceSentinel, type SourceSentinelV1 } from "../disposable-target.js";
import { baselineLedger, conservationLedger, formatBaselineLedger, formatLedger } from "../conservation-ledger.js";
import { journeyCoverageAssemblyLedger, planJourneyCoverageDelivery } from "../journey-coverage-delivery.js";
import { engagementTextClaims } from "../effectiveness-claims.js";
import { effectivenessLedger, formatEffectivenessSummary } from "../effectiveness-report.js";
import { buildExecutionPlan, formatExecutionPlan } from "../audit-plan.js";
import { assertAuditComplete, AUDIT_MODULES, buildAuditCoverage, type EngagementEnv, formatAuditCoverage, printedTreeName } from "../audit-coverage.js";
import { applyBaseline } from "../audit-diff.js";
import { briefFreshnessBanner } from "../brief-freshness.js";
import { EXECUTION_LOG_PATH, readExecutionLog, recordExecutions } from "../audit-execution-log.js";
import { formatFailures, formatIdCollisions, runAudit, type RunContext } from "../audit-runner.js";
import { createAuditReplayBinding, effectivenessCarrier, effectivenessCarrierSha256, replayClientPaths, writeAuditReplayBundle, type AuditEvidenceInput } from "../audit-replay.js";
import { deliverAuditReplay, readBaselinePrior } from "../audit-replay-delivery.js";
import { AUDIT_RUNNERS, setDeclaredCredentials } from "../audit-runners.js";
import { declareCredentialNamesToChildren, heldCredentials } from "../secret-redact.js";
import { discoverSchemaFiles } from "../dynamic-validate.js";
import { probeExec } from "../probe-exec.js";
import { assertCommandExecutionReceipt, type CommandExecutionReceipt } from "../producer-execution-receipt.js";
import { discoverTargets } from "../pentest/targets.js";
import { resolveAuditedFolder } from "../scan/common.js";
import { gitRefusalOf } from "../scan/git-probe.js";
import { isGitRepoRoot } from "../scan/secrets.js";
import { enrichFindingsCwe } from "../cwe-map.js";
import { RUN_PATH_PASS, withholdRunMachinePaths } from "../machine-paths.js";
import { toSarif } from "../sarif.js";
import { buildSbom } from "../sbom.js";
import { loadValidatedSemgrepRegistryInput, type ValidatedSemgrepRegistryInput } from "../semgrep-registry-input.js";
import { type Finding, type FindingsDocument, type ReportMeta, validateFindings } from "../findings.js";
import { discoverWorkspaceInventory } from "../workspaces.js";
import { checkoutRootProblem } from "../client-install.js";

// A valid-but-empty meta for the --findings-out scaffold when no engagement --meta was supplied.
// Deliberately blank (not invented): the coverage ledger and findings are derived; client, health,
// and headline are human judgements the operator fills before the report ships. The scope names the audited folder alone:
// the folders above it are the operator's own layout, not the client's (GitLab #2538).
const placeholderMeta = (target: string): ReportMeta => ({
  client: "", subtitle: "", date: new Date().toISOString().slice(0, 10), commit: "", auditor: "",
  confidential: true, overallHealth: 0, tenantIsolation: "", authModel: "", headline: "",
  scope: basename(target), methodology: "", outOfScope: "",
});

// #1470: the banner every refusal-to-export path ends on. A run that assembled N findings and wrote
// none is the whole "accounted for is not delivered" class in one line, and until this existed the
// LAST thing such a run printed was `LEDGER PASS` — a true statement about assembly, read by anyone
// scrolling as a statement about the deliverable.
const deliveredNothing = (assembled: number, why: string): string =>
  `\nDELIVERED NOTHING — ${assembled} finding(s) were produced by the probes and assembled into the deliverable, and 0 were written to any export. ${why}. Any ledger PASS printed above concerns the produce → assemble seam only; nothing reached the client.`;

const args = process.argv.slice(2);
// A flag's value is never the target, whichever order the flags come in (438-R6-1, as quality-scan and mutation-scan).
const VALUED_FLAGS = new Set(["--artifacts-dir", "--assemble", "--baseline", "--checkout-root", "--conservation-out", "--findings-out", "--html-out", "--journey-authorization", "--journey-confirmation", "--journey-run", "--meta", "--out", "--pdf-out", "--readiness-authorizations", "--readiness-execute-out", "--readiness-plan-out", "--replay-config", "--replay-manifest-sha256", "--retain-artifacts", "--sarif-out", "--sbom-out", "--schema", "--semgrep-registry-dir", "--supabase", "--test-cmd"]);
const targetArg = args.find((a, index) => !a.startsWith("--") && !VALUED_FLAGS.has(args[index - 1] ?? ""));
const flagValue = (flag: string): string | undefined => {
  const i = args.indexOf(flag);
  return i >= 0 ? args[i + 1] : undefined;
};
const flagValues = (flag: string): string[] => args.flatMap((a, i) => (a === flag && args[i + 1] ? [args[i + 1]!] : []));
const outPath = flagValue("--out");
const findingsOut = flagValue("--findings-out");
const metaPath = flagValue("--meta");
const sarifOut = flagValue("--sarif-out");
const sbomOut = flagValue("--sbom-out");
const htmlOut = flagValue("--html-out");
const pdfOut = flagValue("--pdf-out");
const assembleDir = flagValue("--assemble");
const retainDir = flagValue("--retain-artifacts");
const readinessPlanOut = flagValue("--readiness-plan-out");
const readinessExecuteOut = flagValue("--readiness-execute-out");
const readinessValidationOut = readinessExecuteOut ? `${readinessExecuteOut}.validation.json` : undefined;
const readinessAuthorizations = flagValue("--readiness-authorizations");
const readinessAllowTargetInstall = args.includes("--readiness-allow-target-install");
const verifyCredentials = args.includes("--verify-credentials");
const artifactsDir = flagValue("--artifacts-dir");
const journeyRun = flagValue("--journey-run");
const journeyAuthorization = flagValue("--journey-authorization");
const journeyConfirmation = flagValue("--journey-confirmation");
const requestedArtifactDestinations: RequestedArtifactDestination[] = [
  ...(findingsOut ? [{ flag: "--findings-out", path: findingsOut }] : []),
  ...(sarifOut ? [{ flag: "--sarif-out", path: sarifOut }] : []),
  ...(sbomOut ? [{ flag: "--sbom-out", path: sbomOut }] : []),
  ...(outPath ? [{ flag: "--out", path: outPath }] : []),
  ...(htmlOut ? [{ flag: "--html-out", path: htmlOut }] : []),
  ...(pdfOut ? [{ flag: "--pdf-out", path: pdfOut }] : []),
  ...(flagValue("--conservation-out") ? [{ flag: "--conservation-out", path: flagValue("--conservation-out")! }] : []),
  ...(readinessPlanOut ? [{ flag: "--readiness-plan-out", path: readinessPlanOut }] : []),
  ...(readinessExecuteOut ? [{ flag: "--readiness-execute-out", path: readinessExecuteOut }] : []),
  ...(readinessValidationOut ? [{ flag: "--readiness-execute-out validation descriptor", path: readinessValidationOut }] : []),
];

// Capture authorization bytes once, before target discovery or any path-bearing banner. A rejected
// grant may still contribute a fully validated set of values for terminal redaction, but never
// execution authority or public approved/present observations.
const capturedReadinessAuthorization = captureReadinessAuthorization(readinessAuthorizations, process.env);
installCliConsoleRedaction(capturedReadinessAuthorization.redactionValues);
setDeclaredCredentials(capturedReadinessAuthorization.redactionValues);
declareCredentialNamesToChildren(capturedReadinessAuthorization.redactionNames);
// #1711: the phase the boundary reports; set at each stage below, read only when something throws.
let boundaryPhase = "startup";
process.once("uncaughtException", (error) => {
  console.error(describeBoundaryFailure(error, boundaryPhase, capturedReadinessAuthorization.redactionValues));
  process.exit(1);
});
process.once("unhandledRejection", (reason) => {
  console.error(describeBoundaryFailure(reason, boundaryPhase, capturedReadinessAuthorization.redactionValues));
  process.exit(1);
});
try { assertDistinctArtifactDestinations(requestedArtifactDestinations); }
catch {
  console.error("Requested artifact destinations are invalid or alias.");
  process.exit(2);
}
const currentArtifactWrites = new Map<string, { bytes: number; sha256: string }>();
const writeRequestedArtifact = (flag: string, path: string, contents: string | Buffer): boolean => {
  try {
    writeCurrentArtifact(path, contents, currentArtifactWrites);
    return true;
  } catch {
    console.error(`${flag} export failed at the public CLI boundary.`);
    return false;
  }
};
// #506: --supabase is repeatable — one project ref per Supabase project on a monorepo. M7's advisor
// tier fans out over all of them. supabaseRef keeps the single-ref field for back-compat.
const supabaseRefsArg = flagValues("--supabase");
const supabaseRef = supabaseRefsArg[0];
// #457: a prior engagement's findings.json to diff this run against (resolved/persistent/new).
const baselinePath = flagValue("--baseline");
// #529 (per-app form #538): an explicit schema location for M10's schema tier, tried ahead of the
// conventional-location probe (supabase/migrations, prisma/migrations, drizzle, db/, schema.sql).
// --schema is repeatable: a bare path (no "=") is the single-target hint — back-compat with #529's
// original single-value behavior, last bare value wins if more than one is given; an
// "<app-name>=<path>" pair targets one specific app's schema tier on a monorepo, keyed by the app
// name run-audit discovers below (appList).
const schemaArgs = flagValues("--schema");
let schemaHint: string | undefined;
const schemaHints: Record<string, string> = {};
for (const schemaArg of schemaArgs) {
  const eq = schemaArg.indexOf("=");
  if (eq > 0) schemaHints[schemaArg.slice(0, eq)] = schemaArg.slice(eq + 1);
  else schemaHint = schemaArg;
}

// #520: per-Supabase-project DB connection URLs for M10's live tier. Convention: one env var per
// project ref, `SUPABASE_DB_URL_<REF>` where <REF> is the ref uppercased with every non-alphanumeric
// char turned into `_` (e.g. ref `proj-rag` → `SUPABASE_DB_URL_PROJ_RAG`). The first `--supabase`
// ref also falls back to the plain `SUPABASE_DB_URL`, so a single-project engagement needs no new
// var. A ref with no URL keeps its honest requires-live-run row rather than being silently skipped.
const dbUrlEnvKey = (ref: string): string => `SUPABASE_DB_URL_${ref.toUpperCase().replace(/[^A-Z0-9]/g, "_")}`;
const supabaseDbUrls: Record<string, string> = {};
supabaseRefsArg.forEach((ref, i) => {
  const url = process.env[dbUrlEnvKey(ref)] ?? (i === 0 ? process.env.SUPABASE_DB_URL : undefined);
  if (url) supabaseDbUrls[ref] = url;
});

if (!targetArg) {
  console.error("usage: tools/harvey-tsx src/cli/run-audit.ts <target-dir> [--connected] [--dynamic] [--llm] [--out coverage.json] [--findings-out engagement.json] [--sarif-out findings.sarif] [--sbom-out sbom.json] [--readiness-plan-out readiness-plan.json] [--readiness-execute-out readiness-execution.json --readiness-authorizations authority.json --readiness-allow-target-install] [--meta meta.json] [--artifacts-dir dir] [--supabase <project-ref>] [--schema <path> | --schema <app-name>=<path>] [--allow-target-install] [--stub-check [--test-cmd \"<cmd>\"]] [--checkout-root <dir>] [--journey-run run-dir | --journey-authorization authority.json] [--journey-confirmation journeys.json] [--baseline prior-findings.json]");
  process.exit(2);
}

// The baseline diff is written INTO the engagement findings.json, so it only means something with
// --findings-out. Fail loud rather than silently ignoring a --baseline the operator asked for.
if (baselinePath && !findingsOut) {
  console.error("--baseline requires --findings-out: the resolved/persistent/new diff is written into the engagement findings document.");
  process.exit(2);
}

// GitLab #2807 (49-R2-1): the baseline is read and printed again before any probe runs. A document that is no baseline stops
// the run here; a prior finding that still holds a part the printer hides is reduced to its identity, never a reason to stop.
const baseline = baselinePath ? (() => {
  try { return readBaselinePrior(baselinePath); }
  catch (error) { console.error(error instanceof Error ? error.message : String(error)); process.exit(1); }
})() : undefined;

// GitLab#3163: `resolve` reads a parent step as text, so a link followed by `..` would audit a folder the system does not name.
// The target is resolved once here, and every pass below (and every child it starts) is handed that real path.
const auditedFolder = resolveAuditedFolder(targetArg);
if ("refusal" in auditedFolder) {
  console.error(auditedFolder.refusal);
  process.exit(2);
}
const targetDir = "real" in auditedFolder ? auditedFolder.real : resolve(targetArg);
// 438-R6-1 (GitLab #2449): the client checkout that holds the target, as quality-scan and mutation-scan take it. It is the
// outer limit for every module that uses one (RunContext.checkoutRoot): M8's --install copy of a monorepo member's root.
const checkoutRootArg = flagValue("--checkout-root");
if (args.includes("--checkout-root") && (!checkoutRootArg || checkoutRootArg.startsWith("--"))) {
  console.error("--checkout-root requires the folder of the client checkout that holds the target");
  process.exit(2);
}
const checkoutRoot = checkoutRootArg === undefined ? undefined : resolve(checkoutRootArg);
if (checkoutRoot !== undefined) {
  const problem = checkoutRootProblem(targetDir, checkoutRoot);
  if (problem) {
    console.error(problem);
    process.exit(2);
  }
}
const registryFlags = args.filter((value) => value === "--semgrep-registry-dir" || value.startsWith("--semgrep-registry-dir="));
if (registryFlags.length > 1 || registryFlags.some((value) => value !== "--semgrep-registry-dir")) {
  console.error("--semgrep-registry-dir requires one explicit snapshot directory as a separate argument.");
  process.exit(2);
}

// GitLab #1168: the operator's own words are client text too, and a count of Harvey's detectors is not
// a score. The --meta wording is read here, before any module runs and before a recorded bundle is
// assembled, so a wording problem costs seconds and no finished audit. Nothing later refuses a
// document on this: a file this read does not parse is left to the step that reads it as before.
if (metaPath) {
  let metaText: unknown;
  try { metaText = JSON.parse(readFileSync(metaPath, "utf8")); } catch { metaText = undefined; }
  const metaClaims = engagementTextClaims(metaText);
  if (metaClaims.length) {
    console.error(`--meta wording refused before the audit starts (nothing has run yet):\n${metaClaims.map((claim) => `  - meta.${claim}`).join("\n")}\nEdit the --meta file and run the same command again.`);
    process.exit(2);
  }
}

// GitLab #3459: the stub check runs the target's test command once per exported function, so it is asked for by name.
const stubTestCmd = flagValue("--test-cmd");
if (args.includes("--test-cmd") && (!args.includes("--stub-check") || !stubTestCmd || stubTestCmd.startsWith("--"))) {
  console.error("--test-cmd requires --stub-check and the command that starts the target's tests");
  process.exit(2);
}
const stubCheck = args.includes("--stub-check") ? { ...(stubTestCmd ? { testCmd: stubTestCmd } : {}) } : undefined;

// The assembly branch is before discovery, probing and execution. Tier flags authorize fresh
// execution; importing existing evidence never needs them and refuses them to avoid ambiguity.
if (assembleDir) {
  const incompatible = ["--connected", "--dynamic", "--llm", "--allow-target-install", "--checkout-root", "--record", "--artifacts-dir", "--retain-artifacts", "--schema", "--supabase", "--readiness-plan-out", "--readiness-execute-out", "--readiness-authorizations", "--readiness-allow-target-install", "--semgrep-registry-dir", "--journey-run", "--journey-authorization", "--journey-confirmation", "--verify-credentials", "--stub-check", "--test-cmd"].filter((flag) => args.includes(flag));
  if (incompatible.length) { console.error(`--assemble cannot be combined with execution/discovery flags: ${incompatible.join(", ")}`); process.exit(2); }
  try {
    await deliverAuditReplay({ target: targetDir, bundle: resolve(assembleDir), findingsOut, coverageOut: outPath, sarifOut, sbomOut, htmlOut, pdfOut, metaPath, baselinePath, baseline, conservationOut: flagValue("--conservation-out"), configPath: flagValue("--replay-config"), manifestSha256: flagValue("--replay-manifest-sha256") });
  } catch (error) { console.error(`ASSEMBLY FAIL — ${error instanceof Error ? error.message : String(error)}`); process.exit(1); }
  process.exit(0);
}
let semgrepRegistry: ValidatedSemgrepRegistryInput | undefined;
if (registryFlags.length) {
  const registryDir = flagValue("--semgrep-registry-dir");
  if (!registryDir || registryDir.startsWith("--")) {
    console.error("--semgrep-registry-dir requires one explicit snapshot directory.");
    process.exit(2);
  }
  try { semgrepRegistry = loadValidatedSemgrepRegistryInput(registryDir); }
  catch (error) {
    console.error("--semgrep-registry-dir refused: " + (error instanceof Error ? error.message : String(error)));
    process.exit(2);
  }
}
if (readinessAllowTargetInstall && !readinessExecuteOut) {
  console.error("--readiness-allow-target-install requires --readiness-execute-out and the existing plan-bound stage grants.");
  process.exit(2);
}
if (htmlOut || pdfOut) { console.error("--html-out/--pdf-out require --assemble; retain fresh evidence with --retain-artifacts first"); process.exit(2); }
if (journeyRun && journeyAuthorization) {
  console.error("--journey-run grades a run that already happened; --journey-authorization authorizes a new one. Pass one of them.");
  process.exit(2);
}
if (retainDir && artifactsDir) {
  console.error("--retain-artifacts cannot ingest --artifacts-dir: legacy pass files lack original target tree/configuration/engine bindings. Retain a fresh run without legacy passes, or use pass-artifact-bundle --legacy-document with original snapshot and acceptance receipts for an explicitly partial historical delivery.");
  process.exit(2);
}

// #506: enumerate the monorepo's apps (pnpm-workspace packages with a package.json) so the per-app
// tiers (M4/M5/M9, M10 schema) run once per app and record one ledger row each. A single-app repo
// enumerates one app and the tiers behave exactly as before (no per-instance rows).
let readinessSource: SourceSentinelV1 | undefined;
let readinessSetupFailed = Boolean(readinessAuthorizations && !readinessExecuteOut);
if (readinessPlanOut || readinessExecuteOut) {
  try { readinessSource = await captureSourceSentinel(targetDir); }
  catch { readinessSetupFailed = true; }
}
const workspaceInventory = discoverWorkspaceInventory(targetDir);
const appList = discoverTargets(targetDir, [], workspaceInventory).apps.map((a) => ({ name: a.name, path: a.path }));
let readinessPlan: ReadinessPlanV1 | undefined;
let readinessBinding: ReadinessPlanBindingV1 | undefined;
let readinessPlanJson: string | undefined;
let readinessPlanExportWithheld = Boolean(readinessPlanOut && (readinessExecuteOut || readinessAuthorizations));
if (readinessPlanOut || readinessExecuteOut) {
  try {
    readinessPlan = discoverReadinessPlan(targetDir, workspaceInventory);
    readinessPlanJson = `${serializeReadinessPlanV1(readinessPlan)}\n`;
    if (readinessSource) readinessBinding = bindReadinessPlanV1(readinessPlan, readinessSource);
  } catch { readinessSetupFailed = true; }
}

const env: EngagementEnv = {
  connected: args.includes("--connected"),
  dynamic: args.includes("--dynamic"),
  llm: args.includes("--llm"),
};

// Capture is wired for EVERY export that consumes findings — #1061: gating it on --findings-out
// alone made a standalone `--sarif-out` run export an almost-empty SARIF while the coverage ledger
// rode along intact, so the file read as an honest, complete export of a scan that found nothing
// (MEASURED 2026-07-25 on targets/calibration: 15 results vs 503, all 51 Critical dropped, both
// runs exit 0 with COVERAGE PASS). SARIF is a legitimate standalone deliverable, so it captures
// rather than demanding --findings-out. --sbom-out is NOT in this list: buildSbom reads the
// target's lockfile and never touches findings. --out writes the coverage ledger only.
// Falsifier: run with --sarif-out alone and with both flags, and diff the printed result counts.
// A coverage-only run (no findings-consuming export) keeps its prior behaviour and never asks the
// module CLIs for their --out artifacts.
// #1700: a non-retained capture dir is scratch and goes when the process does; a retained run keeps its evidence.
const captureDir = findingsOut || sarifOut || retainDir ? (retainDir ? mkdtempSync(join(tmpdir(), "harvey-audit-")) : mkdtempRemovedOnExit("harvey-audit-")) : undefined;
boundaryPhase = "replay-binding";
// GitLab #3336: a retained run takes its effectiveness section before the replay binding, which declares its digest; the
// exports of this run carry the same section.
const retainedEffectiveness = retainDir ? (await import("../effectiveness-engagement.js")).engagementEffectiveness() : undefined;
const retainedEffectivenessJson = retainedEffectiveness ? effectivenessCarrier(retainedEffectiveness) : undefined;
let replayBinding = retainDir ? createAuditReplayBinding(targetDir, { env, schemaHint: schemaHint ?? null, schemaHints, apps: appList, supabaseRefs: supabaseRefsArg, clientPaths: replayClientPaths(targetDir, checkoutRoot), allowTargetInstall: args.includes("--allow-target-install"), readinessAllowTargetInstall, ...(semgrepRegistry ? { semgrepRegistryIdentity: semgrepRegistry.identity } : {}), runtime: { node: process.version, platform: process.platform, arch: process.arch }, environmentSha256: createHash("sha256").update(JSON.stringify(Object.entries(process.env).sort(([a], [b]) => a.localeCompare(b)))).digest("hex") }) : undefined;
if (replayBinding && retainedEffectivenessJson) replayBinding = { ...replayBinding, effectivenessSha256: effectivenessCarrierSha256(retainedEffectivenessJson) };
const freshCapture = captureDir ? beginFreshAuditContext({
  target: targetDir,
  configuration: { ...env, ...(checkoutRoot ? { checkoutRoot: auditContextDigest(checkoutRoot) } : {}), schemaHint: schemaHint ? auditContextDigest(resolve(schemaHint)) : null, schemaHints: Object.fromEntries(Object.entries(schemaHints).map(([name, path]) => [name, auditContextDigest(resolve(path))])), apps: appList.map((app) => ({ name: app.name, path: auditContextDigest(app.path) })), supabaseRefs: supabaseRefsArg.map((ref) => auditContextDigest(ref)), allowTargetInstall: args.includes("--allow-target-install"), readinessAllowTargetInstall, ...(stubCheck ? { stubCheck: auditContextDigest(stubCheck.testCmd ?? "") } : {}), ...(semgrepRegistry ? { semgrepRegistryIdentity: semgrepRegistry.identity } : {}), runtime: { node: process.version, platform: process.platform, arch: process.arch } },
  inputs: [...(schemaHint ? [{ role: "schema", path: schemaHint }] : []), ...Object.entries(schemaHints).map(([name, path]) => ({ role: `schema:${name}`, path })), ...(artifactsDir ? [{ role: "historical pass artifacts", path: artifactsDir, historical: true }] : [])],
  retainedBinding: replayBinding,
  ...(checkoutRoot ? { checkoutRoot } : {}),
}) : undefined;
const retainedPasses: AuditEvidenceInput[] = [];
let commandReceipts: CommandExecutionReceipt[] = [];
const capturedPaths = new Map<string, string>();
let retainedInvocation = 0;
const capturedPath = (path: string): string => capturedPaths.get(resolve(path)) ?? path;
const outputFlags = ["--out", "--counts-out", "--findings-out", "--sarif-out", "--sbom-out", "--data-map-out"];

/**
 * A verbatim copy, or rewriteCapturedOutputPaths.
 * @preservesCommandEntrypoint tested-by src/cli/run-audit-provenance.test.ts#changes only output-flag value operands for every seeded argv, with and without a retain directory
 */
function invocationOutputPaths(argv: readonly string[], cwd = process.cwd()): string[] {
  if (!retainDir) return [...argv];
  return rewriteCapturedOutputPaths(argv, cwd, {
    captureDir: captureDir!,
    outputFlags,
    invocation: ++retainedInvocation,
    record: (requested, path) => capturedPaths.set(requested, path),
  });
}

const commandArtifacts = (argv: readonly string[], cwd = process.cwd()): { role: "report"; path: string }[] => {
  const artifacts: { role: "report"; path: string }[] = [];
  for (let i = 0; i < argv.length; i += 1) {
    const [flag, inline] = argv[i]!.split(/=(.*)/s);
    if (outputFlags.includes(flag!)) {
      const path = inline ?? argv[i + 1];
      if (path) artifacts.push({ role: "report", path: resolve(cwd, path) });
    }
  }
  return artifacts;
};

function retainedCommandArtifacts(receipts: readonly CommandExecutionReceipt[]): string[] {
  const paths = new Map<string, string>();
  const invocations = new Set<string>();
  const visitReceipt = (receipt: CommandExecutionReceipt): void => {
    assertCommandExecutionReceipt(receipt);
    if (invocations.has(receipt.invocationId)) throw new Error(`Retained evidence repeats command invocation ${receipt.invocationId}`);
    invocations.add(receipt.invocationId);
    for (const artifact of receipt.artifacts) {
      const prior = paths.get(artifact.path);
      if (prior && prior !== artifact.sha256) throw new Error(`Retained report changed between invocations: ${artifact.path}`);
      if (prior) continue;
      const bytes = readFileSync(artifact.path);
      if (bytes.byteLength !== artifact.bytes || createHash("sha256").update(bytes).digest("hex") !== artifact.sha256) throw new Error(`Retained report no longer matches its producing invocation: ${artifact.path}`);
      paths.set(artifact.path, artifact.sha256);
      let value: unknown;
      try { value = JSON.parse(bytes.toString("utf8")); } catch { continue; }
      visitJson(value);
    }
  };
  const visitJson = (value: unknown): void => {
    if (Array.isArray(value)) { value.forEach(visitJson); return; }
    if (!value || typeof value !== "object") return;
    for (const [key, item] of Object.entries(value)) {
      if (key === "executionReceipt" || (key === "receipt" && item && typeof item === "object" && "invocationId" in item)) {
        assertCommandExecutionReceipt(item);
        visitReceipt(item);
      } else if (key !== "commandExecutionReceipts") visitJson(item);
    }
  };
  receipts.forEach(visitReceipt);
  return [...paths.keys()];
}

const ctx: RunContext = {
  targetDir,
  env,
  ...(semgrepRegistry ? { semgrepRegistry } : {}),
  ...(verifyCredentials ? { verifyCredentials } : {}),
  exec: async (command, argv, options) => {
    const launchCwd = resolve(options?.cwd ?? process.cwd());
    const launchEnvironment = Object.fromEntries(Object.entries({ ...process.env, ...options?.env }).filter((entry): entry is [string, string] => entry[1] !== undefined));
    // The observer runs after the child settles; bind relative PATH entries to the same launch
    // directory now, while preserving the child's original environment values.
    const observedEnvironment = {
      ...launchEnvironment,
      ...(launchEnvironment.PATH !== undefined ? { PATH: launchEnvironment.PATH.split(delimiter).map((path) => resolve(launchCwd, path)).join(delimiter) } : {}),
    };
    const actualArgv = invocationOutputPaths(argv, launchCwd);
    const result = await probeExec(command, actualArgv, {
      ...options,
      cwd: launchCwd,
      env: launchEnvironment,
      receipt: {
        ...options?.receipt,
        target: { identity: "audit-target", value: { path: targetDir, revision: replayBinding?.target.revision ?? null, treeSha256: replayBinding?.target.sha256 ?? null } },
        toolchain: [{ name: command, version: replayBinding?.engine.sha256 ?? process.version }],
        configuration: { identity: "audit-command-effective-input", value: { argv: actualArgv, env, options: options?.env ? Object.keys(options.env).sort() : [] } },
        artifacts: [...(options?.receipt?.artifacts ?? []).map((artifact) => ({ ...artifact, path: capturedPath(artifact.path) })), ...commandArtifacts(actualArgv, launchCwd)],
      },
    });
    freshCapture?.observeCommand(command, result.receipt, observedEnvironment);
    if (retainDir) {
      if (!result.receipt) throw new Error(`command ${command} completed without a versioned execution receipt`);
      commandReceipts.push(result.receipt);
    }
    return result;
  },
  exists: (path) => existsSync(capturedPath(path)),
  captureDir,
  readFindings: (p) => {
    const path = capturedPath(p);
    if (!existsSync(path)) return [];
    const parsed = JSON.parse(readFileSync(path, "utf8"));
    if (!Array.isArray(parsed)) throw new Error(`captured findings at ${p} is not a Finding[] array`);
    return parsed as Finding[];
  },
  // #420: the object-artifact reader — no array assertion, so M3/M8's { ... } --out shapes parse
  // instead of throwing. Missing file → undefined (the CLI declined to write one).
  readArtifact: (p) => (existsSync(capturedPath(p)) ? JSON.parse(readFileSync(capturedPath(p), "utf8")) : undefined),
  // #416: where the out-of-orchestrator passes leave <module>.pass.json, and the clock the probes
  // judge freshness against. Undefined artifactsDir ⇒ those probes stay honestly not-run.
  artifactsDir: artifactsDir ? resolve(artifactsDir) : undefined,
  now: Date.now(),
  supabaseRef,
  supabaseRefs: supabaseRefsArg,
  apps: appList,
  ...(checkoutRoot ? { checkoutRoot } : {}),
  allowTargetInstall: args.includes("--allow-target-install"),
  ...(stubCheck ? { stubCheck } : {}),
  ...(journeyRun || journeyAuthorization || journeyConfirmation ? { journey: {
    ...(journeyRun ? { runDir: resolve(journeyRun) } : {}),
    ...(journeyAuthorization ? { authorizationPath: resolve(journeyAuthorization) } : {}),
    ...(journeyConfirmation ? { confirmationPath: resolve(journeyConfirmation) } : {}),
  } } : {}),
  schemaHint,
  schemaHints,
  discoverSchemaFiles,
  supabaseDbUrls,
  isGitRepoRoot,
  gitRefusal: gitRefusalOf,
  ...(freshCapture ? { retainModuleResult: ((module, reports) => {
    freshCapture.observeModule(module, reports);
    if (!retainDir) return;
    const raw = join(captureDir!, `${module}-owning-run.json`);
    const commandExecution = commandReceipts.length > 0 ? { kind: "command" } : { kind: "in-process", reason: "This module completed without invoking a child command." };
    writeFileSync(raw, `${JSON.stringify({ module, reports, commandExecution, commandExecutionReceipts: commandReceipts, freshExecution: { engagementId: freshCapture.engagementId, bindingSha256: freshCapture.retainedBindingSha256 } }, null, 2)}\n`);
    const artifacts = [raw, ...retainedCommandArtifacts(commandReceipts)];
    commandReceipts = [];
    for (const result of reports) retainedPasses.push({ scope: { module, workspace: result.instance ?? ".", tier: "orchestrated", surface: "module", wholeModule: true }, generatedAt: new Date().toISOString(), producer: { name: `audit-runner:${module}`, version: replayBinding!.engine.sha256 }, result, rawArtifacts: artifacts });
  }) satisfies NonNullable<RunContext["retainModuleResult"]> } : {}),
};

console.log(`\nFull audit — ${targetDir}`);
console.log(`Tiers in scope: source${env.connected ? " + connected" : ""}${env.dynamic ? " + dynamic" : ""}${env.llm ? " + llm" : ""}`);
if (appList.length > 1) console.log(`Monorepo apps enumerated (per-app tiers fan out): ${appList.map((a) => printedTreeName(a.name, heldCredentials())).join(", ")}`);
if (supabaseRefsArg.length > 1) console.log(`Supabase projects enumerated (M7 advisors fan out): ${supabaseRefsArg.join(", ")}`);
if (Object.keys(schemaHints).length) console.log(`Per-app schema hints (M10, #538): ${Object.entries(schemaHints).map(([app, path]) => `${app}=${path}`).join(", ")}`);

// #678 — engagement bootstrap: say which D-091 catalog version the M1 semantic brief was derived
// from, and diff it against a target that ships the same catalog. `pnpm brief-freshness` has existed
// since #689 and was wired into NOTHING (`git grep brief-freshness` reached only package.json), so
// the check ran at engagement start only if someone remembered — which is how the 21-vs-29 drift
// this issue was filed for happened in the first place. Behind is FATAL: the semantic pass is about
// to hunt an out-of-date class list, and a run that proceeds silently is the stale-brief defect.
const targetCatalogPath = join(targetDir, "docs", "runbooks", "anti-patterns.md");
const freshness = briefFreshnessBanner(
  readFileSync(new URL("../../briefs/anti-patterns.md", import.meta.url), "utf8"),
  existsSync(targetCatalogPath) ? readFileSync(targetCatalogPath, "utf8") : undefined,
);
for (const line of freshness.lines) console.log(line);
if (freshness.behind.length > 0) {
  console.error(`\nBRIEF STALE — re-sync briefs/anti-patterns.md and briefs/scan-extras.txt from ${targetCatalogPath} before running the M1 semantic pass (#678).`);
  process.exit(1);
}
console.log("");
// Test seam (#1670): src/cli/brief-freshness.test.ts needs "run-audit got past the brief check" at a point that
// does not depend on how far a real audit gets before it is signalled. It runs no module and writes no ledger or
// artifact, so it is refused outside vitest (exit 2), and under vitest it stops with exit 3: never 0, which a
// caller would read as a completed audit.
if (process.env.HARVEY_STOP_AFTER) {
  if (!process.env.VITEST || process.env.HARVEY_STOP_AFTER !== "brief-check") {
    console.error("HARVEY_STOP_AFTER is a test seam that ends the run before any module; refusing to run it outside vitest or with a value other than brief-check.");
    process.exit(2);
  }
  console.log("run-audit: stopping after the brief check (HARVEY_STOP_AFTER=brief-check)");
  process.exit(3);
}

boundaryPhase = "modules";
const { recorded, failures, findings, findingsByModule, hotspots, dataMap, testQuality, journeyCoverage, idCollisions, producerExecutionReceipts } = await runAudit(AUDIT_RUNNERS, ctx);
const auditContext = freshCapture?.finish(producerExecutionReceipts);
let readinessExecutionJson: string | undefined;
let readinessValidationJson: string | undefined;
let readinessArtifactBindings: ReadinessDeliveryBindingsV1 | undefined;
let readinessRawPlanExport: ReadinessRawPlanExportV1 | undefined;
let readinessExecutionFailed = false;
let readinessDelivery: ReadinessDeliveryV1 = createReadinessDisclosureV1(readinessPlanOut || readinessExecuteOut || readinessAuthorizations ? "execution-evidence-unavailable" : "not-requested");

function retainReadinessResult(result: ReturnType<typeof discloseReadinessSetupFailure>, binding: ReadinessPlanBindingV1): void {
  readinessExecutionJson = result.json;
  readinessValidationJson = result.descriptorJson;
  readinessArtifactBindings = {
    descriptorSha256: result.descriptorSha256, executionSha256: result.executionSha256,
    originalPlanSha256: binding.planSha256, sourceContentSha256: binding.source.contentSha256,
    ...(binding.source.git.status === "present" ? { sourceGitHead: binding.source.git.head } : {}),
  };
  readinessRawPlanExport = result.planExport.status === "ready" ? { status: "ready" } : result.planExport;
  readinessPlanExportWithheld = Boolean(readinessPlanOut) && result.planExport.status === "withheld";
  if (result.planExport.status === "ready") {
    readinessPlanJson = result.planExport.json;
  }
}

// A discovery-only request uses the existing not-run receipt producer. It creates neither a
// disposable target nor a process and cannot confer execution permission through the descriptor.
if (readinessPlanOut && !readinessExecuteOut && !readinessAuthorizations && readinessPlan && readinessBinding) {
  try {
    const evidence = createReadinessReceiptContext(readinessPlan, { approvedEnvNames: [], environment: {} });
    const receipts = readinessPlan.stages.map((stage) => createReadinessNotAssessedReceipt(evidence, stage.id, {
      reasonCode: "execution-not-requested",
      reason: "Readiness discovery was requested; this stage was not executed because readiness execution was not requested.",
      provenance: ["run-audit --readiness-plan-out without --readiness-execute-out"],
      falsifier: "Explicitly request readiness execution with the required plan-bound stage authorizations.",
    }));
    const execution = closeReadinessExecutionV1(evidence, { binding: readinessBinding, receipts, cleanup: { status: "not-required", root: null, reason: "Readiness discovery created no disposable target or process." } });
    const pair = createReadinessArtifactsV1(evidence, { binding: readinessBinding, execution });
    retainReadinessResult({ execution: pair.execution, json: pair.executionJson, descriptorJson: pair.descriptorJson, descriptorSha256: pair.descriptorSha256, executionSha256: pair.executionSha256, planExport: prepareReadinessPlanExportV1(evidence) }, readinessBinding);
  } catch { readinessSetupFailed = true; }
}
if (readinessExecuteOut && readinessPlan && readinessBinding) {
  let authorization: ReturnType<typeof parseReadinessAuthorizations> | undefined;
  try {
    authorization = readinessAuthorizations && capturedReadinessAuthorization.parsed
      ? parseReadinessAuthorizations(capturedReadinessAuthorization.value, readinessBinding.planSha256)
      : { stageAuthorizations: [], approvedEnvNames: [] };
    if (readinessAuthorizations && !capturedReadinessAuthorization.parsed) throw new Error("Invalid readiness authorization input.");
  } catch {
    readinessSetupFailed = true;
    // Without a completely valid name set the CLI must not read values or claim that a safely
    // redacted artifact was produced. Old destination files remain untouched and fail freshness.
    if (!readinessAuthorizations || capturedReadinessAuthorization.namesValidated) {
      try {
        const result = discloseReadinessSetupFailure(readinessPlan, readinessBinding,
          capturedReadinessAuthorization.redactionNames.length > 0
            ? { names: capturedReadinessAuthorization.redactionNames, environment: process.env }
            : undefined);
        retainReadinessResult(result, readinessBinding);
      } catch {
        // Known-value collisions in preserved identities require refusal. Withhold
        // readiness artifacts and let their delivery checks fail after M1–M10 finish.
        readinessExecutionFailed = true;
      }
    }
  }
  if (authorization) {
    try {
      const result = await executeBoundReadinessPlan({
        sourceRoot: targetDir, plan: readinessPlan, binding: readinessBinding,
        allowTargetInstall: readinessAllowTargetInstall || args.includes("--allow-target-install"), environment: process.env,
        ...authorization,
      });
      retainReadinessResult(result, readinessBinding);
      readinessExecutionFailed = result.execution.status === "failed";
    } catch {
      // Execution may have begun. The delivery gate exposes the missing receipt rather than
      // substituting a zero-work cleanup or a fabricated process outcome.
      readinessExecutionFailed = true;
    }
  }
}
if (readinessExecutionJson && readinessValidationJson && readinessArtifactBindings) {
  try {
    readinessDelivery = assembleReadinessDelivery({
      artifacts: { descriptorJson: readinessValidationJson, executionJson: readinessExecutionJson },
      bindings: readinessArtifactBindings,
      ...(readinessRawPlanExport ? { rawPlanExport: readinessRawPlanExport } : {}),
    });
  } catch {
    readinessDelivery = createReadinessDisclosureV1("integrity-refused");
    readinessExecutionFailed = true;
    readinessExecutionJson = undefined;
    readinessValidationJson = undefined;
  }
}
if (retainDir && auditContext) {
  for (const module of AUDIT_MODULES) {
    const path = join(captureDir!, `${module}-owning-run.json`);
    if (!existsSync(path)) continue;
    const owningRun = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
    writeFileSync(path, `${JSON.stringify({ ...owningRun, freshExecution: { engagementId: auditContext.engagementId, bindingSha256: freshCapture!.retainedBindingSha256, auditContext } }, null, 2)}\n`);
  }
}
// #1470: a duplicate finding id used to stop BOTH exports at schema validation, after the coverage
// ledger and the conservation ledger had both printed PASS — so a 589-finding engagement produced
// no deliverable and every status read green. The ids are disambiguated now; the collision is still
// a detector defect, so it is said out loud rather than absorbed.
if (idCollisions.length) console.error(`\n${formatIdCollisions(idCollisions)}`);
// #975 — declare CWEs across the assembled deliverable (mechanical rows arrive enriched; captured
// artifact/config-tier rows get theirs here) so --findings-out and --sarif-out both carry them.
enrichFindingsCwe(findings);
// GitLab #3222: the printed and `--out` ledgers carry the statuses the delivered document derives from the declared coverage classes.
const derivedCoverage = deriveCoverage(recorded, env, findings, hotspots, dataMap).coverage;
const report = withDerivedStatuses(buildAuditCoverage(recorded, env), derivedCoverage);

console.log(formatAuditCoverage(report));

// #502: the flagship passes run OUTSIDE this process; print their correct dependency order so the
// M3 → scan-focus → M1-semantic → triage chain is not left to tribal knowledge (it was violated on
// the ATC engagement, silently un-prioritizing the semantic review).
console.log(`\n${formatExecutionPlan(buildExecutionPlan(env))}`);
if (outPath) {
  if (writeRequestedArtifact("--out", outPath, JSON.stringify(withholdRunMachinePaths(recordedWithDerivedStatuses(recorded, derivedCoverage), { treeRoots: [resolve(targetDir)] }).document, null, 2))) {
    console.log(`\nDerived coverage ledger → ${outPath}`);
  }
}

// #312: assemble the single engagement findings.json — the captured findings plus the derived
// coverage ledger, so a never-run module is visible in the deliverable rather than reading as
// "no findings". Meta is engagement metadata run-audit cannot derive: take it from --meta, else
// scaffold a placeholder and say loudly that it must be filled before the report ships.
// #1061: the document is assembled for EITHER export, and both ship its findings — the dedupe of
// byte-identical shared-CLI captures, the hotspot/data-class weighting and the M10 not-assessed row
// are properties of the finding set, not of the JSON file. Shipping the raw captured set to SARIF
// instead made the two exports of one run disagree (MEASURED 2026-07-25 on targets/calibration:
// 527 raw vs 503 assembled). Only --findings-out writes a file and validates against the report
// schema; a sarif-only run assembles and exports without one.
let exportFindings: Finding[] = findings;
let exportDocument: FindingsDocument | undefined;

if (findingsOut || sarifOut) {
  const meta: ReportMeta = metaPath ? (JSON.parse(readFileSync(metaPath, "utf8")) as ReportMeta) : placeholderMeta(targetDir);
  boundaryPhase = "assembly";
  let doc = assembleEngagementDocument(recorded, env, findings, meta, hotspots, dataMap, testQuality, auditContext, readinessDelivery, undefined, journeyCoverage);

  // #1096 invariant (1): every finding the probes produced is delivered, or the pipeline says why.
  // Asserted here, on the real engagement path, because that is where a loss reaches a client — the
  // #1040/#1050/#1061/#1062 breaks all shipped through this function and every one of them exited 0.
  // The baseline comparison below preserves current occurrences and keeps prior-only rows in
  // its separate resolved/unresolved populations. Both seams have their own conservation check.
  const ledger = conservationLedger(findings, doc.findings, findingsByModule);
  doc.conservation = ledger;
  console.log(`\n${formatLedger(ledger)}`);
  if (!ledger.ok) {
    console.error("\nRefusing to export: findings were produced and dropped between the probes and the deliverable.");
    console.error(deliveredNothing(findings.length, "the conservation ledger did not balance (above)"));
    process.exit(1);
  }
  // GitLab #1160: the same question for M8's journey rows, which are not findings and so are not
  // in the ledger above. Every row the probe produced must be in the document, unchanged.
  const journeyLedger = journeyCoverageAssemblyLedger(journeyCoverage, doc.journeyCoverage);
  if (!journeyLedger.ok) {
    console.error(`\nJOURNEY LEDGER FAIL — M8's Journey Coverage record did not reach the assembled document intact: ${journeyLedger.errors.join("; ")}`);
    console.error(deliveredNothing(findings.length, "the journey coverage ledger did not balance (above)"));
    process.exit(1);
  }
  console.log(`JOURNEY LEDGER PASS — ${Object.entries(journeyLedger.populations).map(([name, count]) => `${name} ${count.delivered}/${count.produced}`).join(", ")}${journeyCoverage?.state === "not-assessed" ? ` (journey tier not assessed: ${journeyCoverage.reasonCode})` : ""}`);
  if (doc.journeyCoverage?.state === "graded") {
    const plan = planJourneyCoverageDelivery(doc.journeyCoverage);
    console.log(`Journey Coverage report rows: ${doc.journeyCoverage.journeys.length} client-confirmed journey(s), ${plan.confirmed.length + plan.candidates.length} test(s) listed row by row, ${plan.dispositions.length} further unconfirmed candidate(s) counted in ${plan.rollups.length} group(s); journey tier ${doc.journeyCoverage.tier.execution}`);
  }

  // GitLab #1168: what was measured about the detectors that produced this report, per module and tier.
  // Loaded here because only an export needs the calibration corpus the upstream producer reads.
  const producedEffectiveness = retainedEffectiveness ?? (await import("../effectiveness-engagement.js")).engagementEffectiveness();
  doc.effectiveness = producedEffectiveness;

  // Compare full documents so provenance can distinguish source changes from checkpoints,
  // changed tools/scope and unknown evidence before reporting new or resolved findings.
  if (baseline) {
    const prior = baseline.prior;
    const priorLabel = [prior.meta?.date, prior.meta?.commit].filter(Boolean).join(" @ ") || undefined;
    // #1146: the conservation ledger above stops at assembly; the baseline diff runs here and was
    // unmeasured. Ledger it too — a bug that drops a NEW finding while tagging must fail loud, not
    // ship a report short one row behind a clean coverage pass.
    const beforeBaseline = doc.findings;
    doc = applyBaseline(doc, prior, priorLabel, { root: targetDir, withheldPrior: baseline.withheld });
    const bLedger = baselineLedger(beforeBaseline, doc.findings, findingsByModule);
    console.log(`\n${formatBaselineLedger(bLedger)}`);
    if (!bLedger.ok) {
      console.error("\nRefusing to export: the baseline diff dropped or invented a finding between assembly and the deliverable.");
      console.error(deliveredNothing(findings.length, "the baseline ledger did not balance (above)"));
      process.exit(1);
    }
    console.log(`\nBaseline diff vs ${baselinePath}: ${doc.baseline?.counts.resolved} resolved, ${doc.baseline?.counts.persistent} matched observations, ${doc.baseline?.counts.new} new; comparison ${doc.baseline?.comparison?.kind}, ${doc.baseline?.comparison?.denominators.unresolvedCurrent} current unresolved`);
  }

  // Compare against this run's retained producer output after every document transformation.
  // A missing optional legacy field is valid historically, but cannot erase a fresh attachment.
  try {
    const carried = validateReadinessDeliveryV1(doc.readiness, readinessDelivery.state === "available" ? readinessDelivery.bindings : undefined);
    if (readinessDelivery.state === "available" && carried.state === "available") {
      const readinessLedger = readinessConservationLedger(readinessDelivery.populations, carried.populations);
      if (!readinessLedger.ok) throw new Error("Readiness population conservation failed.");
      console.log(`\nREADINESS LEDGER PASS — ${carried.unitsExamined.workspaces} workspace(s), ${carried.unitsExamined.uniqueStages} unique stage(s), ${carried.unitsExamined.workspaceStageEdges} workspace-stage edge(s), ${carried.unitsExamined.receiptOccurrences} receipt occurrence(s), ${carried.unitsExamined.artifactReferences} artifact reference(s).`);
    }
    if (JSON.stringify(carried) !== JSON.stringify(readinessDelivery)) throw new Error("Readiness producer evidence changed during delivery.");
  } catch {
    // Preserve the independent M1–M10 deliverable, but never let readiness loss finish green.
    doc.readiness = createReadinessDisclosureV1("integrity-refused");
    readinessExecutionFailed = true;
    console.error("\nREADINESS DELIVERY FAIL — source-bound readiness evidence was lost or altered during engagement assembly; its outcomes are withheld.");
  }

  // GitLab #1168: after every document transformation, each effectiveness row the result produced is in
  // the document unchanged, or the result was withheld whole with its reason. Never a partial table.
  const carriedEffectiveness = doc.effectiveness;
  const effectivenessCheck = effectivenessLedger(producedEffectiveness, carriedEffectiveness?.state === "delivered" ? carriedEffectiveness : null);
  if (!effectivenessCheck.ok || carriedEffectiveness?.state !== producedEffectiveness.state) {
    console.error(`\nEFFECTIVENESS LEDGER FAIL — the per-module effectiveness result did not reach the assembled document intact: ${effectivenessCheck.errors.join("; ") || "the section is missing or changed state"}`);
    console.error(deliveredNothing(findings.length, "the effectiveness ledger did not balance (above)"));
    process.exit(1);
  }
  if (producedEffectiveness.state === "delivered") console.log(`EFFECTIVENESS LEDGER PASS — rows ${effectivenessCheck.rows.delivered}/${effectivenessCheck.rows.produced}, module/tier cells ${effectivenessCheck.cells.delivered}/${effectivenessCheck.cells.produced}; result sha256 ${producedEffectiveness.source.sha256.slice(0, 12)}`);
  else console.error(`\n⚠ EFFECTIVENESS WITHHELD — ${producedEffectiveness.reasonCode}: the report states "not assessed" for all ten modules in its effectiveness section. ${producedEffectiveness.reason}`);
  console.log(`Effectiveness of the detectors that produced this report, per module and tier (answer-key rates, never a detector count):\n${formatEffectivenessSummary(producedEffectiveness).map((line) => `  ${line}`).join("\n")}`);

  // GitLab #3536: this run knows its machine, so its folders leave the document here, before it is validated or written.
  const cleaned = withholdRunMachinePaths(doc, { treeRoots: [resolve(targetDir)] });
  doc = { ...cleaned.document, machinePathPass: RUN_PATH_PASS };
  if (cleaned.withheld.length) console.error(`⚠ MACHINE FOLDERS of this run replaced in ${cleaned.withheld.length} field(s) of the findings document and SARIF: ${cleaned.withheld.slice(0, 10).join(", ")}${cleaned.withheld.length > 10 ? ", …" : ""}`);

  // An assembled document that fails the report schema is not a deliverable in ANY format, so this
  // stops both exports — a SARIF built from a set that could not be validated would carry the same
  // defect with none of the noise.
  const { ok, errors } = validateFindings(doc);
  if (!ok) {
    console.error("\nAssembled findings document is invalid — refusing to export it:");
    for (const e of errors) console.error(`  ✗ ${e}`);
    // #1470: the conservation ledger printed LEDGER PASS a few lines above, and it was TRUE of the
    // seam it measures (probes → assembled document). It says nothing about the seam that reaches
    // the client, and on proposit the two disagreed: 589 produced, 589 assembled, 0 written. Say so
    // here, so the last word on a run that delivered nothing is never a PASS.
    console.error(deliveredNothing(findings.length, "the assembled document failed report-schema validation (above)"));
    process.exit(1);
  }
  // The §3b test-quality table (#1045) rides on the findings document only — the SARIF schema has
  // nowhere to put it — so its reporting stays inside this branch.
  if (findingsOut) {
    if (writeRequestedArtifact("--findings-out", findingsOut, `${JSON.stringify(doc, null, 2)}\n`)) {
      console.log(`\nEngagement findings (${doc.findings.length} finding(s) + coverage ledger) → ${findingsOut}`);
    }
    // #1045: absence of the §3b table is stated, never silent — a report with no test-quality section
    // reads as "nothing to report" rather than "the mutation tier produced no measurement".
    if (doc.testQuality) console.log(`M8 test-quality table: ${doc.testQuality.rows.length} module row(s), ${doc.testQuality.mutationScore}% overall mutation score`);
    else console.error("⚠ no M8 test-quality table in this deliverable — the mutation tier produced no measurement this run; the M8 coverage row states why (#1045).");
    if (!metaPath) console.error("⚠ no --meta given: the deliverable carries a PLACEHOLDER meta — fill client/health/headline/scope before rendering the report.");
  }
  exportFindings = doc.findings;
  exportDocument = doc;
}

// #867: SARIF 2.1.0 for the client's own security tooling. The coverage ledger travels with it as
// toolExecutionNotifications — an export that dropped it would read as a clean bill of health for
// every module that never ran.
if (sarifOut) {
  // coverageLedger, not the raw `recorded` rows: it is the same derived ledger the findings
  // document carries (module names filled in, and a module that was never accounted for at all
  // still gets a row), so the two exports of one run cannot disagree about what ran.
  // The delivered document's own ledger when there is one: it is derived once, before the baseline comparison, and the
  // comparison keeps it, so the SARIF and the findings document read the declared notices alike (GitLab #3037).
  const ledger = exportDocument?.coverage ?? printedCoverage(applyCoverageClasses(coverageLedger(recorded, env), exportFindings));
  const sarif = toSarif(exportFindings, { coverage: ledger }, { baseUri: targetDir, auditContext: exportDocument?.auditContext, baseline: exportDocument?.baseline, conservation: exportDocument?.conservation, readiness: exportDocument?.readiness ?? readinessDelivery, readinessDiff: exportDocument?.readinessDiff });
  const sarifWritten = writeRequestedArtifact("--sarif-out", sarifOut, `${JSON.stringify(sarif, null, 2)}\n`);
  const gaps = ledger.filter((r) => r.status !== "ran").length;
  // #1061: the result count is printed AGAINST the count the probes captured, so the next time an
  // export silently drops findings the two numbers disagree in the terminal instead of the SARIF
  // quietly shipping short. A zero is called out loudly for the same reason — an empty SARIF is
  // indistinguishable from a clean scan once the file leaves this machine.
  const results = (sarif as { runs: { results: unknown[] }[] }).runs[0]!.results.length;
  if (sarifWritten) console.log(`\nSARIF 2.1.0 (${results} result(s) assembled from ${findings.length} captured finding(s), ${gaps} coverage notification(s)) → ${sarifOut}`);
  if (results === 0) console.error("⚠ the SARIF carries ZERO results — an importer will read that as a clean scan. Check the coverage notifications in the file before handing it over.");
}

// #887: the CycloneDX inventory. Separate from the findings entirely — an SBOM asserts what is
// installed, not what is wrong with it.
if (sbomOut) {
  const { bom, warning } = buildSbom(targetDir, { targetName: basename(targetDir) });
  if (writeRequestedArtifact("--sbom-out", sbomOut, `${JSON.stringify(bom, null, 2)}\n`)) {
    console.log(`\nCycloneDX SBOM (${(bom as { components: unknown[] }).components.length} component(s)) → ${sbomOut}`);
  }
  if (warning) console.error(`⚠ SBOM is not a complete inventory: ${warning}`);
}

if (retainDir && replayBinding) {
  if (failures.length) { console.error("RETENTION FAIL — a runner crashed; repair that failure before retaining reusable execution evidence"); process.exit(1); }
  boundaryPhase = "retention";
  const after = createAuditReplayBinding(targetDir, replayBinding.effectiveConfig);
  if (JSON.stringify(after.target) !== JSON.stringify(replayBinding.target)) { console.error("RETENTION FAIL — target changed during execution; do not reuse these passes"); process.exit(1); }
  const retainedSbom = sbomOut ?? join(captureDir!, "sbom.json");
  if (!sbomOut) writeFileSync(retainedSbom, `${JSON.stringify(buildSbom(targetDir, { targetName: basename(targetDir) }).bom, null, 2)}\n`);
  const retainedMeta = metaPath ? JSON.parse(readFileSync(metaPath, "utf8")) as ReportMeta : placeholderMeta(targetDir);
  const retainedReadiness = validateReadinessDeliveryV1(exportDocument?.readiness ?? readinessDelivery, readinessDelivery.state === "available" ? readinessArtifactBindings : undefined);
  if (retainedReadiness.state === "not-assessed" && retainedReadiness.reasonCode === "integrity-refused") { console.error("RETENTION FAIL — readiness integrity refusal cannot become reusable evidence"); process.exit(1); }
  const path = writeAuditReplayBundle(resolve(retainDir), { readiness: { carrierJson: `${JSON.stringify(retainedReadiness, null, 2)}\n`, ...(retainedReadiness.state === "available" ? { bindings: readinessArtifactBindings } : {}) }, binding: replayBinding, scopes: retainedPasses.map((pass) => pass.scope), passes: retainedPasses, sbomPath: retainedSbom, meta: { ...retainedMeta, auditContext }, effectiveness: retainedEffectivenessJson });
  console.log(`Bound module evidence retained → ${path}`);
  console.log(`Replay manifest byte SHA-256: ${createHash("sha256").update(readFileSync(path)).digest("hex")}. Supply --replay-manifest-sha256 with --assemble to bind the original whole carrier and manifest. This proves byte consistency, not execution authenticity.`);
}

// Write readiness only after M1–M10 have finished. The operator may intentionally put this JSON
// inside the target tree; writing it before runAudit would turn Harvey's own output into scan input
// and change the findings/coverage of the run that produced it.
if (readinessPlanOut && readinessPlanJson && !readinessPlanExportWithheld) {
  if (writeRequestedArtifact("--readiness-plan-out", readinessPlanOut, readinessPlanJson)) {
    console.log(`\nAudit readiness plan → ${readinessPlanOut}`);
  }
}
if (readinessExecuteOut && readinessExecutionJson) {
  if (writeRequestedArtifact("--readiness-execute-out", readinessExecuteOut, readinessExecutionJson)) {
    console.log(`\nAudit readiness execution → ${readinessExecuteOut}`);
  }
}
if (readinessValidationOut && readinessValidationJson) {
  if (writeRequestedArtifact("--readiness-execute-out validation descriptor", readinessValidationOut, readinessValidationJson)) {
    console.log("Audit readiness validation descriptor exported.");
  }
}
if (readinessPlanExportWithheld) console.error("\nREADINESS PLAN EXPORT WITHHELD — the raw plan did not pass the producer-known-value export boundary. Audit execution evidence uses its redacted validation descriptor.");
if (readinessSetupFailed) console.error("\nREADINESS NOT ASSESSED — its execution configuration or source binding was invalid; audit module collection completed independently.");
if (readinessExecutionFailed) console.error("\nREADINESS FAIL — execution, disposable cleanup, or evidence validation failed. Audit module collection completed independently.");

// #1470: the delivery gate. Everything above proves what was PRODUCED and ASSEMBLED; this is the
// only check that reads the client's side of the seam. A same-run byte/hash receipt and matching
// current bytes from the completed write/readback are required.
const requestedExports = requestedArtifactDestinations.filter((entry) => !["--html-out", "--pdf-out", "--conservation-out"].includes(entry.flag));
const undelivered = requestedExports.filter((e) => (e.flag === "--readiness-plan-out" && readinessPlanExportWithheld) || !isCurrentArtifact(e.path, currentArtifactWrites));
if (undelivered.length) {
  console.error(`\nDELIVERY FAIL — ${undelivered.length} of ${requestedExports.length} requested export(s) lack current verified bytes: ${undelivered.map((e) => e.flag).join(", ")}.`);
  console.error(deliveredNothing(findings.length, "a requested export produced no file, and the run reached the end without saying so"));
  process.exit(1);
}

// #284: the never-run ledger is the complement of this log, so a module that genuinely ran here
// clears its never-run alarm by BANKING THE EVIDENCE — no one edits a Set by hand. Only a full
// `ran` counts: a partial produced real output but not the module's whole scope, and the claim the
// ledger makes is that the module has proven itself end to end at least once.
//
// Written with --record so a dry run can't quietly retire an alarm; the diff is reviewed like any
// other claim about what happened.
if (args.includes("--record")) {
  // GitLab #3232: the derived rows, the ones the client reads, so a module the report shows as Partial banks nothing.
  const ranModules = modulesRanInReport(derivedCoverage);
  const updated = recordExecutions(AUDIT_MODULES, readExecutionLog(), ranModules, targetDir, new Date().toISOString().slice(0, 10), `pnpm exec tsx src/cli/run-audit.ts ${targetDir}`);
  writeFileSync(EXECUTION_LOG_PATH, `${JSON.stringify(updated, null, 2)}\n`);
  console.log(`\nBanked as ran: ${ranModules.join(", ") || "none"}`);
  console.log(`Execution log updated → ${EXECUTION_LOG_PATH} (commit it: it is the evidence behind MODULES_NEVER_EXECUTED)`);
}

if (failures.length) {
  console.error(`\n${formatFailures(failures)}`);
  process.exit(1);
}
if (readinessSetupFailed || readinessExecutionFailed) process.exit(1);

try {
  assertAuditComplete(recorded, env);
} catch (err) {
  console.error(`\n${(err as Error).message}`);
  process.exit(1);
}
console.log("\nCOVERAGE PASS — all ten modules accounted for, derived from actual execution.");
