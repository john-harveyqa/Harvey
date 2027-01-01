// harvey quick-scan — the free freemium tier. Runs the mechanical scan layer locally
// (src/scan/mechanical.ts) against a target directory and prints the free-tier DIAGNOSIS:
// grade, counts, located findings + a plain-English risk line each, and ONE fully-revealed
// sample finding with its fix. The remediation for every other finding, the deep scan,
// the re-scan diff, and the exportable report are gated behind the paid unlock.
//
//   pnpm quick-scan --dir <path> [--bundle <path>] [--tenant-key <column>]
//                    [--tenant-mode per-tenant|per-user] [--json] [--out <file>]
//                    [--findings-out <file>] [--sarif-out <file>] [--sbom-out <file>]
//                    [--semgrep-registry-dir <restored-snapshot>] [--engagement-tier free|paid]
//                    [--verify-credentials]
//
// --verify-credentials (GitLab #2898, operator ruling 2026-12-24): testing a found credential against a live service
// needs the client's agreement, and this flag records it. Without it no credential is tested or sent anywhere, and each
// one found is reported as "found, not tested".
//
// --engagement-tier (GitLab #2909, operator ruling 2026-12-13) bounds what --verify-credentials may contact: `free`,
// the default, never lets TruffleHog test a credential by connecting to a host named in the scanned code (database,
// FTP and URL logins and the rest of src/scan/trufflehog-verification-policy.ts). Only `paid`, which the full audit
// (src/audit-runners.ts) passes, tests them.
//
// --sbom-out (#887): a CycloneDX 1.5 SBOM of the target's dependencies — the procurement artifact
// buyers ask for contractually. Built from the target's lockfile (src/sbom.ts); when the tree
// cannot be resolved the document says so in its own compositions/properties AND the CLI prints
// the reason, so an incomplete inventory is never handed over looking complete.
//
// --sarif-out (#867): the raw mechanical Finding[] as SARIF 2.1.0, for GitHub code scanning or an
// ASPM the client already runs. quick-scan has NO coverage ledger to export — it is one tier of one
// module — so the SARIF carries an explicit "no ledger, and here is the scope this actually covers"
// notification rather than presenting a mechanical scan as a completed audit.
//
// --findings-out (#528): write the RAW mechanical Finding[] (the input to the free report, before
// the free/paid gating) as a JSON array — the machine-readable feed the orchestrator's M1 probe
// reads to detect coverage-disclosure findings (e.g. SEC-TH-GH-00, git-history tier unassessed).
// Distinct from --out, which writes the gated free diagnosis.
//
// Privacy: the scan runs locally and no source file is uploaded. It does send data out, and the report says which,
// from what the run did (src/scan/egress.ts): dependency names and versions to osv.dev and the npm registry, and, only
// with --verify-credentials, found credentials to the services they belong to. The DEEP scan (paid) is the only tier
// that needs code egress.
//
// --tenant-key / --tenant-mode (#280): the same declaration detect-deeper.ts (connected tier)
// accepts, so the static RLS-tenancy review (SB-RLS-TENANCY-MODEL) can be told the app's tenancy
// convention instead of only inferring it from a fixed candidate-column list.

import "./sync-stdio.js";
import { accessSync, constants as fsConstants, existsSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { isCliEntryPoint } from "../cli-entry-point.js";
import { arg, assertKnownFlags, targetDir } from "./args.js";
import { classifyMigrationSql, classifyPrismaSchema } from "../../tools/pii-classify.mjs";
import { folderLinkLeavesTarget, pathLeavesTarget } from "../scan/folder-link-outside-target.js";
import { printedLocations, printedNames, printedPath, redactedPath, treeSecretNames } from "../scan/evidence-label.js";
import { NAME_LISTING_ID, nameListingDisclosure } from "../scan/path-identity-coverage.js";
import { isTestSourcePath, loadSourceInventory, loadSourcesScreened, sourceLanguage, unwalkableUnion } from "../detectors/load-sources.js";
import { isDirectorySafe, isUnreadablePathError, pathIsTooLong, readEntriesLstatSafe, readEntriesSafe, readFileInside, RefusedTargetFileError, WalkedFolders } from "../fs-walk.js";
import { measureCodebaseSize, readPopulation } from "../scan/codebase-size.js";
import { egressFinding, egressSentences, egressSnapshot, resetEgress } from "../scan/egress.js";
import { isJscpdRuleFile, jscpdFailureReason, jscpdOperatorLine, literalIgnoreGlobs, runJscpd } from "../scan/duplication.js";
import { detectOrm, detectTargetFramework, nonNextWorkspaces } from "../scan/framework-detect.js";
import type { MechanicalSourcePopulation } from "../scan/mechanical.js";
import { runMechanicalScanOrDiscloseLoop } from "../scan/unstaged-scope.js";
import { moduleOf } from "../coverage-notices.js";
import { coveragePresentation } from "../coverage-presentation.mjs";
import { checkUnassessedAliases, checkUnreadablePaths, checkWrongKindEntries, isConfigurationInput, wrongKindOnDisk } from "../scan/path-identity-coverage.js";
import { relativizeScanScope } from "../scan/scan-scope.js";
import { CI_PIPELINE_CATEGORY } from "../scan/semgrep.js";
import { isPipelineFinding, pipelineWorkflowPopulation, type PipelineWorkflowPopulation } from "../pipeline-security.js";
import { COMPOSE_CATEGORY } from "../scan/compose-config.js";
import { buildSbom } from "../sbom.js";
import { buildHealthScorecard, type HealthDimension, type HealthScorecard, type PiiTableBand, type ScorecardInput } from "../health-scorecard.js";
import { comparedFilesByFormat, duplicationSummary, jscpdToFindings } from "../quality-scan.js";
import { productSourceInventoryForTarget, withUnlistedNames } from "../source-inventory.js";
import { sourcePopulationReceipt } from "../scan/polyglot-quality.js";
import { buildQuickScanReport, selectGradedFindings, selectScorecardM5Rows, HANDROLLED_FILES_SHOWN, HANDROLLED_SECTION_BLURB, HANDROLLED_SECTION_TITLE, type QuickScanReport } from "../quick-scan.js";
import { toSarif } from "../sarif.js";
import { loadValidatedSemgrepRegistryInput } from "../semgrep-registry-input.js";
import type { Finding, MaskedName } from "../findings.js";
import type { DependencyAdvisoryRollup } from "../quick-scan-dependency-rollup.js";

// What a quick-scan SARIF export does and does not cover. Stated in the export itself because a
// SARIF file outlives the terminal session that produced it: an importer who sees only results has
// no way to know which modules were attempted.
//
// #1305: DERIVED from the scorecard, never written out by hand. The hardcoded version said "the
// other nine audit modules … were NOT run", which stopped being true the moment the free scan
// started grading M4/M5/M7/M9 and inventorying M6/M10. A stale scope string is the same defect as a
// missing one — worse, because it reads as deliberate — so it is computed from what actually ran.
//
// The upgrade path this text points at was BROKEN when written: until #1061, `run-audit --sarif-out`
// without --findings-out captured no findings at all, so this string sent a reader from an honest
// partial export to a near-empty one. It captures on --sarif-out alone now, so the sentence is true.
// Falsifier: `run-audit targets/calibration --sarif-out a.sarif` and check the printed result count
// against the same run with --findings-out (src/cli/run-audit.test.ts asserts they match).
function emittedModule(finding: Pick<Finding, "id" | "category">): string | undefined {
  // GitLab #3499: a delivery-pipeline row is M11's whatever its id (CI-GHA-*, SEM-*).
  if (isPipelineFinding(finding)) return "M11";
  return /^(M(?:1[01]|[1-9]))(?:\s|$|[—:-])/.exec(finding.id)?.[1];
}

const PARTIAL_SCOPE = " (partial: a core step did not run or did not reach part of its population)";
function scorecardDescription(dimension: HealthDimension): string {
  if (dimension.status === "graded") return `graded ${dimension.module}${dimension.partial ? PARTIAL_SCOPE : ""}`;
  if (dimension.status === "indicator-only") return `produced indicators for ${dimension.module}${dimension.partial ? PARTIAL_SCOPE : ""}`;
  return `produced a ${dimension.band} data-exposure rating for ${dimension.module}`;
}

function mechanicalInputAvailability(population: MechanicalSourcePopulation): string {
  return `Mechanical input availability: ${population.admitted.files} admitted file(s), ${population.productJsTs.files} product JS/TS file(s). `
    + `Namespace: ${population.namespace}; admitted paths SHA-256: ${population.admitted.pathsSha256}; product JS/TS paths SHA-256: ${population.productJsTs.pathsSha256}. `
    + `Provenance: ${population.provenance} Falsifier: ${population.falsifier}`;
}

function quickScanSarifScope(scorecard: HealthScorecard, findings: readonly Finding[], population: MechanicalSourcePopulation): string {
  const m1 = scorecard.dimensions.find((dimension) => dimension.module === "M1");
  const modulesWithResults = new Set(findings.map(emittedModule).filter((module): module is string => module !== undefined));
  const additionalModulesWithResults = [...modulesWithResults].filter((module) => module !== "M1");
  const scorecardOnly = scorecard.dimensions.filter(
    (dimension) => dimension.module !== "M1" && dimension.status !== "not-assessed" && !modulesWithResults.has(dimension.module),
  );
  const unassessed = scorecard.dimensions
    .filter((dimension) => dimension.status === "not-assessed")
    .map((dimension) => `${dimension.module}${dimension.reason ? `: ${dimension.reason}` : ""}`);
  const m1Scope = m1?.status === "not-assessed"
    ? `This export carries any independently produced M1 mechanical results, but M1 product-source hygiene was not assessed: ${m1.reason} `
    : `This export carries raw M1 mechanical results (dependency, secret and dangerous-config hygiene plus static indicators). ${mechanicalInputAvailability(population)} `;
  const includedScope = additionalModulesWithResults.length
    ? `It also includes raw mechanical findings for ${additionalModulesWithResults.join(", ")}, including any partial or not-assessed coverage disclosures emitted with those findings. `
    : "No raw mechanical findings for an additional module were serialized in this run. ";
  const scorecardOnlyScope = scorecardOnly.length
    ? `The scorecard also ${scorecardOnly.map(scorecardDescription).join("; ")}; those dimensions are scorecard-only because this SARIF contains no matching module finding. `
    : "No assessed scorecard dimension is absent from this SARIF's module findings. ";
  const unassessedScope = unassessed.length
    ? `The scorecard did not assess ${unassessed.join("; ")}. `
    : "The scorecard assessed every module. ";
  return (
    "This is a free quick-scan, not a Harvey audit. " +
    m1Scope +
    includedScope +
    scorecardOnlyScope +
    unassessedScope +
    "Absence of a result here is not evidence of absence of a problem. " +
    "Run `run-audit <target> --sarif-out <file>` for an export carrying a real per-module ledger."
  );
}

const FLAGS = [
  "--bundle",
  "--dir",
  "--target",
  "--findings-out",
  "--json",
  "--out",
  "--sarif-out",
  "--sbom-out",
  "--semgrep-registry-dir",
  "--semgrep-registry-identity",
  "--tenant-key",
  "--tenant-mode",
  "--engagement-tier",
  "--verify-credentials",
] as const;

function engagementTier(raw: string | undefined): "free" | "paid" {
  if (raw === undefined || raw === "free" || raw === "paid") return raw ?? "free";
  console.error(`--engagement-tier must be "free" or "paid", got "${raw}"`);
  process.exit(2);
}

function tenantMode(raw: string | undefined): "per-tenant" | "per-user" | undefined {
  if (raw === undefined || raw === "per-tenant" || raw === "per-user") return raw;
  console.error(`--tenant-mode must be "per-tenant" or "per-user", got "${raw}"`);
  process.exit(2);
}

// #1305: the free scan's duplication pass gets a hard ceiling of 60s.
//
// CORRECTED 2026-07-30 (sweep/jscpd-ceiling): this comment used to say "#505 measured jscpd hanging
// indefinitely on a multi-app repo." That misattributes #505's own hang: its body names the culprit
// as "the knip workspace-resolution stage," and #544 (src/cli/quality-scan.ts:9-29) measured jscpd
// completing the SAME monorepo in 1.9s — jscpd has no workspace-resolution stage to get stuck in.
// jscpd has never been measured to hang on a real target, including the pinned corpus's largest
// (carbon: 39.4s per #897 at 4,110 files, 20.3s re-measured below at 4,157). So this cap is a
// defensive ceiling against a hypothetical pathological tree, not a response to an observed jscpd
// hang — a free scan that never returns is still worse than one that discloses "could not measure
// duplication," so the timeout stays regardless, and a trip becomes a disclosed not-assessed row.
//
// MEASURED 2026-07-30: cloned every src/scan/external-corpus.ts EXTERNAL_CORPUS pin fresh (git fetch
// --depth 1 at the pinned commit, via src/scan/corpus-clone.ts's cloneAtPin) and timed
// src/scan/duplication.ts's runJscpd() directly against each, with a 300s ceiling so a slow run would
// still show its real time instead of being truncated at 60s. Result: 0/14 pinned targets hit the
// 60s cap. Wall-clock: carbon (4,157 files) 20.3s, inbox-zero (2,345 files) 8.3s, documenso (2,074
// files) 6.3s, tanstack-com (808 files) 3.9s, ghostfolio (810 files) 2.7s, rallly (787 files) 2.5s,
// proposit (285 files) 1.2s, every remaining target (saas-lite, boxyhq, mvp-boilerplate, launch-mvp,
// multi-tenant-starter, subscription-payments, supabase-security-labs) under 0.7s. The cap is
// UNTRIGGERED on this corpus (population zero, per CLAUDE.md's "a limit with a population of zero is
// not a limit, it is a guess") — 60s stays unchanged: nothing measured here supports raising OR
// lowering it, and the largest real target still clears it with ~3x headroom. Re-run by repeating the
// recipe above; do not move this number without first watching a real target approach it.
const JSCPD_TIMEOUT_MS = 60_000;

// A recursive read, matching src/cli/dry-run.ts's: a Prisma migration lives one directory deeper
// than Supabase's flat layout, so a non-recursive readdir silently reads as "no schema".
// Through readEntriesSafe (the walk of readRecursiveSafe), not a raw readdirSync (#1451): a client repo with a committed dangling
// symlink under supabase/migrations would otherwise throw HERE — at the very end of a free scan,
// discarding a completed pass, which is the crash shape that guard exists to stop.
// `refused` names each migration path the audit did not follow because it leaves the scanned tree (the folder, `supabase`
// itself, a folder link below it, or a `.sql` link), so classifySchema can say why no SQL was read (GitLab #2618, 120-R2-1).
// `unreadable` names each migration path the audit was not permitted to read and skipped because the scan disclosed it
// (M1-UNREAD-00): the folder with a trailing `/`, or the disclosed files beneath it when the scan named those instead
// (a Git target's scope copy names tracked files), so the sentence names what the row names (GitLab #2961).
function readSchemaSql(dir: string, disclosed: Disclosed): { sql: string; refused: string[]; unreadable: string[] } {
  const migrations = join(dir, "supabase", "migrations");
  const refused: string[] = [];
  const unreadable: string[] = [];
  if (!existsSync(migrations)) return { sql: "", refused, unreadable };
  // GitLab #2618: `supabase/migrations` (or `supabase`) itself a link out of the scanned tree: nothing is listed; the inventory names it.
  if (pathLeavesTarget(dir, migrations)) {
    refused.push(pathLeavesTarget(dir, join(dir, "supabase")) ? "supabase" : "supabase/migrations");
    return { sql: "", refused, unreadable };
  }
  // GitLab #4142: anything but a folder is not listed; classifySchema says so, and M1-KIND-00 names it.
  if (!isDirectorySafe(migrations)) return { sql: "", refused, unreadable };
  const prefix = "supabase/migrations/";
  // GitLab #2618: readRecursiveSafe's walk, with one more check: a folder link out of the scanned tree is not descended
  // (the inventory names it in M1-ALIAS-00). The check is held to `dir`, the scanned tree, not to `supabase/migrations`.
  const walked = new WalkedFolders(migrations);
  const found: string[] = [];
  const walk = (current: string, rel: string): void => {
    let listing: ReturnType<typeof readEntriesSafe>;
    try {
      listing = readEntriesSafe(current);
    } catch (error) {
      if (!isUnreadablePathError(error)) throw error;
      const folder = rel ? `${prefix}${rel}/` : prefix;
      if (!disclosed.has(folder)) throw new Error(`the audit could not list ${folder}, and the scan had not named it`);
      const named = [...disclosed].filter((path) => path.startsWith(folder) && !path.endsWith("/"));
      unreadable.push(...(named.length > 0 ? named : [folder]));
      return;
    }
    for (const entry of listing.entries) {
      const path = rel ? `${rel}/${entry.name}` : entry.name;
      found.push(path);
      if (entry.isDirectory && folderLinkLeavesTarget(dir, entry)) refused.push(`${prefix}${path}`);
      else if (entry.isDirectory && walked.enter(entry)) walk(entry.path, path);
    }
  };
  walk(migrations, "");
  const sql = found
    .filter((f) => f.endsWith(".sql"))
    .sort()
    .flatMap((f) => {
      const text = readTargetText(dir, `${prefix}${f}`, disclosed);
      if (text === undefined && disclosed.has(`${prefix}${f}`)) unreadable.push(`${prefix}${f}`);
      else if (text === undefined && pathLeavesTarget(dir, join(dir, `${prefix}${f}`))) refused.push(`${prefix}${f}`);
      return text ?? [];
    })
    .join("\n\n");
  return { sql, refused, unreadable: [...new Set(unreadable)].sort() };
}

// GitLab #2218: the report passes below read the original target, not the scope copy the mechanical scan used, so a
// path that scan already named in M1-UNREAD-00 (a directory with a trailing `/`) is left out of them too, as is a link
// out of the target or a FIFO, which it named in M1-ALIAS-00. Any other path the audit may not read still fails loud.
type Disclosed = Pick<ReadonlySet<string>, "has"> & Iterable<string>;

// The scope copy holds only a Git target's tracked files, where the report passes walk the whole checkout, so an
// untracked directory or file the audit may not read (a database volume, a cache another user owns) was named by
// nothing and ended the scan with EACCES. Each one outside `disclosed` is found here, before any pass reads, without
// following a link (a link is the alias rows' to name). `.git` and `node_modules` are skipped, as every pass skips them.
function unreadableOutsideScanScope(root: string, disclosed: Disclosed): string[] {
  const found: string[] = [];
  const refused = (path: string, check: () => void): void => {
    try {
      check();
    } catch (error) {
      if (!isUnreadablePathError(error)) throw error;
      if (!disclosed.has(path)) found.push(path);
    }
  };
  const walk = (dir: string, prefix: string): void => {
    let entries: ReturnType<typeof readEntriesLstatSafe> = [];
    refused(prefix ? `${prefix}/` : "", () => { entries = readEntriesLstatSafe(dir); });
    for (const entry of entries) {
      if (entry.isSymbolicLink || entry.name === ".git" || entry.name === "node_modules") continue;
      const path = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory) walk(entry.path, path);
      else if (entry.isFile) refused(path, () => accessSync(entry.path, fsConstants.R_OK));
    }
  };
  walk(root, "");
  return found;
}

// GitLab #3379: a folder can list while the paths of its entries are longer than the system allows. The scope copy names
// such a folder, so each entry it holds is disclosed with it, for the passes that list the folder and read them.
function entriesOfTooLongFolders(root: string, named: readonly string[]): string[] {
  return named.filter((path) => path.endsWith("/")).flatMap((folder) => {
    try {
      return readEntriesSafe(join(root, folder)).entries
        .filter((entry) => pathIsTooLong(entry.path))
        .flatMap((entry) => [`${folder}${entry.name}`, `${folder}${entry.name}/`]);
    } catch (error) {
      if (!isUnreadablePathError(error)) throw error;
      return [];
    }
  });
}

function readTargetText(dir: string, path: string, disclosed: Disclosed): string | undefined {
  try {
    return readFileInside(dir, join(dir, path));
  } catch (error) {
    if (error instanceof RefusedTargetFileError || (isUnreadablePathError(error) && disclosed.has(path))) return undefined;
    throw error;
  }
}

// M10's source-side inventory: which tables hold classified PII/PHI/PCI. SQL migrations first, then
// a schema.prisma — a Prisma app has no supabase/migrations at all, and reading only the first would
// report "no schema" on a target whose schema is right there (the #757 detection-gating rule).
type PiiDataMap = Record<string, { severity: string; categories: string[]; columns: unknown[] }>;

// The classifier's own per-table verdict, reshaped for the scorecard's risk band. Reused rather than
// recomputed: tools/pii-classify.mjs already derives Low/Medium/High/Critical per table from the
// source classification, and a second sensitivity scale here could disagree with M10's own findings.
function tableBands(dataMap: PiiDataMap): PiiTableBand[] {
  return Object.entries(dataMap).map(([table, e]) => ({ table, severity: e.severity, categories: e.categories, columns: e.columns.length }));
}

export function classifySchema(dir: string, disclosed: Disclosed): { tables: number; columns: number; tableBands: PiiTableBand[] } | { gap: string } {
  const { sql, refused, unreadable } = readSchemaSql(dir, disclosed);
  if (sql.trim()) {
    const { dataMap } = classifyMigrationSql(sql);
    const bands = tableBands(dataMap as PiiDataMap);
    return { tables: bands.length, columns: bands.reduce((total, band) => total + band.columns, 0), tableBands: bands };
  }
  const wrongKind = wrongKindOnDisk(dir).filter((location) => /^(supabase($|\/migrations)|prisma)/.test(location));
  const prismaPresent = existsSync(join(dir, "prisma", "schema.prisma")) && !wrongKind.includes("prisma/schema.prisma");
  const prismaText = prismaPresent ? readTargetText(dir, "prisma/schema.prisma", disclosed) : undefined;
  if (prismaText !== undefined) {
    const { dataMap } = classifyPrismaSchema(prismaText);
    const bands = tableBands(dataMap as PiiDataMap);
    return { tables: bands.length, columns: bands.reduce((total, band) => total + band.columns, 0), tableBands: bands };
  }
  if (prismaPresent) return { gap: "prisma/schema.prisma is present but the audit could not read it (the scan names it in M1-UNREAD-00 or M1-ALIAS-00), and no readable SQL migration was found under supabase/migrations, so there was no schema to classify." };
  if (refused.length > 0 || unreadable.length > 0 || wrongKind.length > 0) {
    // Each cause keeps its own words and its own row: a link out is M1-ALIAS-00's, an unreadable path M1-UNREAD-00's (GitLab #2961).
    const clause = (paths: string[], single: string, plural: string, row: string): string => {
      const one = paths.length === 1;
      return `${paths.map(printedPath).join(", ")} ${one ? single : plural} (${row} names ${one ? "it" : "them"})`;
    };
    const causes = [
      ...(refused.length > 0 ? [clause(refused, "is a link that leaves the scanned tree, so the audit did not follow it", "are links that leave the scanned tree, so the audit did not follow them", "M1-ALIAS-00")] : []),
      ...(unreadable.length > 0 ? [clause(unreadable, "is present but the audit could not read it", "are present but the audit could not read them", "M1-UNREAD-00")] : []),
      ...(wrongKind.length > 0 ? [clause(wrongKind, "is not the kind of entry the audit reads there, so nothing was read from it", "are not the kind of entry the audit reads there, so nothing was read from them", "M1-KIND-00")] : []),
    ];
    return { gap: `${causes.join("; ")}, and no other readable SQL migration under supabase/migrations or prisma/schema.prisma was found, so there was no schema to classify.` };
  }
  return { gap: "No SQL migrations under supabase/migrations and no prisma/schema.prisma were found, so there was no schema to classify." };
}

// M8: does the target declare a way to run tests at all? A `test` script that runs nothing is a
// louder finding than no script, so the scorecard is told which of the two it is. A malformed
// package.json answers "no" rather than throwing — a free scan must not die on a client's bad JSON.
function declaresTestScript(dir: string): boolean {
  try {
    const scripts = (JSON.parse(readFileInside(dir, join(dir, "package.json"))) as { scripts?: Record<string, string> }).scripts ?? {};
    return Object.keys(scripts).some((name) => /^(test|tests|vitest|jest|spec)(:|$)/.test(name));
  } catch {
    return false;
  }
}

function measureDuplication(dir: string, sourceFileCount: number, ignoreGlobs: readonly string[]): Pick<ScorecardInput, "duplication" | "duplicationGap" | "duplicationFindings" | "duplicationSettingsNotApplied" | "duplicationComparedFormats"> {
  try {
    const report = runJscpd(dir, { timeoutMs: JSCPD_TIMEOUT_MS, sourceFileCount: () => sourceFileCount, ignoreGlobs });
    const { percentage, duplicatedLines, totalLines } = duplicationSummary(report);
    return {
      duplication: { percentage, duplicatedLines, totalLines },
      // No file reader (GitLab #2400): the scorecard shows a clone's title and location (rollupExamples) and never its
      // quoted text, so reading every cloned file here would buy nothing. Before this scan shows a clone's evidence
      // anywhere, pass cloneSourceIn(dir) as quality-scan does: without it a quote judges the copied text alone.
      duplicationFindings: jscpdToFindings(report),
      duplicationSettingsNotApplied: report.settingsNotApplied,
      // GitLab#3200: M4 reads what the engine compared, not the JS/TS count of the pricing walk.
      ...(comparedFilesByFormat(report) ? { duplicationComparedFormats: comparedFilesByFormat(report) } : {}),
    };
  } catch (err) {
    // Every failure becomes a stated reason on the row, never a silent clean 0%. Decision (GitLab #2253): jscpd's own
    // stderr is the only account of why it failed, so it is shown, but only when it names no absolute path; the command
    // line execFileSync puts in its message never is. See jscpdFailureReason.
    const reason = jscpdFailureReason(err, dir, JSCPD_TIMEOUT_MS / 1000).trim().slice(0, 300);
    // The operator's own stderr keeps what jscpd printed; the scorecard and every client artifact take only `reason`.
    console.error(jscpdOperatorLine(err));
    return { duplicationGap: reason };
  }
}

/**
 * M1's own rows that state something the run did not read or run (GitLab#3216), for the scorecard's graded M1 row to split like M5's.
 * Method notes and rows with no class stay in --json and SARIF as before: the free scorecard lists what a dimension could not read,
 * and a mechanical scan emits dozens of notes about steps that ran.
 */
const m1CoverageRows = (rawFindings: readonly Finding[]): Finding[] =>
  rawFindings.filter((f) => f.confidence === "N/A" && moduleOf(f) === "M1" && coveragePresentation(f.coverageClass).notRead);

const SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Perf", "Info", "Watch"] as const;

// GitLab #3887: a continuation line at column 0 reads as a new row, so each line of a field takes its row's indentation.
function wrap(text: string, indent: string): string[] {
  const paragraphs = text.split("\n");
  const lines: string[] = [];
  for (const paragraph of paragraphs) {
    const body = paragraph.trimStart();
    const margin = indent + paragraph.slice(0, paragraph.length - body.length);
    let line = "";
    for (const w of body.split(" ")) {
      if (line && `${line} ${w}`.length > 78) {
        lines.push(margin + line);
        line = w;
      } else line = line ? `${line} ${w}` : w;
    }
    if (line) lines.push(margin + line);
    else if (paragraphs.length > 1) lines.push("");
  }
  return lines;
}

// The same for a field printed unwrapped after its label: `prefix` starts with the row's indentation.
function hang(prefix: string, text: string): string {
  const margin = prefix.slice(0, prefix.length - prefix.trimStart().length);
  return prefix + text.replace(/\n(?=.)/g, `\n${margin}`);
}

// #1305: the per-dimension scorecard, rendered as the headline. This section is the operator's
// 2026-07-12 correction made visible — every module M1–M10 gets a row, so the fact that most of them
// were not run is stated in the artifact a prospect actually reads, not only inside --sarif-out.
// buildHealthScorecard guarantees the ten rows; this function must never filter them.
// The DISCLOSED ROLLUP (operator ruling 2026-07-28 on #1305): at most five examples per dimension,
// duplicates collapsed to one row plus a count. Every number a reader could mistake for a total is
// printed as a ratio — "showing 3 of 12 distinct shapes (41 findings in total)" — because a capped
// list that reads as complete is the silent-omission shape CLAUDE.md ranks worse than a wrong status.
// The grade is computed upstream on the full set; nothing here feeds back into it.
function renderEvidence(d: HealthDimension): string[] {
  const e = d.evidence;
  if (!e) return [];
  const unit = d.status === "risk-band" ? "table" : "shape";
  const total = d.status === "risk-band" ? `${e.totalFindings} classified columns in total` : `${e.totalFindings} in total`;
  if (e.totalFindings === 0) return [`         Examples: none — this dimension produced no findings.`];
  const header = e.capped
    ? `Examples — showing ${e.examples.length} of ${e.totalShapes} distinct ${unit}s (${total}):`
    : `Examples — all ${e.totalShapes} ${unit}${e.totalShapes === 1 ? "" : "s"} found (${total}):`;
  const lines = [`         ${header}`];
  for (const ex of e.examples) {
    // Always print the count, including "1 time": a collapsed row with no count reads as singular,
    // leaving "one occurrence" and "one shown of twenty-three" indistinguishable to a reader.
    lines.push(`           • ${ex.shape} — ${ex.location}  (${d.status === "risk-band" ? `${ex.occurrences} classified column${ex.occurrences === 1 ? "" : "s"}` : `appears ${ex.occurrences} time${ex.occurrences === 1 ? "" : "s"}`})`);
  }
  if (e.capped) {
    lines.push(
      ...wrap(
        `… and ${e.hiddenShapes} further ${unit}${e.hiddenShapes === 1 ? "" : "s"} (${e.hiddenFindings} more${d.status === "risk-band" ? " classified columns" : ""}) are NOT listed here — every one of them, with all its locations, is in the paid report.`,
        "           ",
      ),
    );
  }
  return lines;
}

// The release is named exactly, never as "at least": a later line can still be affected (#1565). What it
// says about each advisory is only what that advisory's own fix sentence established, and the re-scan
// line stays on every case because an advisory published after this scan can still reach the release.
function upgradeSentence(r: DependencyAdvisoryRollup): string {
  const many = r.advisoryCount > 1;
  const every = r.advisoryCount === 2 ? "both advisories" : `all ${r.advisoryCount} advisories`;
  const rescan = "Re-scan after upgrading: an advisory published after this scan can still affect that release.";
  if (!r.upgrade) return `No upgrade release is stated for ${many ? `these ${r.advisoryCount} advisories` : "this advisory"}; the fix${many ? " for each" : ""} is in the paid report.`;
  if (r.upgrade.basis === "every-advisory") return `Upgrade to ${r.upgrade.release}${many ? `, a published fix ${every} name${r.advisoryCount === 2 ? "" : "s"}` : ""}. ${rescan}`;
  const { release, outside, inside } = r.upgrade;
  if (outside === r.advisoryCount) return `Upgrade to ${release}: it is outside the affected range of ${every}. ${rescan}`;
  const unread = r.advisoryCount - outside - inside;
  // GitLab #1576: a release an advisory's own range contains is stated as affected, never as "not shown".
  const insideText = inside > 0 ? `, but INSIDE the affected range of ${inside} of them, so ${inside === 1 ? "that advisory still affects" : "those advisories still affect"} it` : "";
  const unreadText = unread > 0 ? `; for the other ${unread} it is not shown to be outside ${unread === 1 ? "its" : "their"} affected range` : "";
  return `Upgrade to ${release}, the best of the fixes the ${r.advisoryCount} advisories name. It is outside the affected range of ${outside} of them${insideText}${unreadText}, and a later release can be affected too, so do not read it as "this version or later". Re-scan after upgrading: a release one advisory names as fixed can still sit inside another's affected range.`;
}

// #1543: the dependency advisories, one block per package. The label is the worst advisory's OWN
// severity (printing "[Info]" on a Critical RCE undersold it), and the section says in plain words
// that none of this moves the hygiene grade, which is what the #213 framing it replaced protected.
export function renderDependencyRollups(rollups: readonly DependencyAdvisoryRollup[]): string[] {
  if (rollups.length === 0) return [];
  const advisories = rollups.reduce((sum, r) => sum + r.advisoryCount, 0);
  const lines: string[] = ["  ── Dependency advisories — reported, not graded ─────────────"];
  lines.push(...wrap(
    `Known advisories for the exact dependency versions your lockfile resolves or your manifest pins, rolled up per package: ${advisories} advisor${advisories === 1 ? "y" : "ies"} across ${rollups.length} package version${rollups.length === 1 ? "" : "s"}. ` +
      "Each severity is the advisory's own rating. Dependency findings do not move your hygiene grade: a version match is not proof that the vulnerable code is reachable or exploitable. " +
      "Every advisory is one row in the --json output and in the paid report; none is dropped. Packages your code imports are listed first.",
    "  ",
  ));
  lines.push("");
  for (const r of rollups) {
    const plural = r.advisoryCount === 1 ? "advisory" : "advisories";
    const counts = SEVERITY_ORDER.filter((s) => r.severityCounts[s]).map((s) => `${r.severityCounts[s]} ${s}`).join(", ");
    lines.push(`    [${r.worstSeverity}] ${r.package}@${r.version}${r.devStatus === "dev-only" ? " (dev dependency)" : ""} — ${r.advisoryCount} ${plural}${r.advisoryCount > 1 ? `: ${counts}` : ""}`);
    lines.push(`      ${r.source}`);
    const many = r.advisoryCount > 1;
    lines.push(...wrap(upgradeSentence(r), "      "));
    lines.push(...wrap(`${many ? "Most severe" : "Advisory"}: ${r.mostSevere}`, "      "));
    // GitLab #3374: the left-out sentence is operator-approved, 2026-12-24.
    if (r.devStatus === "dev-only") lines.push(...wrap(r.devLockfileLeavesOut
      ? "Dev dependency: the manifest declares it only under devDependencies; the lockfile records no version for this declaration, so whether anything else pulls it into production is not established."
      : r.devBasis === "manifest"
      ? "Dev dependency: the manifest declares it only under devDependencies; with no lockfile, whether anything else pulls it into production is not established."
      : "Dev dependency: the lockfile records it as reachable only through devDependencies.", "      "));
    for (const c of r.provenanceCaveats) lines.push(...wrap(`Provenance caveat, ${c.label} (${c.rows} of ${r.advisoryCount}): ${c.sentence.replace(/\.$/, "")}.`, "      "));
    if (r.reachability) lines.push(...wrap(`Reachability (${r.reachability.status}): ${r.reachability.justification}`, "      "));
    lines.push("");
  }
  return lines;
}

// GitLab #3914: the M11 rows that list workflow paths the scan did not read. Their `evidence` holds the names, already
// masked, encoded and capped by the detector (checkUnreadWorkflows); the scorecard dimension carries only the counts.
const workflowPathLines = (findings: readonly Finding[]): string[] =>
  findings.filter((f) => f.id.startsWith("M11-WORKFLOW-")).flatMap((f) => wrap(
    `${f.id}: ${f.evidence}${/; and \d+ more\.(?: |$)/.test(f.evidence) ? " The list stops there to keep this report short; the rest are counted, not named here." : ""}`,
    "         ",
  ));

export function renderScorecard(s: HealthScorecard, dataSent: readonly string[] = [], findings: readonly Finding[] = []): string[] {
  const lines: string[] = [];
  lines.push(s.grade && s.score !== undefined
    ? `  Harvey Quick Scan — Codebase Health ${s.grade}${s.partialModules.length ? ` (partial: ${s.partialModules.join(", ")})` : ""}  (${s.score}/100)`
    : "  Harvey Quick Scan — Codebase Health NOT ASSESSED");
  lines.push("  The scan ran on this machine and your source files were not uploaded.");
  if (dataSent.length > 0) {
    lines.push("  What this run sent out (requests that failed are counted too):");
    for (const sentence of dataSent) lines.push(...wrap(sentence, "    "));
  }
  lines.push("");
  lines.push(...wrap(s.scopeSentence, "  "));
  lines.push("");
  lines.push("  ── The scorecard, dimension by dimension ─────────────");
  for (const d of s.dimensions) {
    const head =
      d.status === "graded"
        ? d.partial ? `${d.grade} (partial, ${d.score}/100 on the part read)` : `${d.grade} (${d.score}/100)`
        : d.status === "risk-band"
          ? `${d.band} data-exposure risk (not a letter grade)`
          : d.status === "indicator-only"
            ? `indicators only — not graded${d.partial ? " (partial)" : ""}`
            : "NOT ASSESSED by this scan";
    lines.push(`    ${d.module.padEnd(4)} ${d.label} — ${head}`);
    if (d.measure) lines.push(`         ${d.measure}`);
    if (d.bandDerivation) lines.push(...wrap(`How this band was set: ${d.bandDerivation}`, "         "));
    if (d.reason) lines.push(...wrap(`Why: ${d.reason}`, "         "));
    if (d.module === "M11") lines.push(...workflowPathLines(findings));
    if (d.needs) lines.push(hang("         Answered by: ", d.needs));
    if (d.notAssessedRows) lines.push(`         (${d.notAssessedRows} coverage row(s) inside this dimension state what it could not read — see --json)`);
    for (const note of d.coverageNotes ?? []) lines.push(...wrap(note, "         "));
    lines.push(...wrap(d.scope, "         "));
    if (d.bandCaveat) lines.push(...wrap(d.bandCaveat, "         "));
    if (d.evidence) lines.push(...renderEvidence(d));
    lines.push("");
  }
  lines.push(...wrap(`How the grade was composed: ${s.composition}`, "  "));
  lines.push("");
  return lines;
}

export function render(r: QuickScanReport, scorecard?: HealthScorecard, m1AssessmentGap?: string, loopRow?: Finding, findings: readonly Finding[] = []): string {
  const lines: string[] = [];
  lines.push("");
  if (scorecard) lines.push(...renderScorecard(scorecard, r.dataSent, findings));
  // Two-part headline (#227): the grade never appears without its scope, and the risk
  // disclosure sits directly under it — a hygiene grade read as a security verdict is the
  // failure mode this tier exists to avoid. Under #1305 this is M1's own dimension rather than the
  // whole report's headline, so it is labelled as such.
  lines.push(m1AssessmentGap
    ? "  ── M1 security & multi-tenant isolation — NOT ASSESSED ─────────────"
    : `  ── M1 security & multi-tenant isolation — Hygiene Grade ${r.grade}  (${r.score}/100) ─────────────`);
  lines.push(hang("  Scope: ", m1AssessmentGap ?? r.gradeScope));
  if (r.m1SourcePopulation && !m1AssessmentGap) lines.push(...wrap(mechanicalInputAvailability(r.m1SourcePopulation), "  "));
  lines.push("");
  lines.push(...wrap(r.riskDisclosure, "  "));
  lines.push("");

  // #1044: the size and its band, printed with the definition that produced them. The pricing page
  // calls this an "instant, transparent quote" — a band with no stated method is neither.
  if (r.size) {
    lines.push("  ── Codebase size (your paid-tier quote band) ────────────");
    lines.push(`  ${r.size.loc.toLocaleString("en-US")} lines of application code across ${r.size.files.toLocaleString("en-US")} file(s)`);
    lines.push(`  Band: ${r.size.bandLabel}`);
    if (r.size.excludedFiles > 0) lines.push(`  ${r.size.excludedFiles.toLocaleString("en-US")} generated/vendored/build file(s) excluded — you are not quoted on them.`);
    lines.push(...wrap(`How this is measured: ${r.size.definition}`, "  "));
    lines.push("");
  }

  if (m1AssessmentGap) {
    lines.push(hang("  M1 hygiene was not assessed: ", m1AssessmentGap));
  }
  for (const row of [loopRow, findings.find((finding) => finding.id === NAME_LISTING_ID)]) {
    if (!row) continue;
    lines.push("");
    lines.push(`  ── ${row.id}: ${row.title} ─────────────`);
    lines.push(...wrap(row.evidence, "  "));
    lines.push(...wrap(row.impact, "  "));
    lines.push(...wrap(`What to do: ${row.fix}`, "  "));
    lines.push("");
  }
  if (r.total === 0) {
    if (!m1AssessmentGap) lines.push("  No hygiene issues found — nothing mechanically verifiable to fix.");
  } else {
    const counts = SEVERITY_ORDER.filter((s) => r.countsBySeverity[s] > 0)
      .map((s) => `${r.countsBySeverity[s]} ${s}`)
      .join(", ");
    // GitLab #2898: "verified" is not said of the count, which holds credentials no run tested.
    lines.push(`  ${r.total} hygiene issue${r.total === 1 ? "" : "s"}: ${counts}`);
    lines.push(`  By category: ${r.categories.map((c) => `${c.count}× ${c.category}`).join(", ")}`);
    lines.push("");

    lines.push("  What's wrong and where:");
    for (const f of r.findings) {
      lines.push(`    [${f.severity}] ${f.title}`);
      lines.push(`      ${f.location}`);
      lines.push(hang("      Why it matters: ", f.risk));
      lines.push("");
    }
  }

  if (r.indicators.length > 0) {
    lines.push("  ── Potential issues — confirmed or cleared in the deep scan ─────────────");
    lines.push("  Spotted in your source. NOT counted in the grade: these need a live database");
    lines.push("  to confirm, and we don't guess.");
    lines.push("");
    for (const f of r.indicators) {
      lines.push(`    [${f.severity}?] ${f.title}`);
      lines.push(`      ${f.location}`);
      lines.push(hang("      Why it matters if real: ", f.risk));
      lines.push("");
    }
  }

  // #996: workflow-file findings are real and fully reported — but they grade the CI pipeline,
  // not the app, and exploitability depends on repo/trigger settings the scan can't see, so they
  // get their own clearly-labeled non-grading section (never folded into "not assessed" — these
  // files WERE assessed). Severity labels are kept: the section's framing carries the "not
  // graded", and a shell-injection finding softened to [Info] would undersell a real CI risk.
  const ciFindings = r.informational.filter((f) => f.category === CI_PIPELINE_CATEGORY);
  // GitLab #3102: Compose findings are read the same way — exact about the file, but whether the file is a production
  // deployment or a local stack is not in it — so they get the same treatment: their own section, severity kept.
  const composeFindings = r.informational.filter((f) => f.category === COMPOSE_CATEGORY);
  const informational = r.informational.filter((f) => f.category !== CI_PIPELINE_CATEGORY && f.category !== COMPOSE_CATEGORY);

  lines.push(...renderDependencyRollups(r.dependencyRollups));

  if (ciFindings.length > 0) {
    lines.push("  ── CI/CD pipeline hygiene — reported, not graded ─────────────");
    lines.push("  Findings in your GitHub Actions workflows. Real, and worth fixing — but they");
    lines.push("  grade your build pipeline, not your application code, and whether they are");
    lines.push("  exploitable depends on repository settings (who can open PRs, which events");
    lines.push("  trigger the workflow) that a source scan cannot see. Not counted in the grade.");
    lines.push("");
    for (const f of ciFindings) {
      lines.push(`    [${f.severity}] ${f.title}`);
      lines.push(`      ${f.location}`);
      lines.push(...wrap(`Why it matters: ${f.risk}`, "      "));
      lines.push("");
    }
  }

  if (composeFindings.length > 0) {
    lines.push("  ── Container orchestration (Compose) — reported, not graded ─────────────");
    lines.push("  Findings in your Docker Compose files. Real, and worth fixing — but a Compose file");
    lines.push("  does not say whether it is a production deployment or a developer's local stack,");
    lines.push("  and how much each one exposes depends on where the file runs. Not counted in the grade.");
    lines.push("");
    for (const f of composeFindings) {
      lines.push(`    [${f.severity}] ${f.title}`);
      lines.push(`      ${f.location}`);
      lines.push(...wrap(`Why it matters: ${f.risk}`, "      "));
      lines.push("");
    }
  }

  if (informational.length > 0) {
    lines.push("  ── Informational — not graded ─────────────");
    lines.push(...wrap(
      "Rows we report but won't grade you on: credential-shaped matches that were not tested and whose pattern alone does not prove a credential, dependency findings that are not a per-package advisory (a runtime version, a coverage note), " +
        "licence terms, credential-shaped strings in docs/example deployment files (near-certainly placeholders), credentials in test files, " +
        "dev or deploy tooling, seed code or on lines marked as a placeholder (confirm whether real: a key that was ever used there still needs rotating), " +
        "and confirm-intent configuration — wildcard CORS with no credentials signal (correct for public endpoints) or a wildcard postMessage (a leak only if the data is sensitive). " +
        "The reason each row is not graded is printed under it. The deep scan triages each one.",
      "  ",
    ));
    lines.push("");
    // A Dependency CVE row left here (a runtime-version CVE, a coverage disclosure) shows its own
    // severity since #1543; the other ungraded classes keep [Info] so they do not talk over this
    // section's "not graded" framing (#213).
    for (const f of informational) {
      lines.push(`    [${f.category === "Dependency CVE" ? f.severity : "Info"}] ${f.title}`);
      lines.push(`      ${f.location}`);
      if (f.reachability) lines.push(...wrap(`Reachability (${f.reachability.status}): ${f.reachability.justification}`, "      "));
      if (f.evidence) lines.push(...wrap(`Why not graded: ${f.evidence}`, "      "));
      lines.push("");
    }
  }

  if (r.handrolled.length > 0) {
    lines.push(`  ── ${HANDROLLED_SECTION_TITLE} ─────────────`);
    lines.push(...wrap(HANDROLLED_SECTION_BLURB, "  "));
    lines.push("");
    for (const c of r.handrolled) {
      const fileCount = c.files.length;
      lines.push(`    ${c.shape} — ${c.total} place${c.total === 1 ? "" : "s"} in ${fileCount} file${fileCount === 1 ? "" : "s"}`);
      for (const f of c.files.slice(0, HANDROLLED_FILES_SHOWN)) {
        lines.push(`      ${f.locations[0]}${f.locations.length > 1 ? ` (${f.locations.length} places in this file)` : ""}`);
      }
      // The volume cap never truncates silently: what isn't printed is counted out loud,
      // and every location is in the --json report.
      const hidden = c.files.slice(HANDROLLED_FILES_SHOWN);
      if (hidden.length > 0) {
        const hiddenPlaces = hidden.reduce((sum, f) => sum + f.locations.length, 0);
        lines.push(`      … and ${hidden.length} more file${hidden.length === 1 ? "" : "s"} (${hiddenPlaces} more place${hiddenPlaces === 1 ? "" : "s"}) — every location is in the --json output`);
      }
      lines.push("");
    }
  }

  if (r.total === 0 && r.indicators.length === 0 && r.informational.length === 0 && r.dependencyRollups.length === 0 && r.handrolled.length === 0) {
    lines.push("  Re-scan after your next release and we'll diff it against this run.");
    lines.push("");
  }

  if (r.sample) {
    lines.push("  ── Sample fix (one finding, fully revealed) ─────────────");
    lines.push(`  [${r.sample.severity}] ${r.sample.title}`);
    lines.push(`    ${r.sample.location}`);
    lines.push(hang("    Fix: ", r.sample.fix!));
    lines.push("  This is what the unlock delivers — for every finding above.");
    lines.push("");
  }

  lines.push("  Unlock to get:");
  for (const g of r.gated) lines.push(`    • ${g}`);
  if (r.reviewTierExcluded > 0) {
    lines.push("");
    lines.push(
      `  (${r.reviewTierExcluded} lower-confidence signal${r.reviewTierExcluded === 1 ? " was" : "s were"} found and ` +
        (m1AssessmentGap
          ? "deliberately left out of grading — triaged in the deep scan, never counted here.)"
          : "deliberately left out of your grade — triaged in the deep scan, never counted here.)"),
    );
  }
  if (r.reviewTierRepeatsOfCounted > 0) {
    lines.push("");
    lines.push(
      `  (${r.reviewTierRepeatsOfCounted} more lower-confidence row${r.reviewTierRepeatsOfCounted === 1 ? " repeats" : "s each repeat"} a credential already counted in the signals above, ` +
        `so ${r.reviewTierRepeatsOfCounted === 1 ? "it is" : "they are"} not counted again.)`,
    );
  }
  if (r.reviewTierRepeats > 0) {
    lines.push("");
    lines.push(
      `  (${r.reviewTierRepeats} more lower-confidence row${r.reviewTierRepeats === 1 ? " reports" : "s report"} a credential ` +
        `listed above, so ${r.reviewTierRepeats === 1 ? "it is" : "they are"} not counted again.)`,
    );
  }
  lines.push("");
  return lines.join("\n");
}

// GitLab#4095: the rows' sentences with the tree's recorded names masked, for the free report, which assembles no document.
// Locations stay as held: the report counts and groups by them, and prints each by its own rule.
const listedTreeNames = ({ names }: ReturnType<typeof treeSecretNames>): MaskedName[] => [...names].map(([name, shown]) => ({ name, shown }));
function withTreeNames(tree: ReturnType<typeof treeSecretNames>): (rows: readonly Finding[]) => Finding[] {
  const step = printedNames([], listedTreeNames(tree));
  return (rows) => rows.map((row) => {
    const { location, ...sentences } = row;
    const masked = step(sentences);
    return masked === sentences ? row : { ...masked, location };
  });
}

// The four output files. GitLab !481 481-R1-1: a run whose mechanical scan did not run for a directory-link loop also puts
// the M1-LOOP-00 row, which names every looping link, in the free report itself, because its reasons point the reader there.
export function writeOutputs(dir: string, rawFindings: Finding[], report: QuickScanReport, scorecard: HealthScorecard, m1SourcePopulation: MechanicalSourcePopulation, m1AssessmentGap: string | undefined, m11WorkflowPopulation?: PipelineWorkflowPopulation): void {
  // GitLab#4095: what a person reads here is printed; the findings and SARIF exports keep the rows as held.
  const shown = printedLocations(withTreeNames(treeSecretNames([resolve(dir)]))(rawFindings));
  const loopRow = shown.find((finding) => finding.id === "M1-LOOP-00");
  const namesRow = shown.find((finding) => finding.id === NAME_LISTING_ID);
  const findingsOut = arg("--findings-out");
  if (findingsOut) writeFileSync(findingsOut, `${JSON.stringify(rawFindings, null, 2)}\n`);

  const sarifOut = arg("--sarif-out");
  if (sarifOut) {
    const sarif = toSarif(rawFindings, { coverageAbsent: quickScanSarifScope(scorecard, rawFindings, m1SourcePopulation) }, { baseUri: dir });
    writeFileSync(sarifOut, `${JSON.stringify(sarif, null, 2)}\n`);
    console.error(`SARIF 2.1.0 (${rawFindings.length} result(s)) → ${sarifOut}`);
  }

  const sbomOut = arg("--sbom-out");
  if (sbomOut) {
    const { bom, warning } = buildSbom(dir, { targetName: basename(resolve(dir)) });
    writeFileSync(sbomOut, `${JSON.stringify(bom, null, 2)}\n`);
    console.error(`CycloneDX SBOM (${(bom as { components: unknown[] }).components.length} component(s)) → ${sbomOut}`);
    if (warning) console.error(`⚠ SBOM is not a complete inventory: ${warning}`);
  }

  const out = arg("--out");
  const body = process.argv.includes("--json")
    // GitLab #3499: the M11 probe reads the workflow-file count from this receipt; absent when the scan did not run.
    ? JSON.stringify({ ...report, scorecard, ...(m11WorkflowPopulation ? { m11WorkflowPopulation } : {}), ...(loopRow ? { mechanicalScanNotRun: loopRow } : {}), ...(namesRow ? { nameMaskingIncomplete: namesRow } : {}) }, null, 2)
    : render(report, scorecard, m1AssessmentGap, loopRow, shown);
  if (out) writeFileSync(out, body);
  else console.log(body);
}

async function main(): Promise<void> {
  assertKnownFlags(FLAGS);
  const registryRequested = process.argv.includes("--semgrep-registry-dir");
  const registryDir = arg("--semgrep-registry-dir");
  if (registryRequested && (!registryDir || registryDir.startsWith("--") || process.argv.filter((value) => value === "--semgrep-registry-dir").length !== 1)) {
    throw new Error("--semgrep-registry-dir requires one explicit snapshot directory");
  }
  const registryIdentityRequested = process.argv.includes("--semgrep-registry-identity");
  const registryIdentity = arg("--semgrep-registry-identity");
  if (registryIdentityRequested && (!registryRequested || !/^[a-f0-9]{64}$/.test(registryIdentity ?? "") || process.argv.filter((value) => value === "--semgrep-registry-identity").length !== 1)) {
    throw new Error("--semgrep-registry-identity requires one SHA-256 identity and --semgrep-registry-dir");
  }
  const semgrepRegistry = registryRequested ? loadValidatedSemgrepRegistryInput(registryDir!) : undefined;
  if (registryIdentityRequested && semgrepRegistry?.identity !== registryIdentity) {
    throw new Error("Semgrep registry snapshot differs from the identity admitted by the caller");
  }
  const dir = targetDir();
  const bundle = arg("--bundle");
  const tenantKey = arg("--tenant-key");
  const mode = tenantMode(arg("--tenant-mode"));
  const engagement = engagementTier(arg("--engagement-tier"));
  const credentialTestingAgreed = process.argv.includes("--verify-credentials");
  const secretVerificationTier = credentialTestingAgreed ? engagement : "none";
  const tenancyOverride = tenantKey || mode ? { tenantKey, mode } : undefined;
  // #933: runMechanicalScan walks a scratch copy of the target (src/scan/scan-scope.ts, #101),
  // so every raw location carries that run's mkdtemp `harvey-scan-scope-*` prefix. Relativized
  // HERE, before any consumer below (the free report, --findings-out, the handrolled grouping,
  // SARIF) — quick-scan is the client-facing free report; a per-run/per-machine scratch path in
  // front of every finding location is unreadable and looks like a leaked internal path.
  // GitLab #2617: a directory-link loop stops the mechanical scan before it starts; the run goes on and says so.
  resetEgress();
  const mechanical = await runMechanicalScanOrDiscloseLoop({ dir, bundleDir: bundle, tenancyOverride, handrolledIndicators: true, secretVerificationTier, markRepeatedCredentials: true, ...(semgrepRegistry ? { semgrepRegistry } : {}) });
  const unstaged = "notAssessed" in mechanical ? mechanical.notAssessed : undefined;
  // Every request this run makes is made by the mechanical scan, so the account is complete here.
  const dataSent = egressSentences(egressSnapshot(), credentialTestingAgreed);
  const absDir = resolve(dir);
  // GitLab#4095: the report and scorecard read a copy of the rows with this tree's names masked, and say when the listing of
  // those names was not complete.
  const treeNames = treeSecretNames([absDir]);
  const maskNames = withTreeNames(treeNames);
  const unlisted = nameListingDisclosure(treeNames);
  // GitLab !481 481-S1-2: past the logical-tree budget the in-place passes would read each file many times over, so none
  // runs; every row they feed says why, and the run still writes its outputs.
  if (unstaged?.inPlace) {
    const rawFindings = [...mechanical.findings, egressFinding(dataSent), ...(unlisted ? [unlisted] : [])];
    const m1SourcePopulation = mechanical.sourcePopulation;
    const m1AssessmentGap = `${unstaged.reason} ${mechanicalInputAvailability(m1SourcePopulation)}`;
    const shownRows = maskNames(rawFindings);
    const report = { ...buildQuickScanReport(shownRows, { m1SourcePopulation, m1AssessmentGap }), dataSent };
    const scorecard = buildHealthScorecard({
      m1: { grade: report.grade, score: report.score, gradedCount: report.total, indicatorCount: report.indicators.length, findings: selectGradedFindings(shownRows), coverageRows: m1CoverageRows(shownRows) },
      sources: [],
      kloc: 0,
      handrolledClasses: 0,
      handrolledTotal: 0,
      mechanicalNotRun: { m6Reason: unstaged.m6Reason, needs: unstaged.needs, inPlace: unstaged.inPlace },
      m1SourcePopulation,
      m1AssessmentGap,
      maskedNames: listedTreeNames(treeNames),
    });
    writeOutputs(dir, rawFindings, report, scorecard, m1SourcePopulation, m1AssessmentGap);
    return;
  }
  // A Git target's scope copy names each tracked file it could not reach (`locked/a.ts`), not the directory it may not
  // search (`locked/`), so each named path's directories count as disclosed too. One is consulted only when listing
  // it is refused, which for a directory holding a named file is the same refusal.
  const withDirectories = (paths: readonly string[]): string[] => paths.flatMap((path) => {
    const parts = path.replace(/\/$/, "").split("/");
    return [path, ...parts.slice(0, -1).map((_, index) => `${parts.slice(0, index + 1).join("/")}/`)];
  });
  const sourceInventory = productSourceInventoryForTarget(absDir);
  const scopeDisclosed = new Set(withDirectories(mechanical.unreadablePaths));
  // GitLab !348 348-R1-2: a directory the audit may not list, reached through an in-target directory link
  // (`src/lib -> ../locked`), is a spelling the scope copy never used, and the passes below follow the link. The
  // inventory's walk follows it too and records it as an unreadable gap, so that spelling is disclosed as well.
  const linkedUnreadable = sourceInventory.unresolvedConfigurations
    .filter((gap) => gap.kind === "unreadable" && !gap.path.startsWith("../") && !scopeDisclosed.has(gap.path))
    .map((gap) => gap.path);
  const outsideScope = [...new Set([...unreadableOutsideScanScope(absDir, scopeDisclosed), ...linkedUnreadable])];
  const named = [...mechanical.unreadablePaths, ...outsideScope];
  const disclosedUnreadable: Disclosed = withUnlistedNames(sourceInventory, absDir, new Set([...withDirectories(named), ...entriesOfTooLongFolders(absDir, named)]));
  // The report passes' extra paths join the mechanical scan's in its one M1-UNREAD-00 row.
  const unreadablePaths = [...new Set([...mechanical.unreadablePaths, ...outsideScope])].sort();
  // GitLab #4165: where too many names were too long to list, one entry is words that count them, not a path.
  const countedNames = sourceInventory.unresolvedConfigurations.filter((gap) => gap.unlisted && unreadablePaths.includes(gap.path));
  const namedUnreadable = unreadablePaths.filter((path) => !countedNames.some((gap) => gap.path === path));
  const unreadableRow = outsideScope.length > 0 ? checkUnreadablePaths(unreadablePaths, undefined, undefined, countedNames) : [];
  // GitLab #2254: the inventory also finds a link out of the target the scope copy never held (an untracked one in a Git
  // checkout), so M1-ALIAS-00 names those as well, in the one row, and the scorecard's rows say they were not read.
  const inventoryAliases = sourceInventory.unresolvedConfigurations
    .filter((gap) => gap.kind === "source-alias" && !gap.path.startsWith("../") && !mechanical.unassessedAliases.some((alias) => alias.path === gap.path))
    .map((gap) => ({ path: gap.path, reason: gap.reason }));
  const unfollowed = [...mechanical.unassessedAliases, ...inventoryAliases];
  const aliasRow = inventoryAliases.length > 0 ? checkUnassessedAliases(unfollowed) : [];
  // GitLab #4142: read in place, so an entry the scope copy never held (untracked, a socket, an empty folder) is named too.
  const wrongKind = wrongKindOnDisk(absDir);
  const wrongKindRow = checkWrongKindEntries(wrongKind);
  const rawFindings = [
    ...mechanical.findings.filter((f) => (unreadableRow.length === 0 || f.id !== "M1-UNREAD-00") && (aliasRow.length === 0 || f.id !== "M1-ALIAS-00") && (wrongKindRow.length === 0 || f.id !== "M1-KIND-00")).map((f) => ({
      ...f,
      location: relativizeScanScope(f.location),
    })),
    ...unreadableRow,
    ...aliasRow,
    ...wrongKindRow,
    egressFinding(dataSent),
    ...(unlisted ? [unlisted] : []),
  ];
  const sourceScope = { root: absDir, inventory: sourceInventory, disclosedUnreadable };
  const size = measureCodebaseSize(absDir, sourceInventory, disclosedUnreadable);
  const configuredExclusions = sourceInventory.excludedDirectories.filter((entry) => ![".git", "node_modules"].includes(entry.path));
  const read = readPopulation(size);
  const sourcePopulationGap = read.files === 0
    ? size.excludedFiles > 0
      ? `All ${size.excludedFiles} discovered JS/TS source file(s) were excluded from product input by configuration-derived boundaries: ${
        (configuredExclusions.length ? configuredExclusions : sourceInventory.excludedDirectories)
          .map((entry) => `${redactedPath(entry.path)} (${redactedPath(entry.reason)})`)
          .join("; ")
      }. No JS/TS product source was inspected.`
      : "No JS/TS product source was available for this scan. The product-source inventory admitted zero application files in the selected target. Supply authored JS/TS source, or correct the target and configured source boundaries, then rerun."
    : undefined;
  const m1SourcePopulation = mechanical.sourcePopulation;
  // GitLab #3499: the workflow files this scan read, from the workflow producer's own receipt; no receipt when it did not run.
  const m11WorkflowPopulation = "phases" in mechanical ? pipelineWorkflowPopulation(mechanical) : undefined;
  const m1AssessmentGap = m1SourcePopulation.productJsTs.files === 0
    ? [
        unstaged?.reason ?? sourcePopulationGap ?? `No JS/TS product source was inspected by the mechanical scan. Discovery measured ${read.files} JS/TS file(s) for pricing, but none qualified as mechanically admitted product source.`,
        mechanicalInputAvailability(m1SourcePopulation),
      ].join(" ")
    : undefined;
  const shownRows = maskNames(rawFindings);
  const report = { ...buildQuickScanReport(shownRows, { size, m1SourcePopulation, m1AssessmentGap }), dataSent };
  // GitLab #2254: a link out of the target puts nothing in the scanned tree, and the inventory already keeps it out of
  // jscpd's input, so it does not stop M4 from grading the rest; the scorecard's rows name it instead. A link that is
  // itself a configuration file, or a rule file jscpd reads (.gitignore, .jscpdignore, .jscpd.json), does stop it: what that
  // file declares is outside what the audit can see, and jscpd would apply it through the link.
  const stopsDuplication = (gap: { kind?: string; path: string }): boolean =>
    gap.kind !== "source-alias" || isConfigurationInput(gap.path) || isJscpdRuleFile(gap.path);
  const duplicationGaps = sourceInventory.unresolvedConfigurations.filter(stopsDuplication);
  const inventoryGap = duplicationGaps.length > 0
    ? duplicationGaps
      .map((gap) => `${redactedPath(gap.path)}: ${redactedPath(gap.reason)}`)
      .join("; ")
    : undefined;

  // #1305 — the per-dimension health scorecard. Deliberately built from its OWN detector runs rather
  // than from `rawFindings`: that array is the M1 mechanical feed the orchestrator's probe reads
  // (--findings-out), and widening it here would change what M1 reports it examined. The scorecard
  // reads the same tree, separately, and composes a health grade across every dimension.
  // The FULL set, tests included: buildHealthScorecard splits it (product code for M5/M7/M9, test
  // files for M8's census), so the split lives in one place rather than at each call site.
  const { sources, unwalkable } = loadSourcesScreened(absDir, sourceScope);
  // Match the mechanical M5 producer's product population; test files are assessed by M8.
  const identifiedInventory = loadSourceInventory(absDir, sourceScope);
  const identifiedSources = identifiedInventory.sources.filter((source) => !isTestSourcePath(source.path));
  const unwalkableAll = unwalkableUnion(unwalkable, identifiedInventory.unwalkable);
  const m5Receipt = sourcePopulationReceipt("M5", identifiedSources);
  const m5ExaminedLanguages = new Set(
    m5Receipt.populations.filter((population) => population.examined.count > 0).map((population) => population.language),
  );
  const m5ExaminedSources = identifiedSources.filter((source) => {
    const language = sourceLanguage(source.path);
    return language !== undefined && m5ExaminedLanguages.has(language);
  });
  const m5JsFiles = m5Receipt.populations.find((population) => population.language === "javascript/typescript")?.examined.count ?? 0;
  const m5SourceAssessment = {
    reviewFindings: selectScorecardM5Rows(rawFindings),
    kloc: m5ExaminedSources.filter((source) => sourceLanguage(source.path) === "javascript/typescript")
      .reduce((lines, source) => lines + source.text.split("\n").filter((line) => line.trim() !== "").length, 0) / 1000,
    examinedFiles: m5ExaminedSources.length,
    gradedFiles: m5JsFiles,
    scope: [
      identifiedSources.length === 0 ? "No source files were found for the dead-code checks to read."
        : `The dead-code checks read ${m5ExaminedSources.length} source file(s).`,
      // Each part ends its own sentence, so a tree with no population line prints no ". .".
      m5Receipt.populations.filter((population) => population.identified.count > 0)
        .map((population) => `${population.language}: ${population.examined.count}/${population.identified.count} examined (${population.status}${population.reason ? `; ${population.reason}` : ""})`)
        .join("; ").replace(/.$/, "$&."),
      sourcePopulationGap,
      unstaged?.m5Note,
    ].filter(Boolean).join(" "),
  };
  const pii = classifySchema(absDir, disclosedUnreadable);
  const scorecard = buildHealthScorecard({
    m1: { grade: report.grade, score: report.score, gradedCount: report.total, indicatorCount: report.indicators.length, findings: selectGradedFindings(shownRows), coverageRows: m1CoverageRows(shownRows) },
    sources,
    kloc: read.loc / 1000,
    framework: detectTargetFramework(absDir, sourceScope),
    nonNextWorkspaces: nonNextWorkspaces(absDir, sourceScope),
    orm: detectOrm(absDir, sourceScope),
    ...(inventoryGap
      ? { duplicationGap: `Product-source configuration is unresolved: ${inventoryGap}. M4 was not graded because configured output cannot be separated from authored source without guessing.` }
      // The named paths only: `disclosedUnreadable` also holds each one's parent directories, which are readable.
      : measureDuplication(absDir, read.files, [...sourceInventory.jscpdIgnoreGlobs, ...literalIgnoreGlobs(namedUnreadable)])),
    handrolledClasses: report.handrolled.length,
    handrolledTotal: report.handrolled.reduce((sum, c) => sum + c.total, 0),
    ...(unstaged ? { mechanicalNotRun: { m6Reason: unstaged.m6Reason, needs: unstaged.needs } } : {}),
    testRunnerDeclared: declaresTestScript(absDir),
    ...(sourcePopulationGap ? { sourcePopulationGap } : {}),
    ...(m11WorkflowPopulation ? { pipeline: { workflowFiles: m11WorkflowPopulation.workflowFiles.files, semgrepGap: m11WorkflowPopulation.semgrepGap, findings: shownRows.filter(isPipelineFinding) } } : {}),
    m1SourcePopulation,
    ...(m1AssessmentGap ? { m1AssessmentGap } : {}),
    ...(m5SourceAssessment ? { m5SourceAssessment } : {}),
    ...("gap" in pii ? { piiGap: pii.gap } : { pii }),
    ...(unwalkableAll.length > 0 ? { unwalkableSources: unwalkableAll.map(({ path, reason }) => ({ path, reason })) } : {}),
    ...(unreadablePaths.length > 0 ? { unreadablePaths: namedUnreadable } : {}),
    ...(countedNames.length > 0 ? { countedUnreadable: countedNames.map((gap) => gap.path) } : {}),
    ...(unfollowed.length > 0 ? { unfollowedPaths: unfollowed.map((alias) => alias.path).sort() } : {}),
    ...(wrongKind.length > 0 ? { wrongKindPaths: wrongKind } : {}),
    ...(mechanical.unadmittedPaths.length > 0 ? { unadmittedPaths: [...mechanical.unadmittedPaths].sort() } : {}),
    maskedNames: listedTreeNames(treeNames),
  });

  writeOutputs(dir, rawFindings, report, scorecard, m1SourcePopulation, m1AssessmentGap, m11WorkflowPopulation);
}

if (isCliEntryPoint(import.meta.url)) {
  main().catch((err: unknown) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
