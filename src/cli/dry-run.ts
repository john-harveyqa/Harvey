// Dry-run harness for the calibration target (issue #34). Runs every scan module that is
// genuinely executable in a sandbox with no Docker/live DB against a target directory, timing
// each phase and publishing raw findings, PII data, scorecard, report, and linkage receipt together.
//
//   tools/harvey-tsx src/cli/dry-run.ts --target targets/calibration --out dry-run
//
// Wires: the mechanical scan (M1 secrets/deps/semgrep/supply-chain/leftover-auth,
// src/scan/mechanical.ts), the M1 detect-deeper grant/definer classifiers fed from parsed
// migration SQL instead of a live DB (src/migration-sql-parse.ts + src/*-classifier.ts), and
// the M10 PII data map (tools/pii-classify.mjs) over the same parsed migration columns.
//
// Explicitly NOT run here — see docs/runbooks/dry-run-calibration.md "requires live environment":
// Supabase Advisor lints (needs `supabase start`/Docker), the LLM-driven /threat-model,
// /vuln-scan, /triage pass (needs the anthropics/defending-code-reference-harness skills),
// and M2/M7/M8 (quality-scan, perf-scan, mutation-scan — need a live DB and/or a running app).

import "./sync-stdio.js";
import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, relative, resolve } from "node:path";
import { recordMeasured } from "../ci-liveness.js";
import { committedDryRunAdvisorySnapshotPath, describeDryRunAdvisoryDrift, loadDryRunAdvisorySnapshot, type DryRunAdvisoryObservation, type LoadedDryRunAdvisorySnapshot } from "../dry-run-advisory-snapshot.js";
import type { CorpusAdvisoryComparisonReceipt } from "../corpus-advisory-snapshot.js";
import { binaryVersion } from "../scan/mechanical-phase-cache.js";
import { readEntriesSafe, readRecursiveSafe } from "../fs-walk.js";
import { classifyMigrationSql } from "../../tools/pii-classify.mjs";
import { classifyDefinerFunctions, definerFindings, type DefinerFunction } from "../definer-classifier.js";
import { enrichFindingsCwe } from "../cwe-map.js";
import type { Finding } from "../findings.js";
import { classifyNoPolicyTables, grantFindings, type NoPolicyTable } from "../grant-classifier.js";
import { parseDefinerFunctions, parseRlsState } from "../migration-sql-parse.js";
import { runMechanicalScan } from "../scan/mechanical.js";
import { scannerNotRunRows } from "../scan/scanner-not-run.js";
import { CALIBRATION_MANIFEST_OSV_SNAPSHOT, committedManifestAdvisorySource, type ManifestAdvisorySource } from "../scan/manifest-osv.js";
import { CALIBRATION_REGISTRY_INTEGRITY_SNAPSHOT, committedRegistryIntegritySource, type RegistryIntegritySource } from "../scan/registry-integrity.js";
import { relativizeScanScope } from "../scan/scan-scope.js";
import { buildDryRunFamily, publishDryRunFamily } from "../dry-run-artifacts.js";
import { loadValidatedSemgrepRegistryInput, loadValidatedSemgrepRegistryReceipt, semgrepRegistryProvenance } from "../semgrep-registry-input.js";
import type { DynamicScorecard } from "../pentest/scorecard.js";
import { isCliEntryPoint } from "../cli-entry-point.js";

interface PhaseResult {
  phase: string;
  module: string;
  ms: number;
  findingCount: number;
  notes: string;
}

async function timePhase<T>(phase: string, module: string, fn: () => T | Promise<T>): Promise<{ result: T; report: PhaseResult; findings: Finding[] }> {
  const start = performance.now();
  const result = await fn();
  const ms = Math.round((performance.now() - start) * 10) / 10;
  const findings = Array.isArray(result) ? (result as unknown as Finding[]) : [];
  return { result, findings, report: { phase, module, ms, findingCount: findings.length, notes: "" } };
}

// Recursive (#355, matching the #299 fix already applied to corpus-drift.ts's readMigrationSql
// and pii-classify.mjs's readSchemaSql): a Prisma schemaPath (prisma/migrations/<name>/migration.sql)
// is one directory deeper than Supabase's flat supabase/migrations/<timestamp>.sql — a
// non-recursive readdir silently finds nothing there, reading as "no schema input".
function readMigrations(targetDir: string): string {
  const dir = join(targetDir, "supabase", "migrations");
  if (!existsSync(dir)) return "";
  return readRecursiveSafe(dir)
    .filter((f) => f.endsWith(".sql"))
    .sort()
    .map((f) => readFileSync(join(dir, f), "utf8"))
    .join("\n\n");
}

// #343 — targets/calibration/.gitignore excludes .env/.env.local so a stray `npm install` or
// `next build` run inside the target never lands real-looking artifacts in THIS repo's own
// index, but those two files also hold the planted secret fixtures gitleaks/trufflehog must see.
// runMechanicalScan's scope guard (src/scan/scan-scope.ts, #101) walks git-TRACKED files only —
// correct for a real client repo, but here it silently drops any fixture a contributor forgot to
// `git add -f` into this repo's own index; a plain `git add -A` never stages them and the dry run
// exits clean with the findings simply missing. Build a disposable git repo around a COPY of the
// target and force-add everything its .gitignore would otherwise skip except genuine build
// output (node_modules/.next/*.log), so the scope guard always sees the fixtures regardless of
// what got committed upstream — there is nothing left to forget.
//
// Nested one level inside its own repo root (targetDir's real relationship to the Harvey repo is
// mirrored: a subdirectory, not the root) so secrets.ts's isGitRepoRoot still sees a
// SUBDIRECTORY and the git-history trufflehog pass stays skipped, exactly as it is today for the
// real targets/calibration path — this only changes which files the TRACKED-file walk finds.
// Since #528, "skipped" means the SEC-TH-GH-00 disclosure finding fires instead of a silent []
// — that finding is expected to appear in this harness's committed findings.json.
const BUILD_ARTIFACT_IGNORE = /(^|\/)(node_modules|\.next)\/|\.log$/;

function findEnvFixtures(dir: string, base = dir): string[] {
  const found: string[] = [];
  for (const entry of readEntriesSafe(dir).entries) {
    if (entry.name === "node_modules" || entry.name === ".next" || entry.name === ".git") continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory) found.push(...findEnvFixtures(full, base));
    else if (entry.name === ".env" || entry.name === ".env.local") found.push(relative(base, full));
  }
  return found;
}

function buildScratchTarget(targetDir: string): { scanDir: string; cleanup: () => void } {
  const scratchRoot = mkdtempSync(join(tmpdir(), "harvey-dry-run-scratch-"));
  const repoRoot = join(scratchRoot, "repo");
  const scanDir = join(repoRoot, "target");
  // GitLab #2348 (398-S1-5): no `.git` entry is copied, at any depth, so the git commands below run only in the
  // repository Harvey initialises here, whatever directory --target names; a client's .git would bring its own
  // configuration, hooks and filters into them. In any case: a case-insensitive filesystem (macOS) takes `.GIT` for the
  // repository (398-S1-5). The HFS+ and NTFS spellings git also guards (`.g<U+200C>it`, `git~1`) resolve to nothing on APFS.
  cpSync(targetDir, scanDir, { recursive: true, filter: (source) => basename(source).toLowerCase() !== ".git" });
  execFileSync("git", ["init", "-q"], { cwd: repoRoot });
  execFileSync("git", ["-C", repoRoot, "add", "-A"]);

  const ignored = execFileSync("git", ["-C", repoRoot, "status", "--porcelain", "--ignored=matching"], { encoding: "utf8" })
    .split("\n")
    .filter((l) => l.startsWith("!! "))
    .map((l) => l.slice(3));
  const fixtures = ignored.filter((p) => !BUILD_ARTIFACT_IGNORE.test(p));
  if (fixtures.length > 0) execFileSync("git", ["-C", repoRoot, "add", "-f", "--", ...fixtures]);

  // Fail loud (#343's minimum bar, kept as a safety net alongside the force-add above): if the
  // source tree has planted .env fixtures but the scratch repo's index doesn't have every one of
  // them, the force-add pass above regressed — a quietly-wrong dry run is worse than a crash that
  // names exactly which fixture went missing.
  const expected = findEnvFixtures(scanDir);
  if (expected.length > 0) {
    const tracked = new Set(execFileSync("git", ["-C", scanDir, "ls-files", "-z"], { encoding: "utf8" }).split("\0").filter(Boolean));
    const missing = expected.filter((rel) => !tracked.has(rel));
    if (missing.length > 0) {
      throw new Error(`dry-run scratch repo dropped planted secret fixture(s): ${missing.join(", ")} — buildScratchTarget's force-add did not include them.`);
    }
  }

  return { scanDir, cleanup: () => rmSync(scratchRoot, { recursive: true, force: true }) };
}

// Postgres grants EXECUTE on a function to PUBLIC by default unless explicitly REVOKEd — every
// role (including Supabase's anon/authenticated) is implicitly a PUBLIC member for privilege
// purposes. None of the calibration migrations contain a REVOKE, so this is the correct default
// per Postgres's own privilege model — but it is an INFERRED assumption, not a live grant read.
// The live path (src/cli/detect-deeper.ts) queries pg_proc.proacl via aclexplode() for the real
// answer; a migration-SQL-only feed cannot distinguish "default, never touched" from "explicitly
// re-granted after a revoke elsewhere" (e.g. a Supabase platform system migration this repo
// doesn't have access to).
const ASSUMED_DEFAULT_FUNCTION_EXPOSURE = ["anon", "authenticated"];

function calibrationManifestAdvisories(targetDir: string): ManifestAdvisorySource | undefined {
  return resolve(targetDir) === resolve(import.meta.dirname, "../../targets/calibration") ? committedManifestAdvisorySource(CALIBRATION_MANIFEST_OSV_SNAPSHOT) : undefined;
}

function calibrationRegistryIntegrity(targetDir: string): RegistryIntegritySource | undefined {
  return resolve(targetDir) === resolve(import.meta.dirname, "../../targets/calibration") ? committedRegistryIntegritySource(CALIBRATION_REGISTRY_INTEGRITY_SNAPSHOT) : undefined;
}

function arg(flag: string, fallback: string): string {
  const i = process.argv.indexOf(flag);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1]! : fallback;
}

/** GitLab #1036: where the lockfile OSV rows come from, and whether this run measures the live database against it. */
export interface DryRunAdvisoryOptions {
  /** Manifest path of the pinned osv-scanner capture to replay. Default: the committed calibration
   *  snapshot for the calibration target, none (live osv-scanner) for any other target. `null` forces live. */
  snapshot?: string | null;
  /** Run osv-scanner LIVE, compare it with the snapshot through the shipping parser, and write the
   *  observation receipt here. The published family is then built from the live rows, so its diff
   *  against the committed family is the drift the receipt names. */
  observeLive?: string;
}

function selectAdvisorySnapshot(targetDir: string, options: DryRunAdvisoryOptions): LoadedDryRunAdvisorySnapshot | undefined {
  const isCalibration = resolve(targetDir) === resolve(import.meta.dirname, "../../targets/calibration");
  const manifestPath = options.snapshot === undefined ? (isCalibration ? committedDryRunAdvisorySnapshotPath() : undefined) : options.snapshot ?? undefined;
  if (manifestPath === undefined) {
    if (options.observeLive !== undefined) throw new Error("--observe-live-osv needs a snapshot to compare against; pass --osv-snapshot or run against targets/calibration");
    return undefined;
  }
  return loadDryRunAdvisorySnapshot(manifestPath);
}

export async function generateDryRun(targetDir: string, outDir: string, dynamic?: DynamicScorecard, semgrepRegistryDir?: string, advisory: DryRunAdvisoryOptions = {}): Promise<{ advisoryObservation?: DryRunAdvisoryObservation }> {
  // Resolve these before making a scratch target or starting any producer. A bad deterministic
  // input must leave a previous complete output untouched and must never refresh from the public
  // registry (Semgrep) or report an expired advisory capture as current (OSV, GitLab #1036).
  const semgrepRegistry = semgrepRegistryDir === undefined
    ? loadValidatedSemgrepRegistryReceipt(resolve(import.meta.dirname, "../scan/__fixtures__/dry-run-semgrep-registry-receipt.json"))
    : loadValidatedSemgrepRegistryInput(semgrepRegistryDir);
  const advisorySnapshot = selectAdvisorySnapshot(targetDir, advisory);
  let advisoryComparison: CorpusAdvisoryComparisonReceipt | undefined;
  const phases: PhaseResult[] = [];
  const allFindings: Finding[] = [];

  // --- M1 (+ dependency CVE / supply-chain / leftover-auth): mechanical scan ---
  // Scan a scratch copy (#343) rather than targetDir directly, so the scope guard's
  // git-tracked-only walk can't silently drop a planted .env fixture nobody force-added upstream.
  const scratch = buildScratchTarget(targetDir);
  try {
    const source = {
      target: relative(resolve(import.meta.dirname, "../.."), resolve(targetDir)).replaceAll("\\", "/"),
      targetTree: execFileSync("git", ["write-tree"], { cwd: join(scratch.scanDir, ".."), encoding: "utf8" }).trim(),
      semgrepRegistry: semgrepRegistryProvenance(semgrepRegistry),
      // Recorded only when the rows were replayed; an observation run builds its family from live OSV.
      ...(advisorySnapshot && advisory.observeLive === undefined
        ? { advisorySnapshot: { digest: advisorySnapshot.digest, capturedAt: advisorySnapshot.capturedAt, expiresAt: advisorySnapshot.expiresAt, osvScannerVersion: advisorySnapshot.osvScannerVersion } }
        : {}),
    };
    // Retain the same snapshot until all producers and derived artifacts finish. Previously the
    // mechanical scratch was removed here and M1/M10 reread a potentially changed original target.
    const migrationSql = readMigrations(scratch.scanDir);
    const mech = await timePhase("M1 + supply chain", "mechanical scan (secrets, deps, semgrep, supply-chain, leftover-auth)", () =>
      // skipNetworkChecks: findings.json is committed and contractually deterministic across
      // machines (#285) — a live npm-registry call would let it drift on registry reachability,
      // not just the target/scanner. It pins off checkSlopsquat entirely and, since #1213,
      // checkLicenseCompliance's registry FALLBACK only: that check classifies from the committed
      // lockfile, which is deterministic, so the copyleft detection stays exercised here instead of
      // going silent. Real engagement scans are unaffected: this flag is opt-in and only the
      // dry-run harness sets it.
      // GitLab #1503: the declared-range OSV check on lockfile-less manifests replays the committed
      // snapshot for the calibration target (#1141 is the drift a live read would add); any other
      // target gets no source under skipNetworkChecks and discloses that in DEP-OSVQ-00.
      // GitLab #1544: the registry integrity a lockfile entry's must equal is replayed the same way;
      // another target gets none, and its lockfile OSV rows stay review, each saying why.
      // GitLab #1036: the lockfile osv-scanner pass itself was the last live input. The same pinned
      // binary returns different rows on different days because the OSV database moves (measured:
      // one feed-caused change of this artifact per ~10 days over 93 days, see
      // src/dry-run-advisory-snapshot.ts). The calibration target replays a committed, sha256-pinned
      // capture whose expiry enforces the 30-day staleness bound; --observe-live-osv is the daily
      // scheduled measurement that runs osv-scanner live and names any delivered row the database
      // would change. Real engagement scans never receive this snapshot.
      runMechanicalScan({
        // GitLab #2898: the calibration fixtures, not a client's repository; verified as before, so the committed artifacts stand.
        secretVerificationTier: "free",
        dir: scratch.scanDir, requireOsvExecution: true, skipNetworkChecks: true, skipBundleScan: true, semgrepRegistry,
        manifestAdvisories: calibrationManifestAdvisories(targetDir), registryIntegrity: calibrationRegistryIntegrity(targetDir),
        ...(advisorySnapshot && advisory.observeLive === undefined ? { advisorySnapshot } : {}),
        ...(advisorySnapshot && advisory.observeLive !== undefined ? {
          advisoryParitySnapshot: advisorySnapshot,
          advisoryFindingChangeDisposition: "record" as const,
          onAdvisoryObservation: (receipt: CorpusAdvisoryComparisonReceipt) => { advisoryComparison = receipt; },
        } : {}),
      }),
    );
    mech.report.notes = `secrets (trufflehog+gitleaks), dependency CVEs (${advisorySnapshot && advisory.observeLive === undefined ? `osv-scanner replayed from the committed snapshot ${advisorySnapshot.digest} captured ${advisorySnapshot.capturedAt} with ${advisorySnapshot.osvScannerVersion}, expiring ${advisorySnapshot.expiresAt}` : "osv-scanner live over every lockfile"}, the Next EOL check and the curated table for advisories OSV lacks or Harvey re-rates, and lockfile-less manifests' declared ranges against a committed OSV snapshot), semgrep, supply-chain, leftover-auth grep — all ran against the target, except the live npm-registry lookups (slopsquat entirely, and license compliance's registry fallback — its lockfile classification still ran), the declared-range OSV queries, the npm registry integrity lookups that decide a lockfile OSV row's tier${advisorySnapshot && advisory.observeLive === undefined ? ", and the lockfile osv-scanner pass" : ""}, which are skipped or replayed from committed snapshots so this artifact depends on no network state at generation time.`;
    phases.push(mech.report);
    allFindings.push(...mech.findings);

    // --- M1 detect-deeper: grant/definer classifiers fed from parsed migration SQL ---
    const m1Deeper = await timePhase("M1 detect-deeper", "grant/definer classifiers (static migration-SQL feed, no live DB)", () => {
      const definerFns: DefinerFunction[] = parseDefinerFunctions(migrationSql).map((fn) => ({
        ...fn,
        exposedTo: ASSUMED_DEFAULT_FUNCTION_EXPOSURE,
      }));
      const definerVerdicts = classifyDefinerFunctions(definerFns);

      const rlsState = parseRlsState(migrationSql, migrationSql);
      const noPolicyCandidates: NoPolicyTable[] = rlsState
        .filter((t) => t.rlsEnabled && !t.hasPolicy)
        .map((t) => ({ schema: t.schema, table: t.table, grants: [], queriedByClientCode: false }));
      const grantVerdicts = classifyNoPolicyTables(noPolicyCandidates);

      return [...definerFindings(definerVerdicts), ...grantFindings(grantVerdicts)];
    });
    m1Deeper.report.notes = "exposedTo for SECURITY DEFINER functions is an assumed default (Postgres grants EXECUTE to PUBLIC unless revoked; no REVOKE found) — see ASSUMED_DEFAULT_FUNCTION_EXPOSURE. No-policy-table candidates require only structural RLS/policy presence, no live grants.";
    phases.push(m1Deeper.report);
    allFindings.push(...m1Deeper.findings);

    // --- M10: PII data map over parsed migration columns ---
    const piiPhase = await timePhase("M10", "PII/PHI/PCI data map (tools/pii-classify.mjs, static migration-SQL feed)", () => {
      const { columns, dataMap, unknownType } = classifyMigrationSql(migrationSql);
      return { columns, dataMap, unknownType };
    });
    const dataMap = piiPhase.result.dataMap;
    const unknownTypeNote = piiPhase.result.unknownType.length
      ? ` ${piiPhase.result.unknownType.length} column(s) had an unrecognized SQL type, classified by name only (#851).`
      : "";
    phases.push({
      phase: "M10",
      module: piiPhase.report.module,
      ms: piiPhase.report.ms,
      findingCount: Object.keys(dataMap).length,
      notes: `${piiPhase.result.columns.length} columns classified across ${Object.keys(dataMap).length} tables with PII/PHI/PCI hits.${unknownTypeNote}`,
    });

    // #975 — declare CWEs for the out-of-mechanical-scan classifier findings too (definer/grant);
    // mech.findings are already enriched, and the pass is idempotent.
    enrichFindingsCwe(allFindings);
    // findings.json is committed, so it must be diffable across runs and machines (issue #285).
    const portableFindings = allFindings.map((f) => ({ ...f, location: relativizeScanScope(f.location) }));
    const unavailable = scannerNotRunRows(portableFindings);
    if (unavailable.length > 0) throw new Error(`Dry-run generation refused an incomplete mechanical run: ${unavailable.map((f) => `${f.id}: ${f.evidence}`).join("; ")}. Previous artifacts were not updated.`);
    publishDryRunFamily(outDir, buildDryRunFamily(portableFindings, dataMap, source, dynamic), phases);

    // #1509's second-order defect: the dry-run-drift job's own value is the DIFF, and a job that dies
    // before regenerating anything diffs nothing and reports the same green as a job whose artifact was
    // already correct. The receipt makes the regeneration phase assertable; the workflow records the
    // diff phase separately.
    recordMeasured("dry-run-regen", allFindings.length, `findings regenerated from ${targetDir}`);

    console.log(`dry-run complete: ${allFindings.length} findings, ${Object.keys(dataMap).length} PII-bearing tables`);
    for (const p of phases) console.log(`  ${p.phase.padEnd(20)} ${String(p.ms).padStart(8)}ms  ${p.module}`);
    console.log(`\nPublished ${outDir}/{findings.json,pii-data-map.json,scorecard.json,findings-report.json,artifact-family.json,timing.json} as one validated family`);

    if (advisory.observeLive === undefined) return {};
    // The receipt is the measurement: a run that compared nothing (the producer never reached the
    // comparison) must not be read as "no change".
    if (!advisorySnapshot || !advisoryComparison) throw new Error("live OSV observation was requested but the mechanical producer recorded no comparison; the receipt was not written");
    const advisoryObservation: DryRunAdvisoryObservation = {
      schema: "dry-run-advisory-observation/v1",
      capturedAt: new Date().toISOString(),
      target: source.target,
      inventorySha256: advisorySnapshot.subject.inventorySha256,
      liveOsvScannerVersion: binaryVersion("osv-scanner"),
      provenance: { headSha: process.env.CI_COMMIT_SHA ?? "local", pipelineId: process.env.CI_PIPELINE_ID ?? "local", jobId: process.env.CI_JOB_ID ?? "local" },
      snapshot: { digest: advisorySnapshot.digest, capturedAt: advisorySnapshot.capturedAt, expiresAt: advisorySnapshot.expiresAt, osvScannerVersion: advisorySnapshot.osvScannerVersion },
      comparison: advisoryComparison,
    };
    mkdirSync(dirname(advisory.observeLive), { recursive: true });
    writeFileSync(advisory.observeLive, `${JSON.stringify(advisoryObservation, null, 2)}\n`);
    console.log(`Live OSV observation (${advisoryComparison.status}) written to ${advisory.observeLive}: ${describeDryRunAdvisoryDrift(advisoryComparison)}`);
    return { advisoryObservation };
  } finally {
    scratch.cleanup();
  }
}

async function main(): Promise<void> {
  const calibration = resolve(import.meta.dirname, "../../targets/calibration");
  const targetDir = arg("--target", calibration);
  const outDir = arg("--out", resolve(import.meta.dirname, "../../dry-run"));
  const semgrepRegistryDir = process.argv.includes("--semgrep-registry-dir") ? arg("--semgrep-registry-dir", "") : undefined;
  if (semgrepRegistryDir === "") throw new Error("--semgrep-registry-dir requires an explicit snapshot directory");
  // Historical M2 evidence belongs only to calibration. Capture it once before any phase runs;
  // the receipt retains its original target/date and digest, rather than claiming a new live run.
  const explicit = process.argv.includes("--dynamic-scorecard");
  const dynamicPath = arg("--dynamic-scorecard", resolve(import.meta.dirname, "../../dry-run/dynamic-scorecard.json"));
  if (explicit && !existsSync(dynamicPath)) throw new Error(`--dynamic-scorecard ${dynamicPath} does not exist`);
  const dynamic = (explicit || resolve(targetDir) === calibration) && existsSync(dynamicPath)
    ? JSON.parse(readFileSync(dynamicPath, "utf8")) as DynamicScorecard : undefined;
  // GitLab #1036: --osv-snapshot <manifest.json> replays a pinned capture for any target (the
  // calibration target replays the committed one by default; --osv-snapshot live forces osv-scanner);
  // --observe-live-osv <receipt.json> runs osv-scanner live, compares it with the snapshot and exits
  // 1 when the database would change a delivered row, so the scheduled job turns red.
  const snapshotFlag = process.argv.includes("--osv-snapshot") ? arg("--osv-snapshot", "") : undefined;
  if (snapshotFlag === "") throw new Error("--osv-snapshot requires a manifest path, or `live`");
  const observeLive = process.argv.includes("--observe-live-osv") ? arg("--observe-live-osv", "") : undefined;
  if (observeLive === "") throw new Error("--observe-live-osv requires an output path for the observation receipt");
  const advisory: DryRunAdvisoryOptions = { ...(snapshotFlag === undefined ? {} : { snapshot: snapshotFlag === "live" ? null : resolve(snapshotFlag) }), ...(observeLive === undefined ? {} : { observeLive: resolve(observeLive) }) };
  const replaysOsv = observeLive === undefined && snapshotFlag !== "live" && (snapshotFlag !== undefined || resolve(targetDir) === calibration);
  for (const binary of ["semgrep", "trufflehog", "gitleaks", ...(replaysOsv ? [] : ["osv-scanner"])]) {
    try { execFileSync(binary, ["--version"], { stdio: "pipe" }); }
    catch { throw new Error(`Dry-run generation requires a working ${binary} binary on PATH; previous artifacts were not updated.`); }
  }
  const { advisoryObservation } = await generateDryRun(targetDir, outDir, dynamic, semgrepRegistryDir, advisory);
  if (advisoryObservation?.comparison.status === "finding-change") {
    throw new Error(`Live OSV advisories moved against the committed snapshot captured ${advisoryObservation.snapshot.capturedAt}: ${describeDryRunAdvisoryDrift(advisoryObservation.comparison)}`);
  }
}

if (isCliEntryPoint(import.meta.url)) main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
