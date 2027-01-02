// Layer 2 for the external-repo corpus (#263): clones each pinned commit, re-runs the source-tier
// modules against it, and scores the result against the recorded baselines (#222) and #227's
// free-tier calibration invariant (#261). Layer 1 (src/scan/external-corpus.test.ts) proves the
// scorers in `pnpm verify` with no network; this is the pass that actually re-measures real repos.
//
//   pnpm corpus-drift [--target <slug>] [--keep] [--json <path>] [--baseline-findings <path>] [--advisory-observation <path>] [--install] [--m8] [--scheduled]
//   pnpm corpus-drift --diagnostic-replay <path>
//
// --install (#251) installs each clone's own dependency tree before the scanners — with the package
// manager that clone's lockfile implies, since #1268 — which is what lets knip resolve the target's
// config (CLAUDE.md's M5 prereq). --m8 (#300) additionally installs Stryker +
// the target's runner plugin and scores the mutation baseline of every target carrying an `m8`
// config. Both are opt-in and both are minutes per target — the GitHub-era scheduled jobs passed
// them (corpus-drift.yml --install; corpus-m8.yml --install --m8; both removed in #1480, no GitLab replacement), a local run stays fast by default.
//
// --scheduled (GitLab #1769) also scores the baselines of SCHEDULED_ONLY_MODULES, from the mechanical
// scan this run makes anyway. Operator ruling: those are scored on a scheduled run and never block a
// change, so the flag is refused under any CI event but a schedule, and a run without it says it did
// not score them. It is for the local schedule GitLab #2729 owns; nothing starts it yet.
//
// NOT part of `pnpm verify`: it clones every pinned repo over the network and shells out to
// jscpd/knip and the mechanical binaries. It ran on a daily schedule AND on every pull request
// in the GitHub-era .github/workflows/corpus-drift.yml (removed in #1480; no GitLab job runs this CLI
// today: ci/gitlab/migration-map.json marks it blocked) — `verify` stays deterministic and offline,
// which is what makes it usable as the required per-MR check.
//
// Exits non-zero naming the module and target that drifted. A drift is EITHER a precision fix
// (update that target's baseline in the same PR, with the measured note) OR a regression (fix the
// scanner) — the run does not guess which, it just refuses to be quiet about the movement, and
// (#1564) it no longer stops at the count: every DRIFT line is immediately followed by
// the ADDED/REMOVED rows that moved (file:line, taxonomy, severity), on by default because the data
// costs nothing extra to print — it's the same finding list this run already computed. The true
// added/removed split needs a prior run's row-level output, via --baseline-findings <path> (this
// run's own --json output already writes one, so tomorrow's run can read today's); without it, the
// run discloses that and names the module's CURRENT findings instead of guessing or staying silent.
//
// Modules scored here are the source-only tier: M4/M5 (quality-scan), M7/M8-intent/M9
// (detect-static), M8 (mutation-scan --detect-only: only where the absence of a suite IS the
// finding — #470: this pass NEVER invokes Stryker; real mutation scoring is corpus-m8.yml's job,
// and a target whose M8 is a mutation baseline gets an explicit deferred row here rather than a
// crash or a silent skip), M10 (classifyMigrationSql over the target's own cloned SQL migrations,
// or #758's Prisma classifier when the manifest's schemaPath names a `schema.prisma` — #894,
// #279 — a target with no schemaPath in the manifest is skipped here and stays not-run. #299
// closed the one target that used to hit this: boxyhq's Prisma migrations parse fine now that
// parseColumns/parseTableNames read quoted identifiers.).
// Anything a target can't run is recorded not-run WITH THE REASON in the manifest and skipped by
// the scorer — never scored 0.
//
// #322: a target may carry per-module scan roots (today: mvp-boilerplate's M5-knip at nextjs/,
// the only place its Next app's package.json lives). The scoped module measures a DIFFERENT tree
// than the whole-repo modules, so every scored row for such a target states its scanned scope —
// the disagreement is recorded in the output, never silent, and cross-module comparisons on such
// a target are scope-invalid by construction.

import "./sync-stdio.js";
import { corpusCacheOwnershipScope, invalidateCorpusCacheScoring, writeCorpusCacheScoringReceipt } from "../corpus-cache-transport.js";
import { corpusAdvisoryObservationProvenance } from "../corpus-advisory-observation.js";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { recordMeasured } from "../ci-liveness.js";
import { readRecursiveSafe } from "../fs-walk.js";
import { fileURLToPath } from "node:url";
import { SEVERITIES, type Finding } from "../findings.js";
import { buildQuickScanReport } from "../quick-scan.js";
import { CorpusCloneError } from "../scan/corpus-clone.js";
import { haltIfScannerDidNotRun } from "../scan/scanner-not-run.js";
import { runMechanicalScanDetailed } from "../scan/mechanical.js";
import type { DetectorExecutionRecord } from "../scan/mechanical-detector-registry.js";
import type { MechanicalContextMetrics } from "../scan/mechanical-context.js";
import { buildMechanicalPhaseCache } from "../scan/mechanical-phase-identity.js";
import { binaryVersion, digestFiles, digestParts, inspectMechanicalPhaseSeeds, type MechanicalPhaseCacheOptions } from "../scan/mechanical-phase-cache.js";
import { inspectSemgrepFamilySeeds } from "../scan/semgrep.js";
import { assertCorpusCachePreflight, type CorpusCacheSeedReadiness } from "../corpus-cache-preflight.js";
import {
  loadCorpusAdvisorySnapshot,
  writeCorpusAdvisoryObservation,
  type CorpusAdvisoryObservationArtifact,
} from "../corpus-advisory-snapshot.js";
import {
  countedBaselineAggregateLines,
  countedBaselineDiagnostic,
  EXTERNAL_CORPUS,
  driftExplanationLines,
  FLOOR_CLAIM_TRIAGE,
  floorClaimingNotes,
  fpFloorViolations,
  FREE_TIER_EXPECTATIONS,
  isMutationBaseline,
  m10FindingsFromPrismaSchema,
  m10FindingsFromSchema,
  moduleMatches,
  revalidateNotRunReasons,
  scoreExternalBaseline,
  scoreTargetRun,
  scoreFreeTierExpectation,
  type CountedBaselineDiagnostic,
  type ExternalTarget,
} from "../scan/external-corpus.js";
import { loadCorpusRegistryIntegrity } from "../corpus-registry-integrity.js";
import { SCHEDULED_ONLY_MODULES } from "../scan/corpus-module-classification.js";
import { corpusDriftExitCode, m8DriftRow } from "../scan/m8-drift-row.js";
import { mutationRunFromArtifact } from "../mutation-scan.js";
import { assertCorpusScannerCacheVerification, inspectCorpusScannerSeed, type CorpusScannerRecord } from "../corpus-scanner-cache.js";
import { planCorpusScannerRun, runCorpusScanner } from "../corpus-scanner-runner.js";
import { installCorpusDependencyExtras, prepareCorpusDependencies, releaseCorpusDependencies, type DependencyPreparationResult } from "../corpus-dependency-preparation.js";
import { corpusCacheNamespaceForTarget, shardTargets } from "../scan/corpus-shards.js";
import { materializeM8Config, type M8CorpusConfig } from "../scan/m8-corpus.js";
import {
  assertPreparedTargetUnchanged,
  buildCurrentMechanicalPhasePlan,
  CURRENT_MECHANICAL_POPULATION,
  CURRENT_MECHANICAL_PREPARATION,
  currentHarnessReceipt,
  currentGitVersionReceipt,
  currentRuntimeReceipt,
  currentTargetPinsSha256,
  newExecutionId,
  prepareCurrentMechanicalTarget,
  semgrepPackReceipt,
  validateRestoredSemgrepPackArtifact,
  type CurrentMechanicalExecutionArtifact,
  type CurrentMechanicalTargetDefinition,
  type PreparedMechanicalTarget,
} from "../corpus-mechanical-readiness.js";
import { removeOrReport } from "../bounded-removal.js";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const args = process.argv.slice(2);
const flag = (name: string): string | undefined => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};

const onlySlug = flag("--target");
const jsonOut = flag("--json");
const keep = args.includes("--keep");
// #1564: a prior run's OWN --json output (this run's shape also now writes one — see
// `findingsBySlug` below), so a drift can be EXPLAINED — which rows moved, not just how many —
// without a second scan. Optional: absent on a target's first-ever run, or a local ad-hoc
// invocation; driftExplanationLines then falls back to naming the module's current findings instead
// of a true added/removed split, disclosed as exactly that rather than silently saying nothing.
const baselineFindingsPath = flag("--baseline-findings");
const diagnosticReplayPath = flag("--diagnostic-replay");
if (args.includes("--diagnostic-replay")) {
  if (args.length !== 2 || args[0] !== "--diagnostic-replay" || !diagnosticReplayPath) {
    console.error("--diagnostic-replay is an exclusive diagnostic mode and requires exactly one JSON input path");
    process.exit(2);
  }
  try {
    runDiagnosticReplay(diagnosticReplayPath);
  } catch (error) {
    console.error(`corpus-drift diagnostic replay rejected: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(2);
  }
  process.exit(1);
}
// #251/#300: both opt-in because both cost real minutes of install per target. The scheduled jobs
// pass them (corpus-drift.yml --install, corpus-m8.yml --install --m8); a local run stays fast and
// scores the source-tier modules exactly as before.
const install = args.includes("--install");
const m8 = args.includes("--m8");
const forceColdCache = args.includes("--force-cold-cache");
const scheduled = args.includes("--scheduled");
const scheduledOnly = Object.keys(SCHEDULED_ONLY_MODULES);
if (scheduled) {
  const ciEvent = [process.env.GITHUB_EVENT_NAME, process.env.CI_PIPELINE_SOURCE].find((event) => event && event !== "schedule");
  if (ciEvent) {
    console.error(`--scheduled scores ${scheduledOnly.join(" and ")}, which never gate a change (GitLab #1769); this is a ${ciEvent} run, not a schedule`);
    process.exit(2);
  }
  if (m8 || process.env.HARVEY_CORPUS_CACHE_JOB_ID) {
    console.error("--scheduled needs the mechanical scan that --m8 skips, and its rows are not part of the scorecard a cache producer publishes");
    process.exit(2);
  }
} else if (!m8) {
  console.error(`NOT SCORED in this run: ${scheduledOnly.join(", ")} — scheduled-only baselines, scored with --scheduled (GitLab #1769)`);
}
// Resolve once while cwd is Harvey. Package managers later run with cwd set to each disposable
// target checkout; passing their --store-dir a relative path would otherwise put the cache inside
// the target, where M4/quality-scan can mistake cached package sources for client code.
const phaseCacheDir = process.env.HARVEY_CORPUS_PHASE_CACHE_DIR
  ? resolve(process.env.HARVEY_CORPUS_PHASE_CACHE_DIR)
  : undefined;
const registrySnapshotDir = process.env.HARVEY_SEMGREP_REGISTRY_SNAPSHOT_DIR
  ? resolve(process.env.HARVEY_SEMGREP_REGISTRY_SNAPSHOT_DIR)
  : undefined;
const registrySnapshotMode = process.env.HARVEY_SEMGREP_REGISTRY_SNAPSHOT_MODE ?? "refresh";
const externalStateMode = process.env.HARVEY_CORPUS_EXTERNAL_STATE_MODE ?? "live";
const advisoryObservationPath = flag("--advisory-observation") ?? (externalStateMode === "live-verify" ? "corpus-advisory-observation.json" : undefined);
const currentReadiness = process.env.HARVEY_CURRENT_MECHANICAL_READINESS === "1";
if (!(["refresh", "reuse", "unavailable"] as const).includes(registrySnapshotMode as "refresh" | "reuse" | "unavailable")) {
  console.error(`HARVEY_SEMGREP_REGISTRY_SNAPSHOT_MODE must be refresh, reuse, or unavailable; got ${registrySnapshotMode}`);
  process.exit(2);
}
if (registrySnapshotMode === "reuse" && !registrySnapshotDir) {
  console.error("HARVEY_SEMGREP_REGISTRY_SNAPSHOT_MODE=reuse requires HARVEY_SEMGREP_REGISTRY_SNAPSHOT_DIR; immutable registry input must not share the mutable phase-cache directory");
  process.exit(2);
}
if (registrySnapshotDir && phaseCacheDir && resolve(registrySnapshotDir) === resolve(phaseCacheDir)) {
  console.error("HARVEY_SEMGREP_REGISTRY_SNAPSHOT_DIR must differ from HARVEY_CORPUS_PHASE_CACHE_DIR; rejecting a phase-cache transport recursively clears that directory");
  process.exit(2);
}
if (currentReadiness && (externalStateMode !== "snapshot" || !phaseCacheDir || !registrySnapshotDir || registrySnapshotMode !== "reuse")) {
  console.error("HARVEY_CURRENT_MECHANICAL_READINESS requires snapshot external state, separate phase-cache and registry-snapshot directories, and the one shared Semgrep pack in reuse mode");
  process.exit(2);
}
if (forceColdCache && !phaseCacheDir) {
  console.error("--force-cold-cache requires HARVEY_CORPUS_PHASE_CACHE_DIR; a cold equivalence run with nowhere to read/write artifacts proves nothing");
  process.exit(2);
}
if (forceColdCache && m8) {
  console.error("--force-cold-cache verifies source-tier caches and cannot be combined with the --m8 mutation-only pass");
  process.exit(2);
}
if (!["live", "snapshot", "live-verify"].includes(externalStateMode)) {
  console.error(`HARVEY_CORPUS_EXTERNAL_STATE_MODE must be live, snapshot, or live-verify; got ${externalStateMode}`);
  process.exit(2);
}
if (advisoryObservationPath && externalStateMode !== "live-verify") {
  console.error("--advisory-observation is valid only in live-verify mode; snapshot/live runs must not emit a parity receipt");
  process.exit(2);
}

// #1586: `--shard i/n` selects this runner's slice of the corpus so corpus-drift.yml can score the
// targets in parallel across n machines. Deterministic and coordination-free — every runner computes
// the same partition and takes its own index. `--target` addresses ONE target for a local run; the
// two are different addressing modes and combining them is a mistake worth failing on rather than
// silently letting one win.
const shardSpec = flag("--shard");
if (shardSpec && onlySlug) {
  console.error("--shard and --target are different addressing modes — pass one or the other, not both");
  process.exit(2);
}

const currentShard = (() => {
  const [rawIndex, rawCount] = (shardSpec ?? "1/1").split("/");
  return { index: Number(rawIndex), count: Number(rawCount) };
})();
const allCurrentTargets: CurrentMechanicalTargetDefinition[] = EXTERNAL_CORPUS.map(({ slug, repo, commit, vendoredSubtrees }) => ({ slug, repo, commit, vendoredSubtrees }));
const sharedRegistry = registrySnapshotMode === "reuse" ? validateRestoredSemgrepPackArtifact(registrySnapshotDir!) : undefined;
const currentExecution: CurrentMechanicalExecutionArtifact | undefined = currentReadiness ? {
  schema: 3,
  kind: "current-mechanical-execution",
  population: CURRENT_MECHANICAL_POPULATION,
  side: "hosted-producer",
  executionId: newExecutionId("hosted-producer", currentShard),
  ...currentHarnessReceipt(repoRoot),
  commands: [process.argv.join(" ")],
  options: { skipNetworkChecks: true, skipBundleScan: true, advisoryMode: "snapshot", phaseCache: "hosted-content-addressed", bundleDir: null, handrolledIndicators: false, authGuards: [] },
  targetPinsSha256: currentTargetPinsSha256(allCurrentTargets),
  allTargets: allCurrentTargets,
  semgrepRegistry: semgrepPackReceipt(sharedRegistry!.files!, sharedRegistry!.identity!),
  runtime: currentRuntimeReceipt(),
  shard: currentShard,
  targets: {},
} : undefined;
const currentGitVersion = currentReadiness ? currentGitVersionReceipt() : undefined;

let targets = onlySlug ? EXTERNAL_CORPUS.filter((t) => t.slug === onlySlug) : EXTERNAL_CORPUS;
if (targets.length === 0) {
  console.error(`no corpus target "${onlySlug}" — known: ${EXTERNAL_CORPUS.map((t) => t.slug).join(", ")}`);
  process.exit(2);
}

if (shardSpec) {
  const [rawIndex, rawCount] = shardSpec.split("/");
  const shardIndex = Number(rawIndex);
  const shardCount = Number(rawCount);
  if (!Number.isInteger(shardIndex) || !Number.isInteger(shardCount)) {
    console.error(`--shard expects <index>/<count>, e.g. --shard 1/3 — got "${shardSpec}"`);
    process.exit(2);
  }
  // shardTargets asserts the partition is exhaustive and disjoint before returning this slice: a
  // target silently dropped from the split stops being scored while every shard still exits 0,
  // which is a coverage change wearing a green tick.
  let mine: Set<string>;
  try {
    mine = new Set(shardTargets(EXTERNAL_CORPUS.map((t) => t.slug), shardIndex, shardCount));
  } catch (e) {
    console.error(e instanceof Error ? e.message : String(e));
    process.exit(2);
  }
  targets = targets.filter((t) => mine.has(t.slug));
  console.error(
    `shard ${shardIndex}/${shardCount} — scoring ${targets.length} of ${EXTERNAL_CORPUS.length} target(s): ${targets.map((t) => t.slug).join(", ")}`,
  );
  // A shard that draws no targets is a partition or shard-count bug, not a fast pass. Failing here
  // keeps it from reporting green having measured nothing.
  if (targets.length === 0) {
    console.error(`shard ${shardIndex}/${shardCount} drew no targets — the partition or the shard count is wrong`);
    process.exit(2);
  }
}

// Revoke restored completion proof before this attempt starts mutating its owner namespace.
if (phaseCacheDir) {
  for (const namespace of new Set(targets.map((target) => corpusCacheNamespaceForTarget(EXTERNAL_CORPUS.map((target) => target.slug), target.slug)))) {
    invalidateCorpusCacheScoring(join(phaseCacheDir, `shard${namespace}`));
  }
}
const cacheProducerJobId = process.env.HARVEY_CORPUS_CACHE_JOB_ID;
if (cacheProducerJobId && (!phaseCacheDir || !jsonOut || onlySlug || m8 || currentShard.count !== 4)) {
  throw new Error("cache publication requires a complete canonical source-tier shard and a scorecard output");
}

let priorFindingsBySlug: Record<string, Finding[]> | undefined;
if (baselineFindingsPath) {
  if (!existsSync(baselineFindingsPath)) {
    console.error(`--baseline-findings ${baselineFindingsPath} not found — proceeding without a prior snapshot (a drift will name its current findings, not a true added/removed split)`);
  } else {
    const parsed = JSON.parse(readFileSync(baselineFindingsPath, "utf8")) as { findings?: Record<string, Finding[]> };
    priorFindingsBySlug = parsed.findings ?? {};
  }
}

// Knip can execute target/provider config against installed dependencies. Failed preparation
// rejects its partial tree and carries its reason into source-only M5-98, or M5-00 if that scan
// also fails. Preparation evidence governs admission independently of Knip's exit or baseline.
//
// #1268: `npm install` at a pnpm-workspace root resolves only the ROOT packages — MEASURED against
// inbox-zero/rallly (external-corpus.ts's recorded M8 not-run reasons: apps/web/node_modules simply
// does not exist afterward) and fails outright on carbon (a pnpm-catalog `catalog:` dependency,
// EUNSUPPORTEDPROTOCOL). The target's own lockfile says which package manager actually resolves it.
//
// Portable-store options belong in the install argv, not edits to the target's workspace policy.
async function installTargetDeps(dir: string, flags: readonly string[], identity: {
  targetSlug?: string;
  targetRevision: string;
  targetTree: string;
  sourceRoot: string;
  installationPolicy?: ExternalTarget["installationPolicy"];
}, cacheDir = phaseCacheDir): Promise<DependencyPreparationResult> {
  return await prepareCorpusDependencies({
    targetDir: dir,
    sourceRoot: identity.sourceRoot,
    cacheDir,
    targetSlug: identity.targetSlug,
    targetRevision: identity.targetRevision,
    targetTree: identity.targetTree,
    installFlags: flags,
    installationPolicy: identity.installationPolicy,
    onEvent: (message) => console.error(`  ${phaseTarget}: ${message}`),
  });
}

// #1574: PER-PHASE cost, per target. #1586 measured each target's TOTAL from banner intervals and
// used it to partition the shards; that is the right input for a partition and the wrong one for an
// optimisation, because it leaves open whether a target's minutes went to the clone, the install
// or one scanner. #1574's own table asserted ~79% scanning from a single 2026-07-28 run and could not
// break that down further. Every phase below is timed at its own call site, so any run — CI or
// local — re-derives the split instead of quoting that table.
//
// stderr, not the --json scorecard: #1564 makes that file a FUTURE run's --baseline-findings input,
// and a timing key would travel into a comparison it has no business in.
//
// WHAT IT MEASURED, and it moves the answer #1574 was filed with.
// PROVENANCE: MEASURED 2026-07-31 on a 10-core darwin box, `pnpm corpus-drift --install` over the
// whole corpus (17 targets, 854s timed), n=1 for the run and n=2 for the three heaviest targets
// (`--install --target <slug>`, second pass in close agreement: carbon 343s/331s, proposit 93s/90s,
// saas-lite 91s/92s). Per-repeat numbers are in this PR's body; the run prints its own every time,
// so nothing here has to be believed.
//
//   free-tier quick-scan  447.9s  52.5%     clone            61.9s   7.3%
//   quality-scan          138.6s  16.2%     detect-static    61.7s   7.2%
//   install               134.2s  15.7%     mutation-scan     9.4s   1.1%
//
// #1574's table split this as "~79% scanning / ~21% clone+install" and named the scanners as
// "semgrep / detect-static / jscpd / knip". Both halves reconcile — 77.0% vs 23.0% here (scanning
// 657.6s of 853.7s, setup 196.1s of 853.7s) — but the
// DOMINANT phase is one that table does not name at all: the FREE-TIER quick-scan, the full
// `runMechanicalScan` the #261 invariant needs, which runs for the 6 targets carrying a
// FREE_TIER_EXPECTATIONS entry and is 52.5% of the corpus on its own (247s of carbon's 343s). An
// optimisation aimed at "the scanners" as the table describes them would have gone after
// detect-static, which is 7.2%.
//
// WHAT IS NOT DONE HERE, each with the cost this run measured (#1574 criterion 3):
//   * Caching the --install tree, #1574's option 1. Ceiling 134.2s (15.7%), and only on a cache
//     HIT — the key would be the target's lockfile, so the first run after any pin bump pays it in
//     full. The largest single install is documenso's 23.2s.
//   * Caching scan results per (target sha, scanner version, rule set), option 2. Ceiling 657.6s
//     (77%) and the only one with real headroom, which is what #1574 already suspected. Every input
//     is pinned; the work is deriving a key that a semgrep rule edit invalidates. #1710's original
//     blocker here — semgrep returned 47/62/70 findings across three identical carbon runs, so a
//     cache would have pinned one draw from a distribution — is CLOSED: runSemgrep now pins
//     `--x-parmap --timeout 0` (measured byte-identical across 7/7 carbon repeats, 2026-07-31,
//     semgrep 1.164.0; docs/design/semgrep-determinism.md), so a cache key is sound again.
//   * Bounding the per-target scan, option 3. carbon is 343s of 854s; bounding it to the corpus
//     mean would buy ~290s and cost the corpus its only large target, which is the one that finds
//     things the others do not. It would also need a counted not-assessed row naming what it
//     skipped, per the disclosure family.
// Option 4, sharding, IS done — #1586 — and is measured before/after (single-job CI runs
// `30584074986` 22m12s, `30588890377` 22m51s, `30346918870` 21m10s, n=3 mean 22m04s; three-shard
// PR runs `30658181231` 11m35s, `30657876311` 10m55s, `30651453802` 11m18s, `30640448533` 10m52s,
// `30630790646` 10m15s, n=5 max-shard mean 11m00s) — a 50% cut in the wall clock on the merge path.
const phaseSeconds: Record<string, Record<string, number>> = {};
let phaseTarget = "";

function timed<T>(phase: string, fn: () => T): T {
  const at = Date.now();
  try {
    return fn();
  } finally {
    const bucket = (phaseSeconds[phaseTarget] ??= {});
    bucket[phase] = (bucket[phase] ?? 0) + (Date.now() - at) / 1000;
  }
}

async function timedAsync<T>(phase: string, fn: () => Promise<T>): Promise<T> {
  const at = Date.now();
  try {
    return await fn();
  } finally {
    const bucket = (phaseSeconds[phaseTarget] ??= {});
    bucket[phase] = (bucket[phase] ?? 0) + (Date.now() - at) / 1000;
  }
}

type ScannerInvocation =
  | { script: "detect-static"; scanner: "detect-static" }
  | { script: "quality-scan"; scanner: "quality-scan" }
  | { script: "mutation-scan"; scanner: "mutation-detect-only" };

type ScannerOptions = ScannerInvocation & {
  scriptArgs: string[];
  targetDir: string;
  targetRevision: string;
  targetTree: string;
  targetConfig: string;
  records: CorpusScannerRecord[];
  dependencyPreparation?: DependencyPreparationResult;
  cacheDir?: string;
};

function scannerInvocation(options: ScannerOptions): Parameters<typeof runCorpusScanner>[0] {
  const common = {
    repoRoot,
    scriptArgs: options.scriptArgs,
    targetDir: options.targetDir,
    targetConfig: options.targetConfig,
    dependencyPreparation: options.dependencyPreparation,
    onEvent: (message: string) => console.error(`  ${phaseTarget}: ${message}`),
  };
  const cache = options.cacheDir ? {
    dir: options.cacheDir,
    mode: forceColdCache ? "verify" as const : "read-write" as const,
    targetRevision: options.targetRevision,
    targetTree: options.targetTree,
  } : undefined;
  return options.scanner === "quality-scan"
    ? { ...common, script: "quality-scan", scanner: "quality-scan", cache }
    : options.scanner === "detect-static"
      ? { ...common, script: "detect-static", scanner: "detect-static", cache }
      : { ...common, script: "mutation-scan", scanner: "mutation-detect-only", cache };
}

function inspectScannerSeed(options: ScannerOptions): CorpusCacheSeedReadiness[] {
  const plan = planCorpusScannerRun(scannerInvocation(options));
  if (!plan.cache) {
    console.error(`  ${phaseTarget}: CACHE PREFLIGHT EXCLUDED ${options.scanner} ${options.targetConfig}: ${plan.reason}; fresh execution is not cache-equivalence proof`);
    return [];
  }
  const seed = inspectCorpusScannerSeed(plan.cache);
  return [{ ...seed, component: `${seed.component} ${options.targetConfig}` }];
}

async function runScanner(options: ScannerOptions): Promise<Finding[]> {
  if (forceColdCache) {
    const seeds = inspectScannerSeed(options);
    if (seeds.length > 0) assertCorpusCachePreflight(phaseTarget, seeds);
  }
  const result = await runCorpusScanner(scannerInvocation(options));
  if (result.cacheRecord) options.records.push(result.cacheRecord);
  return result.findings;
}

function rootScannerOptions(options: Omit<ScannerOptions, "script" | "scanner" | "scriptArgs" | "targetConfig">): ScannerOptions[] {
  return [
    { ...options, script: "detect-static", scanner: "detect-static", scriptArgs: [options.targetDir], targetConfig: JSON.stringify({ root: ".", install }) },
    { ...options, script: "quality-scan", scanner: "quality-scan", scriptArgs: [options.targetDir], targetConfig: JSON.stringify({ root: ".", install }) },
    { ...options, script: "mutation-scan", scanner: "mutation-detect-only", scriptArgs: [options.targetDir, "--detect-only"], targetConfig: JSON.stringify({ root: ".", detectOnly: true }) },
  ];
}

// #300: installs Stryker + the target's runner plugin, writes the vendored config, and runs the M8
// wrapper — the setup m8-corpus.ts explains why is per-target data rather than something a generic
// wrapper infers. --no-save keeps the target's own manifest untouched, and node_modules/.bin is
// prepended so mutation-scan's `stryker` lookup finds THIS target's binary rather than a stray one.
//
// An install/run failure throws: unlike the source-tier modules, there is no partial M8 result to
// salvage, and a target listed as m8-scoreable that silently produced no score is exactly the
// silent skip the coverage guard forbids.
//
// #1268: same fix as installTargetDeps above, for the EXTRA Stryker packages this needs on top of
// whatever the target already declares — npm's --no-save is native, pnpm/yarn have no equivalent
// (see src/package-manager.ts), so withRestoredManifest snapshots+restores package.json/lockfile
// around a pnpm/yarn install. Harmless either way here (dir is a disposable temp clone), but keeps
// this path's behavior consistent with mutation-scan.ts's own --install rung against a live target.
// `appDir` is where the config, the Stryker install, and mutation-scan itself all point — the
// clone root for a single-package target (proposit/boxyhq, cfg.appPath undefined), or the
// workspace MEMBER that actually carries the suite (inbox-zero's apps/web) when set. The package
// manager comes from the clone ROOT's preparation: that is where the workspace's lockfile lives.
async function runMutationScan(slug: string, dir: string, cfg: M8CorpusConfig, preparation: DependencyPreparationResult | undefined): Promise<{ mutationScore: number; killed: number; valid: number }> {
  if (!preparation) throw new Error(`${slug}: M8 mutation scoring requires dependency preparation; run with --install`);
  const appDir = cfg.appPath ? join(dir, cfg.appPath) : dir;
  // The extra-tool install snapshots both clone-root and member manifests/lockfiles before
  // running in appDir. Mutation scoring therefore sees the provisioned tools while its declared
  // target inputs retain their original bytes, including in a workspace member.
  await installCorpusDependencyExtras(preparation, {
    appDir, packages: cfg.strykerPackages, installFlags: cfg.installFlags,
    onEvent: (message) => console.error(`  ${slug}: ${message}`),
  });

  // #1496/#1693: the vendored Stryker config, plus (for a target whose own suite is unscoreable —
  // multi-tenant-starter's Docker-per-mutant cost) the DB-free suite that config points at, written
  // in before Stryker's dry run reads either. `appDir` is inside the disposable temp clone the rest
  // of this function already writes into. Lives in m8-corpus.ts so it has a test.
  materializeM8Config(appDir, cfg);

  const out = join(mkdtempSync(join(tmpdir(), "harvey-m8-")), "m8.json");
  execFileSync("pnpm", ["mutation-scan", appDir, "--out", out], {
    cwd: repoRoot,
    stdio: ["ignore", "ignore", "inherit"],
    env: { ...process.env, PATH: `${join(appDir, "node_modules", ".bin")}:${process.env.PATH ?? ""}` },
  });

  // #1419: read through mutationRunFromArtifact, which names the target and the degradation instead
  // of dying on `summary.overall` with a TypeError that reads as a crash in this harness.
  return mutationRunFromArtifact(slug, JSON.parse(readFileSync(out, "utf8")));
}

// #279: every *.sql file under `dir`, sorted so migrations apply in filename order — the same
// shape tools/pii-classify.mjs's own (private) readSchemaSql uses for its --schema CLI path.
// Recursive (#299): a Prisma schemaPath (prisma/migrations/<name>/migration.sql) is one directory
// deeper than a Supabase one (supabase/migrations/<timestamp>.sql flat) — see readSchemaSql's note.
function readMigrationSql(dir: string): string {
  return readRecursiveSafe(dir)
    .filter((f) => f.endsWith(".sql"))
    .sort()
    .map((f) => readFileSync(join(dir, f), "utf8"))
    .join("\n\n");
}

interface Row {
  slug: string;
  check: string;
  pass: boolean;
  detail: string;
  // Set only on a count-baseline row (scoreExternalBaseline's output) — the module name, so a
  // failed row can be explained (driftExplanationLines) against this run's own current findings without
  // re-parsing it out of `check`. Absent on every other row kind (free tier, M8 mutation, a stale
  // not-run reason): those aren't a finding-count drift and driftExplanationLines has nothing to say about
  // them.
  module?: string;
}

interface DiagnosticReplayInput {
  schemaVersion: 1;
  kind: "corpus-drift-diagnostic-replay";
  failedRow: {
    slug: string;
    check: string;
    module: string;
    detail: string;
  };
  currentFindings: Finding[];
  priorSnapshot: {
    path: string;
    findings: Finding[];
  } | null;
}

function recordOf(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`${label} must be an object`);
  }
  return value as Record<string, unknown>;
}

function exactRecord(value: unknown, keys: readonly string[], label: string): Record<string, unknown> {
  const record = recordOf(value, label);
  const actual = Object.keys(record).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    throw new Error(`${label} must contain exactly: ${expected.join(", ")}`);
  }
  return record;
}

function nonEmptyString(value: unknown, label: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`${label} must be a non-empty string`);
  }
  return value;
}

function diagnosticFindings(value: unknown, label: string): Finding[] {
  if (!Array.isArray(value)) throw new Error(`${label} must be an array`);
  return value.map((item, index) => {
    const row = exactRecord(item, ["location", "taxonomy", "severity"], `${label}[${index}]`);
    const severity = nonEmptyString(row.severity, `${label}[${index}].severity`);
    if (!(SEVERITIES as readonly string[]).includes(severity)) {
      throw new Error(`${label}[${index}].severity must be one of: ${SEVERITIES.join(", ")}`);
    }
    const taxonomy = nonEmptyString(row.taxonomy, `${label}[${index}].taxonomy`);
    const location = nonEmptyString(row.location, `${label}[${index}].location`);
    return {
      id: `diagnostic-${label}-${index}`,
      title: taxonomy,
      severity: severity as Finding["severity"],
      confidence: "Review",
      category: "Diagnostic replay",
      taxonomy,
      location,
      status: "diagnostic-replay",
      evidence: "Schema-validated corpus-drift diagnostic replay input",
      impact: "Diagnostic output only",
      fix: "Not applicable",
      value: 0,
      ease: 0,
      safety: 0,
    };
  });
}

function parseDiagnosticReplay(value: unknown): DiagnosticReplayInput {
  const root = exactRecord(
    value,
    ["schemaVersion", "kind", "failedRow", "currentFindings", "priorSnapshot"],
    "diagnostic replay",
  );
  if (root.schemaVersion !== 1) throw new Error("diagnostic replay schemaVersion must be 1");
  if (root.kind !== "corpus-drift-diagnostic-replay") {
    throw new Error('diagnostic replay kind must be "corpus-drift-diagnostic-replay"');
  }
  const failedRow = exactRecord(root.failedRow, ["slug", "check", "module", "detail"], "diagnostic replay.failedRow");
  const module = nonEmptyString(failedRow.module, "diagnostic replay.failedRow.module");
  if (!/^M(?:[1-9]|1[01])(?:-[a-z0-9]+)*$/.test(module)) {
    throw new Error("diagnostic replay.failedRow.module must be an M1-M11 module identifier");
  }
  const priorSnapshot = root.priorSnapshot === null
    ? null
    : exactRecord(root.priorSnapshot, ["path", "findings"], "diagnostic replay.priorSnapshot");
  return {
    schemaVersion: 1,
    kind: "corpus-drift-diagnostic-replay",
    failedRow: {
      slug: nonEmptyString(failedRow.slug, "diagnostic replay.failedRow.slug"),
      check: nonEmptyString(failedRow.check, "diagnostic replay.failedRow.check"),
      module,
      detail: nonEmptyString(failedRow.detail, "diagnostic replay.failedRow.detail"),
    },
    currentFindings: diagnosticFindings(root.currentFindings, "diagnostic replay.currentFindings"),
    priorSnapshot: priorSnapshot && {
      path: nonEmptyString(priorSnapshot.path, "diagnostic replay.priorSnapshot.path"),
      findings: diagnosticFindings(priorSnapshot.findings, "diagnostic replay.priorSnapshot.findings"),
    },
  };
}

function reportFailedRows(
  failed: readonly Row[],
  currentFindingsBySlug: Readonly<Record<string, Finding[]>>,
  priorSnapshotFindingsBySlug: Readonly<Record<string, Finding[]>> | undefined,
  priorSnapshotPath: string | undefined,
): void {
  const countedBaselineDiagnostics: CountedBaselineDiagnostic[] = [];
  for (const r of failed) {
    console.error(`\n✗ DRIFT ${r.slug} / ${r.check}\n    ${r.detail}`);
    if (!r.module) continue;
    for (const line of driftExplanationLines(
      r.module,
      r.slug,
      currentFindingsBySlug[r.slug] ?? [],
      priorSnapshotFindingsBySlug?.[r.slug],
      priorSnapshotPath,
    )) console.error(line);
    const diagnostic = countedBaselineDiagnostic({
      slug: r.slug,
      module: r.module,
      pass: r.pass,
      currentFindings: currentFindingsBySlug[r.slug] ?? [],
    });
    if (diagnostic) {
      countedBaselineDiagnostics.push(diagnostic);
      for (const line of diagnostic.lines) console.error(line);
    }
  }
  for (const line of countedBaselineAggregateLines(countedBaselineDiagnostics)) console.error(line);
}

function runDiagnosticReplay(path: string): void {
  const replay = parseDiagnosticReplay(JSON.parse(readFileSync(path, "utf8")));
  console.error("\n──── corpus drift diagnostic replay ────");
  console.error("DIAGNOSTIC REPLAY ONLY — no corpus scan ran, no liveness receipt was recorded, and this mode always exits non-zero.");
  reportFailedRows(
    [{ ...replay.failedRow, pass: false }],
    { [replay.failedRow.slug]: replay.currentFindings },
    replay.priorSnapshot ? { [replay.failedRow.slug]: replay.priorSnapshot.findings } : undefined,
    replay.priorSnapshot?.path,
  );
}

const rows: Row[] = [];
// #1564: the current findings this run computed per target, keyed by slug — captured so
// a drift can be explained from data already in memory, and so THIS run's --json output can serve
// as a FUTURE run's --baseline-findings input (see the JSON write at the bottom of this file).
const findingsBySlug: Record<string, Finding[]> = {};
const dependencyPreparationsBySlug: Record<string, DependencyPreparationResult[]> = {};
const detectorRecordsBySlug: Record<string, DetectorExecutionRecord[]> = {};
const mechanicalContextBySlug: Record<string, MechanicalContextMetrics> = {};
const advisoryObservation: CorpusAdvisoryObservationArtifact | undefined = advisoryObservationPath ? {
  schema: 1,
  mode: "live-verify",
  startedAt: new Date().toISOString(),
  completedAt: null,
  populationComplete: false,
  liveOsvScannerVersion: binaryVersion("osv-scanner"),
  expectedTargets: targets.map(({ slug, repo, commit }) => ({ slug, repo, pin: commit })),
  targets: {},
  ...(sharedRegistry ? { provenance: corpusAdvisoryObservationProvenance(sharedRegistry.identity!), shard: currentShard } : {}),
} : undefined;
const advisoryFindingChanges: { slug: string; detail: string }[] = [];
const persistAdvisoryObservation = (): void => {
  if (advisoryObservationPath && advisoryObservation) writeCorpusAdvisoryObservation(advisoryObservationPath, advisoryObservation);
};
persistAdvisoryObservation();

function targetMechanicalPlan(target: ExternalTarget, prepared: PreparedMechanicalTarget, targetPhaseCacheDir: string | undefined) {
  const targetTreeIdentity = `${prepared.checkoutTree}:${JSON.stringify(target.vendoredSubtrees ?? [])}:${prepared.preparedTreeSha256}`;
  const scanDir = prepared.scanDir;
  const snapshot = externalStateMode !== "live" ? loadCorpusAdvisorySnapshot(target.slug, target.commit) : undefined;
  const deterministicSnapshot = externalStateMode === "snapshot" ? snapshot : undefined;
  // GitLab #1556: a snapshot run replays the registry's published integrity the way it replays OSV, so
  // lockfile OSV rows are tiered from content and not left at review. A missing capture or answer fails.
  const registryIntegrity = deterministicSnapshot ? loadCorpusRegistryIntegrity(target.slug, target.commit) : undefined;
  const skipNetworkChecks = externalStateMode === "snapshot";
  const secretCandidateIdentity = deterministicSnapshot ? digestParts([
    targetTreeIdentity,
    digestFiles([join(repoRoot, "src", "scan", "rules", "gitleaks-supabase.toml")], repoRoot),
    binaryVersion("gitleaks"),
  ]) : undefined;
  const currentPlan = currentExecution && deterministicSnapshot && secretCandidateIdentity ? buildCurrentMechanicalPhasePlan({
    side: "hosted-producer",
    repoRoot,
    cacheDir: targetPhaseCacheDir!,
    targetRevision: target.commit,
    targetTree: targetTreeIdentity,
    advisoryDigest: deterministicSnapshot.digest,
    advisoryVersion: deterministicSnapshot.osvScannerVersion,
    registryIntegrityDigest: registryIntegrity!.digest,
    secretCandidateIdentity,
    registry: { identity: sharedRegistry!.identity!, files: sharedRegistry!.files! },
    producerMode: forceColdCache ? "verify" : "read-write",
    onEvent: (message) => console.error(`  ${target.slug}: ${message}`),
  }) : undefined;
  const phaseCache = m8 ? undefined : currentPlan?.phaseCache ?? (targetPhaseCacheDir ? buildMechanicalPhaseCache({
    repoRoot,
    cacheDir: targetPhaseCacheDir,
    mode: forceColdCache ? "verify" : "read-write",
    targetRevision: target.commit,
    targetTree: targetTreeIdentity,
    optionIdentity: JSON.stringify({ bundleDir: null, skipBundleScan: true, skipNetworkChecks, handrolledIndicators: false, authGuards: [], externalStateMode }),
    deterministicExternalState: deterministicSnapshot && secretCandidateIdentity ? {
      advisoryDigest: deterministicSnapshot.digest,
      advisoryVersion: deterministicSnapshot.osvScannerVersion,
      registryIntegrityDigest: registryIntegrity!.digest,
      secretCandidateIdentity,
    } : undefined,
    registryPackIdentity: sharedRegistry,
    registrySnapshotMode: registrySnapshotMode as "refresh" | "reuse" | "unavailable",
    onEvent: (message) => console.error(`  ${target.slug}: ${message}`),
  }) : undefined);
  return { targetTreeIdentity, scanDir, snapshot, deterministicSnapshot, registryIntegrity, skipNetworkChecks, secretCandidateIdentity, currentPlan, phaseCache };
}

function mechanicalSeedReadiness(prepared: PreparedMechanicalTarget, phaseCache: MechanicalPhaseCacheOptions): CorpusCacheSeedReadiness[] {
  const seeds = inspectMechanicalPhaseSeeds(phaseCache);
  const configs = phaseCache.materializedInputs?.semgrep;
  if (configs && phaseCache.semgrepFamilies) seeds.push(...inspectSemgrepFamilySeeds(prepared.preparedDir, configs, phaseCache.semgrepFamilies));
  else seeds.push({ component: "semgrep-family:plan", status: "unavailable", reason: "no materialized registry configs and family cache identity are available for exact execution planning" });
  return seeds;
}

// Plan the entire selected population before the first scan. Discard each planning checkout;
// dependency installations stay per-target, and execution rebinds these exact content addresses.
const coldMechanicalBindings = new Map<string, string>();
if (forceColdCache) {
  console.error("Forced-cold preflight: checking every selected target before scan execution. Live provider phases and dependency installation are not cache-equivalence proof.");
  for (const target of targets) {
    phaseTarget = target.slug;
    const planningRoot = mkdtempSync(join(tmpdir(), `harvey-cache-preflight-${target.slug}-`));
    try {
      const prepared = prepareCurrentMechanicalTarget({ target, checkoutDir: join(planningRoot, "checkout"), preparedDir: join(planningRoot, "mechanical-prepared"), cloneCacheDir: process.env.HARVEY_CORPUS_CACHE_DIR });
      const targetPhaseCacheDir = join(phaseCacheDir!, `shard${corpusCacheNamespaceForTarget(EXTERNAL_CORPUS.map((entry) => entry.slug), target.slug)}`);
      const plan = targetMechanicalPlan(target, prepared, targetPhaseCacheDir);
      coldMechanicalBindings.set(target.slug, assertCorpusCachePreflight(target.slug, mechanicalSeedReadiness(prepared, plan.phaseCache!)));
      if (!install) {
        const seeds = rootScannerOptions({ targetDir: plan.scanDir, targetRevision: target.commit, targetTree: plan.targetTreeIdentity, cacheDir: targetPhaseCacheDir, records: [] }).flatMap(inspectScannerSeed);
        if (seeds.length > 0) assertCorpusCachePreflight(target.slug, seeds);
      }
      console.error(`  ${target.slug}: mechanical/family seed identities ready${install ? "; eligible scanner identities require real dependency preparation and are checked before that target scans" : "; eligible source-scanner seeds checked"}`);
    } finally {
      rmSync(planningRoot, { recursive: true, force: true });
    }
  }
}

let pinSetupFailure: CorpusCloneError | undefined;
for (const target of targets) {
  const targetRoot = mkdtempSync(join(tmpdir(), `harvey-${target.slug}-`));
  const dir = join(targetRoot, "checkout");
  const preparedDir = join(targetRoot, "mechanical-prepared");
  console.error(`\n=== ${target.slug} (${target.repo} @ ${target.commit.slice(0, 8)}) ===`);
  // #1586: the shard weights in corpus-shards.ts are an estimate derived once, from banner
  // intervals in one run's log. Printing each target's real elapsed time means any run re-measures
  // them directly, so a weight that has gone stale is visible rather than inferred.
  const startedAt = Date.now();
  if (advisoryObservation) {
    advisoryObservation.targets[target.slug] = {
      slug: target.slug,
      repo: target.repo,
      pin: target.commit,
      startedAt: new Date(startedAt).toISOString(),
      status: "started",
    };
    persistAdvisoryObservation();
  }
  phaseTarget = target.slug;
  phaseSeconds[target.slug] = {};
  const targetPhaseCacheDir = phaseCacheDir
    ? join(phaseCacheDir, `shard${corpusCacheNamespaceForTarget(EXTERNAL_CORPUS.map((entry) => entry.slug), target.slug)}`)
    : undefined;
  const dependencyPreparations: DependencyPreparationResult[] = [];
  dependencyPreparationsBySlug[target.slug] = dependencyPreparations;
  try {
    // One authoritative preparation boundary for hosted scoring and the independent replay: exact
    // pin, remove declared reference subtrees, then capture before dependency installation can
    // mutate manifests or filesystem scope. Mechanical reads the immutable prepared copy; every
    // installable M4-M10 consumer below reads the equal manifest-pruned mutable scanDir.
    let prepared: PreparedMechanicalTarget | undefined;
    timed("clone", () => {
      prepared = prepareCurrentMechanicalTarget({
        target,
        checkoutDir: dir,
        preparedDir,
        cloneCacheDir: process.env.HARVEY_CORPUS_CACHE_DIR,
      });
    });
    const { targetTreeIdentity, scanDir, snapshot, deterministicSnapshot, registryIntegrity, skipNetworkChecks, secretCandidateIdentity, currentPlan, phaseCache } = targetMechanicalPlan(target, prepared!, targetPhaseCacheDir);
    if (advisoryObservation && snapshot) {
      advisoryObservation.targets[target.slug]!.snapshot = {
        artifactSha256: snapshot.digest,
        capturedAt: snapshot.capturedAt,
        expiresAt: snapshot.expiresAt,
        osvScannerVersion: snapshot.osvScannerVersion,
      };
      persistAdvisoryObservation();
    }
    if (forceColdCache) {
      const binding = assertCorpusCachePreflight(target.slug, mechanicalSeedReadiness(prepared!, phaseCache!));
      if (binding !== coldMechanicalBindings.get(target.slug)) throw new Error(`${target.slug}: forced-cold mechanical/family plan changed after population preflight; keep the same immutable source, target, runtime/tools, mode and registry snapshot`);
    }
    const prepareDependencies = async (): Promise<DependencyPreparationResult | undefined> => {
      const preparation = install
        ? await timedAsync("install", () => installTargetDeps(scanDir, target.m8?.installFlags ?? [], {
          targetSlug: target.slug,
          targetRevision: target.commit,
          targetTree: targetTreeIdentity,
          sourceRoot: ".",
          installationPolicy: target.installationPolicy,
        }, targetPhaseCacheDir))
        : undefined;
      if (preparation) dependencyPreparations.push(preparation);
      return preparation;
    };
    let dependencyPreparation = forceColdCache ? await prepareDependencies() : undefined;
    const scannerRecords: CorpusScannerRecord[] = [];
    if (forceColdCache) {
      const seeds = rootScannerOptions({ targetDir: scanDir, targetRevision: target.commit, targetTree: targetTreeIdentity, cacheDir: targetPhaseCacheDir, records: scannerRecords, dependencyPreparation }).flatMap(inspectScannerSeed);
      if (seeds.length > 0) assertCorpusCachePreflight(target.slug, seeds);
    }
    const mechanicalRun = !m8 ? await runMechanicalScanDetailed({
      dir: preparedDir,
      skipNetworkChecks,
      skipBundleScan: true,
      advisorySnapshot: deterministicSnapshot,
      registryIntegrity: registryIntegrity?.source,
      advisoryParitySnapshot: externalStateMode === "live-verify" ? snapshot : undefined,
      advisoryFindingChangeDisposition: externalStateMode === "live-verify" ? "record" : "throw",
      onAdvisoryObservation: advisoryObservation ? (comparison) => {
        advisoryObservation.targets[target.slug] = {
          ...advisoryObservation.targets[target.slug]!,
          observedAt: new Date().toISOString(),
          status: comparison.status,
          comparison,
        };
        persistAdvisoryObservation();
        if (comparison.status === "finding-change") {
          advisoryFindingChanges.push({
            slug: target.slug,
            detail: `live OSV findings differ from committed snapshot ${snapshot!.digest} captured ${snapshot!.capturedAt}; ${comparison.semantic.added.length} added, ${comparison.semantic.removed.length} removed, ${comparison.semantic.changed.length} changed`,
          });
        }
      } : undefined,
      secretCandidateIdentity,
      // GitLab #2909: the corpus baselines were measured with every credential verified; the free scan's
      // found-not-tested rows would move them. Whether the corpus should stop testing connection credentials too
      // is GitLab #2912.
      secretVerificationTier: "paid",
      phaseCache,
    }) : undefined;
    if (mechanicalRun) {
      // #1655: scored below as drift; a pass that never ran would read as a detector regression.
      haltIfScannerDidNotRun(mechanicalRun.findings, "corpus-drift", target.slug);
      assertPreparedTargetUnchanged(prepared!);
      detectorRecordsBySlug[target.slug] = mechanicalRun.detectors;
      mechanicalContextBySlug[target.slug] = mechanicalRun.context;
      for (const phase of mechanicalRun.phases) {
        const name = `mechanical:${phase.phase}`;
        (phaseSeconds[phaseTarget] ??= {})[name] = ((phaseSeconds[phaseTarget] ??= {})[name] ?? 0) + phase.durationMs / 1000;
        console.error(`  ${target.slug}: PHASE ${phase.phase} ${(phase.durationMs / 1000).toFixed(1)}s — ${phase.cache}; ${phase.scope.unitsExamined} unit(s); ${phase.reason}`);
      }
      if (currentExecution) {
        if (!deterministicSnapshot || !secretCandidateIdentity) throw new Error(`${target.slug}: current readiness requires deterministic external-state receipts`);
        const semgrepOutcome = mechanicalRun.semgrepOutcome;
        if (!semgrepOutcome) throw new Error(`${target.slug}: current readiness requires an actual Semgrep semantic execution outcome receipt`);
        currentExecution.targets[target.slug] = {
          slug: target.slug,
          repo: target.repo,
          pin: target.commit,
          checkoutHead: prepared!.checkoutHead,
          checkoutTree: prepared!.checkoutTree,
          preparedTreeSha256: prepared!.preparedTreeSha256,
          gitVersion: currentGitVersion!,
          emptyGitlinks: prepared!.emptyGitlinks,
          preparation: CURRENT_MECHANICAL_PREPARATION,
          removedVendoredSubtrees: prepared!.removedVendoredSubtrees,
          captureBeforeInstall: true,
          installMutationAtCapture: false,
          skipBundleScan: true,
          bundleDigest: digestParts(["bundle-pinned-off-v1"]),
          advisorySha256: deterministicSnapshot.digest,
          advisoryVersion: deterministicSnapshot.osvScannerVersion,
          registryIntegritySha256: registryIntegrity!.digest,
          secretCandidateIdentity,
          findings: mechanicalRun.findings,
          producers: mechanicalRun.detectors,
          context: mechanicalRun.context,
          executionPlan: { ...currentPlan!.executionPlan, semgrep: semgrepOutcome },
          cachePolicy: currentPlan!.cachePolicy,
          semgrepDiagnostics: mechanicalRun.semgrepDiagnostics,
        };
      }
    }

    // The default path still installs after mechanical scanning. Forced-cold readiness needs the
    // real preparation receipt before deciding which scanner comparisons are eligible.
    if (!forceColdCache) dependencyPreparation = await prepareDependencies();

    // #300: M8 is scored as a mutation percentage, not a finding count, and only where the manifest
    // carries both a vendored config and a MutationBaseline. --m8 is an M8-ONLY pass: its job
    // (corpus-m8.yml) exists because mutation testing is minutes per target, and it deliberately
    // doesn't install the mechanical binaries the free-tier check below shells out to. Re-scoring
    // the source tier here would either duplicate corpus-drift.yml's work or fail on a missing
    // binary. Targets whose M8 is not-run keep their recorded reason; the zero-test targets are
    // scored by the source-tier pass below, where #224's finding IS the count.
    if (m8) {
      // Asked to mutation-score a target the manifest says isn't scoreable is not a silent no-op:
      // m8DriftRow records the reason and fails rather than exiting 0 having measured nothing (the
      // coverage guard — a job that scores nothing must not look green).
      rows.push(await m8DriftRow(target, (config) => runMutationScan(target.slug, scanDir, config, dependencyPreparation)));
      continue;
    }

    // Two scanners emit `M5 —` findings and they measure DIFFERENT things: quality-scan's knip
    // pass is dead code (unused files/exports), detect-static's slop pass is style (else-after-
    // return, single-call wrappers). #278 split the manifest's single M5 into M5-knip and
    // M5-slop, each with its own baseline, and scoreExternalBaseline's moduleMatches tells them
    // apart by taxonomy — so both scanners' output is scored now instead of filtering one out.
    // mutation-scan runs --detect-only (#470): this job provisions no Stryker, so it must only
    // ever contribute the suite-absent finding (#224/#252), never attempt a mutation run that
    // dies on a missing binary mid-corpus.
    let findings: Finding[] = [];
    for (const invocation of rootScannerOptions({ targetDir: scanDir, targetRevision: target.commit, targetTree: targetTreeIdentity, cacheDir: targetPhaseCacheDir, records: scannerRecords, dependencyPreparation })) {
      findings.push(...await timedAsync(invocation.script, () => runScanner(invocation)));
    }

    // #322: a per-module scan root — the module measures the subtree it needs (knip requires the
    // tree with the package.json), while every other module keeps the whole repo. The scoped
    // measurement REPLACES the whole-tree pass's M5-knip output (which for such a target is only
    // ever the #223 "did not run" sentinel from the root-level knip failure); the scored rows for
    // this target then carry the per-module scope so the difference is explicit.
    const m5Root = target.scanRoots?.["M5-knip"];
    if (m5Root) {
      const rootDir = join(scanDir, m5Root);
      if (!existsSync(rootDir)) {
        throw new Error(`${target.slug}: M5-knip scan root "${m5Root}" not found in the cloned tree — the manifest's scan root is stale`);
      }
      const scopedDependencyPreparation = install
        ? await timedAsync("install", () => installTargetDeps(rootDir, [], {
          targetSlug: target.slug,
          targetRevision: target.commit,
          targetTree: targetTreeIdentity,
          sourceRoot: m5Root,
          installationPolicy: target.installationPolicy,
        }, targetPhaseCacheDir))
        : undefined;
      if (scopedDependencyPreparation) dependencyPreparations.push(scopedDependencyPreparation);
      const scoped = (await timedAsync("quality-scan", () => runScanner({ script: "quality-scan", scanner: "quality-scan", scriptArgs: [rootDir], targetDir: rootDir, targetRevision: target.commit, targetTree: targetTreeIdentity, targetConfig: JSON.stringify({ root: m5Root, install }), records: scannerRecords, cacheDir: targetPhaseCacheDir, dependencyPreparation: scopedDependencyPreparation }))).filter((f) => moduleMatches(f.taxonomy, "M5-knip"));
      findings = [...findings.filter((f) => !moduleMatches(f.taxonomy, "M5-knip")), ...scoped];
    }
    assertCorpusScannerCacheVerification(scannerRecords, forceColdCache ? "verify" : "read-write");

    // #279: M10 over the target's own cloned migrations. A target with no schemaPath (boxyhq —
    // Prisma migrations this parser can't read) is skipped here and stays not-run in the manifest,
    // per the coverage guard. A schemaPath that doesn't resolve in the cloned tree is a stale
    // manifest entry, not an absent module — that throws rather than silently scoring 0.
    if (target.schemaPath) {
      const schemaPath = join(scanDir, target.schemaPath);
      if (!existsSync(schemaPath)) {
        throw new Error(`${target.slug}: schemaPath "${target.schemaPath}" not found in the cloned tree — the manifest's path is stale`);
      }
      // #894: a Prisma-path target declares a `schema.prisma` FILE, not a migrations dir — those
      // targets have no CREATE TABLE SQL for classifyMigrationSql to read, so they route through
      // #758's Prisma model/field classifier instead. Routed on the extension rather than a new
      // manifest field: the path already says which input it is.
      findings.push(...(target.schemaPath.endsWith(".prisma")
        ? m10FindingsFromPrismaSchema(readFileSync(schemaPath, "utf8"))
        : m10FindingsFromSchema(readMigrationSql(schemaPath))));
    }

    // GitLab #3705: one call adds what --scheduled scores, so src/scan/scheduled-only-baselines.test.ts can hold what --scheduled adds.
    const { scored, findings: kept, scheduledLine } = scoreTargetRun(target, findings, scoreExternalBaseline(target, findings), scheduled ? mechanicalRun! : undefined);
    findingsBySlug[target.slug] = kept;
    if (scheduledLine) console.error(scheduledLine);
    for (const row of scored) {
      rows.push({ slug: row.slug, check: `${row.module} baseline`, pass: row.pass, detail: row.detail, module: row.module });
    }

    // #470: this pass runs no Stryker, so a target whose M8 is a mutation baseline is not
    // scoreable here — that is a DEFERRAL to corpus-m8.yml, and it gets a row saying so. A
    // passing-but-explicit row, not a failure: the module's absence from the tally is the
    // silent-skip failure mode this job exists to prevent, and before this row the M8 step
    // crashed on "stryker binary not found" instead (issue #470).
    if (isMutationBaseline(target.modules.M8)) {
      rows.push({
        slug: target.slug,
        check: "M8 mutation baseline",
        pass: true,
        detail: "deferred — mutation scoring needs a provisioned Stryker install and is corpus-m8.yml's job (pnpm corpus-drift --m8); recorded here so the M8 mutation tier is never silently absent from this scorecard",
      });
    }

    // #321: the standard pass already re-attempted every source-tier module above. If a module the
    // manifest records as not-run nonetheless produced real findings, its reason has decayed — fail
    // loud so the stale excuse gets replaced by a baseline rather than silently costing coverage.
    for (const row of revalidateNotRunReasons(target, findings)) {
      rows.push({ slug: row.slug, check: `${row.module} not-run reason still valid`, pass: row.pass, detail: row.detail });
    }

    // #261: the free-tier invariant, scored against a REAL quick-scan of this pinned tree rather
    // than the synthetic findings #244 could only assert over.
    const expectation = FREE_TIER_EXPECTATIONS.find((e) => e.slug === target.slug);
    if (expectation) {
      const reportAt = Date.now();
      const report = buildQuickScanReport(mechanicalRun!.findings);
      (phaseSeconds[phaseTarget] ??= {})["free-tier report"] = (Date.now() - reportAt) / 1000;
      rows.push(...scoreFreeTierExpectation(expectation, report).map((r) => ({ slug: r.slug, check: `free tier: ${r.check}`, pass: r.pass, detail: r.detail })));
    }
  } catch (error) {
    if (advisoryObservation) {
      const current = advisoryObservation.targets[target.slug]!;
      advisoryObservation.targets[target.slug] = {
        ...current,
        observedAt: current.observedAt ?? new Date().toISOString(),
        status: current.status === "finding-change" ? "finding-change" : "failed",
        error: error instanceof Error ? error.message : String(error),
      };
      persistAdvisoryObservation();
    }
    // GitLab #1399: an unfetchable pin is a setup failure the operator reads as text; the run still
    // stops here (continuing past it is #1876), but without a Node stack trace.
    if (!(error instanceof CorpusCloneError)) throw error;
    pinSetupFailure = error;
  } finally {
    for (const preparation of dependencyPreparations) releaseCorpusDependencies(preparation, keep);
    const total = (Date.now() - startedAt) / 1000;
    const phases = phaseSeconds[target.slug] ?? {};
    const timedTotal = Object.values(phases).reduce((a, b) => a + b, 0);
    // "other" is every un-timed second inside the target's block — the M10 schema pass, the
    // scorers, the temp-dir teardown. Printed rather than dropped: a phase table whose parts do not
    // reconcile with the total is how "~79% scanning" becomes unfalsifiable.
    const parts = [...Object.entries(phases), ["other", total - timedTotal] as [string, number]]
      .filter(([, v]) => v >= 0.05)
      .sort((a, b) => b[1] - a[1])
      .map(([k, v]) => `${k} ${v.toFixed(1)}s`);
    console.error(`  ${target.slug}: ${Math.round(total)}s — ${parts.join(", ")}`);
    if (keep) console.error(`  (kept target workspace: ${targetRoot})`);
    else removeOrReport(targetRoot, `${target.slug}'s workspace`);
  }
  if (pinSetupFailure) break;
}
if (pinSetupFailure) {
  console.error(`\ncorpus-drift: ${pinSetupFailure.message}`);
  process.exit(1);
}

if (advisoryObservation) {
  const assessments = advisoryObservation.expectedTargets.map(({ slug }) => advisoryObservation.targets[slug]?.comparison?.assessment);
  advisoryObservation.populationComplete = advisoryObservation.expectedTargets.every(({ slug }) => ["equal", "metadata-only", "finding-change"].includes(advisoryObservation.targets[slug]?.status ?? "")) && assessments.every((assessment) => assessment?.equal);
  advisoryObservation.assessmentCoverage = {
    inventoryComplete: assessments.every((assessment) => assessment?.equal),
    assessed: assessments.filter((assessment) => assessment?.live.status === "assessed").length,
    partial: assessments.filter((assessment) => assessment?.live.status === "partial").length,
    notAssessed: assessments.filter((assessment) => assessment?.live.status === "not-assessed").length,
    notApplicable: assessments.filter((assessment) => assessment?.live.status === "not-applicable").length,
  };
  advisoryObservation.completedAt = new Date().toISOString();
  persistAdvisoryObservation();
}

for (const change of advisoryFindingChanges) rows.push({
  slug: change.slug,
  check: "live OSV advisory parity",
  pass: false,
  detail: change.detail,
});

if (!m8) {
  const missingMechanicalTargets = targets.map((target) => target.slug).filter((slug) => !(slug in detectorRecordsBySlug));
  if (missingMechanicalTargets.length > 0) {
    throw new Error(`runMechanicalScanDetailed population missing for pinned target(s): ${missingMechanicalTargets.join(", ")}`);
  }
}

// A target in FREE_TIER_EXPECTATIONS that never got scored (e.g. --target skipped it) must not
// read as a pass — the invariant is the product promise, so an unrun check is a failure. Keyed on
// the free-tier rows specifically, not on the slug: an M8 row for the same target is not evidence
// the free-tier check ran. --m8 is exempt because it is an M8-only pass that never claims to score
// the invariant; the weekly corpus-drift.yml is what holds that promise.
const freeTierScored = new Set(rows.filter((r) => r.check.startsWith("free tier: ")).map((r) => r.slug));
// #1586: scoped to the targets THIS run was asked to score, rather than to `--target` specifically.
// A `--shard` run owns a subset, and the targets it does not own are another shard's responsibility,
// not an unrun check — MEASURED on run 30591262412, where shards 2 and 3 correctly scored their own
// slices and then failed on the free-tier expectations belonging to shard 1. The guard is not
// weakened: the partition is asserted exhaustive, so every expectation is still checked by exactly
// one shard, and a target this run DID own but failed to score is still caught below.
// Scoping by slug is only safe because every free-tier expectation is guaranteed to name a real
// corpus target — one that did not would silently vanish under this rule instead of being flagged
// forever as unscored. external-corpus.ts throws at module load if that ever stops holding, so an
// orphaned expectation fails at import, before this line runs and before anything is cloned.
const scopedSlugs = new Set(targets.map((t) => t.slug));
const unscored = m8 ? [] : FREE_TIER_EXPECTATIONS.filter((e) => !freeTierScored.has(e.slug) && scopedSlugs.has(e.slug));

// #1574 criterion 1: the run's OWN per-phase split, rolled up across every target it scored. The
// figures #1574 was filed from ("~79% scanning", "clone ~4%") came from one 2026-07-28 run and were
// stated in the issue body, which is exactly the shape this repo treats as a claim about the past.
// This prints the current one every time, so the next optimisation argues with a number the run in
// front of it produced.
const rollup: Record<string, number> = {};
for (const phases of Object.values(phaseSeconds)) {
  for (const [phase, secs] of Object.entries(phases)) rollup[phase] = (rollup[phase] ?? 0) + secs;
}
const timedAll = Object.values(rollup).reduce((a, b) => a + b, 0);
if (timedAll > 0) {
  console.error(`\n──── where the time went (${targets.length} target(s), ${timedAll.toFixed(0)}s timed) ────`);
  for (const [phase, secs] of Object.entries(rollup).sort((a, b) => b[1] - a[1])) {
    console.error(`  ${phase.padEnd(22)} ${secs.toFixed(1).padStart(8)}s  ${((secs / timedAll) * 100).toFixed(1).padStart(5)}%`);
  }
  console.error("  (per-target lines above carry each target's own split, including its untimed `other`)");
}

console.error("\n──── corpus drift ────");
for (const r of rows) console.error(`  ${r.pass ? "✓" : "✗"} ${r.slug.padEnd(23)} ${r.check.padEnd(46)} ${r.detail}`);

// #1509's second-order defect: this job died in SETUP for days and read no differently from "ran and
// found no drift". Emitted HERE, after scoring, so only a run that got this far writes the receipt —
// and `rows.length === 0` throws rather than printing "✓ 0 checks pass" below.
recordMeasured("corpus-drift", rows.length, `baseline checks over ${targets.length} pinned target(s)`);

// #1564: `findings` alongside `rows` so THIS run's own --json output can serve as a
// FUTURE run's --baseline-findings — no separate artifact, no second scan, just the same data this
// run already computed, kept instead of discarded.
if (jsonOut) writeFileSync(jsonOut, `${JSON.stringify({
  rows,
  findings: findingsBySlug,
  dependencyPreparations: dependencyPreparationsBySlug,
  detectors: detectorRecordsBySlug,
  mechanicalContexts: mechanicalContextBySlug,
  ...(currentExecution ? { currentMechanicalExecution: currentExecution } : {}),
}, null, 2)}\n`);

// #1485 — the manifest's declared false-positive FLOORS, checked here as well as in the unit suite,
// because this is the job that watches the baselines move. A floor that starts producing graded rows
// is a negative control that has saturated: it can no longer fail in the direction it exists to fail
// in, and the drift row alone does not say so. The claim census is printed even on a pass — its net
// is a hand-written vocabulary (`FLOOR_CLAIM_PHRASES`), so it is a ratchet over the phrasings this
// repo has used, never a census of every floor a note might intend.
const floorClaims = floorClaimingNotes();
const floorBreaches = fpFloorViolations();
console.error(
  `\nFP-FLOOR CENSUS (#1485): ${floorClaims.length} note(s) claim a floor role — ` +
    `${floorClaims.length - FLOOR_CLAIM_TRIAGE.length} declared \`fpFloor\`, ${FLOOR_CLAIM_TRIAGE.length} triaged as something else. ` +
    `Vocabulary-bounded: a note inventing a new way to say "floor" is invisible to it.`,
);
for (const b of floorBreaches) console.error(`✗ SATURATED FLOOR ${b.slug} / ${b.module} — declared fpFloor, baseline carries ${b.counted} graded row(s)`);

const failed = rows.filter((r) => !r.pass);
if (corpusDriftExitCode(rows, unscored.length, floorBreaches.length) === 0) {
  if (cacheProducerJobId) {
    const ownership = corpusCacheOwnershipScope(EXTERNAL_CORPUS.map((target) => ({ ...target, installFlags: target.m8?.installFlags })), currentShard.index);
    writeCorpusCacheScoringReceipt(join(phaseCacheDir!, `shard${currentShard.index}`), {
      event: process.env.GITHUB_EVENT_NAME ?? "", ref: process.env.GITHUB_REF ?? "",
      runId: process.env.GITHUB_RUN_ID ?? "", runAttempt: process.env.GITHUB_RUN_ATTEMPT ?? "",
      headSha: process.env.GITHUB_SHA ?? "", runHeadSha: process.env.HARVEY_CORPUS_CACHE_RUN_HEAD_SHA ?? "", jobId: cacheProducerJobId,
      jobName: process.env.HARVEY_CORPUS_CACHE_JOB_NAME ?? "",
    }, ownership, JSON.parse(readFileSync(jsonOut!, "utf8")) as unknown);
  }
  console.error(`\n✓ ${rows.length} checks pass — every module reproduces its baseline and the free-tier invariant holds.`);
  process.exit(0);
}
// On by default, not behind a flag: the data is already in memory from this same run (`current`),
// costs nothing extra to print, and the reader who most needs the exact rows that moved is the one
// who did not know to ask for them (both 2026-07-30 incidents this exists for were resolved only by
// someone cloning the target and diffing by hand — 20+ minutes each).
//
// #1580: production and the schema-validated, always-red diagnostic replay share this exact
// reporter. The executable regression test therefore reaches the same failed-row loop without a
// live corpus scan or a route that can emit a forged green/liveness result.
reportFailedRows(failed, findingsBySlug, priorFindingsBySlug, baselineFindingsPath);
for (const e of unscored) console.error(`\n✗ NOT SCORED ${e.slug} / free-tier invariant — the check never ran, which is not a pass.`);
process.exit(1);
