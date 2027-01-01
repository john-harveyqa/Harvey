// Orchestrates the mechanical scan layer: secrets, dependency/framework CVEs, Semgrep
// footguns, supply chain, leftover-auth greps. Each sub-scanner shells out to its own CLI
// tool (see that module's header comment for install instructions) or walks the filesystem
// directly; this module runs them all and merges the resulting Finding[].
//
// CLI: `tools/harvey-tsx src/cli/scan.ts --mechanical --dir <path> [--bundle <path>]`

import { createHash } from "node:crypto";
import { basename, sep } from "node:path";
import { CONFIG_FILE, SOURCE_FILE } from "../detectors/load-sources.js";
import type { Finding } from "../findings.js";
import type { SecretVerificationTier } from "./secrets.js";
import { auditedFolderSpellings, resolveAuditedFolder, WITHHELD_LOCATION } from "./common.js";
import { assertOsvExecution, type OsvAssessment, type OsvExecutionReceipt, type OsvScanResult } from "./dependencies.js";
import { omitTooLongFolders } from "../fs-walk.js";
import { resolveScanScope } from "./scan-scope.js";
import type { TenancyOverride } from "./supabase-static.js";
import type { DependencyMap } from "./supply-chain.js";
import {
  canonicalizeCorpusOsvInput,
  compareCorpusAdvisoryState,
  CorpusAdvisoryFindingChangeError,
  type CorpusAdvisoryComparisonReceipt,
} from "../corpus-advisory-snapshot.js";
import {
  MECHANICAL_PHASES,
  assertMechanicalCacheVerification,
  executeMechanicalPhase,
  type MechanicalPhaseCacheOptions,
  type MechanicalPhaseRecord,
  type MechanicalPhaseValue,
} from "./mechanical-phase-cache.js";
import { MechanicalScanContext, type ContextAlias, type MechanicalContextMetrics } from "./mechanical-context.js";
import { runRegisteredMechanicalDetectors, type DetectorExecutionRecord } from "./mechanical-detector-registry.js";
import { supabaseSigns } from "./framework-detect.js";
import { treeSearchGaps } from "../workspaces.js";
import { runRegisteredConfigurationDetectors } from "./mechanical-configuration-registry.js";
import { lonePackageTree, provenEmptyLockfile, targetLockfileEntries } from "../sbom.js";
import { observeOsvInputs, runRegisteredDependencyDetectors } from "./mechanical-dependency-registry.js";
import { liveManifestAdvisorySource, type ManifestAdvisorySource } from "./manifest-osv.js";
import { liveRegistryIntegritySource, type RegistryIntegritySource } from "./registry-integrity.js";
import { runRegisteredSemgrepEngines } from "./mechanical-semgrep-registry.js";
import { runRegisteredSecretsEngines } from "./mechanical-secrets-registry.js";
import { runRegisteredNormalizationEngines } from "./mechanical-normalization-registry.js";
import { attachSourceExcerpts } from "./source-excerpt.js";
import { parseJsonObject } from "../workspaces.js";
import { MECHANICAL_REGISTRY, type MechanicalRegistryEntry } from "./mechanical-engine-registry.js";
import type { SemgrepDiagnosticEvidence, SemgrepExecutionOutcomeReceipt, SemgrepExecutionPlanReceipt } from "./semgrep-family-cache.js";
import { assertSemgrepRegistryExecution, bindSemgrepRegistryInput, type ValidatedSemgrepRegistryInput } from "../semgrep-registry-input.js";

interface PackageJson {
  dependencies?: DependencyMap;
  devDependencies?: DependencyMap;
}

interface MechanicalScanOptions {
  dir: string;
  bundleDir?: string; // .next/static after `next build`, if available — passed to the secret scan
  // Force the built-bundle secret pass to report NOT RUN instead of auto-detecting a bundle.
  //
  // WHY (found 2026-07-26 by the dry-run-drift gate failing on a correctly-regenerated artifact):
  // resolveBundleScan probes the ORIGINAL target dir, not the git-tracked scratch copy, so it finds
  // a gitignored .next/static when the developer happens to have run a build. For a real engagement
  // that is DESIRED — client-inlined secrets live in shipped JS, which is never committed. But it
  // makes the output depend on local build state, and dry-run/findings.json is committed and
  // contractually deterministic. Same class of uncontrolled input as the live npm-registry calls,
  // and handled the same way: the dry-run harness pins it off so SEC-BUNDLE-00 always emits, which
  // is also the honest report — the dry run genuinely does not scan a bundle.
  skipBundleScan?: boolean;
  // #280 — the same tenancy declaration detect-deeper.ts accepts at the connected tier
  // (--tenant-key/--tenant-mode), so the static RLS-tenancy inference can be told the app's
  // convention instead of only inferring it from the built-in candidate list.
  tenancyOverride?: TenancyOverride;
  // #267 — also run the M6 "looks hand-rolled" indicator detectors (Info-only, non-grading).
  // Opt-in: the free-report path (quick-scan) wants them; the calibration gate and the other
  // M1-scoring callers keep the M1-only default so their answer keys stay one-question keys.
  handrolledIndicators?: boolean;
  // Make no live npm-registry request: skip checkSlopsquat entirely and pin off
  // checkLicenseCompliance's registry FALLBACK (#1213 — that check classifies from the lockfile
  // with no network, so skipping the whole tier would hide a real copyleft detection rather than a
  // nondeterministic one). Default false (real engagements always run both in full). The
  // deterministic dry-run harness (src/cli/dry-run.ts) is the one caller that opts in: its
  // committed findings.json is supposed to be reproducible across machines, and a
  // registry-reachability dependency would let it drift on an offline/blipped CI run for reasons
  // that have nothing to do with the scanner's own code.
  skipNetworkChecks?: boolean;
  /** Refuse artifact publication after any failed required OSV call; retain static scope disclosures. */
  requireOsvExecution?: boolean;
  // GitLab #1503: where lockfile-less manifests' declared ranges get their OSV advisories. Default:
  // api.osv.dev live, or none at all under skipNetworkChecks (the population is then disclosed in
  // DEP-OSVQ-00). Deterministic callers pass a committed snapshot (snapshotManifestAdvisorySource).
  manifestAdvisories?: ManifestAdvisorySource;
  // GitLab #1544: where the npm registry's published dist.integrity comes from, which a lockfile
  // entry's integrity must equal for its OSV rows to reach high. Default: registry.npmjs.org live, or
  // none at all under skipNetworkChecks (every lockfile OSV row then stays review, saying why).
  // Deterministic callers pass a committed snapshot (committedRegistryIntegritySource).
  registryIntegrity?: RegistryIntegritySource;
  // #1300 / #126 option (2): guard helper names supplied per engagement, folded into the
  // route-noauth / authed-no-role-check clearance test alongside the ones discoverAuthGuards finds
  // in the target's own source (option (1)). #126 recommended both; PR #127 shipped neither.
  authGuards?: string[];
  /** A complete, validated six-pack snapshot selected by a deterministic caller. */
  semgrepRegistry?: ValidatedSemgrepRegistryInput;
  phaseCache?: MechanicalPhaseCacheOptions;
  /** An immutable OSV capture replayed instead of a live osv-scanner run. `execution` is the capture's
   *  own live-call receipt (GitLab #1036): with it, `requireOsvExecution` proves every selected
   *  lockfile's call completed at capture time; without it, that option refuses the replay. */
  advisorySnapshot?: { result: OsvScanResult; assessment: OsvAssessment; execution?: OsvExecutionReceipt; digest: string; capturedAt: string; expiresAt: string; osvScannerVersion: string };
  advisoryParitySnapshot?: { result: OsvScanResult; assessment: OsvAssessment; digest: string; capturedAt: string };
  advisoryFindingChangeDisposition?: "throw" | "record";
  onAdvisoryObservation?: (receipt: CorpusAdvisoryComparisonReceipt) => void;
  secretCandidateIdentity?: string;
  /** GitLab #2909: the engagement's tier for credential verification. Unset is the free scan: TruffleHog does not
   *  connect to hosts named in the scanned code, and reports what those detectors find as found, not tested. */
  secretVerificationTier?: SecretVerificationTier;
  /** GitLab#3921: mark a Semgrep row whose match is a credential the secret scan lists. quick-scan sets it for its
   *  count. Ignored with a phase cache: the secrets phase is never cached, so a cached Semgrep row must not depend on it. */
  markRepeatedCredentials?: boolean;
}

/** Input availability measured on the owned, filtered context; not a producer execution count. */
export interface MechanicalSourcePopulation {
  schema: 1;
  namespace: "mechanical-context/target-relative-posix-paths/v1";
  admitted: { files: number; pathsSha256: string };
  productJsTs: { files: number; pathsSha256: string };
  provenance: string;
  falsifier: string;
}

interface MechanicalScanResult {
  findings: Finding[];
  phases: MechanicalPhaseRecord[];
  detectors: DetectorExecutionRecord[];
  context: MechanicalContextMetrics;
  sourcePopulation: MechanicalSourcePopulation;
  /**
   * Target-relative paths this scan named in M1-UNREAD-00 (a directory with a trailing `/`), for a caller that reads
   * the original target afterwards and must leave the same paths out (GitLab #2218).
   */
  unreadablePaths: readonly string[];
  /** Secret findings whose scanner path fell outside every spelling of the audited folder and so read `(location outside the audited folder)` (GitLab#3145). */
  withheldLocations: number;
  /** Entries this scan named in M1-ALIAS-00 and files it named in M1-PATH-00, for the free scorecard's per-row notes (GitLab #2254). */
  unassessedAliases: readonly ContextAlias[];
  unadmittedPaths: readonly string[];
  semgrepDiagnostics: SemgrepDiagnosticEvidence;
  /** Compatibility success-only view; absent for a partial family outcome. */
  semgrepExecution?: SemgrepExecutionPlanReceipt;
  /** Complete family population, including explicit applicability assessments. */
  semgrepOutcome?: SemgrepExecutionOutcomeReceipt;
  advisoryObservation?: CorpusAdvisoryComparisonReceipt;
}

export interface MechanicalProducerPhaseOwnership {
  producer: string;
  phase: MechanicalRegistryEntry["phase"];
  order: number;
  module: MechanicalRegistryEntry["module"];
  registryFile: string;
}

export interface MechanicalCorpusOwnership {
  schema: 1;
  producers: readonly MechanicalProducerPhaseOwnership[];
}

/**
 * Project the live mechanical registries into their execution ownership census.
 * The optional registry is a pure seam for discovery/negative controls; production callers use
 * MECHANICAL_REGISTRY, whose entries are themselves assembled from every live phase registry.
 */
export function discoverMechanicalCorpusOwnership(
  registry: readonly Pick<MechanicalRegistryEntry, "id" | "phase" | "order" | "module" | "registryFile">[] = MECHANICAL_REGISTRY,
): MechanicalCorpusOwnership {
  return Object.freeze({
    schema: 1,
    producers: Object.freeze(registry.map((producer) => Object.freeze({
      producer: producer.id,
      phase: producer.phase,
      order: producer.order,
      module: producer.module,
      registryFile: producer.registryFile,
    }))),
  });
}

export async function runMechanicalScanDetailed(opts: MechanicalScanOptions): Promise<MechanicalScanResult> {
  const { dir: typedDir, bundleDir, tenancyOverride, handrolledIndicators, skipNetworkChecks, skipBundleScan, advisorySnapshot, advisoryParitySnapshot, secretCandidateIdentity, secretVerificationTier, semgrepRegistry } = opts;
  // GitLab#3163: one resolution of the audited folder, and every pass below reads its real path, never the typed string again.
  const folder = resolveAuditedFolder(typedDir);
  if ("refusal" in folder) throw new Error(folder.refusal);
  const dir = "real" in folder ? folder.real : typedDir;
  if (advisorySnapshot && !skipNetworkChecks) throw new Error("an immutable advisory snapshot requires skipNetworkChecks so live registry fallbacks cannot masquerade as deterministic input");

  // Scope the walk to what should actually be scanned (issue #101): git-tracked files only
  // when dir is a git repo (excludes .env.local, .claude/worktrees/, node_modules, .next —
  // whatever's untracked/gitignored — while keeping deliberately-committed fixtures), or a
  // hard exclude list for a non-git target (zip export). Every filesystem-walking tool below
  // gets the scoped copy; only the git-history secret pass needs the real `dir` (it clones
  // the actual .git, which the scoped copy doesn't have).
  const { scanDir, cleanup, gitRefusal, unassessedAliases, unfollowedLinks, unreadablePaths, wideDirectories, unreadConfigurations } = resolveScanScope(dir, { skipUnreadable: true, leaveOutWideDirectories: true });
  let ownedContext: MechanicalScanContext | undefined;
  let restoreListings: (() => void) | undefined;
  try {
    // GitLab#3276: searched in the audited folder, which the M1 coverage probe also searches; the copy leaves things out.
    ownedContext = new MechanicalScanContext(scanDir, { unassessedAliases, unfollowedLinks, unreadablePaths, wideDirectories, unreadConfigurations, supabaseSigns: supabaseSigns(dir), targetSearchGaps: treeSearchGaps(dir) });
    const context = ownedContext;
    // Only from here on: the context above has named each folder of the copy that is too long to open, and folders are all
    // this leaves out of later listings (GitLab #4106).
    restoreListings = omitTooLongFolders(scanDir);
    const population = (paths: readonly string[]) => {
      const canonical = [...new Set(paths.map((path) => path.split(sep).join("/")))].sort();
      return { files: canonical.length, pathsSha256: createHash("sha256").update(JSON.stringify(canonical)).digest("hex") };
    };
    const sourcePopulation: MechanicalSourcePopulation = {
      schema: 1,
      namespace: "mechanical-context/target-relative-posix-paths/v1",
      // The context's path inventory includes directories; match its regular-file predicate
      // without rewalking or restricting admission to the text/extension-specific inventories.
      admitted: population(context.paths.filter((path) => context.admittedFileSize(path) !== undefined)),
      productJsTs: population(context.productSourceFiles
        .filter((file) => SOURCE_FILE.test(file.path) && !CONFIG_FILE.test(basename(file.path)))
        .map((file) => file.path)),
      provenance: "MechanicalScanContext after resolveScanScope applied configured product boundaries and, for Git targets, Git-tracked membership; counts and SHA-256 identities describe sorted target-relative POSIX regular-file path arrays, including admitted file aliases and files reached through admitted directory aliases. Directory entries do not supply file units. Tests, generated files, and recognized configuration files do not supply the product JS/TS population.",
      falsifier: "Supply authored JS/TS product source admitted by configured source boundaries and Git-tracked membership when applicable, then rerun quick-scan and inspect the mechanical source-population receipt.",
    };
    const findings: Finding[] = [];
    const phases: MechanicalPhaseRecord[] = [];
    const allUnits = context.metrics().filesPresent;
    const sourceUnits = context.sourceFiles.length;
    const spellings = [...new Set([...auditedFolderSpellings(typedDir, scanDir), ...auditedFolderSpellings(dir, scanDir)])].sort((a, b) => b.length - a.length);
    const stablePaths = (rows: Finding[]): Finding[] => rows.map((row) => Object.fromEntries(
      Object.entries(row).map(([key, value]) => [key, typeof value === "string"
        ? spellings.reduce((text, spelling) => text.replaceAll(`${spelling}/`, "").replaceAll(spelling, "(repo-wide)"), value)
        : value]),
    ) as unknown as Finding);
    const runPhase = async (phase: Parameters<typeof executeMechanicalPhase>[0], inputUnits: number, execute: () => MechanicalPhaseValue | Promise<MechanicalPhaseValue>): Promise<MechanicalPhaseValue> => {
      const phaseCache = phase === "semgrep" && semgrepRegistry ? bindSemgrepRegistryInput(semgrepRegistry, opts.phaseCache) : opts.phaseCache;
      const record = await executeMechanicalPhase(phase, phaseCache, async () => {
        const value = await execute();
        if (inputUnits > 0) return { ...value, findings: stablePaths(value.findings) };
        const selected = value.producers?.flatMap((producer) => producer.examinedUnitIdentities) ?? [];
        const unitsExamined = new Set(selected.map(({ kind, identity }) => JSON.stringify([kind, identity]))).size;
        const scope = unitsExamined > 0
          ? {
              unitsExamined,
              description: `Exact producer-selected units by kind (${[...new Set(selected.map(({ kind }) => kind))].sort().join(", ")}); the phase's broad input population contained no units.`,
            }
          : {
              ...value.scope,
              unitsExamined: 0,
              notAssessed: {
                reason: `${phase} had no admitted input or producer-selected units to examine.`,
                provenance: "The phase's measured input population and exact per-producer examined-unit identities for this mechanical run.",
                falsifier: "Admit an applicable target input for this phase and rerun until a producer records actual examined-unit identities.",
              },
            };
        return { ...value, findings: stablePaths(value.findings), scope };
      }, { inputUnits });
      if (phase === "semgrep" && semgrepRegistry && record.evidence?.semgrepExecution) {
        assertSemgrepRegistryExecution(semgrepRegistry, record.evidence?.semgrepExecution as SemgrepExecutionOutcomeReceipt);
      }
      phases.push(record);
      return record;
    };

    // Secrets — source, git history, and built bundle (auto-detected .next/static or dist/, #588).
    const listedCredentials = opts.markRepeatedCredentials && !opts.phaseCache ? new Map<string, Set<string>>() : undefined;
    const countedCredentials = listedCredentials && new Map<string, Set<string>>();
    const secrets = await runPhase("secrets-history", allUnits, () => {
      const result = runRegisteredSecretsEngines({ originalDir: dir, scopeGitRefusal: gitRefusal, bundleDir, skipBundleScan, secretCandidateIdentity, secretVerificationTier, listedCredentials, countedCredentials, unitsExamined: allUnits, context });
      return { findings: result.findings, producers: result.records, scope: { unitsExamined: allUnits, description: secretCandidateIdentity
        ? `pinned working-tree secret candidates under identity ${secretCandidateIdentity}; provider verification belongs to the live lane`
        : "tracked source tree, pinned git history, and discovered built bundle" } };
    });
    findings.push(...secrets.findings);

    // Framework/dependency CVEs.
    const packageSource = context.sourceAndRootManifest.find((file) => file.path === "package.json");
    // #1681: a syntactically invalid root manifest is disclosed by the dependency phases
    // (DEP-OSV-00, the SBOM note); it must not abort the whole scan here.
    const pkg = packageSource ? (parseJsonObject(packageSource.text) as PackageJson | undefined) ?? null : null;
    // #1471 — the lockfile's RESOLVED version, when there is one. Passing the manifest's range
    // floor as if it were installed made "Installed next@14.2.5" a false claim on this repo's own
    // calibration target, whose lockfile resolves the patched 14.2.35.
    const dependencyStart = Date.now();
    const observedOsv = observeOsvInputs(context, advisorySnapshot, advisoryParitySnapshot);
    context.recordToolResult("osv", observedOsv);
    const osv = context.toolResult<typeof observedOsv>("osv")!;
    if (opts.requireOsvExecution) assertOsvExecution(osv.assessment, osv.execution);
    let advisoryObservation: CorpusAdvisoryComparisonReceipt | undefined;
    // GitLab #1036: a live run that did not complete can only be compared with a capture that did
    // not complete in the SAME way. A planted empty lockfile (targets/calibration/fixtures/
    // supported-app, 68ab18ab4) is a static input gap recorded identically on both sides and is not
    // drift; a live call that failed, or a gap the capture does not have, is, and stops the run
    // rather than being read as "no change".
    if (advisoryParitySnapshot && osv.failure) {
      const incomplete = (assessment: OsvAssessment): string[] => assessment.invocations
        .filter((invocation) => invocation.status !== "assessed")
        .map((invocation) => `${invocation.path} [${invocation.status}]${invocation.reason ? `: ${invocation.reason}` : ""}`)
        .sort();
      const live = incomplete(osv.assessment);
      const pinned = incomplete(advisoryParitySnapshot.assessment);
      if (JSON.stringify(live) !== JSON.stringify(pinned)) {
        throw new Error(`live OSV advisory verification did not complete: ${osv.failure}. The committed snapshot recorded ${pinned.length === 0 ? "no incomplete input" : `these incomplete inputs: ${pinned.join("; ")}`}; the live run's are: ${live.join("; ")}`);
      }
    }
    const parityLiveRaw = advisoryParitySnapshot ? canonicalizeCorpusOsvInput(osv.result) : undefined;
    const dependencyInput = {
      context,
      pkg,
      osv: parityLiveRaw ? { ...osv, result: parityLiveRaw } : osv,
      skipNetworkChecks,
      targetLockfiles: targetLockfileEntries(dir),
      targetLonePackage: lonePackageTree(dir),
      targetEmptyLockfile: provenEmptyLockfile(dir),
      manifestAdvisories: opts.manifestAdvisories ?? (skipNetworkChecks ? undefined : liveManifestAdvisorySource()),
      registryIntegrity: opts.registryIntegrity ?? (skipNetworkChecks ? undefined : liveRegistryIntegritySource()),
    };
    const earlyDependency = await runRegisteredDependencyDetectors(dependencyInput, "early");
    if (advisoryParitySnapshot) {
      const liveRaw = parityLiveRaw!;
      const snapshotRaw = canonicalizeCorpusOsvInput(advisoryParitySnapshot.result);
      const snapshotDependency = await runRegisteredDependencyDetectors({
        ...dependencyInput,
        osv: { result: snapshotRaw, assessment: advisoryParitySnapshot.assessment },
      }, "early");
      advisoryObservation = compareCorpusAdvisoryState({
        liveRaw,
        snapshotRaw,
        liveAssessment: osv.assessment,
        snapshotAssessment: advisoryParitySnapshot.assessment,
        liveFindings: earlyDependency.findingsByDetector["osv-advisories"] ?? [],
        snapshotFindings: snapshotDependency.findingsByDetector["osv-advisories"] ?? [],
      });
      opts.onAdvisoryObservation?.(advisoryObservation);
      if (advisoryObservation.status === "finding-change" && opts.advisoryFindingChangeDisposition !== "record") {
        throw new CorpusAdvisoryFindingChangeError(
          `live OSV findings differ from committed corpus snapshot ${advisoryParitySnapshot.digest} captured ${advisoryParitySnapshot.capturedAt}; scheduled freshness detected a delivered-finding change`,
          advisoryObservation,
        );
      }
    }
    const dependencyFindings = stablePaths(earlyDependency.findings);
    findings.push(...dependencyFindings);

    // Semgrep footguns + missing-CSP config check. #950 — a missing/crashing binary degrades to
    // the SEM-00 disclosure instead of an uncaught ENOENT (mirrors osv-scanner, #512).
    // #1066 — an in-repo `nosemgrep` marker still withholds its match from the finding list, but
    // the withheld matches are counted in SEM-SUPPRESS-00, and anything semgrep never analysed is
    // counted in SEM-SCOPE-00. A suppression the deliverable does not mention is one the audited
    // party made on the auditor's behalf.
    const semgrepPhase = await runPhase("semgrep", allUnits, async () => {
      const result = await runRegisteredSemgrepEngines({ context, phaseCache: opts.phaseCache, authGuards: opts.authGuards, semgrepRegistry, listedCredentials, countedCredentials, unitsExamined: allUnits });
      return {
        findings: result.findings,
        producers: result.records,
        evidence: { semgrepDiagnostics: result.diagnostics, ...(result.executionPlan ? { semgrepExecution: result.executionPlan } : {}) },
        scope: { unitsExamined: allUnits, description: "Semgrep registry/local rules plus CSP, hosting-header, and public-directory configuration checks" },
      };
    });
    // diff above can't catch it — and paths.skipped is a distinct silence again. Named here so
    findings.push(...semgrepPhase.findings);

    // #757 (part of #756): the Supabase-specific migration/RLS/PostgREST/edge-config detectors read
    // supabase/migrations, supabase/functions, and supabase/config.toml — a Prisma/Postgres app has
    // none of that DB-level RLS surface (all tenant isolation is app-layer, assessed by the
    // ORM-agnostic pg-idor/bola-owner/pg-response-exposure/service-role-literal passes below). On a
    // Prisma app, record that tier N/A by architecture instead of running detectors that can only
    // ever find nothing — an unstated absence of RLS reads as a clean bill of health (fail loud).
    // #869 extends the same routing to every other recognised non-Supabase layer: it has no
    // supabase/ surface either, and Harvey has no detector for its query shapes, so it gets a
    // named not-assessed row rather than silence.
    const configuration = await runPhase("configuration", allUnits, () => {
      const result = runRegisteredConfigurationDetectors({ context, tenancyOverride });
      return {
        findings: result.findings,
        producers: result.records,
        scope: { unitsExamined: allUnits, description: "architecture, migration/configuration, unsupported-language, infrastructure, and workflow-permission surfaces" },
      };
    });
    // GitLab #4138: in slices, because a spread of a very long list overflows the stack.
    for (let at = 0; at < configuration.findings.length; at += 10_000) findings.push(...configuration.findings.slice(at, at + 10_000));

    // premise, not the symptom: these names are not registry packages, so the registry cannot
    // #1351 — the resolved-tree half checkInstallScripts cannot see (a dependency's OWN install
    const supplyDependency = await runRegisteredDependencyDetectors({ ...dependencyInput, priorFindings: earlyDependency.findingsByDetector }, "supply");
    // The supply stage adds sentences to the early curated rows, and stablePaths gave the list copies of them.
    stablePaths(earlyDependency.findings).forEach((row, at) => Object.assign(dependencyFindings[at]!, row));
    const supplyFindings = stablePaths(supplyDependency.findings);
    dependencyFindings.push(...supplyFindings);
    findings.push(...supplyFindings);
    await runPhase("dependency-advisory", context.workspace.manifests.length, () => ({
      findings: dependencyFindings,
      producers: [...earlyDependency.records, ...supplyDependency.records],
      scope: { unitsExamined: context.workspace.manifests.length, description: advisorySnapshot
        ? `lockfiles/manifests against immutable OSV snapshot ${advisorySnapshot.digest} (${advisorySnapshot.osvScannerVersion}, captured ${advisorySnapshot.capturedAt}, expires ${advisorySnapshot.expiresAt}); live registry fallbacks disabled`
        : "lockfiles, resolved dependency tree, declared manifests, current OSV advisories, and live registry-backed checks" },
    }));
    phases[phases.length - 1]!.durationMs = Date.now() - dependencyStart;

    const structural = await runPhase("structural-ast", sourceUnits, () => {
      const registered = runRegisteredMechanicalDetectors(context, { handrolledIndicators });
      return { findings: registered.findings, producers: registered.records, scope: { unitsExamined: sourceUnits, description: "registry-owned source greps, dataflow, and structural/AST detectors over one immutable scan context" } };
    });
    findings.push(...structural.findings);
    // Normalization consumes findings only. Release the bounded raw-AST working set at the real
    // consumer boundary rather than retaining it until report assembly and target cleanup.
    context.releaseAstWorkingSet();

    // #874 — rank the Dependency CVE rows by whether the package is actually imported here. Runs
    // LAST so it sees every CVE emitter's output (the Next EOL check, curated deps, OSV) in one pass.
    // Ordering + a per-row justification only: nothing here grades, and nothing sets
    // exploitabilityVerified (#213/#227 stands).
    const directDeps = new Set(Object.keys({ ...pkg?.dependencies, ...pkg?.devDependencies }));
    const normalized = await runPhase("normalization", findings.length, () => {
      const result = runRegisteredNormalizationEngines({ findings, readLockfile: (path) => context.readAdmittedText(path), sources: context.sourceFiles, directDeps });
      return {
        findings: result.findings,
        producers: result.records,
        scope: { unitsExamined: findings.length, description: "all phase findings composed, dependency reachability ranked, and CWE metadata enriched" },
      };
    });
    const recorded = new Set(phases.map((phase) => phase.phase));
    const missing = MECHANICAL_PHASES.filter((phase) => !recorded.has(phase));
    const duplicates = phases.map((phase) => phase.phase).filter((phase, index, all) => all.indexOf(phase) !== index);
    if (missing.length > 0 || duplicates.length > 0) {
      throw new Error(`mechanical phase accounting incomplete: missing [${missing.join(", ")}], duplicated [${duplicates.join(", ")}]`);
    }
    const detectorRecords = phases.flatMap((phase) => phase.producers ?? []);
    const expectedProducers = discoverMechanicalCorpusOwnership().producers.map((producer) => `${producer.phase}:${producer.producer}`);
    const actualProducers = detectorRecords.map((producer) => `${producer.phase}:${producer.detector}`);
    const missingProducers = expectedProducers.filter((identity) => !actualProducers.includes(identity));
    const extraProducers = actualProducers.filter((identity) => !expectedProducers.includes(identity));
    const duplicateProducers = actualProducers.filter((identity, index, all) => all.indexOf(identity) !== index);
    const mismatchedFindingCounts = phases.filter((phase) => (phase.producers ?? []).reduce((sum, producer) => sum + producer.findings, 0) !== phase.findings.length)
      .map((phase) => `${phase.phase}=${(phase.producers ?? []).reduce((sum, producer) => sum + producer.findings, 0)}/${phase.findings.length}`);
    if (missingProducers.length > 0 || extraProducers.length > 0 || duplicateProducers.length > 0 || mismatchedFindingCounts.length > 0) {
      throw new Error(`mechanical producer accounting incomplete: missing [${missingProducers.join(", ")}], extra [${extraProducers.join(", ")}], duplicated [${[...new Set(duplicateProducers)].join(", ")}], finding-counts [${mismatchedFindingCounts.join(", ")}]`);
    }
    assertMechanicalCacheVerification(phases, opts.phaseCache);
    // #975 — declare each AST detector's CWE (semgrep rows already carry theirs from rule metadata).
    const semgrepDiagnostics = semgrepPhase.evidence?.semgrepDiagnostics;
    if (!semgrepDiagnostics) throw new Error("Semgrep phase did not retain complete diagnostic evidence");
    const semgrepOutcome = semgrepPhase.evidence?.semgrepExecution;
    const delivered = attachSourceExcerpts(normalized.findings, (path) => context.readAdmittedText(path), scanDir);
    return {
      // GitLab #1866: every finding located at a line carries a redacted excerpt read from the scan copy, and
      // one credential mask built from every producer's credential findings covers every excerpt and trace.
      findings: delivered,
      phases,
      detectors: detectorRecords,
      context: context.metrics(),
      sourcePopulation,
      unreadablePaths: context.unreadablePaths,
      withheldLocations: delivered.filter((row) => row.location.includes(WITHHELD_LOCATION)).length,
      unassessedAliases: context.unassessedAliases,
      unadmittedPaths: context.unadmittedPaths,
      semgrepDiagnostics,
      ...(semgrepOutcome ? { semgrepOutcome } : {}),
      ...(semgrepOutcome?.status === "succeeded" ? { semgrepExecution: semgrepOutcome } : {}),
      ...(advisoryObservation ? { advisoryObservation } : {}),
    };
  } finally {
    restoreListings?.();
    ownedContext?.dispose();
    cleanup();
  }
}

export async function runMechanicalScan(opts: MechanicalScanOptions): Promise<Finding[]> {
  return (await runMechanicalScanDetailed(opts)).findings;
}
