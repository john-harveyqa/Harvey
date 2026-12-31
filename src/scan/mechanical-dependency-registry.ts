import type { Finding } from "../findings.js";
import { realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, posix, sep } from "node:path";
import { dependencyRangeEdge, licenseCandidateIdentity, licenseScope, type DependencyRangeEdge, type LicenseScope } from "../sbom.js";
import { collectWorkspaceManifests } from "../workspaces.js";
import type { MechanicalScanContext } from "./mechanical-context.js";
import { rootIdSuffix, checkKnownDependencyCVEs, curatedDeclarations, curatedDeclarationDisclosure, sortByImporter, readLockfileImporters, type UnrecordedDeclaration, type WorkspaceNextDeclaration, curatedRowVersion, checkNextVersionCVEs, checkWorkspaceNextEol, workspaceNextDeclarations, curatedSourceDisclosure, nextEolSourceDisclosure, readCuratedSourceGaps, osvLockfileReader, osvUnavailableFinding, parseOsvFindings, resolvedTree, runOsvScanner, type OsvScanResult, type OsvAssessment, type OsvExecutionReceipt, type OsvInputInventory, type ResolvedTree, inventoryOsvInputs, lockfileSyncUnits, validateOsvAssessment, type LockfileSyncUnit } from "./dependencies.js";
import {
  checkDependencyInstallScripts,
  checkInstallScripts,
  checkKnownIoc,
  checkLicenseCompliance,
  checkLockfilePresence,
  checkLockfileSync, type JudgedSyncUnit,
  checkNonRegistryDependencies,
  checkSlopsquat,
  checkTyposquat,
  checkUnpinnedDependencies,
  NETWORK_SKIPPED_REASON,
  slopsquatCoverageFinding,
  supplyChainScopeFinding,
  type DependencyMap,
  type DeclaredDependency,
} from "./supply-chain.js";
import { producerAssurance, type MechanicalEngineEvidence } from "./mechanical-registry-assurance.js";
import {
  mechanicalExaminedUnitDigest,
  type MechanicalExaminedUnitIdentity,
  type MechanicalProducerRecord,
} from "./mechanical-phase-cache.js";
import { assertProducerTaxonomyOwnership } from "./mechanical-registry-contract.js";
import { LEGACY_ROOT_PREPARATIONS, LEGACY_ROOT_PRODUCERS } from "./mechanical-root-grants.js";
import { entryAnswer, syncVerdict, type ImporterDeclaration, type ImporterRecord, type LockfileImporters } from "./importer-declarations.js";
import type { CuratedSourceGap } from "./curated-source-gaps.js";
import semver from "semver";
import { checkManifestOsvAdvisories, lockfileLessManifests, type DeclaredManifest, type ManifestAdvisorySource } from "./manifest-osv.js";
import type { RegistryIntegritySource } from "./registry-integrity.js";

interface MechanicalPackageJson {
  dependencies?: DependencyMap;
  devDependencies?: DependencyMap;
}

interface DependencyInput {
  context: MechanicalScanContext;
  pkg: MechanicalPackageJson | null;
  osv: { result?: OsvScanResult; failure?: string; assessment?: OsvAssessment };
  skipNetworkChecks?: boolean;
  /** GitLab #1503: the OSV source for lockfile-less manifests — live in an engagement, a committed
   *  snapshot for deterministic callers, absent when the run makes no network requests. */
  manifestAdvisories?: ManifestAdvisorySource;
  /** GitLab #1544: the npm registry's published integrity, which a lockfile entry's must equal for its
   *  OSV rows to reach high — live in an engagement, a committed snapshot for deterministic callers,
   *  absent when the run makes no network requests (every lockfile OSV row then stays review). */
  registryIntegrity?: RegistryIntegritySource;
  /** GitLab#3216: what lstat finds under every lockfile name in the DELIVERED target (`targetLockfileEntries`). Only "none" lets a manifest-only license scope read "no lockfile was supplied"; absent, it never does. */
  targetLockfiles?: "none" | "present";
  /** GitLab#3278: `lonePackageTree` of the DELIVERED target. A manifest that declares no dependency reads "no lockfile was supplied" only when true. */
  targetLonePackage?: boolean;
  /** GitLab#3288: `provenEmptyLockfile` of the DELIVERED target. The scratch copy's empty lockfile reads as a complete inventory only when true. */
  targetEmptyLockfile?: boolean;
  /** Rows the "early" stage emitted, for "supply" producers that must not repeat them. */
  priorFindings?: Readonly<Record<string, Finding[]>>;
}

/** Bind live and replayed observations to the same prepared dependency population. */
export function observeOsvInputs(context: MechanicalScanContext, snapshot?: { result: OsvScanResult; assessment: OsvAssessment; execution?: OsvExecutionReceipt }, paritySnapshot?: { result: OsvScanResult; assessment: OsvAssessment }): { result: OsvScanResult; assessment: OsvAssessment; execution?: OsvExecutionReceipt; failure?: string } {
  return context.asPreparation("fn:observeOsvInputs", LEGACY_ROOT_PREPARATIONS.has("fn:observeOsvInputs"), () => {
    const scanDir = context.legacyAdapterRoot();
    const inventory = inventoryOsvInputs(scanDir, context.paths, unreadPaths(context));
    if (snapshot) validateOsvAssessment(snapshot.assessment, snapshot.result, inventory);
    if (paritySnapshot) validateOsvAssessment(paritySnapshot.assessment, paritySnapshot.result, inventory);
    return snapshot ?? runOsvScanner(scanDir, inventory);
  });
}

// The paths the scan could not read go to the inventory with the listing: a settings file among them may name a hook.
// A link beside a lockfile is among them by that folder's name, whatever name its own row has (GitLab #3908).
const unreadPaths = (context: MechanicalScanContext): string[] => [
  ...context.unadmittedPaths, ...context.unreadablePaths, ...context.unassessedAliases.map((alias) => alias.path),
  ...[...new Set([".", ...context.paths.filter((path) => posix.basename(path) === "pnpm-lock.yaml").map((path) => posix.dirname(path))])]
    .flatMap((folder) => context.unfollowedLinks?.below(folder, () => false).map((link) => link.path) ?? []),
];

// GitLab #1542: a dependency root other than the scanned root, which the curated producers check the
// same way they check the root. Two kinds, the same two the OSV passes examine: a nested lockfile
// osv-scanner assessed (its resolved population is the invocation's examined packages), and a nested
// lockfile-less manifest the declared-range OSV query reads. `manifest` is where its rows are located.
interface CuratedRoot {
  manifest: string;
  /** Declared specifiers (lockfile-less roots); empty for a lockfile root, whose tree is the population. */
  dependencies: Readonly<Record<string, string>>;
  tree?: ResolvedTree;
  /** A lockfile root's own `next` specifier, read from its manifest: the lockfile may record no copy of it. */
  declaredNext?: string;
  /** A lockfile root's own curated-package declarations (GitLab #3259): judged for a name its lockfile does not record. */
  declaredCurated?: Readonly<Record<string, string>>;
  /** A lockfile root's manifests, its own among them: which section declares a name decides how its lockfile is read. */
  ownManifests?: WorkspaceManifests;
  units: readonly MechanicalExaminedUnitIdentity[];
}

const OSV_PACKAGE = /^npm:((?:@[^/@]+\/)?[^@]+)@(.+)$/;

// The order collectDependencies (src/sbom.ts) tries the scanned root's lockfiles in; it uses the first one present.
const ROOT_LOCKFILES = ["package-lock.json", "pnpm-lock.yaml", "yarn.lock"] as const;
const lockfileUnits = (lockfiles: readonly string[]): { label: string }[] => lockfiles.map((label) => ({ label }));

// The `next` specifier a nested lockfile root's own manifest declares, in whichever section holds it, read from the manifests
// collectWorkspaceManifests lists for that root: the same list the supply-chain checks read, collected once per directory.
type NestedManifests = Map<string, WorkspaceManifests>;
function nestedManifestsAt(cache: NestedManifests, dir: string): WorkspaceManifests {
  const known = cache.get(dir);
  if (known) return known;
  const found = collectWorkspaceManifests(dir).manifests;
  cache.set(dir, found);
  return found;
}

function declaredNextOf(manifests: WorkspaceManifests, manifest: string): string | undefined {
  const own = manifests.find((candidate) => candidate.label === "package.json");
  if (!own) return undefined;
  const declaration = { ...own, label: manifest };
  return workspaceNextDeclarations([declaration])[0]?.specifier;
}

// The packages of the one lockfile the inventory selected, as the OSV identities an assessed one would list.
function unassessedPackages(dir: string, lockfile: string): string[] {
  const tree = resolvedTree(dir, lockfile);
  return tree ? [...tree.candidates].flatMap(([name, versions]) => versions.map((version) => `npm:${name}@${version}`)) : [];
}

// The tree of one named lockfile, whatever else sits beside it.
const selectedTree = (dir: string, lockfile: string): ResolvedTree | undefined => resolvedTree(dir, lockfile);

// 219-R1-2: also returns the manifests below the scanned root that no curated root and no root workspace member stands
// for: a nested lockfile root's workspace members, and a manifest whose only declarations are peers, which the OSV
// inventory reads as having no dependencies. Each carries its path from the scanned root as its label.
function nestedCuratedRoots(input: DependencyInput, inventory: OsvInputInventory, nestedManifests: NestedManifests, lockfileLess: DeclaredManifest[], workspaceLabels: ReadonlySet<string>): { roots: CuratedRoot[]; unrooted: { manifests: WorkspaceManifests; tree?: ResolvedTree }[]; unlistedMembers: string[] } {
  const manifestAt = (dir: string): string | undefined => {
    const path = dir === "." ? "package.json" : `${dir}/package.json`;
    return inventory.inputs.some((entry) => entry.path === path && entry.kind === "manifest") ? path : undefined;
  };
  // A lockfile in the scanned root's own directory is the root's (an alternate or the selected one);
  // the root call below covers it, as it did before #1542.
  // GitLab #2776: every selected nested lockfile is a root, whether or not OSV assessed it. The curated and supply-chain
  // checks read the lockfile and the manifests themselves, so an unavailable lookup, or a lockfile Harvey's own pre-check
  // keeps from osv-scanner, no longer leaves the root unexamined. An assessed lockfile keeps the packages OSV examined; an
  // unassessed one has the packages Harvey's own parse recorded for the selected lockfile in the inventory.
  const lockRoots = inventory.inputs.filter((entry) => entry.kind === "lockfile" && entry.disposition === "selected" && dirname(entry.path) !== ".").map((entry): CuratedRoot => {
    const invocation = input.osv.assessment?.invocations.find((candidate) => candidate.path === entry.path);
    // The packages of the lockfile the inventory selected, which is the one the examined units below name.
    const nestedDir = join(input.context.legacyAdapterRoot(), dirname(entry.path));
    const packages = invocation && invocation.status !== "not-assessed" ? invocation.examinedPackages : unassessedPackages(nestedDir, basename(entry.path));
    const versions = new Map<string, string>();
    const candidates = new Map<string, string[]>();
    for (const identity of packages) {
      const match = OSV_PACKAGE.exec(identity);
      if (!match) continue;
      if (!versions.has(match[1]!)) versions.set(match[1]!, match[2]!);
      const seen = candidates.get(match[1]!) ?? [];
      if (!seen.includes(match[2]!)) candidates.set(match[1]!, [...seen, match[2]!]);
    }
    const manifest = manifestAt(dirname(entry.path)) ?? entry.path;
    const own = nestedManifestsAt(nestedManifests, nestedDir);
    const declaredCurated = curatedDeclarations(own.find((candidate) => candidate.label === "package.json") ?? {});
    return {
      manifest,
      dependencies: {},
      declaredNext: declaredNextOf(own, manifest),
      declaredCurated,
      ownManifests: own,
      tree: { versions, candidates, source: entry.path },
      units: [
        ...packages.map((identity) => ({ producer: "curated-dependency-cves", kind: "resolved-dependency", identity: `${entry.path}#${identity}` })),
        ...Object.keys(declaredCurated).filter((name) => !candidates.has(name)).map((name) => ({ producer: "curated-dependency-cves", kind: "declared-dependency", identity: `${manifest}#${name}` })),
      ],
    };
  });
  const manifestRoots = lockfileLess.filter((manifest) => manifest.path !== "package.json" && !workspaceLabels.has(manifest.path) && !manifest.unreadable).map((manifest): CuratedRoot => {
    // lockfileLessManifests reads no peerDependencies, so the curated claims read the manifest itself (219-R1-2).
    const own = nestedManifestsAt(nestedManifests, join(input.context.legacyAdapterRoot(), dirname(manifest.path))).find((candidate) => candidate.label === "package.json");
    const declaredCurated = { ...curatedDeclarations(own ?? {}), ...manifest.dependencies };
    const names = new Set([...Object.keys(manifest.dependencies), ...Object.keys(declaredCurated)]);
    return {
      manifest: manifest.path,
      dependencies: manifest.dependencies,
      declaredNext: own ? declaredNextOf([own], manifest.path) : undefined,
      declaredCurated,
      units: [...names].map((name) => ({ producer: "curated-dependency-cves", kind: "declared-dependency", identity: `${manifest.path}#${name}` })),
    };
  });
  const roots = [...lockRoots, ...manifestRoots];
  const claimed = new Set([...workspaceLabels, ...roots.map((root) => root.manifest)]);
  const unclaimed = (dir: string): WorkspaceManifests => nestedManifestsAt(nestedManifests, join(input.context.legacyAdapterRoot(), dir))
    .map((manifest) => ({ ...manifest, label: posix.join(dir, manifest.label) }))
    .filter((manifest) => !claimed.has(manifest.label));
  const take = (manifests: WorkspaceManifests, tree?: ResolvedTree): { manifests: WorkspaceManifests; tree?: ResolvedTree } => {
    for (const manifest of manifests) claimed.add(manifest.label);
    return { manifests, ...(tree ? { tree } : {}) };
  };
  // The deepest lockfile root first: its install is the one that applies to a manifest two of them list.
  const depth = (root: CuratedRoot): number => root.tree!.source.split("/").length;
  const members = [...lockRoots].sort((a, b) => depth(b) - depth(a)).map((root) => take(unclaimed(dirname(root.tree!.source)), root.tree));
  const peerOnly = inventory.inputs.filter((entry) => entry.kind === "manifest" && entry.disposition === "not-applicable" && basename(entry.path) === "package.json" && entry.path !== "package.json")
    .map((entry) => take(unclaimed(dirname(entry.path)).filter((manifest) => manifest.label === entry.path)));
  // GitLab #3322: a manifest a lockfile covers that no workspace lists (a `pnpm-workspace.yaml` with no `packages`, a
  // folder that left the workspace) is judged against that lockfile's tree. Without this nothing reads it.
  const unlistedMembers: string[] = [];
  // The context's tree is the first lockfile by another precedence, so it serves only when it is the selected one.
  const selectedTrees = new Map<string, ResolvedTree | undefined>(lockRoots.map((root) => [root.tree!.source, root.tree]));
  const treeOf = (lockfile: string): ResolvedTree | undefined => {
    if (!selectedTrees.has(lockfile)) selectedTrees.set(lockfile, input.context.dependencyTree?.source === lockfile ? input.context.dependencyTree : selectedTree(join(input.context.legacyAdapterRoot(), dirname(lockfile)), basename(lockfile)));
    return selectedTrees.get(lockfile);
  };
  const outside = inventory.inputs.filter((entry) => entry.kind === "manifest" && entry.disposition === "covered" && basename(entry.path) === "package.json" && entry.path !== "package.json")
    .map((entry) => {
      const manifests = unclaimed(dirname(entry.path)).filter((manifest) => manifest.label === entry.path);
      if (!claimed.has(entry.path)) unlistedMembers.push(entry.path);
      return take(manifests, treeOf(entry.selectedBy!));
    });
  return { roots, unrooted: [...members, ...peerOnly, ...outside], unlistedMembers };
}

/** GitLab #3268: one manifest's curated declarations, sorted by what the lockfile covering it records for that manifest. */
interface CuratedPlan extends ReturnType<typeof sortByImporter> {
  manifest: string;
  tree?: ResolvedTree;
  /** Every curated declaration of the manifest, whatever it sorts into. */
  claimed: Readonly<Record<string, string>>;
}

interface DependencyState extends DependencyInput {
  emittedFindings: Record<string, Finding[]>;
  curatedRoots: CuratedRoot[];
  /** GitLab #3259: the curated-package declarations of the scanned root's manifest, of each workspace member, and of
   * manifests below the scanned root that no curated root stands for (219-R1-2); then those of each nested root. */
  curatedPlans: CuratedPlan[];
  rootPlans: ReadonlyMap<CuratedRoot, CuratedPlan>;
  /** GitLab #3268: every declaration of next the end-of-life member check judges. */
  nextMembers: WorkspaceNextDeclaration[];
  /** The scanned root's own next is one its lockfile records copies of next for, but none for the root. */
  rootNextUnrecorded: boolean;
  /** The resolved tree each curated row was matched against, for the OSV representative match. */
  curatedTrees: Map<Finding, ResolvedTree | undefined>;
  declared: DeclaredDependency[];
  rangeDeclarations: DeclaredDependency[];
  declaredNames: string[];
  workspaceInternalNames: string[];
  allNames: string[];
  license: ReturnType<typeof licenseScope>;
  lockfileLess: { manifests: DeclaredManifest[]; units: { manifest: string; name: string }[] };
  advisoryTargets: { manifests: DeclaredManifest[]; units: { manifest: string; name: string }[] };
  leftOutManifests: number;
  /** GitLab #1719: every direct dependency of a lockfile-covered manifest, and whether that lockfile records it. */
  lockfileSync: JudgedSyncUnit[];
  /** GitLab #1625: the supply-chain populations of every nested dependency root (built for the "supply" stage only). */
  nestedSupply: NestedSupply[];
  /** GitLab #2672: installed copies of a curated package or next that a lockfile records without a comparable version ("early" stage only). */
  sourceGaps: CuratedSourceGap[];
  /** The lockfiles read for them, as examined units of both curated producers ("early" stage only). */
  sourceLockfiles: string[];
}

interface DependencyDetectorDefinition {
  id: string;
  order: number;
  module: "M1";
  phase: "dependency-advisory";
  stage: "early" | "supply";
  implementation: { file: string; exportName: string };
  additionalImplementations?: readonly { file: string; exportName: string }[];
  taxonomies: readonly string[];
  applicableFiles: { description: string; select: (state: DependencyState) => readonly unknown[] };
  countExaminedUnits: (state: DependencyState, selected: readonly unknown[]) => number;
  examinedUnitIdentities: (state: DependencyState, selected: readonly unknown[]) => MechanicalExaminedUnitIdentity[];
  prerequisites: readonly string[];
  fallback: string;
  positiveFixture: MechanicalEngineEvidence;
  benignTwin: MechanicalEngineEvidence;
  conservation: MechanicalEngineEvidence;
  corpus: MechanicalEngineEvidence;
  cadence: MechanicalEngineEvidence;
  enabled?: (state: DependencyState) => boolean;
  invoke: (state: DependencyState) => Finding[] | Promise<Finding[]>;
  /** The disclosure the runner delivers in place of this producer's rows when its examined population repeats a unit (GitLab #2770). */
  unassessedRows: (repeatedCount: number) => Finding[];
}

// GitLab #1719: lockfile-sync lives in supply-chain.ts, but its fixtures are in src/scan/lockfile-sync.test.ts.
const fixtureFor = (file: string, id: string): string => id === "lockfile-sync" ? "src/scan/lockfile-sync.test.ts" : file === "src/scan/dependencies.ts" ? "src/scan/dependencies.test.ts"
  : file === "src/scan/manifest-osv.ts" ? "src/scan/manifest-osv.test.ts" : "src/scan/supply-chain.test.ts";

function definition(input: Pick<DependencyDetectorDefinition, "id" | "order" | "implementation" | "taxonomies" | "applicableFiles" | "invoke"> & Partial<DependencyDetectorDefinition>): DependencyDetectorDefinition {
  return Object.freeze({
    module: "M1", phase: "dependency-advisory", stage: "supply",
    countExaminedUnits: (_state, selected) => selected.length,
    examinedUnitIdentities: (_state: DependencyState, selected: readonly unknown[]) => dependencyExaminedUnits(input.id, selected),
    prerequisites: Object.freeze([]), fallback: "An unavailable external source emits a named disclosure; manifest-only and lockfile-only bounds remain explicit.",
    unassessedRows: (repeatedCount: number): Finding[] => [duplicateUnitDisclosure(input.id, repeatedCount)],
    ...producerAssurance(input.id, input.implementation, fixtureFor(input.implementation.file, input.id)),
    ...input,
  } as DependencyDetectorDefinition);
}

// GitLab #1625: units of a nested dependency root, carried as ready identities (keyed by that root) so
// two roots declaring the same name stay two examined units.
const nestedNameUnits = (producer: string, nested: readonly NestedSupply[]): MechanicalExaminedUnitIdentity[] =>
  nested.flatMap((root) => root.allNames.map((name) => ({ producer, kind: "dependency-name", identity: `${root.manifest}#${name}` })));
const nestedResolvedUnits = (producer: string, nested: readonly NestedSupply[]): MechanicalExaminedUnitIdentity[] =>
  nested.flatMap((root) => root.license.candidates.map((candidate) => ({ producer, kind: "resolved-dependency", identity: `${root.manifest}#${licenseCandidateIdentity(candidate)}` })));
const readyIdentities = (producer: string) => (_state: DependencyState, selected: readonly unknown[]): MechanicalExaminedUnitIdentity[] =>
  selected.flatMap((value) => value && typeof value === "object" && "producer" in value ? [value as MechanicalExaminedUnitIdentity] : dependencyExaminedUnits(producer, [value]));
const anyRoot = ({ pkg, nestedSupply }: DependencyState): boolean => Boolean(pkg) || nestedSupply.length > 0;

const population = (description: string, select: (state: DependencyState) => readonly unknown[]): DependencyDetectorDefinition["applicableFiles"] => ({ description, select });
const manifests = population("root and declared workspace package manifests, and every nested dependency root's", ({ context, nestedSupply }) => [...context.workspace.manifests, ...nestedSupply.flatMap((root) => root.manifests)]);
const declaredRanges = population("root/workspace manifest declarations and admitted npm lockfile declaration edges, per dependency root", ({ rangeDeclarations, nestedSupply }) => [...rangeDeclarations, ...nestedSupply.flatMap((root) => root.rangeDeclarations)]);
const resolvedDependencies = population("resolved lockfile dependency candidates", ({ license }) => license.candidates);

function targetPathExaminedUnits(producer: string, paths: readonly string[]): MechanicalExaminedUnitIdentity[] {
  return paths.map((identity) => ({ producer, kind: "target-path", identity }));
}

function semanticExaminedUnits(producer: string, kind: string, identities: readonly string[]): MechanicalExaminedUnitIdentity[] {
  return identities.map((identity) => ({ producer, kind, identity }));
}

function receiptRecord(input: Omit<MechanicalProducerRecord, "unitsExamined">): MechanicalProducerRecord {
  return { ...input, unitsExamined: input.examinedUnitIdentities.length };
}

// GitLab #2770: the phase receipt refuses a producer that names one unit twice, and that refusal used to discard
// every producer's rows with it. A producer whose own population repeats a unit is disclosed as not assessed
// instead, and the others deliver.
function repeatedUnits(units: readonly MechanicalExaminedUnitIdentity[]): string[] {
  const seen = new Set<string>();
  const repeated = new Set<string>();
  for (const unit of units) {
    const key = JSON.stringify([unit.kind, unit.identity]);
    if (seen.has(key)) repeated.add(`${unit.kind} ${unit.identity.length > 90 ? `${unit.identity.slice(0, 90)}…` : unit.identity}`);
    seen.add(key);
  }
  return [...repeated];
}

// The row names the producer and counts the repeated units and quotes none of them: the unit names come from the target's manifests.
function duplicateUnitDisclosure(detector: string, repeatedCount: number): Finding {
  return {
    id: `SUP-SCOPE-01#${detector}`,
    title: `Dependency check ${detector} was not assessed: its examined population named ${repeatedCount} unit${repeatedCount === 1 ? "" : "s"} twice`,
    taxonomy: "Coverage — supply-chain check scope",
    // Emitted only for a producer whose population repeated a unit, so none of its rows were produced (GitLab#3043).
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    evidence: `The ${detector} producer selected a population in which ${repeatedCount} unit${repeatedCount === 1 ? " appears" : "s appear"} more than once. Its rows were not produced, because a population that counts a unit twice cannot show what was examined. Every other dependency producer delivered its rows. MEASURED at the dependency registry boundary; falsifier: re-run the scan and read this producer's receipt, which names each examined unit once when the row is gone.`,
    impact: "No finding from this check is delivered for this target, so the absence of its findings is a disclosed gap, NOT a verdict that the dependencies it examines are clean.",
    fix: "Report this row with the target's manifest layout; the producer's unit selection repeats a manifest or dependency.",
    severity: "Info",
    confidence: "N/A",
    category: "Supply chain",
    status: "Open",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  };
}

function dependencyExaminedUnits(producer: string, selected: readonly unknown[]): MechanicalExaminedUnitIdentity[] {
  return selected.flatMap((value): MechanicalExaminedUnitIdentity[] => {
    if (typeof value === "string") return semanticExaminedUnits(producer, "dependency-name", [value]);
    if (!value || typeof value !== "object") throw new Error(`${producer}: dependency selector returned a unit with no stable semantic identity`);
    if ("label" in value && typeof value.label === "string") return targetPathExaminedUnits(producer, [value.label]);
    if ("edge" in value && value.edge && typeof value.edge === "object" && "identity" in value.edge && typeof value.edge.identity === "string") {
      return semanticExaminedUnits(producer, "declared-dependency", [value.edge.identity]);
    }
    if ("manifest" in value && typeof value.manifest === "string" && "name" in value && typeof value.name === "string") {
      return semanticExaminedUnits(producer, "declared-dependency", [`${value.manifest}#${value.name}`]);
    }
    if ("name" in value && typeof value.name === "string") {
      const localCandidate = "localMetadata" in value && value.localMetadata && typeof value.localMetadata === "object" &&
        "manifest" in value.localMetadata && typeof value.localMetadata.manifest === "string";
      const unresolvedCandidate = "unresolvedAlias" in value && value.unresolvedAlias && typeof value.unresolvedAlias === "object" &&
        "declared" in value.unresolvedAlias && typeof value.unresolvedAlias.declared === "string";
      if (localCandidate || unresolvedCandidate) {
        return semanticExaminedUnits(producer, "resolved-dependency", [licenseCandidateIdentity(value as Parameters<typeof licenseCandidateIdentity>[0])]);
      }
      const version = "version" in value && typeof value.version === "string" ? value.version : "unresolved";
      return semanticExaminedUnits(producer, "resolved-dependency", [`${value.name}@${version}`]);
    }
    throw new Error(`${producer}: dependency selector returned a unit with no stable semantic identity`);
  });
}

type WorkspaceManifests = MechanicalScanContext["workspace"]["manifests"];

// The declared and resolved populations the supply-chain producers read, built the same way for the
// scanned root and for each nested dependency root.
function supplyPopulation(manifests: WorkspaceManifests, license: LicenseScope, hasPackage: boolean) {
  const declared = hasPackage ? manifests.flatMap((manifest) =>
    (["dependencies", "devDependencies", "optionalDependencies"] as const).flatMap((section) => Object.entries(manifest[section] ?? {}).map(([name, range]) => ({
      manifest: manifest.label, name, range,
      edge: dependencyRangeEdge({ source: manifest.label, format: "package-json", sourceVersion: "unversioned",
        // A manifest's name is the client's JSON and may be any value (GitLab#3282); a non-string one is treated as absent.
        ownerPath: manifest.label, ownerName: typeof manifest.name === "string" ? manifest.name : manifest.label, name, range, section, direct: true }),
    })))) : [];
  const workspaceOwnNames = new Set(manifests.map((manifest) => manifest.name).filter((name): name is string => typeof name === "string"));
  const isWorkspaceInternal = (dependency: { name: string; range: string }): boolean =>
    workspaceOwnNames.has(dependency.name) || /^(workspace|link|portal):/.test(dependency.range.trim());
  const workspaceInternalNames = [...new Set(declared.filter(isWorkspaceInternal).map((dependency) => dependency.name))];
  const declaredNames = [...new Set(declared.filter((dependency) => !isWorkspaceInternal(dependency)).map((dependency) => dependency.name))];
  const manifestKeys = new Set(declared.map(({ edge }) => `${edge.ownerPath}\0${edge.section}\0${edge.name}`));
  const rangeDeclarations = [...declared, ...license.rangeScopes.flatMap((scope) => scope.edges
    .filter((edge) => !edge.direct || !manifestKeys.has(`${edge.ownerPath}\0${edge.section}\0${edge.name}`))
    .map((edge) => ({ manifest: edge.source, name: edge.name, range: edge.range, edge })))];
  const allNames = [...new Set([...declaredNames, ...license.candidates.map((candidate) => candidate.name)])];
  // GitLab #3259: each manifest is its own claim set for the curated check, peers included, with or without a root manifest.
  const curatedClaims = manifests.map((manifest) => ({ manifest: manifest.label, declarations: curatedDeclarations(manifest) }));
  return { declared, workspaceInternalNames, declaredNames, rangeDeclarations, allNames, curatedClaims };
}

// GitLab #1625: the supply-chain producers' view of one nested dependency root, read from that root's
// own directory the way the scanned root's is, with every path re-labelled relative to the scan.
interface NestedSupply {
  /** The nested root's package.json, relative to the scan; the key its row ids and locations carry. */
  manifest: string;
  manifests: WorkspaceManifests;
  license: LicenseScope;
  /** The resolved tree's source, relative to the scan. */
  source: string;
  declaredNames: string[];
  allNames: string[];
  rangeDeclarations: DeclaredDependency[];
}

function buildNestedSupply(input: DependencyInput, roots: readonly CuratedRoot[], rootLabels: ReadonlySet<string>, nestedManifests: NestedManifests): NestedSupply[] {
  // A root reached through a symlink that leaves the scan is the same shape workspace discovery refuses. The scan
  // scope's copy never holds such a link, so a scan does not reach this filter with one: M1-ALIAS-00
  // (path-identity-coverage) names it from the scope's own report (GitLab #1829). The filter keeps a context built
  // directly over an unscoped directory, as the snapshot CLIs and tests do, from reading outside its tree.
  const scanReal = realpathSync.native(input.context.legacyAdapterRoot());
  const contained = (manifest: string): boolean => {
    const real = realpathSync.native(join(input.context.legacyAdapterRoot(), dirname(manifest)));
    return real === scanReal || real.startsWith(`${scanReal}${sep}`);
  };
  const reachable = roots.filter((root) => contained(root.manifest));
  // One owner per manifest (GitLab #2770): a nested root that declares workspaces reads its members, and a member
  // no lockfile covers is also a root of its own, so the same manifest was read twice and its examined units
  // repeated. The root nearest the scan owns it, whatever order the roots arrive in, and a manifest the scanned
  // root's workspace holds was read with the root's.
  const claimed = new Set(rootLabels);
  const supplies = new Map<CuratedRoot, NestedSupply>();
  const depth = (root: CuratedRoot): number => dirname(root.manifest).split("/").length;
  for (const root of [...reachable].sort((a, b) => depth(a) - depth(b) || (a.manifest < b.manifest ? -1 : a.manifest > b.manifest ? 1 : 0))) {
    const prefix = dirname(root.manifest);
    const at = (path: string): string => posix.join(prefix, path);
    const dir = join(input.context.legacyAdapterRoot(), prefix);
    const manifests = nestedManifestsAt(nestedManifests, dir).map((manifest) => ({ ...manifest, label: at(manifest.label) })).filter((manifest) => !claimed.has(manifest.label));
    for (const manifest of manifests) claimed.add(manifest.label);
    const scope = licenseScope(dir, false); // a nested root is not a lone package
    delete scope.lockfileAbsent; // a nested root's lockfile is not read from the delivered target: main's class
    const relabel = (edge: DependencyRangeEdge): DependencyRangeEdge => dependencyRangeEdge({
      source: at(edge.source), format: edge.format, sourceVersion: edge.sourceVersion, ownerPath: edge.direct ? at(edge.ownerPath) : edge.ownerPath,
      ownerName: edge.ownerName, ...(edge.ownerVersion === undefined ? {} : { ownerVersion: edge.ownerVersion }), name: edge.name, range: edge.range, section: edge.section, direct: edge.direct,
    });
    const license: LicenseScope = { ...scope, rangeScopes: scope.rangeScopes.map((range) => ({ ...range, source: at(range.source), edges: range.edges.map(relabel) })) };
    const population = supplyPopulation(manifests, license, true);
    supplies.set(root, { manifest: root.manifest, manifests, license, source: scope.source === "(none)" ? root.manifest : at(scope.source), declaredNames: population.declaredNames, allNames: population.allNames, rangeDeclarations: population.rangeDeclarations });
  }
  return reachable.map((root) => supplies.get(root)!);
}

// 219-S1-1, GitLab #3268: a nested root's own package.json, or a member's, that could not be read is judged by nothing, so SUP-SCOPE-00 names it
// beside the scanned root's unreadable manifests.
const unreadableNestedManifests = (nested: readonly NestedSupply[]): string[] => nested
  .flatMap((root) => root.license.declaredFrom.unreadable.map((manifest) => posix.join(dirname(root.manifest), manifest)));

// GitLab #3279: lockfileSyncUnits asks whether a lockfile records a name. This asks, of the units it calls recorded,
// whether the declaring manifest's own entry lists the name at all. GitLab #3322: a name no package records can still
// be in a pnpm importer's entry (a `link:`, an override to one), so it is not drawn as having no entry.
function judgeByImporter(context: DependencyInput["context"], importers: ReturnType<typeof lockfileRecords>, inventory: OsvInputInventory, units: readonly LockfileSyncUnit[]): JudgedSyncUnit[] {
  const names = new Map(context.workspace.manifests.map((manifest) => [manifest.label, manifest.name]));
  const recorded = new Map(inventory.inputs.map((input) => [input.path, new Set([...(input.resolvedPackages ?? []), ...(input.unresolvedPackages ?? []), ...(input.workspacePackages ?? [])]
    .map((identity) => /^npm:((?:@[^/@]+\/)?[^@]+)@/.exec(identity)?.[1]))]));
  // The inventory's answer, so that the two steps share one.
  const hooked = (lockfile: string): boolean => inventory.inputs.some((input) => input.path === lockfile && input.hookMayApply === true);
  // A manifest the workspace reader did not list has no name here, so any `parent>name` override may be its own. A
  // quiet unit is asked with its own name, as the inventory asked when it counted the importer.
  const nameOf = (unit: LockfileSyncUnit): string | undefined => unit.quietWhenExplained ? unit.importerName : names.get(unit.manifest);
  const ask = (unit: LockfileSyncUnit, name: string): ImporterRecord => {
    const importerName = nameOf(unit);
    return importers({ source: unit.lockfile, candidates: new Map() }, unit.manifest, { name, specifiers: [unit.range], ...(optional.has(`${unit.manifest}#${unit.name}`) ? { optional: true as const } : {}), ...(importerName === undefined ? { anyParent: true as const } : { importerName }) });
  };
  const optional = new Set(units.filter((unit) => unit.section === "optionalDependencies").map((unit) => `${unit.manifest}#${unit.name}`));
  const heldAs = (unit: LockfileSyncUnit, jsr: string | undefined): string | undefined => {
    const real = /^npm:((?:@[^/@]+\/)?[^@]+)(?:@|$)/.exec(unit.range.trim())?.[1];
    return [real, jsr && `@jsr/${jsr.slice(1).replace("/", "__")}`].find((name) => name !== undefined && recorded.get(unit.lockfile)?.has(name));
  };
  const jsrOf = (unit: LockfileSyncUnit): string | undefined => /^jsr:(@[^/@]+\/[^@/]+)(?:@|$)/.exec(unit.range.trim())?.[1] ?? (/^jsr:/.test(unit.range.trim()) && unit.name.startsWith("@") ? unit.name : undefined);
  const elsewhere = (unit: LockfileSyncUnit): JudgedSyncUnit["elsewhere"] => {
    // An importer's entry may list a `jsr:` alias under either name, and a lockfile records it as @jsr/<scope>__<name>.
    const jsr = jsrOf(unit);
    let refusesFrozen = false;
    const unlisted = [unit.name, ...(jsr ? [jsr] : [])].every((name) => {
      const answer = ask(unit, name);
      if (answer.state !== "unrecorded" || answer.unlisted !== true) return false;
      refusesFrozen = answer.refusesFrozen === true;
      return true;
    });
    if (!unlisted || hooked(unit.lockfile)) return undefined;
    return { recordedAs: heldAs(unit, jsr) ?? unit.name, refusesFrozen };
  };
  const withElsewhere = (unit: LockfileSyncUnit): JudgedSyncUnit => {
    const found = unit.recorded ? elsewhere(unit) : undefined;
    return found ? { ...unit, elsewhere: found } : unit;
  };
  // Every section's range for one declaration: a package manager records one of them.
  const ranges = new Map<string, string[]>();
  for (const unit of units) ranges.set(`${unit.manifest}#${unit.name}`, [...(ranges.get(`${unit.manifest}#${unit.name}`) ?? []), unit.range]);
  // GitLab #3374: a pnpm declaration is judged by `syncVerdict`, the answer the inventory counted an importer by.
  return units.flatMap((unit): JudgedSyncUnit[] => {
    if (posix.basename(unit.lockfile) !== "pnpm-lock.yaml") return [withElsewhere(unit)];
    const said = entryAnswer({ recordFor: ({ name, specifiers, importerName, anyParent, optional }) => importers({ source: unit.lockfile, candidates: new Map() }, unit.manifest, { name, specifiers, ...(optional ? { optional } : {}), ...(anyParent ? { anyParent } : { importerName }) }) },
      { dir: "", name: unit.name, specifiers: ranges.get(`${unit.manifest}#${unit.name}`)!, importerName: nameOf(unit), optional: optional.has(`${unit.manifest}#${unit.name}`) });
    const verdict = syncVerdict(said, { hooked: hooked(unit.lockfile), compared: !unit.uncompared, recorded: unit.recorded, quiet: unit.quietWhenExplained === true });
    if (verdict === "left-out") return [{ ...unit, leftOut: true,  }];
    if (unit.uncompared) return [];
    if (verdict === "elsewhere") return [{ ...unit, elsewhere: { recordedAs: heldAs(unit, jsrOf(unit)) ?? unit.name, refusesFrozen: said.refusesFrozen } }];
    return [verdict === "drift" ? unit : { ...unit, recorded: true }];
  });
}

// A peer range longer than this is not parsed (242-S1-1: semver puts no bound of its own on one).
const PEER_RANGE_LIMIT = 1_024;

// Parsed once per declaration, then asked of every copy. Over the bound or unreadable admits none, so the declaration
// is named rather than dropped. A prerelease the range rejects is asked again as its release, so `>=15.6.0` admits
// 15.6.0-canary.3, as pnpm 11.18.0 does for a peer. A copy version that does not parse is not judged: it is admitted.
function peerAdmits(specifier: string): (version: string) => boolean {
  if (specifier.length > PEER_RANGE_LIMIT) return () => false;
  try {
    const range = new semver.Range(specifier, { includePrerelease: true });
    return (version) => {
      const copy = semver.parse(version);
      return copy === null || range.test(copy) || (copy.prerelease.length > 0 && range.test(`${copy.major}.${copy.minor}.${copy.patch}`));
    };
  } catch {
    return () => false;
  }
}

// pnpm can be set to record no peer at all, so "update the lockfile" alone may change nothing for one.
const PEER_REMEDY = "declare it in devDependencies as well and update the lockfile, so the lockfile records a version installed for this manifest";

function dependencyState(input: DependencyInput, stage: DependencyDetectorDefinition["stage"]): DependencyState {
  const workspace = input.context.workspace;
  const license = licenseScope(input.context.legacyAdapterRoot(), input.targetEmptyLockfile === true);
  // GitLab #3554: the copy scanned leaves out what could not be read, so its own search meets none of it.
  if (license.declaredFrom.treeSearch && input.context.targetSearchGaps) license.declaredFrom.searchGaps = input.context.targetSearchGaps;
  // "(none)" is the empty inventory: its flag rests on the whole tree, and the scratch copy leaves parts of the target out.
  if (input.targetLockfiles !== "none" || (license.source === "(none)" && input.targetLonePackage !== true)) delete license.lockfileAbsent;
  const { declared, workspaceInternalNames, declaredNames, rangeDeclarations, allNames, curatedClaims } = supplyPopulation(workspace.manifests, license, Boolean(input.pkg));
  const inventory = input.osv.assessment?.inventory ?? inventoryOsvInputs(input.context.legacyAdapterRoot(), input.context.paths, unreadPaths(input.context));
  const lockfileLess = lockfileLessManifests(input.context.legacyAdapterRoot(), inventory);
  const importers = lockfileRecords(input.context.legacyAdapterRoot());
  const lockfileSync = judgeByImporter(input.context, importers, inventory, lockfileSyncUnits(input.context.legacyAdapterRoot(), inventory));
  // GitLab #3374: what a covered manifest's lockfile entry leaves out is queried by declared range, as a manifest
  // with no lockfile is. Kept apart from `lockfileLess`, which also roots the curated and supply-chain checks.
  const leftOut = new Map(inventory.inputs.flatMap((entry) => entry.unlisted?.length ? [[entry.path, new Set(entry.unlisted)] as const] : []));
  for (const unit of lockfileSync.filter((each) => each.leftOut)) leftOut.set(unit.manifest, (leftOut.get(unit.manifest) ?? new Set()).add(unit.name));
  const targets = lockfileLessManifests(input.context.legacyAdapterRoot(), inventory, leftOut);
  // The advisory rows of a name the covering lockfile's settings name as removed or ignored say so.
  const advisoryTargets = { ...targets, manifests: targets.manifests.map((manifest) => {
    const lockfile = manifest.leftOut ? inventory.inputs.find((entry) => entry.path === manifest.path)?.selectedBy : undefined;
    return lockfile ? { ...manifest, namesAsRemoved: (name: string): boolean => importers.namesAsRemoved(lockfile, name) } : manifest;
  }) };
  const rootLabels = new Set(workspace.manifests.map((manifest) => manifest.label));
  const nestedManifests: NestedManifests = new Map();
  const { roots: curatedRoots, unrooted, unlistedMembers } = input.context.asPreparation("fn:nestedCuratedRoots", LEGACY_ROOT_PREPARATIONS.has("fn:nestedCuratedRoots"), () => nestedCuratedRoots(input, inventory, nestedManifests, lockfileLess.manifests, rootLabels));
  // The supply-chain checks read each unlisted member as they read a manifest with no lockfile.
  const nested = stage === "supply" ? input.context.asPreparation("fn:buildNestedSupply", LEGACY_ROOT_PREPARATIONS.has("fn:buildNestedSupply"), () => buildNestedSupply(input, [...curatedRoots, ...unlistedMembers.map((manifest) => ({ manifest, dependencies: {}, units: [] }))], rootLabels, nestedManifests)) : [];
  // The curated checks draw no row for a copy a lockfile records without a version, so each lockfile is read
  // for what it leaves out: the scanned root's (the first of the three kinds collectDependencies tries, whether
  // or not it yielded a component) and the lockfile OSV selected in every other directory. Each one read is an
  // examined unit of both producers.
  const prepared = new Set(input.context.paths);
  const rootLockfile = ROOT_LOCKFILES.find((file) => prepared.has(file));
  const { gaps: sourceGaps, read: sourceLockfiles } = stage === "early" ? readCuratedSourceGaps((path) => input.context.readAdmittedText(path), [
    ...(rootLockfile ? [rootLockfile] : []),
    ...inventory.inputs.filter((entry) => entry.kind === "lockfile" && entry.disposition === "selected" && dirname(entry.path) !== ".").map((entry) => entry.path),
  ]) : { gaps: [], read: [] };
  for (const manifest of unreadableNestedManifests(nested)) if (!license.declaredFrom.unreadable.includes(manifest)) license.declaredFrom.unreadable.push(manifest);
  // A member that is also a lockfile root is judged by that root's call, from its own lockfile.
  const owned = new Set(curatedRoots.map((root) => root.manifest));
  const tree = input.context.dependencyTree;
  // What the lockfile records for `name` as `label` declares it; nothing for a declaration only a peer section holds.
  const recordOf = (lock: ResolvedTree, manifest: string, manifests: WorkspaceManifests, label: string, name: string): ImporterRecord | undefined => {
    const own = manifests.find((candidate) => candidate.label === label);
    const specifiers = [own?.dependencies, own?.devDependencies, own?.optionalDependencies].flatMap((section) => (typeof section?.[name] === "string" ? [section[name]] : []));
    if (specifiers.length === 0 && own?.peerDependencies?.[name] !== undefined) return undefined;
    return importers(lock, manifest, { name, specifiers, ...(own?.name === undefined ? {} : { importerName: own.name }) });
  };
  // GitLab #3286: a declaration only a peer section holds, which this manifest's lockfile entry does not record and no
  // copy the lockfile records is in the range of. A range a recorded copy satisfies is an ordinary peer range.
  const peerGaps = (lock: ResolvedTree, manifest: string, manifests: WorkspaceManifests, label: string, declarations: Record<string, string>): CuratedPlan["unjudged"] =>
    Object.entries(declarations).flatMap(([name, specifier]) => {
      const own = manifests.find((candidate) => candidate.label === label);
      const copies = lock.candidates.get(name);
      // recordOf answers nothing for a peer-only declaration, and only for one.
      if (!copies || own?.peerDependencies?.[name] === undefined || recordOf(lock, manifest, manifests, label, name) !== undefined || copies.some(peerAdmits(specifier))) return [];
      const record = importers(lock, manifest, { name, specifiers: [specifier], ...(own.name === undefined ? {} : { importerName: own.name }) });
      if (record.state !== "unrecorded" && record.state !== "uncertain") return [];
      const gap = (why: string, remedy: string): CuratedPlan["unjudged"] => [{ manifest, lockfile: lock.source, name, specifier, why, remedy }];
      if (record.state === "unrecorded") return gap("does not record this declaration for this manifest", PEER_REMEDY);
      return record.unlisted ? gap("does not record this declaration for this manifest, and whether an override accounts for that was not established", PEER_REMEDY)
        : gap("records a different specifier for it, and whether an override accounts for that was not established", "change the declaration to the specifier the lockfile records for this manifest");
    });
  const plan = (manifests: WorkspaceManifests, manifest: string, declarations: Record<string, string>, lock: ResolvedTree | undefined, label = manifest, copiesDrawnHere = false): CuratedPlan => {
    const sorted = sortByImporter(declarations, lock, manifest, (name) => recordOf(lock!, manifest, manifests, label, name), copiesDrawnHere);
    return {
      manifest,
      claimed: declarations,
      ...(lock ? { tree: lock } : {}),
      ...sorted,
      unjudged: [...sorted.unjudged, ...(lock ? peerGaps(lock, manifest, manifests, label, declarations) : [])],
    };
  };
  const curatedPlans = [
    // The scanned root is judged against its own lockfile's copies; a member only for what that lockfile does not record for it.
    ...curatedClaims.filter((claim) => claim.manifest === "package.json" || !owned.has(claim.manifest)).map((claim) => plan(workspace.manifests, claim.manifest, claim.declarations, tree, claim.manifest, claim.manifest === "package.json")),
    ...unrooted.flatMap(({ manifests, tree: nestedTree }) => supplyPopulation(manifests, license, false).curatedClaims.map((claim) => plan(manifests, claim.manifest, claim.declarations, nestedTree))),
  ];
  const rootPlans = new Map(curatedRoots.map((root) => {
    return [root, plan(root.ownManifests ?? [], root.manifest, { ...(root.declaredCurated ?? root.dependencies) }, root.tree, "package.json", true)] as const;
  }));

  // GitLab #3268: the end-of-life declarations, each with what the lockfile covering it records for that manifest.
  const nextMember = (manifests: WorkspaceManifests, member: ReturnType<typeof workspaceNextDeclarations>[number], lock: ResolvedTree | undefined): WorkspaceNextDeclaration => {
    const importer = lock ? recordOf(lock, member.manifest, manifests, member.manifest, "next") : undefined;
    return { ...member, ...(importer ? { importer } : {}) };
  };
  // Read from the workspace's own copy of the root manifest, the one every other declaration here comes from.
  const rootManifest = workspace.manifests.find((manifest) => manifest.label === "package.json");
  const root = input.pkg ? rootManifest?.dependencies?.next ?? rootManifest?.devDependencies?.next : undefined;
  const rootCopies = tree?.candidates.get("next") ?? [];
  const rootNextUnrecorded = root !== undefined && tree !== undefined && recordOf(tree, "package.json", workspace.manifests, "package.json", "next")?.state === "unrecorded";
  // GitLab#3281: the root's next can be any JSON value. With no copy in the lockfile there is no version to judge, so
  // the member check names the manifest as not assessed.
  const declaredRootNext: unknown = input.pkg?.dependencies?.next ?? input.pkg?.devDependencies?.next;
  const rootNextNotAString = Boolean(declaredRootNext) && typeof declaredRootNext !== "string" && rootCopies.length === 0;
  const nextMembers: WorkspaceNextDeclaration[] = [
    ...(rootNextNotAString ? [{ manifest: "package.json", specifier: "a value that is not a string" }] : []),
    ...workspaceNextDeclarations(workspace.manifests).filter(notOwnedByCuratedRoot(curatedRoots)).map((member) => nextMember(workspace.manifests, member, tree)),
    ...(rootNextUnrecorded ? [{ manifest: "package.json", specifier: root, importer: { state: "unrecorded" as const }, ...(rootCopies.length > 0 ? { idSuffix: "#declared" } : {}) }] : []),
    ...unrooted.flatMap(({ manifests, tree: nestedTree }) => workspaceNextDeclarations(manifests).map((member) => nestedTree
      ? { ...nextMember(manifests, member, nestedTree), lock: { tree: nestedTree, rootJudgedCopies: nestedTree.candidates.has("next") } }
      : { ...member, unlocked: true as const })),
    ...curatedRoots.flatMap((nested): WorkspaceNextDeclaration[] => {
      const specifier = nested.dependencies.next ?? nested.declaredNext;
      if (specifier === undefined) return [];
      const locked = lockedNext(nested) !== undefined;
      if (!nested.tree) return [{ manifest: nested.manifest, specifier, unlocked: true as const }];
      const importer = recordOf(nested.tree, nested.manifest, nested.ownManifests ?? [], "package.json", "next");
      // A root whose lockfile records a copy is judged from the copies; its declaration adds a row only when unrecorded.
      if (locked && importer?.state !== "unrecorded") return [];
      return [{ manifest: nested.manifest, specifier, ...(importer ? { importer } : {}), lock: { tree: nested.tree, rootJudgedCopies: locked }, ...(locked ? { idSuffix: "#declared" } : {}) }];
    }),
  ];
  return { ...input, emittedFindings: {}, curatedRoots, curatedPlans, rootPlans, nextMembers, rootNextUnrecorded, curatedTrees: new Map(), declared, rangeDeclarations, declaredNames, workspaceInternalNames, allNames, license, lockfileLess, advisoryTargets, leftOutManifests: leftOut.size, lockfileSync,
    nestedSupply: nested, sourceGaps, sourceLockfiles };
}

// GitLab #3268: what each lockfile records per importer, read once per lockfile. `lock.source` is the lockfile's path
// from the scanned root, and a manifest's importer is its directory relative to the lockfile's.
function lockfileRecords(scanRoot: string): {
  (lock: Pick<ResolvedTree, "source" | "candidates">, manifest: string, declaration: Omit<ImporterDeclaration, "dir">): ImporterRecord;
  namesAsRemoved(lockfile: string, name: string): boolean;
} {
  const read = new Map<string, LockfileImporters>();
  const of = (lockfile: string): LockfileImporters => {
    let records = read.get(lockfile);
    if (!records) {
      records = readLockfileImporters(scanRoot, lockfile);
      read.set(lockfile, records);
    }
    return records;
  };
  const recordOf = (lock: Pick<ResolvedTree, "source" | "candidates">, manifest: string, declaration: Omit<ImporterDeclaration, "dir">): ImporterRecord => {
    // Reading a client's lockfile must never end the scan: a failure leaves the declaration named, not judged.
    try {
      const dir = posix.relative(posix.dirname(lock.source), posix.dirname(manifest));
      return of(lock.source).recordFor({ ...declaration, dir: dir === "." ? "" : dir }, lock.candidates.get(declaration.name) ?? []);
    } catch {
      return { state: "uncertain" };
    }
  };
  return Object.assign(recordOf, { namesAsRemoved: (lockfile: string, name: string): boolean => of(lockfile).namesAsRemoved?.(name) === true });
}

// The declared claims `supplyPopulation` does not list (it reads no peerDependencies, and nothing without a root manifest).
function unlistedDeclarationUnits(state: DependencyState): MechanicalExaminedUnitIdentity[] {
  const listed = new Set([...state.declared.map(({ manifest, name }) => `${manifest}#${name}`), ...state.curatedRoots.flatMap((root) => root.units.filter((unit) => unit.kind === "declared-dependency").map((unit) => unit.identity))]);
  const claims = [...state.curatedPlans, ...state.rootPlans.values()].flatMap(({ manifest, judge, declared, unjudged }) => [...Object.keys(judge), ...Object.keys(declared), ...unjudged.map((gap) => gap.name)].map((name) => `${manifest}#${name}`));
  // A nested root's `judge` names are its own units already.
  return [...new Set(claims)].filter((identity) => !listed.has(identity))
    .map((identity) => ({ producer: "curated-dependency-cves", kind: "declared-dependency", identity }));
}

// 219-R1-2: with no readable root manifest, the root lockfile's copies of next are still judged, located at the lockfile.
const unmanifestedNext = ({ pkg, context }: Pick<DependencyState, "pkg" | "context">): ResolvedTree | undefined =>
  !pkg && context.dependencyTree?.candidates.has("next") ? context.dependencyTree : undefined;

// The producers whose rows stand in for an OSV occurrence of the same advisory (curatedAdvisoryIds).
const CURATED_PRODUCERS = ["next-curated-cves", "curated-dependency-cves"] as const;

// A nested root's Next.js: its declared specifier, else the version its lockfile resolves (which checkNextVersionCVEs
// prefers over any specifier anyway), else the specifier its lockfile root's own manifest declares.
const lockedNext = (root: CuratedRoot): string | undefined => root.tree?.versions.get("next");
const nextOf = (root: CuratedRoot): string | undefined => root.dependencies.next ?? lockedNext(root) ?? root.declaredNext;

// GitLab #2771, #2777: a nested manifest whose next no lockfile records a copy of goes through the member check, so a
// specifier naming no version is disclosed by name there instead of drawing no row (`nextMembers`).

// GitLab #2689: a workspace member that is also a nested lockfile root is judged once, by the curated-root path,
// which reads the member's own lockfile (the install that applies); the member path judges the rest.
const notOwnedByCuratedRoot = (roots: readonly CuratedRoot[]) => (member: { manifest: string }): boolean => !roots.some((root) => root.manifest === member.manifest && nextOf(root) !== undefined);

export const DEPENDENCY_DETECTORS: readonly DependencyDetectorDefinition[] = Object.freeze([
  // GitLab #1542: both curated producers run on the scanned root AND on every nested dependency root
  // (nestedCuratedRoots), each row located at its own root. Before, a nested root got the OSV pass only,
  // so a nested jsonwebtoken drew OSV's Medium instead of Harvey's disclosed High re-rating.
  definition({ id: "next-curated-cves", order: 5, stage: "early", implementation: { file: "src/scan/dependencies.ts", exportName: "checkNextVersionCVEs" }, additionalImplementations: [{ file: "src/scan/dependencies.ts", exportName: "nextEolSourceDisclosure" }, { file: "src/scan/dependencies.ts", exportName: "checkWorkspaceNextEol" }, { file: "src/scan/dependencies.ts", exportName: "workspaceNextDeclarations" }], taxonomies: ["Known-vulnerable dependency", "EOL framework version", "Known-vulnerable dependency — coverage not assessed"], applicableFiles: population("the declared Next.js dependency and resolved version, per dependency root and per manifest declaring next, and each lockfile read for a copy it records without a version", ({ pkg, curatedRoots, sourceLockfiles, nextMembers, context }) => [
    ...new Set([
      ...(pkg?.dependencies?.next ?? pkg?.devDependencies?.next ? ["next"] : []),
      ...(unmanifestedNext({ pkg, context }) ? [`${context.dependencyTree!.source}#next`] : []),
      ...nextMembers.filter((member) => !(member.manifest === "package.json" && member.section === undefined)).map((member) => `${member.manifest}#next`),
      ...curatedRoots.filter((root) => nextOf(root) !== undefined).map((root) => `${root.manifest}#next`),
    ]),
    ...lockfileUnits(sourceLockfiles),
  ]), enabled: ({ pkg, curatedRoots, sourceGaps, nextMembers, context }) => Boolean(pkg?.dependencies?.next ?? pkg?.devDependencies?.next) || nextMembers.length > 0 || curatedRoots.some((root) => nextOf(root) !== undefined) || sourceGaps.some((gap) => gap.name === "next") || unmanifestedNext({ pkg, context }) !== undefined, invoke: ({ pkg, context, curatedRoots, sourceGaps, nextMembers, rootNextUnrecorded }) => {
    const root = pkg?.dependencies?.next ?? pkg?.devDependencies?.next;
    const unmanifested = unmanifestedNext({ pkg, context });
    // With no copy to judge, an unrecorded root declaration has only the declared row the member check draws.
    const judgeRoot = root && (context.dependencyTree?.candidates.has("next") || (typeof root === "string" && !rootNextUnrecorded));
    return [
      ...(judgeRoot ? checkNextVersionCVEs(root, "package.json", context.dependencyTree) : []),
      ...(unmanifested ? checkNextVersionCVEs("", unmanifested.source, unmanifested) : []),
      ...checkWorkspaceNextEol(nextMembers, context.dependencyTree, Boolean(root) || unmanifested !== undefined),
      ...curatedRoots.flatMap((nested) => { const locked = lockedNext(nested); return locked === undefined ? [] : checkNextVersionCVEs(locked, nested.manifest, nested.tree); }),
      ...nextEolSourceDisclosure(sourceGaps),
    ];
  } }),
  definition({ id: "curated-dependency-cves", order: 7, stage: "early", implementation: { file: "src/scan/dependencies.ts", exportName: "checkKnownDependencyCVEs" }, additionalImplementations: [{ file: "src/scan/dependencies.ts", exportName: "curatedSourceDisclosure" }, { file: "src/scan/dependencies.ts", exportName: "curatedDeclarationDisclosure" }, { file: "src/scan/dependencies.ts", exportName: "sortByImporter" }, { file: "src/scan/dependencies.ts", exportName: "readLockfileImporters" }, { file: "src/scan/dependencies.ts", exportName: "readCuratedSourceGaps" }, { file: "src/scan/dependencies.ts", exportName: "resolvedTree" }, { file: "src/scan/dependencies.ts", exportName: "curatedDeclarations" }], taxonomies: ["Known-vulnerable dependency", "Known-vulnerable dependency — coverage not assessed"], applicableFiles: population("declared dependencies, each workspace manifest's own, plus resolved candidates used when OSV is unavailable, every nested dependency root's population, and each lockfile read for a copy it records without a version", (state) => [
    ...(state.pkg ? state.osv.assessment?.invocations.some((input) => input.status !== "not-assessed") ? state.declared : [...state.declared, ...state.license.candidates] : state.context.dependencyTree ? state.license.candidates : []),
    ...unlistedDeclarationUnits(state),
    ...state.curatedRoots.flatMap((root) => root.units),
    ...lockfileUnits(state.sourceLockfiles),
  ]), examinedUnitIdentities: (_state, selected) => selected.flatMap((value) => value && typeof value === "object" && "producer" in value ? [value as MechanicalExaminedUnitIdentity] : dependencyExaminedUnits("curated-dependency-cves", [value])),
  enabled: ({ pkg, curatedRoots, sourceGaps, context }) => Boolean(pkg) || context.workspace.manifests.length > 0 || context.dependencyTree !== undefined || curatedRoots.length > 0 || sourceGaps.length > 0, invoke: (state) => {
    const { osv, license, context, pkg, curatedRoots, curatedPlans, rootPlans, curatedTrees, sourceGaps } = state;
    const findings: Finding[] = [];
    const judge = (dependencies: Readonly<Record<string, string>>, manifest: string, tree: ResolvedTree | undefined, unrecorded?: UnrecordedDeclaration): void => {
      for (const finding of checkKnownDependencyCVEs(dependencies, manifest, tree, unrecorded)) {
        curatedTrees.set(finding, tree);
        findings.push(finding);
      }
    };
    // GitLab #3268: a declaration the lockfile does not record for its manifest is judged as written, beside whatever
    // copies of that name the lockfile records for others.
    const judgeDeclared = ({ manifest, declared, tree }: CuratedPlan): void => {
      for (const entry of Object.entries(declared)) {
        judge(Object.fromEntries([entry]), manifest, undefined, { manifest, lockfile: tree!.source, ...(tree!.candidates.has(entry[0]) ? { idSuffix: "#declared" } : {}) });
      }
    };
    const rootPlan = curatedPlans.find((plan) => plan.manifest === "package.json");
    if (pkg || context.dependencyTree) {
      const dependencies: DependencyMap = {};
      if (!osv.assessment?.invocations.some((input) => input.status !== "not-assessed")) for (const candidate of license.candidates) if (candidate.version) dependencies[candidate.name] ??= candidate.version;
      for (const [name, range] of Object.entries(rootPlan?.claimed ?? {})) dependencies[name] = range;
      for (const name of Object.keys(rootPlan?.declared ?? {})) if (!context.dependencyTree?.candidates.has(name)) delete dependencies[name];
      // With no readable root manifest the rows are located at the lockfile they were read from (219-R1-2).
      judge(dependencies, pkg ? "package.json" : context.dependencyTree!.source, context.dependencyTree);
    }
    for (const plan of curatedPlans) {
      if (plan !== rootPlan) judge(plan.judge, plan.manifest, undefined);
      judgeDeclared(plan);
    }
    for (const root of curatedRoots) {
      const plan = rootPlans.get(root)!;
      const dependencies = Object.fromEntries(Object.entries(root.declaredCurated ?? root.dependencies).filter(([name]) => root.tree?.candidates.has(name) || !(name in plan.declared)));
      judge(dependencies, root.manifest, root.tree);
      judgeDeclared(plan);
    }
    return [...findings, ...curatedDeclarationDisclosure([...curatedPlans, ...rootPlans.values()].flatMap((plan) => plan.unjudged)), ...curatedSourceDisclosure(sourceGaps)];
  } }),
  definition({ id: "osv-advisories", order: 10, stage: "early", implementation: { file: "src/scan/dependencies.ts", exportName: "parseOsvFindings" }, additionalImplementations: [{ file: "src/scan/dependencies.ts", exportName: "osvUnavailableFinding" }, { file: "src/scan/dependencies.ts", exportName: "inventoryOsvInputs" }, { file: "src/scan/dependencies.ts", exportName: "validateOsvAssessment" }, { file: "src/scan/dependencies.ts", exportName: "runOsvScanner" }, { file: "src/scan/dependencies.ts", exportName: "osvLockfileReader" }, { file: "src/scan/dependencies.ts", exportName: "curatedRowVersion" }], taxonomies: ["Known-vulnerable dependency", "Known-vulnerable dependency — coverage not assessed"],
    applicableFiles: population("OSV-selected source/package identities from validated --all-packages output", ({ osv }) => (osv.assessment?.invocations ?? []).flatMap((input) => input.examinedPackages.map((identity) => `${input.path}#${identity}`))),
    examinedUnitIdentities: (_state, selected) => semanticExaminedUnits("osv-advisories", "resolved-dependency", selected as string[]),
    invoke: async ({ osv, context, emittedFindings, curatedTrees, registryIntegrity, skipNetworkChecks }) => {
      const examined = new Map(osv.assessment?.invocations.map((input) => [input.path, new Set(input.examinedPackages)]));
      const assessed = { results: osv.result?.results?.map((source) => ({ ...source, packages: source.packages?.filter((pkg) => examined.get(source.source?.path ?? "")?.has(`npm:${pkg.package?.name}@${pkg.package?.version}`)) })) };
      // GitLab #1509 criterion 5: a curated row for the same lockfile source, package, version and
      // advisory represents the OSV occurrence, so one advisory is never delivered twice. Both
      // curated producers run before this one (stage "early", lower order), and each of their rows
      // names the dependency it matched, resolved from the same lockfile osv-scanner examined. GitLab
      // #1542: that lockfile is the row's own root's, so a nested root's curated row represents the
      // OSV occurrence in that root and no other.
      const curated = CURATED_PRODUCERS.flatMap((producer) => emittedFindings[producer] ?? []);
      const representatives = curated.flatMap((finding) => {
        const tree = curatedTrees.has(finding) ? curatedTrees.get(finding) : context.dependencyTree;
        const name = finding.dependency;
        const version = curatedRowVersion(finding);
        const source = version ? osv.assessment?.invocations.find((input) => input.path === tree?.source && input.examinedPackages.includes(`npm:${name}@${version}`)) : undefined;
        return source && name && version ? [{ source: source.path, sourceSha256: source.sha256, name, version, finding }] : [];
      });
      return [
        ...(osv.assessment ? await parseOsvFindings(assessed, osvLockfileReader(context.legacyAdapterRoot(), osv.assessment), registryIntegrity ?? { unavailable: skipNetworkChecks
          ? "this run makes no network requests (skipNetworkChecks) and no committed registry snapshot was supplied"
          : "no npm registry integrity source was supplied to the dependency registry" }, {
          entries: representatives,
          record: (id, reason) => {
            const finding = curated.find((finding) => finding.id === id);
            if (!finding) throw new Error(`OSV representative ${id} was not emitted by a curated registry producer`);
            finding.evidence += ` ${reason}`;
          },
        }) : []),
        ...(osv.assessment?.status === "assessed" && !osv.assessment.invocations.some((input) => input.notApplicablePackages.length) ? [] : [osvUnavailableFinding(osv.assessment ?? osv.failure ?? "No OSV input/invocation receipt was supplied; package examination is not established.")]),
      ];
    },
  }),
  definition({ id: "dependency-typosquat", order: 30, implementation: { file: "src/scan/supply-chain.ts", exportName: "checkTyposquat" }, taxonomies: ["Possible typosquat/slopsquat"], applicableFiles: population("declared and resolved dependency names, per dependency root", ({ allNames, pkg, nestedSupply }) => [...(pkg ? allNames : []), ...nestedNameUnits("dependency-typosquat", nestedSupply)]), examinedUnitIdentities: readyIdentities("dependency-typosquat"), enabled: anyRoot, invoke: ({ allNames, license, declaredNames, pkg, nestedSupply }) => [
    ...(pkg ? checkTyposquat(allNames, { declared: new Set(declaredNames), source: license.source }) : []),
    ...nestedSupply.flatMap((root) => checkTyposquat(root.allNames, { declared: new Set(root.declaredNames), source: root.source }, root.manifest)),
  ] }),
  definition({ id: "dependency-ioc", order: 40, implementation: { file: "src/scan/supply-chain.ts", exportName: "checkKnownIoc" }, additionalImplementations: [{ file: "src/workspaces.ts", exportName: "collectWorkspaceManifests" }, { file: "src/scan/dependencies.ts", exportName: "rootIdSuffix" }], taxonomies: ["Known-malicious dependency"], applicableFiles: population("declared and resolved dependency names checked against the IOC catalog, per dependency root", ({ allNames, pkg, nestedSupply }) => [...(pkg ? allNames : []), ...nestedNameUnits("dependency-ioc", nestedSupply)]), examinedUnitIdentities: readyIdentities("dependency-ioc"), enabled: anyRoot, invoke: ({ allNames, license, declaredNames, pkg, nestedSupply }) => [
    ...(pkg ? checkKnownIoc(allNames, "package.json", { declared: new Set(declaredNames), source: license.source }) : []),
    ...nestedSupply.flatMap((root) => checkKnownIoc(root.allNames, root.manifest, { declared: new Set(root.declaredNames), source: root.source })),
  ] }),
  definition({ id: "manifest-osv-advisories", order: 55, implementation: { file: "src/scan/manifest-osv.ts", exportName: "checkManifestOsvAdvisories" }, additionalImplementations: [{ file: "src/scan/manifest-osv.ts", exportName: "lockfileLessManifests" }], taxonomies: ["Known-vulnerable dependency", "Known-vulnerable dependency — declared range not assessed"],
    applicableFiles: population("declared dependencies of lockfile-less manifests (OSV inventory missing-input)", ({ advisoryTargets }) => advisoryTargets.units),
    enabled: ({ advisoryTargets }) => advisoryTargets.manifests.length > 0,
    invoke: ({ advisoryTargets, manifestAdvisories, skipNetworkChecks, emittedFindings, priorFindings }) => checkManifestOsvAdvisories({
      manifests: advisoryTargets.manifests,
      source: manifestAdvisories ?? { unavailable: skipNetworkChecks
        ? "this run makes no network requests (skipNetworkChecks) and no committed OSV snapshot was supplied"
        : "no OSV advisory source was supplied to the dependency registry" },
      curatedFindings: CURATED_PRODUCERS.flatMap((producer) => priorFindings?.[producer] ?? emittedFindings[producer] ?? []),
    }),
  }),
  definition({ id: "dependency-pinning", order: 60, implementation: { file: "src/scan/supply-chain.ts", exportName: "checkUnpinnedDependencies" }, additionalImplementations: [{ file: "src/sbom.ts", exportName: "dependencyRangeEdge" }], taxonomies: ["Unpinned dependency"], applicableFiles: declaredRanges, invoke: ({ rangeDeclarations, nestedSupply }) => [
    ...checkUnpinnedDependencies(rangeDeclarations),
    ...nestedSupply.flatMap((root) => checkUnpinnedDependencies(root.rangeDeclarations, rootIdSuffix(root.manifest))),
  ] }),
  definition({ id: "non-registry-dependency", order: 70, implementation: { file: "src/scan/supply-chain.ts", exportName: "checkNonRegistryDependencies" }, taxonomies: ["Non-registry dependency source"], applicableFiles: declaredRanges, invoke: ({ rangeDeclarations, nestedSupply }) => [
    ...checkNonRegistryDependencies(rangeDeclarations),
    ...nestedSupply.flatMap((root) => checkNonRegistryDependencies(root.rangeDeclarations, rootIdSuffix(root.manifest))),
  ] }),
  definition({ id: "manifest-install-scripts", order: 80, implementation: { file: "src/scan/supply-chain.ts", exportName: "checkInstallScripts" }, taxonomies: ["Install lifecycle script"], applicableFiles: manifests, enabled: anyRoot, invoke: ({ context, pkg, nestedSupply }) => [
    ...(pkg ? checkInstallScripts(context.workspace.manifests) : []),
    ...nestedSupply.flatMap((root) => checkInstallScripts(root.manifests, rootIdSuffix(root.manifest))),
  ] }),
  definition({ id: "resolved-install-scripts", order: 90, implementation: { file: "src/scan/supply-chain.ts", exportName: "checkDependencyInstallScripts" }, taxonomies: ["Install lifecycle script (dependency)"], applicableFiles: population("resolved lockfile dependency candidates, per dependency root", ({ license, pkg, nestedSupply }) => [...(pkg ? license.candidates : []), ...nestedResolvedUnits("resolved-install-scripts", nestedSupply)]), examinedUnitIdentities: readyIdentities("resolved-install-scripts"), enabled: anyRoot, invoke: ({ license, pkg, nestedSupply }) => [
    ...(pkg ? checkDependencyInstallScripts(license.candidates) : []),
    ...nestedSupply.flatMap((root) => checkDependencyInstallScripts(root.license.candidates, root.source)),
  ] }),
  definition({ id: "dependency-slopsquat", order: 100, implementation: { file: "src/scan/supply-chain.ts", exportName: "checkSlopsquat" }, additionalImplementations: [{ file: "src/scan/supply-chain.ts", exportName: "slopsquatCoverageFinding" }], taxonomies: ["Slopsquatted/hallucinated dependency", "Coverage — npm-registry existence check not assessed"], applicableFiles: population("declared external registry package names", ({ declaredNames }) => declaredNames), enabled: ({ pkg }) => Boolean(pkg), invoke: ({ declaredNames, skipNetworkChecks }) => skipNetworkChecks ? [slopsquatCoverageFinding(declaredNames, NETWORK_SKIPPED_REASON)] : checkSlopsquat(declaredNames) }),
  definition({ id: "dependency-license", order: 110, implementation: { file: "src/scan/supply-chain.ts", exportName: "checkLicenseCompliance" }, taxonomies: ["Unknown/missing dependency license", "Copyleft license conflict", "Install lifecycle script (dependency)", "Coverage — dependency metadata assessment", "Coverage — dependency license not assessed"], applicableFiles: resolvedDependencies, enabled: ({ pkg }) => Boolean(pkg), invoke: ({ license, skipNetworkChecks }) => checkLicenseCompliance(license, { skipRegistry: skipNetworkChecks, cacheDir: join(tmpdir(), "harvey-dependency-metadata-v1"), emitAssessment: true }) }),
  definition({ id: "supply-chain-scope", order: 120, implementation: { file: "src/scan/supply-chain.ts", exportName: "supplyChainScopeFinding" }, taxonomies: ["Coverage — supply-chain check scope"], applicableFiles: population("declared, workspace-internal, and resolved dependency populations", ({ declaredNames, workspaceInternalNames, license }) => [...declaredNames, ...workspaceInternalNames, ...license.candidates]), enabled: ({ pkg, license }) => Boolean(pkg) || license.rangeScopes.length > 0 || license.declaredFrom.unreadable.length > 0, invoke: ({ license, declared, declaredNames, workspaceInternalNames, osv, emittedFindings, leftOutManifests }) => [supplyChainScopeFinding({ leftOutNotLookedUp: leftOutManifests > 0 && emittedFindings["manifest-osv-advisories"]?.some((finding) => finding.id === "DEP-OSVQ-00") === true, license, treeNames: new Set(license.candidates.map((candidate) => candidate.name)).size, declaredNames: declaredNames.length, manifestDeclarations: declared.length, workspaceInternalNames, osvAssessment: osv.assessment, dependencyMetadataEvidence: emittedFindings["dependency-license"]?.find((finding) => finding.id === "SUP-METADATA-00")?.dependencyMetadataEvidence })] }),
  definition({ id: "lockfile-sync", order: 125, implementation: { file: "src/scan/supply-chain.ts", exportName: "checkLockfileSync" }, additionalImplementations: [{ file: "src/scan/dependencies.ts", exportName: "lockfileSyncUnits" }, { file: "src/scan/importer-declarations.ts", exportName: "entryAnswer" }, { file: "src/scan/importer-declarations.ts", exportName: "syncVerdict" }], taxonomies: ["Lockfile out of sync with manifest", "Lockfile out of sync with manifest — coverage not assessed"],
    applicableFiles: population("direct dependencies of manifests a selected lockfile covers (peerDependencies only for npm lockfile v2+ without legacy-peer-deps; pnpm and Yarn peers are not checked)", ({ lockfileSync }) => [...new Map(lockfileSync.map((unit) => [`${unit.manifest}#${unit.name}`, { manifest: unit.manifest, name: unit.name }])).values()]),
    enabled: ({ lockfileSync }) => lockfileSync.length > 0,
    invoke: ({ lockfileSync }) => checkLockfileSync(lockfileSync) }),
  definition({ id: "lockfile-presence", order: 130, implementation: { file: "src/scan/supply-chain.ts", exportName: "checkLockfilePresence" }, taxonomies: ["Missing lockfile"], applicableFiles: population("supported lockfile paths", ({ context }) => context.paths.filter((path) => /(^|\/)(pnpm-lock\.yaml|package-lock\.json|yarn\.lock|bun\.lockb?|npm-shrinkwrap\.json)$/.test(path))), countExaminedUnits: () => 1, examinedUnitIdentities: () => semanticExaminedUnits("lockfile-presence", "semantic-check", ["supported-lockfile-presence"]), invoke: ({ osv, context }) => checkLockfilePresence(context.legacyAdapterRoot(), context.legacyAdapterRoot(), osv.assessment?.inventory ?? inventoryOsvInputs(context.legacyAdapterRoot(), context.paths, unreadPaths(context))) }),
]);

export async function runRegisteredDependencyDetectors(input: DependencyInput, stage: DependencyDetectorDefinition["stage"]): Promise<{
  findings: Finding[];
  findingsByDetector: Record<string, Finding[]>;
  records: MechanicalProducerRecord[];
}> {
  // GitLab #2117: phase preparation runs under the name its root grants are declared by, so the context holds it to them.
  if (input.osv.assessment) validateOsvAssessment(input.osv.assessment, input.osv.result ?? {}, input.context.asPreparation("fn:runRegisteredDependencyDetectors", LEGACY_ROOT_PREPARATIONS.has("fn:runRegisteredDependencyDetectors"), () => inventoryOsvInputs(input.context.legacyAdapterRoot(), input.context.paths, unreadPaths(input.context))));
  const state = input.context.asPreparation("fn:dependencyState", LEGACY_ROOT_PREPARATIONS.has("fn:dependencyState"), () => dependencyState(input, stage));
  const findings: Finding[] = [];
  const findingsByDetector = state.emittedFindings;
  const records: MechanicalProducerRecord[] = [];
  for (const detector of DEPENDENCY_DETECTORS) {
    if (detector.stage !== stage) continue;
    const scoped = <T>(run: () => T): T => state.context.asProducer(detector.id, LEGACY_ROOT_PRODUCERS.has(detector.id), run);
    if (!scoped(() => detector.enabled?.(state) ?? true)) {
      findingsByDetector[detector.id] = [];
      records.push(receiptRecord({ detector: detector.id, phase: detector.phase, order: detector.order, module: detector.module, examinedUnitIdentities: [], findings: 0, durationMs: 0, status: "not-applicable" }));
      continue;
    }
    const selected = scoped(() => detector.applicableFiles.select(state));
    const unitsExamined = scoped(() => detector.countExaminedUnits(state, selected));
    const examinedUnitIdentities = scoped(() => detector.examinedUnitIdentities(state, selected));
    if (unitsExamined !== examinedUnitIdentities.length) throw new Error(`${detector.id}: examined-unit count ${unitsExamined} differs from exact selector receipt ${examinedUnitIdentities.length}`);
    const repeated = repeatedUnits(examinedUnitIdentities);
    if (repeated.length > 0) {
      const disclosure = detector.unassessedRows(repeated.length);
      findingsByDetector[detector.id] = disclosure;
      findings.push(...disclosure);
      records.push(receiptRecord({ detector: detector.id, phase: detector.phase, order: detector.order, module: detector.module, examinedUnitIdentities: [], findings: 1, durationMs: 0, status: "not-assessed",
        notAssessed: {
          reason: `The producer's examined population named ${repeated.length} unit${repeated.length === 1 ? "" : "s"} more than once (${repeated.slice(0, 3).join("; ")}), so no exact examined population can be stated.`,
          provenance: "MEASURED at the dependency registry boundary: the producer's selected unit identities were compared before it ran.",
          falsifier: "Re-run the scan: the producer is assessed when its receipt lists each examined unit once, which exits 0 for a layout that no longer repeats a manifest.",
          inventory: { broadUnits: examinedUnitIdentities.length, selectedUnits: 0, pathSetDigest: mechanicalExaminedUnitDigest(examinedUnitIdentities), scope: "the producer's selected dependency units, each named once or the producer is not assessed" },
        } }));
      continue;
    }
    const started = performance.now();
    const emitted = await scoped(() => detector.invoke(state));
    assertProducerTaxonomyOwnership(detector, emitted);
    findingsByDetector[detector.id] = emitted;
    findings.push(...emitted);
    const unassessedOsv = detector.id === "osv-advisories" && unitsExamined === 0 && state.osv.assessment?.status !== "not-applicable";
    const assessment = state.osv.assessment;
    records.push(receiptRecord({ detector: detector.id, phase: detector.phase, order: detector.order, module: detector.module, examinedUnitIdentities, findings: emitted.length, durationMs: performance.now() - started,
      status: unassessedOsv ? "not-assessed" : unitsExamined === 0 ? "not-applicable" : "ran",
      ...(unassessedOsv ? { notAssessed: {
        reason: assessment?.reason ?? state.osv.failure ?? "OSV input/invocation receipt was not supplied.",
        provenance: assessment?.provenance ?? "MEASURED missing OSV invocation receipt at the dependency registry boundary.",
        falsifier: assessment?.falsifier ?? "Run osv-scanner --all-packages and supply a validated input assessment receipt.",
        inventory: { broadUnits: assessment?.inventory.inputs.length ?? 0, selectedUnits: 0 as const, pathSetDigest: assessment?.inventory.sha256 ?? "0".repeat(64), scope: "prepared-target OSV inputs" },
      } } : {}),
    }));
  }
  return { findings, findingsByDetector, records };
}
