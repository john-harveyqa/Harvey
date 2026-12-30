import type { Finding } from "../findings.js";
import { bundleScanSkippedFinding, resolveBundleScan, scanSecrets, type ListedCredentials, type SecretVerificationTier } from "./secrets.js";
import { producerAssurance } from "./mechanical-registry-assurance.js";
import { routeTreeFramework } from "./route-tree-evidence.js";
import {
  type MechanicalExaminedUnitIdentity,
  type MechanicalProducerRecord,
} from "./mechanical-phase-cache.js";
import type { MechanicalScanContext } from "./mechanical-context.js";
import { assertProducerTaxonomyOwnership } from "./mechanical-registry-contract.js";
import { LEGACY_ROOT_PRODUCERS } from "./mechanical-root-grants.js";

interface SecretsInput {
  /** The directory the audit was pointed at: Git history and a built bundle live there, not in the tracked scan copy the context owns. */
  originalDir: string;
  scopeGitRefusal?: string;
  bundleDir?: string;
  skipBundleScan?: boolean;
  secretCandidateIdentity?: string;
  /** GitLab #2909: only "paid" lets TruffleHog test a credential by connecting to a host the scanned code names. */
  secretVerificationTier?: SecretVerificationTier;
  /** GitLab#3921: filled with the listed values, for the Semgrep engine. Held in memory only. */
  listedCredentials?: ListedCredentials;
  /** GitLab#4003: filled with the values review-tier gitleaks rows count, for the Semgrep engine. Held in memory only. */
  countedCredentials?: ListedCredentials;
  unitsExamined: number;
  context: MechanicalScanContext;
}

export const SECRETS_ENGINES = Object.freeze([Object.freeze({
  id: "secrets-history-bundle", order: 10, module: "M1" as const, phase: "secrets-history" as const,
  implementations: Object.freeze([
    { file: "src/scan/secrets.ts", exportName: "resolveBundleScan" },
    { file: "src/scan/secrets.ts", exportName: "bundleScanSkippedFinding" },
    { file: "src/scan/secrets.ts", exportName: "scanSecrets" },
    { file: "src/scan/route-tree-evidence.ts", exportName: "routeTreeFramework" },
  ]),
  taxonomies: Object.freeze(["Committed credential*", "Possible committed credential", "Client-inlined secret*", "Corpus CI — deterministic secret-candidate provenance"]),
  applicableFiles: "tracked source, pinned git history, and discovered or supplied built bundle",
  select: ({ context }: SecretsInput) => context.paths,
  countExaminedUnits: (_input: SecretsInput, selected: readonly unknown[]) => selected.length,
  examinedUnits: "The phase records the immutable context's tracked-file population and names bundle/history/provider applicability in findings.",
  prerequisites: Object.freeze(["gitleaks/TruffleHog binaries or explicit unavailable findings"]),
  fallback: "A deliberately skipped or unavailable bundle/history/provider tier emits a named disclosure.",
  ...producerAssurance("secrets-history-bundle", { file: "src/scan/secrets.ts", exportName: "scanSecrets" }, "src/scan/secrets.test.ts"),
  invoke: runSecretsEngine,
})]);

function runSecretsEngine(input: SecretsInput): Finding[] {
  const findings: Finding[] = [];
  const bundle = input.skipBundleScan ? { disclosure: bundleScanSkippedFinding() } : resolveBundleScan(input.originalDir, input.bundleDir);
  findings.push(...scanSecrets(input.context.legacyAdapterRoot(), input.originalDir, bundle.bundleDir, {
    ...(input.secretCandidateIdentity ? { providerVerification: "deterministic-candidates" as const, candidateIdentity: input.secretCandidateIdentity } : {}),
    ...(input.scopeGitRefusal !== undefined ? { scopeGitRefusal: input.scopeGitRefusal } : {}),
    ...(input.secretVerificationTier !== undefined ? { verificationTier: input.secretVerificationTier } : {}),
    ...(bundle.bundleLabel !== undefined ? { bundleLabel: bundle.bundleLabel } : {}),
    placeInAuditedFolder: true,
    ...(input.listedCredentials ? { listedCredentials: input.listedCredentials } : {}),
    ...(input.countedCredentials ? { countedCredentials: input.countedCredentials } : {}),
    // GitLab #1993: framework configuration for route trees, read through the context's admitted files once per scan.
    routeTrees: routeTreeFramework(input.context),
  }));
  if (bundle.disclosure) findings.push(bundle.disclosure);
  return findings;
}

function targetPathExaminedUnits(producer: string, paths: readonly string[]): MechanicalExaminedUnitIdentity[] {
  return paths.map((identity) => ({ producer, kind: "target-path", identity }));
}

function receiptRecord(input: Omit<MechanicalProducerRecord, "unitsExamined">): MechanicalProducerRecord {
  return { ...input, unitsExamined: input.examinedUnitIdentities.length };
}

export function runRegisteredSecretsEngines(input: SecretsInput): { findings: Finding[]; records: MechanicalProducerRecord[] } {
  const findings: Finding[] = [];
  const records: MechanicalProducerRecord[] = [];
  for (const engine of SECRETS_ENGINES) {
    const selected = engine.select(input);
    const examinedUnitIdentities = targetPathExaminedUnits(engine.id, selected.map((unit) => {
      if (typeof unit !== "string") throw new Error(`${engine.id}: secrets selector returned a non-path unit`);
      return unit;
    }));
    const unitsExamined = engine.countExaminedUnits(input, selected);
    if (unitsExamined !== examinedUnitIdentities.length) throw new Error(`${engine.id}: examined-unit count ${unitsExamined} differs from exact selector receipt ${examinedUnitIdentities.length}`);
    const started = performance.now();
    const emitted = input.context.asProducer(engine.id, LEGACY_ROOT_PRODUCERS.has(engine.id), () => engine.invoke(input));
    assertProducerTaxonomyOwnership(engine, emitted);
    findings.push(...emitted);
    records.push(receiptRecord({ detector: engine.id, phase: engine.phase, order: engine.order, module: engine.module, examinedUnitIdentities, findings: emitted.length, durationMs: performance.now() - started, status: unitsExamined === 0 ? "not-applicable" : "ran" }));
  }
  return { findings, records };
}
