import { validateReadinessDeliveryV1 } from "./audit-readiness-delivery.js";
import { readinessConservationLedger } from "./readiness-conservation.js";
import { readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { assembleEngagementDocument, recordedWithDerivedStatuses } from "./audit-report.js";
import { replayAuditBundle, type AuditEvidenceReconciliation } from "./audit-replay.js";
import { assertAuditComplete, type AuditModule, type EngagementEnv, type ModuleCoverage } from "./audit-coverage.js";
import { baselineLedger, conservationLedger, formatLedger } from "./conservation-ledger.js";
import { prepareFindings } from "../report-template/dispositions.mjs";
import { RUN_PATH_PASS, withheldNotice, withholdReportMachinePaths, withholdRunMachinePaths } from "./machine-paths.js";
import { applyBaseline, auditTargetId } from "./audit-diff.js";
import { pathSpellings, relativizeRunPathsDeep } from "./terminal-text.js";
import { enrichFindingsCwe } from "./cwe-map.js";
import { reprintBaselineFindings, reprintStoredFindings, storedFindingsNotice, validateFindings, withheldBaselineNotice, type AuditContext, type Finding, type FindingsDocument, type FindingsValidationContext, type ReportMeta, type TestQuality } from "./findings.js";
import { reconcileBuiltBundleSarif, toSarif } from "./sarif.js";
import { reconcileBuiltBundleFindingsHtml, renderReport } from "../report-template/render.mjs";
import { reconcileBuiltBundleHtml, reconcileReadinessDiffHtml, reconcileReadinessHtml } from "../report-template/sections.mjs";
import { statSafe } from "./fs-walk.js";
import { hideWeakerForms, maskedMentions, priorMaskedNames, priorNameEntries, recordMaskedNames, refuseUnmaskedNames, treeSecretNames } from "./scan/evidence-label.js";
import { nameListingDisclosure, priorNamesDisclosure } from "./scan/path-identity-coverage.js";
import { effectivenessLedger } from "./effectiveness-report.js";
import { auditContextDigest } from "./audit-context.js";
import { redactTerminalLine } from "./terminal-controls.js";

// A validator's line can quote a finding's id, which can hold a client's object name (GitLab #3916).
const quoted = (errors: string[]): string => errors.map((error) => redactTerminalLine(error)).join("; ");

function verifiedFreshContext(context: AuditContext | undefined, evidence: AuditEvidenceReconciliation, bundle: string): AuditContext | undefined {
  if (context?.provenance?.kind !== "fresh-execution" || context.provenance.retainedBindingSha256 !== auditContextDigest(evidence.binding)) return undefined;
  const scopes = evidence.current.map((receipt) => [receipt.scope.module, receipt.scope.workspace]);
  if (auditContextDigest(scopes.sort()) !== context.provenance.observedScopesSha256) return undefined;
  for (const receipt of evidence.current) {
    const owners = receipt.rawArtifacts.filter((artifact) => artifact.sourcePath && basename(artifact.sourcePath) === `${receipt.scope.module}-owning-run.json`);
    if (owners.length !== 1) return undefined;
    try {
      const owner = JSON.parse(readFileSync(join(bundle, owners[0]!.path), "utf8")) as { freshExecution?: { engagementId?: string; bindingSha256?: string; auditContext?: AuditContext } };
      if (owner.freshExecution?.engagementId !== context.engagementId || owner.freshExecution.bindingSha256 !== context.provenance.retainedBindingSha256 || auditContextDigest(owner.freshExecution.auditContext) !== auditContextDigest(context)) return undefined;
    } catch { return undefined; }
  }
  return context;
}

// The document fields a decided name form is not written over: the two name lists, the records a digest binds (they print as
// recorded), the retained evidence, and the effectiveness section, which its own ledger holds to what the run produced.
const KEPT_AS_ASSEMBLED = new Set(["maskedNames", "carriedNames", "legalTerms", "readiness", "readinessDiff", "builtBundle", "auditEvidence", "effectiveness"]);

interface BaselinePrior { prior: FindingsDocument; withheld: ReadonlySet<number> }

// GitLab#4371: a finding's origin and the ledger that quotes it hold a digest of its text, so rows written over are bound to
// their new text (prepareFindings, which also tells two rows apart that now share an id). `keys` takes each digest that
// changed. A built-bundle candidate is held to the record its bundle sealed, so it stays as recorded.
function writtenRows(rows: Finding[], write: <T>(value: T) => T, sealed: ReadonlySet<string>, keys: Map<string, string>): Finding[] {
  const written = rows.map((row) => (sealed.has(row.origin?.producerId ?? row.id) ? row : write(row)));
  if (written.every((row, i) => row === rows[i])) return rows;
  const bound = prepareFindings(written) as Finding[];
  rows.forEach((row, i) => {
    const before = row.origin?.contentKey;
    const after = bound[i]!.origin!.contentKey;
    if (before !== undefined && before !== after) keys.set(before, after);
  });
  return bound;
}

const sealedCandidates = (document: { builtBundle?: FindingsDocument["builtBundle"] } | undefined): string[] => {
  const delivery = document?.builtBundle?.delivery;
  return delivery?.availability === "available" ? delivery.populations.candidateOccurrences.map((candidate) => candidate.candidateId) : [];
};

// The receipts are printed with their scopes' names masked by this process (src/audit-replay.ts); only those labels and the
// tables headed by them are written over. The binding and the digests stay.
function writtenEvidence(evidence: unknown, write: <T>(value: T) => T): unknown {
  if (evidence === null || typeof evidence !== "object") return evidence;
  const held = evidence as Partial<AuditEvidenceReconciliation>;
  const receipt = <T extends { scope: unknown; result?: { instance?: unknown } }>(row: T): T =>
    ({ ...row, scope: write(row.scope), ...(row.result?.instance === undefined ? {} : { result: { ...row.result, instance: write(row.result.instance) } }) });
  return {
    ...held,
    ...(held.current ? { current: held.current.map(receipt) } : {}),
    ...(held.history ? { history: held.history.map((row) => ({ ...row, receipt: receipt(row.receipt) })) } : {}),
    ...(held.missing ? { missing: write(held.missing) } : {}),
    ...(held.testQualityByScope ? { testQualityByScope: write(held.testQualityByScope) } : {}),
  };
}

/**
 * GitLab #2807 (49-R2-1): a re-audit's baseline, read and printed again before the audit or replay starts. A document with no
 * findings is refused here; a prior finding that still holds a part the printer hides is reduced (reprintBaselineFindings) and
 * the comparison matches it by taxonomy and location, so the re-audit never stops on it.
 */
export function readBaselinePrior(path: string): BaselinePrior {
  const stored = JSON.parse(readFileSync(path, "utf8")) as FindingsDocument;
  if (!Array.isArray(stored.findings)) throw new Error(`--baseline ${path} is not a findings document (no findings[] array).`);
  const printed = reprintBaselineFindings(stored.findings);
  if (printed.changed > 0) console.log(storedFindingsNotice(printed.changed));
  if (printed.withheld.length > 0) console.log(withheldBaselineNotice(printed.withheld));
  return { prior: { ...stored, findings: printed.findings }, withheld: new Set(printed.withheld) };
}

/** What a run captured, before anything is derived from it. */
interface CapturedAudit {
  recorded: ModuleCoverage[];
  env: EngagementEnv;
  findings: Finding[];
  findingsByModule: Partial<Record<AuditModule, Finding[]>>;
  meta: ReportMeta;
  hotspots?: Parameters<typeof assembleEngagementDocument>[4];
  dataMap?: Parameters<typeof assembleEngagementDocument>[5];
  testQuality?: TestQuality;
  auditContext?: AuditContext;
  readiness?: Parameters<typeof assembleEngagementDocument>[8];
  builtBundle?: Parameters<typeof assembleEngagementDocument>[9];
  journeyCoverage?: Parameters<typeof assembleEngagementDocument>[10];
  effectiveness?: FindingsDocument["effectiveness"];
  auditEvidence?: unknown;
  /** Cleaned in the same call as the findings, so an owner keeps the id its finding takes. */
  findingOwners?: AuditEvidenceReconciliation["findingOwners"];
}

/**
 * The one route from captured results to a delivered findings document (GitLab #3536): this machine's folders leave the
 * inputs and the prior document first, so every digest, ledger key, count and re-audit comparison reads the delivered
 * text; then assembly, the baseline comparison, the caller's own `check`, and validation.
 */
export function assembleDeliveredDocument(captured: CapturedAudit, options: {
  treeRoots: readonly string[];
  folders?: readonly string[];
  baseline?: BaselinePrior;
  baselineRoot: string;
  validationContext?: FindingsValidationContext;
  check?: (doc: FindingsDocument) => void;
}): {
  document: FindingsDocument;
  inputs: CapturedAudit;
  conservation: ReturnType<typeof conservationLedger>;
  comparison: ReturnType<typeof baselineLedger> | undefined;
  withheld: string[];
  errors: string[];
} {
  const paths = { treeRoots: options.treeRoots, ...(options.folders ? { folders: options.folders } : {}) };
  const { document: cleaned, withheld } = withholdRunMachinePaths(captured, paths);
  // GitLab#4095: this run can list the tree. The names it judges secret are recorded on the document below, and a listing that
  // was not complete is a row of the report.
  const tree = treeSecretNames(options.treeRoots);
  const priorNames = priorNameEntries(options.baseline?.prior);
  const carried = priorMaskedNames(priorNames, tree, [...cleaned.findings, ...(options.baseline?.prior.findings ?? [])]);
  const unlisted = nameListingDisclosure(tree);
  const untrusted = priorNamesDisclosure(carried);
  const disclosed = [unlisted, untrusted].filter((row) => row !== undefined);
  const inputs: CapturedAudit = disclosed.length > 0
    ? { ...cleaned, findings: [...cleaned.findings, ...disclosed], findingsByModule: { ...cleaned.findingsByModule, M1: [...(cleaned.findingsByModule.M1 ?? []), ...disclosed] } }
    : cleaned;
  let doc: FindingsDocument = {
    ...assembleEngagementDocument(inputs.recorded, inputs.env, inputs.findings, inputs.meta, inputs.hotspots, inputs.dataMap, inputs.testQuality, inputs.auditContext, inputs.readiness, inputs.builtBundle, inputs.journeyCoverage),
    ...(inputs.auditEvidence === undefined ? {} : { auditEvidence: inputs.auditEvidence }),
    machinePathPass: RUN_PATH_PASS,
  };
  let conservation = conservationLedger(inputs.findings, doc.findings, inputs.findingsByModule);
  doc.conservation = conservation;
  if (inputs.effectiveness) doc.effectiveness = inputs.effectiveness;
  // GitLab#4371: producers masked their paths with this run's values alone. Rows are assembled and counted as produced, so
  // none is merged by a replacement; the form decided for each name is then written over this document and the prior one,
  // and the two are compared as written, which is what the next audit reads.
  const held = options.baseline?.prior;
  const mentioned = maskedMentions([doc, held?.findings, held?.auditContext], carried, tree, priorNames);
  const write = hideWeakerForms(carried, priorNames, tree, doc.findings);
  const sealed = new Set([...sealedCandidates(doc), ...sealedCandidates(held)]);
  const keys = new Map<string, string>();
  const findings = writtenRows(doc.findings, write, sealed, keys);
  const open = Object.fromEntries(Object.entries(doc).filter(([key]) => !KEPT_AS_ASSEMBLED.has(key) && key !== "findings"));
  const rewritten = write(open);
  if (rewritten !== open) doc = { ...doc, ...rewritten };
  doc.findings = findings;
  const retained = doc as FindingsDocument & { auditEvidence?: unknown };
  if (retained.auditEvidence !== undefined) retained.auditEvidence = writtenEvidence(retained.auditEvidence, write);
  const written = write(conservation);
  conservation = doc.conservation = keys.size === 0 ? written : { ...written, rows: written.rows.map((row) => ({
    ...row,
    ...(row.contentKey === undefined ? {} : { contentKey: keys.get(row.contentKey) ?? row.contentKey }),
    reason: row.reason.replace(/[a-f0-9]{64}/g, (key) => keys.get(key) ?? key),
  })) };
  let comparison: ReturnType<typeof baselineLedger> | undefined;
  if (options.baseline && held) {
    // A prior written before the identity was a digest holds the folder's path as its target id (GitLab #2303), which the
    // pass would replace before the comparison could read it.
    const identified = held.auditContext && isAbsolute(held.auditContext.target?.id ?? "")
      ? { ...held, auditContext: { ...held.auditContext, target: { ...held.auditContext.target, id: auditTargetId(held.auditContext.target.id) } } }
      : held;
    const stored = withholdRunMachinePaths(identified, paths).document;
    // A prior finding whose text changed takes the identity of the text it now holds.
    const cleanedPrior = stored.findings === held.findings ? stored.findings : prepareFindings(stored.findings) as Finding[];
    const prior = { ...stored, findings: writtenRows(cleanedPrior, write, sealed, new Map()), ...(stored.auditContext ? { auditContext: write(stored.auditContext) } : {}) };
    const before = doc.findings;
    const label = [prior.meta?.date, prior.meta?.commit].filter(Boolean).join(" @ ") || undefined;
    doc = { ...doc, ...applyBaseline(doc, prior, label, { root: options.baselineRoot, withheldPrior: options.baseline.withheld }) };
    comparison = baselineLedger(before, doc.findings, inputs.findingsByModule);
  }
  // The journey ledger and the replay's owners are held to what the document now spells.
  const hidden: CapturedAudit = { ...inputs,
    ...(inputs.journeyCoverage ? { journeyCoverage: write(inputs.journeyCoverage) } : {}),
    ...(inputs.findingOwners ? { findingOwners: write(inputs.findingOwners) } : {}) };
  // A carried prior row can name a folder the tree no longer holds, which only the prior document recorded.
  recordMaskedNames(doc, carried.names, carried.priorRowsOnly, priorNames, mentioned);
  refuseUnmaskedNames(doc, carried.unjudgedNames);
  // After the refusal: the row's sentence is about a report that passed it.
  if (untrusted) console.error(untrusted.evidence);
  options.check?.(doc);
  const { errors } = validateFindings(doc, options.validationContext);
  return { document: doc, inputs: hidden, conservation, comparison, withheld, errors };
}

export async function deliverAuditReplay(options: {
  target: string; bundle: string; findingsOut?: string; coverageOut?: string; sarifOut?: string;
  sbomOut?: string; htmlOut?: string; pdfOut?: string; conservationOut?: string; metaPath?: string;
  configPath?: string; baselinePath?: string; manifestSha256?: string;
  /** The baseline as the caller read it (readBaselinePrior) before the replay started; read here first when absent. */
  baseline?: BaselinePrior;
}): Promise<void> {
  const baseline = options.baseline ?? (options.baselinePath ? readBaselinePrior(options.baselinePath) : undefined);
  const replay = await replayAuditBundle(options.bundle, options.target, {
    ...(options.manifestSha256 ? { expectedManifestSha256: options.manifestSha256 } : {}),
    ...(options.configPath ? { effectiveConfig: JSON.parse(readFileSync(options.configPath, "utf8")) as Record<string, unknown> } : {}),
  });
  const { result, evidence, printed } = replay;
  // GitLab #2538: every spelling of the target and the checkout the retained run recorded, then the ones this assembly can
  // derive (a bundle retained before the record holds none: its checkout is not known, and terminal-text withholds the text
  // after a checkout argument). The record is not part of the delivered document.
  const recordedPaths = (evidence.binding.effectiveConfig as { clientPaths?: { target?: string[]; checkout?: string[] } }).clientPaths;
  const targetPaths = [...new Set([...(recordedPaths?.target ?? []), ...pathSpellings(evidence.binding.target.path), ...pathSpellings(options.target)])];
  const checkoutPaths = recordedPaths?.checkout ?? [];
  const forClient = <T>(value: T): T => relativizeRunPathsDeep(value, targetPaths, checkoutPaths, { checkoutNotRecorded: recordedPaths === undefined });
  if (result.failures.length) throw new Error(`Replay failed: ${result.failures.map((failure) => `${failure.module}: ${failure.error}`).join("; ")}`);
  // GitLab #2807: a retained finding holds what the printer printed when it was retained. It is printed again in place, so
  // findingsByModule, which holds the same objects, agrees with it.
  const reprinted = reprintStoredFindings(result.findings);
  if (reprinted.errors.length) throw new Error(`Retained findings are refused: ${quoted(reprinted.errors)}`);
  reprinted.findings.forEach((finding, index) => Object.assign(result.findings[index]!, finding));
  const env = { connected: false, dynamic: false, llm: false };
  assertAuditComplete(result.recorded, env);
  const meta = options.metaPath ? JSON.parse(readFileSync(options.metaPath, "utf8")) as ReportMeta : replay.meta;
  if (!meta) throw new Error("Replay needs retained engagement metadata or --meta");
  if (options.sbomOut && !replay.sbom) throw new Error("Requested SBOM is missing from the retained evidence; retain its original inventory before assembly");
  enrichFindingsCwe(result.findings);
  const retainedContext = replay.meta?.auditContext;
  const assignments = new Map<string, Set<string>>();
  for (const receipt of printed.current) {
    const scope = JSON.stringify([receipt.scope.module, receipt.scope.workspace, receipt.scope.tier, receipt.scope.surface]);
    const producers = assignments.get(scope) ?? new Set<string>();
    producers.add(JSON.stringify([receipt.producer.name, receipt.producer.version]));
    assignments.set(scope, producers);
  }
  const freshContext = verifiedFreshContext(retainedContext, evidence, options.bundle);
  const unverifiedFresh = retainedContext?.provenance?.kind === "fresh-execution" && !freshContext;
  const heldContext: AuditContext = freshContext ?? {
    engagementId: !unverifiedFresh && retainedContext?.engagementId || `retained:${auditTargetId(realpathSync.native(options.bundle)).slice("target:".length)}`,
    kind: !unverifiedFresh && retainedContext?.kind || "same-run-checkpoint",
    target: { id: auditTargetId(evidence.binding.target.path), revision: `${evidence.binding.target.revision}:${evidence.binding.target.sha256}` },
    schemaVersion: "finding-dispositions/1",
    // Scope belongs in assessedScope. Repeating a producer in another workspace
    // must not masquerade as a tool change; distinct versions still remain bound.
    producerVersions: { ...Object.fromEntries(evidence.current.map((receipt) => [JSON.stringify([receipt.producer.name, receipt.producer.version]), receipt.producer.version] as const).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)), engine: evidence.binding.engine.sha256, configuration: evidence.binding.configSha256 },
    producerAssignments: Object.fromEntries([...assignments].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([scope, producers]) => [scope, [...producers].sort()])),
    assessedScope: printed.current.map((receipt) => JSON.stringify([receipt.scope.module, receipt.scope.workspace, receipt.scope.tier, receipt.scope.surface])).sort(),
    scopeComplete: !unverifiedFresh && evidence.missing.length === 0 && evidence.current.every((receipt) => !receipt.legacyReason) && result.recorded.every((row) => row.status === "ran"),
    ...(unverifiedFresh ? { limitations: ["The retained fresh engagement context is not bound to every verified owning-run artifact; original engagement identity remains unproved."] } : {}),
  };
  // The context is verified above against what the bundle holds; the copy delivered is written for the client, and a context
  // captured before the digest identity holds the target's path as its id (GitLab #2303).
  const auditContext: AuditContext = (() => {
    const id = heldContext.target.id;
    const written = forClient({ ...heldContext, target: { ...heldContext.target, id: "" } });
    return { ...written, target: { ...written.target, id: isAbsolute(id) ? auditTargetId(id) : id } };
  })();
  const validationContext = { expectedBuiltBundle: replay.builtBundle };
  const assembled = assembleDeliveredDocument({
    recorded: forClient(result.recorded), env, findings: result.findings, findingsByModule: result.findingsByModule, meta,
    hotspots: result.hotspots, dataMap: result.dataMap, testQuality: forClient(result.testQuality), auditContext,
    readiness: replay.readiness, builtBundle: replay.builtBundle, journeyCoverage: forClient(result.journeyCoverage),
    effectiveness: replay.effectiveness,
    findingOwners: evidence.findingOwners,
    // GitLab #2538: the receipts keep the target's absolute path (the binding, each probe's re-run command); the
    // document the client reads writes it `<target>`.
    auditEvidence: forClient({ ...printed, binding: { ...evidence.binding, effectiveConfig: Object.fromEntries(Object.entries(evidence.binding.effectiveConfig).filter(([key]) => key !== "clientPaths")) }, retentionIntegrity: replay.retentionIntegrity, ...(replay.builtBundleRetention ? { builtBundleRetention: replay.builtBundleRetention } : {}) }),
  }, {
    treeRoots: targetPaths, baseline, baselineRoot: options.target, validationContext,
    check: (doc) => {
      const carriedReadiness = validateReadinessDeliveryV1(doc.readiness, replay.readiness.state === "available" ? replay.readiness.bindings : undefined);
      if (replay.readiness.state === "available" && carriedReadiness.state === "available" && !readinessConservationLedger(replay.readiness.populations, carriedReadiness.populations).ok) throw new Error("Replay readiness conservation failed");
      if (JSON.stringify(carriedReadiness) !== JSON.stringify(replay.readiness)) throw new Error("Replay readiness changed during delivery");
    },
  });
  const doc = assembled.document as FindingsDocument & { auditEvidence: AuditEvidenceReconciliation & { retentionIntegrity: typeof replay.retentionIntegrity; builtBundleRetention?: typeof replay.builtBundleRetention } };
  if (!assembled.conservation.ok) throw new Error(`Replay conservation failed: ${formatLedger(assembled.conservation)}`);
  if (assembled.comparison && !assembled.comparison.ok) throw new Error("Baseline comparison changed the current occurrence population");
  // GitLab #3336: the section the producing run retained, after every transformation, held to the ledger run-audit applies.
  // A bundle that retained none leaves the field absent, and the report states the gap for all ten modules.
  if (assembled.inputs.effectiveness) {
    const carried = doc.effectiveness;
    const check = effectivenessLedger(assembled.inputs.effectiveness, carried?.state === "delivered" ? carried : null);
    if (!check.ok || carried?.state !== assembled.inputs.effectiveness.state) throw new Error(`Replay effectiveness ledger failed: ${quoted(check.errors) || "the section changed state"}`);
  }
  if (assembled.errors.length) throw new Error(`Replayed document is invalid: ${quoted(assembled.errors)}`);
  const outputs: [string | undefined, unknown][] = [
    [options.findingsOut, doc], [options.coverageOut, withholdRunMachinePaths(recordedWithDerivedStatuses(forClient(result.recorded), doc.coverage!), { treeRoots: targetPaths }).document],
    [options.sarifOut, toSarif(doc.findings, { coverage: doc.coverage ?? [] }, { baseUri: options.target, auditContext: doc.auditContext, baseline: doc.baseline, conservation: doc.conservation, readiness: doc.readiness, builtBundle: doc.builtBundle, validationContext, readinessDiff: doc.readinessDiff })],
    [options.sbomOut, replay.sbom],
    [options.conservationOut, { ...doc.conservation, findingOwners: assembled.inputs.findingOwners, ...withholdRunMachinePaths({ currentReceipts: evidence.current.map((receipt) => receipt.id), history: evidence.history.map((row) => ({ receipt: row.receipt.id, supersededBy: row.supersededBy, reason: row.reason })) }, { treeRoots: targetPaths }).document }],
  ];
  const requested = [...outputs.flatMap(([path]) => path ? [path] : []), ...[options.htmlOut, options.pdfOut].filter((path): path is string => Boolean(path))];
  if (!requested.length) throw new Error("Assembly requires at least one requested export");
  const destinations = requested.map((path) => join(realpathSync.native(dirname(resolve(path))), basename(path)));
  if (new Set(destinations).size !== requested.length) throw new Error("Requested exports must have distinct paths");
  const protectedRoots = [realpathSync.native(options.bundle), realpathSync.native(options.target)];
  for (const absolute of destinations) {
    if (protectedRoots.some((root) => absolute === root || absolute.startsWith(`${root}/`)) || [options.metaPath, options.configPath, options.baselinePath].some((input) => input && realpathSync.native(input) === absolute)) throw new Error("Replay exports must not overwrite retained evidence, source or configuration inputs");
  }
  // Stale files from a prior attempt cannot satisfy the delivery gate for this invocation.
  for (const path of requested) rmSync(path, { force: true });
  for (const [path, data] of outputs) if (path) writeFileSync(path, `${JSON.stringify(data, null, 2)}\n`);
  await renderReport(doc, { htmlPath: options.htmlOut, pdfPath: options.pdfOut, validationContext, treeRoots: targetPaths });
  for (const path of requested) {
    const stat = statSafe(path);
    if (!stat?.isFile() || stat.size === 0) throw new Error(`Requested replay export was not written: ${path}`);
  }
  if (options.findingsOut) {
    const actual = JSON.parse(readFileSync(options.findingsOut, "utf8")) as FindingsDocument;
    const check = validateFindings(actual, validationContext);
    if (!check.ok || !isDeepStrictEqual(actual, JSON.parse(JSON.stringify(doc)))) throw new Error(`Written replay JSON differs from the original delivery: ${quoted(check.errors)}`);
  }
  if (options.sarifOut) {
    const check = reconcileBuiltBundleSarif(replay.builtBundle, replay.readiness, doc.findings, JSON.parse(readFileSync(options.sarifOut, "utf8")), { baseUri: options.target });
    if (!check.ok) throw new Error(`Written replay SARIF failed reconciliation: ${quoted(check.errors)}`);
  }
  if (options.htmlOut) {
    const html = readFileSync(options.htmlOut, "utf8");
    const checks = [reconcileBuiltBundleHtml(replay.builtBundle, replay.readiness, html, doc.maskedNames), reconcileBuiltBundleFindingsHtml(replay.builtBundle, replay.readiness, doc.findings, html, { treeRoots: targetPaths, baseline: doc.baseline, maskedNames: doc.maskedNames }),
      reconcileReadinessHtml(replay.readiness, html, doc.maskedNames), reconcileReadinessDiffHtml(withholdReportMachinePaths(doc, { treeRoots: targetPaths }).document.readinessDiff, replay.readiness, html, doc.maskedNames)];
    const errors = checks.flatMap((check) => check.errors);
    if (checks.some((check) => !check.ok)) throw new Error(`Written replay HTML failed reconciliation: ${quoted(errors)}`);
  }
  const { withheld } = withholdReportMachinePaths(doc, { treeRoots: targetPaths });
  if (withheld.length && !options.htmlOut && !options.pdfOut) console.error(`WITHHELD from the client exports: ${withheldNotice(withheld)}`);
  if (reprinted.changed > 0) console.log(storedFindingsNotice(reprinted.changed));
  console.log(formatLedger(assembled.conservation));
  console.log(`ASSEMBLY PASS — ${doc.findings.length} findings; ${requested.length} exports written from bound local evidence. No scanner, target command, network or model execution.`);
}
