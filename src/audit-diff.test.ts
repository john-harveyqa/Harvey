import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { describe, expect, it } from "vitest";
import { applyBaseline, diffAgainstBaseline as rawDiff, diffReadiness, FINDING_IDENTITY_VERSION, semanticFindingIdentity, validateReadinessDiffV1, findingIdentity, normalizeLocation } from "./audit-diff.js";
import { contentIdentity } from "../report-template/dispositions.mjs";
import { buildHtml } from "../report-template/render.mjs";
import { type AuditContext, type Finding, type FindingsDocument, type ReportMeta, validateFindings } from "./findings.js";
import { verifyResultToFinding } from "./pentest/live-standup.js";
import { discoverReadinessPlan } from "./audit-readiness.js";
import { bindReadinessPlanV1 } from "./audit-readiness-authority.js";
import { captureSourceSentinel } from "./disposable-target.js";
import { createReadinessArtifactsV1, type ReadinessValidationDescriptorV1 } from "./audit-readiness-artifacts.js";
import { closeReadinessExecutionV1, createReadinessFailureReceipt, createReadinessNotAssessedReceipt, createReadinessReceiptContext, type ReadinessExecutionV1 } from "./audit-readiness-receipts.js";
import { assembleReadinessDelivery, createReadinessDisclosureV1, type ReadinessEvidenceDeliveryV1 } from "./audit-readiness-delivery.js";
import { assembleReadinessBuiltBundleDocumentV1 } from "./audit-built-bundle-evidence.js";
import { parseGitleaksFindings } from "./scan/secrets.js";
import { fileFindings, findingMarker } from "./trackers/findings-to-tickets.js";
import { jscpdToFindings } from "./quality-scan.js";

const finding = (over: Partial<Finding> = {}): Finding => ({
  id: "F-01", title: "t", severity: "Low", confidence: "Confirmed", category: "Security",
  taxonomy: "auth_rls_initplan", location: "lib/rls.ts", status: "Open", evidence: "e", impact: "i",
  fix: "f", value: 2, ease: 3, safety: 4, assessment: { disposition: "confirmed", evidenceKind: "source-review", reviewStatus: "reviewed", sourceScope: "current", reason: "Independent source review", review: { reviewer: "fixture-reviewer", evidence: ["fixture/source-proof"] } }, ...over,
});

const context = (revision: string): AuditContext => ({ engagementId: revision, kind: "client-audit", target: { id: "fixture-target", revision }, producerVersions: { scanner: "1" }, schemaVersion: "1", assessedScope: ["source"], scopeComplete: true });
const comparison = { priorContext: context("prior"), currentContext: context("current") };
const diffAgainstBaseline: typeof rawDiff = (a, b, options = {}) => rawDiff(a, b, { ...comparison, ...options });

const statuses = (findings: Finding[]) => findings.map((f) => f.baselineStatus);

describe("built-client baseline comparability", () => {
  it("keeps unmatched historical candidates unresolved when companion coverage is missing", () => {
    const candidate = finding({ taxonomy: "Client-inlined secret — pattern candidate", location: "[built-client-assets] dist/client.js:1" });
    const result = diffAgainstBaseline([candidate], []);
    expect(result.counts).toEqual({ resolved: 0, persistent: 0, new: 0 });
    expect(result.unresolved).toMatchObject([{ baselineStatus: "unresolved", baselineReason: expect.stringContaining("absence is not remediation") }]);
    expect(result.comparison.denominators.comparablePrior).toBe(0);
    const added = diffAgainstBaseline([], [candidate]);
    expect(added.counts.new).toBe(0);
    expect(added.comparison.denominators.comparableCurrent).toBe(0);
    const ordinary = finding();
    expect(diffAgainstBaseline([ordinary], []).counts.resolved).toBe(1);
  });

  it("preserves explicit source-only bundle evidence through a baseline transformation", () => {
    const builtBundle = assembleReadinessBuiltBundleDocumentV1({ schemaVersion: 1, kind: "harvey-readiness-built-bundle-retained-source", availability: "not-assessed", reasonCode: "source-only" });
    const meta = { client: "c", subtitle: "s", date: "d", commit: "c", auditor: "a", confidential: true, overallHealth: 5, tenantIsolation: "u", authModel: "u", headline: "h", scope: "s", methodology: "m", outOfScope: "o" };
    const document: FindingsDocument = { meta, findings: [finding()], auditContext: context("current"), builtBundle };
    const result = applyBaseline(document, { meta, findings: [finding()], auditContext: context("prior") });
    expect(result.builtBundle).toEqual(builtBundle);
    expect(validateFindings(result, { expectedBuiltBundle: builtBundle }).ok).toBe(true);
  });
});

async function readinessDiffFixture(members = ["a", "b"], failed = false): Promise<ReadinessEvidenceDeliveryV1> {
  const root = mkdtempSync(join(tmpdir(), "harvey-readiness-diff-"));
  try {
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "diff-fixture", packageManager: "npm@10.9.2", workspaces: members.map((name) => `apps/${name}`) }));
    writeFileSync(join(root, "package-lock.json"), '{"lockfileVersion":3,"packages":{}}');
    for (const name of members) {
      mkdirSync(join(root, "apps", name), { recursive: true });
      writeFileSync(join(root, "apps", name, "package.json"), JSON.stringify({ name, scripts: { test: "node test.cjs" } }));
    }
    const plan = discoverReadinessPlan(root);
    const binding = bindReadinessPlanV1(plan, await captureSourceSentinel(root));
    const context = createReadinessReceiptContext(plan, { approvedEnvNames: [], environment: {} });
    const receipts = plan.stages.map((stage) => {
      const diagnostic = { reasonCode: "schema-diff-fixture", reason: `Evidence for ${stage.id}`, provenance: ["schema-only diff fixture; no target process"], falsifier: `Retain an authorized observation for ${stage.id}`, assessedAt: "2026-09-26T00:00:00.000Z" };
      return failed && stage.kind === "test" && stage.workspaceId === "workspace:apps/a"
        ? createReadinessFailureReceipt(context, stage.id, diagnostic)
        : createReadinessNotAssessedReceipt(context, stage.id, { ...diagnostic, blockedByStageIds: stage.prerequisiteStageIds });
    });
    const execution = closeReadinessExecutionV1(context, { binding, receipts, cleanup: { status: "not-required", root: null, reason: "No target process in schema diff fixture" } });
    const pair = createReadinessArtifactsV1(context, { binding, execution });
    return assembleReadinessDelivery({ artifacts: { descriptorJson: pair.descriptorJson, executionJson: pair.executionJson }, bindings: { descriptorSha256: pair.descriptorSha256, executionSha256: pair.executionSha256, originalPlanSha256: binding.planSha256, sourceContentSha256: binding.source.contentSha256 } });
  } finally { rmSync(root, { recursive: true, force: true }); }
}

/** Synthetic declared artifacts: paired validation confers no execution authenticity. */
function readinessProjectionVariant(input: ReadinessEvidenceDeliveryV1, edit: (descriptor: ReadinessValidationDescriptorV1, execution: ReadinessExecutionV1) => void): ReadinessEvidenceDeliveryV1 {
  const descriptor = structuredClone(input.descriptor);
  const execution = structuredClone(input.execution);
  edit(descriptor, execution);
  const sha = (text: string) => createHash("sha256").update(text, "utf8").digest("hex");
  const executionJson = JSON.stringify(execution);
  descriptor.execution = { ...descriptor.execution, sha256: sha(executionJson), bytes: Buffer.byteLength(executionJson) };
  const descriptorJson = JSON.stringify(descriptor);
  return assembleReadinessDelivery({ artifacts: { descriptorJson, executionJson }, bindings: { ...input.bindings, descriptorSha256: sha(descriptorJson), executionSha256: sha(executionJson) }, rawPlanExport: input.rawPlanExport });
}

describe("readiness evidence comparison (#1898)", () => {
  it("uses stable upstream identities after workspace declaration reordering", async () => {
    const previous = await readinessDiffFixture(["a", "b"]);
    const current = await readinessDiffFixture(["b", "a"]);
    const result = diffReadiness(previous, current);
    expect(result.status).toBe("compared");
    expect(result.entries).toHaveLength(previous.descriptor.workspaces.length + previous.descriptor.stages.length);
    expect(result.entries.every((entry) => entry.status === "unchanged")).toBe(true);
    expect(result.entries.filter((entry) => entry.id === "stage:workspace:root:install")).toHaveLength(1);
  });

  it("ignores display names and command presentation prose without accepting reordered malformed carriers", async () => {
    const previous = await readinessDiffFixture();
    const current = readinessProjectionVariant(previous, (descriptor, execution) => {
      descriptor.workspaces[0]!.name = "A cosmetic workspace label";
      for (const stage of descriptor.stages) {
        for (const provenance of stage.provenance) provenance.detail = "Cosmetic command formatting: npm   run   test";
        const receipt = execution.stages.find((row) => row.stageId === stage.id)!;
        receipt.provenance = structuredClone(stage.provenance);
      }
    });
    expect(diffReadiness(previous, current).entries.every((entry) => entry.status === "unchanged")).toBe(true);
    const malformed = structuredClone(current);
    malformed.descriptor.workspaces.reverse();
    expect(() => diffReadiness(previous, malformed)).toThrow(/readiness/);
  });

  it("reports argv-only drift as configuration change with the same identity and outcome", async () => {
    const previous = await readinessDiffFixture();
    const id = "stage:workspace:apps/a:test";
    const current = readinessProjectionVariant(previous, (descriptor, execution) => {
      const stage = descriptor.stages.find((row) => row.id === id)!;
      const receipt = execution.stages.find((row) => row.stageId === id)!;
      if (stage.assessment !== "planned" || !receipt.command) throw new Error("expected planned test");
      stage.command.args.push("--", "--reporter=dot");
      stage.configurationSha256 = createHash("sha256").update(JSON.stringify(stage.command.args)).digest("hex");
      receipt.command.args = [...stage.command.args];
    });
    const result = diffReadiness(previous, current);
    expect(result.entries.find((entry) => entry.id === id)).toMatchObject({ status: "changed", configurationDrift: "changed", outcomeDrift: "unchanged", qualityChange: "not-inferred", previousStatus: "not-assessed", currentStatus: "not-assessed" });
    expect(result.entries.some((entry) => entry.status === "resolved" || entry.status === "new")).toBe(false);
    expect(result.entries.every((entry) => entry.qualityChange === "not-inferred")).toBe(true);
  });

  it("separates outcome drift from unchanged configuration", async () => {
    const previous = await readinessDiffFixture();
    const current = await readinessDiffFixture(["a", "b"], true);
    expect(diffReadiness(previous, current).entries.find((entry) => entry.id === "stage:workspace:apps/a:test")).toMatchObject({ status: "changed", configurationDrift: "unchanged", outcomeDrift: "changed", previousStatus: "not-assessed", currentStatus: "failed", qualityChange: "not-inferred" });
  });

  it("exposes cleanup outcome drift even when every stage receipt stays the same", async () => {
    const previous = await readinessDiffFixture();
    const current = readinessProjectionVariant(previous, (_descriptor, execution) => {
      execution.cleanup = { status: "failed", root: null, reasonCode: "unrecognized-target", reason: "Synthetic cleanup identity was not recognized", falsifier: "Retain the recognized disposable target identity" };
      execution.status = "failed";
    });
    const result = diffReadiness(previous, current);
    expect(result.entries.every((entry) => entry.status === "unchanged")).toBe(true);
    expect(result.executionOutcomeDrift).toBe("changed");
    expect(result.current).toMatchObject({ state: "available", status: "failed", cleanupStatus: "failed" });
  });

  it("new and resolved mean presence in complete evidence populations, including workspace removal", async () => {
    const previous = await readinessDiffFixture(["a", "b"]);
    const current = await readinessDiffFixture(["a", "c"]);
    const result = diffReadiness(previous, current);
    expect(result.entries.find((entry) => entry.id === "workspace:apps/b")).toMatchObject({ status: "resolved", presence: { previous: true, current: false }, outcomeDrift: "not-comparable", qualityChange: "not-inferred" });
    expect(result.entries.find((entry) => entry.id === "workspace:apps/c")).toMatchObject({ status: "new", presence: { previous: false, current: true }, outcomeDrift: "not-comparable" });
    expect(result.entries.find((entry) => entry.id === "stage:workspace:root:install")?.status).toBe("unchanged");
    expect(result.interpretation.resolved).toBe("evidence-no-longer-in-current-plan");
  });

  it("historical absence and fresh not-requested evidence remain unknown, never resolution", async () => {
    const available = await readinessDiffFixture();
    for (const unavailable of [undefined, createReadinessDisclosureV1("not-requested"), createReadinessDisclosureV1("execution-evidence-unavailable")]) {
      for (const [before, after] of [[available, unavailable], [unavailable, available]] as const) {
        const result = diffReadiness(before, after);
        expect(result.status).toBe("unknown");
        expect(result.entries).not.toHaveLength(0);
        expect(result.entries.every((entry) => entry.status === "unknown" && entry.outcomeDrift === "unknown" && entry.configurationDrift === "unknown")).toBe(true);
      }
    }
    expect(diffReadiness(undefined, undefined)).toMatchObject({ status: "unknown", entries: [], previous: { reasonCode: "readiness-field-absent" } });
  });

  it("recomputes serialized comparison from the full retained prior and current evidence", async () => {
    const previous = await readinessDiffFixture(["a", "b"]);
    const current = await readinessDiffFixture(["a", "c"], true);
    const diff = diffReadiness(previous, current);
    expect(validateReadinessDiffV1(JSON.parse(JSON.stringify(diff)), current)).toEqual(diff);
    const mutants = [
      { ...diff, schemaVersion: 999 },
      { ...diff, unexpected: "undeclared claim" },
      { ...diff, entries: diff.entries.slice(1) },
      { ...diff, entries: [...diff.entries, diff.entries[0]] },
      { ...diff, current: { ...diff.current, executionSha256: "f".repeat(64) } },
      { ...diff, entries: diff.entries.map((row) => ({ ...row, configurationDrift: "unchanged" })) },
      { ...diff, interpretation: { ...diff.interpretation, qualityChange: "improved" } },
    ];
    for (const value of mutants) expect(() => validateReadinessDiffV1(value, current)).toThrow(/readiness diff|Readiness diff/);
    const malformed = structuredClone(diff); malformed.previousDelivery = structuredClone(previous); malformed.previousDelivery.execution.stages.pop();
    expect(() => validateReadinessDiffV1(malformed, current)).toThrow(/readiness/);
    expect(() => validateReadinessDiffV1(diff, previous)).toThrow(/Readiness diff/);
  });

  it("preserves both complete populations when target continuity is unproved", async () => {
    const previous = await readinessDiffFixture(["a", "b"]);
    const current = await readinessDiffFixture(["a", "c"], true);
    const diff = diffReadiness(previous, current, { status: "not-established", reason: "The two audit contexts name different targets.", provenance: ["baseline context"] });
    expect(diff.previousDelivery).toEqual(previous);
    expect(diff.previous.state).toBe("available");
    expect(diff.current.state).toBe("available");
    expect(diff.status).toBe("unknown");
    expect(diff.executionOutcomeDrift).toBe("unknown");
    expect(diff.entries.every((row) => row.status === "unknown" && row.configurationDrift === "unknown" && row.outcomeDrift === "unknown" && row.receiptChanged === null)).toBe(true);
    expect(diff.entries.some((row) => row.id === "workspace:apps/b" && row.presence.previous === true)).toBe(true);
    expect(validateReadinessDiffV1(diff, current)).toEqual(diff);
  });

  it("refuses lost, duplicated or changed original evidence instead of treating it as resolved", async () => {
    const original = await readinessDiffFixture();
    for (const mutate of [
      (value: ReadinessEvidenceDeliveryV1) => { value.execution.stages.pop(); },
      (value: ReadinessEvidenceDeliveryV1) => { value.execution.stages.push(value.execution.stages[0]!); },
      (value: ReadinessEvidenceDeliveryV1) => { value.artifacts.executionJson += " "; },
    ]) {
      const altered = structuredClone(original); mutate(altered);
      expect(() => diffReadiness(original, altered)).toThrow(/readiness/);
    }
  });
});

describe("legacy M2 app-route taxonomy alias (#1464)", () => {
  const legacy = (over: Partial<Finding>): Finding => ({
    id: "M2-APP-NO-RATE-LIMIT", title: "NO-RATE-LIMIT: proven by live app-route probe", severity: "High", confidence: "Confirmed",
    category: "Dynamic pen-test (M2)", taxonomy: "M2 \u2014 App-route / seam probe", location: "http://127.0.0.1:3000/api/coupon/redeem",
    status: "Proven", evidence: "e", impact: "i", fix: "f", value: 4, ease: 3, safety: 4, ...over,
  });
  const current = (findingId: string, url = "http://127.0.0.1:3000/api/coupon/redeem"): Finding =>
    verifyResultToFinding({
      findingId, verdict: "proven", severity: "High", evidence: "i",
      repro: { request: { method: "POST", url, headers: {} }, expected: "throttled", actual: "5/5 accepted" },
    });

  it("gives a pre-#1411 shared-label row the same identity as its per-class successor", () => {
    expect(findingIdentity(legacy({}))).toBe(findingIdentity(current("NO-RATE-LIMIT")));
  });

  it("aliases the external-target label by its M2-EXT id suffix", () => {
    const old = legacy({ id: "M2-EXT-DIRECT-SERVICE-CALL", taxonomy: "M2 \u2014 External-target app-route probe" });
    const now = legacy({ id: "M2-EXT-DIRECT-SERVICE-CALL", taxonomy: "M2 \u2014 External-target app-route / DIRECT-SERVICE-CALL" });
    expect(findingIdentity(old)).toBe(findingIdentity(now));
  });

  it("keeps a different class at the same URL a different finding", () => {
    expect(findingIdentity(legacy({}))).not.toBe(findingIdentity(current("MISSING-AUTH-SWEEP")));
  });

  it("does not alias the legacy label when the id carries no class", () => {
    expect(findingIdentity(legacy({ id: "F-01" }))).not.toBe(findingIdentity(current("NO-RATE-LIMIT")));
  });
});

describe("two-engagement diff across the per-class M2 taxonomy (#1464)", () => {
  // Baseline: the committed pre-#1411 rows. Current: what verifyResultToFinding emits today for the
  // same classes at the same URLs. The seam is the same-URL class pair.
  const legacyRows = (JSON.parse(readFileSync(new URL("../reports/vuln-seam-app/M2.pass.json", import.meta.url), "utf8")) as { findings: Finding[] })
    .findings.filter((f) => f.id.startsWith("M2-APP-") && f.taxonomy === "M2 \u2014 App-route / seam probe");
  const currentRows = legacyRows.map((f) => verifyResultToFinding({
    findingId: f.id.slice("M2-APP-".length), verdict: "proven", severity: "High", evidence: f.impact,
    repro: { request: { method: "POST", url: f.location, headers: {} }, expected: "e", actual: "a" },
  }));

  it("reads real pre-rename rows", () => {
    expect(legacyRows.length).toBeGreaterThan(0);
  });

  // OPERATOR RULING PENDING (awaiting-decision on GitLab #1464): whether `unresolved / possible
  // carry-over` satisfies the issue's word "persistent". This asserts the MEASURED outcome, not a
  // ruling; if the ruling is "persistent", change this assertion deliberately.
  it("same-engine contexts: legacy rows are neither resolved nor new but unresolved carry-over", () => {
    const r = diffAgainstBaseline(legacyRows, currentRows);
    expect(r.counts).toEqual({ resolved: 0, persistent: 0, new: 0 });
    expect(r.unresolved).toHaveLength(legacyRows.length);
    for (const f of currentRows.map((c) => r.findings.find((x) => x.id === c.id)!)) {
      expect(f.baselineStatus).toBe("unresolved");
      expect(f.lowConfidenceMatch).toBe(f.id);
    }
  });

  it("across the rename (producer engine changed): tool-change, nothing claimed resolved or new", () => {
    const r = rawDiff(legacyRows, currentRows, {
      priorContext: { ...context("prior"), producerVersions: { engine: "pre-1411" } },
      currentContext: { ...context("current"), producerVersions: { engine: "post-1411" } },
    });
    expect(r.comparison.kind).toBe("tool-change");
    expect(r.counts).toEqual({ resolved: 0, persistent: 0, new: 0 });
  });
});

describe("finding identity (#457)", () => {
  it("discloses legacy scope assignments and rejects ambiguous multiversion mappings", () => {
    const ordinary = diffAgainstBaseline([], []);
    expect(ordinary.comparison.limitations.join(" ")).toContain("assignment was not verified");
    const versions = { [JSON.stringify(["scanner", "1"])]: "1", [JSON.stringify(["scanner", "2"])]: "2" };
    const ambiguous = rawDiff([], [], { priorContext: { ...context("prior"), producerVersions: versions }, currentContext: { ...context("current"), producerVersions: versions } });
    expect(ambiguous.comparison.kind).toBe("incompatible");
    expect(ambiguous.comparison.limitations.join(" ")).toContain("which version examined each scope");
  });

  it("is stable under line-number churn — a moved-but-same finding is persistent", () => {
    const prior = [finding({ id: "F-01", location: "lib/rls.ts:42" })];
    // Same rule + file, code shifted down 45 lines. The ONLY difference is the raw line.
    const current = [finding({ id: "F-07", location: "lib/rls.ts:87" })];
    const diff = diffAgainstBaseline(prior, current);
    expect(diff.counts).toEqual({ resolved: 0, persistent: 1, new: 0 });
    expect(diff.findings[0]?.baselineStatus).toBe("persistent");
  });

  // GitLab #1866 fix round 4 (306-R3-1): gitleaks prints a multi-line match as `path:start-end`, so the
  // range is positional churn too. The pinned shapes keep the normalisation they had before.
  it("reads a line range as positional churn, and leaves the other colon shapes as they were", () => {
    expect(normalizeLocation("[source] a/key.pem:4-10")).toBe(normalizeLocation("[source] a/key.pem:4"));
    expect(normalizeLocation("[git-history] a/key.pem:4-10 (commit abc)")).toBe(normalizeLocation("[git-history] a/key.pem:4 (commit abc)"));
    expect(normalizeLocation("src/a.ts:12:5")).toBe("src/a.ts");
    expect(normalizeLocation("http://host:8080/x")).toBe("http:/host/x");
    expect(normalizeLocation("foo.ts:3-bar")).toBe("foo.ts-bar");
  });

  it("keeps a gitleaks private-key row persistent, with one tracker marker, when its block moves", () => {
    const key = (start: number, end: number): Finding => parseGitleaksFindings([{ RuleID: "private-key", Description: "Private Key", File: "app/certs/server.pem", StartLine: start, EndLine: end, Secret: "x", Match: "-----BEGIN RSA PRIVATE KEY-----" }], "source")[0]!;
    const prior = key(20, 46);
    const current = key(23, 49);
    expect([prior.location, current.location]).toEqual(["[source] app/certs/server.pem:20-46", "[source] app/certs/server.pem:23-49"]);
    expect(findingMarker(current)).toBe(findingMarker(prior));
    const diff = diffAgainstBaseline([prior], [current]);
    expect(diff.findings.map((f) => f.baselineStatus)).toEqual(["persistent"]);
    expect(diff.counts.persistent).toBe(1);
  });

  // GitLab #1866 fix round 5 (306-R4-1): only a scope-labelled location reads its range as churn. A jscpd
  // pair prints `a.ts:84-104 ↔ b.ts:85-105`, and its end lines keep two pairs between the same files apart.
  it("reads a gitleaks range in a path with a space as churn too", () => {
    expect(normalizeLocation("[source] my dir/k.pem:4-10")).toBe(normalizeLocation("[source] my dir/k.pem:4"));
  });

  const clonePairs = (): Finding[] => jscpdToFindings({
    statistics: { total: { percentage: 5, duplicatedLines: 40, lines: 800 } },
    duplicates: [[84, 104, 85, 105], [6, 23, 5, 22]].map(([s1, e1, s2, e2]) => ({
      format: "typescript", lines: e1! - s1! + 1, tokens: 120, fragment: `const a${s1} = 1;\nreturn a${s1};`,
      firstFile: { name: "app/api/global/route.ts", start: s1!, end: e1! }, secondFile: { name: "app/api/tenant/route.ts", start: s2!, end: e2! },
    })),
  } as Parameters<typeof jscpdToFindings>[0]);

  it("keeps an M4 clone pair's identity as it was before the gitleaks range rule", () => {
    const [first, second] = clonePairs();
    expect(first!.location).toBe("app/api/global/route.ts:84-104 ↔ app/api/tenant/route.ts:85-105");
    expect(findingIdentity(first!)).toBe("m4 — duplication::app/api/global/route.ts-104 ↔ app/api/tenant/route.ts-105");
    expect(findingIdentity(second!)).toBe("m4 — duplication::app/api/global/route.ts-23 ↔ app/api/tenant/route.ts-22");
  });

  it("files two M4 pairs between the same two files as two tickets, none skipped", async () => {
    const rows = clonePairs();
    expect(new Set(rows.map((row) => findingMarker(row))).size).toBe(2);
    const bodies: { id: string; body: string }[] = [];
    const create = async (input: { description: string }) => {
      const id = `T-${bodies.length + 1}`;
      bodies.push({ id, body: input.description });
      return { id, url: `u/${id}` };
    };
    const tracker = {
      createEpic: create, createStory: create, setLabels: async () => {}, setEstimate: async () => {}, attachBrief: async () => ({ url: "x" }), updateStory: async () => {},
      findByMarker: async (marker: string) => { const hit = bodies.find((entry) => entry.body.includes(marker)); return hit ? { id: hit.id, url: `u/${hit.id}` } : null; },
    } as unknown as Parameters<typeof fileFindings>[0];
    const result = await fileFindings(tracker, rows, { paid: true, grouping: "flat" });
    expect([result.created.length, result.skipped.length, result.failed.length]).toEqual([2, 0, 0]);
  });

  it("does not merge changed evidence on taxonomy and location alone", () => {
    // If identity ever starts keying on title/severity/evidence/score, this flips to new+resolved.
    const prior = [finding({ id: "F-01", title: "50 policies re-evaluate auth", severity: "Perf", value: 4, ease: 4, safety: 4 })];
    const current = [finding({ id: "F-03", title: "48 policies re-evaluate auth", severity: "Low", value: 2, ease: 5, safety: 5, evidence: "reworded" })];
    const diff = diffAgainstBaseline(prior, current);
    expect(statuses(diff.findings)).toEqual(["unresolved"]);
    expect(diff.unresolved).toHaveLength(1);
    expect(diff.resolved).toHaveLength(0);
  });

  it("distinguishes rule class — same location, different taxonomy is a different finding", () => {
    const prior = [finding({ id: "F-01", taxonomy: "Missing index", location: "main DB" })];
    const current = [finding({ id: "F-02", taxonomy: "auth_rls_initplan", location: "main DB" })];
    const diff = diffAgainstBaseline(prior, current);
    // Not the same finding: the old one is resolved, the new one is new.
    expect(diff.counts).toEqual({ resolved: 1, persistent: 0, new: 1 });
  });

  it("normalizeLocation strips lines, columns, and github anchors without folding file case", () => {
    expect(normalizeLocation("lib/Rls.ts:42:10")).toBe("lib/Rls.ts");
    expect(normalizeLocation("lib/rls.ts#L42-L48")).toBe("lib/rls.ts");
    expect(normalizeLocation("app/api/chat/route.ts (line 210)")).toBe("app/api/chat/route.ts");
  });

  it("findingIdentity ignores line but keeps taxonomy+path", () => {
    expect(findingIdentity(finding({ location: "lib/rls.ts:42" }))).toBe(findingIdentity(finding({ location: "lib/rls.ts:99" })));
    expect(findingIdentity(finding({ taxonomy: "a" }))).not.toBe(findingIdentity(finding({ taxonomy: "b" })));
  });

  it("canonicalizes equivalent rooted spellings and symlinks but preserves case-sensitive files", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-finding-identity-"));
    try {
      mkdirSync(join(root, "src"), { recursive: true });
      writeFileSync(join(root, "src", "a.ts"), "export {}\n");
      symlinkSync("src/a.ts", join(root, "alias.ts"));
      const options = { root, caseSensitive: true };
      const locations = [
        "src/a.ts:7",
        "./src//a.ts:19",
        join(root, "src", "a.ts") + ":88",
        "alias.ts:3",
      ];
      expect(new Set(locations.map((location) => findingIdentity(finding({ location }), options))).size).toBe(1);

      const diff = diffAgainstBaseline(
        [finding({ id: "old", location: "./src//a.ts:7" })],
        [finding({ id: "new", location: "alias.ts:99" })],
        options,
      );
      expect(diff.counts).toEqual({ resolved: 0, persistent: 1, new: 0 });
      expect(findingIdentity(finding({ location: "src/Foo.ts" }), options)).not.toBe(
        findingIdentity(finding({ location: "src/foo.ts" }), options),
      );
      expect(findingIdentity(finding({ location: "src/Foo.ts" }), { ...options, caseSensitive: false })).toBe(
        findingIdentity(finding({ location: "src/foo.ts" }), { ...options, caseSensitive: false }),
      );
      expect(normalizeLocation("../outside.ts", options)).toMatch(/^external:/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("classifies a Windows path on another drive as external", () => {
    expect(normalizeLocation("D:\\outside\\src\\a.ts", { root: "C:\\repo", caseSensitive: false })).toBe(
      "external:d:/outside/src/a.ts",
    );
  });
});

// GitLab #1471 (operator ruling 2026-11-18): identity version 3 reads a backslash as a filename character unless
// the location or its root is Windows-shaped. Version 2 read it as a separator, so a file named `a\b.ts` and the
// file `a/b.ts` were one finding in the baseline comparison, and which of the two was "persistent" followed row order.
describe("literal backslash filenames under identity version 3 (GitLab #1471)", () => {
  const LITERAL = "src/a\\b.ts";
  const NESTED = "src/a/b.ts";
  const superseded = { identityVersion: 2 as const };

  it("states version 3 as the current identity", () => {
    expect(FINDING_IDENTITY_VERSION).toBe(3);
  });

  it.skipIf(sep !== "/").each([true, false])("gives the literal name and the nested path different identities in a tree that holds both (caseSensitive=%s)", (caseSensitive) => {
    const root = mkdtempSync(join(tmpdir(), "harvey-identity-v3-"));
    try {
      mkdirSync(join(root, "src", "a"), { recursive: true });
      writeFileSync(join(root, LITERAL), "export {}\n");
      writeFileSync(join(root, NESTED), "export {}\n");
      for (const options of [{ root, caseSensitive }, { caseSensitive }]) {
        expect(normalizeLocation(`${LITERAL}:4`, options)).toBe(LITERAL);
        expect(normalizeLocation(`${NESTED}:4`, options)).toBe(NESTED);
        expect(findingIdentity(finding({ location: LITERAL }), options)).not.toBe(findingIdentity(finding({ location: NESTED }), options));
        expect(semanticFindingIdentity(finding({ location: `${LITERAL}:1` }), options)).not.toBe(semanticFindingIdentity(finding({ location: `${NESTED}:9` }), options));
        // The superseded version joined them: this is the value the migration map carries.
        expect(semanticFindingIdentity(finding({ location: LITERAL }), { ...options, ...superseded })).toBe(semanticFindingIdentity(finding({ location: NESTED }), options));
        // A location with no backslash has one identity under both versions.
        expect(semanticFindingIdentity(finding({ location: NESTED }), { ...options, ...superseded })).toBe(semanticFindingIdentity(finding({ location: NESTED }), options));
      }
      expect(normalizeLocation(join(root, LITERAL), { root, caseSensitive })).toBe(LITERAL);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("still reads a backslash as a separator where the location or its root is Windows-shaped", () => {
    expect(normalizeLocation("src\\a.ts", { root: "C:\\repo" })).toBe("src/a.ts");
    expect(normalizeLocation("C:\\repo\\src\\a.ts", { root: "C:\\repo" })).toBe("src/a.ts");
    expect(normalizeLocation("src\\a.ts", { root: "\\\\server\\share\\repo" })).toBe("src/a.ts");
    expect(normalizeLocation("src\\a.ts", { root: "//server/share/repo" })).toBe("src/a.ts");
    expect(normalizeLocation("src\\a.ts", { root: "/repo", caseSensitive: true })).toBe("src\\a.ts");
  });

  // Rows with both files in one comparison, in both orders: under version 2 the two shared a key, so the single prior
  // row went to whichever current row came first.
  it.each([
    ["literal first", [LITERAL, NESTED]],
    ["nested first", [NESTED, LITERAL]],
  ])("matches a prior finding at the nested path to the nested path only (%s)", (_name, order) => {
    const diff = diffAgainstBaseline([finding({ id: "prior", location: `${NESTED}:3` })], order.map((location) => finding({ id: location, location: `${location}:8` })));
    expect(diff.counts.persistent).toBe(1);
    expect(Object.fromEntries(diff.findings.map((f) => [f.id, f.baselineStatus]))).toEqual({ [NESTED]: "persistent", [LITERAL]: "unresolved" });
    // The prior row is taken by its own file, so the literal name has no version-2 partner left to name.
    expect(diff.comparison.supersededIdentityMatches).toBeUndefined();
  });

  it.each([
    ["both, same order", [NESTED, LITERAL], [NESTED, LITERAL]],
    ["both, opposite order", [NESTED, LITERAL], [LITERAL, NESTED]],
    ["a baseline written before version 3 that spells the literal name", [LITERAL], [LITERAL]],
  ])("keeps every finding persistent when both audits spell each file the same way (%s)", (_name, prior, current) => {
    const diff = diffAgainstBaseline(prior.map((location) => finding({ location: `${location}:3` })), current.map((location) => finding({ location: `${location}:77` })));
    expect(diff.counts).toEqual({ resolved: 0, persistent: prior.length, new: 0 });
    expect(diff.comparison.supersededIdentityMatches).toBeUndefined();
  });

  it.each([
    ["the prior audit spelt a separator the current one spells as a name", NESTED, LITERAL],
    ["the prior audit spelt a backslash the current one spells as a separator", LITERAL, NESTED],
  ])("names a pair only version 2 joined as a migration candidate and never as persistent (%s)", (_name, priorLocation, currentLocation) => {
    const prior = finding({ id: "prior", location: `${priorLocation}:3` });
    const current = finding({ id: "current", location: `${currentLocation}:8` });
    const diff = diffAgainstBaseline([prior], [current]);
    expect(diff.counts).toEqual({ resolved: 0, persistent: 0, new: 0 });
    expect(diff.findings[0]).toMatchObject({ baselineStatus: "unresolved", lowConfidenceMatch: "prior", baselineReason: expect.stringContaining("only under finding-identity version 2") });
    expect(diff.unresolved).toMatchObject([{ id: "prior", baselineStatus: "unresolved", baselineReason: expect.stringContaining("only under finding-identity version 2") }]);
    expect(diff.comparison.supersededIdentityMatches).toEqual([{ supersededVersion: 2, priorId: "prior", currentId: "current", priorContentKey: contentIdentity(prior), currentContentKey: contentIdentity(current) }]);
    expect(diff.comparison.limitations.filter((line) => line.includes("finding-identity version 2"))).toEqual([expect.stringContaining("1 pair(s)")]);

    // The reviewed mapping is the existing identityMigrations row, filled from the candidate's content keys.
    const [candidate] = diff.comparison.supersededIdentityMatches!;
    const reviewed = diffAgainstBaseline([prior], [current], { migrations: [{ priorContentKey: candidate!.priorContentKey, currentContentKey: candidate!.currentContentKey, reason: "same file, respelt", reviewedBy: "fixture-reviewer" }] });
    expect(reviewed.counts.persistent).toBe(1);
    expect(reviewed.findings[0]).toMatchObject({ baselineStatus: "persistent", baselineReason: expect.stringContaining("Reviewed identity migration: same file, respelt") });
    expect(reviewed.comparison.supersededIdentityMatches).toBeUndefined();
  });

  // Under version 2 the two rows shared one tracker marker, so the second was skipped as already filed.
  it.each([
    ["literal first", [LITERAL, NESTED]],
    ["nested first", [NESTED, LITERAL]],
  ])("files one ticket for each of the two files, none skipped (%s)", async (_name, order) => {
    const bodies: { id: string; body: string }[] = [];
    const create = async (input: { description: string }) => {
      const id = `T-${bodies.length + 1}`;
      bodies.push({ id, body: input.description });
      return { id, url: `u/${id}` };
    };
    const tracker = {
      createEpic: create, createStory: create, setLabels: async () => {}, setEstimate: async () => {}, attachBrief: async () => ({ url: "x" }), updateStory: async () => {},
      findByMarker: async (marker: string) => { const hit = bodies.find((entry) => entry.body.includes(marker)); return hit ? { id: hit.id, url: `u/${hit.id}` } : null; },
    } as unknown as Parameters<typeof fileFindings>[0];
    const result = await fileFindings(tracker, order.map((location) => finding({ id: location, location: `${location}:8` })), { paid: true, grouping: "flat" });
    expect([result.created.length, result.skipped.length, result.failed.length]).toEqual([2, 0, 0]);
  });

  it("names no candidate for two findings that differ in more than the backslash", () => {
    const diff = diffAgainstBaseline([finding({ id: "prior", location: NESTED, evidence: "one" })], [finding({ id: "current", location: LITERAL, evidence: "two" })]);
    expect(diff.comparison.supersededIdentityMatches).toBeUndefined();
    expect(diff.findings[0]!.baselineReason).not.toContain("finding-identity version 2");
  });

  // A pair equal under version 3 that stays unmatched for want of provenance, or because the audits name different
  // targets, is not a version-2 match: the wrapper above always supplies matching contexts, so these rows call the
  // production function with the contexts a legacy baseline really has.
  const otherTarget: AuditContext = { ...context("prior"), target: { id: "another-target", revision: "prior" } };
  it.each([
    ["no audit context on either side", {}],
    ["the two audits name different targets", { priorContext: otherTarget, currentContext: context("current") }],
    ["no audit context, under a Windows root", { root: "C:\\repo" }],
  ])("names no version-2 candidate for the same backslash location left unmatched for another reason (%s)", (_name, options) => {
    const windows = "root" in options;
    const location = windows ? "src\\a.ts" : LITERAL;
    const diff = rawDiff([finding({ id: "prior", location: `${location}:3` })], [finding({ id: "current", location: `${location}:9` })], options);
    expect(diff.counts.persistent).toBe(0);
    expect(diff.comparison.kind).toBe("incompatible");
    expect(diff.comparison.supersededIdentityMatches).toBeUndefined();
    expect(diff.comparison.limitations.filter((line) => line.includes("finding-identity version 2"))).toEqual([]);
    expect(diff.findings[0]!.baselineReason).toBe("Possible prior identity has changed evidence or location; explicit reviewed migration is required.");
    expect(diff.unresolved[0]!.baselineReason).not.toContain("finding-identity version 2");
  });

  // Several prior rows in one comparison, in both orders: only the row whose version-3 identity differs is a candidate.
  it.each([
    ["literal first", [LITERAL, NESTED]],
    ["nested first", [NESTED, LITERAL]],
  ])("with no audit context, names only the prior row that version 3 tells apart (%s)", (_name, order) => {
    const diff = rawDiff(order.map((location) => finding({ id: `prior ${location}`, location: `${location}:3` })), [finding({ id: "current", location: `${LITERAL}:9` })]);
    expect(diff.comparison.supersededIdentityMatches?.map((row) => [row.priorId, row.currentId])).toEqual([[`prior ${NESTED}`, "current"]]);
    expect(Object.fromEntries(diff.unresolved.map((f) => [f.id, f.baselineReason?.includes("finding-identity version 2")]))).toEqual({ [`prior ${NESTED}`]: true, [`prior ${LITERAL}`]: false });
  });

  it("carries no version-2 candidate through applyBaseline for a baseline that is a bare findings array", () => {
    const meta = { client: "C" } as ReportMeta;
    const out = applyBaseline({ meta, findings: [finding({ id: "current", location: `${LITERAL}:9` })], auditContext: context("current") }, [finding({ id: "prior", location: `${LITERAL}:3` })]);
    expect(out.baseline!.comparison!.supersededIdentityMatches).toBeUndefined();
    expect(out.findings[0]!.baselineReason).not.toContain("finding-identity version 2");
  });

  // The location text holds no backslash here; the file it resolves to does. Version 2 folded the resolved name too.
  it.skipIf(sep !== "/").each([true, undefined])("names a pair version 2 joined through a link to a backslash-named file (caseSensitive=%s)", (caseSensitive) => {
    const root = mkdtempSync(join(tmpdir(), "harvey-identity-v3-"));
    try {
      mkdirSync(join(root, "src"), { recursive: true });
      writeFileSync(join(root, LITERAL), "export {}\n");
      symlinkSync(LITERAL, join(root, "alias.ts"));
      const options = { root, caseSensitive };
      expect(normalizeLocation("alias.ts:1", options)).toBe(LITERAL);
      expect(normalizeLocation("alias.ts:1", { ...options, ...superseded })).toBe(NESTED);
      for (const [priorLocation, currentLocation] of [["alias.ts", NESTED], [NESTED, "alias.ts"]]) {
        const diff = diffAgainstBaseline([finding({ id: "prior", location: `${priorLocation}:1` })], [finding({ id: "current", location: `${currentLocation}:2` })], options);
        expect(diff.counts.persistent).toBe(0);
        expect(diff.comparison.supersededIdentityMatches?.map((row) => [row.priorId, row.currentId])).toEqual([["prior", "current"]]);
        expect(diff.findings[0]!.baselineReason).toContain("only under finding-identity version 2");
      }
      // The link and the literal spelling are one file under version 3, so they match and no candidate is named.
      const same = diffAgainstBaseline([finding({ id: "prior", location: "alias.ts:1" })], [finding({ id: "current", location: `${LITERAL}:2` })], options);
      expect(same.counts.persistent).toBe(1);
      expect(same.comparison.supersededIdentityMatches).toBeUndefined();
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("carries the candidates through applyBaseline into a document that passes findings validation", () => {
    const meta: ReportMeta = {
      client: "C", subtitle: "s", date: "2026-12-25", commit: "x", auditor: "a", confidential: true,
      overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc",
      methodology: "m", outOfScope: "none",
    };
    const doc: FindingsDocument = { meta, findings: [finding({ id: "current", location: LITERAL })], auditContext: context("current") };
    const out = applyBaseline(doc, { meta, findings: [finding({ id: "prior", location: NESTED })], auditContext: context("prior") });
    expect(out.baseline!.comparison!.supersededIdentityMatches).toHaveLength(1);
    expect(out.findings[0]).toMatchObject({ baselineStatus: "unresolved", lowConfidenceMatch: "prior" });
    expect(validateFindings(out)).toEqual({ ok: true, errors: [] });
    const malformed = { ...out, baseline: { ...out.baseline!, comparison: { ...out.baseline!.comparison!, supersededIdentityMatches: [{ supersededVersion: 2, priorId: "prior" }] } } };
    expect(validateFindings(malformed).errors).toEqual([expect.stringContaining("baseline.comparison.supersededIdentityMatches")]);

    // The rendered report says it too: the comparison banner carries the limit and the finding names its possible prior.
    const html = buildHtml(out);
    expect(html).toContain("1 pair(s) of prior and current findings match only under finding-identity version 2");
    expect(html).toContain("Possible prior finding <b>prior</b>");
    expect(html).toContain("A prior finding matches this one only under finding-identity version 2");
  });
});

describe("baseline diff buckets (#457)", () => {
  it("buckets an exact match as persistent", () => {
    const f = finding({ id: "F-01", location: "lib/a.ts" });
    const diff = diffAgainstBaseline([f], [{ ...f, id: "F-04" }]);
    expect(diff.counts).toEqual({ resolved: 0, persistent: 1, new: 0 });
  });

  it("buckets a baseline-only finding as resolved and a current-only finding as new", () => {
    const prior = [finding({ id: "F-01", taxonomy: "Dead code", location: "src/old.ts" })];
    const current = [finding({ id: "F-02", taxonomy: "Duplication", location: "src/new.ts" })];
    const diff = diffAgainstBaseline(prior, current);
    expect(diff.counts).toEqual({ resolved: 1, persistent: 0, new: 1 });
    expect(diff.resolved[0]?.baselineStatus).toBe("resolved");
    expect(diff.resolved[0]?.id).toBe("F-01");
    expect(diff.findings[0]?.baselineStatus).toBe("new");
  });

  it("mixes all three buckets correctly", () => {
    const prior = [
      finding({ id: "P-1", taxonomy: "Missing index", location: "db.ts" }), // persists
      finding({ id: "P-2", taxonomy: "Dead code", location: "old.ts" }), // resolved
    ];
    const current = [
      finding({ id: "C-1", taxonomy: "Missing index", location: "db.ts:88" }), // persists (moved)
      finding({ id: "C-2", taxonomy: "Hotspot", location: "route.ts" }), // new
    ];
    const diff = diffAgainstBaseline(prior, current);
    expect(diff.counts).toEqual({ resolved: 1, persistent: 1, new: 1 });
    expect(diff.resolved.map((f) => f.id)).toEqual(["P-2"]);
  });
});

describe("low-confidence match — fail loud, never silently merged (#457)", () => {
  it("a renamed file remains unresolved in both populations until reviewed migration", () => {
    const prior = [finding({ id: "F-09", taxonomy: "Tests-verify-intent", location: "lib/commissions/state-machine.ts" })];
    // Same rule + same basename, but the descriptor drifted enough that the exact key differs
    // (a directory move). We must NOT merge it; we flag the possible match and keep both visible.
    const current = [finding({ id: "F-02", taxonomy: "Tests-verify-intent", location: "app/commissions/state-machine.ts" })];
    const diff = diffAgainstBaseline(prior, current);
    expect(diff.findings[0]?.baselineStatus).toBe("unresolved");
    expect(diff.findings[0]?.lowConfidenceMatch).toBe("F-09");
    // The prior finding is still reported resolved — the uncertain pair points at each other.
    expect(diff.counts).toEqual({ resolved: 0, persistent: 0, new: 0 });
  });

  it("does not flag a low-confidence match when the taxonomy differs", () => {
    const prior = [finding({ id: "F-09", taxonomy: "Tests-verify-intent", location: "lib/x.ts" })];
    const current = [finding({ id: "F-02", taxonomy: "Missing index", location: "src/x.ts" })];
    const diff = diffAgainstBaseline(prior, current);
    expect(diff.findings[0]?.lowConfidenceMatch).toBeUndefined();
  });
});

describe("applyBaseline into the deliverable (#457)", () => {
  const meta: ReportMeta = {
    client: "C", subtitle: "s", date: "2026-07-17", commit: "x", auditor: "a", confidential: true,
    overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc",
    methodology: "m", outOfScope: "none",
  };
  const doc: FindingsDocument = { meta, findings: [finding({ id: "F-01", taxonomy: "Missing index", location: "db.ts" })] };

  it("keeps prior readiness evidence and unknown drift for incompatible actual baseline contexts", async () => {
    const priorReadiness = await readinessDiffFixture(["a", "b"]);
    const currentReadiness = await readinessDiffFixture(["a", "c"], true);
    const current: FindingsDocument = { ...doc, readiness: currentReadiness, auditContext: context("current") };
    const prior: FindingsDocument = { ...doc, readiness: priorReadiness, auditContext: { ...context("prior"), target: { id: "other-target", revision: "prior" } } };
    const output = applyBaseline(current, prior, "prior.json");
    expect(output.baseline?.comparison?.kind).toBe("incompatible");
    expect(output.readinessDiff?.previousDelivery).toEqual(priorReadiness);
    expect(output.readinessDiff?.previous.state).toBe("available");
    expect(output.readinessDiff?.interpretation.targetContinuity).toBe("not-established");
    expect(output.readinessDiff?.entries.every((row) => row.status === "unknown")).toBe(true);
    expect(validateFindings(output).ok).toBe(true);
    const altered = structuredClone(output); altered.readinessDiff!.entries.pop();
    expect(validateFindings(altered).errors.some((error) => error.startsWith("readinessDiff:"))).toBe(true);
  });

  it("tags findings and attaches the summary", () => {
    const prior = [finding({ id: "B-1", taxonomy: "Dead code", location: "old.ts" })];
    const out = applyBaseline(doc, prior, "2026-04-01 @ abc123", comparison);
    expect(out.baseline?.counts).toEqual({ resolved: 1, persistent: 0, new: 1 });
    expect(out.baseline?.priorLabel).toBe("2026-04-01 @ abc123");
    expect(out.findings[0]?.baselineStatus).toBe("new");
  });

  it("produces a document that still passes findings validation", () => {
    const out = applyBaseline(doc, [finding({ id: "B-1", taxonomy: "Dead code", location: "old.ts" })]);
    expect(validateFindings(out)).toEqual({ ok: true, errors: [] });
  });
});

// GitLab #1576 item 5, a recorded DECISION: advice text (`fix`) stays in the semantic identity hash.
// Every field of a finding's own words (title, evidence, impact, fix) is hashed alike, so a changed
// remediation is a changed finding rather than a "persistent" one over different advice. The cost is
// churn when OSV edits a boundary or the advice is reworded (the 439 rows !86 moved); it is a reviewable
// cost, because an unmatched row is reported as `unresolved` with a possible-prior pointer, never as a
// false `resolved` or `new` claim. This test pins both halves; dropping `fix` from the hash fails it.
describe("fix text in the semantic identity (#1576 decision)", () => {
  const dep = (fix: string): Finding => finding({ id: "DEP-1", category: "Dependency CVE", taxonomy: "Known-vulnerable dependency", location: "package-lock.json (axios@1.7.0)", dependency: "axios", evidence: "e", fix });

  it("changes identity when the advice changes, and reports the unmatched row as unresolved with a possible prior", () => {
    const before = dep("Upgrade axios from 1.7.0 to 1.8.2.");
    const after = dep("Upgrade axios from 1.7.0 to 1.9.0.");
    expect(semanticFindingIdentity(after)).not.toBe(semanticFindingIdentity(before));
    expect(semanticFindingIdentity(dep("Upgrade axios from 1.7.0 to 1.8.2."))).toBe(semanticFindingIdentity(before));
    const [row] = rawDiff([before], [after]).findings;
    expect(["new", "persistent", "resolved"]).not.toContain(row?.baselineStatus);
    expect(row?.lowConfidenceMatch).toBe("DEP-1");
  });
});
