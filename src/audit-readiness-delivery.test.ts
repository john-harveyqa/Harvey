import { createHash } from "node:crypto";
import fs, { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import fsPromises from "node:fs/promises";
import childProcess from "node:child_process";
import http from "node:http";
import https from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { discoverReadinessPlan } from "./audit-readiness.js";
import { bindReadinessPlanV1 } from "./audit-readiness-authority.js";
import { captureSourceSentinel } from "./disposable-target.js";
import { createReadinessArtifactsV1 } from "./audit-readiness-artifacts.js";
import { closeReadinessExecutionV1, createReadinessNotAssessedReceipt, createReadinessReceiptContext, prepareReadinessPlanExportV1 } from "./audit-readiness-receipts.js";
import { assembleReadinessDelivery, createReadinessDisclosureV1, validateReadinessDeliveryV1, type ReadinessDeliveryAssemblyV1, type ReadinessEvidenceDeliveryV1 } from "./audit-readiness-delivery.js";
import { READINESS_POPULATIONS } from "./readiness-conservation.js";

const roots: string[] = [];
const digest = (value: string) => createHash("sha256").update(value, "utf8").digest("hex");
afterEach(() => { vi.restoreAllMocks(); for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });

async function fixture(): Promise<ReadinessDeliveryAssemblyV1> {
  const root = mkdtempSync(join(tmpdir(), "harvey-readiness-delivery-")); roots.push(root);
  for (const name of ["a", "b"]) {
    mkdirSync(join(root, "apps", name), { recursive: true });
    writeFileSync(join(root, "apps", name, "package.json"), JSON.stringify({ name, scripts: { build: "node build.cjs", test: "node test.cjs" } }));
  }
  const canary = "delivery-known-value-1898";
  writeFileSync(join(root, "package.json"), JSON.stringify({ name: "readiness-delivery", packageManager: "npm@10.9.2", workspaces: ["apps/*"], scripts: { postinstall: "prisma generate", build: `node build.cjs # ${canary}` } }));
  writeFileSync(join(root, "package-lock.json"), '{"lockfileVersion":3,"packages":{}}');
  const plan = discoverReadinessPlan(root);
  const binding = bindReadinessPlanV1(plan, await captureSourceSentinel(root));
  const context = createReadinessReceiptContext(plan, { approvedEnvNames: ["READINESS_TOKEN"], environment: { READINESS_TOKEN: canary } });
  const receipts = plan.stages.map((stage) => createReadinessNotAssessedReceipt(context, stage.id, {
    reasonCode: "owned-delivery-fixture", reason: `Stage ${stage.id} was deliberately withheld; ${canary}.`,
    provenance: [`fixture for ${stage.id}`], falsifier: `Authorize ${stage.id} after reviewing its exact configuration.`,
    assessedAt: "2026-09-26T00:00:00.000Z", blockedByStageIds: stage.prerequisiteStageIds,
  }));
  const execution = closeReadinessExecutionV1(context, { binding, receipts, cleanup: { status: "not-required", root: null, reason: "No target process or disposable target was created by this fixture." } });
  const pair = createReadinessArtifactsV1(context, { binding, execution });
  const rawPlanExport = prepareReadinessPlanExportV1(context);
  expect(rawPlanExport.status).toBe("withheld");
  return {
    artifacts: { descriptorJson: pair.descriptorJson, executionJson: pair.executionJson },
    bindings: { descriptorSha256: pair.descriptorSha256, executionSha256: pair.executionSha256, originalPlanSha256: binding.planSha256, sourceContentSha256: binding.source.contentSha256 },
    rawPlanExport: rawPlanExport.status === "ready" ? { status: "ready" } : rawPlanExport,
  };
}

describe("versioned readiness delivery", () => {
  it("retains all workspace, unique-stage, edge, receipt and artifact populations", async () => {
    const input = await fixture();
    const delivery = assembleReadinessDelivery(input);
    expect(delivery.unitsExamined).toEqual({ workspaces: 3, uniqueStages: 16, workspaceStageEdges: 18, receiptOccurrences: 16, artifactReferences: 2, processReceipts: 0, installLifecycleReceipts: 0, notRunReceipts: 16, unverifiedReceipts: 0 });
    expect(delivery.descriptor.workspaces.every((row) => row.installStageId === "stage:workspace:root:install")).toBe(true);
    expect(delivery.execution.stages.filter((row) => row.kind === "install")).toHaveLength(1);
    expect(delivery.conservation.ok).toBe(true);
    expect(delivery.rawPlanExport.status).toBe("withheld");
    expect(JSON.stringify(delivery)).not.toContain("delivery-known-value-1898");
    expect(delivery.interpretation).toEqual({ executionAuthenticity: "not-established", executionAuthority: "none", qualityScore: "not-defined", targetTestAssertions: "not-measured" });
    expect(validateReadinessDeliveryV1(JSON.parse(JSON.stringify(delivery)), input.bindings)).toEqual(delivery);
    expect(Object.isFrozen(delivery.execution.stages[0])).toBe(true);
  });

  it("validates offline without filesystem, environment, network or child-process access", async () => {
    const input = await fixture();
    const delivery = assembleReadinessDelivery(input);
    const refuse = () => { throw new Error("Delivery attempted external work"); };
    const spies = [vi.spyOn(fs, "readFileSync").mockImplementation(refuse), vi.spyOn(fsPromises, "readFile").mockImplementation(refuse), vi.spyOn(childProcess, "spawn").mockImplementation(refuse), vi.spyOn(childProcess, "execFile").mockImplementation(refuse), vi.spyOn(http, "request").mockImplementation(refuse), vi.spyOn(https, "request").mockImplementation(refuse)];
    const env = Object.getOwnPropertyDescriptor(process, "env")!;
    let result: unknown;
    try {
      Object.defineProperty(process, "env", { configurable: true, get: refuse });
      result = validateReadinessDeliveryV1(delivery, input.bindings);
    } finally { Object.defineProperty(process, "env", env); }
    expect(result).toEqual(delivery);
    for (const spy of spies) expect(spy).not.toHaveBeenCalled();
  });

  it("rejects unknown versions and any derived row or reason loss at the delivery boundary", async () => {
    const delivery = assembleReadinessDelivery(await fixture());
    const mutations: ((row: ReadinessEvidenceDeliveryV1) => void)[] = [
      (row) => { (row as unknown as { schemaVersion: number }).schemaVersion = 999; },
      (row) => { row.descriptor.workspaces.pop(); },
      (row) => { row.descriptor.stages.pop(); },
      (row) => { row.descriptor.workspaces[0]!.stageIds.pop(); },
      (row) => { row.execution.stages.pop(); },
      (row) => { row.execution.stages.push(row.execution.stages[0]!); },
      (row) => { const receipt = row.execution.stages[0]!; if (receipt.status === "not-assessed") receipt.diagnostic.reason = "Generic replacement"; },
      (row) => { row.artifactReferences.pop(); },
      (row) => { row.unitsExamined.uniqueStages -= 1; },
      (row) => { row.conservation.populations.stages.delivered -= 1; },
      ...READINESS_POPULATIONS.map((name) => (row: ReadinessEvidenceDeliveryV1) => { row.populations[name].pop(); }),
    ];
    for (const mutate of mutations) {
      const changed = structuredClone(delivery); mutate(changed);
      expect(() => validateReadinessDeliveryV1(changed)).toThrow(/readiness delivery/);
    }
  });

  it("binds the exact bytes and source to independently retained caller expectations", async () => {
    const input = await fixture();
    expect(() => assembleReadinessDelivery({ ...input, bindings: { ...input.bindings, sourceContentSha256: "f".repeat(64) } })).toThrow(/caller expectation/);
    expect(() => assembleReadinessDelivery({ ...input, artifacts: { ...input.artifacts, executionJson: input.artifacts.executionJson + "\n" } })).toThrow(/digest/);
    const changed = structuredClone(input);
    const execution = JSON.parse(changed.artifacts.executionJson) as ReadinessEvidenceDeliveryV1["execution"];
    const receipt = execution.stages[0]!;
    if (receipt.status === "not-assessed") receipt.diagnostic.reason = "A substituted producer reason.";
    changed.artifacts.executionJson = JSON.stringify(execution);
    const descriptor = JSON.parse(changed.artifacts.descriptorJson) as ReadinessEvidenceDeliveryV1["descriptor"];
    descriptor.execution.sha256 = digest(changed.artifacts.executionJson);
    descriptor.execution.bytes = Buffer.byteLength(changed.artifacts.executionJson);
    changed.artifacts.descriptorJson = JSON.stringify(descriptor);
    expect(() => assembleReadinessDelivery(changed)).toThrow(/caller expectation/);
    changed.bindings.executionSha256 = descriptor.execution.sha256;
    changed.bindings.descriptorSha256 = digest(changed.artifacts.descriptorJson);
    const internallyValidReplacement = assembleReadinessDelivery(changed);
    expect(() => validateReadinessDeliveryV1(internallyValidReplacement, input.bindings)).toThrow(/external caller bindings/);
  });

  it("rejects malformed upstream receipts even when their replacement byte digests agree", async () => {
    const input = await fixture();
    for (const mutation of ["unknown-version", "missing", "extra", "duplicate", "missing-reason"] as const) {
      const changed = structuredClone(input);
      const execution = JSON.parse(changed.artifacts.executionJson) as ReadinessEvidenceDeliveryV1["execution"];
      if (mutation === "unknown-version") (execution as unknown as { schemaVersion: number }).schemaVersion = 999;
      if (mutation === "missing") execution.stages.pop();
      if (mutation === "extra") execution.stages.push({ ...execution.stages[0]!, stageId: "stage:workspace:invented:build" });
      if (mutation === "duplicate") execution.stages.push(execution.stages[0]!);
      if (mutation === "missing-reason") {
        const receipt = execution.stages[0]!;
        if (receipt.status === "not-assessed") receipt.diagnostic.reason = "";
      }
      changed.artifacts.executionJson = JSON.stringify(execution);
      const descriptor = JSON.parse(changed.artifacts.descriptorJson) as ReadinessEvidenceDeliveryV1["descriptor"];
      descriptor.execution.sha256 = digest(changed.artifacts.executionJson);
      descriptor.execution.bytes = Buffer.byteLength(changed.artifacts.executionJson);
      changed.artifacts.descriptorJson = JSON.stringify(descriptor);
      changed.bindings.executionSha256 = descriptor.execution.sha256;
      changed.bindings.descriptorSha256 = digest(changed.artifacts.descriptorJson);
      expect(() => assembleReadinessDelivery(changed), mutation).toThrow(/readiness/);
    }
  });

  it("distinguishes a fresh unrequested audit from unknown legacy evidence without invented populations", () => {
    for (const code of ["not-requested", "readiness-field-absent", "legacy-evidence-unavailable", "execution-evidence-unavailable", "integrity-refused"] as const) {
      const disclosure = createReadinessDisclosureV1(code);
      expect(disclosure.state).toBe("not-assessed");
      expect(disclosure).not.toHaveProperty("unitsExamined");
      expect(disclosure).not.toHaveProperty("execution");
      expect(validateReadinessDeliveryV1(JSON.parse(JSON.stringify(disclosure)))).toEqual(disclosure);
      expect(() => validateReadinessDeliveryV1({ ...disclosure, status: "passed" })).toThrow();
      expect(() => validateReadinessDeliveryV1({ ...disclosure, reason: "" })).toThrow();
    }
    expect(createReadinessDisclosureV1("legacy-evidence-unavailable").reason).toContain("unknown");
  });
});
