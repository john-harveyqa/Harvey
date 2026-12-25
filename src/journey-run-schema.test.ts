import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverJourneyInventory } from "./journey-discovery.js";
import { admitJourneyTasks } from "./journey-run-admission.js";
import { planJourneyRun } from "./journey-run-plan.js";
import { buildHealthRows } from "./journey-run-report.js";
import {
  emptyHealthCounts,
  normalizeOrigin,
  parseJourneyRunAuthorizationV1,
  serializeJourneyRunArtifactV1,
  sha256Text,
  validateJourneyRunArtifactV1,
  type JourneyRunArtifactV1,
  type JourneyRunTaskV1,
} from "./journey-run-schema.js";

const temporary: string[] = [];
afterEach(() => { for (const dir of temporary.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function target(spec = "import { test, expect } from 'playwright/test';\ntest('one', () => { expect(1).toBe(1); });\n"): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-journey-schema-"));
  temporary.push(root);
  writeFileSync(join(root, "package.json"), JSON.stringify({ name: "t", private: true, scripts: { "test:e2e": "playwright test" }, devDependencies: { playwright: "1.61.1" } }));
  writeFileSync(join(root, "package-lock.json"), JSON.stringify({ name: "t", lockfileVersion: 3 }));
  writeFileSync(join(root, "playwright.config.ts"), "import { defineConfig } from 'playwright/test';\nexport default defineConfig({ testDir: './e2e' });\n");
  mkdirSync(join(root, "e2e"));
  writeFileSync(join(root, "e2e", "a.spec.ts"), spec);
  mkdirSync(join(root, "node_modules", "playwright"), { recursive: true });
  writeFileSync(join(root, "node_modules", "playwright", "package.json"), JSON.stringify({ name: "playwright", version: "1.61.1" }));
  return root;
}

/** A plan-only artifact built through the production modules, so the validator is exercised on real rows. */
function planOnlyArtifact(spec?: string) {
  const root = target(spec);
  const inventory = discoverJourneyInventory(root);
  const inventoryText = JSON.stringify(inventory);
  const plan = planJourneyRun(inventory, { root, repeatEach: 1 });
  const admission = admitJourneyTasks({ plan, inventorySha256: sha256Text(inventoryText), authorization: { status: "absent" }, environment: {}, root, taskDirFor: () => join(root, "out") });
  const tasks: JourneyRunTaskV1[] = admission.tasks.map((row) => ({ ...row.task, origins: row.origins, admission: row.admission, execution: null, health: "not-assessed", healthReason: { reasonCode: row.admission.reasonCode, reason: row.admission.reason, falsifier: row.admission.falsifier } }));
  const rows = buildHealthRows(inventory, tasks, new Map(), (text) => text);
  const artifact: JourneyRunArtifactV1 = {
    schemaVersion: 1, kind: "harvey-journey-run", startedAt: "2026-10-20T00:00:00.000Z", endedAt: "2026-10-20T00:00:01.000Z", durationMs: 1000,
    controller: { node: process.version, platform: process.platform, arch: process.arch },
    target: { root, packageManager: "npm" },
    inventory: { sha256: sha256Text(inventoryText), summary: inventory.summary },
    authorization: admission.authorization,
    limits: { timeoutMs: 1000, killGraceMs: 100, outputRetainBytes: 1024, artifactByteBudget: 1024, artifactFileBudget: 10, concurrency: 1 },
    containment: { kind: "native-process-group", descendantOwnership: "unproven", networkEnforcement: "declared-origin-admission-only", sourceTree: "in-place", reason: "test", falsifier: "grep -q docker-pid-namespace src/journey-run.ts" },
    environment: admission.environment,
    tasks, suites: rows.suites, projects: rows.projects, tests: rows.tests, reportOnlyTests: rows.reportOnlyTests, conservation: rows.conservation,
    summary: { ...rows.summary, tasks: { planned: 1, rejected: 0, admitted: 0, refused: 1, executed: 0 } },
  };
  return { artifact, inventory };
}

describe("JourneyRunArtifactV1 validator", () => {
  // GitLab #1918: the run row of a parametrised test names the generated tests bound to it.
  it("holds a parametrised test's row to its generated tests, and a literal test's row to having none", () => {
    const { artifact, inventory } = planOnlyArtifact("import { test } from 'playwright/test';\ntest('one', () => {});\nfor (const n of [1, 2]) test(`adds ${n}`, () => {});\n");
    expect(validateJourneyRunArtifactV1(artifact, inventory)).toEqual([]);
    const parametrisedId = inventory.tests.find((test) => test.parametrised)!.id;
    const mutated = (change: (row: Record<string, unknown>, literal: Record<string, unknown>) => void): string => {
      const copy = structuredClone(artifact);
      change(copy.tests.find((row) => row.id === parametrisedId) as unknown as Record<string, unknown>, copy.tests.find((row) => row.id !== parametrisedId) as unknown as Record<string, unknown>);
      return validateJourneyRunArtifactV1(copy, inventory).join("\n");
    };
    expect(artifact.tests.find((row) => row.id === parametrisedId)!.generatedCases).toEqual([]);
    expect(mutated((row) => { delete row.generatedCases; })).toMatch(/artifact\.tests\[\d\]: missing field generatedCases/);
    expect(mutated((_row, literal) => { literal.generatedCases = []; })).toMatch(/artifact\.tests\[\d\]: unexpected field generatedCases/);
    expect(mutated((row) => { row.generatedCases = "none"; })).toMatch(/generatedCases: expected array/);
    expect(mutated((row) => { row.generatedCases = [{ titlePath: [], projectName: "", health: "passing" }]; })).toMatch(/generatedCases\[0\]\.titlePath: expected non-empty string array/);
    expect(mutated((row) => { row.generatedCases = [{ titlePath: ["adds 1"], projectName: "", health: "green", line: 3 }]; })).toMatch(/generatedCases\[0\]: unexpected field line[\s\S]*generatedCases\[0\]\.health: unsupported health state/);
    // A verdict on the call is read from its generated tests: a passing row with no passing generated test was not.
    const verdict = (health: string, cases: { titlePath: string[]; projectName: string; health: string }[]) => mutated((row) => {
      Object.assign(row, { health, reason: null, evidence: { denominator: 1, passed: health === "passing" ? 1 : 0, failed: health === "passing" ? 0 : 1, timedOut: 0, skipped: 0, interrupted: 0, mechanism: "single-run" }, generatedCases: cases });
    });
    expect(verdict("passing", [])).toMatch(/generatedCases: a passing parametrised test requires a generated test in that state/);
    expect(verdict("failing", [{ titlePath: ["adds 1"], projectName: "", health: "passing" }])).toMatch(/generatedCases: a failing parametrised test requires a generated test in that state/);
    expect(verdict("failing", [{ titlePath: ["adds 1"], projectName: "", health: "passing" }, { titlePath: ["adds 2"], projectName: "", health: "failing" }])).not.toMatch(/generatedCases/);
  });

  it("accepts a plan-only artifact built through the production modules and serializes it", () => {
    const { artifact, inventory } = planOnlyArtifact();
    expect(validateJourneyRunArtifactV1(artifact, inventory)).toEqual([]);
    expect(JSON.parse(serializeJourneyRunArtifactV1(artifact, inventory))).toEqual(artifact);
  });

  it("fails when a test row is dropped, duplicated or re-pointed, so identities cannot silently leak", () => {
    const { artifact, inventory } = planOnlyArtifact();
    const dropped = structuredClone(artifact);
    dropped.tests = [];
    expect(validateJourneyRunArtifactV1(dropped, inventory).join("\n")).toMatch(/artifact\.tests: rows do not close exactly once/);
    const duplicated = structuredClone(artifact);
    duplicated.tests = [...duplicated.tests, structuredClone(duplicated.tests[0]!)];
    expect(validateJourneyRunArtifactV1(duplicated, inventory).join("\n")).toMatch(/duplicate/);
    const repointed = structuredClone(artifact);
    repointed.tests[0]!.id = "journey-test:000000000000000000000000";
    expect(validateJourneyRunArtifactV1(repointed, inventory).join("\n")).toMatch(/do not close exactly once/);
  });

  it("fails on a summary that disagrees with the rows and on a passing claim without execution", () => {
    const { artifact, inventory } = planOnlyArtifact();
    const miscounted = structuredClone(artifact);
    miscounted.summary.tests = { ...emptyHealthCounts(), passing: inventory.tests.length };
    expect(validateJourneyRunArtifactV1(miscounted, inventory).join("\n")).toMatch(/artifact\.summary\.tests\.passing: expected 0/);
    const claimed = structuredClone(artifact);
    claimed.tasks[0]!.health = "passing";
    expect(validateJourneyRunArtifactV1(claimed, inventory).join("\n")).toMatch(/passing requires execution evidence/);
    const unexplained = structuredClone(artifact);
    unexplained.tests[0]!.reason = null;
    expect(validateJourneyRunArtifactV1(unexplained, inventory).join("\n")).toMatch(/not-assessed rows require a reason and falsifier/);
  });

  it("rejects a refused task that carries execution evidence and a containment block that overclaims", () => {
    const { artifact, inventory } = planOnlyArtifact();
    const leaked = structuredClone(artifact) as unknown as { tasks: { execution: unknown }[] };
    leaked.tasks[0]!.execution = { receipt: {}, report: {}, artifacts: {} };
    expect(validateJourneyRunArtifactV1(leaked, inventory).join("\n")).toMatch(/must not carry execution evidence/);
    const contained = structuredClone(artifact) as unknown as { containment: { descendantOwnership: string } };
    contained.containment.descendantOwnership = "proven";
    expect(validateJourneyRunArtifactV1(contained, inventory).join("\n")).toMatch(/must disclose unproven descendants/);
  });
});

describe("JourneyRunAuthorizationV1 parser", () => {
  const valid = {
    schemaVersion: 1, inventorySha256: "a".repeat(64),
    taskAuthorizations: [{ suiteId: "journey-suite:abc", effect: "local-browser-run", source: "review", reason: "local", falsifier: "it reaches the network" }],
    admittedOrigins: [{ origin: "https://staging.example.com", classification: "non-production", source: "review", reason: "staging", falsifier: "it serves production data" }],
    approvedEnvNames: ["E2E_BASE_URL"],
  };

  it("accepts a complete grant and rejects extensions, loopback listings and duplicate suites", () => {
    expect(parseJourneyRunAuthorizationV1(valid)).toMatchObject({ ok: true });
    expect(parseJourneyRunAuthorizationV1({ ...valid, environment: { E2E_BASE_URL: "x" } })).toMatchObject({ ok: false, problems: [expect.stringContaining("unexpected field environment")] });
    expect(parseJourneyRunAuthorizationV1({ ...valid, admittedOrigins: [{ ...valid.admittedOrigins[0], origin: "http://localhost:3000" }] })).toMatchObject({ ok: false, problems: [expect.stringContaining("loopback origins are admitted by default")] });
    expect(parseJourneyRunAuthorizationV1({ ...valid, admittedOrigins: [{ ...valid.admittedOrigins[0], origin: "https://staging.example.com/path" }] })).toMatchObject({ ok: false, problems: [expect.stringContaining("expected the normalized origin https://staging.example.com")] });
    expect(parseJourneyRunAuthorizationV1({ ...valid, taskAuthorizations: [valid.taskAuthorizations[0], valid.taskAuthorizations[0]] })).toMatchObject({ ok: false, problems: [expect.stringContaining("duplicate authorization")] });
    expect(parseJourneyRunAuthorizationV1({ ...valid, taskAuthorizations: [{ ...valid.taskAuthorizations[0], effect: "anything" }] })).toMatchObject({ ok: false, problems: [expect.stringContaining("expected local-browser-run")] });
  });
});

describe("normalizeOrigin", () => {
  it("classifies loopback, private and public hosts and refuses non-URL or templated values", () => {
    expect(normalizeOrigin("http://localhost:3000/login")).toEqual({ origin: "http://localhost:3000", classification: "loopback" });
    expect(normalizeOrigin("http://127.0.0.1:43123")).toEqual({ origin: "http://127.0.0.1:43123", classification: "loopback" });
    expect(normalizeOrigin("http://app.localhost")).toEqual({ origin: "http://app.localhost", classification: "loopback" });
    expect(normalizeOrigin("http://192.168.1.20:8080")).toEqual({ origin: "http://192.168.1.20:8080", classification: "private-network" });
    expect(normalizeOrigin("https://staging.internal")).toEqual({ origin: "https://staging.internal", classification: "private-network" });
    expect(normalizeOrigin("https://app.example.com/")).toEqual({ origin: "https://app.example.com", classification: "public" });
    expect(normalizeOrigin("/relative")).toBeNull();
    expect(normalizeOrigin("${BASE_URL}/x")).toBeNull();
    expect(normalizeOrigin("ftp://files.example.com")).toBeNull();
  });
});
