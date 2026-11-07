// GitLab #1404 (remainder of #1155): order controls past the ledgers, for the registries, the
// detector source inputs, the detector results and the id policies. Its first run found three
// production defects, each fixed beside its owner and named in its test: positional finding ids that
// followed the caller's source order, occurrence ordinals that followed encounter order, and a
// duplicate-id rename that followed which producer spoke first. Equality is over full rows, ids
// included, never counts alone.

import { afterAll, describe, expect, it } from "vitest";
import { prepareFindings } from "../report-template/dispositions.mjs";
import { AUDIT_MODULES, type AuditModule } from "./audit-coverage.js";
import { dedupeFindings } from "./audit-report.js";
import { assertRegistryComplete, runAudit, type ModuleRunner, type ProbeOutcome, type RunContext } from "./audit-runner.js";
import type { Finding } from "./findings.js";
import { MechanicalScanContext } from "./scan/mechanical-context.js";
import { MECHANICAL_DETECTORS } from "./scan/mechanical-detector-registry.js";
import { MECHANICAL_REGISTRY } from "./scan/mechanical-engine-registry.js";

/**
 * Every sequence this file permutes or pins, classified before anything is asserted about it. A
 * semantic order gets an exact-order assertion; a non-semantic one gets a permutation control.
 */
const ORDER_SEMANTICS = {
  "MECHANICAL_REGISTRY per phase": "semantic: each phase runs its producers in declared order; validateMechanicalEngineRegistry rejects a phase whose order does not strictly increase (src/scan/mechanical-wiring.test.ts)",
  "MECHANICAL_DETECTORS": "semantic: the structural-ast phase runs detectors in declared order, pinned strictly increasing here",
  "AUDIT_RUNNERS": "non-semantic: runAudit iterates AUDIT_MODULES, never the registry array",
  "runAudit detector results": "non-semantic: findings, per-module attribution and id collisions compared as multisets",
  "detector source inputs": "non-semantic: every registered detector's full finding rows, ids included",
  "prepareFindings occurrence ordinals": "non-semantic: a content group is ordered by assessment, then by the whole finding",
  "disambiguateFindingIds input": "non-semantic: the serialized body, not encounter order, decides which finding keeps the bare id",
  "dedupeFindings input": "non-semantic: the key is the exact serialization, so equal content in another key order is a distinct row",
} as const;

const SEED = 1404;

/** Identity, reverse, a half rotation and two seeded shuffles; deterministic for a seed. */
function orders<T>(items: readonly T[], seed: number = SEED): T[][] {
  const half = Math.floor(items.length / 2);
  const out = [[...items], [...items].reverse(), [...items.slice(half), ...items.slice(0, half)]];
  let state = seed >>> 0;
  const next = (): number => (state = (Math.imul(state, 1664525) + 1013904223) >>> 0) / 2 ** 32;
  for (let shuffle = 0; shuffle < 2; shuffle++) {
    const copy = [...items];
    for (let index = copy.length - 1; index > 0; index--) {
      const other = Math.floor(next() * (index + 1));
      [copy[index], copy[other]] = [copy[other]!, copy[index]!];
    }
    out.push(copy);
  }
  return out;
}

const rows = (values: readonly unknown[]): string[] => values.map((value) => JSON.stringify(value)).sort();

const finding = (id: string, over: Partial<Finding> = {}): Finding => ({
  id, title: "t", severity: "Medium", confidence: "Confirmed", category: "c", taxonomy: "M4 — x",
  location: "a.ts:1", status: "Open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 3, safety: 3,
  ...over,
});

const ctx: RunContext = {
  targetDir: "/target",
  env: { connected: false, dynamic: false, llm: false },
  exec: async () => ({ ok: true, output: "", stderr: "" }),
  exists: () => true,
  isGitRepoRoot: () => true,
  detectOrm: () => "unknown",
};
const runner = (module: AuditModule, outcome: () => ProbeOutcome): ModuleRunner => ({ module, producers: [], run: outcome });

describe("registry, source-input and id-policy order controls (#1404)", () => {
  it("classifies every sequence it controls before asserting anything about it", () => {
    expect(Object.keys(ORDER_SEMANTICS).sort()).toEqual([
      "AUDIT_RUNNERS", "MECHANICAL_DETECTORS", "MECHANICAL_REGISTRY per phase", "dedupeFindings input", "detector source inputs",
      "disambiguateFindingIds input", "prepareFindings occurrence ordinals", "runAudit detector results",
    ]);
    for (const reason of Object.values(ORDER_SEMANTICS)) expect(reason).toMatch(/^(non-)?semantic: /);
  });

  it("pins the semantic registry orders exactly: declared order strictly increases in every phase", () => {
    const strictlyIncreasing = (values: readonly number[]): boolean => values.every((value, index) => index === 0 || values[index - 1]! < value);
    expect(strictlyIncreasing(MECHANICAL_DETECTORS.map((definition) => definition.order))).toBe(true);
    const phases = [...new Set(MECHANICAL_REGISTRY.map((entry) => entry.phase))];
    expect(phases.length).toBeGreaterThan(1);
    for (const phase of phases) {
      expect(strictlyIncreasing(MECHANICAL_REGISTRY.filter((entry) => entry.phase === phase).map((entry) => entry.order)), phase).toBe(true);
    }
  });

  it("runAudit returns the same result for every order of its runner registry", async () => {
    const registry = AUDIT_MODULES.map((module) => runner(module, () => ({ status: "ran", detail: `ran ${module}`, findings: [finding(`${module}-01`, { location: `${module}.ts:1` })] })));
    const reference = await runAudit(registry, ctx);
    expect(reference.recorded.map((row) => row.module)).toEqual([...AUDIT_MODULES]);
    for (const [n, order] of orders(registry).entries()) expect(await runAudit(order, ctx), `registry order ${n}`).toEqual(reference);
  });

  it("detector results: the duplicate-id policy picks the bare id by body, never by who spoke first", async () => {
    // b, a, an exact repeat of a, and c all claim DUP in M4; M5 claims it for z.
    const m4 = [finding("DUP", { location: "b.ts:1" }), finding("DUP", { location: "a.ts:1" }), finding("DUP", { location: "a.ts:1" }), finding("DUP", { location: "c.ts:1" }), finding("OTHER")];
    const m5 = [finding("DUP", { location: "z.ts:1" })];
    const normalized = async (m4Order: Finding[]) => {
      const result = await runAudit(AUDIT_MODULES.map((module) => runner(module, () => ({ status: "ran", detail: "d", findings: module === "M4" ? m4Order : module === "M5" ? m5 : [] }))), ctx);
      return {
        findings: rows(result.findings),
        byModule: Object.fromEntries(Object.entries(result.findingsByModule).map(([module, list]) => [module, rows(list ?? [])])),
        collisions: result.idCollisions.map((collision) => ({ ...collision, renamedTo: [...collision.renamedTo].sort() })),
      };
    };
    const reference = await normalized(m4);
    for (const [n, order] of orders(m4).entries()) expect(await normalized(order), `M4 result order ${n}`).toEqual(reference);
    const assigned = reference.findings.map((row) => JSON.parse(row) as Finding).filter((f) => f.id.startsWith("DUP")).map((f) => `${f.id}@${f.location}`).sort();
    expect(assigned).toEqual(["DUP#2@b.ts:1", "DUP#3@c.ts:1", "DUP#4@z.ts:1", "DUP@a.ts:1", "DUP@a.ts:1"]);
    expect(reference.collisions).toEqual([{ id: "DUP", count: 4, renamedTo: ["DUP#2", "DUP#3", "DUP#4"], modules: ["M4", "M5"] }]);
  });

  it("prepareFindings assigns the same occurrence ordinals in every encounter order", () => {
    // A and B share content and assessment but not id; X is one id on two contents; R repeats exactly.
    const reviewed: Finding["assessment"] = { disposition: "confirmed", evidenceKind: "source-review", reviewStatus: "reviewed", sourceScope: "current", reason: "r", review: { reviewer: "v", evidence: ["e"] } };
    const population = [finding("A"), finding("B"), finding("X", { location: "x.ts:1" }), finding("X", { location: "x.ts:2" }), finding("R", { location: "r.ts:1" }), finding("R", { location: "r.ts:1" }), finding("C", { assessment: reviewed })];
    const reference = rows(prepareFindings(population));
    for (const [n, order] of orders(population).entries()) expect(rows(prepareFindings(order)), `encounter order ${n}`).toEqual(reference);
    const occurrence = (id: string) => reference.map((row) => JSON.parse(row) as Finding & { origin: { occurrenceKey: string } }).filter((f) => f.id === id).map((f) => f.origin.occurrenceKey.split(":").at(-1));
    // One content group: the actionable pair sorts before the confirmed C, then A before B by id.
    expect([occurrence("A"), occurrence("B"), occurrence("C")]).toEqual([["1"], ["2"], ["3"]]);
  });

  it("dedupeFindings keeps one explicit key, the exact serialization, in every order", () => {
    const reordered = Object.fromEntries(Object.entries(finding("K")).reverse()) as unknown as Finding;
    const population = [finding("K"), reordered, finding("K"), finding("S", { location: "s.ts:1" }), finding("S", { location: "s.ts:2" })];
    const reference = rows(dedupeFindings(population));
    for (const [n, order] of orders(population).entries()) expect(rows(dedupeFindings(order)), `order ${n}`).toEqual(reference);
    expect(reference).toHaveLength(4);
  });

  it("refuses a duplicated module runner the same way wherever it sits in the registry", () => {
    const registry = AUDIT_MODULES.map((module) => runner(module, () => ({ status: "ran", detail: "d" })));
    const messages = new Set<string>();
    for (const order of orders(registry)) {
      for (let position = 0; position <= order.length; position++) {
        const withDuplicate = [...order.slice(0, position), runner("M7", () => ({ status: "ran", detail: "again" })), ...order.slice(position)];
        try {
          assertRegistryComplete(withDuplicate);
          messages.add("accepted");
        } catch (error) {
          messages.add((error as Error).message);
        }
      }
    }
    expect([...messages]).toEqual([expect.stringContaining("registers M7 more than once")]);
  });
});

// The real population: every registered structural-ast detector over targets/calibration. Each
// detector runs once over its full selection in walk order, then over a smaller population (the
// files that produced its findings plus every 20th file) in five orders.
describe("every registered detector is invariant under permuted source input (#1404)", () => {
  const context = new MechanicalScanContext("targets/calibration");
  afterAll(() => context.dispose());
  // Detectors that number findings positionally: walk-order sorting is what makes these pass.
  const POSITIONAL = new Set(["handrolled-indicators", "m1-exception-flow", "m5-exception-flow", "m5-type-escape", "m8-vacuous-assertion"]);
  const exercised = new Map<string, number>();

  it.each(MECHANICAL_DETECTORS.map((definition) => [definition.id, definition] as const))("%s", (id, definition) => {
    context.withAstCache(() => {
      const selected = definition.applicableFiles.select(context);
      const full = definition.invoke(context, selected);
      const producing = new Set(full.map((f) => /^([^\s:()]+)/.exec(f.location)?.[1]));
      const population = selected.filter((file, index) => producing.has(file.path) || index % 20 === 0);
      const reference = rows(definition.invoke(context, population));
      for (const [n, order] of orders(population).entries()) expect(rows(definition.invoke(context, order)), `${id}, source order ${n}`).toEqual(reference);
      exercised.set(id, reference.length);
      if (POSITIONAL.has(id)) expect(reference.length, `${id} must number at least two findings for its order to matter`).toBeGreaterThanOrEqual(2);
    });
  });

  it("ran over a population where most detectors produced findings, not a vacuous one", () => {
    expect([...exercised.keys()].sort()).toEqual(MECHANICAL_DETECTORS.map((definition) => definition.id).sort());
    expect([...exercised.values()].filter((count) => count > 0).length).toBeGreaterThanOrEqual(20);
  });
});
