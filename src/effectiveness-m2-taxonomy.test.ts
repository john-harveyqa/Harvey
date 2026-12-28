// GitLab #3458 — a detector is credited for a finding by the category (taxonomy) it is registered with, so a
// registration its probe never writes credits nobody, or a detector of another module. Three were.

import { readFileSync } from "node:fs";
import ts from "typescript";
import { beforeEach, describe, expect, it } from "vitest";
import { findingAttributor } from "./effectiveness-coverage.js";
import { effectivenessProducerBindings, patternMatches } from "./effectiveness-registry.js";
import type { ProductionProducerBinding } from "./effectiveness-schema.js";
import { calibrationClient, calibrationConfig } from "./pentest/calibration-fixture.js";
import { runGraphqlProbe } from "./pentest/graphql-probe.js";
import { buildPersonas } from "./pentest/personas.js";
import { runPoweredByProbe } from "./pentest/powered-by-probe.js";

/** Every string a source file spells, a template's substitutions standing in as one word. */
function spelled(file: string): string[] {
  const found: string[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) found.push(node.text);
    else if (ts.isTemplateExpression(node)) found.push(node.head.text + node.templateSpans.map((span) => `x${span.literal.text}`).join(""));
    ts.forEachChild(node, visit);
  };
  visit(ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest));
  return found;
}

/** The registered M2 categories no implementation of their producer spells. */
function unwritable(bindings: readonly ProductionProducerBinding[]): string[] {
  return bindings.filter((b) => b.modules.includes("M2")).flatMap((binding) => {
    const texts = [...new Set(binding.implementations.map((i) => i.file))].flatMap(spelled);
    return binding.findingFamilies
      .filter((family) => family.module === "M2" && !texts.some((text) => patternMatches(family.taxonomyPattern, text)))
      .map((family) => `${binding.id}: ${family.taxonomyPattern}`);
  });
}

let bindings: readonly ProductionProducerBinding[];
beforeEach(() => { bindings ??= effectivenessProducerBindings(); });

describe("every registered M2 category is one its probe can write", () => {
  it("holds on the committed registrations", () => {
    expect(bindings.filter((b) => b.modules.includes("M2")).length).toBeGreaterThan(20);
    expect(unwritable(bindings)).toEqual([]);
  });

  it("fails on each mismatch when they are put back, together and in either order", () => {
    const old: Record<string, string> = { "m2:graphql": "M2 — GraphQL / cross-tenant", "m2:powered-by": "M2 — Framework version disclosure", "m2:race-toctou-suite": "M2 — Race / TOCTOU *" };
    const restored = bindings.map((b) => (old[b.id] ? { ...b, findingFamilies: b.findingFamilies.map((f) => (f.kind === "finding" ? { ...f, taxonomyPattern: old[b.id]! } : f)) } : b));
    for (const run of [restored, [...restored].reverse()]) {
      expect(unwritable(run).sort()).toEqual([
        "m2:graphql: M2 — GraphQL / cross-tenant", "m2:powered-by: M2 — Framework version disclosure", "m2:race-toctou-suite: M2 — Race / TOCTOU *",
      ]);
    }
  });
});

describe("the findings the two probes write are credited to them", () => {
  it("GraphQL and framework-header findings, attributed together", async () => {
    const config = calibrationConfig({ allowDestructive: true });
    const graphql = await runGraphqlProbe(calibrationClient(), { apiUrl: config.apiUrl, tables: config.tables, personas: buildPersonas(config), safeScope: config.safeScope });
    const header = await runPoweredByProbe(
      { send: async () => ({ status: 200, headers: { "x-powered-by": "Express" }, body: "" }) },
      { appUrl: "http://127.0.0.1:3000", safeScope: config.safeScope, routes: [] },
    );
    const attribute = findingAttributor(process.cwd(), bindings);
    const written = [...header, ...graphql].filter((f) => f.taxonomy !== "M2 — Scope disclosure");
    expect(written.map((f) => f.id)).toEqual(expect.arrayContaining(["M2-POWERED-BY", "M2-GRAPHQL-documents-anon"]));
    for (const finding of written) expect(attribute(finding)?.producerId, finding.id).toBe(finding.id === "M2-POWERED-BY" ? "m2:powered-by" : "m2:graphql");
  });
});
