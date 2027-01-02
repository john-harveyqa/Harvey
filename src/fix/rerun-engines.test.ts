// #1482: ownership is the guard against scoring an unrun detector as clean. Every assertion here
// pins one direction of "an engine may only speak for taxonomies it can emit":
//   • declared taxonomies == the taxonomy literals in the engine's implementation file (both ways),
//   • everything an engine emits over the calibration target is declared (catches dynamic taxonomies
//     the literal scan does not see),
//   • every taxonomy of the discovery-backed producer registry resolves to a replayed producer or a
//     named withheld reason — never to "unowned" and never to the wrong producer.
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { parseFresh, withSourceParseCache } from "../detectors/common.js";
import { loadSources, NON_PRODUCT } from "../detectors/load-sources.js";
import { MechanicalScanContext } from "../scan/mechanical-context.js";
import { MECHANICAL_DETECTORS, runRegisteredMechanicalDetectors } from "../scan/mechanical-detector-registry.js";
import { AST_ENGINES, globMatch, M1_WITHHELD_SCOPE, PRODUCER_DISCLOSURE_TAXONOMIES, PRODUCER_UNEXAMINED, REPLAYED_M1_PRODUCERS, rerunOwner } from "./rerun-engines.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");

// Every `M<n> — …` string in a `taxonomy:` expression (a ternary names two). `${…}` becomes `*`.
function taxonomyLiterals(file: string): string[] {
  const text = readFileSync(join(REPO_ROOT, file), "utf8");
  const out = new Set<string>();
  for (const line of text.matchAll(/taxonomy:\s*([^\n]*)/g)) {
    for (const lit of line[1]!.matchAll(/["`](M\d+ — [^"`]*)["`]/g)) out.add(lit[1]!.replace(/\$\{[^}]*\}/g, "*"));
  }
  return [...out];
}

const modulesOf = (taxonomies: readonly string[]): Set<string> => new Set(taxonomies.map((t) => /^(M\d+) — /.exec(t)?.[1] ?? ""));

describe("AST engine taxonomy ownership (#1482)", () => {
  // rerunDetector judges an engine row's move on matching evidence, the non-M1 rule of GitLab #1620's
  // ruling (c). An engine that came to emit M1 would need the any-instance rule instead.
  it("no AST engine emits an M1 taxonomy", () => {
    expect(AST_ENGINES.filter((engine) => modulesOf(engine.taxonomies).has("M1")).map((engine) => engine.id)).toEqual([]);
  });

  for (const engine of AST_ENGINES) {
    it(`${engine.id}: every taxonomy literal in ${engine.implementation.file} is declared`, () => {
      const owned = modulesOf(engine.taxonomies);
      const undeclared = taxonomyLiterals(engine.implementation.file)
        .filter((t) => owned.has(/^(M\d+) — /.exec(t)![1]!))
        .filter((t) => !engine.taxonomies.some((p) => globMatch(p, t)));
      expect(undeclared).toEqual([]);
    });

    it(`${engine.id}: every declared literal taxonomy still exists in ${engine.implementation.file}`, () => {
      const text = readFileSync(join(REPO_ROOT, engine.implementation.file), "utf8");
      const stale = engine.taxonomies.filter((p) => !p.includes("*") && !text.includes(p));
      expect(stale).toEqual([]);
    });

    it(`${engine.id}: every declared disclosure is also a declared taxonomy`, () => {
      expect(engine.disclosures.filter((d) => !engine.taxonomies.includes(d))).toEqual([]);
    });

    it(`${engine.id}: the exported function the table names is the one that exists`, () => {
      const text = readFileSync(join(REPO_ROOT, engine.implementation.file), "utf8");
      expect(text).toMatch(new RegExp(`export (?:async )?function ${engine.implementation.exportName}\\b`));
    });
  }

  it("everything the engines emit over the calibration target is owned by the engine that emitted it", () => {
    const target = join(REPO_ROOT, "targets/calibration");
    const sources = loadSources(target).filter((f) => !NON_PRODUCT.test(f.path));
    for (const engine of AST_ENGINES) {
      // The ordinary tree by name: this row judges who owns each taxonomy, not how a tree behaves, and on the read-only
      // tree it took 18.6 s against 13.2 s (2027-01-02, 4-core container), under a 30 s limit (GitLab #4277).
      const emitted = [...new Set(withSourceParseCache({ parse: parseFresh }, () => engine.run(sources, target)).map((f) => f.taxonomy))];
      const owned = modulesOf(engine.taxonomies);
      const foreign = emitted
        .filter((t) => owned.has(/^(M\d+) — /.exec(t)?.[1] ?? ""))
        .filter((t) => !engine.taxonomies.some((p) => globMatch(p, t)));
      expect(foreign, engine.id).toEqual([]);
    }
  });

  it("a taxonomy the engines cannot emit is unowned even when it shares their module prefix", () => {
    // The pre-#1482 resolver claimed every `M5 —` taxonomy for the slop detector.
    expect(rerunOwner({ taxonomy: "M5 — Type escape (`as any`)", category: "Maintainability" }).kind).toBe("producer");
    expect(rerunOwner({ taxonomy: "M5 — A taxonomy no producer emits", category: "Maintainability" }).kind).toBe("unowned");
    expect(rerunOwner({ taxonomy: "M7 — Prisma query inside a loop", category: "Performance" }).kind).toBe("unowned");
    expect(rerunOwner({ taxonomy: "M9 — Something only an adapter emits", category: "Performance" }).kind).toBe("unowned");
  });

  it("M9 scope and not-assessed rows are withheld, never replayed", () => {
    for (const taxonomy of ["M9 — Cross-user cache bleed — not assessed", "M9 — Data-fetching waterfall — scope", "M9 — Not applicable (non-Next SPA)"]) {
      expect(rerunOwner({ taxonomy, category: "Performance" }).kind, taxonomy).toBe("withheld");
    }
    expect(rerunOwner({ taxonomy: "M9 — Cross-user cache bleed", category: "Security" }).kind).toBe("engine");
  });
});

describe("mechanical producer registry ownership (#1482)", () => {
  const sample = (pattern: string): string => pattern.replace(/\*/g, "x");

  it("every taxonomy a registered producer can emit resolves to that producer or a named withheld reason", () => {
    for (const definition of MECHANICAL_DETECTORS) {
      for (const pattern of definition.taxonomies) {
        const owner = rerunOwner({ taxonomy: sample(pattern), category: "Maintainability" });
        expect(owner.kind, `${definition.id}: ${pattern}`).not.toBe("unowned");
        if (owner.kind === "producer") expect(owner.producer.id, `${definition.id}: ${pattern}`).toBe(definition.id);
      }
    }
  });

  it("only M5, M6 and M8 producers and the classified M1 producers are replayed; a withheld M1 producer is named", () => {
    for (const definition of MECHANICAL_DETECTORS) {
      for (const pattern of definition.taxonomies) {
        const owner = rerunOwner({ taxonomy: sample(pattern), category: "Maintainability" });
        if (owner.kind === "producer") expect(["M5", "M6", "M8"].includes(definition.module) || REPLAYED_M1_PRODUCERS.has(definition.id), definition.id).toBe(true);
        if (definition.module === "M1" && owner.kind === "withheld") expect(owner.producer).toContain(definition.id);
      }
    }
  });

  // GitLab #1493: an M1 producer added to the registry must be classified here before it ships, as
  // replayed (with its measured pair) or withheld (with what blocks it).
  it("every M1 registry producer is either replayed or withheld with a recorded scope, never both and never neither", () => {
    const m1 = MECHANICAL_DETECTORS.filter((d) => d.module === "M1").map((d) => d.id);
    expect(m1.length).toBeGreaterThan(0);
    const unclassified = m1.filter((id) => !REPLAYED_M1_PRODUCERS.has(id) && M1_WITHHELD_SCOPE[id] === undefined);
    const both = m1.filter((id) => REPLAYED_M1_PRODUCERS.has(id) && M1_WITHHELD_SCOPE[id] !== undefined);
    const stale = [...REPLAYED_M1_PRODUCERS, ...Object.keys(M1_WITHHELD_SCOPE)].filter((id) => !m1.includes(id));
    expect({ unclassified, both, stale }).toEqual({ unclassified: [], both: [], stale: [] });
  });

  // GitLab #1620 was ruled (c) on 2026-10-31, so no withheld reason may still say it waits on that ruling.
  it("no M1 registry taxonomy resolves to an engine or another producer; a withheld one names its producer and why", () => {
    for (const definition of MECHANICAL_DETECTORS.filter((d) => d.module === "M1")) {
      for (const pattern of definition.taxonomies) {
        const owner = rerunOwner({ taxonomy: sample(pattern), category: "Security" });
        expect(owner.kind, `${definition.id}: ${pattern}`).not.toBe("engine");
        expect(owner.kind, `${definition.id}: ${pattern}`).not.toBe("unowned");
        if (owner.kind === "producer") {
          expect(owner.producer.id).toBe(definition.id);
          expect(REPLAYED_M1_PRODUCERS.has(definition.id), definition.id).toBe(true);
        }
        if (owner.kind === "withheld") {
          expect(owner.producer, pattern).toContain(definition.id);
          // A `Coverage — …` row is withheld as a disclosure (and is also claimed by path-scope-disclosure).
          if (!pattern.startsWith("Coverage — ")) expect(owner.why, pattern).toMatch(/disclosure/);
          expect(owner.why, pattern).not.toContain("GitLab #1620");
        }
      }
    }
    for (const engine of AST_ENGINES) expect(engine.taxonomies.filter((t) => t.startsWith("M1")), engine.id).toEqual([]);
  });

  it("coverage rows are withheld whichever producer emits them", () => {
    const owner = rerunOwner({ taxonomy: "M5 — Source coverage partial: python", category: "Coverage" });
    expect(owner).toMatchObject({ kind: "withheld" });
    if (owner.kind === "withheld") expect(owner.producer).toContain("m5-polyglot-quality");
  });
});

// Withholding must not depend on a row carrying `category: "Coverage"`: the producer declares which of
// its taxonomies are disclosure rows, and the table is held to the producers' own taxonomy lists.
describe("producer disclosure taxonomies are declared, not inferred from the category (#1482)", () => {
  const sample = (pattern: string): string => pattern.replace(/\*/g, "x");
  const byId = new Map(MECHANICAL_DETECTORS.map((d) => [d.id, d]));

  it("every declared disclosure names a registered producer and one of its own taxonomies", () => {
    for (const [id, patterns] of Object.entries(PRODUCER_DISCLOSURE_TAXONOMIES)) {
      const producer = byId.get(id);
      expect(producer, id).toBeDefined();
      for (const pattern of patterns) expect(producer!.taxonomies, `${id}: ${pattern}`).toContain(pattern);
    }
    for (const id of Object.keys(PRODUCER_UNEXAMINED)) expect(byId.has(id), `unexamined hook for unregistered producer ${id}`).toBe(true);
  });

  it("a declared disclosure is withheld even when its row claims an ordinary defect category", () => {
    const declared = Object.entries(PRODUCER_DISCLOSURE_TAXONOMIES).flatMap(([id, patterns]) => patterns.map((p) => [id, p] as const));
    expect(declared.length).toBeGreaterThan(0);
    for (const [id, pattern] of declared) {
      const owner = rerunOwner({ taxonomy: sample(pattern), category: "Maintainability" });
      expect(owner.kind, pattern).toBe("withheld");
      if (owner.kind === "withheld") expect(owner.producer, pattern).toContain(id);
    }
  });

  it("a replayed producer taxonomy that reads as a disclosure is declared one (a new scope row forces a decision here)", () => {
    const disclosureShaped = /coverage|not[- ]assessed|bounded|scope/i;
    for (const definition of MECHANICAL_DETECTORS) {
      if (definition.populationClass === "disclosure-only" || !["M5", "M6", "M8"].includes(definition.module)) continue;
      for (const pattern of definition.taxonomies.filter((t) => disclosureShaped.test(t))) {
        expect(PRODUCER_DISCLOSURE_TAXONOMIES[definition.id] ?? [], `${definition.id}: ${pattern}`).toContain(pattern);
      }
    }
  });

  // GitLab #1493: a replayed M1 producer's scope rows (`Coverage — …`) must stay withheld, or a row
  // that says "not judged" would become a closable defect.
  it("every disclosure-shaped taxonomy of a replayed M1 producer is withheld, whatever category its row claims", () => {
    const disclosureShaped = /^Coverage — |\bcoverage\b|not[- ]assessed|not judged/i;
    const checked: string[] = [];
    for (const definition of MECHANICAL_DETECTORS.filter((d) => REPLAYED_M1_PRODUCERS.has(d.id))) {
      for (const pattern of definition.taxonomies.filter((t) => disclosureShaped.test(t))) {
        checked.push(pattern);
        expect(rerunOwner({ taxonomy: sample(pattern), category: "Security" }).kind, `${definition.id}: ${pattern}`).toBe("withheld");
      }
    }
    expect(checked.length).toBeGreaterThan(0);
  });

  it("every Coverage row the real registry emits over the calibration target is withheld by declaration alone", () => {
    const context = new MechanicalScanContext(join(REPO_ROOT, "targets/calibration"));
    try {
      const rows = runRegisteredMechanicalDetectors(context).findings.filter((f) => f.category === "Coverage" && /^M[568] — /.test(f.taxonomy));
      expect(rows.length).toBeGreaterThan(0);
      for (const row of rows) expect(rerunOwner({ taxonomy: row.taxonomy, category: "Maintainability" }).kind, `${row.id} ${row.taxonomy}`).toBe("withheld");
    } finally {
      context.dispose();
    }
  });
});
