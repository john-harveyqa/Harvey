// #1406 — the light-suite half of the effectiveness inventory pin.
//
// `src/__fixtures__/effectiveness-delivery/inventory-digest.json` pins the full inventory's sha256,
// but only the heavy census tests rebuild that (about two minutes), and no MR pipeline runs them, so
// an MR that added a calibration corpus id or a producer stranded the pin unseen four times in one
// sweep. This file pins the part of the inventory that registries, corpora and gate metadata alone
// determine, recomputed in-process in seconds, and requires the pin to carry a seal that only the
// one full re-pin path (`detector-census --write-effectiveness-pin`) writes.
//
// What this catches: an MR that moves a registry, corpus id, producer, local Semgrep rule, audit
// runner or scored gate without re-pinning (the projection digest disagrees); a re-pin of the cheap
// digest alone, or a hand edit of either digest (the seal disagrees).
//
// NOT caught here, and the seal does not close it: a change that moves only the route graph (a
// production call, consumer or route, a venue's callReceiptIds, which venue covers which family,
// exemptions, summary counts). The seal proves the two digests were written TOGETHER by the full
// path at some past tree; it does not prove either is current for such an edit. Those changes still
// need the heavy pair (effectiveness-registry.test.ts, effectiveness-delivery.test.ts).
// Anyone can recompute the seal, so it stops accidents, not a deliberate forgery.
//
// Why the full `sha256` is not compared here (GitLab #1661). MEASURED 2026-11-08 at d1f9966c7: the full
// build (`detector-census --effectiveness-json`) took 210 s user + 39 s system CPU (10 min wall under
// load average ~16-24); that does not fit the light suite. It is compared in the heavy
// `src/effectiveness-delivery.test.ts` ("preserves the exact default schema-v4 inventory bytes"), run by
// `heavy:cli` on main from the nightly schedule (#1323), NOT in merge-request pipelines. So between
// nightlies main's pin can sit stale, and a run where heavy:cli dies before its tests (the 2026-11-08
// nightly: a `curl` 504 downloading a mechanical binary, #1809) leaves it unchecked. That is the limit this file has, disclosed here and in
// the failure message below. Falsifier: exits 0 only when node and tsx start AND the full build succeeds in
// under 20 s; 127 when node or tsx fails to start (nothing was measured); 1 when the build fails or is too slow:
//   command -v node >/dev/null || exit 127; node --import tsx -e 0 >/dev/null 2>&1 || exit 127; s=$(date +%s); node --import tsx src/cli/detector-census.ts --effectiveness-json >/dev/null 2>&1 || exit 1; [ $(( $(date +%s) - s )) -lt 20 ]

import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join } from "node:path";
import ts from "typescript";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { CALIBRATION_PLANTS } from "./audit-conservation.js";
import { effectivenessPinSeal, effectivenessProducerBindings, effectivenessRegistryProjection, effectivenessRegistryProjectionSha256, projectEffectivenessInventory } from "./effectiveness-registry.js";
import { SCORED_GATES } from "./scored-gates.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { MECHANICAL_REGISTRY, type MechanicalRegistryEntry } from "./scan/mechanical-engine-registry.js";

const PIN_FILE = "src/__fixtures__/effectiveness-delivery/inventory-digest.json";
const REPIN = "`node --import tsx src/cli/detector-census.ts --write-effectiveness-pin` (about two minutes)";

interface Pin {
  sha256?: string;
  registryProjectionSha256?: string;
  seal?: string;
}

const pin = JSON.parse(readFileSync(new URL("./__fixtures__/effectiveness-delivery/inventory-digest.json", import.meta.url), "utf8")) as Pin;
// Computed in a file-level beforeEach, not while collecting and not in a file-level beforeAll (#1490): a throw at
// collection leaves no test to fail, and Stryker's Vitest runner only reads a hook failure off a test's enclosing
// describe, so a top-level beforeAll failure scores the mutant Survived. A beforeEach failure fails each test.
let measured: string;
let measuredReady = false;
beforeEach(() => { if (!measuredReady) { measured = effectivenessRegistryProjectionSha256(); measuredReady = true; } });

/** Everything wrong with a pin file given the projection digest measured on the current tree. */
function pinProblems(candidate: Pin, measuredProjection: string): string[] {
  const problems: string[] = [];
  const hex = /^[0-9a-f]{64}$/;
  if (!candidate.sha256 || !hex.test(candidate.sha256)) problems.push("sha256 is missing or not a sha256 hex digest");
  if (!candidate.registryProjectionSha256 || !hex.test(candidate.registryProjectionSha256)) problems.push("registryProjectionSha256 is missing or not a sha256 hex digest");
  if (problems.length > 0) return problems;
  if (candidate.seal !== effectivenessPinSeal(candidate.sha256!, candidate.registryProjectionSha256!)) {
    problems.push("seal does not match sha256 and registryProjectionSha256: one of them was edited or re-pinned without the other");
  }
  if (candidate.registryProjectionSha256 !== measuredProjection) {
    problems.push(`registryProjectionSha256 pinned ${candidate.registryProjectionSha256}, measured ${measuredProjection}: a calibration corpus id, producer, local Semgrep rule, audit runner or scored gate changed without re-pinning`);
  }
  return problems;
}

describe("effectiveness inventory pin, light check (#1406)", () => {
  it("is sealed and current for the registries, corpora and gate metadata of this tree", () => {
    expect(
      pinProblems(pin, measured).join("\n"),
      `${PIN_FILE} is not a valid pin. Re-pin it, in this MR, with the one supported path: ${REPIN}. `
      + "It runs the full build and its equivalence check, then writes sha256, registryProjectionSha256 and the seal together. "
      + "Do not edit the digests by hand. Record the row-level diff in movedBy. "
      + "This light check does not compare the full sha256 (too slow for the light suite): only heavy:cli on main does, so run the re-pin even when this passes if you changed a route, consumer, receipt or venue.",
    ).toBe("");
  });

  describe("pin validation", () => {
    const sha = "a".repeat(64);
    const proj = "b".repeat(64);
    let sealed: Pin;
    beforeAll(() => { sealed = { sha256: sha, registryProjectionSha256: proj, seal: effectivenessPinSeal(sha, proj) }; });

    it("accepts a pin written together by the full path", () => {
      expect(pinProblems(sealed, proj)).toEqual([]);
    });

    it("rejects a cheap-only re-pin: new projection digest, old seal", () => {
      const fresh = "c".repeat(64);
      const problems = pinProblems({ ...sealed, registryProjectionSha256: fresh }, fresh);
      expect(problems).toHaveLength(1);
      expect(problems[0]).toMatch(/^seal does not match/);
    });

    it("rejects a hand edit of the full digest", () => {
      expect(pinProblems({ ...sealed, sha256: "d".repeat(64) }, proj)[0]).toMatch(/^seal does not match/);
    });

    it("rejects a pin with no seal", () => {
      expect(pinProblems({ sha256: sha, registryProjectionSha256: proj }, proj)[0]).toMatch(/^seal does not match/);
    });

    it("rejects a sealed pin whose projection digest is stale for the tree", () => {
      const problems = pinProblems(sealed, "c".repeat(64));
      expect(problems).toHaveLength(1);
      expect(problems[0]).toMatch(/^registryProjectionSha256 pinned/);
    });

    it("rejects non-hex digests before checking anything else", () => {
      expect(pinProblems({ ...sealed, sha256: "zz" }, proj)[0]).toMatch(/^sha256 is missing/);
    });

    it("seals the pair order-sensitively", () => {
      expect(effectivenessPinSeal(proj, sha)).not.toBe(effectivenessPinSeal(sha, proj));
    });
  });

  // The digest must be able to move when each input family moves, or the check above guards nothing.
  it("moves when each input family moves", () => {
    const cases: [string, Parameters<typeof effectivenessRegistryProjectionSha256>[0]][] = [
      ["a mechanical producer is removed", { mechanicalRegistry: MECHANICAL_REGISTRY.slice(1) }],
      ["a conservation plant is removed", { plants: CALIBRATION_PLANTS.slice(1) }],
      ["a scored venue is removed", { scoredGates: SCORED_GATES.filter((gate) => gate.id !== "validate-precision") }],
      ["a registry pack is removed", { registryPacks: ["p/only-one"] }],
      ["a scored venue's cadence is reworded", {
        scoredGates: SCORED_GATES.map((gate) => gate.id === "validate-calibration" && gate.cadence.kind === "workflow"
          ? { ...gate, cadence: { ...gate.cadence, when: `${gate.cadence.when} (reworded)` } }
          : gate),
      }],
    ];
    for (const [label, inputs] of cases) expect(effectivenessRegistryProjectionSha256(inputs), label).not.toBe(measured);
  });

  // effectiveness-registry.ts classifies every schema field as projected or route-bound at typecheck
  // time; this proves the picker really copies each field classified as projected.
  describe("every projected schema field reaches the digest", () => {
    const sentinel = "__perturbed__";
    let source: ReturnType<typeof effectivenessRegistryProjection>["source"];
    let baseline: string;
    beforeAll(() => {
      const built = effectivenessRegistryProjection();
      source = built.source;
      baseline = JSON.stringify(built.projection);
    });

    const projectedAfter = (change: (draft: typeof source) => void): string => {
      const draft = structuredClone(source);
      change(draft);
      return JSON.stringify(projectEffectivenessInventory(draft));
    };

    // One test per family looping the keys: the keys come from production data, so an `it.each` over them
    // would evaluate it while collecting (#1490).
    it("every producer field moves the projection exactly when it is route-free", () => {
      const keys = Object.keys(source.producers[0]!).filter((key) => key !== "findingFamilies");
      expect(keys.length).toBeGreaterThan(0);
      for (const key of keys) {
        const moved = projectedAfter((draft) => { (draft.producers[0] as unknown as Record<string, unknown>)[key] = sentinel; }) !== baseline;
        expect(moved, `producer.${key}`).toBe(!["routeIds", "venueIds", "exemptionId", "executionReceiptIds", "assessmentReceiptIds"].includes(key));
      }
    });

    it("every finding-family field moves the projection exactly when it is route-free", () => {
      const familyProducer = source.producers.find((producer) => producer.findingFamilies.length > 0)!;
      const keys = Object.keys(familyProducer.findingFamilies[0]!);
      expect(keys.length).toBeGreaterThan(0);
      const index = source.producers.indexOf(familyProducer);
      for (const key of keys) {
        const moved = projectedAfter((draft) => { (draft.producers[index]!.findingFamilies[0] as unknown as Record<string, unknown>)[key] = sentinel; }) !== baseline;
        expect(moved, `family.${key}`).toBe(!["venueIds", "exemptionId"].includes(key));
      }
    });

    it("every venue field moves the projection exactly when it is route-free", () => {
      const keys = Object.keys(source.venues[0]!);
      expect(keys.length).toBeGreaterThan(0);
      for (const key of keys) {
        const moved = projectedAfter((draft) => { (draft.venues[0] as unknown as Record<string, unknown>)[key] = key === "corpusIds" ? [sentinel] : sentinel; }) !== baseline;
        expect(moved, `venue.${key}`).toBe(!["modules", "callReceiptIds", "coveredFamilyIds"].includes(key));
      }
    });
  });

  // GitLab #3225: the heavy `effectiveness-registry.test.ts` used to hold these counts alone, so a merged registry row left
  // the nightly red with every pull request green. They are asserted here too, from the registries alone, so the hosted
  // `verify` of a change that adds or removes a row fails until the counts are re-stamped from a measurement.
  describe("registry populations and family kinds (GitLab #3225, #3223)", () => {
    let built: ReturnType<typeof effectivenessRegistryProjection>;
    beforeAll(() => { built = effectivenessRegistryProjection(); });

    it("holds the exact registry populations", () => {
      const { receipt } = built.source;
      // 81: GitLab #3102 (PR 171, 6c757d3a3, merged 2026-12-19) added configuration:compose-misconfiguration.
      // 82: GitLab #3500 added configuration:outsider-chain.
      expect({
        mechanicalDefinitions: receipt.mechanicalDefinitions,
        mechanicalProducerIds: receipt.mechanicalProducerIds.length,
        localSemgrepFamilies: receipt.localSemgrepFamilies,
        localSemgrepRuleIds: receipt.localSemgrepRuleIds,
        registrySemgrepPacks: receipt.registrySemgrepPacks,
      }).toEqual({ mechanicalDefinitions: 82, mechanicalProducerIds: 82, localSemgrepFamilies: 10, localSemgrepRuleIds: 128, registrySemgrepPacks: 6 });
    });

    it("counts a row that declares a coverage class as a coverage disclosure, whatever its label says (#3223)", () => {
      const families = built.source.producers.flatMap((producer) => producer.findingFamilies.map((entry) => ({ producer, entry })));
      const kindOf = (producerId: string, taxonomy: string): string | undefined =>
        families.find(({ producer, entry }) => producer.id === producerId && entry.taxonomyPattern === taxonomy)?.entry.kind;
      expect(kindOf("detector:hook-deps", "M7 — Hook-dependency lint parse failure")).toBe("coverage-disclosure");
      expect(kindOf("detector:lighthouse", "M7 — Core Web Vitals not measured")).toBe("coverage-disclosure");
      expect(kindOf("detector:lighthouse", "M7 — Lighthouse categories out of scope")).toBe("coverage-disclosure");
      expect(kindOf("detector:lighthouse", "M7 — * not measured (Lighthouse audit error)")).toBe("coverage-disclosure");
      // A row that declares none keeps the kind its wording gives it.
      expect(kindOf("detector:hook-deps", "M7 — Missing hook dependencies")).toBe("finding");
    });

    it("counts a mechanical-registry row that declares a coverage class as a disclosure, in every module (GitLab #3223)", () => {
      const kindOf = (id: string, taxonomy: string): string | undefined =>
        built.source.producers.find((producer) => producer.id === id)?.findingFamilies.find((entry) => entry.taxonomyPattern === taxonomy)?.kind;
      expect(kindOf("mechanical:structural-ast:env-schema", "Env var completeness — framework convention not modelled")).toBe("coverage-disclosure");
      expect(kindOf("mechanical:secrets-history:secrets-history-bundle", "Corpus CI — deterministic secret-candidate provenance")).toBe("coverage-disclosure");
    });

    describe("a taxonomy carried by several implementation files", () => {
      const TAXONOMY = "M1 — Probe row";
      let root: string;
      beforeAll(() => {
        root = mkdtempSync(join(tmpdir(), "harvey-kind-"));
        mkdirSync(join(root, "src", "scan", "rules", "semgrep"), { recursive: true });
        const declaring = `export const a = { id: "P-00", taxonomy: "${TAXONOMY}", coverageClass: "core-not-run" };\n`;
        const plain = `export const b = { id: "P-01", taxonomy: "${TAXONOMY}" };\n`;
        writeFileSync(join(root, "src", "declares-a.ts"), declaring);
        writeFileSync(join(root, "src", "declares-b.ts"), declaring.replace("a =", "b ="));
        writeFileSync(join(root, "src", "plain.ts"), plain);
      });
      afterAll(() => { rmSync(root, { recursive: true, force: true }); });

      const kindFor = (files: string[]): string | undefined => {
        const template = MECHANICAL_REGISTRY.find((entry) => entry.phase === "configuration")!;
        const entry: MechanicalRegistryEntry = { ...template, implementations: files.map((file) => ({ file, exportName: "x" })), taxonomies: [TAXONOMY] };
        const projection = effectivenessRegistryProjection({ root, auditRunners: [], mechanicalRegistry: [entry], plants: [], registryPacks: [], scoredGates: [] });
        return projection.source.producers.find((producer) => producer.id.startsWith("mechanical:configuration:"))?.findingFamilies[0]?.kind;
      };

      it("is a disclosure when every file that carries it declares the class", () => {
        expect(kindFor(["src/declares-a.ts", "src/declares-b.ts"])).toBe("coverage-disclosure");
        expect(kindFor(["src/declares-a.ts"])).toBe("coverage-disclosure");
      });

      it("stays a finding when any file that carries it does not, in either order", () => {
        expect(kindFor(["src/declares-a.ts", "src/plain.ts"])).toBe("finding");
        expect(kindFor(["src/plain.ts", "src/declares-a.ts"])).toBe("finding");
      });
    });

    // The heavy `literal taxonomy source facts` test holds the read bound; this holds it in the light suite, in process: an
    // implementation file that is a directory fails the build if a producer of explicit disclosure families is read.
    it("reads no implementation source for a producer whose explicit families are all disclosures (GitLab #3225)", () => {
      const root = mkdtempSync(join(tmpdir(), "harvey-read-bound-"));
      try {
        mkdirSync(join(root, "src", "scan", "rules", "semgrep"), { recursive: true });
        mkdirSync(join(root, "src", "unreadable.ts"), { recursive: true });
        const base = AUDIT_RUNNERS.flatMap((runner) => runner.producers).find((binding) => binding.id === "disclosure:source-extension")!;
        const withKind = (kind: "not-assessed" | "finding") => ({
          ...AUDIT_RUNNERS[0]!,
          producers: [{ ...base, populationClass: kind === "finding" ? "true-finding-producer" as const : base.populationClass,
            implementations: [{ ...base.implementations[0]!, file: "src/unreadable.ts" }],
            findingFamilies: [{ ...base.findingFamilies[0]!, kind }] }],
        });
        const build = (kind: "not-assessed" | "finding") => effectivenessRegistryProjection({ root, auditRunners: [withKind(kind)], mechanicalRegistry: [], plants: [], registryPacks: [], scoredGates: [] });
        expect(() => build("not-assessed")).not.toThrow();
        // The same producer with a family whose wording says finding is the case that does read: the fixture proves the file is a read that fails.
        expect(() => build("finding")).toThrow(/EISDIR/);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    // A class the source-text read does not attribute to a taxonomy literal (set through a helper or spread, or beside a taxonomy
    // that is a constant) leaves its family's kind to the label's wording. The list is exact: a new site fails until it is read and
    // listed with its reason, and a site that becomes attributable fails until it is removed.
    const UNATTRIBUTED: Record<string, { sites: number; reason: string }> = {
      "src/ai-authorship-history.ts no-taxonomy": { sites: 3, reason: "class is returned in a gap record the caller wraps in a row" },
      "src/capacity-findings.ts no-taxonomy": { sites: 1, reason: "class is returned in a gap record the caller wraps in a row" },
      "src/detectors/m5-hardcoded-deployment.ts taxonomy-not-literal": { sites: 1, reason: "taxonomy is a constant, not a literal in the object" },
      "src/detectors/m5-unused-css.ts taxonomy-not-literal": { sites: 2, reason: "taxonomy is a constant, not a literal in the object" },
      "src/diverged-clones.ts no-taxonomy": { sites: 1, reason: "class is returned in a gap record the caller wraps in a row" },
      "src/pentest/auth-attack.ts no-taxonomy": { sites: 2, reason: "class is set on a probe result, not on a finding literal" },
      "src/pentest/engine.ts no-taxonomy": { sites: 1, reason: "class is set on a probe result, not on a finding literal" },
      "src/pentest/prisma-xtenant.ts no-taxonomy": { sites: 6, reason: "class is set on a probe result, not on a finding literal" },
      "src/scan/compose-config.ts taxonomy-not-literal": { sites: 4, reason: "taxonomy is a constant, not a literal in the object" },
      "src/scan/gha-outsider-chain.ts taxonomy-not-literal": { sites: 1, reason: "taxonomy is a constant, not a literal in the object" },
      "src/scan/import-graph-scope.ts no-taxonomy": { sites: 2, reason: "class is returned in a gap record the caller wraps in a row" },
      "src/scan/polyglot-quality.ts no-taxonomy": { sites: 2, reason: "class is returned in a gap record the caller wraps in a row" },
      "src/scan/semgrep.ts no-taxonomy": { sites: 1, reason: "class is set on a run-status record" },
      "src/scan/supply-chain.ts no-taxonomy": { sites: 3, reason: "class is returned in a gap record the caller wraps in a row" },
      "src/scan/walk-depth.ts taxonomy-not-literal": { sites: 2, reason: "taxonomy is a constant, not a literal in the object" },
    };

    it("lists every coverage class its family-kind derivation cannot attribute, with a reason (fails loud on a new one)", () => {
      const files = new Set<string>();
      for (const binding of effectivenessProducerBindings(process.cwd())) {
        if (/^(semgrep:|plant:|adapter:)/.test(binding.id)) continue;
        for (const item of binding.implementations) files.add(item.file);
      }
      const found: Record<string, number> = {};
      for (const file of [...files].sort()) {
        if (!existsSync(file)) continue;
        const source = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true, [".js", ".mjs", ".cjs"].includes(extname(file)) ? ts.ScriptKind.JS : ts.ScriptKind.TS);
        const named = (property: ts.ObjectLiteralElementLike, text: string): boolean =>
          (ts.isPropertyAssignment(property) || ts.isShorthandPropertyAssignment(property)) && (ts.isIdentifier(property.name) || ts.isStringLiteralLike(property.name)) && property.name.text === text;
        const visit = (node: ts.Node): void => {
          if ((ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node)) && named(node, "coverageClass")) {
            const owner = node.parent;
            const taxonomy = ts.isObjectLiteralExpression(owner) ? owner.properties.find((property) => named(property, "taxonomy")) : undefined;
            const literal = taxonomy !== undefined && ts.isPropertyAssignment(taxonomy) && (ts.isStringLiteralLike(taxonomy.initializer) || ts.isTemplateExpression(taxonomy.initializer));
            if (!literal) {
              const key = `${file} ${taxonomy === undefined ? "no-taxonomy" : "taxonomy-not-literal"}`;
              found[key] = (found[key] ?? 0) + 1;
            }
          }
          ts.forEachChild(node, visit);
        };
        visit(source);
      }
      expect(found).toEqual(Object.fromEntries(Object.entries(UNATTRIBUTED).map(([key, entry]) => [key, entry.sites])));
      for (const [key, entry] of Object.entries(UNATTRIBUTED)) expect(entry.reason.length, key).toBeGreaterThan(20);
    });

    it("holds the exact finding and disclosure family counts", () => {
      const all = built.source.producers.flatMap((producer) => producer.findingFamilies.map((entry) => ({ producer, entry })));
      expect({
        findingFamilies: all.filter(({ producer, entry }) => producer.populationClass === "true-finding-producer" && entry.kind === "finding").length,
        disclosureFamilies: all.filter(({ entry }) => entry.kind === "coverage-disclosure").length,
      }).toEqual({ findingFamilies: 440, disclosureFamilies: 80 });
    });
  });
});
