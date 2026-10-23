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

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { CALIBRATION_PLANTS } from "./audit-conservation.js";
import { effectivenessPinSeal, effectivenessRegistryProjection, effectivenessRegistryProjectionSha256, projectEffectivenessInventory } from "./effectiveness-registry.js";
import { SCORED_GATES } from "./scored-gates.js";
import { MECHANICAL_REGISTRY } from "./scan/mechanical-engine-registry.js";

const PIN_FILE = "src/__fixtures__/effectiveness-delivery/inventory-digest.json";
const REPIN = "`node --import tsx src/cli/detector-census.ts --write-effectiveness-pin` (about two minutes)";

interface Pin {
  sha256?: string;
  registryProjectionSha256?: string;
  seal?: string;
}

const pin = JSON.parse(readFileSync(new URL("./__fixtures__/effectiveness-delivery/inventory-digest.json", import.meta.url), "utf8")) as Pin;
const measured = effectivenessRegistryProjectionSha256();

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
      + "Do not edit the digests by hand. Record the row-level diff in movedBy.",
    ).toBe("");
  });

  describe("pin validation", () => {
    const sha = "a".repeat(64);
    const proj = "b".repeat(64);
    const sealed: Pin = { sha256: sha, registryProjectionSha256: proj, seal: effectivenessPinSeal(sha, proj) };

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
  it.each([
    ["a mechanical producer is removed", { mechanicalRegistry: MECHANICAL_REGISTRY.slice(1) }],
    ["a conservation plant is removed", { plants: CALIBRATION_PLANTS.slice(1) }],
    ["a scored venue is removed", { scoredGates: SCORED_GATES.filter((gate) => gate.id !== "validate-precision") }],
    ["a registry pack is removed", { registryPacks: ["p/only-one"] }],
    ["a scored venue's cadence is reworded", {
      scoredGates: SCORED_GATES.map((gate) => gate.id === "validate-calibration" && gate.cadence.kind === "workflow"
        ? { ...gate, cadence: { ...gate.cadence, when: `${gate.cadence.when} (reworded)` } }
        : gate),
    }],
  ] as const)("moves when %s", (_label, inputs) => {
    expect(effectivenessRegistryProjectionSha256(inputs as Parameters<typeof effectivenessRegistryProjectionSha256>[0])).not.toBe(measured);
  });

  // effectiveness-registry.ts classifies every schema field as projected or route-bound at typecheck
  // time; this proves the picker really copies each field classified as projected.
  describe("every projected schema field reaches the digest", () => {
    const { source, projection } = effectivenessRegistryProjection();
    const baseline = JSON.stringify(projection);
    const sentinel = "__perturbed__";
    const producerKeys = Object.keys(source.producers[0]!).filter((key) => key !== "findingFamilies");
    const familyProducer = source.producers.find((producer) => producer.findingFamilies.length > 0)!;
    const familyKeys = Object.keys(familyProducer.findingFamilies[0]!);
    const venueKeys = Object.keys(source.venues[0]!);

    const projectedAfter = (change: (draft: typeof source) => void): string => {
      const draft = structuredClone(source);
      change(draft);
      return JSON.stringify(projectEffectivenessInventory(draft));
    };

    it.each(producerKeys)("producer field %s moves the projection exactly when it is route-free", (key) => {
      const moved = projectedAfter((draft) => { (draft.producers[0] as unknown as Record<string, unknown>)[key] = sentinel; }) !== baseline;
      expect(moved, `producer.${key}`).toBe(!["routeIds", "venueIds", "exemptionId", "executionReceiptIds", "assessmentReceiptIds"].includes(key));
    });

    it.each(familyKeys)("finding-family field %s moves the projection exactly when it is route-free", (key) => {
      const index = source.producers.indexOf(familyProducer);
      const moved = projectedAfter((draft) => { (draft.producers[index]!.findingFamilies[0] as unknown as Record<string, unknown>)[key] = sentinel; }) !== baseline;
      expect(moved, `family.${key}`).toBe(!["venueIds", "exemptionId"].includes(key));
    });

    it.each(venueKeys)("venue field %s moves the projection exactly when it is route-free", (key) => {
      const moved = projectedAfter((draft) => { (draft.venues[0] as unknown as Record<string, unknown>)[key] = key === "corpusIds" ? [sentinel] : sentinel; }) !== baseline;
      expect(moved, `venue.${key}`).toBe(!["modules", "callReceiptIds", "coveredFamilyIds"].includes(key));
    });
  });
});
