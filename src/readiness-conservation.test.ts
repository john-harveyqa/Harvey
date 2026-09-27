import { describe, expect, it } from "vitest";
import { READINESS_POPULATIONS, readinessConservationLedger, type ReadinessDisposition, type ReadinessPopulations } from "./readiness-conservation.js";

function fixture(): ReadinessPopulations {
  return Object.fromEntries(READINESS_POPULATIONS.map((name) => [name, [{ id: `${name}:one`, sha256: "a".repeat(64) }, { id: `${name}:two`, sha256: "b".repeat(64) }]])) as ReadinessPopulations;
}

describe("readiness population conservation", () => {
  it("counts every population independently and ignores ordering", () => {
    const before = fixture(), after = fixture();
    for (const name of READINESS_POPULATIONS) after[name].reverse();
    const ledger = readinessConservationLedger(before, after);
    expect(ledger.ok).toBe(true);
    for (const name of READINESS_POPULATIONS) expect(ledger.populations[name]).toEqual({ produced: 2, delivered: 2, accountedFor: 0 });
  });

  it.each(READINESS_POPULATIONS)("rejects loss, gain, duplicate and content replacement in %s", (name) => {
    for (const mutation of ["loss", "gain", "duplicate", "replacement"] as const) {
      const before = fixture(), after = fixture();
      if (mutation === "loss") after[name].pop();
      if (mutation === "gain") after[name].push({ id: "invented", sha256: "c".repeat(64) });
      if (mutation === "duplicate") after[name].push({ ...after[name][0]! });
      if (mutation === "replacement") after[name][0]!.sha256 = "c".repeat(64);
      const ledger = readinessConservationLedger(before, after);
      expect(ledger.ok, `${name} ${mutation}`).toBe(false);
      expect(ledger.errors.some((error) => error.includes(name))).toBe(true);
    }
  });

  it("requires one complete content-bound explanation for each accounted-for unit", () => {
    const before = fixture(), after = fixture();
    const missing = after.artifactReferences.pop()!;
    const disposition: ReadinessDisposition = {
      ...missing, population: "artifactReferences", disposition: "withheld", reasonCode: "format-does-not-embed-artifact",
      reason: "This output retains a reference and the original artifact remains in the engagement JSON.",
      provenance: ["owned renderer fixture"], falsifier: "The engagement JSON does not contain the exact referenced artifact.",
    };
    expect(readinessConservationLedger(before, after, [disposition]).ok).toBe(true);
    expect(readinessConservationLedger(before, after, [disposition, disposition]).ok).toBe(false);
    expect(readinessConservationLedger(before, before, [disposition]).ok).toBe(false);
    expect(readinessConservationLedger(before, after, [{ ...disposition, sha256: "c".repeat(64) }]).ok).toBe(false);
    expect(readinessConservationLedger(before, after, [{ ...disposition, reason: "" }]).ok).toBe(false);
    expect(readinessConservationLedger(before, after, [{ ...disposition, provenance: [] }]).ok).toBe(false);
  });

  it("refuses malformed and duplicate producer populations", () => {
    const before = fixture();
    before.receiptOccurrences.push({ ...before.receiptOccurrences[0]! });
    expect(readinessConservationLedger(before, fixture()).ok).toBe(false);
    delete (before as Partial<ReadinessPopulations>).workspaces;
    expect(readinessConservationLedger(before, fixture()).errors).toContain("produced.workspaces: missing population");
  });
});
