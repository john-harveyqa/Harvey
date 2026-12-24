// GitLab #1731: CorpusEntry.producerIds is a declared link from a calibration row to the producer it scores. A row
// tagged with a real but unrelated producer would still give that producer a venue, so each positive's tag is held
// to the committed dry-run: a finding whose id matches the tagged producer's finding ids must sit at the row's location.
// A row only the live run can score (GitLab #3420) has no committed finding, so its keywords must name a finding of the
// tagged producer and of no other.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { effectivenessProducerBindings } from "./effectiveness-registry.js";
import { buildEffectivenessResult } from "./effectiveness-result.js";
import { CORPUS, type CorpusEntry } from "./scan/calibration.js";
import { MECHANICAL_DETECTORS } from "./scan/mechanical-detector-registry.js";

const findings = JSON.parse(readFileSync(new URL("../dry-run/findings.json", import.meta.url), "utf8")) as { id: string; location: string }[];
const idPrefix = (pattern: string): string => pattern.replace(/\*$/, "");

/** Whether the row's keywords name a finding of this producer and of no other in the row's module. */
function keywordsNameOnly(row: CorpusEntry, producerId: string): boolean {
  const named = effectivenessProducerBindings().filter((binding) => binding.findingFamilies.some((family) => family.kind === "finding" && family.module === (row.module ?? "M1")
    && (row.match ?? []).some((key) => family.taxonomyPattern.toLowerCase().includes(key.toLowerCase()))));
  return named.length === 1 && named[0]!.id === producerId;
}

/** Producer ids a positive row tags that no committed finding at its location corroborates. */
function uncorroborated(rows: readonly CorpusEntry[], committed: readonly { id: string; location: string }[] = findings): string[] {
  const problems: string[] = [];
  const liveOnly = buildEffectivenessResult().observations.find((o) => o.id === "M1/free/mechanical-corpus-live-venue-only");
  const liveOnlyRows = liveOnly?.state === "scored-by-venue" ? liveOnly.rowIds : [];
  for (const row of rows) {
    if (row.kind !== "positive") continue;
    for (const producerId of row.producerIds ?? []) {
      if (liveOnlyRows.includes(row.id)) {
        if (!keywordsNameOnly(row, producerId)) problems.push(`${row.id}: only the live run scores it, and its keywords do not single out ${producerId}`);
        continue;
      }
      const detector = MECHANICAL_DETECTORS.find((entry) => `mechanical:structural-ast:${entry.id}` === producerId);
      if (!detector) { problems.push(`${row.id}: ${producerId} is not a structural-ast detector`); continue; }
      const prefixes = detector.findingIds.map(idPrefix);
      const hit = committed.some((finding) => finding.location.includes(row.location) && prefixes.some((prefix) => finding.id.startsWith(prefix)));
      if (!hit) problems.push(`${row.id}: no committed finding at ${row.location} carries an id of ${producerId}`);
    }
  }
  return problems;
}

describe("producerIds links are corroborated by the committed dry-run (#1731)", () => {
  it("every tagged positive has a finding of its producer at its location", () => {
    const tagged = CORPUS.filter((row) => row.kind === "positive" && (row.producerIds ?? []).length > 0);
    expect(tagged.length).toBeGreaterThan(0);
    expect(uncorroborated(CORPUS)).toEqual([]);
  });

  it("fails on a row tagged with a real but unrelated producer", () => {
    const row = CORPUS.find((entry) => entry.kind === "positive" && (entry.producerIds ?? []).length > 0)!;
    const wrong = { ...row, producerIds: ["mechanical:structural-ast:webhook-signature"] };
    expect(row.producerIds).not.toEqual(wrong.producerIds);
    expect(uncorroborated([wrong]).length).toBe(1);
  });

  it("fails on a row only the live run scores when it is tagged with another producer", () => {
    const row = CORPUS.find((entry) => entry.id === "P-SLOPSQUAT")!;
    expect(uncorroborated([row])).toEqual([]);
    for (const other of ["mechanical:dependency-advisory:dependency-typosquat", "mechanical:structural-ast:webhook-signature"]) {
      expect(uncorroborated([{ ...row, producerIds: [other] }])).toEqual([`P-SLOPSQUAT: only the live run scores it, and its keywords do not single out ${other}`]);
    }
  });
});
