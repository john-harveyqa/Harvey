// GitLab #1731: CorpusEntry.producerIds is a declared link from a calibration row to the producer it scores. A row
// tagged with a real but unrelated producer would still give that producer a venue, so each positive's tag is held
// to the committed dry-run: a finding whose id matches the tagged producer's finding ids must sit at the row's location.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { CORPUS, type CorpusEntry } from "./scan/calibration.js";
import { MECHANICAL_DETECTORS } from "./scan/mechanical-detector-registry.js";

const findings = JSON.parse(readFileSync(new URL("../dry-run/findings.json", import.meta.url), "utf8")) as { id: string; location: string }[];
const idPrefix = (pattern: string): string => pattern.replace(/\*$/, "");

/** Producer ids a positive row tags that no committed finding at its location corroborates. */
function uncorroborated(rows: readonly CorpusEntry[], committed: readonly { id: string; location: string }[] = findings): string[] {
  const problems: string[] = [];
  for (const row of rows) {
    if (row.kind !== "positive") continue;
    for (const producerId of row.producerIds ?? []) {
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
});
