// GitLab #1519, #1893: the OWASP Next.js corpus was drafted by the operator and reviewed and merged by OWASP
// maintainers. Operator ruling 2026-11-10 (#1893): it counts as an INDEPENDENT answer key with the authorship
// disclosed. So the disclosure has to stay mechanical (the `operatorAuthored` flag on every row) and the
// independent view must keep the flagged rows. A flag one row quietly lacks, or a filter that starts dropping
// flagged rows again, silently reverses the ruling. Each assertion below fails when the logic it guards changes.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { CORPUS, independentAnswerKeyRows } from "./calibration.js";
import { owaspNextjsEntries } from "./calibration/owasp-nextjs.entries.js";

const NEXTJS_ID = /^[PN]-OWASP-NEXTJS-/;
const ENTRIES_FILE = new URL("./calibration/owasp-nextjs.entries.ts", import.meta.url);

describe("OWASP Next.js corpus provenance (GitLab #1519, #1893)", () => {
  it("every row of the corpus carries the operator-authored disclosure flag", () => {
    expect(owaspNextjsEntries.length).toBeGreaterThan(0);
    expect(owaspNextjsEntries.filter((e) => e.operatorAuthored !== true).map((e) => e.id)).toEqual([]);
  });

  it("no row named for the Next.js corpus can be registered without the flag", () => {
    const named = CORPUS.filter((e) => NEXTJS_ID.test(e.id));
    expect(named.length).toBe(owaspNextjsEntries.length);
    expect(named.filter((e) => e.operatorAuthored !== true).map((e) => e.id)).toEqual([]);
  });

  it("the independent answer-key view keeps every flagged row: the flag discloses authorship and excludes nothing", () => {
    const independent = independentAnswerKeyRows(CORPUS);
    const flagged = CORPUS.filter((e) => e.operatorAuthored === true);
    expect(flagged.length).toBe(owaspNextjsEntries.length);
    expect(independent.filter((e) => e.operatorAuthored === true).map((e) => e.id)).toEqual(flagged.map((e) => e.id));
    expect(independent.some((e) => NEXTJS_ID.test(e.id))).toBe(true);
    expect(independent.length).toBe(CORPUS.length);
    // The sibling OWASP corpora stay in alongside it.
    expect(independent.some((e) => e.id.startsWith("P-OWASP-REACT-"))).toBe(true);
  });

  it("the env-derived origin allow-list is a scored review-tier positive with a validated and a literal twin", () => {
    const byId = new Map(owaspNextjsEntries.map((e) => [e.id, e]));
    const positive = byId.get("P-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV");
    expect(positive?.kind).toBe("positive");
    expect(positive?.expectedTier).toBe("review");
    expect(positive?.gapKind).toBeUndefined();
    expect(positive?.match).toContain("harvey-serveractions-origin-env");
    expect(byId.get("N-OWASP-NEXTJS-ALLOWED-ORIGINS-VALIDATED")?.kind).toBe("negative");
    expect(byId.get("N-OWASP-NEXTJS-ALLOWED-ORIGINS-LITERAL")?.kind).toBe("negative");
    for (const id of ["MAP-VALIDATED", "MAP-INLINE-VALIDATED"]) expect(byId.get(`N-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV-${id}`)?.kind).toBe("negative");
    for (const id of ["NONNULL", "OPTIONAL-MAP", "FILTER", "DEFAULT", "SPREAD"]) {
      expect(byId.get(`P-OWASP-NEXTJS-ALLOWED-ORIGINS-ENV-${id}`)?.expectedTier).toBe("review");
    }
  });

  it("is pinned by commit and by content hash, in the file that scores it", () => {
    const text = readFileSync(ENTRIES_FILE, "utf8");
    expect(text).toContain("995524d4a18e64672c80c8e13869d29ef850bd43");
    expect(text).toContain("f69020ede46658477769b75a3c184b565ec80fd55ae4b3b9c0f8a50d91f63150");
    expect(text).toContain("057627b3df718979f972bf7491a772f422229a37");
  });

  it("every measured gap names its tracking issue and carries a falsifier that can report 127", () => {
    const gaps = owaspNextjsEntries.filter((e) => e.kind === "positive" && e.expectedTier === "none" && e.gapKind === "measured-gap");
    expect(gaps.length).toBeGreaterThan(0);
    for (const gap of gaps) {
      expect(gap.note, gap.id).toMatch(/GitLab #\d+ tracks the gap/);
      expect(gap.note, gap.id).toContain("exit 127");
    }
  });
});
