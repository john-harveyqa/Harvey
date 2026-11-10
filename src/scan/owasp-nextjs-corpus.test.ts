// GitLab #1519: the OWASP Next.js corpus is OPERATOR-AUTHORED, so it must never count as an independent answer
// key. The exclusion has to be mechanical (a flag on every row and one filter every independence figure goes
// through), and a flag that one row quietly lacks, or a filter that lets flagged rows through, is exactly the
// failure the operator ruled out. Each assertion below fails when the logic it guards is changed.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { CORPUS, independentAnswerKeyRows } from "./calibration.js";
import { owaspNextjsEntries } from "./calibration/owasp-nextjs.entries.js";

const NEXTJS_ID = /^[PN]-OWASP-NEXTJS-/;
const ENTRIES_FILE = new URL("./calibration/owasp-nextjs.entries.ts", import.meta.url);

describe("OWASP Next.js corpus provenance (GitLab #1519)", () => {
  it("every row of the corpus carries the operator-authored flag", () => {
    expect(owaspNextjsEntries.length).toBeGreaterThan(0);
    expect(owaspNextjsEntries.filter((e) => e.operatorAuthored !== true).map((e) => e.id)).toEqual([]);
  });

  it("no row named for the Next.js corpus can be registered without the flag", () => {
    const named = CORPUS.filter((e) => NEXTJS_ID.test(e.id));
    expect(named.length).toBe(owaspNextjsEntries.length);
    expect(named.filter((e) => e.operatorAuthored !== true).map((e) => e.id)).toEqual([]);
  });

  it("the independent answer-key view excludes exactly the flagged rows and keeps every other row", () => {
    const independent = independentAnswerKeyRows(CORPUS);
    const flagged = CORPUS.filter((e) => e.operatorAuthored === true);
    expect(independent.some((e) => NEXTJS_ID.test(e.id))).toBe(false);
    expect(independent.some((e) => e.operatorAuthored === true)).toBe(false);
    expect(independent.length).toBe(CORPUS.length - flagged.length);
    // The sibling OWASP corpora stay in: the exclusion is the flag, not the OWASP prefix.
    expect(independent.some((e) => e.id.startsWith("P-OWASP-REACT-"))).toBe(true);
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
