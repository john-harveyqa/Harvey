// GitLab #1519, #1893: the OWASP Next.js corpus was drafted by the operator and reviewed and merged by OWASP
// maintainers. Operator ruling 2026-11-10 (#1893): it counts as an INDEPENDENT answer key with the authorship
// disclosed. So the disclosure has to stay mechanical (the `operatorAuthored` flag on every row) and the
// independent view must keep the flagged rows. A flag one row quietly lacks, or a filter that starts dropping
// flagged rows again, silently reverses the ruling. Each assertion below fails when the logic it guards changes.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { CORPUS, darkenEntry, independentAnswerKeyRows, scoreEntry } from "./calibration.js";
import { owaspNextjsEntries } from "./calibration/owasp-nextjs.entries.js";
import { scoreM9Corpus } from "./m9-corpus.js";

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

  // GitLab #1883 to #1888. Each gap an M9 check closed is a scored review-tier row now, and the benign twin
  // beside it is scored by the same pass. A row that stays `none` because nothing scores it would hold the
  // gap in the answer key while the detector regresses, so the rows are read through scoreM9Corpus.
  const CLOSED = [
    ["P-OWASP-NEXTJS-REVALIDATE-ACTION-OPEN", "N-OWASP-NEXTJS-REVALIDATE-ACTION-GUARDED"],
    ["P-OWASP-NEXTJS-CACHE-KEY-RAW-TOKEN", "N-OWASP-NEXTJS-CACHE-KEY-VERIFIED-ID"],
    ["P-OWASP-NEXTJS-GSSP-WHOLE-RECORD", "N-OWASP-NEXTJS-GSSP-DTO"],
    ["P-OWASP-NEXTJS-GSSP-SHARED-CACHE-CONTROL", "N-OWASP-NEXTJS-GSSP-PRIVATE-CACHE"],
    ["P-OWASP-NEXTJS-STATIC-PROPS-PRIVATE-DATA", "N-OWASP-NEXTJS-STATIC-PROPS-PUBLIC-DATA"],
    ["P-OWASP-NEXTJS-ACTION-RETURNS-RECORD", "N-OWASP-NEXTJS-ACTION-RETURNS-DTO"],
  ] as const;

  it("the six closed gaps are M9 review-tier positives with no gapKind, each paired with an M9 twin", () => {
    const byId = new Map(owaspNextjsEntries.map((e) => [e.id, e]));
    for (const [positive, twin] of CLOSED) {
      expect(byId.get(positive), positive).toMatchObject({ kind: "positive", module: "M9", expectedTier: "review" });
      expect(byId.get(positive)?.gapKind, positive).toBeUndefined();
      expect(byId.get(twin), twin).toMatchObject({ kind: "negative", module: "M9" });
    }
  });

  it("scoreM9Corpus catches every closed positive at review tier and leaves every twin unflagged", () => {
    const group = scoreM9Corpus().groups.find((g) => g.id === "owasp-nextjs")!;
    const rows = new Map(group.rows.map((r) => [r.id, r]));
    for (const [positive, twin] of CLOSED) {
      expect(rows.get(positive)?.caughtTier, positive).toBe("review");
      expect(rows.get(positive)?.pass, positive).toBe(true);
      expect(rows.get(twin)?.pass, twin).toBe(true);
      expect(rows.get(twin)?.reviewFlagged, `${twin} must be silent, not merely tolerated`).toBe(false);
    }
  });

  it("each closed positive fails the moment the finding that scores it is removed", () => {
    const group = scoreM9Corpus().groups.find((g) => g.id === "owasp-nextjs")!;
    const pair = group.pairs[0]!;
    for (const [positive] of CLOSED) {
      const entry = pair.entries.find((e) => e.id === positive)!;
      expect(scoreEntry(entry, darkenEntry(entry, pair.findings)).pass, positive).toBe(false);
    }
  });

  // GitLab #1889: `next dev` as the production service was a measured gap; two Semgrep rules close it.
  it("next dev as the production service is a scored review-tier positive in three spellings, each beside a `next start` twin", () => {
    const byId = new Map(owaspNextjsEntries.map((e) => [e.id, e]));
    const rows: [string, string, string][] = [
      ["P-OWASP-NEXTJS-NEXT-DEV-PRODUCTION", "harvey-next-dev-pm2-production", "N-OWASP-NEXTJS-NEXT-START-PRODUCTION"],
      ["P-OWASP-NEXTJS-NEXT-DEV-PROCFILE", "harvey-next-dev-production-command", "N-OWASP-NEXTJS-NEXT-START-PROCFILE"],
      ["P-OWASP-NEXTJS-NEXT-DEV-COMPOSE", "harvey-next-dev-production-command", "N-OWASP-NEXTJS-NEXT-START-COMPOSE"],
    ];
    for (const [positive, rule, twin] of rows) {
      expect(byId.get(positive), positive).toMatchObject({ kind: "positive", expectedTier: "review", expectedSeverity: "Medium" });
      expect(byId.get(positive)?.gapKind, positive).toBeUndefined();
      expect(byId.get(positive)?.match, positive).toContain(rule);
      expect(byId.get(twin)?.kind, twin).toBe("negative");
    }
  });

  // GitLab #1881 and #1882: a constant CSP nonce and a Route Handler that revalidates a request-derived
  // path or tag with no caller check were measured gaps; two Semgrep rules close them.
  it("a constant CSP nonce and an unguarded Route Handler revalidation are scored review-tier positives, each beside its twin", () => {
    const byId = new Map(owaspNextjsEntries.map((e) => [e.id, e]));
    const rows: [string, string, string][] = [
      ["P-OWASP-NEXTJS-CSP-NONCE-CONSTANT", "harvey-csp-nonce-constant", "N-OWASP-NEXTJS-CSP-NONCE-PER-RESPONSE"],
      ["P-OWASP-NEXTJS-REVALIDATE-ROUTE-OPEN", "harvey-route-revalidate-no-caller-check", "N-OWASP-NEXTJS-REVALIDATE-ROUTE-GUARDED"],
    ];
    for (const [positive, rule, twin] of rows) {
      expect(byId.get(positive), positive).toMatchObject({ kind: "positive", expectedTier: "review", expectedSeverity: "Medium" });
      expect(byId.get(positive)?.gapKind, positive).toBeUndefined();
      expect(byId.get(positive)?.match, positive).toContain(rule);
      expect(byId.get(twin)?.kind, twin).toBe("negative");
    }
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
