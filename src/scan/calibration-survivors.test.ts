// #1237 — discriminating assertions for guard-mutation survivors in src/scan/calibration.ts.
//
// This file is the scorer behind every recall/precision figure Harvey quotes: which findings count
// as "relevant" to an answer-key row, how a row is scored, and how the rows roll up. The guard
// census reported mutants of these decisions as surviving — a different path-normalisation rule, a
// flipped tier comparison, a reordered module census — because the existing tests exercised the
// happy path of each function. Each case below pins one decision at the exported seam that consumes
// it, with an input on which the alternative behavior is visibly wrong.

import { describe, expect, it } from "vitest";
import {
  AUDIT_MODULES,
  buildCoverageMatrix,
  formatSelfMatchingKeys,
  isLiveTier,
  LIVE_TIERS,
  moduleCensus,
  parityExemptionReasons,
  parityVerdict,
  relevantFindings,
  scoreEntry,
  selfMatchingKeys,
  validateParityExemptions,
  type CadenceVenues,
  type CorpusEntry,
  type ParityExemption,
} from "./calibration.js";
import type { Finding, PrecisionTier } from "../findings.js";

const finding = (partial: Partial<Finding> & { location: string; precisionTier?: PrecisionTier }): Finding => ({
  id: "X", title: "", severity: "High", confidence: "Confirmed", category: "", taxonomy: "",
  status: "Open", evidence: "", impact: "", fix: "", value: 3, ease: 3, safety: 3, mechanical: true, ...partial,
});
const entry = (o: Partial<CorpusEntry> & Pick<CorpusEntry, "id" | "kind" | "location" | "cls">): CorpusEntry => ({ note: "", ...o });

describe("relevantFindings — which findings an answer-key row may score (#1237)", () => {
  const e = entry({ id: "P", kind: "positive", cls: "c", location: "targets/app/a.ts", match: ["sqli"], expectedTier: "high" });
  const hit = (location: string) => finding({ location, taxonomy: "SQLI", precisionTier: "high" });
  const originalCwd = process.cwd();

  it("strips the checkout's cwd prefix, so a keyword cannot match the checkout's own directory name", () => {
    // `match: ["tmp"]` would be satisfied by any finding if the absolute prefix stayed in the text.
    const inCheckout = entry({ id: "P2", kind: "positive", cls: "c", location: "a.ts", match: ["originalcwdname"], expectedTier: "high" });
    const dirName = originalCwd.split("/").pop()!.toLowerCase();
    const keyed = entry({ ...inCheckout, match: [dirName] });
    expect(relevantFindings(keyed, [finding({ location: `${originalCwd}/a.ts`, taxonomy: "other", precisionTier: "high" })])).toEqual([]);
    expect(relevantFindings(keyed, [finding({ location: `${originalCwd}-other/a.ts`, id: dirName, precisionTier: "high" })])).toHaveLength(1);
  });

  it("pins a manifest entry to a finding whose `targets/` anchor sits at index 1 (a checkout at the filesystem root)", () => {
    const pinned = entry({ id: "P4", kind: "positive", cls: "c", location: "targets/x", manifest: "targets/x/package.json", expectedTier: "high" });
    expect(relevantFindings(pinned, [finding({ location: "/targets/x/package.json (lodash)", precisionTier: "high" })])).toHaveLength(1);
  });

  it("strips everything before a `targets/` path SEGMENT, but not before a name merely ending in `targets/`", () => {
    const keyedOnPrefix = entry({ id: "P3", kind: "positive", cls: "c", location: "a.ts", match: ["checkoutroot"], expectedTier: "high" });
    // `targets/` at the very start, and after `/`, and after `\`, is a segment start: the prefix goes.
    for (const location of ["targets/x/a.ts", "/work/checkoutroot/targets/x/a.ts", "C:\\work\\checkoutroot\\targets/x/a.ts"]) {
      expect(relevantFindings(keyedOnPrefix, [finding({ location, taxonomy: "t", precisionTier: "high" })]), location).toEqual([]);
    }
    // `mytargets/` is not a segment start: the whole path stays in the haystack.
    expect(relevantFindings(keyedOnPrefix, [finding({ location: "/work/checkoutroot/mytargets/x/a.ts", taxonomy: "t", precisionTier: "high" })])).toHaveLength(1);
    // No `targets/` anchor at all: lastIndexOf is -1, so the location is left whole.
    expect(relevantFindings(keyedOnPrefix, [finding({ location: "/work/checkoutroot/src/x/a.ts", taxonomy: "t", precisionTier: "high" })])).toHaveLength(1);
  });

  it("uses the LAST `targets/` anchor, not the first", () => {
    const keyed = entry({ id: "P4", kind: "positive", cls: "c", location: "a.ts", match: ["outer"], expectedTier: "high" });
    expect(relevantFindings(keyed, [finding({ location: "/x/outer/targets/y/targets/z/a.ts", taxonomy: "t", precisionTier: "high" })])).toEqual([]);
  });

  it("matches a keyword against id, title, taxonomy and evidence, case-insensitively", () => {
    const keyed = entry({ id: "P5", kind: "positive", cls: "c", location: "a.ts", match: ["MARKER"], expectedTier: "high" });
    for (const field of ["id", "title", "taxonomy", "evidence"] as const) {
      expect(relevantFindings(keyed, [finding({ location: "a.ts", [field]: `has a marker here` })]), field).toHaveLength(1);
    }
    expect(relevantFindings(keyed, [finding({ location: "a.ts", category: "marker" })])).toEqual([]);
  });

  it("is satisfied by ANY of the keywords, not all of them", () => {
    const keyed = entry({ id: "P6", kind: "positive", cls: "c", location: "a.ts", match: ["alpha", "beta"], expectedTier: "high" });
    expect(relevantFindings(keyed, [finding({ location: "a.ts", taxonomy: "beta only" })])).toHaveLength(1);
    expect(relevantFindings(keyed, [finding({ location: "a.ts", taxonomy: "gamma" })])).toEqual([]);
  });

  it("pins a manifest entry to the manifest segment EXACTLY, read through the trailing `(pkg)` label", () => {
    const pinned = entry({ id: "D", kind: "positive", cls: "dep", location: "next", manifest: "targets/a/package.json", expectedTier: "review" });
    const at = (location: string) => relevantFindings(pinned, [finding({ location })]);
    expect(at("targets/a/package.json (next)")).toHaveLength(1);
    expect(at("targets/a/package.json  (next)  ")).toHaveLength(1);
    expect(at("targets/b/package.json (next)")).toEqual([]);
    expect(at("targets/a/package.json.bak (next)")).toEqual([]);
    expect(at("prefix targets/a/package.json (next)")).toEqual([]);
    // No `(pkg)` label at all: there is no manifest segment to compare, so the pin refuses it.
    expect(at("targets/a/package.json next")).toEqual([]);
    // Nested parentheses are not a label.
    expect(at("targets/a/package.json (next (x))")).toEqual([]);
    // The manifest compares case-insensitively on both sides.
    expect(relevantFindings({ ...pinned, manifest: "Targets/A/Package.json" }, [finding({ location: "TARGETS/a/package.JSON (next)" })])).toHaveLength(1);
  });

  it("requires the entry's location as a substring, case-insensitively", () => {
    expect(relevantFindings(e, [hit("targets/other/b.ts")])).toEqual([]);
    expect(relevantFindings(e, [hit("TARGETS/APP/A.TS:4")])).toHaveLength(1);
  });
});

describe("scoreEntry — what each verdict says, and when it is a pass (#1237)", () => {
  const pos = (o: Partial<CorpusEntry> = {}) => entry({ id: "P", kind: "positive", cls: "c", location: "a.ts", expectedTier: "high", ...o });
  const neg = (o: Partial<CorpusEntry> = {}) => entry({ id: "N", kind: "negative", cls: "c", location: "a.ts", ...o });
  const f = (tier: PrecisionTier | undefined, over: Partial<Finding> = {}) => finding({ location: "a.ts", taxonomy: "T1", precisionTier: tier, ...over });

  it("a caught positive says where it landed, and only mentions the expectation when the tier differs", () => {
    expect(scoreEntry(pos(), [f("high")]).detail).toBe("caught at high");
    expect(scoreEntry(pos({ expectedTier: "review" }), [f("high")]).detail).toBe("caught at high (expected review)");
    expect(scoreEntry(pos({ expectedTier: undefined }), [f("review")]).detail).toBe("caught at review");
  });

  it("takes the HIGHEST tier among relevant findings, and a review-only match is tier review, not high", () => {
    const both = scoreEntry(pos(), [f("review"), f("high")]);
    expect(both.caughtTier).toBe("high");
    expect(both.highFlagged).toBe(true);
    const reviewOnly = scoreEntry(pos({ expectedTier: "review" }), [f("review")]);
    expect(reviewOnly.caughtTier).toBe("review");
    expect(reviewOnly.highFlagged).toBe(false);
    expect(reviewOnly.reviewFlagged).toBe(true);
    expect(scoreEntry(pos(), [f("high")]).reviewFlagged).toBe(false);
  });

  it("reports a miss in words, and a miss never claims a severity mismatch", () => {
    const row = scoreEntry(pos({ expectedSeverity: "Critical" }), []);
    expect(row.pass).toBe(false);
    expect(row.detail).toBe("NOT caught by any rule");
    expect(row.severityMismatch).toBe(false);
    expect(row.deliveredSeverities).toEqual([]);
  });

  it("states the severity verdict: confirmed when delivered, misrated naming both sides when not", () => {
    expect(scoreEntry(pos({ expectedSeverity: "High" }), [f("high", { severity: "High" })]).detail).toBe("caught at high [severity High ✓]");
    const wrong = scoreEntry(pos({ expectedSeverity: "Critical" }), [f("high", { severity: "Low" }), f("high", { severity: "Medium" })]);
    expect(wrong.severityMismatch).toBe(true);
    expect(wrong.detail).toBe("caught at high — SEVERITY MISRATED: expected Critical, delivered Low/Medium");
    // `some`, not `every`: a sibling of another severity does not hide that the expected one was delivered.
    const sibling = scoreEntry(pos({ expectedSeverity: "High" }), [f("high", { severity: "High" }), f("high", { severity: "Low" })]);
    expect(sibling.severityMismatch).toBe(false);
    expect(sibling.deliveredSeverities).toEqual(["High", "Low"]);
  });

  it("an entry with no answer-keyed severity prints no severity text and never mismatches", () => {
    const row = scoreEntry(pos(), [f("high", { severity: "Low" })]);
    expect(row.severityMismatch).toBe(false);
    expect(row.detail).toBe("caught at high");
    expect(row.expectedSeverity).toBeUndefined();
  });

  it("refuses an untiered relevant finding with a message naming the entry, the count, each finding and the remedy", () => {
    expect(() => scoreEntry(pos({ id: "P-UNTIERED" }), [f(undefined, { id: "A" }), f(undefined, { id: "B", location: "a.ts:9" })])).toThrow(
      "Corpus entry P-UNTIERED matched 2 finding(s) with no precisionTier (A @ a.ts, B @ a.ts:9). A mechanical finding reaching the calibration scorer must set precisionTier — an untiered finding silently mis-scores. Set it on the detector that produced it.",
    );
    // A tiered finding and an irrelevant untiered one are not the scorer's concern.
    expect(() => scoreEntry(pos(), [f("high"), finding({ location: "elsewhere.ts" })])).not.toThrow();
  });

  it("a live-tier row without its venue is NOT SCORED for each tier, naming what the run lacks", () => {
    const need = {
      local: "a Postgres connection to a `supabase start` stack",
      connected: "the project's own REST/GraphQL surface",
      hosted: "a hosted project and a Management API token",
    } as const;
    for (const tier of LIVE_TIERS) {
      const row = scoreEntry(pos({ expectedTier: tier }), []);
      expect(row.notScored, tier).toBe(true);
      expect(row.pass, tier).toBe(true);
      expect(row.detail, tier).toBe(`NOT SCORED — needs the "${tier}" live venue (${need[tier]}), which this run does not have. Scored by \`pnpm validate:connected\`, never by a static run.`);
      // With the venue, the same row is scored for real: a silent detector now fails it.
      const scored = scoreEntry(pos({ expectedTier: tier }), [], new Set([tier]));
      expect(scored.notScored, tier).toBe(false);
      expect(scored.pass, tier).toBe(false);
    }
  });

  it("recognises exactly the three live tiers, and nothing else, as live", () => {
    expect([...LIVE_TIERS]).toEqual(["local", "connected", "hosted"]);
    for (const t of ["local", "connected", "hosted"] as const) expect(isLiveTier(t)).toBe(true);
    for (const t of ["high", "review", "none", undefined] as const) expect(isLiveTier(t)).toBe(false);
  });

  it("a `none` row holds only while nothing fires, and the wording separates a boundary from outstanding work", () => {
    const held = scoreEntry(pos({ expectedTier: "none" }), []);
    expect(held.pass).toBe(true);
    expect(held.detail).toBe("intended gap — no mechanical rule by design (measured LLM-tier); nothing fired");
    const heldMeasured = scoreEntry(pos({ expectedTier: "none", gapKind: "measured-gap" }), []);
    expect(heldMeasured.detail).toBe("MEASURED GAP — planted, scanned, nothing fired; outstanding work, not a boundary (see entry note for the tracking issue)");
    const byDesign = scoreEntry(pos({ expectedTier: "none" }), [f("review", { taxonomy: "T-A" }), f("high", { taxonomy: "T-B" })]);
    expect(byDesign.pass).toBe(false);
    expect(byDesign.detail).toBe("REGRESSION: a mechanical rule now reaches this by-design gap — re-tier this entry. Fired: T-A, T-B");
    const measured = scoreEntry(pos({ expectedTier: "none", gapKind: "measured-gap" }), [f("high", { taxonomy: "T-A" })]);
    expect(measured.detail).toBe("REGRESSION: a mechanical rule now reaches this recorded gap — close the entry out and re-tier it. Fired: T-A");
  });

  it("a negative: a high-tier hit is a false positive, a recorded review hit is cleared, an unrecorded one regresses", () => {
    expect(scoreEntry(neg(), []).detail).toBe("cleared — not flagged");
    expect(scoreEntry(neg(), [f("high")])).toMatchObject({ pass: false, detail: "FALSE POSITIVE in the free count", highFlagged: true });
    const recorded = scoreEntry(neg({ reviewTierHits: ["T1"] }), [f("review"), f("review")]);
    expect(recorded.pass).toBe(true);
    expect(recorded.detail).toBe("cleared from the count (recorded review-tier hit only, triaged out: T1)");
    const unrecorded = scoreEntry(neg({ reviewTierHits: ["T1"] }), [f("review", { taxonomy: "T2" }), f("review", { taxonomy: "T2" }), f("review", { taxonomy: "T3" })]);
    expect(unrecorded.pass).toBe(false);
    expect(unrecorded.detail).toBe(
      "REVIEW-TIER REGRESSION: a rule newly fires on this benign fixture — T2, T3. Narrow the rule, or record the taxonomy in this entry's reviewTierHits with the reason it is acceptable noise.",
    );
    // A high-tier taxonomy equal to a recorded review taxonomy is still a false positive.
    expect(scoreEntry(neg({ reviewTierHits: ["T1"] }), [f("high")]).pass).toBe(false);
    // A review hit with no `reviewTierHits` at all is unrecorded.
    expect(scoreEntry(neg(), [f("review")]).pass).toBe(false);
  });

  it("only review-tier findings count toward a regression: an untriaged HIGH taxonomy is reported as the false positive instead", () => {
    const row = scoreEntry(neg({ reviewTierHits: [] }), [f("high", { taxonomy: "T9" })]);
    expect(row.detail).toBe("FALSE POSITIVE in the free count");
  });
});

describe("buildCoverageMatrix — the counts every recall figure is read from (#1237)", () => {
  const rowsFor = (...e: CorpusEntry[]) => e;
  const P = (id: string, o: Partial<CorpusEntry> = {}) => entry({ id, kind: "positive", cls: "c", location: `${id}.ts`, expectedTier: "high", ...o });
  const N = (id: string, o: Partial<CorpusEntry> = {}) => entry({ id, kind: "negative", cls: "c", location: `${id}.ts`, ...o });
  const f = (location: string, tier: PrecisionTier = "high") => finding({ location, taxonomy: "T", precisionTier: tier });

  it("counts caught and missed positives, cleared and flagged negatives, and derives the metrics from exactly those", () => {
    const corpus = rowsFor(P("p1"), P("p2"), P("p3", { expectedTier: "review" }), N("n1"), N("n2"));
    const m = buildCoverageMatrix([f("p1.ts"), f("p3.ts", "review"), f("n2.ts")], corpus);
    expect(m).toMatchObject({ positivesTotal: 3, positivesCaught: 2, positivesCaughtHigh: 1, negativesTotal: 2, negativesCleared: 1, ok: false });
    expect(m.metrics).toMatchObject({ tp: 2, fn: 1, fp: 1, tn: 1 });
    expect(m.rows.map((r) => [r.id, r.pass])).toEqual([["p1", true], ["p2", false], ["p3", true], ["n1", true], ["n2", false]]);
  });

  it("is ok only when every positive is caught, every negative cleared and every gap held, and each condition alone breaks it", () => {
    const base = rowsFor(P("p1"), N("n1"), P("g1", { expectedTier: "none" }));
    expect(buildCoverageMatrix([f("p1.ts")], base).ok).toBe(true);
    expect(buildCoverageMatrix([], base).ok).toBe(false);
    expect(buildCoverageMatrix([f("p1.ts"), f("n1.ts")], base).ok).toBe(false);
    expect(buildCoverageMatrix([f("p1.ts"), f("g1.ts")], base).ok).toBe(false);
  });

  it("keeps `none` rows out of the recall denominator and counts held and measured gaps separately", () => {
    const corpus = rowsFor(P("p1"), P("g1", { expectedTier: "none" }), P("g2", { expectedTier: "none", gapKind: "measured-gap" }), N("n1", { expectedTier: "none" }));
    const m = buildCoverageMatrix([f("g2.ts")], corpus);
    expect(m).toMatchObject({ positivesTotal: 1, noRuleTotal: 2, noRuleHeld: 1, noRuleMeasuredGap: 1, negativesTotal: 1 });
    // A negative carrying expectedTier "none" is still a negative, never a gap.
    expect(m.noRuleTotal).toBe(2);
  });

  it("excludes live rows this run could not score from every denominator, and reports how many", () => {
    const corpus = rowsFor(P("p1"), P("live1", { expectedTier: "local" }), N("n1"), N("live2", { expectedTier: "connected" }));
    const off = buildCoverageMatrix([f("p1.ts")], corpus);
    expect(off).toMatchObject({ positivesTotal: 1, positivesCaught: 1, negativesTotal: 1, negativesCleared: 1, liveNotScored: 2, ok: true });
    const on = buildCoverageMatrix([f("p1.ts")], corpus, new Set(["local"] as const));
    expect(on).toMatchObject({ positivesTotal: 2, positivesCaught: 1, negativesTotal: 1, liveNotScored: 1, ok: false });
  });

  it("scores the real corpus the way it scores a synthetic one: an empty scan catches nothing and clears every negative but a known false alarm's", () => {
    const m = buildCoverageMatrix([]);
    expect(m.positivesCaught).toBe(0);
    // GitLab #2002: a known-false-alarm record with nothing firing is stale, never a clear.
    expect(m.negativesCleared).toBe(m.negativesTotal - m.rows.filter((r) => r.knownFalseAlarm === "stale").length);
    expect(m.rows.filter((r) => r.knownFalseAlarm === "stale").map((r) => r.id)).toEqual(["N-OWASP-MT-SESSION-TENANT"]);
    expect(m.positivesTotal).toBeGreaterThan(0);
  });
});

describe("moduleCensus and parityVerdict — the per-module floor (#1237)", () => {
  const E = (module: string | undefined, kind: "positive" | "negative", id: string, o: Partial<CorpusEntry> = {}) =>
    entry({ id, kind, cls: "c", location: "x", module, expectedTier: kind === "positive" ? "high" : undefined, ...o });

  it("seeds a row for every audited module, in numeric order (M10 and M11 after M9), even with an empty corpus", () => {
    expect(moduleCensus([]).map((r) => r.module)).toEqual([...AUDIT_MODULES]);
    expect(moduleCensus([]).map((r) => r.module).slice(-3)).toEqual(["M9", "M10", "M11"]);
    expect(moduleCensus([]).every((r) => r.positivesStatic === 0 && r.positivesConnected === 0 && r.negatives === 0)).toBe(true);
  });

  it("counts a module-less entry as M1 and separates static positives, live positives and negatives", () => {
    const rows = moduleCensus([E(undefined, "positive", "a"), E("M1", "positive", "b", { expectedTier: "local" }), E("M1", "negative", "c"), E("M10", "positive", "d")]);
    expect(rows.find((r) => r.module === "M1")).toEqual({ module: "M1", positivesStatic: 1, positivesConnected: 1, negatives: 1 });
    expect(rows.find((r) => r.module === "M10")).toMatchObject({ positivesStatic: 1 });
    expect(rows.find((r) => r.module === "M2")).toMatchObject({ positivesStatic: 0 });
  });

  it("keeps a module the corpus names outside the audited ten, sorting an unnumbered one first", () => {
    const rows = moduleCensus([E("ZZ", "positive", "a"), E("M3", "positive", "b")]);
    expect(rows[0]!.module).toBe("ZZ");
    expect(rows.filter((r) => r.module === "ZZ")).toHaveLength(1);
  });

  it("names exactly what a thin module is missing, and an exemption holds only while the module stays thin", () => {
    const corpus = [E("M1", "positive", "a"), E("M1", "positive", "b"), E("M1", "negative", "c")];
    const thin = parityVerdict(corpus, []);
    expect(thin.thin.find((t) => t.module === "M2")).toMatchObject({ positives: 0, negatives: 0, missing: "0/2 positives and 0/1 negatives" });
    expect(thin.thin.some((t) => t.module === "M1")).toBe(false);
    const oneShort = parityVerdict([E("M1", "positive", "a"), E("M1", "negative", "c")], []);
    expect(oneShort.thin.find((t) => t.module === "M1")?.missing).toBe("1/2 positives");
    expect(parityVerdict([E("M1", "positive", "a"), E("M1", "positive", "b")], []).thin.find((t) => t.module === "M1")?.missing).toBe("0/1 negatives");
    const exemption = { module: "M1", substituteGates: [], reason: { claim: "c", kind: "empirical", provenance: "p" } } as ParityExemption;
    const exempt = parityVerdict([E("M1", "positive", "a")], [exemption]);
    expect(exempt.exempt.map((x) => x.module)).toEqual(["M1"]);
    expect(exempt.thin.some((t) => t.module === "M1")).toBe(false);
    expect(parityVerdict(corpus, [exemption]).stale).toEqual(["M1"]);
    expect(parityVerdict(corpus, [exemption]).exempt).toEqual([]);
  });
});

describe("validateParityExemptions — an exemption is a recorded reason plus a gate that actually stands in (#1237)", () => {
  const venues = (over: Partial<CadenceVenues> = {}): CadenceVenues => ({ scripts: {}, workflows: {}, ...over });
  const exemption = (gates: ParityExemption["substituteGates"], module = "M2"): ParityExemption => ({
    module,
    substituteGates: gates,
    reason: { claim: "No fixture can plant this.", kind: "empirical", provenance: "MEASURED 2026-07-28 — a probe", falsifier: "test -f x || exit 127; grep -q y x" },
  });
  const gate = (over: Partial<ParityExemption["substituteGates"][number]> = {}): ParityExemption["substituteGates"][number] => ({
    what: "`src/cli/pentest.ts --mode=coverage` fails on an untested target",
    invokes: "src/cli/pentest.ts",
    cadence: { kind: "none", issue: 1483 },
    ...over,
  });
  const gateErrors = (e: ParityExemption, exists: (p: string) => boolean = () => true, v?: CadenceVenues) =>
    (validateParityExemptions([e], exists, v)[0]?.errors ?? []).filter((x) => x.startsWith("substituteGates:") || x.startsWith("module:"));

  it("an exemption with no substitute gate is refused, naming what its whole content is", () => {
    expect(gateErrors(exemption([]))).toEqual(["substituteGates: empty — an exemption's whole content is the gate standing in for the missing fixtures"]);
  });

  it("a module outside the audited list is refused, because the census never renders it", () => {
    expect(gateErrors(exemption([gate()], "M12"))).toEqual([expect.stringContaining('module: "M12" is not one of the audited modules (M1, M2, M3, M4, M5, M6, M7, M8, M9, M10, M11)')]);
    expect(gateErrors(exemption([gate()], "M10"))).toEqual([]);
    expect(gateErrors(exemption([gate()], "M11"))).toEqual([]);
  });

  it("a gate that names no path, or a path missing from the checkout, is refused with each missing path named once", () => {
    expect(gateErrors(exemption([gate({ what: "a sentence with no path at all", invokes: "tool" })]))).toEqual([expect.stringContaining("names no path in this checkout")]);
    const missing = gateErrors(exemption([gate({ what: "covers src/a/b.ts and src/a/b.ts again", invokes: "src/cli/c.ts" })]), () => false);
    expect(missing).toEqual([expect.stringContaining("names path(s) that do not exist here — src/a/b.ts, src/cli/c.ts. A renamed")]);
    // `exists` accepting every path leaves a path-bearing gate valid.
    expect(gateErrors(exemption([gate({ what: "covers src/a/b.ts", invokes: "src/cli/c.ts" })]), () => true)).toEqual([]);
    // An `invokes` with no `/` is a bare tool name, not a path claim.
    expect(gateErrors(exemption([gate({ what: "covers src/a/b.ts", invokes: "pnpm" })]), (p) => p === "src/a/b.ts")).toEqual([]);
    // A trailing sentence period is punctuation, not part of the path.
    expect(gateErrors(exemption([gate({ what: "covers src/a/b.test.ts.", invokes: "pnpm" })]), (p) => p === "src/a/b.test.ts")).toEqual([]);
  });

  it("the `verify` cadence is satisfied by the verify chain, the test script, or a chain segment ending in the CLI", () => {
    const g = gate({ cadence: { kind: "verify" }, invokes: "src/cli/x.ts" });
    const check = (scripts: Record<string, string>) => gateErrors(exemption([g]), () => true, venues({ scripts }));
    expect(check({ verify: "pnpm a && tsx src/cli/x.ts" })).toEqual([]);
    expect(check({ verify: "pnpm a", test: "vitest src/cli/x.ts" })).toEqual([]);
    expect(check({ verify: "pnpm a && tsx src/cli/x.ts --flag" })).toEqual([]);
    const refused = check({ verify: "pnpm a && pnpm b", test: "vitest" });
    expect(refused).toEqual([expect.stringContaining("declares the `verify` cadence, but the verify chain (`pnpm a && pnpm b`) never reaches `src/cli/x.ts`")]);
    expect(check({})).toEqual([expect.stringContaining("the verify chain (``) never reaches")]);
  });

  it("the `workflow` cadence reads executable positions, a missing venue, a missing job and an unparsable venue as four distinct failures", () => {
    const g = gate({ cadence: { kind: "workflow", file: ".gitlab-ci.yml", job: "heavy", when: "every pipeline" }, invokes: "src/cli/x.ts" });
    const check = (workflows: Record<string, string>) => gateErrors(exemption([g]), () => true, venues({ workflows }));
    expect(check({ ".gitlab-ci.yml": "heavy:\n  script:\n    - pnpm exec tsx src/cli/x.ts\n" })).toEqual([]);
    expect(check({})).toEqual([expect.stringContaining("declares a cadence in .gitlab-ci.yml, which does not exist")]);
    expect(check({ ".gitlab-ci.yml": "other:\n  script: [echo hi]\n" })).toEqual([expect.stringContaining("declares a cadence in .gitlab-ci.yml job heavy, which that file does not define")]);
    expect(check({ ".gitlab-ci.yml": "heavy: [unclosed" })).toEqual([expect.stringContaining("does not parse as YAML, so whether it invokes `src/cli/x.ts` cannot be read")]);
    // A comment naming the CLI is not an invocation.
    expect(check({ ".gitlab-ci.yml": "# src/cli/x.ts\nheavy:\n  script:\n    - echo hi\n" })).toEqual([
      expect.stringContaining("declares a cadence in .gitlab-ci.yml (heavy) but no top-level command that job executes runs `src/cli/x.ts`"),
    ]);
  });

  it("the `workflow` cadence is also held to how the job starts, not only that it names the CLI", () => {
    const g = gate({ cadence: { kind: "workflow", file: ".gitlab-ci.yml", job: "heavy", when: "every pipeline" }, invokes: "src/cli/x.ts" });
    const manual = "heavy:\n  rules:\n    - if: '$CI_PIPELINE_SOURCE == \"web\"'\n      when: manual\n  script:\n    - pnpm exec tsx src/cli/x.ts\n";
    expect(gateErrors(exemption([g]), () => true, venues({ workflows: { ".gitlab-ci.yml": manual } }))).toEqual([
      expect.stringMatching(/^substituteGates: ".*…" — \.gitlab-ci\.yml job heavy runs only on demand/),
    ]);
  });

  it("the `none` cadence is legitimate only with a tracking issue", () => {
    const check = (issue: number) => gateErrors(exemption([gate({ cadence: { kind: "none", issue } })]), () => true, venues());
    expect(check(1483)).toEqual([]);
    expect(check(0)).toEqual([expect.stringContaining("has no cadence and names no tracking issue")]);
  });

  it("cadence is not scored at all when the caller supplies no venues", () => {
    expect(gateErrors(exemption([gate({ cadence: { kind: "none", issue: 0 } })]))).toEqual([]);
  });

  it("renders an exemption as the registry's own block, under the registry's uppercase keys, dropping unset fields", () => {
    const [reason] = parityExemptionReasons([exemption([gate()], "M2")]);
    expect(reason).toEqual({
      file: "src/scan/calibration/parity.ts (PARITY_EXEMPTIONS M2)",
      line: 0,
      endLine: 0,
      fields: { REASON: "No fixture can plant this.", KIND: "empirical", PROVENANCE: "MEASURED 2026-07-28 — a probe", FALSIFIER: "test -f x || exit 127; grep -q y x" },
      parseErrors: [],
    });
    const [bare] = parityExemptionReasons([{ module: "M2", substituteGates: [], reason: { claim: "c", kind: "decisional", provenance: "p", owner: "operator", decision: "#1" } }]);
    expect(Object.keys(bare!.fields).sort()).toEqual(["DECISION", "KIND", "OWNER", "PROVENANCE", "REASON"]);
  });
});

describe("self-matching keys — a keyword that is a substring of its own location is vacuous (#1237)", () => {
  const row = (o: Partial<Parameters<typeof selfMatchingKeys>[0][number]> = {}) => ({ id: "R", kind: "positive" as const, locations: ["src/client-tenant.ts"], ...o });

  it("catches a key in the raw location, in the hyphenated location, and in an all-of group, case-insensitively", () => {
    expect(selfMatchingKeys([row({ match: ["TENANT"] })])).toEqual([{ id: "R", kind: "positive", location: "src/client-tenant.ts", keys: ["TENANT"] }]);
    // Only the hyphenated form ("src-client-tenant-ts") contains this key.
    expect(selfMatchingKeys([row({ match: ["ts"] })])[0]?.keys).toEqual(["ts"]);
    expect(selfMatchingKeys([row({ match: ["client-tenant-ts"] })])[0]?.keys).toEqual(["client-tenant-ts"]);
    expect(selfMatchingKeys([row({ matchAll: [["client", "tenant"]] })])[0]?.keys).toEqual(["client", "tenant"]);
  });

  it("does not report a clean key, an incomplete all-of group, an empty group, or a row with no keys", () => {
    expect(selfMatchingKeys([row({ match: ["sqli"] })])).toEqual([]);
    expect(selfMatchingKeys([row({ matchAll: [["client", "sqli"]] })])).toEqual([]);
    expect(selfMatchingKeys([row({ matchAll: [[]] })])).toEqual([]);
    expect(selfMatchingKeys([row()])).toEqual([]);
    expect(selfMatchingKeys([row({ match: [], matchAll: [] })])).toEqual([]);
  });

  it("joins every offending location with a comma and a space, and de-duplicates the keys across them", () => {
    const out = selfMatchingKeys([row({ locations: ["a/tenant.ts", "b/tenant.ts", "c/clean.ts"], match: ["tenant"] })]);
    expect(out).toEqual([{ id: "R", kind: "positive", location: "a/tenant.ts, b/tenant.ts", keys: ["tenant"] }]);
  });

  it("renders the remediation for each kind, because the right advice for a negative is wrong for a positive", () => {
    const positive = formatSelfMatchingKeys([{ id: "P1", kind: "positive", location: "src/a-tenant.ts", keys: ["tenant", "a"] }]);
    expect(positive).toContain('P1 (positive) — key(s) "tenant", "a" are a substring of its own location "src/a-tenant.ts", so every finding on that fixture satisfies the entry. Re-scope the key');
    expect(positive).toContain("Do NOT delete the `match` list");
    const negative = formatSelfMatchingKeys([{ id: "N1", kind: "negative", location: "src/b.ts", keys: ["b"] }]);
    expect(negative).toContain("Delete the `match` list — for a negative the entry already means 'any finding here is a false positive'.");
    expect(negative).not.toContain("Do NOT delete");
    const both = formatSelfMatchingKeys([{ id: "P1", kind: "positive", location: "l", keys: ["k"] }, { id: "N1", kind: "negative", location: "l", keys: ["k"] }]);
    expect(both.split("\n")).toHaveLength(2);
    expect(both.split("\n")[1]).toMatch(/^N1 \(negative\)/);
  });
});

describe("the matching edges a loosened expression would take (#1237)", () => {
  const keysOf = (rows: Parameters<typeof selfMatchingKeys>[0]) => selfMatchingKeys(rows).flatMap((r) => r.keys);
  const row = (o: Partial<Parameters<typeof selfMatchingKeys>[0][number]>) => ({ id: "R", kind: "positive" as const, locations: ["src/client-tenant.ts"], ...o });

  it("matches a key found only in the raw location, and one found only in the hyphenated one, case-insensitively, for plain and grouped keys alike", () => {
    // `src/client` appears in the raw path only; `src-client` only in the hyphenated form.
    expect(keysOf([row({ match: ["SRC/Client"] })])).toEqual(["SRC/Client"]);
    expect(keysOf([row({ match: ["SRC-Client"] })])).toEqual(["SRC-Client"]);
    expect(keysOf([row({ matchAll: [["SRC/Client", "TENANT"]] })])).toEqual(["SRC/Client", "TENANT"]);
    expect(keysOf([row({ matchAll: [["SRC-Client", "SRC/Client"]] })])).toEqual(["SRC-Client", "SRC/Client"]);
    expect(keysOf([row({ matchAll: [["src/client", "absent"]] })])).toEqual([]);
  });

  it("collapses a whole run of separators into one hyphen when it builds the hyphenated form", () => {
    expect(keysOf([row({ locations: ["src/__x.ts"], match: ["src-x"] })])).toEqual(["src-x"]);
    expect(keysOf([row({ locations: ["src/__x.ts"], match: ["src--x"] })])).toEqual([]);
  });

  it("pins a manifest only when the `(pkg)` label ends the location", () => {
    const pinned = entry({ id: "D", kind: "positive", cls: "dep", location: "next", manifest: "targets/a/package.json", expectedTier: "review" });
    expect(relevantFindings(pinned, [finding({ location: "targets/a/package.json (next) extra" })])).toEqual([]);
    expect(relevantFindings(pinned, [finding({ location: "targets/a/package.json (next)" })])).toHaveLength(1);
  });

  it("counts a measured gap only on a positive `none` row, whatever other rows carry the flag", () => {
    const corpus = [
      entry({ id: "g1", kind: "positive", cls: "c", location: "g1.ts", expectedTier: "none", gapKind: "measured-gap" }),
      entry({ id: "p1", kind: "positive", cls: "c", location: "p1.ts", expectedTier: "high", gapKind: "measured-gap" }),
      entry({ id: "n1", kind: "negative", cls: "c", location: "n1.ts", expectedTier: "none", gapKind: "measured-gap" }),
      entry({ id: "g2", kind: "positive", cls: "c", location: "g2.ts", expectedTier: "none" }),
    ];
    expect(buildCoverageMatrix([], corpus).noRuleMeasuredGap).toBe(1);
  });

  it("keeps the committed M2 exemption's substitute gates, their venues and their cadence wording", () => {
    const m2 = parityVerdict().exempt.find((x) => x.module === "M2")!.exemption;
    expect(m2.substituteGates.map((g) => g.invokes)).toEqual(["src/cli/pentest.ts", "src/cli/validate-conservation.ts"]);
    expect(m2.substituteGates[1]!.cadence).toEqual({
      kind: "workflow",
      file: ".gitlab-ci.yml",
      job: "heavy:conservation",
      when: "on demand only — a Maintainer starts a web or API pipeline with HARVEY_RUN_JOB=conservation; no automatic pipeline runs it",
      plainWhen: "It runs only when a Harvey maintainer starts it by hand; no automatic schedule runs it.",
    });
  });

  it("drops a reason field that is present but undefined, and keeps the ones that are set", () => {
    const [reason] = parityExemptionReasons([{ module: "M2", substituteGates: [], reason: { claim: "c", kind: "empirical", provenance: "p", falsifier: undefined, owner: undefined } }]);
    expect(Object.keys(reason!.fields).sort()).toEqual(["KIND", "PROVENANCE", "REASON"]);
  });

  it("truncates a long gate description to sixty characters in both diagnostics that quote it, and checks paths when no checker is given", () => {
    const what = `${"w".repeat(59)}XY and then the rest of a long description of the gate`;
    const base = { module: "M2", reason: { claim: "c", kind: "empirical" as const, provenance: "p" } };
    const noPath = validateParityExemptions([{ ...base, substituteGates: [{ what, invokes: "tool", cadence: { kind: "none", issue: 1 } }] }]);
    const line = noPath[0]!.errors.find((e) => e.startsWith("substituteGates:"))!;
    expect(line).toContain(`"${"w".repeat(59)}X…" names no path`);
    expect(line).not.toContain("XY");
    const cadence = validateParityExemptions(
      [{ ...base, substituteGates: [{ what: `${what} src/a.ts`, invokes: "src/x.ts", cadence: { kind: "verify" } }] }],
      () => true,
      { scripts: { verify: "pnpm a" }, workflows: {} },
    );
    expect(cadence[0]!.errors.find((e) => e.includes("declares the `verify` cadence"))).toContain(`"${"w".repeat(59)}X…" declares`);
    // With no checker supplied, every path is accepted and nothing is reported missing.
    const defaulted = validateParityExemptions([{ ...base, substituteGates: [{ what: "covers src/a/b.ts", invokes: "src/c.ts", cadence: { kind: "none", issue: 1 } }] }]);
    expect(defaulted.flatMap((d) => d.errors).filter((e) => e.includes("do not exist here"))).toEqual([]);
  });
});
