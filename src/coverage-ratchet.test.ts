import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Census } from "./coverage-census.js";
import {
  assembleUnion, baselineJson, baselineProblems, buildReceipt, compareToBaseline, fileCounts, parseBaseline, parseReceipt, planUpdate, seedReceipt,
  type CoverageBaseline, type CoverageReceiptV1, type IstanbulFile, type IstanbulMap, type ReceiptInput,
} from "./coverage-ratchet.js";

// GitLab #1121. Every control here drives the production comparison with the smallest mutation it
// must notice, and the paired "passes" case proves the same fixture is green when nothing moved, so
// no control passes merely because its fixture was red all along.

const ROOT = "/repo";
const at = (line: number) => ({ start: { line, column: 0 }, end: { line, column: 9 } });

/** Two statements on line 1 and one on line 2, one function, one two-way branch. */
function istanbul(path: string, hits: { s: number[]; f: number; b: [number, number] }): IstanbulFile {
  return {
    path,
    statementMap: { 0: at(1), 1: at(1), 2: at(2) },
    s: { 0: hits.s[0]!, 1: hits.s[1]!, 2: hits.s[2]! },
    fnMap: { 0: { name: "f" } },
    f: { 0: hits.f },
    branchMap: { 0: { type: "if" } },
    b: { 0: [...hits.b] },
  };
}

const census: Census = {
  rows: ["src/a.ts", "src/b.ts"].map((path) => ({ path, blob: `blob-${path}`, rule: "src/", disposition: { kind: "measured", consumers: ["light", "heavy"] } })),
  unclassified: [],
  staleRules: [],
  duplicateRules: [],
};

function summaryOf(map: IstanbulMap) {
  const total = { statements: { covered: 0, total: 0 }, branches: { covered: 0, total: 0 }, functions: { covered: 0, total: 0 }, lines: { covered: 0, total: 0 } };
  for (const file of Object.values(map)) {
    const c = fileCounts(file);
    for (const m of ["statements", "branches", "functions", "lines"] as const) {
      total[m].covered += c[m].covered;
      total[m].total += c[m].total;
    }
  }
  return { total };
}

function input(map: IstanbulMap, overrides: Partial<ReceiptInput> = {}): ReceiptInput {
  return {
    consumer: "light",
    root: ROOT,
    map,
    summary: summaryOf(map),
    report: { numTotalTests: 3, numPassedTests: 3, numFailedTests: 0, success: true, testResults: [{ name: `${ROOT}/src/a.test.ts`, status: "passed" }] },
    census,
    measured: ["src/a.ts", "src/b.ts"],
    head: "h1",
    platform: "linux-x64",
    tools: { node: "v24", vitest: "3.2.7", provider: "3.2.7" },
    configDigest: "sha256:cfg",
    rawInputs: [{ name: "final", sha256: "sha256:x" }],
    ...overrides,
  };
}

const goodMap = (): IstanbulMap => ({
  [`${ROOT}/src/a.ts`]: istanbul(`${ROOT}/src/a.ts`, { s: [1, 1, 0], f: 1, b: [1, 0] }),
  [`${ROOT}/src/b.ts`]: istanbul(`${ROOT}/src/b.ts`, { s: [0, 0, 0], f: 0, b: [0, 0] }),
});

function receiptOf(map: IstanbulMap, overrides: Partial<ReceiptInput> = {}): CoverageReceiptV1 {
  const built = buildReceipt(input(map, overrides));
  if (!("receipt" in built)) throw new Error(built.problems.join("\n"));
  return built.receipt;
}

/** A baseline holding `receipt` as its consumer's first measurement, written by the production update path. */
function baselineFrom(receipt: CoverageReceiptV1, controlPlane: Record<string, string> = {}): CoverageBaseline {
  const plan = planUpdate(receipt, { version: 1, generator: "test", controlPlane, consumers: {} }, () => true, undefined, "test");
  if (!("baseline" in plan)) throw new Error(plan.refused.join("\n"));
  delete plan.baseline.lastUpdate;
  return plan.baseline;
}

const failing = (findings: ReturnType<typeof compareToBaseline>) => findings.filter((f) => f.failing).map((f) => `${f.kind}: ${f.message}`);
const tracked = () => true;

describe("fileCounts", () => {
  it("counts the way Istanbul's summary does: lines by statement start line, branches per arm", () => {
    expect(fileCounts(istanbul("x", { s: [1, 0, 0], f: 0, b: [3, 0] }))).toEqual({
      statements: { covered: 1, total: 3 },
      branches: { covered: 1, total: 2 },
      functions: { covered: 0, total: 1 },
      lines: { covered: 1, total: 2 },
    });
  });
});

describe("buildReceipt", () => {
  it("passes on a map that matches the census and the provider's own summary", () => {
    const receipt = receiptOf(goodMap());
    expect(receipt.totals.statements).toEqual({ covered: 2, total: 6 });
    expect(receipt.files["src/a.ts"]?.blob).toBe("blob-src/a.ts");
    expect(parseReceipt(JSON.stringify(receipt))).toEqual(receipt);
  });

  it("fails a census-measured file with no coverage row (denominator deletion)", () => {
    const map = goodMap();
    delete map[`${ROOT}/src/b.ts`];
    expect(buildReceipt(input(map))).toEqual({ problems: ["denominator deletion: src/b.ts is census-measured for light but has no coverage row"] });
  });

  it("fails a coverage row the census does not measure (scope leak)", () => {
    const map = { ...goodMap(), [`${ROOT}/src/c.ts`]: istanbul(`${ROOT}/src/c.ts`, { s: [1, 1, 1], f: 1, b: [1, 1] }) };
    expect(buildReceipt(input(map, { summary: summaryOf(goodMap()) }))).toEqual({ problems: ["scope leak: coverage row src/c.ts is not a census-measured file for light"] });
  });

  it("ignores an unmeasured row with no executable location, which adds nothing to either side", () => {
    const empty: IstanbulFile = { path: `${ROOT}/src/types.ts`, statementMap: {}, s: {}, fnMap: {}, f: {}, branchMap: {}, b: {} };
    const built = buildReceipt(input({ ...goodMap(), [`${ROOT}/src/types.ts`]: empty }));
    expect("receipt" in built && Object.keys(built.receipt.files)).toEqual(["src/a.ts", "src/b.ts"]);
  });

  it("fails when the provider's summary disagrees with the recomputed counts", () => {
    const summary = summaryOf(goodMap());
    summary.total.branches.covered++;
    expect(buildReceipt(input(goodMap(), { summary }))).toEqual({ problems: ["raw input disagreement: recomputed branches 1/4 but coverage-summary.json says 2/4"] });
  });

  it("refuses a run with a failing test or no tests", () => {
    const failed = input(goodMap(), { report: { numTotalTests: 3, numPassedTests: 2, numFailedTests: 1, success: false, testResults: [{ name: `${ROOT}/src/a.test.ts`, status: "failed" }] } });
    expect(buildReceipt(failed)).toEqual({ problems: ["liveness: 1 test(s) failed in the light run, so its coverage map is partial"] });
    const empty = input(goodMap(), { report: { numTotalTests: 0, numPassedTests: 0, numFailedTests: 0, success: true, testResults: [] } });
    expect(buildReceipt(empty)).toEqual({ problems: ["liveness: the light run reported no executed tests"] });
    // The shape of a worker RPC timeout: every test passed, and the run still did not succeed.
    const unhandled = input(goodMap(), { report: { numTotalTests: 3, numPassedTests: 3, numFailedTests: 0, success: false, testResults: [{ name: `${ROOT}/src/a.test.ts`, status: "passed" }] } });
    expect(buildReceipt(unhandled)).toEqual({ problems: ["liveness: the light run did not succeed (a failed suite or an unhandled error with no failed test), so its coverage map may be partial"] });
  });

  it("refuses an unknown receipt version", () => {
    expect(() => parseReceipt(JSON.stringify({ ...receiptOf(goodMap()), version: 2 }))).toThrow(/not a CoverageReceiptV1/);
  });
});

describe("compareToBaseline: the measured ratchet", () => {
  const base = baselineFrom(receiptOf(goodMap()));

  it("passes an identical measurement", () => {
    expect(failing(compareToBaseline(receiptOf(goodMap()), base, tracked))).toEqual([]);
  });

  it("threshold regression: one covered statement lost on an unchanged source names consumer, file, metric and counts", () => {
    const map = goodMap();
    map[`${ROOT}/src/a.ts`]!.s[1] = 0;
    const findings = failing(compareToBaseline(receiptOf(map), base, tracked));
    expect(findings).toContain("regression: threshold regression light src/a.ts statements: covered 2 -> 1 of 3");
    expect(findings).toContain("regression: aggregate light statements fell from 2/6 (33.33%) to 1/6 (16.67%)");
  });

  it("threshold regression on a branch alone", () => {
    const map = goodMap();
    map[`${ROOT}/src/a.ts`]!.b[0] = [0, 0];
    expect(failing(compareToBaseline(receiptOf(map), base, tracked))).toContain("regression: threshold regression light src/a.ts branches: covered 1 -> 0 of 2");
  });

  // Operator ruling on MR !151 decision 4, "Report and auto tighten": an improvement is reported, never failed.
  const improvedMessages = (findings: ReturnType<typeof compareToBaseline>) => findings.filter((f) => f.kind === "improved").map((f) => `${f.failing}: ${f.message}`);

  it("improvement on an unchanged source is reported and does not fail the check", () => {
    const map = goodMap();
    map[`${ROOT}/src/b.ts`]!.f[0] = 1;
    const findings = compareToBaseline(receiptOf(map), base, tracked);
    expect(failing(findings)).toEqual([]);
    expect(improvedMessages(findings)).toContain("false: src/b.ts functions improved 0 -> 1 of 1; update tightens the baseline row");
  });

  it("update tightens an improved row with no reason and records it under tightened, not acceptedRegressions", () => {
    const map = goodMap();
    map[`${ROOT}/src/b.ts`]!.f[0] = 1;
    const plan = planUpdate(receiptOf(map), base, tracked, undefined, "test");
    if (!("baseline" in plan)) throw new Error(plan.refused.join("\n"));
    expect(plan.baseline.consumers.light?.files["src/b.ts"]?.functions).toEqual({ covered: 1, total: 1 });
    expect(plan.baseline.lastUpdate?.acceptedRegressions).toEqual([]);
    expect(plan.baseline.lastUpdate?.tightened).toContain("src/b.ts functions improved 0 -> 1 of 1; update tightens the baseline row");
  });

  it("denominator deletion: a still-tracked file that left the measured set fails, and a deleted one is a stale row", () => {
    const shrunk = structuredClone(receiptOf(goodMap()));
    delete shrunk.files["src/a.ts"];
    expect(failing(compareToBaseline(shrunk, base, () => true))).toEqual([
      "stale: baseline row src/a.ts is still tracked but no longer measured (reclassified); review the census change and update the baseline",
      "regression: denominator shrink: src/a.ts carried 3 statements and left the measured set while still tracked",
    ]);
    expect(failing(compareToBaseline(shrunk, base, () => false))).toEqual(["stale: baseline row src/a.ts names a source that no longer exists (deleted or renamed); update the baseline"]);
  });

  it("denominator change on an unchanged source fails even when coverage looks better", () => {
    const shrunk = structuredClone(receiptOf(goodMap()));
    shrunk.files["src/b.ts"]!.statements = { covered: 0, total: 1 };
    expect(failing(compareToBaseline(shrunk, base, tracked))).toContain("regression: denominator changed for unchanged source src/b.ts statements: total 3 -> 1");
  });

  it("new uncovered production file fails; a new covered file is reported, not failed", () => {
    const grown = structuredClone(receiptOf(goodMap()));
    grown.files["src/new.ts"] = { blob: "n", statements: { covered: 0, total: 4 }, branches: { covered: 0, total: 0 }, functions: { covered: 0, total: 1 }, lines: { covered: 0, total: 4 } };
    expect(failing(compareToBaseline(grown, base, tracked))).toEqual(["regression: new uncovered production file src/new.ts: 4 statements, none executed by light"]);
    grown.files["src/new.ts"]!.statements.covered = 1;
    expect(failing(compareToBaseline(grown, base, tracked))).toEqual([]);
  });

  it("an edited ordinary file is reported, and only the aggregate floor holds it", () => {
    const edited = structuredClone(receiptOf(goodMap()));
    edited.files["src/b.ts"]!.blob = "blob-2";
    edited.files["src/b.ts"]!.statements = { covered: 0, total: 5 };
    edited.totals.statements = { covered: 2, total: 8 };
    const findings = compareToBaseline(edited, base, tracked);
    expect(findings.filter((f) => !f.failing).map((f) => f.file)).toEqual(["src/b.ts"]);
    expect(failing(findings)).toEqual(["regression: aggregate light statements fell from 2/6 (33.33%) to 2/8 (25.00%)"]);
  });

  it("a control-plane file answers for its uncovered count even when edited, in both directions", () => {
    const strict = baselineFrom(receiptOf(goodMap()), { "src/a.ts": "ratchet gate" });
    const worse = structuredClone(receiptOf(goodMap()));
    worse.files["src/a.ts"]!.blob = "blob-2";
    worse.files["src/a.ts"]!.statements = { covered: 2, total: 4 };
    expect(failing(compareToBaseline(worse, strict, tracked))).toContain("regression: control-plane regression light src/a.ts statements: uncovered 1 -> 2 (covered 2/3 -> 2/4)");
    const better = structuredClone(worse);
    better.files["src/a.ts"]!.statements = { covered: 3, total: 3 };
    const improvedStrict = compareToBaseline(better, strict, tracked);
    expect(failing(improvedStrict)).toEqual([]);
    expect(improvedStrict.map((f) => `${f.kind}: ${f.message}`)).toContain("improved: control-plane src/a.ts statements improved: uncovered 1 -> 0; update tightens the baseline row");
    expect(failing(compareToBaseline(worse, base, tracked))).not.toContain("regression: control-plane regression light src/a.ts statements: uncovered 1 -> 2 (covered 2/3 -> 2/4)");
  });

  it("test-file set: a lost file fails, a swapped file fails though the count held, an added file passes", () => {
    const lostMessage = "regression: test-file set lost 1 test file(s) the baseline ran: src/a.test.ts (light ran 0 test files, the baseline 1)";
    const fewer = structuredClone(receiptOf(goodMap()));
    fewer.tests.files = [];
    expect(failing(compareToBaseline(fewer, base, tracked))).toEqual([lostMessage]);
    const swapped = structuredClone(receiptOf(goodMap()));
    swapped.tests.files = ["src/other.test.ts"];
    expect(failing(compareToBaseline(swapped, base, tracked))).toEqual(["regression: test-file set lost 1 test file(s) the baseline ran: src/a.test.ts (light ran 1 test files, the baseline 1)"]);
    const more = structuredClone(receiptOf(goodMap()));
    more.tests.files = ["src/a.test.ts", "src/b.test.ts"];
    expect(failing(compareToBaseline(more, base, tracked))).toEqual([]);
  });

  it("test-file set: the loss message names ten files and counts the rest from eleven up, and names all of exactly ten", () => {
    const names = (n: number) => Array.from({ length: n }, (_, i) => `src/t${String(i).padStart(2, "0")}.test.ts`);
    const wide = structuredClone(base);
    const ranNone = structuredClone(receiptOf(goodMap()));
    ranNone.tests.files = [];
    wide.consumers.light!.testFiles = names(12);
    wide.consumers.light!.testFileCount = 12;
    expect(failing(compareToBaseline(ranNone, wide, tracked))).toEqual([
      `regression: test-file set lost 12 test file(s) the baseline ran: ${names(12).slice(0, 10).join(", ")}, and 2 more (light ran 0 test files, the baseline 12)`,
    ]);
    wide.consumers.light!.testFiles = names(11);
    wide.consumers.light!.testFileCount = 11;
    expect(failing(compareToBaseline(ranNone, wide, tracked))).toEqual([
      `regression: test-file set lost 11 test file(s) the baseline ran: ${names(11).slice(0, 10).join(", ")}, and 1 more (light ran 0 test files, the baseline 11)`,
    ]);
    wide.consumers.light!.testFiles = names(10);
    wide.consumers.light!.testFileCount = 10;
    expect(failing(compareToBaseline(ranNone, wide, tracked))).toEqual([
      `regression: test-file set lost 10 test file(s) the baseline ran: ${names(10).join(", ")} (light ran 0 test files, the baseline 10)`,
    ]);
  });

  it("a baseline row written before the test-file list existed is compared by count", () => {
    const legacy = structuredClone(base);
    delete legacy.consumers.light!.testFiles;
    const swapped = structuredClone(receiptOf(goodMap()));
    swapped.tests.files = ["src/other.test.ts"];
    expect(failing(compareToBaseline(swapped, legacy, tracked))).toEqual([]);
    swapped.tests.files = [];
    expect(failing(compareToBaseline(swapped, legacy, tracked))).toEqual(["regression: test-file set shrank: light ran 0 test files, the baseline 1"]);
  });

  it("rejects a baseline row whose test-file list and count disagree", () => {
    const bad = structuredClone(base);
    bad.consumers.light!.testFileCount = 7;
    expect(baselineProblems(bad)).toEqual(["baseline row light lists 1 test files but records testFileCount 7"]);
    expect(baselineProblems(base)).toEqual([]);
  });

  // The real light baseline is 58,123/78,018 statements. At that size one statement is 0.0013
  // percentage points, so a comparison of rounded percentages sees no change at all: both sides
  // display 74.50%. Only integer counts notice the drop, per file and in aggregate.
  it("a one-unit drop at the real baseline's scale fails per file and in aggregate", () => {
    const large = structuredClone(receiptOf(goodMap()));
    large.files["src/a.ts"]!.statements = { covered: 58123, total: 78015 };
    large.totals.statements = { covered: 58123, total: 78018 };
    const bigBase = baselineFrom(large);
    expect(failing(compareToBaseline(large, bigBase, tracked))).toEqual([]);
    const dropped = structuredClone(large);
    dropped.files["src/a.ts"]!.statements.covered--;
    dropped.totals.statements.covered--;
    expect(failing(compareToBaseline(dropped, bigBase, tracked))).toEqual([
      "regression: threshold regression light src/a.ts statements: covered 58123 -> 58122 of 78015",
      "regression: aggregate light statements fell from 58123/78018 (74.50%) to 58122/78018 (74.50%)",
    ]);
  });

  it("refuses to compare across a platform, tool or option change", () => {
    const other = { ...receiptOf(goodMap()), platform: "darwin-arm64" };
    expect(failing(compareToBaseline(other, base, tracked))[0]).toMatch(/^identity: the baseline was measured on linux-x64 and this receipt on darwin-arm64/);
    expect(failing(compareToBaseline({ ...receiptOf(goodMap()), tools: { node: "v24", vitest: "3.2.8", provider: "3.2.7" } }, base, tracked))[0]).toMatch(/^identity: vitest changed/);
    expect(failing(compareToBaseline({ ...receiptOf(goodMap()), configDigest: "sha256:other" }, base, tracked))[0]).toMatch(/^identity: coverage options changed/);
    expect(failing(compareToBaseline({ ...receiptOf(goodMap()), consumer: "heavy-shard-1" }, base, tracked))[0]).toMatch(/^identity: no baseline row for consumer heavy-shard-1/);
  });
});

describe("planUpdate: a baseline update never blesses a loss silently", () => {
  // The verifier's reproduction on MR !151: an edited file loses ten covered statements while an
  // unchanged file gains ten, so the aggregate holds and `check` fails only on the stale row.
  const before = (() => {
    const r = structuredClone(receiptOf(goodMap()));
    r.files["src/a.ts"]!.statements = { covered: 1011, total: 1150 };
    r.files["src/b.ts"]!.statements = { covered: 100, total: 200 };
    r.totals.statements = { covered: 1111, total: 1350 };
    return r;
  })();
  const base = baselineFrom(before);
  const after = structuredClone(before);
  after.files["src/a.ts"]!.blob = "blob-edited";
  after.files["src/a.ts"]!.statements.covered = 1001;
  after.files["src/b.ts"]!.statements.covered = 110;
  const decrease = "decrease light src/a.ts statements (edited source): covered 1011/1150 -> 1001/1150, uncovered 139 -> 149";

  it("lists an edited file's decrease that check only reports, and refuses it without a reason", () => {
    expect(failing(compareToBaseline(after, base, tracked))).toEqual([]);
    expect(compareToBaseline(after, base, tracked).filter((f) => f.kind === "improved").map((f) => f.message)).toContain("src/b.ts statements improved 100 -> 110 of 200; update tightens the baseline row");
    const plan = planUpdate(after, base, tracked, undefined, "test");
    expect("refused" in plan && plan.refused).toEqual([decrease]);
  });

  it("records each accepted decrease and the reason when one is given", () => {
    const plan = planUpdate(after, base, tracked, "split the parser", "test");
    if (!("baseline" in plan)) throw new Error(plan.refused.join("\n"));
    expect(plan.baseline.lastUpdate).toEqual({ head: "h1", acceptedRegressions: [decrease], reason: "split the parser", tightened: ["src/b.ts statements improved 100 -> 110 of 200; update tightens the baseline row"] });
    expect(plan.baseline.consumers.light?.files["src/a.ts"]?.statements).toEqual({ covered: 1001, total: 1150 });
  });

  it("writes a measurement with no loss, and lists a regression check already names only once", () => {
    const tightened = planUpdate(before, base, tracked, undefined, "test");
    expect("baseline" in tightened && tightened.baseline.lastUpdate).toEqual({ head: "h1", acceptedRegressions: [], reason: "no regressions" });
    const unchangedLoss = structuredClone(before);
    unchangedLoss.files["src/b.ts"]!.statements.covered = 99;
    unchangedLoss.totals.statements.covered = 1110;
    const plan = planUpdate(unchangedLoss, base, tracked, undefined, "test");
    expect("refused" in plan && plan.refused).toEqual(["threshold regression light src/b.ts statements: covered 100 -> 99 of 200", "aggregate light statements fell from 1111/1350 (82.30%) to 1110/1350 (82.22%)"]);
  });

  it("marks a control-plane and an unchanged-source loss apart from an edited one, behind an identity change too", () => {
    const base2 = baselineFrom(before, { "src/b.ts": "the gate itself" });
    const lossy = structuredClone(after);
    lossy.files["src/b.ts"]!.statements.covered = 90;
    lossy.files["src/a.ts"]!.blob = "blob-src/a.ts";
    lossy.files["src/a.ts"]!.statements.covered = 1001;
    lossy.totals.statements = { covered: 1091, total: 1350 };
    const unchanged = "decrease light src/a.ts statements (unchanged source): covered 1011/1150 -> 1001/1150, uncovered 139 -> 149";
    const control = "decrease light src/b.ts statements (control-plane, unchanged source): covered 100/200 -> 90/200, uncovered 100 -> 110";
    const moved = { ...lossy, platform: "linux-arm64" };
    const refused = planUpdate(moved, base2, tracked, undefined, "test");
    expect("refused" in refused && refused.refused).toContain(control);
    expect("refused" in refused && refused.refused).toContain(unchanged);
    const plan = planUpdate(moved, base2, tracked, "re-baseline", "test");
    if (!("baseline" in plan)) throw new Error(plan.refused.join("\n"));
    expect(plan.baseline.lastUpdate?.acceptedRegressions).toEqual(expect.arrayContaining([control, unchanged]));
    const edited = planUpdate({ ...structuredClone(after), platform: "linux-arm64" }, base2, tracked, undefined, "test");
    expect("refused" in edited && edited.refused).toContain(decrease);
  });

  it("marks a control-plane loss on the same platform, where check's own message is the one listed", () => {
    const base2 = baselineFrom(before, { "src/b.ts": "the gate itself" });
    const lossy = structuredClone(before);
    lossy.files["src/b.ts"]!.statements.covered = 90;
    lossy.totals.statements = { covered: 1101, total: 1350 };
    const refused = planUpdate(lossy, base2, tracked, undefined, "test");
    expect("refused" in refused && refused.refused).toContain("threshold regression light src/b.ts (control-plane) statements: covered 100 -> 90 of 200");
    const denominator = structuredClone(before);
    denominator.files["src/b.ts"]!.statements.total = 210;
    const d = planUpdate(denominator, base2, tracked, undefined, "test");
    expect("refused" in d && d.refused).toContain("denominator changed for unchanged source src/b.ts (control-plane) statements: total 200 -> 210");
    const gone = structuredClone(before);
    delete gone.files["src/b.ts"];
    const g = planUpdate(gone, base2, tracked, undefined, "test");
    expect("refused" in g && g.refused).toContain("denominator shrink: src/b.ts (control-plane) carried 200 statements and left the measured set while still tracked");
  });

  it("marks a removed control-plane row in the listed loss", () => {
    const base2 = baselineFrom(before, { "src/b.ts": "the gate itself" });
    const gone = { ...structuredClone(before), platform: "linux-arm64" };
    delete gone.files["src/b.ts"];
    const refused = planUpdate(gone, base2, tracked, undefined, "test");
    expect("refused" in refused && refused.refused).toContainEqual(expect.stringMatching(/^removed row light src\/b\.ts \(control-plane\): still tracked, no longer measured/));
  });

  it("marks a control-plane file's new-uncovered notice, which update refuses while the baseline has no row for it", () => {
    const base2 = structuredClone(baselineFrom(before, { "src/b.ts": "the gate itself" }));
    delete base2.consumers.light!.files["src/b.ts"];
    const uncovered = structuredClone(before);
    uncovered.files["src/b.ts"]!.statements.covered = 0;
    const refused = planUpdate(uncovered, base2, tracked, undefined, "test");
    expect("refused" in refused && refused.refused).toContain("new uncovered production file src/b.ts (control-plane): 200 statements, none executed by light");
  });

  it("marks a control-plane row's stale notice, which update prints and never saves to the baseline", () => {
    const base2 = baselineFrom(before, { "src/b.ts": "the gate itself" });
    const gone = structuredClone(before);
    delete gone.files["src/b.ts"];
    const plan = planUpdate(gone, base2, tracked, undefined, "test");
    expect(plan.findings.filter((f) => f.kind === "stale").map((f) => f.message)).toEqual(["baseline row src/b.ts (control-plane) is still tracked but no longer measured (reclassified); review the census change and update the baseline"]);
  });

  it("still parses and validates the baseline as committed", () => {
    const committed = parseBaseline(readFileSync(new URL("../coverage.baseline.json", import.meta.url), "utf8"));
    expect(Array.isArray(committed.lastUpdate?.acceptedRegressions ?? [])).toBe(true);
    expect(baselineProblems(committed)).toEqual([]);
  });

  it("lists a lost or swapped test file", () => {
    const swapped = structuredClone(before);
    swapped.tests.files = ["src/other.test.ts"];
    expect(planUpdate(swapped, base, tracked, undefined, "test")).toMatchObject({ refused: ["test-file set lost 1 test file(s) the baseline ran: src/a.test.ts (light ran 1 test files, the baseline 1)"] });
  });

  it("lists every loss behind an identity change, which check never compares row by row", () => {
    const moved = { ...structuredClone(after), platform: "linux-arm64" };
    moved.tests.files = [];
    const plan = planUpdate(moved, base, tracked, undefined, "test");
    expect("refused" in plan && plan.refused).toEqual([
      "the baseline was measured on linux-x64 and this receipt on linux-arm64; platform-specific branches make the two incomparable, so re-baseline from this platform's receipt",
      "test-file set lost 1 test file(s) the baseline ran: src/a.test.ts (light ran 0 test files, the baseline 1)",
      decrease,
    ]);
  });

  // The verifier's reproduction on MR !151: behind a platform change `check` stops at the identity
  // finding, so a new production file that nothing executes was never named, and the offsetting gain on
  // an unchanged file kept the aggregate whole.
  const newUncovered = "new uncovered production file src/zz-new.ts: 5 statements, none executed by light";
  const withNewFile = (platform: string) => {
    const r = { ...structuredClone(before), platform };
    r.files["src/b.ts"]!.statements.covered = 110;
    r.files["src/zz-new.ts"] = { blob: "n", statements: { covered: 0, total: 5 }, branches: { covered: 0, total: 0 }, functions: { covered: 0, total: 1 }, lines: { covered: 0, total: 5 } };
    r.totals.statements = { covered: 1121, total: 1355 };
    return r;
  };

  it("names a new zero-covered file behind an identity change, and records it with the reason", () => {
    const moved = withNewFile("linux-arm64");
    const refused = planUpdate(moved, base, tracked, undefined, "test");
    expect("refused" in refused && refused.refused).toEqual([expect.stringMatching(/^the baseline was measured on linux-x64/), newUncovered]);
    const plan = planUpdate(moved, base, tracked, "re-baseline on the CI platform", "test");
    if (!("baseline" in plan)) throw new Error(plan.refused.join("\n"));
    expect(plan.baseline.lastUpdate?.acceptedRegressions).toContain(newUncovered);
    expect(plan.baseline.consumers.light?.files["src/zz-new.ts"]?.statements).toEqual({ covered: 0, total: 5 });
  });

  it("lists the same new file once on the same platform, and a covered new file blocks nothing", () => {
    const sameplatform = withNewFile("linux-x64");
    const refused = planUpdate(sameplatform, base, tracked, undefined, "test");
    expect("refused" in refused && refused.refused).toEqual([newUncovered]);
    sameplatform.files["src/zz-new.ts"]!.statements.covered = 1;
    expect(planUpdate(sameplatform, base, tracked, undefined, "test")).toHaveProperty("baseline");
  });
});

describe("seedReceipt: the CI negative controls", () => {
  const base = baselineFrom(receiptOf(goodMap()));

  it("seeds a regression and a denominator deletion the ratchet then fails on", () => {
    const regression = seedReceipt(receiptOf(goodMap()), base, "regression");
    expect(regression?.file).toBe("src/a.ts");
    expect(failing(compareToBaseline(regression!.receipt, base, tracked))).toContain("regression: threshold regression light src/a.ts statements: covered 2 -> 1 of 3");
    const deletion = seedReceipt(receiptOf(goodMap()), base, "denominator-deletion");
    expect(failing(compareToBaseline(deletion!.receipt, base, tracked))).toContain("regression: denominator shrink: src/a.ts carried 3 statements and left the measured set while still tracked");
  });

  it("refuses to seed when every row was edited, rather than passing vacuously", () => {
    const edited = structuredClone(receiptOf(goodMap()));
    for (const row of Object.values(edited.files)) row.blob = "changed";
    expect(seedReceipt(edited, base, "regression")).toBeNull();
  });
});

describe("assembleUnion", () => {
  const light = () => {
    const built = buildReceipt(input(goodMap()));
    if (!("receipt" in built)) throw new Error("fixture");
    return built;
  };
  /** A heavy shard whose only new coverage is src/b.ts's second branch arm, as a spawned CLI would add. */
  const shard = (name: string, overrides: Partial<ReceiptInput> = {}) => {
    const map = goodMap();
    map[`${ROOT}/src/b.ts`]!.b[0] = [0, 2];
    const built = buildReceipt(input(map, { consumer: name, ...overrides }));
    if (!("receipt" in built)) throw new Error("fixture");
    return built;
  };

  it("merges counters so a branch covered by one producer is covered in the union and not in the other", () => {
    const union = assembleUnion("union", ["light", "heavy-shard-1"], [light(), shard("heavy-shard-1")]);
    if (!("receipt" in union)) throw new Error(union.problems.join("\n"));
    expect(union.receipt.files["src/b.ts"]?.branches).toEqual({ covered: 1, total: 2 });
    expect(light().receipt.files["src/b.ts"]?.branches).toEqual({ covered: 0, total: 2 });
    expect(union.receipt.totals.branches).toEqual({ covered: 2, total: 4 });
    expect(union.receipt.components).toEqual(["heavy-shard-1", "light"]);
  });

  it("refuses a missing, duplicated or unexpected producer", () => {
    expect(assembleUnion("union", ["light", "heavy-shard-1"], [light()])).toEqual({ problems: ["missing producer: union expects heavy-shard-1 and no input carries it"] });
    expect(assembleUnion("heavy-union", ["heavy-shard-1"], [shard("heavy-shard-1"), shard("heavy-shard-1")])).toEqual({ problems: ["double count: heavy-shard-1 appears in 2 inputs to heavy-union"] });
    expect(assembleUnion("union", ["light"], [light(), shard("heavy-shard-1")])).toEqual({ problems: ["unexpected producer heavy-shard-1 in union"] });
  });

  it("refuses producers of different heads or coverage options", () => {
    const mixed = assembleUnion("union", ["light", "heavy-shard-1"], [light(), shard("heavy-shard-1", { head: "h2" })]);
    expect(mixed).toEqual({ problems: ["identity mismatch: heavy-shard-1 has head h2 but light has head h1"] });
    const config = assembleUnion("union", ["light", "heavy-shard-1"], [light(), shard("heavy-shard-1", { configDigest: "sha256:other" })]);
    expect(config).toEqual({ problems: ["identity mismatch: heavy-shard-1 has configDigest sha256:other but light has configDigest sha256:cfg"] });
  });

  it("refuses to sum counters over different instrumented locations", () => {
    const other = shard("heavy-shard-1");
    other.map["src/b.ts"]!.statementMap[2] = at(9);
    expect(assembleUnion("union", ["light", "heavy-shard-1"], [light(), other])).toEqual({ problems: ["cannot merge src/b.ts: the producers instrumented different locations (source or transform differs)"] });
  });
});

describe("baseline file", () => {
  it("round-trips through its one-row-per-file serialisation", () => {
    const baseline: CoverageBaseline = { ...baselineFrom(receiptOf(goodMap()), { "src/a.ts": "gate" }), lastUpdate: { head: "h1", acceptedRegressions: [], reason: "first light measurement" } };
    const text = baselineJson(baseline);
    expect(parseBaseline(text)).toEqual(baseline);
    expect(text.split("\n").filter((l) => l.includes('"blob"'))).toHaveLength(2);
    expect(text.split("\n").filter((l) => /\s$/.test(l)), "a committed baseline line with trailing whitespace").toEqual([]);
  });

  it("reports a control-plane entry with no measured row or no reason", () => {
    const baseline = baselineFrom(receiptOf(goodMap()), { "src/gone.ts": "gate", "src/a.ts": " " });
    expect(baselineProblems(baseline)).toEqual(["control-plane entry src/gone.ts has no measured row in any consumer", "control-plane entry src/a.ts carries no reason"]);
  });
});
