import { describe, expect, it } from "vitest";
import { checkReaderReport, parseReaderReport, reportTemplate, type ReaderReport } from "./reader-report.js";
import { parseManifest } from "./test-deps.js";

// GitLab #2695. The !504 shape: src/scan/mechanical-dependency-registry.ts changed, and the executor's report
// never named src/scan/mechanical-context-membrane.test.ts, which imports it (21 rows failed on the hosted run).
const REGISTRY = "src/scan/mechanical-dependency-registry.ts";
const MEMBRANE = "src/scan/mechanical-context-membrane.test.ts";
const OTHER = "src/scan/mechanical-registry.test.ts";
const SPAWNER = "src/python-child.test.ts";
const WIDE = "src/whole-tree.test.ts";
const SECOND = "src/other-module.ts";
const SECOND_TEST = "src/other-module.test.ts";

const row = (edges: Partial<Record<"imports" | "reads" | "children" | "lists" | "content" | "repo" | "opaque", string[]>>) => ({
  imports: [], reads: [], children: [], lists: [], content: [], repo: [], opaque: [], digest: "d", ...edges,
});

// The manifest version is the one src/test-deps.ts parses; a bump fails parseManifest here, loudly.
const manifest = parseManifest(JSON.stringify({
  version: 3,
  generator: "test",
  commit: "a".repeat(40),
  paths: { [REGISTRY]: "h", [SECOND]: "h" },
  listings: {},
  contents: {},
  tests: {
    [MEMBRANE]: row({ imports: [REGISTRY], reads: [REGISTRY] }),
    [OTHER]: row({ imports: [REGISTRY] }),
    [SPAWNER]: row({ opaque: ["python3"] }),
    [WIDE]: row({ content: ["src"] }),
    [SECOND_TEST]: row({ imports: [SECOND] }),
  },
}));

const ok = (test: string, count = 3) => ({ test, status: "run" as const, count });

describe("reader report check (GitLab #2695)", () => {
  const full: ReaderReport = [{ file: REGISTRY, readers: [ok(MEMBRANE), ok(OTHER)], broadReason: "left to the hosted light:verify" }];

  it("passes when every narrow reader is run and the broad ones carry one reason", () => {
    const v = checkReaderReport(manifest, [REGISTRY], full);
    expect(v.failures).toEqual([]);
    expect(v.run).toHaveLength(2);
    expect(v.notRun).toHaveLength(2);
  });

  it("fails on the !504 shape: the membrane test is not in the report", () => {
    const v = checkReaderReport(manifest, [REGISTRY], [{ file: REGISTRY, readers: [ok(OTHER)], broadReason: "hosted" }]);
    expect(v.failures).toEqual([`${REGISTRY} <- ${MEMBRANE}: reader not in the report`]);
  });

  it("fails when the membrane test is NOT RUN with no reason, and passes once a reason is given", () => {
    const silent: ReaderReport = [{ file: REGISTRY, readers: [{ test: MEMBRANE, status: "NOT RUN" }, ok(OTHER)], broadReason: "hosted" }];
    expect(checkReaderReport(manifest, [REGISTRY], silent).failures).toEqual([`${REGISTRY} <- ${MEMBRANE}: NOT RUN without a reason`]);
    const blank: ReaderReport = [{ file: REGISTRY, readers: [{ test: MEMBRANE, status: "NOT RUN", reason: "  " }, ok(OTHER)], broadReason: "hosted" }];
    expect(checkReaderReport(manifest, [REGISTRY], blank).failures).toHaveLength(1);
    const reasoned: ReaderReport = [{ file: REGISTRY, readers: [{ test: MEMBRANE, status: "NOT RUN", reason: "local-yield refused with exit 75" }, ok(OTHER)], broadReason: "hosted" }];
    const v = checkReaderReport(manifest, [REGISTRY], reasoned);
    expect(v.failures).toEqual([]);
    expect(v.notRun.join("\n")).toContain("local-yield refused with exit 75");
  });

  it("a blanket reason never covers a narrow reader, and an empty one covers nothing", () => {
    const v = checkReaderReport(manifest, [REGISTRY], [{ file: REGISTRY, readers: [], broadReason: "everything is left to the hosted run" }]);
    expect(v.failures.map((f) => f.split(":")[0]).sort()).toEqual([`${REGISTRY} <- ${MEMBRANE}`, `${REGISTRY} <- ${OTHER}`]);
    const none = checkReaderReport(manifest, [REGISTRY], [{ file: REGISTRY, readers: [ok(MEMBRANE), ok(OTHER)] }]);
    expect(none.failures).toHaveLength(2);
    expect(none.failures.join("\n")).toContain("broadReason");
  });

  it("fails a run entry without a positive count", () => {
    const v = checkReaderReport(manifest, [REGISTRY], [{ file: REGISTRY, readers: [{ test: MEMBRANE, status: "run" }, ok(OTHER, 0)], broadReason: "hosted" }]);
    expect(v.failures).toHaveLength(2);
  });

  it("judges several changed files in one run, in either order, each against its own readers", () => {
    const report: ReaderReport = [
      { file: REGISTRY, readers: [ok(MEMBRANE), ok(OTHER)], broadReason: "hosted" },
      { file: SECOND, readers: [], broadReason: "hosted" },
    ];
    for (const changed of [[REGISTRY, SECOND], [SECOND, REGISTRY]]) {
      expect(checkReaderReport(manifest, changed, report).failures).toEqual([`${SECOND} <- ${SECOND_TEST}: reader not in the report`]);
    }
    const covered = report.map((r) => (r.file === SECOND ? { ...r, readers: [ok(SECOND_TEST)] } : r));
    for (const changed of [[REGISTRY, SECOND], [SECOND, REGISTRY]]) expect(checkReaderReport(manifest, changed, covered).failures).toEqual([]);
  });

  it("a new file is read by the tests that list its directory, which a blanket reason may cover; one that imports it may not", () => {
    const fresh = "src/scan/brand-new.ts";
    const withLister = parseManifest(JSON.stringify({ ...manifest, tests: { ...manifest.tests, "src/listing.test.ts": row({ lists: ["src/scan"] }), "src/scan/brand-new.test.ts": row({ imports: [fresh] }) } }));
    const covered = checkReaderReport(withLister, [fresh], [{ file: fresh, readers: [ok("src/scan/brand-new.test.ts")], broadReason: "hosted" }]);
    expect(covered.failures).toEqual([]);
    expect(covered.notRun.join("\n")).toContain("src/listing.test.ts");
    const missing = checkReaderReport(withLister, [fresh], [{ file: fresh, readers: [], broadReason: "hosted" }]);
    expect(missing.failures).toEqual([`${fresh} <- src/scan/brand-new.test.ts: reader not in the report`]);
  });

  it("requires a row for every changed non-test file and skips test files", () => {
    expect(checkReaderReport(manifest, [REGISTRY], []).failures).toEqual([`${REGISTRY}: no reader_report row for a changed non-test file`]);
    expect(checkReaderReport(manifest, [MEMBRANE, "src/new.test.ts"], []).failures).toEqual([]);
  });

  it("the template lists the narrow readers as unfilled NOT RUN rows that fail the check", () => {
    const template = reportTemplate(manifest, [REGISTRY, MEMBRANE]);
    expect(template).toEqual([{ file: REGISTRY, readers: [{ test: MEMBRANE, status: "NOT RUN", reason: "" }, { test: OTHER, status: "NOT RUN", reason: "" }], broadReason: "" }]);
    expect(checkReaderReport(manifest, [REGISTRY], template).failures).toHaveLength(4);
  });

  it("parses the report whole or as the bare array, and refuses a malformed one", () => {
    expect(parseReaderReport(JSON.stringify({ reader_report: full, other: 1 }))).toEqual(full);
    expect(parseReaderReport(JSON.stringify(full))).toEqual(full);
    expect(() => parseReaderReport("{}")).toThrow(/reader_report/);
    expect(() => parseReaderReport(JSON.stringify([{ file: "a", readers: [{ test: "t", status: "ran" }] }]))).toThrow(/status/);
  });
});
