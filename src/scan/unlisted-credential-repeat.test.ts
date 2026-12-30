// GitLab#4003 (operator ruling 2026-12-29): one credential at one place is one lower-confidence signal, whichever scanners
// reported it. The first gitleaks row stays counted; each later row for the same value there is recorded as a repeat.

import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { contentIdentity } from "../../report-template/dispositions.mjs";
import type { Finding } from "../findings.js";
import { render } from "../cli/quick-scan.js";
import { buildQuickScanReport } from "../quick-scan.js";
import { scanSecrets, type ListedCredentials } from "./secrets.js";
import { listedCredentialResult } from "./semgrep-evidence.js";
import { parseSemgrepFindings, type SemgrepResult } from "./semgrep.js";

// runMechanicalScanDetailed below runs for real; only the Semgrep process is stood in.
const semgrepRun = vi.hoisted(() => ({ answer: undefined as undefined | ((dir: string) => unknown[]) }));
vi.mock("./semgrep.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./semgrep.js")>();
  return {
    ...actual,
    runSemgrep: vi.fn((dir: string) => ({ result: { results: semgrepRun.answer?.(dir) ?? [], errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } } })),
  };
});
const { runMechanicalScanDetailed } = await import("./mechanical.js");

// Assembled from parts so no credential-shaped literal is committed.
const fake = (fill: string): string => ["fake", "value", fill.repeat(24)].join("_");
const [A, B, C, D, E] = [fake("a"), fake("b"), fake("c"), fake("d"), fake("e")];

const FILES: Record<string, string> = {
  "one.js": `const a = "${A}";\n`,
  "pair.js": `const two = ["${A}", "${B}"];\n`,
  "copy.js": `const a = "${A}";\n\nconst again = "${A}";\n`,
  "rules.js": `const g = "${C}";\n`,
  "graded.js": `const n = "${D}";\n`,
};
// [rule, file, line, value]. Two rules report C; `npm-access-token` is high precision, so D is listed in the report.
const LEAKS: [string, string, number, string][] = [
  ["generic-api-key", "one.js", 1, A],
  ["generic-api-key", "pair.js", 1, A],
  ["harvey-gcp-api-key", "rules.js", 1, C],
  ["gcp-api-key", "rules.js", 1, C],
  ["npm-access-token", "graded.js", 1, D],
  ["generic-api-key", "graded.js", 1, D],
];
const BUILT_LEAKS: [string, string, number, string][] = [
  ["harvey-gcp-api-key", "app.js", 1, C],
  ["gcp-api-key", "app.js", 1, C],
  ["generic-api-key", "app.js", 1, E],
];

const root = mkdtempSync(join(tmpdir(), "harvey-unlisted-repeat-"));
const target = join(root, "target");
const built = join(root, "built");
const previousPath = process.env.PATH;

function standIns(bin: string, leaks: typeof LEAKS): void {
  mkdirSync(bin);
  writeFileSync(join(bin, "trufflehog"), `#!${process.execPath}\n`);
  writeFileSync(join(bin, "gitleaks"), `#!${process.execPath}
const argv = process.argv.slice(2);
const after = (flag) => argv[argv.indexOf(flag) + 1];
const dir = after("-s");
const hits = require("node:fs").existsSync(dir + "/app.js") ? ${JSON.stringify(BUILT_LEAKS)} : ${JSON.stringify(leaks)}.filter(([, file]) => require("node:fs").existsSync(dir + "/" + file));
require("node:fs").writeFileSync(after("--report-path"), JSON.stringify(hits.map(([RuleID, file, StartLine, Secret]) => ({ RuleID, File: dir + "/" + file, StartLine, Secret }))));
`);
  chmodSync(join(bin, "trufflehog"), 0o755);
  chmodSync(join(bin, "gitleaks"), 0o755);
}

beforeAll(() => {
  mkdirSync(target);
  mkdirSync(built);
  for (const [name, text] of Object.entries(FILES)) writeFileSync(join(target, name), text);
  writeFileSync(join(target, "package.json"), JSON.stringify({ name: "fixture" }));
  writeFileSync(join(built, "app.js"), `var c="${C}",e="${E}";\n`);
  standIns(join(root, "bin"), LEAKS);
  standIns(join(root, "reversed"), [...LEAKS].reverse());
  process.env.PATH = `${join(root, "bin")}${delimiter}${previousPath}`;
});

afterAll(() => {
  process.env.PATH = previousPath;
  rmSync(root, { recursive: true, force: true });
});

function secrets(bundle?: string, mark = true): { rows: Finding[]; listed: ListedCredentials; counted: ListedCredentials } {
  const listed: ListedCredentials = new Map();
  const counted: ListedCredentials = new Map();
  const rows = scanSecrets(target, target, bundle, mark ? { listedCredentials: listed, countedCredentials: counted } : {});
  return { rows: rows.filter((row) => /^SEC-GL-(source|bundle)-/.test(row.id)), listed, counted };
}

const RULE = "generic.secrets.security.detected-generic-api-key.detected-generic-api-key";

/** A Semgrep result spanning `match` (its `nth` occurrence) in a file under `dir`, as Semgrep reports one. */
function result(file: string, match: string, rule = RULE, nth = 0, dir = target): SemgrepResult {
  const text = FILES[file]!;
  let at = -1;
  for (let i = 0; i <= nth; i++) at = text.indexOf(match, at + 1);
  expect(at).toBeGreaterThanOrEqual(0);
  const line = text.slice(0, at).split("\n").length;
  const col = at - text.lastIndexOf("\n", at);
  return { check_id: rule, path: join(dir, file), start: { line, col, offset: at }, end: { line, col: col + match.length, offset: at + match.length }, extra: { severity: "WARNING", message: "match" } };
}

function semgrepRows(results: SemgrepResult[], { listed, counted }: { listed: ListedCredentials; counted: ListedCredentials }): Finding[] {
  return parseSemgrepFindings({ results }, undefined, listedCredentialResult(listed, target), listedCredentialResult(counted, target));
}

const mark = (row: Finding): string => (row.repeatsListedRow ? "listed" : row.repeatsCountedRow ? "counted" : "-");
const place = (row: Finding): string => row.location.slice(row.location.lastIndexOf("/") + 1);

describe("the gitleaks rows for one credential (GitLab#4003)", () => {
  const marks = (rows: Finding[]): string[] => rows.map((row) => `${place(row)} ${row.title.slice(row.title.indexOf("(") + 1, -1)} ${mark(row)}`);
  const expected = [
    "graded.js:1 generic-api-key listed",
    "graded.js:1 npm-access-token -",
    "one.js:1 generic-api-key -",
    "pair.js:1 generic-api-key -",
    "rules.js:1 gcp-api-key -",
    "rules.js:1 harvey-gcp-api-key counted",
  ];

  it("keeps the same row counted in whichever order gitleaks reports them", () => {
    expect(marks(secrets().rows)).toEqual(expected);
    process.env.PATH = `${join(root, "reversed")}${delimiter}${previousPath}`;
    try {
      expect(marks(secrets().rows)).toEqual(expected);
    } finally {
      process.env.PATH = `${join(root, "bin")}${delimiter}${previousPath}`;
    }
  });

  it("counts a built file's value once for the build, apart from the same value in the source", () => {
    expect(marks(secrets(built).rows).filter((row) => row.startsWith("app.js"))).toEqual([
      "app.js:1 gcp-api-key -",
      "app.js:1 generic-api-key -",
      "app.js:1 harvey-gcp-api-key counted",
    ]);
  });

  it("marks nothing when the run did not ask for it", () => {
    expect(secrets(undefined, false).rows.filter((row) => mark(row) !== "-")).toEqual([]);
  });
});

describe("a Semgrep row for a credential gitleaks already counts (GitLab#4003)", () => {
  it.each<[string, () => SemgrepResult]>([
    ["the same value at the same place", () => result("one.js", A)],
    ["a match that takes the quotes with it", () => result("one.js", `"${A}"`)],
    ["a fixed-length pattern on a longer value", () => result("one.js", A.slice(0, 20))],
  ])("is marked for %s", (_name, make) => {
    expect(semgrepRows([make()], secrets()).map(mark)).toEqual(["counted"]);
  });

  it.each<[string, () => SemgrepResult]>([
    ["a different value on the same line", () => result("pair.js", B)],
    ["the same value on a line gitleaks does not report", () => result("copy.js", A, RULE, 1)],
    ["the same value in a file gitleaks does not report", () => result("copy.js", A)],
    ["a rule that is not about a credential, on the same match", () => result("one.js", A, "javascript.browser.security.insecure-document-method")],
    ["a match wider than the value, which may hold something else", () => result("one.js", `a = "${A}`)],
  ])("is left counted for %s", (_name, make) => {
    expect(semgrepRows([make()], secrets()).map(mark)).toEqual(["-"]);
  });

  it("is marked listed, not counted, where the report lists the value", () => {
    expect(semgrepRows([result("graded.js", D)], secrets()).map(mark)).toEqual(["listed"]);
  });

  it("counts every Semgrep row where no gitleaks row reports the value", () => {
    const both = [result("copy.js", A), result("copy.js", A, "javascript.lang.security.hardcoded-secret")];
    expect(semgrepRows(both, secrets()).map(mark)).toEqual(["-", "-"]);
  });

  it("judges each row by itself when one run holds several, in either order", () => {
    const results = [result("one.js", A), result("pair.js", B), result("pair.js", A), result("copy.js", A), result("rules.js", C)];
    const rows = secrets();
    expect(semgrepRows(results, rows).map(mark)).toEqual(["counted", "-", "counted", "-", "counted"]);
    expect(semgrepRows([...results].reverse(), rows).map(mark)).toEqual(["counted", "-", "counted", "-", "counted"]);
  });
});

describe("the free report's count (GitLab#4003)", () => {
  it("counts one credential once, and every review-tier row is counted or a repeat", () => {
    const found = secrets();
    const rows = [...found.rows, ...semgrepRows([result("one.js", A), result("pair.js", A), result("pair.js", B), result("rules.js", C), result("graded.js", D)], found)];
    const report = buildQuickScanReport(rows);
    const signals = rows.filter((row) => row.precisionTier === "review");
    // Counted: A in one.js, A in pair.js, C in rules.js and B in pair.js. Repeats of those: the second rule on C and the
    // Semgrep rows for A (twice) and C. Repeats of the listed D: its second gitleaks row and its Semgrep row.
    expect([report.reviewTierExcluded, report.reviewTierRepeatsOfCounted, report.reviewTierRepeats, signals.length]).toEqual([4, 4, 2, 10]);
    const text = render(report);
    expect(text).toContain("(4 lower-confidence signals were found and deliberately left out of your grade");
    expect(text).toContain("(4 more lower-confidence rows each repeat a credential already counted in the signals above, so they are not counted again. One credential at one place is one signal.)");
    expect(text).toContain("(2 more lower-confidence rows report a credential listed above.");
    expect(JSON.stringify([rows, report, text])).not.toMatch(/a{24}|b{24}|c{24}|d{24}/);
    for (const row of rows) expect(contentIdentity(row)).toBe(contentIdentity({ ...row, repeatsCountedRow: undefined, repeatsListedRow: undefined }));
  });

  it("states one repeat in the singular, under the one signal it repeats", () => {
    const found = secrets();
    const report = buildQuickScanReport([...found.rows.filter((row) => place(row) === "one.js:1"), ...semgrepRows([result("one.js", A)], found)]);
    expect([report.reviewTierExcluded, report.reviewTierRepeatsOfCounted, report.reviewTierRepeats]).toEqual([1, 1, 0]);
    const text = render(report);
    expect(text).toContain("(1 more lower-confidence row repeats a credential already counted in the signals above, so it is not counted again. One credential at one place is one signal.)");
    expect(text).not.toContain("listed above");
  });

  it("is what the mechanical scan returns when asked to mark repeats", async () => {
    semgrepRun.answer = (dir) => [result("one.js", A, RULE, 0, dir)];
    try {
      const scan = async (markRepeatedCredentials: boolean): Promise<string[]> => (await runMechanicalScanDetailed({ dir: target, skipNetworkChecks: true, markRepeatedCredentials }))
        .findings.filter((row) => row.id.startsWith("SEM-") && row.location.includes("one.js")).map(mark);
      expect(await scan(true)).toEqual(["counted"]);
      expect(await scan(false)).toEqual(["-"]);
    } finally {
      semgrepRun.answer = undefined;
    }
  }, 60_000);
});
