// GitLab #4252: every test row only a Mac runs is run by the macOS job, or its file has a recorded reason. Hosted Linux
// skips such a row without a word, so this is the one place that notices a file the job leaves out.
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { analyzeFile, judge, macOnlyFiles, readGates, rowPattern, type Gates, type Span } from "../ci/gitlab/macos-gated-tests.mjs";
import { readEntriesSafe, readRegularFileText } from "./fs-walk.js";
import { classifyTestFile } from "./suite-scope.js";

const ROOT = process.cwd();
const read = (path: string): string => readRegularFileText(join(ROOT, path));
const gates = readGates(ROOT);

function testFiles(folder: string): string[] {
  return readEntriesSafe(join(ROOT, folder)).entries.flatMap((entry) => {
    if (entry.name === "node_modules" || entry.name.startsWith(".")) return [];
    if (entry.isDirectory) return testFiles(`${folder}/${entry.name}`);
    return entry.name.endsWith(".test.ts") ? [`${folder}/${entry.name}`] : [];
  });
}

const SCRIPT = read("ci/gitlab/run-macos-sandbox-tests.sh");
const ALL = ["src", "tools", "site"].flatMap(testFiles).sort();
const found = macOnlyFiles(ALL, gates, read);

const shellString = (script: string, name: string): string => new RegExp(`^${name}=(['"])([\\s\\S]*?)\\1$`, "m").exec(script)?.[2] ?? "";

/** Each file with a Mac-only row that the script, as written, would not run, with why. */
function unrun(script: string, files: Map<string, Span[]>, source: (path: string) => string = read): string[] {
  const words = (name: string) => shellString(script, name).split(" ").filter(Boolean);
  const discover = shellString(script, "discover");
  const sandbox = (path: string) => path.startsWith("src/") && ((discover !== "" && new RegExp(discover).test(source(path))) || words("named").includes(path));
  const qualityScan = shellString(script, "quality_scan");
  const describes = shellString(script, "describes").split("\n");
  // The rows of every other file run only while the script asks for them and runs what it is told.
  const others = ["light", "heavy"].every((kind) => script.includes(`ci/gitlab/macos-gated-tests.mjs list $candidates`) && script.includes(`pnpm exec vitest run $platform_${kind} -t "$${kind}_rows"`) && script.includes(`check "$out/platform-${kind}.json" $platform_${kind}\n`));
  return [...files].flatMap(([path, spans]) => {
    // A reviewed exclusion is a recorded reason only with its line: `#   <path>  why`.
    if (words("excluded").includes(path)) return new RegExp(`^#   ${path.replace(/\./g, "\\.")} +\\S.+$`, "m").test(script) ? [] : [`${path}: excluded with no recorded reason`];
    if (classifyTestFile(path).kind !== "suite") return [`${path}: the default vitest config does not collect it, so the macOS job cannot run it`];
    if (path === qualityScan) {
      const lines = source(path).split("\n");
      const named = lines.flatMap((text, i) => (/^describe/.test(text) ? [{ at: i + 1, runs: describes.some((name) => text.includes(name)) }] : []));
      return spans.filter((s) => !named.filter((d) => d.at <= s.start).at(-1)?.runs).map((s) => `${path}:${s.start}: a Mac-only row outside the describes the script runs`);
    }
    return sandbox(path) || others ? [] : [`${path}: holds a Mac-only row and the script does not run it`];
  });
}

describe("the macOS job runs every Mac-only test row (GitLab #4252)", () => {
  it("reads every skip condition in the tree", () => {
    expect(ALL.length).toBeGreaterThan(500);
    expect(found.problems).toEqual([]);
    // An entry no file reads any more, or one a local const now answers instead of, is dropped, not kept.
    expect(Object.keys(gates).filter((key) => !found.used.has(key))).toEqual([]);
  });

  it("selects the rows only a folding disk reaches, in the two tables and the one test", () => {
    const starts = (path: string) => (found.files.get(path) ?? []).map((s) => s.start);
    expect(starts("src/audit-runner.test.ts")).toHaveLength(1);
    expect(starts("src/corpus-input-restoration.test.ts")).toHaveLength(2);
    expect(starts("src/corpus-dependency-preparation.test.ts")).toHaveLength(3);
  });

  it("finds the rows the issue names, and the ones the sandbox rule misses", () => {
    expect([...found.files.keys()]).toEqual(expect.arrayContaining(["src/cli/quick-scan-workspace.test.ts", "src/source-inventory-link-growth.test.ts", "src/cli/lighthouse-scan.test.ts", "src/pentest/prisma-standup.test.ts", "src/audit-runner.test.ts", "src/vitals-history.test.ts", "src/client-git.test.ts", "src/review-scope-rule-code-data.test.ts", "src/path-holders.test.ts", "src/cli/review-replay.test.ts"]));
  });

  it("leaves no file with a Mac-only row unrun", () => {
    expect(unrun(SCRIPT, found.files)).toEqual([]);
    expect(read(".gitlab-ci.yml")).toContain("    - ci/gitlab/run-macos-sandbox-tests.sh\n");
  });

  it.each([
    ["no longer asks for the other files", SCRIPT.replace("macos-gated-tests.mjs list $candidates", "macos-gated-tests.mjs list src/none.test.ts")],
    ["no longer runs them", SCRIPT.replace('-t "$light_rows"', '-t "none"')],
    ["no longer judges them", SCRIPT.replace('check "$out/platform-heavy.json" $platform_heavy\n', "true\n")],
  ])("names the files lost when the script %s", (_name, mutated) => {
    expect(unrun(mutated, found.files)).toContain("src/source-inventory-link-growth.test.ts: holds a Mac-only row and the script does not run it");
  });

  it("names an exclusion with no reason, a config that does not collect the file, and a row quality-scan's filter drops", () => {
    const rows = (path: string) => new Map([[path, [{ start: 2, end: 3, kind: "row" as const, names: [] }]]]);
    const excluded = SCRIPT.replace(/^excluded=".*"$/m, 'excluded="src/a.test.ts"');
    expect(unrun(excluded, rows("src/a.test.ts"), () => "")).toEqual(["src/a.test.ts: excluded with no recorded reason"]);
    expect(unrun(`${excluded}\n#   src/a.test.ts  runs elsewhere\n`, rows("src/a.test.ts"), () => "")).toEqual([]);
    expect(unrun(SCRIPT, rows("src/scan/supabase-column-drift.pg.test.ts"), () => "")).toEqual([expect.stringContaining("does not collect it")]);
    expect(unrun(SCRIPT, rows("src/cli/quality-scan.test.ts"), () => 'describe("unlisted", () => {\n  it.runIf(x)("y");\n});')).toEqual([expect.stringContaining("outside the describes")]);
  });
});

const spansOf = (source: string, extra: Gates = {}) => analyzeFile("src/x.test.ts", source, { ...gates, ...extra });
const lines = (source: string) => spansOf(source).spans.map((s) => s.start);

describe("what counts as a Mac-only row", () => {
  it.each([
    ['it.runIf(process.platform === "darwin")("a", f);'],
    ['describe.skipIf(process.platform !== "darwin")("a", f);'],
    ['const onDarwin = process.platform === "darwin";\nit.skipIf(!onDarwin).each([1])("a", f);'],
    ['const SEATBELT = process.platform === "darwin" && existsSync("/usr/bin/sandbox-exec");\nit.runIf(SEATBELT)("a", f);'],
    ['it.runIf(clientSandbox().kind === "seatbelt")("a", f);'],
    ['const onMac = it.runIf(process.platform === "darwin");\nonMac("a", f);'],
    ['const itx = process.platform === "darwin" ? it : it.skip;\nitx("a", f);'],
    ['it("a", () => { if (process.platform !== "darwin") return; });'],
    ['it("a", (context) => { context.skip(process.platform !== "darwin"); });'],
    ['it("a", () => { if (process.platform === "darwin") { expect(1).toBe(1); } });'],
    ['it.skipIf(process.platform !== "darwin" || !MECHANICAL_BINARIES_PRESENT)("a", f);'],
    ["it.runIf(CASE_INSENSITIVE_DISK)('a', f);"],
    ['const skip = process.platform !== "darwin";\nit.skipIf(skip)("a", f);'],
    ['const skipped = process.platform !== "darwin";\nit.skipIf(Boolean(skipped))("a", f);'],
    ['const SEMGREP = process.platform === "darwin";\nit.runIf(SEMGREP)("a", f);'],
    ['it("a", (t) => { t.skip(process.platform !== "darwin"); });'],
    ['it("a", ({ skip }) => { skip(process.platform !== "darwin"); });'],
    ['it("a", () => { if (process.platform !== "darwin") return undefined; });'],
    ['it("a", () => {\n  if (process.platform !== "darwin") return\n});'],
    ['it.runIf(os.platform() === "darwin")("a", f);'],
    ['it.runIf(hasBinary("sandbox-exec"))("a", f);'],
    ['it("a", () => { if (!existsSync(join(dir, "src/lib/OWN.ts"))) return; });'],
  ])("%s", (source) => {
    expect(spansOf(source).problems).toEqual([]);
    expect(lines(source).length).toBeGreaterThan(0);
  });

  it.each([
    ['it.runIf(process.platform === "linux")("a", f);'],
    ['it.skipIf(process.platform === "darwin")("a", f);'],
    ['it.skipIf(process.getuid?.() === 0)("a", f);'],
    ['const LIVE = process.env.X === "1";\nit.runIf(LIVE)("a", f);'],
    ['it("a", () => { expect(result.ok).toBe(true); if (!result.ok) return; });'],
    ['it.each(rows)("a", (row) => { if (row.kind === "x") return; });'],
    ['it.runIf(process.platform !== "win32")("a", f);'],
  ])("not: %s", (source) => {
    expect(spansOf(source)).toMatchObject({ spans: [], problems: [] });
  });

  it("reads a key that names a file in that file only", () => {
    const extra: Gates = { "src/x.test.ts#loads": { why: "w", mac: true, linux: false } };
    const source = 'it("a", () => { if (!loads) return; });';
    expect(spansOf(source, extra)).toMatchObject({ problems: [], used: ["src/x.test.ts#loads"], spans: [{ start: 1 }] });
    expect(analyzeFile("src/y.test.ts", source, { ...gates, ...extra }).problems).toEqual([expect.stringContaining("unrecognised skip condition `!loads`".replace("!", ""))]);
  });

  it("takes the row that holds a Mac-only `if`, not the lines of the `if`", () => {
    const { spans } = spansOf('it("a", () => {\n  f();\n  if (process.platform === "darwin") {\n    g();\n  }\n});');
    expect(spans).toEqual([{ start: 1, end: 6, kind: "block", names: [] }]);
  });

  it("keeps several gated rows of one file apart, in either order", () => {
    const linux = 'it.runIf(process.platform === "linux")("l", f);';
    const mac = 'it.runIf(process.platform === "darwin")("m", f);';
    expect(lines([linux, mac, linux, mac].join("\n"))).toEqual([2, 4]);
    expect(lines([mac, linux, mac, linux].join("\n"))).toEqual([1, 3]);
  });

  it.each([
    ['it.runIf(isAppleHost())("a", f);', "unrecognised skip condition `isAppleHost()`"],
    ['const onMac = isAppleHost();\nit.skipIf(!onMac)("a", f);', "unrecognised skip condition `onMac`"],
    ['it.runIf(os.type() === "Darwin")("a", f);', "unrecognised skip condition `os.type()`"],
    ['register(process.platform === "darwin");', "does not follow it"],
    ['const CASES = [{ skip: process.platform !== "darwin" }];', "`skip:` value is a shape this reader does not follow"],
    ['function helper() {\n  if (process.platform === "darwin") check();\n}', "outside every it/test/describe"],
    ['const skip = process.platform !== "darwin";\nit("a", { skip }, f);', "`skip:` value is a shape"],
    ['it("a", { skip: os.platform() !== "darwin" }, f);', "`skip:` value is a shape"],
    ['it.runIf(process.env.RUNNER_OS === "macOS")("a", f);', "unrecognised skip condition `process.env.RUNNER_OS`"],
    ['function probe() {\n  if (process.platform !== "darwin") return undefined;\n  return dir;\n}', "outside every it/test/describe"],
    ['const onMac = process.platform === "darwin" ? rows : [];\nit.each(onMac)("a", f);', "does not follow it"],
    ['const onMac = process.platform === "darwin";\nit.runIf(onMac)("a", f);\nfor (const row of onMac ? rows : []) it(row, f);', "the host read `onMac`"],
    ['switch (process.platform) {\n  case "darwin":\n    it("a", f);\n}', "the host read `process.platform`"],
    ['const caseInsensitive = probe();\nfor (const row of caseInsensitive ? rows : []) it(row, f);', "the host read `caseInsensitive`"],
    // A probe that merely mentions the environment is judged on what it does, not read as the same on both hosts.
    ['const HONOURED = (() => git(process.env))();\nit.skipIf(!HONOURED)("a", f);', "unrecognised skip condition `HONOURED`"],
    ['it.runIf(isAppleHost(process.env))("a", f);', "unrecognised skip condition `isAppleHost(process.env)`"],
    ['it("a", () => { if (!existsSync(other)) return; });', "unrecognised skip condition `existsSync(other)`"],
    ['it("a", () => { expect(result.ok).toBe(true); if (result.other) return; });', "unrecognised skip condition `result.other`"],
  ])("refuses the shape in %s", (source, said) => {
    expect(spansOf(source).problems.join("\n")).toContain(said);
  });
});

describe("a host read the reader may not pass over (625-R2-2)", () => {
  // A recorded `value` read gates nothing: a real gate spelled the same in that file is still selected.
  it.each([
    ["src/audit-readiness-containment-flow.test.ts", 'process.platform === "darwin"'],
    ["src/client-git.test.ts", 'process.platform !== "linux"'],
    ["src/cli/quick-scan-link-loop.test.ts", 'process.platform === "linux"'],
    ["src/launcher-diagnostics.test.ts", 'process.platform === "linux"'],
  ])("does not answer a gate from the recorded value in %s", (path, condition) => {
    const linuxOnly = condition === 'process.platform === "linux"';
    const appended = `${read(path)}\nit.${linuxOnly ? "skipIf" : "runIf"}(${condition})("appended", f);\n`;
    const before = analyzeFile(path, read(path), gates).spans.length;
    expect(analyzeFile(path, appended, gates).spans).toHaveLength(before + 1);
  });

  it("does not answer a gate from a `value` entry, whichever file holds it", () => {
    const extra: Gates = { 'src/x.test.ts#process.platform === "darwin"': { why: "w", value: true } };
    expect(spansOf('it.runIf(process.platform === "darwin")("a", f);', extra)).toMatchObject({ problems: [], spans: [{ start: 1 }] });
  });

  it.each([
    'const { platform } = process;\nit.each(platform === "darwin" ? rows : [])("a", f);',
    'const { platform: host } = process;\nfor (const row of host === "darwin" ? rows : []) it(row, f);',
    'import { platform } from "node:process";\nit.each(platform === "darwin" ? rows : [])("a", f);',
    'import { platform as hostPlatform } from "node:os";\nfor (const row of hostPlatform() === "darwin" ? rows : []) it(row, f);',
    'import * as nodeOs from "node:os";\nit.each(nodeOs.platform() === "darwin" ? rows : [])("a", f);',
    'import proc from "node:process";\nit.each(proc.platform === "darwin" ? rows : [])("a", f);',
    'const nodeOs = await import("node:os");\nit.each(nodeOs.platform() === "darwin" ? rows : [])("a", f);',
    'it.each(process["platform"] === "darwin" ? rows : [])("a", f);',
    'const { platform } = await import("node:process");\nit.each(platform === "darwin" ? rows : [])("a", f);',
    'it.each(require("os").platform() === "darwin" ? rows : [])("a", f);',
    'for (const row of os.type() === "Darwin" ? rows : []) it(row, f);',
    'import { type } from "node:os";\nit.each(type() === "Darwin" ? rows : [])("a", f);',
  ])("reports the read in %s", (source) => {
    expect(spansOf(source).problems.join("\n")).toContain("the host read");
  });

  // The limits the reader's header states, pinned so the header and the code stay in step.
  it.each([
    'it.each([{ fold: volumeFolds() }])("a", (row) => { if (row.fold) return; });',
    'const p = process;\nit.each(p.platform === "darwin" ? rows : [])("a", f);',
    'it.each(process[key] === "darwin" ? rows : [])("a", f);',
  ])("does not see, as its header says: %s", (source) => {
    expect(spansOf(source)).toMatchObject({ spans: [], problems: [] });
  });
});

describe("the judgement of the macOS run", () => {
  const files = new Map<string, Span[]>([["src/x.test.ts", [{ start: 10, end: 20, kind: "row", names: ["MECHANICAL_BINARIES_PRESENT"] }]]]);
  const report = (rows: [string, number][]) => ({ testResults: [{ name: "/r/src/x.test.ts", assertionResults: rows.map(([status, line], i) => ({ status, fullName: `row ${i}`, location: { line } })) }] });
  const noTools = { PATH: "/nowhere" };

  it("fails a Mac-only row that did not run for want of nothing it may lack", () => {
    const plain = new Map([["src/x.test.ts", [{ ...files.get("src/x.test.ts")![0]!, names: [] }]]]);
    expect(judge(report([["passed", 30], ["skipped", 11]]), plain, gates, noTools).failures).toEqual(["src/x.test.ts: a Mac-only row did not run: row 1"]);
  });

  it("names the missing tools of a row that may not run, and does not excuse it once they are there", () => {
    const judged = judge(report([["skipped", 11]]), files, gates, noTools);
    expect(judged.failures).toEqual([]);
    expect(judged.notRun).toEqual([expect.stringContaining("missing here: semgrep, trufflehog, gitleaks")]);
    const present: Gates = { ...gates, MECHANICAL_BINARIES_PRESENT: { why: "x", mayBeAbsent: { tools: [], reason: "r" } } };
    expect(judge(report([["passed", 30], ["skipped", 11]]), files, present, noTools).failures).toHaveLength(1);
  });

  it("leaves a skipped row outside the gate to hosted Linux, and fails a failed, dropped or empty one", () => {
    expect(judge(report([["passed", 11], ["skipped", 30]]), files, gates, noTools)).toEqual({ failures: [], notRun: [], other: ["src/x.test.ts: row 1"] });
    expect(judge(report([["failed", 11]]), files, gates, noTools).failures).toContain("src/x.test.ts: failed: row 0");
    expect(judge(report([["passed", 30]]), files, gates, noTools).failures).toEqual(["src/x.test.ts: the Mac-only gate at lines 10-20 has no row in the report"]);
    expect(judge({ testResults: [] }, files, gates, noTools).failures).toEqual(["src/x.test.ts: 0 report entries, not 1: the run dropped it"]);
  });

  it("asks vitest for the Mac-only rows and no other, and for nothing when none is listed", () => {
    const listed = [["d (a) > in $1", 11], ["d > outside", 30]].map(([name, line]) => ({ name: name as string, file: "/r/src/x.test.ts", location: { line: line as number } }));
    const pattern = new RegExp(rowPattern(listed, files));
    expect(["d (a) in $1", "d outside", "d (a) in $1 and more"].map((name) => pattern.test(name))).toEqual([true, false, false]);
    expect(new RegExp(rowPattern([], files)).test("")).toBe(false);
  });
});
