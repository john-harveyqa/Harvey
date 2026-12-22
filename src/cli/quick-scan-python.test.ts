import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { HealthScorecard } from "../health-scorecard.js";
import { CLI, MECHANICAL_BINARIES_PRESENT, QUICK_SCAN_TEST_TIMEOUT_MS, createQuickScanTestHarness } from "./quick-scan-test-support.js";

const { dirs, run, cleanup } = createQuickScanTestHarness();
afterEach(cleanup);

describe.skipIf(!MECHANICAL_BINARIES_PRESENT)("quick-scan M5 Python evidence (#2156)", () => {
  it.each([
    { shape: "Python product and Python tests", product: true, jsTests: false },
    { shape: "Python product and JS tests", product: true, jsTests: true },
    { shape: "Python tests only", product: false, jsTests: false },
  ])("keeps the assessed population honest for $shape", async ({ product, jsTests }) => {
    const target = mkdtempSync(join(tmpdir(), "harvey-m5-product-population-"));
    dirs.push(target);
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "m5-product-population", private: true }));
    const python = "def work():\n    try:\n        run()\n    except Exception:\n        pass\n";
    if (product) writeFileSync(join(target, "worker.py"), python);
    writeFileSync(join(target, jsTests ? "index.test.ts" : "test_worker.py"), jsTests ? "export const ready = true;\n" : python);
    const jsonOut = join(target, "quick.json");
    const sarifOut = join(target, "quick.sarif");
    await run([CLI, "--dir", target, "--json", "--out", jsonOut, "--sarif-out", sarifOut]);
    const scorecard = (JSON.parse(readFileSync(jsonOut, "utf8")) as { scorecard: HealthScorecard }).scorecard;
    const m5 = scorecard.dimensions.find((row) => row.module === "M5")!;
    const sarif = JSON.parse(readFileSync(sarifOut, "utf8")) as { runs: Array<{ results: Array<{ ruleId: string; message: { text: string } }> }> };
    const m5Results = sarif.runs[0]!.results.filter((result) => result.ruleId.startsWith("M5 — "));
    expect(m5.grade).toBeUndefined();
    expect(m5.score).toBeUndefined();
    expect(scorecard.gradedModules).not.toContain("M5");
    if (product) {
      expect(m5).toMatchObject({ status: "indicator-only", count: 1 });
      expect(m5.scope).toContain("python: 1/1 examined (partial");
      expect(m5.scope).not.toContain("javascript/typescript: 1/1");
      expect(m5.evidence?.examples.map((example) => example.location)).toEqual(["worker.py:4"]);
      expect(m5Results.filter((result) => result.ruleId === "M5 — Python empty/pass exception handler")).toHaveLength(1);
      const assessmentText = m5Results.find((result) => result.ruleId === "M5 — Source coverage partial: python")?.message.text;
      expect(assessmentText).toContain("Identified=1 (");
      expect(assessmentText).toContain("examined=1 (");
    } else {
      expect(m5.status).toBe("not-assessed");
      expect(m5.reason).toContain("No authored product source files");
      expect(m5Results).toHaveLength(0);
    }
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  it.each([
    { shape: "positive Python", python: "def work():\n    try:\n        run()\n    except Exception:\n        pass\n", js: false, count: 1, scorecardCount: 1 },
    { shape: "zero-finding Python", python: "def work():\n    return 42\n", js: false, count: 0, scorecardCount: 0 },
    { shape: "mixed JS/Python", python: "def work():\n    try:\n        run()\n    except Exception:\n        pass\n", js: true, count: 1, scorecardCount: 2 },
  ])("carries $shape assessment through JSON and SARIF", async ({ python, js, count, scorecardCount }) => {
    const target = mkdtempSync(join(tmpdir(), "harvey-m5-python-scorecard-"));
    dirs.push(target);
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "m5-python-evidence", private: true }));
    writeFileSync(join(target, "worker.py"), python);
    if (js) writeFileSync(join(target, "index.ts"), "// TODO fix\nexport const ready = true;\n");
    const jsonOut = join(target, "quick.json");
    const sarifOut = join(target, "quick.sarif");
    await run([CLI, "--dir", target, "--json", "--out", jsonOut, "--sarif-out", sarifOut]);
    const scorecard = (JSON.parse(readFileSync(jsonOut, "utf8")) as { scorecard: HealthScorecard }).scorecard;
    const m5 = scorecard.dimensions.find((row) => row.module === "M5")!;
    const sarif = JSON.parse(readFileSync(sarifOut, "utf8")) as {
      runs: Array<{ results: Array<{ ruleId: string; properties: { location?: string; precisionTier?: string } }> }>;
    };
    const results = sarif.runs[0]!.results;
    const pythonHits = results.filter((result) => result.ruleId === "M5 — Python empty/pass exception handler");
    expect(pythonHits).toHaveLength(count);
    expect(results.some((result) => result.ruleId === "M5 — Source coverage partial: python")).toBe(true);
    expect(m5.count).toBe(scorecardCount);
    expect(m5.evidence?.totalFindings).toBe(scorecardCount);
    expect(m5.evidence?.examples.map((example) => example.location)).toEqual(js ? ["index.ts:1", "worker.py:4"] : count ? ["worker.py:4"] : []);
    expect(m5.scope).toContain("python: 1/1 examined (partial");
    expect(m5.scope).toContain("review-tier");
    if (count) expect(pythonHits[0]!.properties).toMatchObject({ location: "worker.py:4", precisionTier: "review" });
    if (js) {
      expect(m5).toMatchObject({ status: "graded", grade: "F" });
      expect(m5.measure).toContain("(1 in");
      expect(m5.measure).toContain("1 review-tier signal(s) shown separately from the grade");
      expect(m5.scope).toContain("javascript/typescript: 1/1 examined");
    } else {
      expect(m5.status).toBe("indicator-only");
      expect(m5.grade).toBeUndefined();
      expect(m5.score).toBeUndefined();
      expect(scorecard.gradedModules).not.toContain("M5");
    }
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  // GitLab #3206: the real CLI marks a graded M5 partial when a source language has no classifier (a core-not-run row).
  it.each([
    { shape: "a C# file beside TypeScript", cs: true, partial: true },
    { shape: "TypeScript alone", cs: false, partial: false },
  ])("prints and records M5 partial only for $shape", async ({ cs, partial }) => {
    const target = mkdtempSync(join(tmpdir(), "harvey-m5-partial-grade-"));
    dirs.push(target);
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "m5-partial-grade", private: true }));
    writeFileSync(join(target, "index.ts"), "export const ready = true;\n");
    if (cs) writeFileSync(join(target, "Worker.cs"), "namespace A { class B { void M() {} } }\n");
    const jsonOut = join(target, "quick.json");
    await run([CLI, "--dir", target, "--json", "--out", jsonOut]);
    const scorecard = (JSON.parse(readFileSync(jsonOut, "utf8")) as { scorecard: HealthScorecard }).scorecard;
    const m5 = scorecard.dimensions.find((row) => row.module === "M5")!;
    expect(m5).toMatchObject({ status: "graded", grade: "A", score: 100 });
    expect(m5.partial === true).toBe(partial);
    // GitLab#3216: C# also leaves M1's tenant-isolation step unrun, so M1 reads partial beside M5.
    expect(scorecard.partialModules).toEqual(partial ? ["M1", "M5"] : []);
    const m1Reasons = JSON.stringify(scorecard.dimensions.find((row) => row.module === "M1")!.partialReasons ?? []);
    expect(m1Reasons.includes("Tenant isolation not assessed in C#")).toBe(partial);
    const { stdout } = await run([CLI, "--dir", target]);
    const text = stdout.replace(/\s+/g, " ");
    expect(/M5 +Dead code & slop — A \(partial, 100\/100 on the part read\)/.test(text)).toBe(partial);
    expect(text.includes("(partial: M1, M5)")).toBe(partial);
  }, QUICK_SCAN_TEST_TIMEOUT_MS);
});

// GitLab#3200 and GitLab#3216 (operator rulings 2026-12-20), through the real CLI: M4 reads what the duplication engine compared,
// whatever the JS/TS count, and M1 reads partial only for a core step that did not run.
describe.skipIf(!MECHANICAL_BINARIES_PRESENT)("quick-scan scorecard: M4 by what jscpd compared, M1 by its own core rows (GitLab#3200, GitLab#3216)", () => {
  const block = (line: (i: number) => string): string => Array.from({ length: 16 }, (_, i) => line(i)).join("\n") + "\n";
  const PYTHON = block((i) => `    total_${i} = compute(items, ${i}) + offset_${i}`);
  const SQL = block((i) => `insert into totals_${i} (id, amount) values (${i}, ${i} * 3);`);
  const SHELL = block((i) => `export TOTAL_${i}="$(compute_total ${i} --offset ${i})"`);
  const TYPESCRIPT = block((i) => `  const total${i} = compute(items, ${i}) + offset${i};`);
  const scan = async (prefix: string, files: Record<string, string>, git = false): Promise<HealthScorecard> => {
    const target = mkdtempSync(join(tmpdir(), `harvey-${prefix}-`));
    dirs.push(target);
    for (const [name, text] of Object.entries(files)) writeFileSync(join(target, name), text);
    if (git) {
      execFileSync("git", ["init", "-q", target]);
      execFileSync("git", ["-C", target, "add", "-A"]);
      execFileSync("git", ["-C", target, "-c", "user.email=t@example.test", "-c", "user.name=t", "commit", "-q", "-m", "init"]);
    }
    const jsonOut = join(target, "quick.json");
    await run([CLI, "--dir", target, "--json", "--out", jsonOut]);
    return (JSON.parse(readFileSync(jsonOut, "utf8")) as { scorecard: HealthScorecard }).scorecard;
  };
  const dimension = (card: HealthScorecard, module: string) => card.dimensions.find((d) => d.module === module)!;

  it.each<{ shape: string; files: Record<string, string> }>([
    { shape: "Python only", files: { "a.py": `def a(items, offset_0):\n${PYTHON}`, "b.py": `def b(items, offset_0):\n${PYTHON}` } },
    { shape: "SQL only", files: { "a.sql": `-- a\n${SQL}`, "b.sql": `-- b\n${SQL}` } },
    { shape: "shell only", files: { "a.sh": `#!/bin/sh\n${SHELL}`, "b.sh": `#!/bin/sh\n${SHELL}` } },
    { shape: "Go only", files: { "a.go": `package a\nfunc A(items []int) {\n${PYTHON.replaceAll("_", "")}}\n`, "b.go": `package b\nfunc B(items []int) {\n${PYTHON.replaceAll("_", "")}}\n` } },
  ])("grades M4 on a $shape tree with a copied block", async ({ files }) => {
    const m4 = dimension(await scan("m4-other-language", files), "M4");
    expect(m4.status).toBe("graded");
    expect(m4.grade).toBeDefined();
    expect(m4.measure).toMatch(/% duplicated \(\d+ of \d+ comparable lines\)/);
    expect(m4.count).toBeGreaterThan(0);
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  it("reads M4 not assessed on a tree of configuration and data only, saying no code was compared", async () => {
    const lines = (key: string): string => Array.from({ length: 30 }, (_, i) => `${key}${i}: value${i}`).join("\n") + "\n";
    const m4 = dimension(await scan("m4-config-only", { "package.json": JSON.stringify({ name: "cfg", private: true }), "config.yml": lines("key"), "settings.yml": lines("key") }), "M4");
    expect(m4.status).toBe("not-assessed");
    expect(m4.grade).toBeUndefined();
    expect(m4.reason).toContain("compared no code in a programming language");
    expect(m4.reason).not.toMatch(/shell or SQL/);
    // GitLab#3200: the clones the engine found in those files still reach the output, as the row's examples (the same two
    // files are copies of each other), and the reason says they are not a measure of code.
    expect(m4.reason).toMatch(/The \d+ duplicate blocks? it found in those files (is|are) listed below; (it is|they are) not a measure of the duplication of code/);
    expect(m4.evidence?.totalFindings).toBeGreaterThan(0);
    expect(JSON.stringify(m4.evidence?.examples)).toMatch(/\.yml/);
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  it.each<{ shape: string; files: Record<string, string>; git: boolean; partial: boolean }>([
    { shape: "a TypeScript and a C# file", files: { "a.ts": `export function a(items: number[]) {\n${TYPESCRIPT}}\n`, "B.cs": "class B { void M(int[] items) { var x = items.Length; } }\n" }, git: false, partial: true },
    { shape: "a plain folder of TypeScript", files: { "a.ts": `export function a(items: number[]) {\n${TYPESCRIPT}}\n` }, git: false, partial: false },
    { shape: "a git repository of TypeScript", files: { "a.ts": `export function a(items: number[]) {\n${TYPESCRIPT}}\n` }, git: true, partial: false },
  ])("marks M1 partial only for a genuine core step that did not run: $shape", async ({ files, git, partial }) => {
    const card = await scan("m1-partial", files, git);
    const m1 = dimension(card, "M1");
    expect(m1.status).toBe("graded");
    expect(m1.partial === true).toBe(partial);
    expect(card.partialModules.includes("M1")).toBe(partial);
    const reasons = JSON.stringify(m1.partialReasons ?? []);
    if (partial) expect(reasons).toContain("Tenant isolation not assessed in C#");
    // A folder with no history says so as a row that is not assessed in this run, and a repository root runs the pass.
    expect(m1.reason ?? "").not.toMatch(/did not run: git|git refused/);
    if (!git) expect(m1.reason).toContain("no git history was supplied");
    else expect(m1.reason ?? "").not.toContain("no git history was supplied");
    expect(reasons).not.toContain("Git-history secret scan");
  }, QUICK_SCAN_TEST_TIMEOUT_MS);
});
