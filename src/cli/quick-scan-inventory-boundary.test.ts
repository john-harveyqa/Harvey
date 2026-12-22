// The #2132 inventory's scope, unreadable-file and link-out cases, split from quick-scan-inventory.test.ts so no
// heavy:cli shard carries both families (GitLab #2338: the single file hit the 30-minute job limit under load).
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { type Finding } from "../findings.js";
import { CLI, MECHANICAL_BINARIES_PRESENT, QUICK_SCAN_TEST_TIMEOUT_MS, createQuickScanTestHarness } from "./quick-scan-test-support.js";
import { writeFakeJscpdPreload } from "../__tests__/fake-jscpd.js";

const { dirs, run, cleanup } = createQuickScanTestHarness();
afterEach(cleanup);
// GitLab #1681: the invalid-manifest scan passed at 100.2 s against the harness's 110 s default under host load,
// ~9% margin, so it names its own wall budget instead of inheriting one. ASSUMED multiple, not a measured limit:
// ~3x that observation, with the vitest per-test timeout (the `it` below) sitting just above so the child's bound
// fires first. Replace with the CPU-progress bound of MR !176 (GitLab #1395, `cpuBound` in
// quick-scan-test-support.ts) once it merges; until then that is the dependency on this explicit number.
const INVALID_MANIFEST_SCAN_MS = 300_000;
const budgeted = createQuickScanTestHarness({ timeoutMs: INVALID_MANIFEST_SCAN_MS });
afterEach(budgeted.cleanup);

describe.skipIf(!MECHANICAL_BINARIES_PRESENT)("quick-scan CLI — unresolved product inventory (#2132)", () => {
  it.each(["json", "text"])("does not replace an empty tracked M1 scope with untracked pricing discovery (%s)", async (format) => {
    const root = mkdtempSync(join(tmpdir(), "harvey-quick-untracked-population-"));
    dirs.push(root);
    execFileSync("git", ["init", "--quiet", root]);
    const app = join(root, "untracked-app");
    mkdirSync(join(app, "src"), { recursive: true });
    writeFileSync(join(app, "package.json"), JSON.stringify({ name: "untracked-app", private: true }));
    writeFileSync(join(app, "src", "authored.ts"), "export function total(value: number) { return value + 1; }\n");
    expect(execFileSync("git", ["-C", app, "ls-files", "-z"], { encoding: "utf8" })).toBe("");
    const out = join(root, `quick.${format === "json" ? "json" : "txt"}`);
    const sarifOut = join(root, "quick.sarif");
    await run([CLI, "--dir", app, ...(format === "json" ? ["--json"] : []), "--out", out, "--sarif-out", sarifOut]);
    const output = readFileSync(out, "utf8");
    if (format === "json") {
      const report = JSON.parse(output) as {
        grade?: string; score?: number; size: { files: number };
        m1SourcePopulation: { namespace: string; admitted: { files: number; pathsSha256: string }; productJsTs: { files: number; pathsSha256: string } };
        scorecard: { gradedModules: string[]; dimensions: Array<{ module: string; status: string; reason?: string }> };
      };
      const emptyDigest = createHash("sha256").update("[]").digest("hex");
      expect(report.size.files).toBe(1);
      expect(report.m1SourcePopulation).toMatchObject({
        namespace: "mechanical-context/target-relative-posix-paths/v1",
        admitted: { files: 0, pathsSha256: emptyDigest },
        productJsTs: { files: 0, pathsSha256: emptyDigest },
      });
      expect(report.grade).toBeUndefined();
      expect(report.score).toBeUndefined();
      expect(report.scorecard.gradedModules).not.toContain("M1");
      expect(report.scorecard.dimensions.find((row) => row.module === "M1")).toMatchObject({
        status: "not-assessed", reason: expect.stringContaining("Discovery measured 1 JS/TS file(s) for pricing"),
      });
      for (const module of ["M5", "M7", "M8"]) {
        expect(report.scorecard.dimensions.find((row) => row.module === module)?.status).toBe("graded");
      }
      // GitLab#3200: the one-line source file is below the duplication engine's minimum, so it compared nothing.
      expect(report.scorecard.dimensions.find((row) => row.module === "M4")).toMatchObject({
        status: "not-assessed", reason: expect.stringContaining("it compared no file"),
      });
    } else {
      expect(output).toContain("lines of application code across 1 file(s)");
      expect(output).toContain("M1 security & multi-tenant isolation — NOT ASSESSED");
      expect(output).toContain("Mechanical input availability: 0 admitted file(s), 0 product JS/TS file(s)");
      expect(output).toContain("Git-tracked membership");
      expect(output).toContain("Falsifier:");
      expect(output).not.toContain("Hygiene Grade");
      expect(output).not.toContain("No hygiene issues found");
    }
    const sarif = JSON.parse(readFileSync(sarifOut, "utf8")) as { runs: Array<{ properties: { harveyCoverageAbsent: string } }> };
    expect(sarif.runs[0]?.properties.harveyCoverageAbsent).toContain("M1 product-source hygiene was not assessed");
    expect(sarif.runs[0]?.properties.harveyCoverageAbsent).toContain("Git-tracked membership");
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  it.each(["json", "text"])("keeps mechanically admitted product source despite zero pricing files (%s)", async (format) => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quick-pricing-zero-"));
    dirs.push(repo);
    writeFileSync(join(repo, "database.types.ts"), "export function total(value: number) { return value + 1; }\n");
    const out = join(repo, `quick.${format === "json" ? "json" : "txt"}`);
    const sarifOut = join(repo, "quick.sarif");
    await run([CLI, "--dir", repo, ...(format === "json" ? ["--json"] : []), "--out", out, "--sarif-out", sarifOut]);
    const output = readFileSync(out, "utf8");
    if (format === "json") {
      const report = JSON.parse(output) as {
        grade?: string; score?: number; size: { files: number; excludedFiles: number };
        m1SourcePopulation: { admitted: { files: number }; productJsTs: { files: number; pathsSha256: string } };
        scorecard: { gradedModules: string[]; dimensions: Array<{ module: string; status: string; grade?: string; score?: number }> };
      };
      expect(report.size).toMatchObject({ files: 0, excludedFiles: 1 });
      expect(report.m1SourcePopulation).toMatchObject({ admitted: { files: 1 }, productJsTs: { files: 1, pathsSha256: createHash("sha256").update(JSON.stringify(["database.types.ts"])).digest("hex") } });
      expect(report.grade).toBeDefined();
      expect(report.score).toBeDefined();
      expect(report.scorecard.dimensions.find((row) => row.module === "M1")).toMatchObject({ status: "graded", grade: report.grade, score: report.score });
      expect(report.scorecard.gradedModules).toContain("M1");
      for (const module of ["M4", "M7", "M8"]) expect(report.scorecard.dimensions.find((row) => row.module === module)?.status).toBe("not-assessed");
    } else {
      expect(output).toContain("across 0 file(s)");
      expect(output).toContain("Mechanical input availability: 1 admitted file(s), 1 product JS/TS file(s)");
      expect(output).toMatch(/M1\s+Security & multi-tenant isolation — [A-F] \([0-9]+\/100\)/);
      expect(output).not.toContain("M1 security & multi-tenant isolation — NOT ASSESSED");
    }
    const sarif = JSON.parse(readFileSync(sarifOut, "utf8")) as { runs: Array<{ properties: { harveyCoverageAbsent: string } }> };
    expect(sarif.runs[0]?.properties.harveyCoverageAbsent).not.toContain("M1 product-source hygiene was not assessed");
    expect(sarif.runs[0]?.properties.harveyCoverageAbsent).toContain("raw M1 mechanical results");
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  it("classifies actual PII columns in a SQL-only target without an M1 source grade", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quick-sql-only-"));
    dirs.push(repo);
    mkdirSync(join(repo, "supabase", "migrations"), { recursive: true });
    writeFileSync(join(repo, "supabase", "migrations", "0001_profiles.sql"), [
      "CREATE TABLE public.profiles (", "  id uuid PRIMARY KEY,", "  email text NOT NULL", ");", "",
    ].join("\n"));
    const out = join(repo, "quick.json");
    const sarifOut = join(repo, "quick.sarif");
    await run([CLI, "--dir", repo, "--json", "--out", out, "--sarif-out", sarifOut]);
    const report = JSON.parse(readFileSync(out, "utf8")) as {
      grade?: string; score?: number; size: { files: number }; m1SourcePopulation: { productJsTs: { files: number } };
      scorecard: { dimensions: Array<{ module: string; status: string; count?: number; measure?: string; evidence?: { totalFindings: number; examples: Array<{ table?: string; location: string }> } }> };
    };
    expect(report.size.files).toBe(0);
    expect(report.m1SourcePopulation.productJsTs.files).toBe(0);
    expect(report.grade).toBeUndefined();
    expect(report.score).toBeUndefined();
    expect(report.scorecard.dimensions.find((row) => row.module === "M1")?.status).toBe("not-assessed");
    const m10 = report.scorecard.dimensions.find((row) => row.module === "M10")!;
    expect(m10).toMatchObject({ status: "risk-band", count: 1, measure: "1 table(s) holding 1 classified PII/PHI/PCI column(s)" });
    expect(m10.evidence?.totalFindings).toBe(1);
    expect(JSON.stringify(m10.evidence)).toContain("profiles");
    const sarif = JSON.parse(readFileSync(sarifOut, "utf8")) as { runs: Array<{ properties: { harveyCoverageAbsent: string } }> };
    expect(sarif.runs[0]?.properties.harveyCoverageAbsent).toContain("data-exposure rating for M10");
    expect(sarif.runs[0]?.properties.harveyCoverageAbsent).toContain("M1 product-source hygiene was not assessed");
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  // GitLab #1681: a root package.json that is not valid JSON used to throw out of
  // `new MechanicalScanContext` (sbom.ts manifestComponents) and abort the whole scan.
  // Wrong-shaped manifests (null, string sections) are covered in-process by malformed-target-manifests.test.ts.
  it("completes the real quick-scan and discloses a syntactically invalid root manifest in JSON and SARIF", async () => {
    const manifest = '{ "name": "broken", ';
    const repo = mkdtempSync(join(tmpdir(), "harvey-quick-invalid-manifest-"));
    dirs.push(repo);
    mkdirSync(join(repo, "src"), { recursive: true });
    writeFileSync(join(repo, "package.json"), manifest);
    writeFileSync(join(repo, "src", "main.ts"), "export const main = 1;\n");
    const jsonOut = join(repo, "quick.json");
    const sarifOut = join(repo, "quick.sarif");
    await budgeted.run([CLI, "--dir", repo, "--json", "--out", jsonOut, "--sarif-out", sarifOut]);
    const disclosure = "manifest is not valid JSON, dependencies not read";
    const report = JSON.parse(readFileSync(jsonOut, "utf8")) as { informational?: Finding[] };
    expect(report.informational?.find((finding) => finding.id === "DEP-OSV-00")?.title).toContain(disclosure);
    expect(readFileSync(sarifOut, "utf8")).toContain(disclosure);
    expect(readFileSync(sarifOut, "utf8")).toContain("DEP-OSV-00");
  }, INVALID_MANIFEST_SCAN_MS + 30_000);

  // GitLab #1800: one unreadable tracked file aborted the scope copy with EACCES and the whole scan with it.
  // Root reads mode-000 files, so the case is skipped there; CI runs as `node`.
  it.skipIf(process.getuid?.() === 0)("completes the real quick-scan over a mode-000 tracked file and carries M1-UNREAD-00 in the raw findings", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quick-unreadable-"));
    dirs.push(repo);
    mkdirSync(join(repo, "src"), { recursive: true });
    mkdirSync(join(repo, "db"), { recursive: true });
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "x", version: "1.0.0" }));
    writeFileSync(join(repo, "src", "main.ts"), "export const main = 1;\n");
    writeFileSync(join(repo, "db", "schema.sql"), "create table t (id int);\n");
    const gitIn = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", ...args], { cwd: repo, stdio: "ignore" });
    gitIn("init", "-q");
    gitIn("add", ".");
    gitIn("commit", "-qm", "fixture");
    chmodSync(join(repo, "db", "schema.sql"), 0);
    const jsonOut = join(repo, "quick.json");
    const findingsOut = join(repo, "raw.json");
    await run([CLI, "--dir", repo, "--json", "--out", jsonOut, "--findings-out", findingsOut]);
    const raw = JSON.parse(readFileSync(findingsOut, "utf8")) as Finding[];
    expect(raw.find((finding) => finding.id === "M1-UNREAD-00")?.evidence).toContain("db/schema.sql");
    expect(raw.length).toBeGreaterThan(1);
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  // GitLab #2218: the mechanical scan completed over these since #2152, but quick-scan's report passes (size, the
  // scorecard's source loads, framework, schema, duplication) then read the original target and ended the scan with
  // EACCES on a mode-000 tsconfig.json, directory or file (MEASURED on 74c32620e: exit 1 for each shape). An untracked
  // directory in a Git checkout, which the scope copy never sees, ended it the same way after the first fix.
  it.skipIf(process.getuid?.() === 0).each([
    { label: "a Git target", git: true },
    { label: "a non-Git target", git: false },
  ])("completes the real quick-scan over a mode-000 tsconfig.json, file and directory in $label and names each in one M1-UNREAD-00", async ({ git }) => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quick-unreadable-shapes-"));
    dirs.push(repo);
    const body = (name: string) => `export function ${name}(a: number, b: number): number {\n  let total = 0;\n  for (let i = 0; i < b; i++) {\n    if (i % 2 === 0) total += a * i;\n    else total -= i;\n  }\n  return total;\n}\n`;
    mkdirSync(join(repo, "src"), { recursive: true });
    mkdirSync(join(repo, "locked"), { recursive: true });
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "x", version: "1.0.0", scripts: { test: "vitest" } }));
    writeFileSync(join(repo, "tsconfig.json"), JSON.stringify({ compilerOptions: { outDir: "dist" } }));
    writeFileSync(join(repo, "src", "main.ts"), body("main"));
    writeFileSync(join(repo, "src", "secret.ts"), body("secret"));
    writeFileSync(join(repo, "locked", "hidden.ts"), body("hidden"));
    // GitLab !348 348-R1-2: the locked directory again, through an in-target directory link the passes follow.
    symlinkSync("../locked", join(repo, "src", "lib"));
    const locked = [join(repo, "tsconfig.json"), join(repo, "src", "secret.ts"), join(repo, "locked")];
    if (git) {
      const gitIn = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", ...args], { cwd: repo, stdio: "ignore" });
      gitIn("init", "-q");
      gitIn("add", ".");
      gitIn("commit", "-qm", "fixture");
      // Untracked, so only the report passes would walk it.
      mkdirSync(join(repo, "pgdata"));
      writeFileSync(join(repo, "pgdata", "volume.ts"), body("volume"));
      locked.push(join(repo, "pgdata"));
    }
    for (const path of locked) chmodSync(path, 0);
    const jsonOut = join(repo, "quick.json");
    const findingsOut = join(repo, "raw.json");
    try {
      await run([CLI, "--dir", repo, "--json", "--out", jsonOut, "--findings-out", findingsOut]);
    } finally {
      for (const path of locked) chmodSync(path, 0o755);
    }
    const raw = JSON.parse(readFileSync(findingsOut, "utf8")) as Finding[];
    const rows = raw.filter((finding) => finding.id === "M1-UNREAD-00");
    expect(rows).toHaveLength(1);
    const evidence = rows[0]!.evidence;
    expect(evidence).toContain("tsconfig.json (its compiler options");
    expect(evidence).toContain("src/secret.ts");
    // A Git target's copy names the tracked file beneath the directory; a non-Git one names the directory.
    expect(evidence).toContain(git ? "locked/hidden.ts" : "locked/ (a directory the audit was not permitted to list or search");
    if (git) expect(evidence).toContain("pgdata/ (a directory");
    expect(evidence).toContain("src/lib/ (a directory");
    const report = JSON.parse(readFileSync(jsonOut, "utf8")) as { scorecard: { dimensions: Array<{ module: string; status: string; scope: string }> } };
    expect(report.scorecard.dimensions.map((row) => row.module)).toEqual(["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "M9", "M10"]);
    for (const module of ["M5", "M7", "M9"]) {
      const row = report.scorecard.dimensions.find((dimension) => dimension.module === module)!;
      expect(row.status, module).toBe("graded");
      // The client's own report names what no row read, not only the raw feed.
      expect(row.scope, module).toContain("src/secret.ts");
    }
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  const distinct = (name: string, factor: number) => `export function ${name}(a: number): number {\n  let total = ${factor};\n  for (let i = 0; i < a; i++) {\n    total += i * ${factor};\n  }\n  return total;\n}\n`;
  function writeSources(repo: string, files: Record<string, string>): void {
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, path)), { recursive: true });
      writeFileSync(join(repo, path), text);
    }
  }
  type Row = { module: string; status: string; measure?: string; reason?: string; scope: string };
  const scorecardRows = (out: string): Row[] => (JSON.parse(readFileSync(out, "utf8")) as { scorecard: { dimensions: Row[] } }).scorecard.dimensions;

  // GitLab #2254: a link out of the target was named only in M4's not-graded reason, which it also caused, and M5, M7
  // and M9 graded with no word that a file was left out. The outside file is a copy of src/main.ts, so a scan that
  // followed the link would count 7 more comparable lines and a clone.
  it("grades M4 over a target with a link out and a file the identity contract refuses, and every assessed row names both", async () => {
    const outside = mkdtempSync(join(tmpdir(), "harvey-quick-link-outside-"));
    const repo = mkdtempSync(join(tmpdir(), "harvey-quick-link-"));
    dirs.push(outside, repo);
    writeSources(outside, { "clone.ts": distinct("main", 3) });
    writeSources(repo, {
      "package.json": JSON.stringify({ name: "x", version: "1.0.0", scripts: { test: "vitest" } }),
      "src/main.ts": distinct("main", 3),
      "src/other.ts": distinct("other", 5),
      "src/third.ts": distinct("third", 7),
      "notes\u0001.txt": "a file whose name holds a control character\n",
    });
    symlinkSync(join(outside, "clone.ts"), join(repo, "src", "linked.ts"));
    const out = join(repo, "quick.json");
    const findingsOut = join(repo, "raw.json");
    await run([CLI, "--dir", repo, "--json", "--out", out, "--findings-out", findingsOut]);
    const raw = JSON.parse(readFileSync(findingsOut, "utf8")) as Finding[];
    expect(raw.filter((finding) => finding.id === "M1-ALIAS-00").map((finding) => finding.evidence).join("\n")).toContain("src/linked.ts");
    expect(raw.find((finding) => finding.id === "M1-PATH-00")?.evidence).toContain("notes%01.txt");
    const rows = scorecardRows(out);
    expect(rows.find((row) => row.module === "M4")).toMatchObject({ status: "graded", measure: expect.stringContaining("of 21 comparable lines") });
    for (const row of rows.filter((candidate) => candidate.status !== "not-assessed")) {
      expect(row.scope, row.module).toContain("(src/linked.ts); M1-ALIAS-00 names each");
      expect(row.scope, row.module).toContain("(notes%01.txt); M1-PATH-00 names each");
    }
    for (const row of rows) expect(JSON.stringify(row), row.module).not.toContain(outside);
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  // The link is a configuration file the audit would have applied, so what it declares is unseen and M4 stays ungraded.
  it("keeps M4 not graded over a link out that is a configuration file", async () => {
    const outside = mkdtempSync(join(tmpdir(), "harvey-quick-link-config-outside-"));
    const repo = mkdtempSync(join(tmpdir(), "harvey-quick-link-config-"));
    dirs.push(outside, repo);
    writeSources(outside, { "tsconfig.json": JSON.stringify({ compilerOptions: { outDir: "dist" } }) });
    writeSources(repo, {
      "package.json": JSON.stringify({ name: "x", version: "1.0.0" }),
      "src/main.ts": distinct("main", 3),
      "src/other.ts": distinct("other", 5),
    });
    symlinkSync(join(outside, "tsconfig.json"), join(repo, "tsconfig.json"));
    const out = join(repo, "quick.json");
    await run([CLI, "--dir", repo, "--json", "--out", out]);
    expect(scorecardRows(out).find((row) => row.module === "M4")).toMatchObject({ status: "not-assessed", reason: expect.stringContaining("tsconfig.json") });
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  // GitLab #2253: jscpd fails and prints a command line holding the operator's paths.
  it("names no path of the operator's machine in M4's reason when jscpd exits non-zero", async () => {
    const fixture = mkdtempSync(join(tmpdir(), "harvey-quick-jscpd-failure-"));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    writeSources(repo, {
      "package.json": JSON.stringify({ name: "x", version: "1.0.0" }),
      "src/main.ts": distinct("main", 3),
      "src/other.ts": distinct("other", 5),
    });
    const executable = join(fixture, "jscpd.cjs");
    writeFileSync(executable, `process.stderr.write("jscpd failed in " + process.cwd() + ": " + process.argv.slice(1).join(" ") + "\\n");process.exitCode = 7;
`);
    const preload = join(fixture, "native-jscpd.cjs");
    writeFakeJscpdPreload(preload, executable);
    const out = join(fixture, "quick.json");
    const { stderr } = await run(["--require", preload, CLI, "--dir", repo, "--json", "--out", out]);
    // 361-R1-4: the operator's log keeps jscpd's own output, the client's scorecard does not.
    expect(stderr).toContain("jscpd's own output: jscpd failed in ");
    expect(stderr).toContain(realpathSync(repo));
    const m4 = scorecardRows(out).find((row) => row.module === "M4")!;
    expect(m4.status).toBe("not-assessed");
    expect(m4.reason).toContain("the jscpd duplication engine exited with status 7");
    for (const operatorPath of [fixture, realpathSync(fixture), dirname(dirname(dirname(CLI)))]) expect(readFileSync(out, "utf8")).not.toContain(operatorPath);
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  // 361-R1-1: jscpd reads the target's .gitignore through a link, so the outside file would decide which client files are
  // compared (MEASURED by the reviewer: 48.33% without the link, 0% with it). M4 stays not assessed.
  it("keeps M4 not graded over a root .gitignore that is a link out of the target", async () => {
    const outside = mkdtempSync(join(tmpdir(), "harvey-quick-gitignore-outside-"));
    const repo = mkdtempSync(join(tmpdir(), "harvey-quick-gitignore-"));
    dirs.push(outside, repo);
    writeSources(outside, { "gi": "src/b.ts\n" });
    const same = distinct("same", 3);
    writeSources(repo, {
      "package.json": JSON.stringify({ name: "x", version: "1.0.0" }),
      "src/a.ts": same,
      "src/b.ts": same,
      "src/c.ts": distinct("c", 9),
    });
    symlinkSync(join(outside, "gi"), join(repo, ".gitignore"));
    const out = join(repo, "quick.json");
    await run([CLI, "--dir", repo, "--json", "--out", out]);
    const m4 = scorecardRows(out).find((row) => row.module === "M4")!;
    expect(m4.status).toBe("not-assessed");
    expect(m4.reason).toContain(".gitignore");
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  // 361-R1-3: the refusal sentence reaches the scorecard whole for entries that look like paths or hold braces.
  it.each(["!/generated/**", "!src/{a,b}/keep.ts"])("delivers the refusal of the ignore entry %s whole to the M4 row", async (entry) => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quick-refusal-"));
    dirs.push(repo);
    writeSources(repo, {
      "package.json": JSON.stringify({ name: "x", version: "1.0.0" }),
      ".jscpd.json": JSON.stringify({ ignore: [entry] }),
      "src/main.ts": distinct("main", 3),
      "src/other.ts": distinct("other", 5),
    });
    const out = join(repo, "quick.json");
    await run([CLI, "--dir", repo, "--json", "--out", out]);
    const m4 = scorecardRows(out).find((row) => row.module === "M4")!;
    expect(m4.status).toBe("not-assessed");
    expect(m4.reason).toContain(`the jscpd ignore entry ${JSON.stringify(entry)} starts with "!"`);
    expect(m4.reason).toContain("list the paths to exclude instead");
    expect(m4.reason).not.toContain("detail withheld");
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  // GitLab #2265: a negated client ignore entry is refused in words, and the other modules are graded as before.
  it("discloses M4 as not assessed with a readable reason for a negated .jscpd.json ignore entry", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quick-negation-"));
    dirs.push(repo);
    writeSources(repo, {
      "package.json": JSON.stringify({ name: "x", version: "1.0.0" }),
      ".jscpd.json": JSON.stringify({ ignore: ["!src/**"] }),
      "src/main.ts": distinct("main", 3),
      "src/other.ts": distinct("other", 5),
      "src/third.ts": distinct("third", 7),
    });
    const out = join(repo, "quick.json");
    await run([CLI, "--dir", repo, "--json", "--out", out]);
    const rows = scorecardRows(out);
    expect(rows.find((row) => row.module === "M4")).toMatchObject({ status: "not-assessed", reason: expect.stringContaining('the jscpd ignore entry "!src/**" starts with "!"') });
    expect(rows.find((row) => row.module === "M5")?.status).toBe("graded");
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  // GitLab #2316: a client `pattern` made jscpd read the operator's sibling folder. MEASURED on main: the scorecard graded M4
  // F on the sibling's files and named ../operator-sibling/secret/one.ts. The marker is made up.
  const MARKER = "fake-other-client-value-q7z";
  function siblingTarget(settings: Record<string, unknown>): { fixture: string; repo: string; outside: string } {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quick-2316-")));
    dirs.push(fixture);
    const repo = join(fixture, "target");
    const outside = join(fixture, "operator-sibling");
    // 14 lines, over M4's 10-line floor, so a scan that read the sibling names its files and quotes this code.
    const marked = `export function siblingSecret(input: string): string {
  const token = "${MARKER}";
  const parts = input.split(",").map((part) => part.trim());
  const joined = parts.filter((part) => part.length > 0).join("|");
  const prefixed = \`\${token}:\${joined}\`;
  const reversed = prefixed.split("").reverse().join("");
  const counted = parts.reduce((total, part) => total + part.length, 0);
  const padded = reversed.padStart(counted + reversed.length, "*");
  const trimmed = padded.slice(0, 120);
  const lowered = trimmed.toLowerCase();
  const uppered = lowered.toUpperCase();
  const suffixed = \`\${uppered}#\${counted}\`;
  return suffixed + String(parts.length);
}
`;
    writeSources(outside, { "secret/one.ts": marked, "secret/two.ts": marked });
    writeSources(repo, {
      "package.json": JSON.stringify({ name: "x", version: "1.0.0" }),
      ".jscpd.json": JSON.stringify(settings),
      "src/main.ts": distinct("main", 3),
      "src/copy.ts": distinct("main", 3),
      "src/other.ts": distinct("other", 5),
    });
    return { fixture, repo, outside };
  }

  it("refuses a .jscpd.json pattern that leaves the target, and the sibling's path and code reach no artifact", async () => {
    const { fixture, repo, outside } = siblingTarget({ pattern: "../operator-sibling/**/*" });
    const json = join(fixture, "quick.json");
    const raw = join(fixture, "raw.json");
    const text = join(fixture, "quick.txt");
    await run([CLI, "--dir", repo, "--json", "--out", json, "--findings-out", raw]);
    await run([CLI, "--dir", repo, "--out", text]);
    for (const artifact of [json, raw, text]) {
      // The refusal quotes the client's own pattern; the sibling's files, code and absolute path appear nowhere.
      for (const leaked of ["operator-sibling/secret", "one.ts", MARKER, outside]) expect(readFileSync(artifact, "utf8"), artifact).not.toContain(leaked);
    }
    const sentence = 'the jscpd pattern "../operator-sibling/**/*" holds "..", which this scan does not apply, so the duplication pass was not run; write it relative to the project root, or remove it, in .jscpd.json (or the jscpd key of package.json)';
    expect(scorecardRows(json).find((row) => row.module === "M4")).toMatchObject({ status: "not-assessed", reason: expect.stringContaining(sentence) });
    expect(readFileSync(text, "utf8").replace(/\s+/g, " ")).toContain(sentence);
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  it("grades M4 over the target and names the jscpd settings it did not apply in the row", async () => {
    const { fixture, repo } = siblingTarget({ reporters: ["html"], threshold: 1, output: "../outside-report", store: "../../payload" });
    const json = join(fixture, "quick.json");
    await run([CLI, "--dir", repo, "--json", "--out", json]);
    const m4 = scorecardRows(json).find((row) => row.module === "M4")!;
    expect(m4.status).toBe("graded");
    expect(m4.scope).toContain('this scan did not apply: "output", "reporters", "store", "threshold".');
    expect(existsSync(join(fixture, "outside-report"))).toBe(false);
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  // GitLab #2618: a directory link to an outside folder holding a mode-000 entry ended the scan with EACCES from inside
  // that folder (MEASURED on 93d96a209: exit 1, no output). It now finishes and M1-ALIAS-00 names each link, to the report.
  it.skipIf(process.getuid?.() === 0)("finishes on a tree linking to an outside folder with an unreadable entry and names each link in the free report", async () => {
    const parent = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quick-links-out-")));
    dirs.push(parent);
    const body = (name: string) => `export function ${name}(a: number): number {\n  return a + 1;\n}\n`;
    const put = (path: string, text: string) => {
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, text);
    };
    const repo = join(parent, "app");
    put(join(repo, "package.json"), JSON.stringify({ name: "x", version: "1.0.0" }));
    put(join(repo, "src", "main.ts"), body("main"));
    put(join(parent, "outside", "canary.ts"), body("canaryOutside"));
    put(join(parent, "outside", "locked", "hidden.ts"), body("hiddenOutside"));
    // The schema reader's own placement: a link out inside supabase/migrations (GitLab #2618, fix round 1).
    put(join(repo, "supabase", "migrations", "001.sql"), "create table t (id int);\n");
    symlinkSync(join(parent, "outside"), join(repo, "supabase", "migrations", "linked"));
    // The same, one level up: a second tree whose supabase/migrations is itself the link out.
    const second = join(parent, "app2");
    put(join(second, "package.json"), JSON.stringify({ name: "y", version: "1.0.0" }));
    put(join(second, "src", "main.ts"), body("main"));
    mkdirSync(join(second, "supabase"), { recursive: true });
    symlinkSync(join(parent, "outside"), join(second, "supabase", "migrations"));
    symlinkSync(join(parent, "outside"), join(repo, "src", "out"));
    symlinkSync(join(parent, "outside", "canary.ts"), join(repo, "src", "out.ts"));
    chmodSync(join(parent, "outside", "locked"), 0);
    const secondFindings = join(parent, "raw2.json");
    const jsonOut = join(parent, "quick.json");
    const textOut = join(parent, "quick.txt");
    const findingsOut = join(parent, "raw.json");
    try {
      await run([CLI, "--dir", repo, "--json", "--out", jsonOut, "--findings-out", findingsOut]);
      await run([CLI, "--dir", repo, "--out", textOut]);
      await run([CLI, "--dir", second, "--json", "--out", join(parent, "quick2.json"), "--findings-out", secondFindings]);
    } finally {
      chmodSync(join(parent, "outside", "locked"), 0o755);
    }
    const alias = (JSON.parse(readFileSync(findingsOut, "utf8")) as Finding[]).find((finding) => finding.id === "M1-ALIAS-00");
    expect(alias?.evidence).toContain("src/out (Source alias src/out resolves outside the selected source tree");
    expect(alias?.evidence).toContain("supabase/migrations/linked (Source alias supabase/migrations/linked resolves outside the selected source tree");
    expect(alias?.evidence).toContain("src/out.ts (Source alias src/out.ts resolves outside the selected source tree");
    expect((JSON.parse(readFileSync(jsonOut, "utf8")) as { size: { files: number } }).size.files).toBe(1);
    const alias2 = (JSON.parse(readFileSync(secondFindings, "utf8")) as Finding[]).find((finding) => finding.id === "M1-ALIAS-00");
    expect(alias2?.evidence).toContain("supabase/migrations (Source alias supabase/migrations resolves outside the selected source tree");
    const text = readFileSync(textOut, "utf8");
    expect(text).toContain("M1-ALIAS-00");
    expect(text).toContain("src/out");
    for (const out of [text, readFileSync(jsonOut, "utf8")]) {
      expect(out).not.toContain(parent);
      expect(out).not.toContain("canaryOutside");
    }
  }, QUICK_SCAN_TEST_TIMEOUT_MS);
});
