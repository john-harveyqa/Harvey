import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { AUDIT_RUNNERS } from "../audit-runners.js";
import { runAudit } from "../audit-runner.js";
import { assembleEngagementDocument } from "../audit-report.js";
import { conservationLedger } from "../conservation-ledger.js";
import { type Finding, type FindingsDocument, validateFindings } from "../findings.js";
import { toSarif } from "../sarif.js";
import { renderReport } from "../../report-template/render.mjs";
import { CLI, MECHANICAL_BINARIES_PRESENT, QUICK_SCAN_TEST_TIMEOUT_MS, createQuickScanTestHarness } from "./quick-scan-test-support.js";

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
  it("inherits root stores and output directories for a direct workspace target", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-quick-workspace-inventory-"));
    dirs.push(root);
    const app = join(root, "apps/web");
    const write = (base: string, path: string, text: string) => {
      const full = join(base, path);
      mkdirSync(dirname(full), { recursive: true });
      writeFileSync(full, text);
    };
    write(root, "package.json", JSON.stringify({ name: "root", private: true, packageManager: "pnpm@9.0.0", workspaces: ["apps/*"] }));
    write(root, "pnpm-workspace.yaml", "packages:\n  - apps/*\n");
    write(root, ".npmrc", "store-dir=apps/web/package-cache\n");
    write(root, "tsconfig.json", JSON.stringify({ compilerOptions: { outDir: "apps/web/compiled" } }));
    write(app, "package.json", JSON.stringify({ name: "web", private: true }));
    for (const path of ["src/index.ts", "src/live.ts", "src/app/reports/authored.ts", "src/app/dist/authored.ts"]) {
      write(app, path, "export const authored = true;\n");
    }
    for (const path of [".pnpm-store/v3/pkg/dead.ts", "package-cache/v3/pkg/dead.ts", "compiled/dead.ts"]) {
      write(app, path, "export const generated = true;\n");
    }

    const out = join(app, "quick.json");
    const sarifOut = join(root, "quick.sarif");
    await run([CLI, "--dir", app, "--json", "--out", out, "--sarif-out", sarifOut]);
    const report = JSON.parse(readFileSync(out, "utf8")) as {
      size: { files: number; excludedFiles: number };
      m1SourcePopulation: { productJsTs: { files: number; pathsSha256: string } };
      scorecard: { dimensions: Array<{ module: string; measure?: string }> };
    };
    expect(report.size).toMatchObject({ files: 4, excludedFiles: 3 });
    expect(report.m1SourcePopulation.productJsTs.files).toBe(4);
    expect(report.scorecard.dimensions.find((row) => row.module === "M8")?.measure).toContain("across 5 source file(s)");
    const sarif = JSON.parse(readFileSync(sarifOut, "utf8")) as { runs: Array<{ properties: { harveyCoverageAbsent: string } }> };
    expect(sarif.runs[0]?.properties.harveyCoverageAbsent).toContain("Mechanical input availability:");
    expect(sarif.runs[0]?.properties.harveyCoverageAbsent).toContain(report.m1SourcePopulation.productJsTs.pathsSha256);
    expect(sarif.runs[0]?.properties.harveyCoverageAbsent).toContain("Provenance:");
    expect(sarif.runs[0]?.properties.harveyCoverageAbsent).toContain("Falsifier:");
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  it("discloses an ungraded M7 with its reason in JSON, text and SARIF for a tests-only target (#1372)", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quick-tests-only-m7-"));
    dirs.push(repo);
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "tests-only", version: "1.0.0" }));
    mkdirSync(join(repo, "src"), { recursive: true });
    for (const n of [1, 2]) {
      writeFileSync(join(repo, `src/a${n}.test.ts`), `import { it, expect } from "vitest";\nit("a${n}", () => { expect(${n}).toBe(${n}); });\n`);
    }
    execFileSync("git", ["init", "-q"], { cwd: repo });
    execFileSync("git", ["add", "-A"], { cwd: repo });
    execFileSync("git", ["-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "init"], { cwd: repo });

    const outDir = mkdtempSync(join(tmpdir(), "harvey-quick-tests-only-out-"));
    dirs.push(outDir);
    const out = join(outDir, "quick.json");
    const sarifOut = join(outDir, "quick.sarif");
    await run([CLI, "--dir", repo, "--json", "--out", out, "--sarif-out", sarifOut]);
    const report = JSON.parse(readFileSync(out, "utf8")) as {
      scorecard: { dimensions: Array<{ module: string; status: string; band?: string; score?: number; reason?: string }> };
    };
    const m7 = report.scorecard.dimensions.find((row) => row.module === "M7");
    expect(m7?.status).toBe("not-assessed");
    expect(m7?.score).toBeUndefined();
    expect(m7?.band).toBeUndefined();
    expect(m7?.reason).toContain("examined 0 product source files");
    expect(m7?.reason).toContain("Provenance:");
    expect(m7?.reason).toContain("Falsifier:");

    const sarif = JSON.parse(readFileSync(sarifOut, "utf8")) as { runs: Array<{ properties: { harveyCoverageAbsent: string } }> };
    const scope = sarif.runs[0]?.properties.harveyCoverageAbsent ?? "";
    expect(scope).toContain("M7: M7 examined 0 product source files");
    expect(scope).toContain("Falsifier: add one authored, non-test JS/TS source file");

    const { stdout: text } = await run([CLI, "--dir", repo]);
    expect(text).toMatch(/M7\s+Performance \(source\) — NOT ASSESSED by this scan/);
    expect(text).toContain("M7 examined 0 product source files");
  }, 240000);

  it.each(["json", "text"])("keeps the full authored population but does not grade M4 through an unresolved Vite output (%s)", async (format) => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quick-unresolved-inventory-"));
    dirs.push(repo);
    const write = (path: string, text: string) => {
      const full = join(repo, path);
      mkdirSync(dirname(full), { recursive: true });
      writeFileSync(full, text);
    };
    const cloned = [
      "export function summarizeOrder(order: { items: { price: number; qty: number }[]; tax: number }) {",
      "  let subtotal = 0;",
      "  for (const item of order.items) subtotal += item.price * item.qty;",
      "  const taxAmount = subtotal * order.tax;",
      "  return { subtotal, taxAmount, total: subtotal + taxAmount };",
      "}",
      "",
    ].join("\n");
    write("package.json", JSON.stringify({ name: "dynamic-vite-output", private: true }));
    write("vite.config.ts", "const output = 'compiled'; export default { build: { outDir: output } };\n");
    write("compiled/a.ts", cloned);
    write("dist/authored.ts", cloned);
    write("src/one.ts", cloned);
    write("src/two.ts", cloned);
    if (format === "json") {
      const out = join(repo, "quick.json");
  
      await run([CLI, "--dir", repo, "--json", "--out", out]);
      const report = JSON.parse(readFileSync(out, "utf8")) as {
        size: { files: number };
        scorecard: { dimensions: Array<{ module: string; status: string; reason?: string }> };
      };
      expect(report.size.files).toBe(5);
      expect(report.scorecard.dimensions.find((row) => row.module === "M4")).toMatchObject({
        status: "not-assessed",
        reason: expect.stringContaining("vite.config.ts: configuration output paths are unresolved"),
      });

    } else {
      const renderedOut = join(repo, "quick.txt");
      await run([CLI, "--dir", repo, "--out", renderedOut]);
      const rendered = readFileSync(renderedOut, "utf8");
      expect(rendered).toContain("M4   Duplication — NOT ASSESSED by this scan");
      expect(rendered).toContain("Product-source configuration is unresolved");
      expect(rendered).toContain("Vite build.outDir is not a static string");
      expect(rendered).toContain("Mechanical input availability:");
      expect(rendered).toContain("mechanical-context/target-relative-posix-paths/v1");
      expect(rendered).toContain("Provenance:");
      expect(rendered).toContain("Falsifier:");
    }
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  it.each(["json", "text"])("does not grade a configured whole-output workspace with zero inspected product source (%s)", async (format) => {
    const root = mkdtempSync(join(tmpdir(), "harvey-quick-whole-output-"));
    dirs.push(root);
    const app = join(root, "apps/web");
    const write = (base: string, path: string, text: string) => {
      const full = join(base, path);
      mkdirSync(dirname(full), { recursive: true });
      writeFileSync(full, text);
    };
    write(root, "package.json", JSON.stringify({ private: true, workspaces: ["apps/*"] }));
    write(root, "tsconfig.json", JSON.stringify({ compilerOptions: { outDir: "apps" } }));
    write(app, "package.json", JSON.stringify({ name: "generated", private: true }));
    for (const path of ["auth-one.ts", "auth-two.ts", "plain-one.ts", "plain-two.ts"]) {
      write(app, path, `export const ${path.replace(/\W/g, "_")} = true;\n`);
    }

    if (format === "json") {
      const jsonOut = join(root, "quick.json");
      const sarifOut = join(root, "quick.sarif");
      await run([CLI, "--dir", app, "--json", "--out", jsonOut, "--sarif-out", sarifOut]);
      const report = JSON.parse(readFileSync(jsonOut, "utf8")) as {
        grade?: string;
        score?: number;
        gradeScope: string;
        riskDisclosure: string;
        size: { files: number; excludedFiles: number };
        scorecard: { grade?: string; score?: number; dimensions: Array<{ module: string; status: string; reason?: string }> };
      };
      expect(report.size).toMatchObject({ files: 0, excludedFiles: 4 });
      expect(report.grade).toBeUndefined();
      expect(report.score).toBeUndefined();
      expect(report.gradeScope).toContain("NOT ASSESSED");
      expect(report.riskDisclosure).toContain("No M1 hygiene grade was assigned");
      expect(report.riskDisclosure).not.toContain("This grade covers");
      expect(report.scorecard.grade).toBeUndefined();
      expect(report.scorecard.score).toBeUndefined();
      expect(report.scorecard.dimensions.find((row) => row.module === "M1")).toMatchObject({
        status: "not-assessed",
        reason: expect.stringContaining("No JS/TS product source was inspected"),
      });
      expect(report.scorecard.dimensions.find((row) => row.module === "M4")).toMatchObject({
        status: "not-assessed",
        reason: expect.stringMatching(/All 4 discovered JS\/TS source file.*\. \(TypeScript compiler output declared by tsconfig\.json\)/),
      });
      const sarif = JSON.parse(readFileSync(sarifOut, "utf8")) as { runs: Array<{ properties: { harveyCoverageAbsent: string } }> };
      expect(sarif.runs[0]?.properties.harveyCoverageAbsent).toContain("M1 product-source hygiene was not assessed");
      expect(sarif.runs[0]?.properties.harveyCoverageAbsent).toContain("TypeScript compiler output declared by tsconfig.json");
      expect(sarif.runs[0]?.properties.harveyCoverageAbsent).not.toContain("also graded");

    } else {
      const textOut = join(root, "quick.txt");
      await run([CLI, "--dir", app, "--out", textOut]);
      const rendered = readFileSync(textOut, "utf8");
      expect(rendered).toContain("Codebase Health NOT ASSESSED");
      expect(rendered).toContain("M4   Duplication — NOT ASSESSED by this scan");
      expect(rendered).toContain("TypeScript compiler output declared by tsconfig.json");
      expect(rendered).not.toContain("M4   Duplication — A");
      expect(rendered).not.toContain("M1 security & multi-tenant isolation — Hygiene Grade A");
    }
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  it.each(["json", "text"])("does not grade a genuinely empty target and explains the missing source (%s)", async (format) => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quick-empty-target-"));
    dirs.push(repo);
    if (format === "json") {
      const out = join(repo, "quick.json");
      const sarifOut = join(repo, "quick.sarif");
      await run([CLI, "--dir", repo, "--json", "--out", out, "--sarif-out", sarifOut]);
      const report = JSON.parse(readFileSync(out, "utf8")) as {
        grade?: string; score?: number; gradeScope: string; riskDisclosure: string;
        size: { files: number; excludedFiles: number };
        scorecard: { grade?: string; score?: number; dimensions: Array<{ module: string; status: string; reason?: string }> };
      };
      expect(report.size).toMatchObject({ files: 0, excludedFiles: 0 });
      expect(report.grade).toBeUndefined();
      expect(report.score).toBeUndefined();
      expect(report.scorecard.grade).toBeUndefined();
      expect(report.scorecard.score).toBeUndefined();
      expect(report.gradeScope).toContain("No JS/TS product source was available");
      expect(report.riskDisclosure).toContain("No M1 hygiene grade was assigned");
      expect(report.riskDisclosure).not.toContain("excluded every discovered");
      const m1 = report.scorecard.dimensions.find((row) => row.module === "M1")!;
      expect(m1.status).toBe("not-assessed");
      expect(m1.reason).toContain("product-source inventory admitted zero application files");
      expect(m1.reason).toContain("Supply authored JS/TS source");
      const sarif = JSON.parse(readFileSync(sarifOut, "utf8")) as { runs: Array<{ properties: { harveyCoverageAbsent: string } }> };
      expect(sarif.runs[0]?.properties.harveyCoverageAbsent).toContain("M1 product-source hygiene was not assessed");
      expect(sarif.runs[0]?.properties.harveyCoverageAbsent).toContain("No JS/TS product source was available");
    } else {
      const out = join(repo, "quick.txt");
      await run([CLI, "--dir", repo, "--out", out]);
      const rendered = readFileSync(out, "utf8");
      expect(rendered).toContain("Codebase Health NOT ASSESSED");
      expect(rendered).toContain("No JS/TS product source was available");
      expect(rendered).toContain("Supply authored JS/TS source");
      expect(rendered).not.toContain("Hygiene Grade");
      expect(rendered).not.toContain("excluded every discovered");
    }
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  it.each(["json", "text"])("retains independently assessed findings without a zero-source hygiene grade (%s)", async (format) => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quick-empty-source-finding-"));
    dirs.push(repo);
    mkdirSync(join(repo, "public"));
    writeFileSync(join(repo, "public/backup.sql"), "create table archived (id integer);\n");
    if (format === "json") {
      const out = join(repo, "quick.json");
      const sarifOut = join(repo, "quick.sarif");
      await run([CLI, "--dir", repo, "--json", "--out", out, "--sarif-out", sarifOut]);
      const report = JSON.parse(readFileSync(out, "utf8")) as {
        grade?: string; score?: number; total: number;
        findings: Array<{ title: string; severity: string }>;
        scorecard: { dimensions: Array<{ module: string; status: string; count?: number }> };
      };
      expect(report.grade).toBeUndefined();
      expect(report.score).toBeUndefined();
      expect(report.total).toBeGreaterThan(0);
      expect(report.findings).toEqual(expect.arrayContaining([
        expect.objectContaining({ title: "Sensitive file served from public/: public/backup.sql", severity: "High" }),
      ]));
      expect(report.scorecard.dimensions.find((row) => row.module === "M1")).toMatchObject({ status: "not-assessed", count: report.total });
      const sarif = JSON.parse(readFileSync(sarifOut, "utf8")) as { runs: Array<{ results: Array<{ ruleId: string }> }> };
      expect(sarif.runs[0]?.results.some((result) => result.ruleId === "Sensitive file in public/ directory")).toBe(true);
    } else {
      const out = join(repo, "quick.txt");
      await run([CLI, "--dir", repo, "--out", out]);
      const rendered = readFileSync(out, "utf8");
      expect(rendered).not.toContain("Hygiene Grade");
      const fullDiagnosis = rendered.split("  What's wrong and where:\n")[1]?.split("  ──")[0];
      expect(fullDiagnosis).toContain("[High] Sensitive file served from public/: public/backup.sql");
      expect(fullDiagnosis).toContain("Why it matters:");
    }
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  it.each([false, true])("carries a real zero-source quick-scan capture through the M1 runner and client exports, public backup=%s", async (backup) => {
    const root = mkdtempSync(join(tmpdir(), "harvey-m1-zero-source-delivery-"));
    dirs.push(root);
    const target = join(root, "target");
    const capture = join(root, "capture");
    mkdirSync(target);
    mkdirSync(capture);
    if (backup) {
      mkdirSync(join(target, "public"));
      writeFileSync(join(target, "public", "backup.sql"), "CREATE TABLE archived (id integer);\n");
    }
    const env = { connected: false, dynamic: false, llm: false };
    const result = await runAudit(AUDIT_RUNNERS, {
      targetDir: target, env, captureDir: capture, exists: existsSync,
      readFindings: (path) => JSON.parse(readFileSync(path, "utf8")) as Finding[],
      exec: async (_command, argv) => {
        const quickScan = argv.indexOf("quick-scan");
        if (quickScan < 0) return { ok: false, output: "This control executes the actual M1 quick-scan seam only; other module commands were not executed." };
        const { stdout } = await run([CLI, ...argv.slice(quickScan + 1)]);
        // The M1 runner passes `--out <file>` and reads the report from there (GitLab #1593), so the
        // capture is the file; stdout is empty by design and parsing it was the "Unexpected end of JSON input".
        const reportPath = argv[argv.indexOf("--out") + 1]!;
        expect(stdout).toBe("");
        const quick = JSON.parse(readFileSync(reportPath, "utf8")) as { grade?: string; m1SourcePopulation: { productJsTs: { files: number } } };
        expect(quick.grade).toBeUndefined();
        expect(quick.m1SourcePopulation.productJsTs.files).toBe(0);
        return { ok: true, output: stdout };
      },
    });
    expect(result.failures).toEqual([]);
    expect(result.recorded.filter((row) => row.module === "M1")).toEqual([expect.objectContaining({
      status: "requires-live-run", reason: expect.stringContaining("No JS/TS product source was available"),
    })]);
    const captured = JSON.parse(readFileSync(join(capture, "M1.json"), "utf8")) as Finding[];
    const m1Captured = captured.filter((finding) => !["M5 — ", "M6 — ", "M8 — "].some((prefix) => finding.taxonomy.startsWith(prefix)) && finding.id !== "M1-SFC-00");
    expect(result.findingsByModule.M1).toEqual([expect.objectContaining({ id: "M1-BRIEF-00" }), ...m1Captured]);
    expect(m1Captured.some((finding) => finding.taxonomy === "Sensitive file in public/ directory")).toBe(backup);
    const document = assembleEngagementDocument(result.recorded, env, result.findings, {
      client: "Zero-source control", subtitle: "M1 capture", date: "2026-09-26", commit: "fixture", auditor: "Harvey", confidential: true,
      overallHealth: 0, tenantIsolation: "NOT ASSESSED", authModel: "not assessed", headline: "Source population unavailable",
      scope: "Actual M1 quick-scan against the fixture", methodology: "Source-only", outOfScope: "Other module commands are not executed by this control.",
    });
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
    expect(conservationLedger(result.findings, document.findings, result.findingsByModule)).toMatchObject({ ok: true, unaccounted: 0 });
    const json = JSON.stringify(document);
    const sarif = JSON.stringify(toSarif(document.findings, { coverage: document.coverage! }));
    const htmlPath = join(root, "report.html");
    await renderReport(document, { htmlPath });
    for (const artifact of [json, sarif, readFileSync(htmlPath, "utf8")]) {
      expect(artifact).toContain("No JS/TS product source was available");
      expect(artifact.includes("Sensitive file served from public/: public/backup.sql")).toBe(backup);
    }
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  function zeroSourceAuditTarget(backup: boolean) {
    const root = mkdtempSync(join(tmpdir(), "harvey-zero-source-whole-audit-"));
    dirs.push(root);
    const target = join(root, "target");
    mkdirSync(target);
    writeFileSync(join(target, "README.md"), "Zero JS/TS audit control.\n");
    if (backup) {
      mkdirSync(join(target, "public"));
      writeFileSync(join(target, "public", "backup.sql"), "CREATE TABLE archived (id integer);\n");
    }
    execFileSync("git", ["init", "--quiet", target]);
    execFileSync("git", ["-C", target, "add", "."]);
    execFileSync("git", ["-C", target, "-c", "core.hooksPath=/dev/null", "-c", "user.name=Harvey fixture", "-c", "user.email=fixture@example.invalid", "commit", "--quiet", "-m", "Record zero-source fixture"]);
    return { root, target, auditCli: join(dirname(CLI), "run-audit.ts") };
  }

  it.each([false, true])("retains and replays the real whole zero-source audit into client artifacts, public backup=%s", async (backup) => {
    const { root, target, auditCli } = zeroSourceAuditTarget(backup);
    const before = execFileSync("git", ["-C", target, "rev-parse", "HEAD"], { encoding: "utf8" });
    const freshJson = join(root, "fresh.json");
    const freshSarif = join(root, "fresh.sarif");
    const retained = join(root, "retained");
    await run([auditCli, target, "--findings-out", freshJson, "--sarif-out", freshSarif, "--retain-artifacts", retained]);
    const fresh = JSON.parse(readFileSync(freshJson, "utf8")) as FindingsDocument;
    expect(validateFindings(fresh)).toEqual({ ok: true, errors: [] });
    expect(fresh.conservation).toMatchObject({ ok: true, unaccounted: 0 });
    expect(fresh.coverage?.filter((row) => row.module === "M1")).toEqual([expect.objectContaining({ status: "requires-live-run", reason: expect.stringContaining("No JS/TS product source was available") })]);
    expect(new Set(fresh.coverage?.map((row) => row.module))).toEqual(new Set(Array.from({ length: 10 }, (_, index) => `M${index + 1}`)));
    const hasBackup = (findings: Finding[]) => findings.some((finding) => finding.severity === "High" && finding.title === "Sensitive file served from public/: public/backup.sql");
    expect(hasBackup(fresh.findings)).toBe(backup);
    const replayJson = join(root, "replay.json");
    const replaySarif = join(root, "replay.sarif");
    const replayHtml = join(root, "replay.html");
    const replayLedger = join(root, "replay-conservation.json");
    await run([auditCli, target, "--assemble", retained, "--findings-out", replayJson, "--sarif-out", replaySarif, "--html-out", replayHtml, "--conservation-out", replayLedger]);
    const replay = JSON.parse(readFileSync(replayJson, "utf8")) as FindingsDocument;
    expect(validateFindings(replay)).toEqual({ ok: true, errors: [] });
    expect(replay.conservation).toMatchObject({ ok: true, unaccounted: 0 });
    expect(hasBackup(replay.findings)).toBe(backup);
    expect(new Set(replay.coverage?.map((row) => row.module))).toEqual(new Set(Array.from({ length: 10 }, (_, index) => `M${index + 1}`)));
    expect(replay.coverage?.filter((row) => row.module === "M1")).toEqual([expect.objectContaining({ status: "requires-live-run", reason: expect.stringContaining("No JS/TS product source was available") })]);
    for (const artifact of [freshSarif, replaySarif, replayHtml]) {
      const content = readFileSync(artifact, "utf8");
      expect(content).toContain("No JS/TS product source was available");
      expect(content.includes("Sensitive file served from public/: public/backup.sql")).toBe(backup);
    }
    expect(JSON.parse(readFileSync(replayLedger, "utf8"))).toMatchObject({ ok: true, unaccounted: 0 });
    expect(execFileSync("git", ["-C", target, "rev-parse", "HEAD"], { encoding: "utf8" })).toBe(before);
    expect(execFileSync("git", ["-C", target, "status", "--porcelain"], { encoding: "utf8" })).toBe("");
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  it("exports the High zero-source configuration finding from a real SARIF-only whole audit", async () => {
    const { root, target, auditCli } = zeroSourceAuditTarget(true);
    const sarifOut = join(root, "only.sarif");
    await run([auditCli, target, "--sarif-out", sarifOut]);
    const sarif = JSON.parse(readFileSync(sarifOut, "utf8")) as { runs: Array<{ results: Array<{ message: { text: string }; properties: { severity: string } }>; properties: { harveyCoverage: Array<{ module: string; status: string; reason?: string }> } }> };
    const exported = sarif.runs[0]!;
    expect(exported.results.filter((result) => result.properties.severity === "High" && result.message.text.includes("Sensitive file served from public/: public/backup.sql"))).toHaveLength(1);
    expect(exported.properties.harveyCoverage.filter((row) => row.module === "M1")).toEqual([expect.objectContaining({ status: "requires-live-run", reason: expect.stringContaining("No JS/TS product source was available") })]);
    expect(new Set(exported.properties.harveyCoverage.map((row) => row.module))).toEqual(new Set(Array.from({ length: 10 }, (_, index) => `M${index + 1}`)));
    expect(execFileSync("git", ["-C", target, "status", "--porcelain"], { encoding: "utf8" })).toBe("");
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  it.each(["json", "text"])("reports a producer-backed Python M5 assessment beside an excluded JS/TS population (%s)", async (format) => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quick-polyglot-assessment-"));
    dirs.push(repo);
    const write = (path: string, text: string) => {
      const full = join(repo, path);
      mkdirSync(dirname(full), { recursive: true });
      writeFileSync(full, text);
    };
    write("package.json", JSON.stringify({ name: "polyglot-assessment", private: true }));
    write("tsconfig.json", JSON.stringify({ compilerOptions: { outDir: "compiled" } }));
    write("compiled/output.ts", "export const generated = true;\n");
    write("worker.py", "def work():\n    try:\n        run()\n    except Exception:\n        pass\n");

    if (format === "json") {
      const jsonOut = join(repo, "quick.json");
      const sarifOut = join(repo, "quick.sarif");
      await run([CLI, "--dir", repo, "--json", "--out", jsonOut, "--sarif-out", sarifOut]);
      const report = JSON.parse(readFileSync(jsonOut, "utf8")) as {
        scorecard: { dimensions: Array<{ module: string; status: string; grade?: string; count?: number; scope: string }> };
      };
      expect(report.scorecard.dimensions.find((row) => row.module === "M5")).toMatchObject({
        status: "indicator-only",
        count: 1,
        scope: expect.stringMatching(/examined 1 authored product source file.*No JS\/TS product source was inspected/),
      });
      for (const module of ["M4", "M6", "M7", "M8", "M9"]) {
        expect(report.scorecard.dimensions.find((row) => row.module === module)?.status).toBe("not-assessed");
      }
      const sarif = JSON.parse(readFileSync(sarifOut, "utf8")) as {
        runs: Array<{ properties: { harveyCoverageAbsent: string }; results: Array<{ ruleId: string; message: { text: string } }> }>;
      };
      const exported = sarif.runs[0]!;
      const scope = exported.properties.harveyCoverageAbsent;
      expect(exported.results.map((result) => result.ruleId)).toEqual(expect.arrayContaining([
        "M5 — Python empty/pass exception handler",
        "M5 — Source coverage partial: python",
        "M5 — Hardcoded deployment source coverage not-assessed",
        "M6 — Source coverage not-assessed: python",
      ]));
      expect(exported.results.find((result) => result.ruleId === "M5 — Source coverage partial: python")?.message.text).toContain("All 1 python file(s) were examined");
      expect(scope).toContain("also includes raw mechanical findings for M5, M6");
      expect(scope).toContain("including any partial or not-assessed coverage disclosures emitted with those findings");
      expect(scope).toContain("No assessed scorecard dimension is absent from this SARIF's module findings");
      expect(scope).not.toContain("M1 mechanical results only");
      expect(scope).not.toContain("graded M5; produced a High data-exposure rating for M10; those results are in the report");

    } else {
      const textOut = join(repo, "quick.txt");
      await run([CLI, "--dir", repo, "--out", textOut]);
      const rendered = readFileSync(textOut, "utf8");
      expect(rendered).toContain("M5   Dead code & slop — indicators only — not graded");
      expect(rendered).toContain("No JS/TS product source was inspected");
    }
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  it("retains Python's zero-finding assessment and coverage disclosure in the real SARIF export", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quick-python-zero-"));
    dirs.push(repo);
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "python-zero", private: true }));
    writeFileSync(join(repo, "worker.py"), "def work():\n    try:\n        run()\n    except Exception as error:\n        log(error)\n");

    const jsonOut = join(repo, "quick.json");
    const sarifOut = join(repo, "quick.sarif");
    await run([CLI, "--dir", repo, "--json", "--out", jsonOut, "--sarif-out", sarifOut]);
    const report = JSON.parse(readFileSync(jsonOut, "utf8")) as {
      scorecard: { dimensions: Array<{ module: string; status: string; count?: number }> };
    };
    const sarif = JSON.parse(readFileSync(sarifOut, "utf8")) as {
      runs: Array<{ properties: { harveyCoverageAbsent: string }; results: Array<{ ruleId: string; message: { text: string } }> }>;
    };
    const exported = sarif.runs[0]!;
    expect(report.scorecard.dimensions.find((row) => row.module === "M5")).toMatchObject({ status: "indicator-only", count: 0 });
    expect(exported.results.map((result) => result.ruleId)).not.toContain("M5 — Python empty/pass exception handler");
    expect(exported.results.find((result) => result.ruleId === "M5 — Source coverage partial: python")?.message.text).toContain("All 1 python file(s) were examined");
    expect(exported.properties.harveyCoverageAbsent).toContain("also includes raw mechanical findings for M5, M6");
    expect(exported.properties.harveyCoverageAbsent).not.toContain("graded M5; those dimensions are scorecard-only");
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  it("distinguishes a configuration-only scorecard dimension from serialized findings", async () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-quick-config-only-"));
    dirs.push(repo);
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "config-only", private: true }));
    writeFileSync(join(repo, "next.config.js"), "export default { poweredByHeader: true };\n");
    mkdirSync(join(repo, "supabase", "migrations"), { recursive: true });
    writeFileSync(join(repo, "supabase", "migrations", "0001_profiles.sql"), "create table profiles (email text);\n");

    const jsonOut = join(repo, "quick.json");
    const sarifOut = join(repo, "quick.sarif");
    await run([CLI, "--dir", repo, "--json", "--out", jsonOut, "--sarif-out", sarifOut]);
    const report = JSON.parse(readFileSync(jsonOut, "utf8")) as {
      scorecard: { dimensions: Array<{ module: string; status: string; band?: string }> };
    };
    const sarif = JSON.parse(readFileSync(sarifOut, "utf8")) as { runs: Array<{ properties: { harveyCoverageAbsent: string }; results: Array<{ ruleId: string }> }> };
    const exported = sarif.runs[0]!;
    expect(report.scorecard.dimensions.find((row) => row.module === "M10")).toMatchObject({ status: "risk-band" });
    expect(exported.results.some((result) => /^M10 —/.test(result.ruleId))).toBe(false);
    expect(exported.properties.harveyCoverageAbsent).toContain("data-exposure rating for M10; those dimensions are scorecard-only because this SARIF contains no matching module finding");
    expect(exported.properties.harveyCoverageAbsent).not.toContain("M1 mechanical results only");
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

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
      for (const module of ["M4", "M5", "M7", "M8"]) {
        expect(report.scorecard.dimensions.find((row) => row.module === module)?.status).toBe("graded");
      }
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
    writeFileSync(executable, `#!/usr/bin/env node
process.stderr.write("jscpd failed in " + process.cwd() + ": " + process.argv.slice(1).join(" ") + "\\n");process.exitCode = 7;
`);
    chmodSync(executable, 0o755);
    const preload = join(fixture, "native-jscpd.cjs");
    writeFileSync(preload, `const cp=require('node:child_process');const {syncBuiltinESMExports}=require('node:module');
const original=cp.execFileSync;cp.execFileSync=function(file,args,options){return original.call(this,String(file).endsWith('/jscpd')?${JSON.stringify(executable)}:file,args,options);};syncBuiltinESMExports();`);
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
});
