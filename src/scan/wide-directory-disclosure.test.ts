// GitLab #1440 (operator ruling 2026-12-10): the scan scope's scratch copy reads each directory no further than the
// per-directory enumeration bound, leaves a wider one out instead of refusing the scan, and the configuration phase
// names it in M1-WIDE-00. These tests drive runMechanicalScan, the seam quick-scan and dry-run share, over a non-git
// target (the tree copy lists directories; a repository's copy is built from `git ls-files` and lists none), and follow
// the row to the rendered report. The bound is lowered for this file only, so the wide directory stays small.
// Network, secrets and Semgrep are stubbed the way unreadable-disclosure.test.ts stubs them.
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import type { Finding, ReportMeta } from "../findings.js";
import { SourceCopyError } from "../source-copy.js";
import { parseSourcePopulationReceipt } from "./polyglot-quality.js";

const LIMIT = 40;
const WIDTH = LIMIT * 3;

vi.mock("../fs-walk.js", async (importOriginal) => ({ ...await importOriginal<typeof import("../fs-walk.js")>(), DIRECTORY_ENTRY_LIMIT: 40 }));
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, execFileSync: vi.fn((bin: string, args: string[], opts: unknown) => {
    if (bin === "osv-scanner") throw Object.assign(new Error("offline fixture"), { code: "ENOENT" });
    return actual.execFileSync(bin as never, args as never, opts as never);
  }) };
});
vi.mock("./supply-chain.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./supply-chain.js")>();
  return { ...actual, checkSlopsquat: vi.fn(async () => []), checkLicenseCompliance: vi.fn(async () => []) };
});
// detect-static is imported in-process below, so the bound above reaches its copy; its launch guard reads this process's
// Node settings, which vitest sets, and is not what these tests are about.
vi.mock("../cli/sync-stdio.js", () => ({}));
vi.mock("./secrets.js", () => ({ scanSecrets: vi.fn(() => []), resolveBundleScan: vi.fn(() => ({})) }));
vi.mock("./semgrep.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./semgrep.js")>();
  return { ...actual, runSemgrep: vi.fn(() => ({ result: { results: [], errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } } })) };
});

const { runMechanicalScan } = await import("./mechanical.js");
const { resolveScanScope } = await import("./scan-scope.js");

const meta: ReportMeta = {
  client: "Wide directory fixture", subtitle: "Scope", date: "2026-12-10", commit: "fixture",
  auditor: "Harvey", confidential: false, overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture",
  headline: "Wide directory disclosure", scope: "Owned fixture", methodology: "Offline", outOfScope: "Live",
};

const containers: string[] = [];
afterEach(() => { for (const dir of containers.splice(0)) rmSync(dir, { recursive: true, force: true }); });

/** A plain target holding readable sources and one directory per entry of `widths`, each with that many files. */
function target(widths: Record<string, number>): string {
  const container = mkdtempSync(join(tmpdir(), "harvey-wide-"));
  containers.push(container);
  const repo = join(container, "repo");
  for (const [path, text] of [["package.json", JSON.stringify({ name: "x", version: "1.0.0" })], ["src/ok.ts", "export const ok = 1;\n"]] as const) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), text);
  }
  for (const [dir, width] of Object.entries(widths)) {
    mkdirSync(join(repo, dir), { recursive: true });
    for (let i = 0; i < width; i++) writeFileSync(join(repo, dir, `f${i}.ts`), `export const f${i} = ${i};\n`);
  }
  return repo;
}

describe("a directory wider than the per-directory bound is left out and named, not fatal (GitLab #1440)", () => {
  it("the scan scope leaves each wide directory out with its reason and copies the rest", () => {
    const scope = resolveScanScope(target({ "gen/a-wide": WIDTH, "gen/m-narrow": 3, "gen/z-wide": WIDTH }), { leaveOutWideDirectories: true });
    try {
      expect(scope.wideDirectories.map((row) => row.path)).toEqual(["gen/a-wide/", "gen/z-wide/"]);
      for (const row of scope.wideDirectories) expect(row.reason).toContain(`more than ${LIMIT} entries`);
    } finally { scope.cleanup(); }
  });

  // 39-R1-1: a caller that does not carry wideDirectories to a row of its own gets the copy refused, so no wide directory goes missing unnamed.
  it("a caller that does not ask to leave a wide directory out gets the copy refused, naming the directory", () => {
    expect(() => resolveScanScope(target({ "gen/a-wide": WIDTH, "lib": 3 }))).toThrow(SourceCopyError);
    expect(() => resolveScanScope(target({ "gen/a-wide": WIDTH, "lib": 3 }))).toThrow(/Cannot stage source directory gen\/a-wide\/: it holds more than 40 entries/);
  });

  it("the scan completes, M1-WIDE-00 names the directory, and the row reaches the rendered report", async () => {
    const findings = await runMechanicalScan({ dir: target({ "generated/icons": WIDTH, "lib": 3 }), skipNetworkChecks: true });
    const rows = findings.filter((finding) => finding.id === "M1-WIDE-00");
    expect(rows).toHaveLength(1);
    expect(rows[0]!.evidence).toContain(`generated/icons/ (it holds more than ${LIMIT} entries, the per-directory enumeration bound;`);
    expect(rows[0]!.evidence).not.toContain("lib/");
    expect(findings.length).toBeGreaterThan(1);
    const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "fixture", reason: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, meta);
    expect(document.findings.map((finding) => finding.id)).toContain("M1-WIDE-00");
    expect(buildHtml(document)).toContain("generated/icons/");
  });

  it("a target with no directory wider than the bound draws no row", async () => {
    const findings = await runMechanicalScan({ dir: target({ lib: LIMIT }), skipNetworkChecks: true });
    expect(findings.some((finding) => finding.id === "M1-WIDE-00")).toBe(false);
  });
});

// 39-R1-1: detect-static builds its own copy of the target and runs the M5-M9 static detectors over it. A directory the
// copy leaves out is named in its own M1-WIDE-STATIC-00 row (the M9 collector delivers every row no other module owns),
// and the M5 and M6 population receipts it prints stop calling the JavaScript/TypeScript population examined in full.
describe("detect-static names a directory its copy left out (GitLab #1440, 39-R1-1)", () => {
  it("writes M1-WIDE-STATIC-00, marks the population receipts partial, and the row reaches the rendered report", async () => {
    const dir = target({ "gen/wide": WIDTH, "lib": 3 });
    for (let i = 0; i < WIDTH; i++) writeFileSync(join(dir, "gen/wide", `f${i}.ts`), `export const f${i} = (x: unknown) => (x as any).y;\n`);
    const out = join(dirname(dir), "static.json");
    const argv = process.argv;
    const logged: string[] = [];
    const log = vi.spyOn(console, "log").mockImplementation((...parts: unknown[]) => { logged.push(parts.map(String).join(" ")); });
    process.argv = [argv[0]!, "static-detect.ts", dir, "--out", out];
    try {
      await import("../cli/static-detect.js");
    } finally {
      process.argv = argv;
      log.mockRestore();
    }
    const findings = JSON.parse(readFileSync(out, "utf8")) as Finding[];
    const rows = findings.filter((finding) => finding.id === "M1-WIDE-STATIC-00");
    expect(rows).toHaveLength(1);
    expect(rows[0]!.evidence).toContain(`gen/wide/ (it holds more than ${LIMIT} entries, the per-directory enumeration bound;`);
    expect(rows[0]!.evidence).not.toContain("lib/");
    expect(rows[0]!.impact).toContain("code quality M5");
    expect(findings.some((finding) => finding.location.startsWith("gen/wide/"))).toBe(false);
    const stdout = logged.join("\n");
    for (const module of ["M5", "M6"] as const) {
      const js = parseSourcePopulationReceipt(stdout, module)?.populations.find((row) => row.language === "javascript/typescript");
      expect(js?.status, module).toBe("partial");
      expect(js?.reason, module).toContain("(gen/wide/) was left out of the copy unread");
    }
    const document = assembleEngagementDocument([{ module: "M9", status: "partial", detail: "fixture", reason: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, meta);
    expect(document.findings.map((finding) => finding.id)).toContain("M1-WIDE-STATIC-00");
    expect(buildHtml(document)).toContain("gen/wide/");
  });
});
