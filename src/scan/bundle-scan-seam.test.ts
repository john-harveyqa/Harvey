// GitLab#3119 (operator ruling 2026-12-18): the built-bundle secret scan reads its class from what was measured. These tests drive
// runMechanicalScan, the seam quick-scan and the dry-run share, over a target on disk, so the build the run finds or is given reaches
// the secret scan, or the row says why it did not. Network, Semgrep and the secret binaries are stubbed the way
// unreadable-disclosure.test.ts stubs them; `resolveBundleScan` is the real one.
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AUDIT_MODULES, type ModuleCoverage } from "../audit-coverage.js";
import { assembleEngagementDocument } from "../audit-report.js";
import type { Finding, ReportMeta } from "../findings.js";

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
vi.mock("./secrets.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./secrets.js")>();
  return { ...actual, scanSecrets: vi.fn(() => []) };
});
vi.mock("./semgrep.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./semgrep.js")>();
  return { ...actual, runSemgrep: vi.fn(() => ({ result: { results: [], errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } } })) };
});

const { runMechanicalScan } = await import("./mechanical.js");
const { scanSecrets } = await import("./secrets.js");

const meta: ReportMeta = {
  client: "Bundle fixture", subtitle: "Scope", date: "2026-12-18", commit: "fixture",
  auditor: "Harvey", confidential: false, overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture",
  headline: "Bundle scan", scope: "Owned fixture", methodology: "Offline", outOfScope: "Live",
};
const everyModuleRan = (): ModuleCoverage[] => AUDIT_MODULES.map((module) => ({ module, status: "ran" as const, detail: `ran ${module}` }));
const m1Of = (finding: Finding) => assembleEngagementDocument(everyModuleRan(), { connected: false, dynamic: false, llm: false }, [finding], meta).coverage!.find((row) => row.module === "M1")!;

const containers: string[] = [];
const locked: string[] = [];
afterEach(() => {
  vi.mocked(scanSecrets).mockClear();
  for (const dir of locked.splice(0)) chmodSync(dir, 0o755);
  for (const dir of containers.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function target(extra: Record<string, string> = {}): string {
  const container = mkdtempSync(join(tmpdir(), "harvey-bundle-seam-"));
  containers.push(container);
  const repo = join(container, "repo");
  for (const [path, text] of [["package.json", JSON.stringify({ name: "x", version: "1.0.0" })], ["src/ok.ts", "export const ok = 1;\n"], ...Object.entries(extra)] as const) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), text);
  }
  return repo;
}

const bundleRows = (findings: Finding[]): Finding[] => findings.filter((finding) => finding.id === "SEC-BUNDLE-00");
const bundleArgument = (): unknown => vi.mocked(scanSecrets).mock.calls[0]?.[2];

describe("the built-bundle secret scan through the mechanical seam (GitLab#3119)", () => {
  it("scans the build the run already made in the audited folder, and draws no row", async () => {
    const dir = target({ "dist/assets/app.js": "console.log('built');\n" });
    const findings = await runMechanicalScan({ dir, skipNetworkChecks: true });
    expect(bundleArgument()).toBe(join(dir, "dist"));
    expect(bundleRows(findings)).toEqual([]);
  });

  it("scans a Next build's .next/static in preference to dist/", async () => {
    const dir = target({ "dist/a.js": "a\n", ".next/static/chunks/main.js": "b\n" });
    await runMechanicalScan({ dir, skipNetworkChecks: true });
    expect(bundleArgument()).toBe(join(dir, ".next", "static"));
  });

  it("reads not assessed in this run, and keeps M1 Assessed, when no build output was supplied or found", async () => {
    const findings = await runMechanicalScan({ dir: target(), skipNetworkChecks: true });
    expect(bundleArgument()).toBeUndefined();
    const [row] = bundleRows(findings);
    expect(bundleRows(findings).length).toBe(1);
    expect(row!.coverageClass).toBe("optional-scope");
    expect(row!.evidence).toContain("No build output was supplied to this run and none was found");
    expect(row!.fix).toContain("--bundle <dir>");
    expect(row!.fix).toContain("next build");
    const m1 = m1Of(row!);
    expect([m1.status, m1.notices?.map((notice) => notice.class)]).toEqual(["ran", ["optional-scope"]]);
  });

  it("reads the same when the committed-artifact path pins the bundle pass off, even beside a build on disk", async () => {
    const dir = target({ "dist/app.js": "x\n" });
    const findings = await runMechanicalScan({ dir, skipNetworkChecks: true, skipBundleScan: true });
    expect(bundleArgument()).toBeUndefined();
    expect(bundleRows(findings).map((row) => row.coverageClass)).toEqual(["optional-scope"]);
  });

  it("is a step that did not run, and M1 reads Partial, when a build path was supplied and is not there", async () => {
    const dir = target();
    const findings = await runMechanicalScan({ dir, skipNetworkChecks: true, bundleDir: join(dir, "build", "out") });
    const [row] = bundleRows(findings);
    expect(bundleRows(findings).length).toBe(1);
    expect(row!.coverageClass).toBe("core-not-run");
    expect(row!.evidence).toContain("does not exist");
    expect(row!.evidence).toContain("A build output was supplied or found, so this is a step that did not run");
    expect(m1Of(row!).status).toBe("partial");
  });

  it("is a step that did not run when the supplied build is a file, and when it holds nothing to scan", async () => {
    const dir = target({ "build-output.txt": "not a folder\n" });
    mkdirSync(join(dir, "empty-out"));
    for (const [path, why] of [[join(dir, "build-output.txt"), "is not a directory"], [join(dir, "empty-out"), "holds no file"]] as const) {
      const rows = bundleRows(await runMechanicalScan({ dir, skipNetworkChecks: true, bundleDir: path }));
      expect(rows.map((row) => row.coverageClass), why).toEqual(["core-not-run"]);
      expect(rows[0]!.evidence).toContain(why);
    }
  });

  it("is a step that did not run when a build output is found in the audited folder and holds nothing", async () => {
    const dir = target();
    mkdirSync(join(dir, "dist"));
    const rows = bundleRows(await runMechanicalScan({ dir, skipNetworkChecks: true }));
    expect(rows.map((row) => row.coverageClass)).toEqual(["core-not-run"]);
    expect(rows[0]!.evidence).toContain("a build output was found but");
    expect(bundleArgument()).toBeUndefined();
  });

  // Root lists a mode-000 folder anyway, so this case is skipped there; the hosted run is not root.
  it.skipIf(process.getuid?.() === 0)("is a step that did not run when the supplied build cannot be listed", async () => {
    const dir = target({ "locked/a.js": "a\n" });
    chmodSync(join(dir, "locked"), 0);
    locked.push(join(dir, "locked"));
    const rows = bundleRows(await runMechanicalScan({ dir, skipNetworkChecks: true, bundleDir: join(dir, "locked") }));
    expect(rows.map((row) => [row.coverageClass, row.evidence.includes("cannot be listed")])).toEqual([["core-not-run", true]]);
    expect(bundleArgument()).toBeUndefined();
  });
});
