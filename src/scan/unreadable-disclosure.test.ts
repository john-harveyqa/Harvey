// GitLab #1800: one unreadable file (mode 000) aborted the
// scope copy with EACCES, so one path cost the whole mechanical scan. The mechanical scan now asks the copy to skip it and
// names it in M1-UNREAD-00; detect-static does not disclose, so it keeps failing loud (a silent skip there would
// drop the file with no row). These tests drive runMechanicalScan, the seam quick-scan
// and dry-run share, over a git target (tracked-file copy) and a non-git target (tree copy), and render the
// result. Root reads mode-000 files, so these cases are skipped there; CI runs as `node`.
// Network, secrets and Semgrep are stubbed the way scope-alias-disclosure.test.ts stubs them.
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import type { ReportMeta } from "../findings.js";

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
vi.mock("./secrets.js", () => ({ scanSecrets: vi.fn(() => []), resolveBundleScan: vi.fn(() => ({})) }));
vi.mock("./semgrep.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./semgrep.js")>();
  return { ...actual, runSemgrep: vi.fn(() => ({ result: { results: [], errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } } })) };
});

const { runMechanicalScan } = await import("./mechanical.js");
const { checkUnreadablePaths } = await import("./path-identity-coverage.js");

const meta: ReportMeta = {
  client: "Unreadable fixture", subtitle: "Scope", date: "2026-11-22", commit: "fixture",
  auditor: "Harvey", confidential: false, overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture",
  headline: "Unreadable disclosure", scope: "Owned fixture", methodology: "Offline", outOfScope: "Live",
};

const canReadMode000 = (() => {
  const dir = mkdtempSync(join(tmpdir(), "harvey-mode000-probe-"));
  try {
    const file = join(dir, "f");
    writeFileSync(file, "x");
    chmodSync(file, 0);
    try { readFileSync(file); return true; } catch { return false; }
  } finally { rmSync(dir, { recursive: true, force: true }); }
})();

const containers: string[] = [];
afterEach(() => {
  for (const dir of containers.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

const MANIFEST = JSON.stringify({ name: "x", version: "1.0.0", dependencies: { lodash: "4.17.11" } });
const git = (cwd: string, ...args: string[]): void => {
  execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", ...args], { cwd, stdio: "ignore" });
};

/** A repo holding readable sources plus `db/schema.sql` (mode 000). */
function target(kind: "git" | "plain"): string {
  const container = mkdtempSync(join(tmpdir(), "harvey-unreadable-"));
  containers.push(container);
  const repo = join(container, "repo");
  for (const [path, text] of [["package.json", MANIFEST], ["src/ok.ts", "export const ok = 1;\n"], ["db/schema.sql", "create table t (id int);\n"]] as const) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), text);
  }
  if (kind === "git") {
    git(repo, "init", "-q");
    git(repo, "add", ".");
    git(repo, "commit", "-qm", "fixture");
  }
  chmodSync(join(repo, "db", "schema.sql"), 0);
  return repo;
}

describe.skipIf(canReadMode000)("an unreadable path is named, not fatal (#1800)", () => {
  for (const kind of ["git", "plain"] as const) {
    it(`${kind} target: the scan completes and M1-UNREAD-00 names the file`, async () => {
      const dir = target(kind);
      const findings = await runMechanicalScan({ dir, skipNetworkChecks: true });
      const row = findings.find((finding) => finding.id === "M1-UNREAD-00");
      expect(row, "M1-UNREAD-00").toBeDefined();
      expect(row!.evidence).toContain("db/schema.sql");
      expect(row!.evidence).not.toContain("src/ok.ts");
      expect(findings.length).toBeGreaterThan(1);
    });
  }

  it("the row reaches the rendered report, not only the findings list", async () => {
    const findings = await runMechanicalScan({ dir: target("git"), skipNetworkChecks: true });
    const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "fixture", reason: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, meta);
    expect(document.findings.map((finding) => finding.id)).toContain("M1-UNREAD-00");
    expect(buildHtml(document)).toContain("db/schema.sql");
  });

  it("a readable target draws no row", async () => {
    const dir = target("plain");
    chmodSync(join(dir, "db", "schema.sql"), 0o644);
    const findings = await runMechanicalScan({ dir, skipNetworkChecks: true });
    expect(findings.some((finding) => finding.id === "M1-UNREAD-00")).toBe(false);
  });
});

describe.skipIf(canReadMode000)("detect-static does not skip an unreadable file silently (#1800)", () => {
  it.each(["git", "plain"] as const)("%s target: exits non-zero and names the file", (kind) => {
    const dir = target(kind);
    const root = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
    const out = join(dirname(dir), "static.json");
    const run = spawnSync(process.execPath, ["--import", "tsx", join(root, "src/cli/static-detect.ts"), dir, "--out", out], { cwd: root, encoding: "utf8", timeout: 60_000 });
    expect(run.status, run.stderr).not.toBe(0);
    expect(run.stderr).toContain("schema.sql");
  });
});

describe("checkUnreadablePaths (#1800)", () => {
  it("emits nothing for none, singularises, encodes names, bounds the listing and counts the remainder", () => {
    expect(checkUnreadablePaths([])).toEqual([]);
    const [one] = checkUnreadablePaths(["a.sql"]);
    expect(one!.title).toBe("1 file the audit was not permitted to read not assessed");
    expect(checkUnreadablePaths(["a.sql", "b.sql"])[0]!.title).toBe("2 files the audit was not permitted to read not assessed");
    // Other modules (M3, M5-M9) do not skip the file, so the row must not promise every module scanned the rest.
    expect(one!.impact).toContain("The mechanical (M1) scan copied and scanned the other files it could reach; a file inside a directory the audit was not permitted to search is not listed here (GitLab #2152); each other module states its own coverage in its own rows.");
    expect(one!.impact).not.toContain("findings are delivered");
    expect(checkUnreadablePaths(["tab\there.sql"])[0]!.evidence).toContain("tab%09here.sql");
    const [row] = checkUnreadablePaths(Array.from({ length: 13 }, (_, index) => `p${String(index).padStart(2, "0")}`));
    expect(row!.evidence).toContain("p09");
    expect(row!.evidence).not.toContain("p10");
    expect(row!.evidence).toContain("; and 3 more.");
    expect(row).toMatchObject({ id: "M1-UNREAD-00", severity: "Info", category: "Coverage", mechanical: true });
  });
});
