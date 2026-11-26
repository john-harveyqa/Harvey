// GitLab #1800: one unreadable file (mode 000) aborted the
// scope copy with EACCES, so one path cost the whole mechanical scan. The mechanical scan now asks the copy to skip it and
// names it in M1-UNREAD-00; since GitLab #2152 detect-static skips it too and names it in its own M1-UNREAD-STATIC-00
// row, and an unreadable configuration input or directory is skipped the same way. These tests drive runMechanicalScan, the seam quick-scan
// and dry-run share, over a git target (tracked-file copy) and a non-git target (tree copy), and render the
// result. Root reads mode-000 files, so these cases are skipped there; CI runs as `node`.
// Network, secrets and Semgrep are stubbed the way scope-alias-disclosure.test.ts stubs them.
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import type { ReportMeta } from "../findings.js";
import { readEntriesSafe } from "../fs-walk.js";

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
const { MechanicalScanContext } = await import("./mechanical-context.js");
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
// A directory a test made unlistable is given its mode back first, or the cleanup could not descend into it.
const locked: string[] = [];
afterEach(() => {
  for (const dir of locked.splice(0)) chmodSync(dir, 0o755);
  for (const dir of containers.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

const MANIFEST = JSON.stringify({ name: "x", version: "1.0.0", dependencies: { lodash: "4.17.11" } });
const git = (cwd: string, ...args: string[]): void => {
  execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", ...args], { cwd, stdio: "ignore" });
};

/** A repo holding readable sources plus `db/schema.sql` (mode 000), any `extra` files, then `lock` applied. */
function target(kind: "git" | "plain", extra: Record<string, string> = {}, lock?: (repo: string) => void): string {
  const container = mkdtempSync(join(tmpdir(), "harvey-unreadable-"));
  containers.push(container);
  const repo = join(container, "repo");
  for (const [path, text] of [["package.json", MANIFEST], ["src/ok.ts", "export const ok = 1;\n"], ["db/schema.sql", "create table t (id int);\n"], ...Object.entries(extra)] as const) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), text);
  }
  if (kind === "git") {
    git(repo, "init", "-q");
    git(repo, "add", ".");
    git(repo, "commit", "-qm", "fixture");
  }
  chmodSync(join(repo, "db", "schema.sql"), 0);
  lock?.(repo);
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

// GitLab #2152 criterion 7: detect-static used to fail loud here, so one unreadable file cost M5-M9 for the run. It
// now skips the file, delivers M5-M9 for the readable ones (the Python test below draws an M8 finding), and names the
// skip in M1-UNREAD-STATIC-00, a row of its own: M1-UNREAD-00 comes from the M1 capture, and the M9 collector takes
// every unowned detect-static row, so the same id from both would reach the deliverable twice.
describe.skipIf(canReadMode000)("detect-static skips an unreadable file and names it (#1800, #2152)", () => {
  it.each(["git", "plain"] as const)("%s target: exits 0, keeps the readable files' findings and names the file once", (kind) => {
    const dir = target(kind, { "tests/test_a.py": "def test_a():\n    assert True\n" });
    const root = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
    const out = join(dirname(dir), "static.json");
    const run = spawnSync(process.execPath, ["--import", "tsx", join(root, "src/cli/static-detect.ts"), dir, "--out", out], { cwd: root, encoding: "utf8", timeout: 60_000 });
    expect(run.status, run.stderr).toBe(0);
    const findings = JSON.parse(readFileSync(out, "utf8")) as { id: string; evidence: string }[];
    const rows = findings.filter((finding) => finding.id.startsWith("M1-UNREAD"));
    expect(rows.map((row) => row.id)).toEqual(["M1-UNREAD-STATIC-00"]);
    expect(rows[0]!.evidence).toContain("db/schema.sql");
    expect(findings.some((finding) => finding.id.startsWith("M8VAC-"))).toBe(true);
  });
});

// GitLab #2152 criteria 1, 3 and 6: an unreadable configuration input, a directory the audit may not list (mode 000)
// or search (mode 644), and a context built over a directory the scope never copied.
describe.skipIf(canReadMode000)("an unreadable configuration input or directory is named, not fatal (#2152)", () => {
  const shapes: Record<string, { lock: (repo: string) => void; named: string; consequence: string }> = {
    "a mode-000 tsconfig.json": {
      lock: (repo) => chmodSync(join(repo, "tsconfig.json"), 0),
      named: "tsconfig.json",
      consequence: "tsconfig.json (its compiler options, output directories, project references and path aliases were not read",
    },
    "a mode-000 directory": {
      lock: (repo) => { chmodSync(join(repo, "locked"), 0); locked.push(join(repo, "locked")); },
      named: "locked/",
      consequence: "locked/ (a directory the audit was not permitted to list or search: no file beneath it was read)",
    },
    "a mode-644 directory (listable, not searchable)": {
      lock: (repo) => { chmodSync(join(repo, "locked"), 0o644); locked.push(join(repo, "locked")); },
      named: "locked/",
      consequence: "locked/ (a directory the audit was not permitted to list or search",
    },
  };
  for (const [shape, { lock, named, consequence }] of Object.entries(shapes)) {
    it(`plain target, ${shape}: the scan completes and M1-UNREAD-00 names it with what the scan could not learn`, async () => {
      const dir = target("plain", { "tsconfig.json": "{\"compilerOptions\":{\"outDir\":\"dist\"}}\n", "locked/hidden.ts": "export const hidden = 1;\n" }, lock);
      const findings = await runMechanicalScan({ dir, skipNetworkChecks: true });
      const rows = findings.filter((finding) => finding.id === "M1-UNREAD-00");
      expect(rows).toHaveLength(1);
      expect(rows[0]!.evidence).toContain(consequence);
      expect(findings.length).toBeGreaterThan(1);
      const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "fixture", reason: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, meta);
      expect(buildHtml(document)).toContain(named);
    });
  }

  it("repository target: a tracked file under a mode-644 directory is named, not treated as absent (309-R1-2)", async () => {
    const dir = target("git", { "locked/hidden.ts": "export const hidden = 1;\n" }, (repo) => { chmodSync(join(repo, "locked"), 0o644); locked.push(join(repo, "locked")); });
    const findings = await runMechanicalScan({ dir, skipNetworkChecks: true });
    const row = findings.find((finding) => finding.id === "M1-UNREAD-00");
    expect(row?.evidence).toContain("locked/hidden.ts");
  });

  it("repository target: a tracked tsconfig.json at mode 000 is named with what the scan could not learn", async () => {
    const dir = target("git", { "tsconfig.json": "{\"compilerOptions\":{\"outDir\":\"dist\"}}\n" }, (repo) => chmodSync(join(repo, "tsconfig.json"), 0));
    const findings = await runMechanicalScan({ dir, skipNetworkChecks: true });
    expect(findings.find((finding) => finding.id === "M1-UNREAD-00")?.evidence).toContain(shapes["a mode-000 tsconfig.json"]!.consequence);
  });

  // GitLab #2218 (from the defect review of !335): a link whose target sits under a directory the audit may not search.
  // Its EACCES ended the scope copy, and listing its directory failed whole, so its readable siblings went unread too.
  it.each(["git", "plain"] as const)("%s target: a link into a mode-000 directory is named and skipped, and its directory is still read", async (kind) => {
    const dir = target(kind, { "locked/hidden.ts": "export const hidden = 1;\n" }, (repo) => {
      chmodSync(join(repo, "locked"), 0);
      locked.push(join(repo, "locked"));
    });
    chmodSync(join(dir, "locked"), 0o755);
    symlinkSync("../locked/hidden.ts", join(dir, "src", "link.ts"));
    if (kind === "git") {
      git(dir, "add", "src/link.ts");
      git(dir, "commit", "-qm", "link");
    }
    chmodSync(join(dir, "locked"), 0);
    const findings = await runMechanicalScan({ dir, skipNetworkChecks: true });
    const rows = findings.filter((finding) => finding.id === "M1-UNREAD-00");
    expect(rows).toHaveLength(1);
    expect(rows[0]!.evidence).toContain("src/link.ts");
    expect(rows[0]!.evidence).not.toContain("src/ (");
    const { entries, dangling } = readEntriesSafe(join(dir, "src"));
    expect(entries.map((entry) => entry.name)).toEqual(["ok.ts"]);
    expect(dangling).toEqual(["link.ts"]);
  });

  it("a scan context built over an uncopied directory reports each unreadable path through the same row", () => {
    // GitLab !335 335-R1-2: k8s/deploy.yaml is over the 1 MiB class-attribute probe, so the constructor does not pre-read
    // it; infra-scope reads it later through readAdmittedText, which answered undefined and read as absent.
    const dir = target("plain", { "locked/hidden.ts": "export const hidden = 1;\n", "half/seen.ts": "export const seen = 1;\n", "k8s/deploy.yaml": `kind: Deployment\n${"# padding\n".repeat(120_000)}` }, (repo) => {
      chmodSync(join(repo, "k8s", "deploy.yaml"), 0);
      chmodSync(join(repo, "locked"), 0);
      chmodSync(join(repo, "half"), 0o644);
      locked.push(join(repo, "locked"), join(repo, "half"));
    });
    const context = new MechanicalScanContext(dir);
    try {
      expect(context.unreadablePaths).toEqual(["db/schema.sql", "half/seen.ts", "k8s/deploy.yaml", "locked/"]);
      // The registry entry path-identity-coverage hands context.unreadablePaths to this function; the full registry is
      // not run here because its legacy root adapters walk the raw directory themselves (on a scan, the scope copy).
      const findings = checkUnreadablePaths(context.unreadablePaths);
      const rows = findings.filter((finding) => finding.id === "M1-UNREAD-00");
      expect(rows).toHaveLength(1);
      for (const path of ["db/schema.sql", "half/seen.ts", "k8s/deploy.yaml", "locked/"]) expect(rows[0]!.evidence).toContain(path);
      expect(context.paths.some((path) => path.startsWith("locked/") || path === "half/seen.ts" || path === "db/schema.sql" || path === "k8s/deploy.yaml")).toBe(false);
    } finally {
      context.dispose();
    }
  });
});

describe("checkUnreadablePaths (#1800)", () => {
  it("emits nothing for none, singularises, encodes names, bounds the listing and counts the remainder", () => {
    expect(checkUnreadablePaths([])).toEqual([]);
    const [one] = checkUnreadablePaths(["a.sql"]);
    expect(one!.title).toBe("1 file the audit was not permitted to read not assessed");
    expect(checkUnreadablePaths(["a.sql", "b.sql"])[0]!.title).toBe("2 files the audit was not permitted to read not assessed");
    // Other modules (M3, M5-M9) do not skip the file, so the row must not promise every module scanned the rest.
    expect(one!.impact).toContain("The mechanical (M1) scan copied and scanned the other files it could reach; a directory it was not permitted to list or search is named with a trailing slash, and no file beneath it was read; each other module states its own coverage in its own rows.");
    expect(checkUnreadablePaths(["a.sql", "locked/"])[0]!.title).toBe("2 files or directories the audit was not permitted to read not assessed");
    expect(checkUnreadablePaths(["a.sql"], "M1-UNREAD-STATIC-00")[0]!.id).toBe("M1-UNREAD-STATIC-00");
    expect(one!.impact).not.toContain("findings are delivered");
    expect(checkUnreadablePaths(["tab\there.sql"])[0]!.evidence).toContain("tab%09here.sql");
    const [row] = checkUnreadablePaths(Array.from({ length: 13 }, (_, index) => `p${String(index).padStart(2, "0")}`));
    expect(row!.evidence).toContain("p09");
    expect(row!.evidence).not.toContain("p10");
    expect(row!.evidence).toContain("; and 3 more.");
    expect(row).toMatchObject({ id: "M1-UNREAD-00", severity: "Info", category: "Coverage", mechanical: true });
  });
});
