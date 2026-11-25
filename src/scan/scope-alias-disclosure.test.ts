// GitLab #1829: a symbolic link that resolves outside the target is dropped by the scan scope's scratch copy, so no
// producer ever saw it and `linked -> ../shared/package.json` left no row at all. MEASURED 2026-11-18 on
// scratch targets, through quick-scan (resolveScanScope -> runMechanicalScanDetailed): a FILE link
// (sub/package.json -> outside) and a DIRECTORY link (sub/linked -> outside-dir) both left the scoped copy with
// neither the link nor a row. These tests drive runMechanicalScan, the seam both quick-scan and dry-run use, so
// the row is asserted where a client would get it and not on a context hand-fed a link the real scope never holds.
// Network, secrets and Semgrep are stubbed the way mechanical.test.ts stubs them; they are not what this is about.
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import type { ReportMeta } from "../findings.js";

const runSemgrep = vi.fn(() => ({
  result: { results: [], errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } },
}) as { result: object; executionPlan?: object; failure?: string });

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
  return { ...actual, runSemgrep };
});

const { runMechanicalScan } = await import("./mechanical.js");
const { checkUnassessedAliases } = await import("./path-identity-coverage.js");

const meta: ReportMeta = {
  client: "Owned alias fixture", subtitle: "Scope aliases", date: "2026-11-18", commit: "fixture",
  auditor: "Harvey", confidential: false, overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture",
  headline: "Alias disclosure", scope: "Owned fixture", methodology: "Offline", outOfScope: "Live",
};

const containers: string[] = [];
afterEach(() => { for (const dir of containers.splice(0)) rmSync(dir, { recursive: true, force: true }); });

const MANIFEST = JSON.stringify({ name: "x", version: "1.0.0", dependencies: { lodash: "4.17.11" } });

/** A scan target `repo/` beside `outside/`, which holds a package.json and the target of every escaping link. */
function target(build: (repo: string, outside: string) => void): string {
  const container = mkdtempSync(join(tmpdir(), "harvey-alias-disclosure-"));
  containers.push(container);
  const repo = join(container, "repo");
  const outside = join(container, "outside");
  for (const [path, text] of [[join(repo, "package.json"), MANIFEST], [join(outside, "package.json"), MANIFEST]] as const) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, text);
  }
  build(repo, outside);
  return repo;
}

const aliasRow = async (dir: string) => (await runMechanicalScan({ dir, skipNetworkChecks: true })).find((finding) => finding.id === "M1-ALIAS-00");

describe("a link that leaves the scanned tree is named, not dropped (#1829)", () => {
  it("a FILE link to a package.json outside the target yields a row naming the link", async () => {
    const dir = target((repo, outside) => {
      mkdirSync(join(repo, "sub"));
      symlinkSync(join(outside, "package.json"), join(repo, "sub", "package.json"), "file");
    });
    const row = await aliasRow(dir);
    expect(row, "M1-ALIAS-00").toBeDefined();
    expect(row!.title).toBe("1 symbolic link that leaves the scanned tree or loops not assessed");
    expect(row!.evidence).toContain("sub/package.json (Source alias sub/package.json resolves outside the selected source tree; its external population is not assessed)");
  });

  it("a DIRECTORY link to a directory outside the target yields a row naming the link", async () => {
    const dir = target((repo, outside) => {
      mkdirSync(join(repo, "sub"));
      symlinkSync(outside, join(repo, "sub", "linked"), "dir");
    });
    const row = await aliasRow(dir);
    expect(row!.evidence).toContain("sub/linked (Source alias sub/linked resolves outside the selected source tree");
  });

  it("links that stay inside the target draw no row, and the nested root behind one is still read", async () => {
    const dir = target((repo) => {
      mkdirSync(join(repo, "real"));
      writeFileSync(join(repo, "real", "package.json"), MANIFEST);
      symlinkSync("real", join(repo, "alias"), "dir");
      mkdirSync(join(repo, "sub"));
      symlinkSync("../real/package.json", join(repo, "sub", "package.json"), "file");
    });
    const findings = await runMechanicalScan({ dir, skipNetworkChecks: true });
    expect(findings.some((finding) => finding.id === "M1-ALIAS-00")).toBe(false);
  });

  it("a target with no links draws no row", async () => {
    expect(await aliasRow(target(() => undefined))).toBeUndefined();
  });

  it("the row reaches the rendered report, not only the findings list", async () => {
    const dir = target((repo, outside) => {
      mkdirSync(join(repo, "sub"));
      symlinkSync(join(outside, "package.json"), join(repo, "sub", "package.json"), "file");
    });
    const findings = await runMechanicalScan({ dir, skipNetworkChecks: true });
    const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "fixture", reason: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, meta);
    expect(document.findings.map((finding) => finding.id)).toContain("M1-ALIAS-00");
    expect(buildHtml(document)).toContain("sub/package.json");
  });
});

// GitLab #2180: the scope copy dropped a FIFO, socket or device with no row, so a real scan never named it. The copy
// must not open one either: an open of a FIFO with no writer blocks, and this test would hang instead of failing.
describe("a FIFO the scope copy leaves out is named in M1-ALIAS-00 (#2180)", () => {
  it("names a FIFO and a link to one in a real scan, and the row reaches the rendered report", async () => {
    const dir = target((repo) => {
      execFileSync("mkfifo", [join(repo, "pipe.json")]);
      symlinkSync("pipe.json", join(repo, "pipe-link.json"), "file");
    });
    const findings = await runMechanicalScan({ dir, skipNetworkChecks: true });
    const row = findings.find((finding) => finding.id === "M1-ALIAS-00");
    expect(row, "M1-ALIAS-00").toBeDefined();
    expect(row!.title).toBe("2 entries that leave the scanned tree, loop or are not regular files not assessed");
    expect(row!.evidence).toContain("pipe.json (not a regular file (a FIFO, socket or device))");
    expect(row!.evidence).toContain("pipe-link.json (symbolic link to something that is not a regular file)");
    const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "fixture", reason: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, meta);
    expect(buildHtml(document)).toContain("pipe.json (not a regular file");
  });
});

describe("checkUnassessedAliases (#1829)", () => {
  it("emits nothing for no aliases, pluralises, bounds the listing and counts the remainder", () => {
    expect(checkUnassessedAliases([])).toEqual([]);
    const many = Array.from({ length: 13 }, (_, index) => ({ path: `links/l${String(index).padStart(2, "0")}`, reason: "resolves outside" }));
    const [row] = checkUnassessedAliases(many);
    expect(row!.title).toBe("13 symbolic links that leave the scanned tree or loop not assessed");
    expect(row!.evidence).toContain("links/l09 (resolves outside)");
    expect(row!.evidence).not.toContain("links/l10");
    expect(row!.evidence).toContain("; and 3 more.");
    expect(row).toMatchObject({ severity: "Info", category: "Coverage", location: "(repo-wide)", mechanical: true });
  });
});
