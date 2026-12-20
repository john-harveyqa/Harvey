// GitLab#3119 (operator ruling 2026-12-18): the built-bundle secret scan reads its class from what was measured. These tests drive
// runMechanicalScan, the seam quick-scan and the dry-run share, over a target on disk, so the build the run finds or is given reaches
// the secret scan, or the row says why it did not. Network, Semgrep and the secret binaries are stubbed the way
// unreadable-disclosure.test.ts stubs them; `resolveBundleScan` is the real one.
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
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
const locked_: string[] = [];
afterEach(() => {
  vi.mocked(scanSecrets).mockClear();
  for (const dir of locked_.splice(0)) { try { chmodSync(dir, 0o755); } catch { /* already gone */ } }
  for (const dir of containers.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function target(extra: Record<string, string> = {}, mark = ""): string {
  const container = mkdtempSync(join(tmpdir(), `harvey-bundle-seam-${mark}-`));
  containers.push(container);
  const repo = join(container, "repo");
  for (const [path, text] of [["package.json", JSON.stringify({ name: "x", version: "1.0.0" })], ["src/ok.ts", "export const ok = 1;\n"], ...Object.entries(extra)] as const) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), text);
  }
  // The audited folder is handed on by its real path (GitLab#3163), so the expected operands are spelled from it.
  return realpathSync(repo);
}

const bundleRows = (findings: Finding[]): Finding[] => findings.filter((finding) => finding.id === "SEC-BUNDLE-00");
const bundleArgument = (): unknown => vi.mocked(scanSecrets).mock.calls[0]?.[2];

const marker = (): string => `machine-marker-${Math.random().toString(36).slice(2, 10)}`;
const everyField = (row: Finding): string => [row.title, row.evidence, row.impact, row.fix].join("\n");
const rowOf = async (dir: string, options: { bundleDir?: string; skipBundleScan?: boolean } = {}): Promise<Finding> => {
  const rows = bundleRows(await runMechanicalScan({ dir, skipNetworkChecks: true, ...options }));
  expect(rows.length).toBe(1);
  return rows[0]!;
};
// Root lists a mode-000 folder anyway, so the cases that lock a folder are skipped there; the hosted run is not root.
const notRoot = process.getuid?.() !== 0;

describe("the built-bundle secret scan through the mechanical seam (GitLab#3119)", () => {
  it("scans the build the run already made in the audited folder, and draws no row", async () => {
    const dir = target({ "dist/assets/app.js": "console.log('built');\n" });
    const findings = await runMechanicalScan({ dir, skipNetworkChecks: true });
    expect(bundleArgument()).toBe(join(dir, "dist"));
    expect(bundleRows(findings)).toEqual([]);
  });

  it("scans the first of .next/static and dist that exists, as main does, and draws no row", async () => {
    vi.mocked(scanSecrets).mockClear();
    const both = target({ "dist/a.js": "a\n", ".next/static/chunks/main.js": "b\n" });
    const findings = await runMechanicalScan({ dir: both, skipNetworkChecks: true });
    expect(bundleArgument()).toBe(join(both, ".next", "static"));
    expect(bundleRows(findings)).toEqual([]);
  });

  // GitLab#3136 carries the wider search; this pins what is looked at today, so a layout elsewhere reads as not looked for.
  it.each(["build/static/js/main.js", "out/_next/a.js", ".output/public/_nuxt/a.js", ".svelte-kit/output/client/a.js", "apps/web/.next/static/chunks/a.js", "packages/ui/dist/index.js"])("does not look for a build at %s, and the row says so", async (file) => {
    const row = await rowOf(target({ [file]: "x\n" }));
    expect(bundleArgument()).toBeUndefined();
    expect(row.coverageClass).toBe("optional-scope");
    expect(row.evidence).toContain("a build in another location is not looked for: supply it with the bundle option");
  });

  it("scans an empty or README-only dist as main does: no row, no change of class", async () => {
    for (const files of [{ "dist/README.md": "docs\n" }, {}] as Record<string, string>[]) {
      vi.mocked(scanSecrets).mockClear();
      const dir = target(files);
      if (Object.keys(files).length === 0) mkdirSync(join(dir, "dist"));
      const findings = await runMechanicalScan({ dir, skipNetworkChecks: true });
      expect(bundleArgument()).toBe(join(dir, "dist"));
      expect(bundleRows(findings)).toEqual([]);
    }
  });

  it("reads not assessed in this run, and keeps M1 Assessed, when no build output was supplied or found, and says where it looked", async () => {
    const dir = target();
    const row = await rowOf(dir);
    expect(bundleArgument()).toBeUndefined();
    expect(row.coverageClass).toBe("optional-scope");
    expect(row.evidence).toContain("none was supplied, and none was found at the two default locations checked (.next/static, dist); a build in another location is not looked for: supply it with the bundle option");
    expect(row.fix).toContain("--bundle <dir>");
    expect(row.fix).toContain("next build");
    const m1 = m1Of(row);
    expect([m1.status, m1.notices?.map((notice) => notice.class)]).toEqual(["ran", ["optional-scope"]]);
  });

  it("says only that the pass is pinned off, not that nothing was found, when the committed-artifact path pins it off beside a build on disk", async () => {
    const dir = target({ "dist/app.js": "x\n" });
    const row = await rowOf(dir, { skipBundleScan: true });
    expect(bundleArgument()).toBeUndefined();
    expect(row.coverageClass).toBe("optional-scope");
    expect(row.evidence).toContain("pinned off in this run");
    expect(row.evidence).toContain("no build output was looked for");
    expect(row.evidence).not.toContain("none was found");
  });

  it("is a step that did not run, and M1 reads Partial, when a build path was supplied and is not there", async () => {
    const dir = target();
    const row = await rowOf(dir, { bundleDir: join(dir, "build", "out") });
    expect(row.coverageClass).toBe("core-not-run");
    expect(row.evidence).toContain("the --bundle path you supplied does not exist");
    expect(row.evidence).toContain("A build output was supplied or found, so this is a step that did not run");
    expect(m1Of(row).status).toBe("partial");
  });

  it("is a step that did not run when a build is a file, or is or lies behind a link, found or supplied, and names no machine path", async () => {
    const outside = mkdtempSync(join(tmpdir(), "harvey-bundle-outside-"));
    containers.push(outside);
    mkdirSync(join(outside, "real"));
    writeFileSync(join(outside, "real", "a.js"), "x\n");
    const cases: [string, (dir: string) => { found?: string; supplied?: string }, string][] = [
      ["a supplied file", (dir) => ({ supplied: join(dir, "build-output.txt") }), "is not a directory"],
      ["a found dist link to a real build", (dir) => { symlinkSync(join(outside, "real"), join(dir, "dist")); return {}; }, "dist is or lies behind a symbolic link, which is not followed"],
      ["a found dist link to nothing", (dir) => { symlinkSync(join(dir, "nowhere"), join(dir, "dist")); return {}; }, "dist is or lies behind a symbolic link"],
      ["a found dist link that loops", (dir) => { symlinkSync(join(dir, "dist"), join(dir, "dist")); return {}; }, "dist is or lies behind a symbolic link"],
      ["a supplied link", (dir) => { symlinkSync(join(outside, "real"), join(dir, "linked")); return { supplied: join(dir, "linked") }; }, "the supplied path is or lies behind a symbolic link"],
      [".next itself a link to outside", (dir) => { mkdirSync(join(outside, "nx", "static"), { recursive: true }); writeFileSync(join(outside, "nx", "static", "a.js"), "x\n"); symlinkSync(join(outside, "nx"), join(dir, ".next")); return {}; }, ".next/static is or lies behind a symbolic link"],
      [".next a real folder whose static is a link", (dir) => { mkdirSync(join(dir, ".next")); symlinkSync(join(outside, "real"), join(dir, ".next", "static")); return {}; }, ".next/static is or lies behind a symbolic link"],
      [".next a link back inside the tree", (dir) => { mkdirSync(join(dir, "real-next", "static"), { recursive: true }); writeFileSync(join(dir, "real-next", "static", "a.js"), "x\n"); symlinkSync(join(dir, "real-next"), join(dir, ".next")); return {}; }, ".next/static is or lies behind a symbolic link"],
      ["a supplied link given with a trailing slash", (dir) => { symlinkSync(join(outside, "real"), join(dir, "slashed")); return { supplied: `${join(dir, "slashed")}/` }; }, "the supplied path is or lies behind a symbolic link"],
      ["a dist link back inside the tree", (dir) => { mkdirSync(join(dir, "real-dist")); writeFileSync(join(dir, "real-dist", "a.js"), "x\n"); symlinkSync(join(dir, "real-dist"), join(dir, "dist")); return {}; }, "dist is or lies behind a symbolic link"],
    ];
    for (const [label, make, expected] of cases) {
      const mark = marker();
      const dir = target({ "build-output.txt": "not a folder\n" }, mark);
      const spec = make(dir);
      const row = await rowOf(dir, spec.supplied ? { bundleDir: spec.supplied } : {});
      expect(row.coverageClass, label).toBe("core-not-run");
      expect(row.evidence, label).toContain(expected);
      // No machine path: neither the audited folder's temporary name (the marker is built at run time), nor the scratch root.
      expect(everyField(row), label).not.toContain(mark);
      expect(everyField(row), label).not.toContain(tmpdir());
      expect(everyField(row), label).not.toContain("harvey-bundle-seam-");
      expect(bundleArgument(), label).toBeUndefined();
      vi.mocked(scanSecrets).mockClear();
    }
  });

  it.skipIf(!notRoot)("is a step that did not run when a found build, or a parent of one, cannot be searched, and prints the code not the message", async () => {
    for (const [locked, built, expectedPath] of [[".next", ".next/static/chunks/a.js", ".next/static"], ["dist", "dist/a.js", "dist"]] as const) {
      const mark = marker();
      const dir = target({ [built]: "a\n" }, mark);
      chmodSync(join(dir, locked), 0);
      locked_.push(join(dir, locked));
      const row = await rowOf(dir);
      expect(row.coverageClass, locked).toBe("core-not-run");
      expect(row.evidence, locked).toMatch(new RegExp(`${expectedPath.replace(".", "\\.")} cannot be (examined|listed) \\(EACCES\\)`));
      expect(everyField(row), locked).not.toContain(mark);
      expect(everyField(row), locked).not.toContain(tmpdir());
      chmodSync(join(dir, locked), 0o755);
    }
  });

  // 169-R3-1: the first build found is the only one scanned, as on main; a later odd location draws no row.
  it.each([
    ["a link to a real build", (dir: string, outside: string) => symlinkSync(join(outside, "real"), join(dir, "dist"))],
    ["a dangling link", (dir: string) => symlinkSync(join(dir, "nowhere"), join(dir, "dist"))],
    ["a plain file", (dir: string) => writeFileSync(join(dir, "dist"), "not a folder\n")],
    ["an unreadable folder", (dir: string) => { mkdirSync(join(dir, "dist")); if (notRoot) { chmodSync(join(dir, "dist"), 0); locked_.push(join(dir, "dist")); } }],
  ])("scans a real .next/static and draws no row when dist is %s", async (_label, makeDist) => {
    const outside = mkdtempSync(join(tmpdir(), "harvey-bundle-outside-"));
    containers.push(outside);
    mkdirSync(join(outside, "real"));
    writeFileSync(join(outside, "real", "a.js"), "x\n");
    const dir = target({ ".next/static/chunks/a.js": "a\n" });
    makeDist(dir, outside);
    const findings = await runMechanicalScan({ dir, skipNetworkChecks: true });
    expect(bundleArgument()).toBe(join(dir, ".next", "static"));
    expect(bundleRows(findings)).toEqual([]);
  });

  // 169-R4-1: the build at dist WAS scanned; the row names the location passed over and never says the pass did not run.
  const passedOver: [string, (dir: string, outside: string) => void, string][] = [
    ["a linked .next", (dir: string, outside: string) => { mkdirSync(join(dir, ".next")); symlinkSync(outside, join(dir, ".next", "static")); }, ".next/static is or lies behind a symbolic link"],
    ...(notRoot ? [["an unreadable .next", (dir: string) => { mkdirSync(join(dir, ".next", "static"), { recursive: true }); chmodSync(join(dir, ".next"), 0); locked_.push(join(dir, ".next")); }, ".next/static cannot be examined (EACCES)"] as [string, (dir: string, outside: string) => void, string]] : []),
  ];
  it.each(passedOver)("scans dist and names the location it passed over beside %s", async (_label, make, expected) => {
    const outside = mkdtempSync(join(tmpdir(), "harvey-bundle-outside-"));
    containers.push(outside);
    const dir = target({ "dist/a.js": "a\n" });
    make(dir, outside);
    const row = await rowOf(dir);
    expect(bundleArgument()).toBe(join(dir, "dist"));
    expect(row.coverageClass).toBe("core-not-run");
    expect(row.title).toBe("Built-bundle secret scan covered dist only: another default build location could not be scanned");
    expect(row.evidence).toContain("The build at dist was scanned.");
    expect(row.evidence).toContain(expected);
    expect(row.impact).toBe("Client-inlined secrets (VITE_*/NEXT_PUBLIC_*/REACT_APP_* baked into the shipped JS) in the location that was passed over are not covered — a disclosed coverage gap, not a finding of zero secrets there, and M1 reads partial on this account.");
    expect(everyField(row)).not.toContain("did not run");
    expect(everyField(row)).not.toContain(tmpdir());
    expect(m1Of(row).status).toBe("partial");
  });

  it("never echoes a supplied path, inside the audited folder or outside it", async () => {
    const mark = marker();
    const dir = target({}, mark);
    for (const supplied of [join(dir, "nope"), join(tmpdir(), `${mark}-elsewhere`)]) {
      const row = await rowOf(dir, { bundleDir: supplied });
      expect(row.evidence).toContain("the --bundle path you supplied does not exist");
      expect(everyField(row)).not.toContain(mark);
      expect(everyField(row)).not.toContain(tmpdir());
    }
  });
});
