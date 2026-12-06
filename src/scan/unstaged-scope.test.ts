// GitLab #2617: a directory-link loop made the scan scope copy refuse, and quick-scan exited 1 with no output. By operator
// ruling the refusal stays and is disclosed: no link is left out of a copy to make one. These rows drive quick-scan's
// mechanical entry (runMechanicalScanOrDiscloseLoop, the real scope copy and the real mechanical scan behind it) over the
// issue's tree and over every shape that defeated the earlier attempt (!477), where a cut link took product code out of the
// scan while the report called it assessed. Each must now be disclosed as a scan that did not run, never cut. Failing
// direction: on main the entry does not exist and the same trees end with the scope copy's cyclic-alias refusal.
// Network, secrets and Semgrep are stubbed as in scope-alias-disclosure.test.ts; only the loop-free rows reach them.
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import type { Finding, ReportMeta } from "../findings.js";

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

const { runMechanicalScanOrDiscloseLoop } = await import("./unstaged-scope.js");
const { MECHANICAL_REGISTRY } = await import("./mechanical-engine-registry.js");

const meta: ReportMeta = {
  client: "Link loop fixture", subtitle: "Scope loops", date: "2026-12-06", commit: "fixture",
  auditor: "Harvey", confidential: false, overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture",
  headline: "Loop disclosure", scope: "Owned fixture", methodology: "Offline", outOfScope: "Live",
};

const dirs: string[] = [];
afterEach(() => { for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true }); });

type Tree = { files?: Record<string, string>; links: Record<string, string>; git?: "all" | "force-ignored" };

function target({ files = {}, links, git }: Tree): string {
  const repo = realpathSync(mkdtempSync(join(tmpdir(), "harvey-link-loop-")));
  dirs.push(repo);
  for (const [path, text] of Object.entries({ "package.json": JSON.stringify({ name: "x", version: "1.0.0" }), "src/main.ts": "export const main = 1;\n", ...files })) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), text);
  }
  for (const [path, linkTarget] of Object.entries(links)) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    mkdirSync(join(dirname(join(repo, path)), linkTarget), { recursive: true });
    symlinkSync(linkTarget, join(repo, path), "dir");
  }
  if (git) {
    execFileSync("git", ["init", "-q", repo]);
    execFileSync("git", ["-C", repo, "add", "-A"]);
    if (git === "force-ignored") execFileSync("git", ["-C", repo, "add", "-f", "."]);
  }
  return repo;
}

const ISSUE_TREE: Tree = {
  files: { ".gitignore": "ignored/\n", "linked/b.ts": "export const b = 2;\n" },
  links: { "ignored/self": ".", "ignored/loop": "../linked", "linked/back": "../ignored" },
};

const scan = (dir: string) => runMechanicalScanOrDiscloseLoop({ dir, skipNetworkChecks: true, handrolledIndicators: true });

async function disclosed(dir: string) {
  const result = await scan(dir);
  if (!("notAssessed" in result)) throw new Error("the mechanical scan ran over a tree that holds a directory-link loop");
  return result;
}

describe("quick-scan's mechanical entry discloses a directory-link loop instead of ending the run (#2617)", () => {
  it.each([
    ["the issue's tree, a plain folder", ISSUE_TREE, ["ignored/loop", "linked/back"]],
    ["the issue's tree, Git-tracked with the ignored links forced in", { ...ISSUE_TREE, git: "force-ignored" as const }, ["ignored/loop", "linked/back"]],
    // 477-S3-1: a product alias into __mocks__ with a link back.
    ["a product alias into __mocks__ with a link back", { files: { "Lib/real.ts": "export const real = 1;\n", "__mocks__/api/mock.ts": "export const mock = 1;\n" }, links: { "Lib/api": "../__mocks__/api", "__mocks__/api/back": "../../Lib" }, git: "all" as const }, ["Lib/api", "__mocks__/api/back"]],
    // 477-S4-1: the three-link shape; src/p leads into the loop and is not on it.
    ["the three-link shape through __fixtures__", { files: { "__fixtures__/p/client.ts": "export const client = 1;\n" }, links: { "src/p": "../__fixtures__/p", "__fixtures__/p/lib": "../q", "__fixtures__/q/z": "../p" } }, ["__fixtures__/p/lib", "__fixtures__/q/z"]],
    // 477-R4-1: a product link into fixtures/ with a link back.
    ["a product link into fixtures/ with a link back", { files: { "fixtures/api/route.ts": "export const route = 1;\n" }, links: { "a/api": "../fixtures/api", "fixtures/api/back": "../../a" } }, ["a/api", "fixtures/api/back"]],
    // Several loops in one run, in two orders; each is named and the decoy is not.
    ["two loops and a decoy", { links: { "a/x": "../b", "b/y": "../a", "m/x": "../n", "n/y": "../m", "z/decoy": "../n" } }, ["a/x", "b/y", "m/x", "n/y"]],
    ["a decoy met first, then two loops", { links: { "0/in": "../m", "m/x": "../n", "n/y": "../m", "s/x": "../t", "t/y": "../s" } }, ["m/x", "n/y", "s/x", "t/y"]],
  ])("%s: no mechanical pass runs, M1-LOOP-00 names each looping link and no host path", async (_label, tree, looping) => {
    const dir = target(tree);
    const result = await disclosed(dir);
    expect(result.findings.map((finding) => finding.id)).toEqual(["M1-LOOP-00"]);
    const [row] = result.findings as [Finding];
    for (const link of looping) {
      expect(row.evidence).toContain(link);
      expect(result.notAssessed.reason).toContain(link);
    }
    expect(row.title).toBe(`Mechanical (M1) scan not run: ${looping.length} directory links in the target form a loop`);
    expect(result.sourcePopulation.admitted.files).toBe(0);
    expect(result.sourcePopulation.productJsTs.files).toBe(0);
    for (const text of [JSON.stringify(result), row.evidence]) {
      expect(text).not.toContain(dir);
      expect(text).not.toContain(tmpdir());
    }
    expect(runSemgrep).not.toHaveBeenCalled();
  });

  it("names a link with a control character encoded, never raw", async () => {
    const result = await disclosed(target({ links: { "ignored/lo\top": "../linked", "linked/back": "../ignored" } }));
    expect(result.findings[0]!.evidence).toContain("ignored/lo%09op");
    expect(JSON.stringify(result)).not.toContain("\\t");
  });

  // 477-S2-2: in a Git checkout only tracked links are copied, so a loop that closes through an untracked link is no loop in
  // the copy: the scan runs exactly as on main and nothing is disclosed.
  it("runs the mechanical scan, as on main, when the loop closes only through an untracked link", async () => {
    const dir = target({ files: { "zdir/z.ts": "export const z = 1;\n" }, links: { "a/back": "../zdir" }, git: "all" });
    symlinkSync("../a", join(dir, "zdir", "loop"), "dir");
    const result = await scan(dir);
    expect("notAssessed" in result).toBe(false);
    expect(result.findings.some((finding) => finding.id === "M1-LOOP-00")).toBe(false);
    expect(result.sourcePopulation.productJsTs.files).toBeGreaterThan(0);
  });

  it("lists in the row every module whose passes run inside the mechanical scan", async () => {
    const [row] = (await disclosed(target(ISSUE_TREE))).findings as [Finding];
    const modules = [...new Set(MECHANICAL_REGISTRY.map((entry) => entry.module))].filter((module) => module !== "M1").sort();
    expect(modules.length).toBeGreaterThan(0);
    const insideScan = row.evidence.slice(0, row.evidence.indexOf("The passes that read the target in place"));
    for (const module of modules) expect(insideScan, module).toContain(module);
  });

  it("delivers the row to the assembled engagement document and its rendered report", async () => {
    const result = await disclosed(target(ISSUE_TREE));
    const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "fixture", reason: result.notAssessed.reason }],
      { connected: false, dynamic: false, llm: false }, result.findings, meta);
    expect(document.findings.map((finding) => finding.id)).toContain("M1-LOOP-00");
    const html = buildHtml(document);
    expect(html).toContain("M1-LOOP-00");
    expect(html).toContain("ignored/loop");
    expect(html).toContain("linked/back");
  });
});
