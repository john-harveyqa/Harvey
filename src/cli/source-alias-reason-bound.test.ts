// GitLab#4211: a client tree can hold thousands of links leaving it. Every reason built from them names ROW_PATHS_NAMED
// of them and states the total; unbounded, M8's output passed the probe's capture limit and the row lost its reason.
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { beginFreshAuditContext } from "../audit-context.js";
import { assembleEngagementDocument } from "../audit-report.js";
import { runAudit, type RunContext } from "../audit-runner.js";
import { AUDIT_RUNNERS } from "../audit-runners.js";
import type { ReportMeta } from "../findings.js";
import { probeExec } from "../probe-exec.js";
import { CLI as QUICK_SCAN, createQuickScanTestHarness } from "./quick-scan-test-support.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const { run, cleanup } = createQuickScanTestHarness();
const dirs: string[] = [];
afterEach(async () => {
  await cleanup();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

// `<root>/target` with `count` links at `<folder>/<name(n)>`, each to a file beside the target.
function linkedTree(count: number, folder: string, name: (n: number) => string = (n) => `l${n}.ts`): { root: string; target: string } {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-alias-bound-")));
  dirs.push(root);
  const target = join(root, "target");
  mkdirSync(join(target, "src"), { recursive: true });
  mkdirSync(join(root, "outside"));
  writeFileSync(join(target, "package.json"), JSON.stringify({ name: "fixture", scripts: { test: "vitest run" } }));
  writeFileSync(join(target, "src", "a.ts"), "export const a = 1;\n");
  for (let n = 0; n < count; n++) {
    const link = join(target, folder, name(n));
    mkdirSync(dirname(link), { recursive: true });
    writeFileSync(join(root, "outside", `o${n}`), `export const v${n} = ${n};\n`);
    symlinkSync(join(root, "outside", `o${n}`), link);
  }
  return { root, target };
}

const meta: ReportMeta = { client: "Synthetic", subtitle: "Bounded reasons", date: "2027-01-01", commit: "fixture", auditor: "Harvey", confidential: false, overallHealth: 6, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "M8", scope: "Synthetic tree", methodology: "M8", outOfScope: "Other modules" };
const named = (text: string): number => new Set(text.match(/Source alias [^ ]+\.ts(?= resolves)/g)).size;

describe("reasons over many links that leave the target are bounded (GitLab#4211)", () => {
  // The long folder name is what carries the unbounded output past the 1 MiB capture limit at 2,000 links.
  it("M8's row and the rendered report keep the source-scope reason on a tree of 2,000 links, through the real command", async () => {
    const { target } = linkedTree(2000, `src/${"n".repeat(110)}`);
    const context: RunContext = {
      targetDir: target, env: { connected: false, dynamic: false, llm: false },
      exists: existsSync, readFindings: () => [],
      exec: async (command, argv) => argv[0] === "mutation-scan"
        ? probeExec(command, argv, { cwd: REPO_ROOT })
        : { ok: true, output: "loaded 1 source files (1 product source, 0 test)" },
    };
    const runners = AUDIT_RUNNERS.map((runner) => runner.module === "M8" ? runner : {
      ...runner, run: async () => ({ kind: "not-assessed" as const, reason: "Outside this M8 fixture", provenance: "TRIED" as const, falsifier: "pnpm run-audit" }),
    });
    const delivered = await runAudit(runners, context);
    const reason = String(delivered.recorded.find((row) => row.module === "M8")?.reason);
    expect(reason).not.toContain("output-limit-exceeded");
    expect(reason).toContain("Mutation scoring did not run: Source alias src/");
    expect(reason).toContain("1980 more source alias(es) are not named here (2000 in all)");
    expect(named(reason)).toBe(20);
    const html = buildHtml(assembleEngagementDocument(delivered.recorded, context.env, delivered.findings, meta));
    expect(html).toContain("1980 more source alias(es) are not named here (2000 in all)");
  });

  it("the workspace plan counts the links its own walk finds under a folder the inventory excludes", async () => {
    const { target } = linkedTree(30, ".pnpm-store");
    writeFileSync(join(target, ".npmrc"), "store-dir=.pnpm-store\n");
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "fixture", workspaces: ["apps/*"] }));
    for (const app of ["one", "two"]) {
      mkdirSync(join(target, "apps", app), { recursive: true });
      writeFileSync(join(target, "apps", app, "package.json"), JSON.stringify({ name: app }));
    }
    const ran = await probeExec("tools/harvey-tsx", ["src/cli/mutation-scan.ts", target, "--plan"], { cwd: REPO_ROOT });
    expect(ran.ok).toBe(true);
    const note = (JSON.parse(ran.output) as { moduleRecord: { note: string } }).moduleRecord.note;
    expect(note).toContain("10 more link(s) that lead out of the target are not named here (30 in all)");
    expect(new Set(note.match(/Source alias escapes target: \.pnpm-store\/l\d+\.ts/g)).size).toBe(20);
  });

  it("the workspace plan counts second names for folders in the target apart, and still names a broken link", async () => {
    const { target } = linkedTree(0, "links");
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "fixture", workspaces: ["apps/*"] }));
    for (const app of ["one", "two"]) {
      mkdirSync(join(target, "apps", app), { recursive: true });
      writeFileSync(join(target, "apps", app, "package.json"), JSON.stringify({ name: app }));
    }
    mkdirSync(join(target, "zlinks"));
    for (let n = 0; n < 30; n++) {
      mkdirSync(join(target, "lib", `d${n}`), { recursive: true });
      writeFileSync(join(target, "lib", `d${n}`, "f.ts"), `export const v${n} = ${n};\n`);
      symlinkSync(join("..", "lib", `d${n}`), join(target, "zlinks", `z${n}`));
    }
    mkdirSync(join(target, "zz"));
    symlinkSync("absent", join(target, "zz", "broken1"));
    const ran = await probeExec("tools/harvey-tsx", ["src/cli/mutation-scan.ts", target, "--plan"], { cwd: REPO_ROOT });
    expect(ran.ok).toBe(true);
    const output = JSON.parse(ran.output) as { moduleRecord: { note: string }; mutationWorkspacePlan: { files: { path: string }[] } };
    expect(output.mutationWorkspacePlan.files.filter((file) => /^lib\/d\d+\/f\.ts$/.test(file.path))).toHaveLength(30);
    const note = output.moduleRecord.note;
    expect(note).not.toContain("is not assessed either");
    expect(note).toContain("10 more second name(s) for folders in the target are not named here (30 in all)");
    expect(new Set(note.match(/Unresolved source directory alias: zlinks\/z\d+/g)).size).toBe(20);
    expect(note).toContain("Unresolved source link: zz/broken1");
  });

  // Links in a folder that sorts before the real ones: walked in name order, the sources were counted only under the links.
  it.each([".pnpm-store", "__tests__"])("the workspace plan keeps a folder's own name and sources when 30 links to it sit in %s", async (folder) => {
    const { target } = linkedTree(0, "links");
    writeFileSync(join(target, ".npmrc"), "store-dir=.pnpm-store\n");
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "fixture", workspaces: ["apps/*"] }));
    for (const app of ["one", "two"]) {
      mkdirSync(join(target, "apps", app), { recursive: true });
      writeFileSync(join(target, "apps", app, "package.json"), JSON.stringify({ name: app }));
    }
    for (let n = 0; n < 30; n++) {
      mkdirSync(join(target, "apps", "one", "src", `d${n}`), { recursive: true });
      writeFileSync(join(target, "apps", "one", "src", `d${n}`, "f.ts"), `export const v${n} = ${n};\n`);
    }
    const plan = async (): Promise<{ note: string; sources: string[] }> => {
      const ran = await probeExec("tools/harvey-tsx", ["src/cli/mutation-scan.ts", target, "--plan"], { cwd: REPO_ROOT });
      expect(ran.ok).toBe(true);
      const output = JSON.parse(ran.output) as { moduleRecord: { note: string }; mutationWorkspacePlan: { workspaces: { directory: string; productionSources: string[] }[] } };
      return { note: output.moduleRecord.note, sources: output.mutationWorkspacePlan.workspaces.find((workspace) => workspace.directory === "apps/one")!.productionSources };
    };
    const without = await plan();
    expect(without.sources).toHaveLength(30);
    mkdirSync(join(target, folder));
    for (let n = 0; n < 30; n++) symlinkSync(join("..", "apps", "one", "src", `d${n}`), join(target, folder, `l${n}`));
    const linked = await plan();
    expect(linked.sources).toEqual(without.sources);
    expect(linked.note).toContain("10 more second name(s) for folders in the target are not named here (30 in all)");
    expect(linked.note).not.toMatch(/Unresolved source directory alias: apps\//);
  });

  it("the audit context's limitations name 20 aliases and reach the rendered report", () => {
    const { root, target } = linkedTree(30, "links");
    const engineRoot = join(root, "engine");
    mkdirSync(join(engineRoot, "src"), { recursive: true });
    writeFileSync(join(engineRoot, "src", "scanner.ts"), "export const version = 1;");
    const context = beginFreshAuditContext({ target, engineRoot, configuration: {} }).finish([]);
    const limitations = context.limitations ?? [];
    expect(limitations.filter((line) => line.startsWith("Source configuration "))).toHaveLength(20);
    expect(limitations).toContainEqual(expect.stringContaining("10 more source alias(es) are not named here (30 in all)"));
    expect(context.scopeComplete).toBe(false);
    const html = buildHtml(assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, [], meta, undefined, undefined, undefined, context));
    expect(html).toContain("10 more source alias(es) are not named here (30 in all)");
  });

  // M4's scorecard reason lists only the links that are configuration inputs, which a tree can hold by the thousand too.
  it("the quick-scan M4 reason names 20 linked rule files", async () => {
    const { root, target } = linkedTree(25, "src", (n) => `d${n}/.gitignore`);
    const out = join(root, "quick.json");
    await run([QUICK_SCAN, "--dir", target, "--json", "--out", out]);
    const report = JSON.parse(readFileSync(out, "utf8")) as { scorecard: { dimensions: { module: string; reason?: string }[] } };
    const reason = String(report.scorecard.dimensions.find((row) => row.module === "M4")?.reason);
    expect(reason).toContain("5 more source alias(es) are not named here (25 in all)");
    expect(new Set(reason.match(/Source alias src\/d\d+\/\.gitignore/g)).size).toBe(20);
  });
});
