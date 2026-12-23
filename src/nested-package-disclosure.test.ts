// GitLab#3308: a folder with its own package.json and lockfile that no workspace declares is not a
// target, so the report has to say it was seen, which package it was folded into and what did not run
// for it. Real discovery, real runAudit, real assembler and renderer; only the ten probes are fakes.

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { AUDIT_MODULES, formatAuditCoverage, buildAuditCoverage, type EngagementEnv } from "./audit-coverage.js";
import { createAuditReplayBinding, replayAuditBundle, writeAuditReplayBundle, type AuditEvidenceInput } from "./audit-replay.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type ModuleRunner, type ProbeResult, type RunContext } from "./audit-runner.js";
import type { ReportMeta } from "./findings.js";
import { discoverTargets } from "./pentest/targets.js";
import { findUndeclaredPackages } from "./workspaces.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";

// The hosted runner is root, which lists a mode-000 folder anyway, so the walk's answer for a refused folder is given here.
const refused = vi.hoisted(() => ({ folder: undefined as string | undefined }));
vi.mock("./fs-walk.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./fs-walk.js")>();
  return { ...actual, findEntriesNamed: (...args: Parameters<typeof actual.findEntriesNamed>) => {
    const walk = actual.findEntriesNamed(...args);
    return refused.folder === undefined ? walk : { found: walk.found, complete: false, stopped: `${refused.folder}: EACCES` };
  } };
});

const dirs: string[] = [];
afterEach(() => {
  refused.folder = undefined;
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function makeTarget(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-nested-"));
  dirs.push(dir);
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), text);
  }
  return dir;
}

const pkg = (name: string, extra: object = {}): string => JSON.stringify({ name, ...extra });
const owned = (dir: string, lockfile = "package-lock.json"): Record<string, string> => ({
  [`${dir}/package.json`]: pkg(dir),
  [`${dir}/${lockfile}`]: "{}",
});

const ENV: EngagementEnv = { connected: false, dynamic: false, llm: false };
const META: ReportMeta = {
  client: "Acme", subtitle: "Full audit", date: "2026-12-23", commit: "abc1234", auditor: "Harvey",
  confidential: true, overallHealth: 6, tenantIsolation: "Not verified", authModel: "Supabase",
  headline: "Ten-module audit", scope: "the app repo", methodology: "Static tier.", outOfScope: "Live probing.",
};

// Probes that fan out over the enumerated apps the way the per-app tiers do.
const PER_APP = ["M4", "M5", "M9", "M10"];
const runners: ModuleRunner[] = AUDIT_MODULES.map((module) => ({
  module,
  producers: [],
  typed: true,
  run: (ctx: RunContext) => {
    const one = (instance?: string): ProbeResult => ({ kind: "examined", unitsExamined: 1, scope: "files", detail: `probe ${module}`, findings: [], ...(instance ? { instance } : {}) });
    return PER_APP.includes(module) && (ctx.apps?.length ?? 0) > 1 ? ctx.apps!.map((app) => one(app.name)) : one();
  },
}));

async function auditDir(targetDir: string) {
  const apps = discoverTargets(targetDir).apps.map((a) => ({ name: a.name, path: a.path }));
  const retained: AuditEvidenceInput[] = [];
  const raw = join(makeTarget({ "owning-run.json": "{}" }), "owning-run.json");
  const { recorded } = await runAudit(runners, {
    targetDir, env: ENV, apps, exec: async () => ({ ok: true, output: "" }), exists: () => false,
    retainModuleResult: (module, reports) => {
      for (const result of reports as readonly ProbeResult[]) retained.push({ scope: { module, workspace: result.instance ?? ".", tier: "source", surface: "module", wholeModule: true }, generatedAt: new Date(Date.now() - 2000).toISOString(), producer: { name: module, version: "test" }, result, rawArtifacts: [raw] });
    },
  });
  const doc = assembleEngagementDocument(recorded, ENV, [], META);
  const row = (module: string, instance?: string) => doc.coverage!.find((r) => r.module === module && r.instance === instance)!;
  const console_ = formatAuditCoverage(buildAuditCoverage(recorded, ENV));
  return { apps, recorded, retained, doc, row, console: console_, html: buildHtml(doc) };
}

const audit = (files: Record<string, string>) => auditDir(makeTarget(files));
const textOf = (row: { reason?: string; notes?: string[] }): string => [row.reason, ...(row.notes ?? [])].filter(Boolean).join(" ");

const ONE = "Not enumerated as a target of its own, because it has its own package.json and lockfile and no workspace declaration names it:";
const M5_UNRUN = "Not run for it: a knip workspace scope taken from its package.json, so its own dependencies and entry points were not assessed.";
const M8_UNRUN = "Not run for it: mutation-testing runner detection from its package.json, and a mutation run started from its folder.";

describe("an undeclared nested package is disclosed, never silently folded (GitLab#3308)", () => {
  it("names the folder, its parent and the steps that did not run, in the coverage rows and the report", async () => {
    const { apps, row, html } = await audit({ "package.json": pkg("client"), "package-lock.json": "{}", ...owned("server") });
    expect(apps.map((a) => a.name)).toEqual(["root"]);
    const seen = `${ONE} \`server/\` (package-lock.json, folded into the root package).`;
    expect(row("M5")).toMatchObject({ status: "partial", reason: `${seen} ${M5_UNRUN}` });
    expect(row("M8")).toMatchObject({ status: "partial", reason: `${seen} ${M8_UNRUN}` });
    for (const module of ["M4", "M9", "M10"]) expect(row(module)).toMatchObject({ status: "ran", notes: [`${seen} No separate ${module} pass was run on it.`] });
    expect(row("M2")).toMatchObject({ status: "ran", notes: [seen] });
    expect(textOf(row("M1"))).not.toContain("server");
    for (const words of [seen, M5_UNRUN, M8_UNRUN]) expect(html).toContain(words);
  });

  const SEEN = `${ONE} \`server/\` (package-lock.json, folded into the root package).`;
  const M5_UNKNOWN = "Unless the project's knip configuration or an app's own workspace declaration lists it, no knip workspace scope was taken from it, so its own dependencies and entry points may not have been assessed.";
  const M8_DETECTION = "Not run for it: mutation-testing runner detection from its package.json.";
  const SINGLE = { "package.json": pkg("client"), "package-lock.json": "{}", ...owned("server") };
  const knip = (workspaces: string[]) => JSON.stringify({ workspaces: Object.fromEntries(workspaces.map((key) => [key, {}])) });

  // The real M5 module, so the scope text the decision reads is the one the runner writes.
  async function auditM5(files: Record<string, string>, stderr = "M5 dead code across 2 scope(s)") {
    const targetDir = makeTarget(files);
    const apps = discoverTargets(targetDir).apps.map((a) => ({ name: a.name, path: a.path }));
    const real = runners.map((runner) => runner.module === "M5" ? AUDIT_RUNNERS.find((r) => r.module === "M5")! : runner);
    const exec = async (_command: string, args: string[]) => args[0] === "quality-scan" ? { ok: true, output: "[]", stderr } : { ok: false, output: "no source tier" };
    const { recorded } = await runAudit(real, { targetDir, env: ENV, apps, exec, exists: () => true });
    return (instance?: string) => recorded.find((r) => r.module === "M5" && r.instance === instance)!;
  }

  it.each([
    ["no knip config", {}, M5_UNRUN],
    ["a knip.json without workspaces", { "knip.json": JSON.stringify({ entry: ["index.ts"] }) }, M5_UNRUN],
    ["a knip.json listing another folder", { "knip.json": knip(["tools"]) }, M5_UNRUN],
    ["a knip.json ignoring the folder", { "knip.json": JSON.stringify({ workspaces: { server: {} }, ignoreWorkspaces: ["server"] }) }, M5_UNRUN],
    ["an executable knip config", { "knip.ts": "export default {};" }, M5_UNKNOWN],
    ["an unreadable knip.json", { "knip.json": "{" }, M5_UNKNOWN],
  ])("M5 with %s keeps the gap and reads partial", async (_name, extra, sentence) => {
    const row = (await auditM5({ ...SINGLE, ...extra }))();
    expect(row.status).toBe("partial");
    expect(row.reason).toContain(`${SEEN} ${sentence}`);
  });

  it.each([
    ["knip.json", { "knip.json": knip([".", "server"]) }],
    ["package.json#knip", { "package.json": pkg("client", { knip: { workspaces: { "./server/": {} } } }) }],
  ])("M5 claims no gap when %s names the folder and knip ran", async (_name, extra) => {
    const row = (await auditM5({ ...SINGLE, ...extra }))();
    expect(row.reason ?? "").not.toContain("knip workspace scope");
    expect(textOf(row)).toContain(SEEN);
  });

  it("M5 keeps the gap when knip did not run, whatever the configuration names", async () => {
    const row = (await auditM5({ ...SINGLE, "knip.json": knip(["server"]) }, ""))();
    expect(row.reason).toContain(M5_UNRUN);
  });

  it("M5 decides per folder: a sibling app's config proves nothing, and an app's own declaration is unknown", async () => {
    const mono = { "package.json": pkg("mono", { workspaces: ["apps/*"] }), "apps/web/package.json": pkg("web"), "apps/api/package.json": pkg("api"), ...owned("apps/api/jobs") };
    const sibling = await auditM5({ ...mono, "apps/web/knip.json": knip(["jobs"]) });
    expect(sibling("apps/api").reason).toContain("taken from its package.json, so its own dependencies and entry points were not assessed.");
    const declared = await auditM5({ ...mono, "apps/api/package.json": pkg("api", { workspaces: ["jobs"] }), ...owned("apps/api/other") });
    expect(declared("apps/api").reason).toContain("For each of them: unless the project's knip configuration or an app's own workspace declaration lists that folder");
  });

  const mutated = { mutationScore: 50, mutationScoreBasedOnCoveredCode: 50, coveredScope: [], wholeRepo: false, scopeNote: "", rows: [], lineCoverage: { status: "partial" as const }, survivors: [], survivorTotal: 0 };
  const stryker = (mutate: string[]) => JSON.stringify({ testRunner: "vitest", mutate });
  async function auditM8(extra: Record<string, string>, measured = true, reason?: string) {
    const targetDir = makeTarget({ ...SINGLE, "src/a.ts": "export const a = 1;\n", "server/src/b.ts": "export const b = 1;\n", ...extra });
    const withRun = runners.map((runner) => runner.module === "M8" && measured ? { ...runner, run: (): ProbeResult => ({ kind: "examined", unitsExamined: 1, scope: "mutants", detail: "probe M8", findings: [], testQuality: mutated, reason }) } : runner);
    const { recorded } = await runAudit(withRun, { targetDir, env: ENV, apps: [{ name: "root", path: targetDir }], exec: async () => ({ ok: true, output: "" }), exists: () => false });
    return recorded.find((r) => r.module === "M8")!;
  }
  const BOTH = { "stryker.config.json": stryker(["src/**/*.ts"]), "server/stryker.config.json": stryker(["src/**/*.ts"]) };

  it.each([
    ["no Stryker config", {}],
    ["a config only in the folder", { "server/stryker.config.json": stryker(["src/**/*.ts"]) }],
    ["an empty config in the folder", { "stryker.config.json": stryker(["src/**/*.ts"]), "server/stryker.config.json": "{}" }],
    ["a config with no mutate list", { "stryker.config.json": stryker(["src/**/*.ts"]), "server/stryker.config.json": JSON.stringify({ testRunner: "vitest" }) }],
    ["a config deeper inside the folder", { "stryker.config.json": stryker(["src/**/*.ts"]), "server/src/stryker.config.json": stryker(["**/*.ts"]) }],
  ])("M8 with %s keeps the full statement and reads partial", async (_name, extra) => {
    expect(await auditM8(extra)).toMatchObject({ status: "partial", reason: `${SEEN} ${M8_UNRUN}` });
  });

  it("M8 drops only the mutation run where the plan ran from the folder", async () => {
    expect(await auditM8(BOTH)).toMatchObject({ status: "partial", reason: `${SEEN} ${M8_DETECTION}` });
    expect(await auditM8(BOTH, false)).toMatchObject({ reason: `${SEEN} ${M8_UNRUN}` });
    expect((await auditM8(BOTH, true, "One workspace was blocked.")).reason).toBe(`One workspace was blocked. ${SEEN} ${M8_DETECTION} Because the mutation tier reports a limit, a mutation run started from it may not have completed.`);
  });

  const BAD_GLOB = ["a/[z-a]*"];

  it("records all ten modules when an app declares a glob no expander accepts", async () => {
    const { recorded, row } = await audit({ "package.json": pkg("mono", { workspaces: ["apps/*"] }), "apps/web/package.json": pkg("web", { workspaces: BAD_GLOB }), "apps/web/a/x": "", "apps/api/package.json": pkg("api"), ...owned("tool") });
    expect(new Set(recorded.map((r) => r.module)).size).toBe(10);
    expect(textOf(row("M5", "apps/web"))).toContain("`tool/`");
  });

  it("says the search did not finish, and records all ten modules, when the search itself throws", async () => {
    const targetDir = makeTarget({ "package.json": pkg("client", { workspaces: BAD_GLOB }), "a/x": "", ...owned("server") });
    const { recorded } = await runAudit(runners, { targetDir, env: ENV, apps: [], exec: async () => ({ ok: true, output: "" }), exists: () => false });
    expect(recorded.map((r) => r.module)).toEqual([...AUDIT_MODULES]);
    for (const module of ["M4", "M5", "M8"]) expect(recorded.find((r) => r.module === module)).toMatchObject({ status: "partial", reason: "The search for undeclared nested packages did not finish, so there may be more that were not enumerated." });
  });

  it("redacts and encodes the name of the app a folder is folded into", async () => {
    const { row } = await audit({ "package.json": pkg("mono", { workspaces: ["apps/*"] }), "apps/w\u202Eb/package.json": pkg("web"), "apps/api/package.json": pkg("api"), ...owned("apps/w\u202Eb/worker") });
    const said = textOf(row("M4", "apps/w\u202Eb"));
    expect(said).toContain("folded into `apps/w%E2%80%AEb`");
    expect(said).not.toContain("\u202E");
  });

  it("states the disclosure once after a retained run is replayed", async () => {
    const target = makeTarget({ "package.json": pkg("client"), "package-lock.json": "{}", ...owned("server") });
    const fresh = await auditDir(target);
    const bundle = join(makeTarget({ "sbom.json": JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.5", components: [] }) }), "bundle");
    writeAuditReplayBundle(bundle, { binding: createAuditReplayBinding(target, {}), scopes: fresh.retained.map((pass) => pass.scope), passes: fresh.retained, sbomPath: join(dirname(bundle), "sbom.json"), meta: META });
    const replayed = (await replayAuditBundle(bundle, target)).result.recorded;
    const said = (rows: typeof replayed) => rows.map(({ module, instance, status, reason, notes }) => ({ module, instance, status, reason, notes }));
    expect(said(replayed)).toEqual(said(fresh.recorded));
    expect(said(replayed).filter((r) => r.reason?.includes("server")).map((r) => r.module)).toEqual(["M5", "M8"]);
  });

  // Built here, so no credential-shaped string sits in the source.
  const redactable = ["ghp", "_", "a1B2c3D4".repeat(5)].join("");
  const HOSTILE = [`bidi\u202Edir`, "tick`dir", "line\nRAN  M1", "esc\u001b[2Jdir", redactable];

  it("redacts, then encodes, every folder name in the row, the console ledger and the report", async () => {
    const files = HOSTILE.reduce((all, name) => ({ ...all, ...owned(name) }), { "package.json": pkg("client") } as Record<string, string>);
    const { row, console: ledger, html } = await audit(files);
    const printed = [row("M5").reason!, ledger, html];
    for (const text of printed) {
      for (const raw of ["\u202E", "tick`", "\nRAN  M1", "\u001b", redactable]) expect(text).not.toContain(raw);
      for (const shown of ["bidi%E2%80%AEdir", "tick%60dir", "line%0ARAN%20%20M1", "esc%1B%5B2Jdir", "REDACTED"]) expect(text).toContain(shown);
    }
  });

  it("lists five folders and counts the rest", async () => {
    const files = ["a", "b", "c", "d", "e", "f", "g"].reduce((all, name) => ({ ...all, ...owned(name) }), { "package.json": pkg("client") } as Record<string, string>);
    const { row } = await audit(files);
    expect(row("M5").reason).toContain("`e/` (package-lock.json, folded into the root package), and 2 more.");
    expect(row("M5").reason).not.toContain("`f/`");
  });

  it("says the search stopped, with the unreadable folder's name redacted and encoded", async () => {
    for (const name of [`bidi\u202E\`dir`, redactable]) {
      const target = makeTarget({ "package.json": pkg("client"), [`${name}/x.txt`]: "" });
      refused.folder = name;
      const { row, console: ledger, html } = await auditDir(target);
      const shown = name === redactable ? "REDACTED" : "bidi%E2%80%AE%60dir";
      expect(row("M4")).toMatchObject({ status: "partial" });
      for (const text of [row("M4").reason!, ledger, html]) {
        expect(text).toContain("did not finish");
        expect(text).toContain(shown);
        for (const raw of ["\u202E", redactable]) expect(text).not.toContain(raw);
      }
    }
  });

  it("puts each folder on the app that holds it, several in one run", async () => {
    const { row } = await audit({
      "package.json": pkg("mono", { workspaces: ["apps/*"] }),
      "apps/web/package.json": pkg("web"),
      "apps/api/package.json": pkg("api"),
      ...owned("apps/web/worker", "yarn.lock"),
      ...owned("apps/api/jobs", "pnpm-lock.yaml"),
      ...owned("tools/release", "bun.lock"),
    });
    const web = textOf(row("M5", "apps/web"));
    expect(web).toContain("`apps/web/worker/` (yarn.lock, folded into `apps/web`)");
    expect(web).not.toContain("apps/api/jobs");
    const api = textOf(row("M5", "apps/api"));
    expect(api).toContain("`apps/api/jobs/`");
    expect(api).not.toContain("apps/web/worker");
    // No enumerated app holds tools/release, so every app's row says so.
    for (const instance of ["apps/web", "apps/api"]) expect(textOf(row("M4", instance))).toContain("`tools/release/` (bun.lock, inside no enumerated package)");
    const m8 = textOf(row("M8"));
    for (const dir of ["apps/web/worker", "apps/api/jobs", "tools/release"]) expect(m8).toContain(`\`${dir}/\``);
  });

  it("does not count declared workspaces, lockfile-less folders, or dependency, fixture, test and vendored folders", () => {
    const dir = makeTarget({
      "package.json": pkg("client", { workspaces: ["packages/*"] }),
      "package-lock.json": "{}",
      ...owned("packages/declared"),
      "docs-example/package.json": pkg("no-lockfile"),
      ...["node_modules/dep", "fixtures/a", "src/__fixtures__/b", "test/c", "tests/d", "src/__tests__/e", "examples/f", "vendor/g", "third_party/h", ".cache/i"].reduce((all, path) => ({ ...all, ...owned(path) }), {}),
      ...owned("server"),
    });
    expect(findUndeclaredPackages(dir)).toEqual({ packages: [{ dir: "server", lockfile: "package-lock.json" }] });
  });

  it("adds nothing to a single-package repository", async () => {
    const { doc } = await audit({ "package.json": pkg("client"), "package-lock.json": "{}" });
    expect(doc.coverage!.map(textOf).join(" ")).not.toContain("Not enumerated");
    expect(doc.coverage!.find((r) => r.module === "M5")!.status).toBe("ran");
  });
});
