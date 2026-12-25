// GitLab#3308: a folder with its own package.json and lockfile that no workspace declares is not a
// target, so the report has to say it was seen, which package it was folded into and what did not run
// for it. Real discovery, real runAudit, real assembler and renderer; only the ten probes are fakes.

import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { AUDIT_MODULES, formatAuditCoverage, buildAuditCoverage, type EngagementEnv } from "./audit-coverage.js";
import { createAuditReplayBinding, replayAuditBundle, writeAuditReplayBundle, type AuditEvidenceInput } from "./audit-replay.js";
import { assembleEngagementDocument, deriveCoverage, recordedWithDerivedStatuses } from "./audit-report.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { runAudit, type ModuleRunner, type ProbeResult, type RunContext } from "./audit-runner.js";
import type { Finding, ReportMeta } from "./findings.js";
import { discoverTargets } from "./pentest/targets.js";
import { toSarif } from "./sarif.js";
import { findUndeclaredPackages } from "./workspaces.js";

// The hosted runner is root, which lists a mode-000 folder anyway, so the walk's answer for a refused folder is given here.
const refused = vi.hoisted(() => ({ folder: undefined as string | undefined, throws: false }));
vi.mock("./fs-walk.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./fs-walk.js")>();
  return { ...actual, findEntriesNamed: (...args: Parameters<typeof actual.findEntriesNamed>) => {
    if (refused.throws) throw new Error("walk failed");
    const walk = actual.findEntriesNamed(...args);
    return refused.folder === undefined ? walk : { found: walk.found, complete: false, stopped: `${refused.folder}: EACCES` };
  } };
});

const dirs: string[] = [];
afterEach(() => {
  refused.folder = undefined;
  refused.throws = false;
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

const ONE = "Not enumerated as a target of its own, because it has its own package.json and lockfile and the workspace declaration Harvey reads at the audited root (pnpm-workspace.yaml, otherwise package.json) does not include it:";
const M5_UNRUN = "Unless the project's knip configuration, or a workspace declaration in a package that contains it, lists it as a workspace, no knip workspace scope was taken from its package.json, so its own dependencies and entry points may not have been assessed.";
const M8_UNRUN = "Not run for it: mutation-testing runner detection from its package.json. A mutation run started from its folder only if a multi-workspace mutation plan selected a Stryker configuration there.";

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
  const SINGLE = { "package.json": pkg("client"), "package-lock.json": "{}", ...owned("server") };
  const knip = (workspaces: string[]) => JSON.stringify({ workspaces: Object.fromEntries(workspaces.map((key) => [key, {}])) });
  const stryker = JSON.stringify({ testRunner: "vitest", mutate: ["src/**/*.ts"] });
  const mutated = { mutationScore: 50, mutationScoreBasedOnCoveredCode: 50, coveredScope: [], wholeRepo: false, scopeNote: "", rows: [], lineCoverage: { status: "partial" as const }, survivors: [], survivorTotal: 0 };

  // M5 and M8 both report a finished step, the answer a configuration lookup would have to talk itself past.
  async function rows(targetDir: string) {
    const finished = runners.map((runner) => runner.module === "M5" || runner.module === "M8"
      ? { ...runner, run: (): ProbeResult => ({ kind: "examined", unitsExamined: 2, scope: "workspace scopes analysed by knip", detail: `probe ${runner.module}`, findings: [], ...(runner.module === "M8" ? { testQuality: mutated } : {}) }) }
      : runner);
    const apps = discoverTargets(targetDir).apps.map((a) => ({ name: a.name, path: a.path }));
    const { recorded } = await runAudit(finished, { targetDir, env: ENV, apps, exec: async () => ({ ok: true, output: "" }), exists: () => false });
    return { modules: new Set(recorded.map((r) => r.module)).size, m5: recorded.find((r) => r.module === "M5")!, m8: recorded.find((r) => r.module === "M8")! };
  }

  const bothStryker = { "stryker.config.json": stryker, "server/stryker.config.json": stryker, "src/a.ts": "export const a = 1;\n", "server/src/b.ts": "export const b = 1;\n" };

  it.each([
    ["no knip or Stryker config", "server", SINGLE],
    ["a knip config that names the folder", "server", { ...SINGLE, "knip.json": knip([".", "server"]) }],
    ["a knip config with a pattern key", "services/api", { "package.json": pkg("client"), "package-lock.json": "{}", ...owned("services/api"), "knip.json": knip(["services/*"]) }],
    ["a one-app monorepo whose app lists the folder", "apps/api/jobs", { "package.json": pkg("mono", { workspaces: ["apps/*"] }), "apps/api/package.json": pkg("api"), ...owned("apps/api/jobs"), "apps/api/knip.json": knip(["jobs"]) }],
    ["a Stryker config in the folder", "server", { ...SINGLE, ...bothStryker }],
  ])("M5 and M8 state the same gap and read partial with %s", async (_name, dir, files) => {
    const { m5, m8 } = await rows(makeTarget(files));
    expect(m5).toMatchObject({ status: "partial" });
    expect(textOf(m5)).toContain(`\`${dir}/\``);
    expect(m5.reason).toContain(M5_UNRUN);
    expect(m8).toMatchObject({ status: "partial" });
    expect(m8.reason).toContain(M8_UNRUN);
  });

  it("writes the same text when knip and Stryker configurations are links out of the tree", async () => {
    const outside = makeTarget({ "knip.json": knip(["server"]), "stryker.config.json": stryker });
    const linked = makeTarget(SINGLE);
    symlinkSync(join(outside, "knip.json"), join(linked, "knip.json"));
    symlinkSync(join(outside, "stryker.config.json"), join(linked, "server", "stryker.config.json"));
    const [plain, withLinks] = [await rows(makeTarget(SINGLE)), await rows(linked)];
    expect(withLinks.modules).toBe(AUDIT_MODULES.length);
    expect([textOf(withLinks.m5), textOf(withLinks.m8)]).toEqual([textOf(plain.m5), textOf(plain.m8)]);
    expect(textOf(plain.m5)).toContain(SEEN);
  });

  it("lists a member an app declares and the root does not, and words both M5 sentences for it", async () => {
    const targetDir = makeTarget({ "package.json": pkg("mono"), "apps/web/package.json": pkg("web", { workspaces: ["jobs"] }), "apps/api/package.json": pkg("api"), ...owned("apps/web/jobs") });
    expect(findUndeclaredPackages(targetDir).packages.map((p) => p.dir)).toContain("apps/web/jobs");
    const apps = ["apps/web", "apps/api"].map((name) => ({ name, path: join(targetDir, name) }));
    const perApp = runners.map((runner) => runner.module === "M5" ? { ...runner, run: (): ProbeResult[] => apps.map((app) => ({ kind: "examined", instance: app.name, unitsExamined: 1, scope: "workspace scopes analysed by knip", detail: "probe M5", findings: [] })) } : runner);
    const { recorded } = await runAudit(perApp, { targetDir, env: ENV, apps, exec: async () => ({ ok: true, output: "" }), exists: () => false });
    const web = recorded.find((r) => r.module === "M5" && r.instance === "apps/web")!;
    expect(web).toMatchObject({ status: "partial", reason: "Not enumerated as a target of its own, because it has its own package.json and lockfile and the workspace declaration Harvey reads at the audited root (pnpm-workspace.yaml, otherwise package.json) does not include it: `apps/web/jobs/` (package-lock.json, folded into `apps/web`). Unless the project's knip configuration, or a workspace declaration in a package that contains it, lists it as a workspace, no knip workspace scope was taken from its package.json, so its own dependencies and entry points may not have been assessed." });
  });

  it("words the cause for a folder a root declaration names only to exclude it", async () => {
    const { row } = await audit({ "package.json": pkg("mono", { workspaces: ["packages/*", "!packages/server"] }), "packages/web/package.json": pkg("web"), ...owned("packages/server") });
    expect(textOf(row("M2"))).toContain("Not enumerated as a target of its own, because it has its own package.json and lockfile and the workspace declaration Harvey reads at the audited root (pnpm-workspace.yaml, otherwise package.json) does not include it: `packages/server/` (package-lock.json, ");
  });

  const BAD_GLOB = ["a/[z-a]*"];

  it("records every module when an app declares a glob no expander accepts", async () => {
    const { recorded, row } = await audit({ "package.json": pkg("mono", { workspaces: ["apps/*"] }), "apps/web/package.json": pkg("web", { workspaces: BAD_GLOB }), "apps/web/a/x": "", "apps/api/package.json": pkg("api"), ...owned("tool") });
    expect(new Set(recorded.map((r) => r.module))).toEqual(new Set(AUDIT_MODULES));
    expect(textOf(row("M5", "apps/web"))).toContain("`tool/`");
  });

  it("says the search did not finish, and records every module, when the search itself throws", async () => {
    const targetDir = makeTarget({ "package.json": pkg("client"), ...owned("server") });
    refused.throws = true;
    const { recorded } = await runAudit(runners, { targetDir, env: ENV, apps: [], exec: async () => ({ ok: true, output: "" }), exists: () => false });
    expect(recorded.map((r) => r.module)).toEqual([...AUDIT_MODULES]);
    for (const module of ["M4", "M5", "M8"]) expect(recorded.find((r) => r.module === module)).toMatchObject({ status: "partial", reason: "The search for undeclared nested packages did not finish, so there may be more that were not enumerated." });
  });

  it("redacts and encodes the name of the app a folder is folded into", async () => {
    const { row } = await audit({ "package.json": pkg("mono", { workspaces: ["apps/*"] }), "apps/w\u202Eb/package.json": pkg("web"), "apps/api/package.json": pkg("api"), ...owned("apps/w\u202Eb/worker") });
    const said = textOf(row("M4", "apps/w%E2%80%AEb"));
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
      for (const shown of ["bidi%E2%80%AEdir", "tick%60dir", "line%0ARAN%20%20M1", "esc%1B[2Jdir", "REDACTED"]) expect(text).toContain(shown);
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
    const found = findUndeclaredPackages(dir);
    expect(found.packages).toEqual([{ dir: "server", lockfile: "package-lock.json" }]);
    // GitLab#3387: those left out by folder name are listed apart; a dependency folder is not a package of the repository.
    expect(found.leftOut?.map((p) => p.dir)).toEqual([".cache/i", "examples/f", "fixtures/a", "src/__fixtures__/b", "src/__tests__/e", "test/c", "tests/d", "third_party/h", "vendor/g"]);
    expect(Object.keys(found)).toEqual(["packages", "leftOut"]);
  });

  it("adds nothing to a single-package repository", async () => {
    const { doc } = await audit({ "package.json": pkg("client"), "package-lock.json": "{}" });
    expect(doc.coverage!.map(textOf).join(" ")).not.toContain("Not enumerated");
    expect(doc.coverage!.find((r) => r.module === "M5")!.status).toBe("ran");
  });
});

const LEFT_OUT = "Harvey's search for undeclared packages leaves out, by name, the folders .next, .turbo, .vercel, __fixtures__, __tests__, build, coverage, dist, examples, fixture, fixtures, generated, test, tests, third_party, vendor, vendored and any folder whose name starts with a dot:";

describe("a package under a folder left out by name is named with the rule (GitLab#3387)", () => {
  it("names tests/e2e and vendor/server in the rows, the console ledger and the report", async () => {
    const { row, console: ledger, html } = await audit({ "package.json": pkg("client"), "package-lock.json": "{}", ...owned("tests/e2e"), ...owned("vendor/server", "yarn.lock") });
    const seen = `Not enumerated as targets of their own, although each has its own package.json and lockfile, because ${LEFT_OUT} \`tests/e2e/\` (package-lock.json, folded into the root package), \`vendor/server/\` (yarn.lock, folded into the root package).`;
    for (const module of ["M4", "M9", "M10"]) expect(row(module)).toMatchObject({ status: "ran", notes: [`${seen} No separate ${module} pass was run on any of them.`] });
    for (const module of ["M5", "M8"]) expect(row(module)).toMatchObject({ status: "partial", reason: expect.stringContaining(seen) });
    expect(row("M2")).toMatchObject({ status: "ran", notes: [seen] });
    expect(ledger).toContain(seen);
    expect(html).toContain("tests/e2e/");
    expect(html).toContain("vendor/server/");
  });

  it("words one package, beside a folded one, and counts past five", async () => {
    const one = await audit({ "package.json": pkg("client"), ...owned("server"), ...owned("tests/e2e") });
    expect(textOf(one.row("M4"))).toContain(`Not enumerated as a target of its own, although it has its own package.json and lockfile, because ${LEFT_OUT} \`tests/e2e/\` (`);
    expect(textOf(one.row("M4"))).toContain("No separate M4 pass was run on any of them.");
    const many = await audit(["a", "b", "c", "d", "e", "f", "g"].reduce((all, name) => ({ ...all, ...owned(`fixtures/${name}`) }), { "package.json": pkg("client") } as Record<string, string>));
    expect(textOf(many.row("M4"))).toContain("`fixtures/e/` (package-lock.json, folded into the root package), and 2 more.");
  });
});

describe("a workspace pattern that is not expanded is disclosed, and the audit goes on (GitLab#3372)", () => {
  it.each([
    ["a class that does not compile", "apps/[z-a]*", "apps/[z-a]*", "it holds a character class that cannot be compiled"],
    ["an exclusion that does not compile", "!apps/[z-a]*", "!apps/[z-a]*", "it holds a character class that cannot be compiled"],
    ["half a surrogate pair", "apps/\uD800[z-a]", "apps/\uFFFD[z-a]", "it holds a character class that cannot be compiled"],
    ["an overlong pattern", `apps/${"a".repeat(600)}`, `apps/${"a".repeat(115)}…`, "it is longer than 512 characters"],
  ])("%s", async (_name, glob, shown, reason) => {
    const { apps, recorded, row, html } = await audit({ "package.json": pkg("mono", { workspaces: ["apps/*", glob] }), "apps/web/package.json": pkg("web") });
    expect(apps.map((a) => a.name)).toEqual(["apps/web"]);
    expect(new Set(recorded.map((r) => r.module))).toEqual(new Set(AUDIT_MODULES));
    const said = `A workspace pattern declared at the audited root was not expanded (\`${shown}\`: ${reason}), so the packages enumerated may differ from the ones the declaration names.`;
    for (const module of ["M2", "M4", "M5", "M8", "M9", "M10"]) expect(row(module)).toMatchObject({ status: "partial", reason: said });
    expect(html).toContain(shown);
  });

  it("says how many patterns were left once there are more than the cap", async () => {
    const { row } = await audit({ "package.json": pkg("mono", { workspaces: Array.from({ length: 1_007 }, (_unused, i) => `p${i}`) }) });
    expect(row("M4").reason).toContain("`p1000`: more than 1000 workspace patterns are declared");
    expect(row("M4").reason).toContain("and 2 more), so the packages enumerated");
  });
});

describe("an app folder's name is printed redacted and encoded, and stays the key (GitLab#3369)", () => {
  // Built here, so no credential-shaped string sits in the source.
  const token = (last: string): string => ["ghp", "_", "a1B2c3D4".repeat(5).slice(0, -1), last].join("");
  const NAMES = ["apps/w\u202Eb", "apps/e\u001b[2Jc", `apps/${token("x")}`];

  it("in the coverage row, the console ledger and the report", async () => {
    const files = NAMES.reduce((all, dir) => ({ ...all, [`${dir}/package.json`]: pkg("app") }), { "package.json": pkg("mono", { workspaces: ["apps/*"] }) } as Record<string, string>);
    const { apps, recorded, doc, console: ledger, html } = await auditDir(makeTarget(files));
    expect(apps.map((a) => a.name).sort()).toEqual([...NAMES].sort());
    expect(recorded.filter((r) => r.module === "M4").map((r) => r.instance).sort()).toEqual([...NAMES].sort());
    const labels = doc.coverage!.filter((r) => r.module === "M4").map((r) => r.instance).sort();
    expect(labels).toEqual(["apps/[REDACTED]", "apps/e%1B[2Jc", "apps/w%E2%80%AEb"]);
    for (const text of [ledger, html]) {
      for (const shown of labels) expect(text).toContain(shown);
      for (const raw of ["\u202E", "\u001b", token("x")]) expect(text).not.toContain(raw);
    }
  });

  it("in a row's own text that quotes the app's folder", async () => {
    const targetDir = makeTarget({ "package.json": pkg("mono") });
    const name = NAMES[0]!;
    const quoting = runners.map((runner) => runner.module === "M4" ? { ...runner, run: (): ProbeResult[] => [{ kind: "examined", instance: name, unitsExamined: 1, scope: "files", detail: `read ${targetDir}/${name}`, reason: `${name} was skipped`, notes: [`see ${name}`], findings: [] }] } : runner);
    const { recorded } = await runAudit(quoting, { targetDir, env: ENV, apps: [], exec: async () => ({ ok: true, output: "" }), exists: () => false });
    const m4 = recorded.find((r) => r.module === "M4")!;
    const said = " (The app folder name here is printed encoded or redacted, so a quoted command that names it does not run as written.)";
    expect(m4).toMatchObject({ instance: name, reason: `apps/w%E2%80%AEb was skipped${said}`, notes: [`see apps/w%E2%80%AEb${said}`], detail: expect.stringContaining("read <target>/apps/w%E2%80%AEb") });
  });

  it("inserts a folder name as literal text in a row's own detail and reason", async () => {
    const targetDir = makeTarget({ "package.json": pkg("mono") });
    const [name, label] = ["apps/w\u202Eb$&$$", "apps/w%E2%80%AEb$&$$"];
    const quoting = runners.map((runner) => runner.module === "M4" ? { ...runner, run: (): ProbeResult[] => [{ kind: "examined", instance: name, unitsExamined: 1, scope: "files", detail: `read ${name}`, reason: `${name} was skipped`, findings: [] }] } : runner);
    const { recorded } = await runAudit(quoting, { targetDir, env: ENV, apps: [], exec: async () => ({ ok: true, output: "" }), exists: () => false });
    const m4 = recorded.find((r) => r.module === "M4")!;
    expect(m4.detail).toContain(`read ${label} [`);
    expect(m4.reason).toContain(`${label} was skipped (`);
    const { coverage } = deriveCoverage(recorded, ENV, []);
    const console_ = formatAuditCoverage(buildAuditCoverage(recorded, ENV));
    for (const text of [m4.detail, m4.reason, console_, JSON.stringify(coverage), JSON.stringify(toSarif([], { coverage }))]) {
      expect(text).not.toContain("\u202E");
    }
  });

  it("keeps two names that print alike apart when derived statuses are written back", () => {
    const [first, second] = [`apps/${token("x")}`, `apps/${token("y")}`];
    const entries = [first, second].map((instance) => ({ module: "M4" as const, status: "ran" as const, instance }));
    const derived = buildAuditCoverage(entries).rows.map((r) => r.module === "M4"
      ? { module: r.module, name: r.name, instance: "apps/[REDACTED]", status: r.instance === second ? "partial" as const : "ran" as const, ...(r.instance === second ? { reason: "noticed" } : {}) }
      : { module: r.module, name: r.name, status: r.status });
    expect(recordedWithDerivedStatuses(entries, derived).map((r) => r.status)).toEqual(["ran", "partial"]);
  });
});

// Notices are paired to rows by the raw name at the end of a finding id, so these go through runAudit and the assembler.
describe("a printed app label does not break what pairs findings with rows (GitLab#3369)", () => {
  const notice = (): Finding => ({ id: "M9-NOTRUN-00", title: "The pass did not run", severity: "Info", confidence: "N/A", category: "Coverage", taxonomy: "M9 — Coverage", location: "(app)", status: "Open", evidence: "measured", impact: "not assessed", fix: "rerun", value: 1, ease: 1, safety: 1, mechanical: true, coverageClass: "core-not-run" });

  async function noticed(dirsOfApps: readonly string[]) {
    const files = dirsOfApps.reduce((all, dir) => ({ ...all, [`${dir}/package.json`]: pkg(dir) }), { "package.json": pkg("mono", { workspaces: ["packages/@acme/*"] }) } as Record<string, string>);
    const targetDir = makeTarget(files);
    const apps = discoverTargets(targetDir).apps.map((a) => ({ name: a.name, path: a.path }));
    const withNotice = runners.map((runner) => runner.module === "M9"
      ? { ...runner, run: (): ProbeResult[] => apps.map((app) => ({ kind: "examined", instance: app.name, unitsExamined: 1, scope: "files", detail: "probe M9", findings: app.name === dirsOfApps[0] ? [notice()] : [] })) }
      : runner);
    const { recorded, findings } = await runAudit(withNotice, { targetDir, env: ENV, apps, exec: async () => ({ ok: true, output: "" }), exists: () => false });
    return { recorded, findings, ...deriveCoverage(recorded, ENV, findings) };
  }

  it.each([
    ["a scoped folder", "packages/@acme/web", "packages/@acme/web"],
    ["a folder whose name is printed encoded", "packages/@acme/my web", "packages/@acme/my%20web"],
  ])("lands one app's notice on its own row only, with %s", async (_name, dir, label) => {
    const { recorded, findings, coverage, prepared } = await noticed([dir, "packages/@acme/api"]);
    const m9 = coverage.filter((r) => r.module === "M9").map((r) => [r.instance, r.status]);
    expect(m9.sort()).toEqual([["packages/@acme/api", "ran"], [label, "partial"]].sort());
    expect(prepared.map((f) => f.id)).not.toContain("COVERAGE-NOTICE-00");
    expect(recordedWithDerivedStatuses(recorded, coverage).filter((r) => r.module === "M9" && r.status === "partial").map((r) => r.instance)).toEqual([dir]);
    const sarif = JSON.stringify(toSarif(findings, { coverage }));
    expect(sarif).toContain(`[${label}]: partial`);
    expect(sarif).not.toContain("[packages/@acme/api]: partial");
  });

  it("inserts a folder name as literal text in a demoted row's reason", async () => {
    const [dir, label] = ["packages/@acme/my web$&$$", "packages/@acme/my%20web$&$$"];
    const { recorded, coverage } = await noticed([dir, "packages/@acme/api"]);
    const row = coverage.find((r) => r.module === "M9" && r.instance === label)!;
    expect(row.reason).toContain(`M9-NOTRUN-00@${label}`);
    for (const text of [row.reason, formatAuditCoverage(buildAuditCoverage(recordedWithDerivedStatuses(recorded, coverage), ENV)), JSON.stringify(toSarif([], { coverage: coverage.map((r) => ({ ...r, notices: [] })) }))]) {
      expect(text).not.toContain("my web");
    }
  });

  it("prints the name in the row for a notice that matches no app", async () => {
    const { recorded } = await noticed(["packages/@acme/web", "packages/@acme/api"]);
    const stray = { ...notice(), id: "M9-NOTRUN-00@packages/@acme/gone\u202E" };
    const row = deriveCoverage(recorded, ENV, [stray]).prepared.find((f) => f.id === "COVERAGE-NOTICE-00")!;
    expect(row.evidence).toContain("M9-NOTRUN-00@packages/@acme/gone%E2%80%AE (module M9; instance `packages/@acme/gone%E2%80%AE` matched no coverage row)");
    expect(row.evidence).not.toContain("\u202E");
  });

  it("prints the name in coverage-gap messages and in the M10 not-run reason", () => {
    const instance = "apps/w\u202Eb";
    const gaps = buildAuditCoverage([{ module: "M4", status: "partial", instance }, { module: "M4", status: "ran", instance }]).gaps.map((g) => g.problem).join(" ");
    expect(gaps).toContain("recorded twice — ambiguous coverage for M4 (instance apps/w%E2%80%AEb)");
    expect(gaps).toContain("M4 (apps/w%E2%80%AEb) recorded \"partial\" with no reason");
    expect(gaps).not.toContain("\u202E");
    const { prepared } = deriveCoverage([{ module: "M10", status: "requires-live-run", reason: "no schema", instance }], ENV, []);
    const escalation = prepared.find((f) => f.id === "M10-ESCALATION-00")!;
    expect(JSON.stringify(escalation)).toContain("apps/w%E2%80%AEb: no schema");
    expect(JSON.stringify(escalation)).not.toContain("\u202E");
  });

  // A command in a row has to run as written, or say why it does not.
  it("keeps a scoped app's name in the M10 re-run command, and writes a placeholder for a name printed otherwise", async () => {
    const targetDir = makeTarget({ "package.json": pkg("mono") });
    const apps = ["packages/@acme/web", "apps/my web"].map((name) => ({ name, path: join(targetDir, name) }));
    const m10 = AUDIT_RUNNERS.find((r) => r.module === "M10")!;
    const reports = await m10.run({ targetDir, env: ENV, apps, exec: async () => ({ ok: true, output: "" }), exists: () => false });
    const [scoped, spaced] = (reports as ProbeResult[]).map((r) => (r.kind === "not-assessed" ? r.falsifier : ""));
    expect(scoped).toContain("run-audit --schema packages/@acme/web=<path>");
    expect(spaced).toContain("run-audit --schema <app>=<path>, where <app> is this app's folder name, printed here encoded or redacted");
    expect(spaced).not.toContain("my web");
  });
});
