// GitLab#3308: a folder with its own package.json and lockfile that no workspace declares is not a
// target, so the report has to say it was seen, which package it was folded into and what did not run
// for it. Real discovery, real runAudit, real assembler and renderer; only the ten probes are fakes.

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { AUDIT_MODULES, type EngagementEnv } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type ModuleRunner, type ProbeResult, type RunContext } from "./audit-runner.js";
import type { ReportMeta } from "./findings.js";
import { discoverTargets } from "./pentest/targets.js";
import { findUndeclaredPackages } from "./workspaces.js";

const dirs: string[] = [];
afterEach(() => {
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

async function audit(files: Record<string, string>) {
  const targetDir = makeTarget(files);
  const apps = discoverTargets(targetDir).apps.map((a) => ({ name: a.name, path: a.path }));
  const { recorded } = await runAudit(runners, { targetDir, env: ENV, apps, exec: async () => ({ ok: true, output: "" }), exists: () => false });
  const doc = assembleEngagementDocument(recorded, ENV, [], META);
  const row = (module: string, instance?: string) => doc.coverage!.find((r) => r.module === module && r.instance === instance)!;
  return { apps, doc, row, html: buildHtml(doc) };
}

const textOf = (row: { reason?: string; notes?: string[] }): string => [row.reason, ...(row.notes ?? [])].join(" ");

describe("an undeclared nested package is disclosed, never silently folded (GitLab#3308)", () => {
  it("names the folder, its parent and the steps that did not run, in the coverage rows and the report", async () => {
    const { apps, row, html } = await audit({ "package.json": pkg("client"), "package-lock.json": "{}", ...owned("server") });
    expect(apps.map((a) => a.name)).toEqual(["root"]);
    const seen = "`server/` has its own package.json and package-lock.json but is not a declared workspace, so it was not enumerated as a target of its own: it is folded into the root package.";
    expect(row("M5")).toMatchObject({ status: "partial", reason: `${seen} Not run for it: a per-app M5 run, including a knip workspace scope taken from its package.json.` });
    expect(row("M8")).toMatchObject({ status: "partial", reason: `${seen} Not run for it: test-runner detection from its package.json, and a mutation run of its own test suite.` });
    for (const module of ["M4", "M9", "M10"]) expect(row(module)).toMatchObject({ status: "ran", notes: [`${seen} ${module} was not run separately for it.`] });
    expect(textOf(row("M1"))).not.toContain("server");
    for (const words of [seen, "a knip workspace scope taken from its package.json", "test-runner detection from its package.json"]) expect(html).toContain(words);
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
    expect(web).toContain("`apps/web/worker/` has its own package.json and yarn.lock");
    expect(web).toContain("folded into `apps/web`");
    expect(web).not.toContain("apps/api/jobs");
    const api = textOf(row("M5", "apps/api"));
    expect(api).toContain("`apps/api/jobs/`");
    expect(api).not.toContain("apps/web/worker");
    // No enumerated app holds tools/release, so every app's row says so.
    for (const instance of ["apps/web", "apps/api"]) expect(textOf(row("M4", instance))).toContain("`tools/release/` has its own package.json and bun.lock but is not a declared workspace, so it was not enumerated as a target of its own: no enumerated package contains it.");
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
    expect(doc.coverage!.map(textOf).join(" ")).not.toContain("not a declared workspace");
    expect(doc.coverage!.find((r) => r.module === "M5")!.status).toBe("ran");
  });
});
