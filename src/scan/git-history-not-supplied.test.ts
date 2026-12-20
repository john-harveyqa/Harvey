import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { AUDIT_MODULES, type ModuleCoverage } from "../audit-coverage.js";
import { assembleEngagementDocument } from "../audit-report.js";
import type { Finding, ReportMeta } from "../findings.js";
import { GIT_HISTORY_UNUSABLE_PREFIX, gitHistoryInput, gitRefusalOf } from "./git-probe.js";
import { resolveScanScope } from "./scan-scope.js";
import { gitHistoryRootDisclosure } from "./secrets.js";

// GitLab#3216 (operator ruling 2026-12-20): the git-history decision of the secrets phase, as scanSecrets takes it from git's own answers, on a folder that holds no git history
// (an archive export, or a folder inside a repository) and on a repository git refuses to read. The first is an input the run was
// never given, so M1 stays Assessed beside a row that says "not assessed in this run"; the second is a step that did not run.
const META: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-20", commit: "abc", auditor: "a", confidential: true,
  overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc",
  methodology: "m", outOfScope: "none",
};
const everyModuleRan = (): ModuleCoverage[] => AUDIT_MODULES.map((module) => ({ module, status: "ran" as const, detail: `ran ${module}` }));

const dirs: string[] = [];
const hook = process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER;
afterEach(() => {
  if (hook === undefined) delete process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER;
  else process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER = hook;
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

type Delivery = "archive" | "subdirectory of a repository" | "repository root" | "repository git refuses to read";

function historyRow(delivery: Delivery): Finding | undefined {
  const parent = mkdtempSync(join(tmpdir(), "harvey-history-input-"));
  dirs.push(parent);
  const dir = delivery === "subdirectory of a repository" ? join(parent, "app") : parent;
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "app.js"), "export const answer = 42;\n");
  if (delivery !== "archive") {
    execFileSync("git", ["init", "-q", parent]);
    execFileSync("git", ["-C", parent, "add", "-A"]);
    execFileSync("git", ["-C", parent, "-c", "user.email=t@example.test", "-c", "user.name=t", "commit", "-q", "-m", "init"]);
  }
  // The hook is set after the fixture's own git commands, and only for the case that names it.
  if (delivery === "repository git refuses to read") process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER = "1";
  const scope = resolveScanScope(dir);
  try {
    return gitHistoryRootDisclosure(gitHistoryInput(dir), scope.gitRefusal, dir);
  } finally {
    scope.cleanup();
    delete process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER;
  }
}

const m1Of = (findings: Finding[]) => assembleEngagementDocument(everyModuleRan(), { connected: false, dynamic: false, llm: false }, findings, META).coverage!.find((row) => row.module === "M1")!;

describe("the git-history secret row follows what the run was given (GitLab#3216)", () => {
  const cases: [Delivery, string | undefined, "ran" | "partial"][] = [
    ["archive", "optional-scope", "ran"],
    ["subdirectory of a repository", "optional-scope", "ran"],
    ["repository git refuses to read", "core-not-run", "partial"],
    ["repository root", undefined, "ran"],
  ];
  it.each(cases)("%s: the row's class and M1's status", (delivery, coverageClass, status) => {
    const row = historyRow(delivery);
    expect([row?.id, row?.coverageClass, m1Of(row ? [row] : []).status]).toEqual([coverageClass ? "SEC-TH-GH-00" : undefined, coverageClass, status]);
  });
  // The deliveries share one process and one environment: each answer must hold in either order.
  it("gives the same answers in the reverse order", () => {
    const read = (order: typeof cases) => order.map(([delivery]) => historyRow(delivery)?.coverageClass);
    expect(read([...cases].reverse())).toEqual([...cases].reverse().map(([, coverageClass]) => coverageClass));
    expect(read(cases)).toEqual(cases.map(([, coverageClass]) => coverageClass));
  });
});

// GitLab#3216 round 1 (203-S1-1): "no history was supplied" is read from the delivered tree, not from git's answer. A `.git` entry of any
// kind at the root or below it, a search that could not finish, or no git to ask, is history that is there (or cannot be shown absent),
// so the row stays a step that did not run. Each shape is built from a real repository and damaged the way a delivery can be.
describe("history that is in the tree is never read as 'no history was supplied' (203-S1-1)", () => {
  const commit = (repo: string): void => {
    execFileSync("git", ["init", "-q", repo]);
    writeFileSync(join(repo, "creds.js"), "export const k = 1;\n");
    execFileSync("git", ["-C", repo, "add", "-A"]);
    execFileSync("git", ["-C", repo, "-c", "user.email=t@example.test", "-c", "user.name=t", "commit", "-q", "-m", "init"]);
  };
  const build = (shape: string): string => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-history-shape-"));
    dirs.push(dir);
    writeFileSync(join(dir, "app.js"), "export const answer = 42;\n");
    if (shape === "damaged HEAD") { commit(dir); writeFileSync(join(dir, ".git", "HEAD"), "garbage\n"); }
    else if (shape === "missing objects directory") { commit(dir); rmSync(join(dir, ".git", "objects"), { recursive: true, force: true }); }
    else if (shape === "empty .git folder") mkdirSync(join(dir, ".git"));
    else if (shape === "nested repository") { mkdirSync(join(dir, "nested", "inner"), { recursive: true }); commit(join(dir, "nested", "inner")); }
    else if (shape === "dangling .git link") symlinkSync(join(dir, "no-such-place"), join(dir, ".git"));
    else if (shape === "gitfile to a missing folder") writeFileSync(join(dir, ".git"), `gitdir: ${join(dir, "no-such-gitdir")}\n`);
    return dir;
  };
  const rowOf = (dir: string): Finding | undefined => gitHistoryRootDisclosure(gitHistoryInput(dir), undefined, dir);

  const shapes: [string, string | undefined][] = [
    ["damaged HEAD", ".git"], ["missing objects directory", ".git"], ["empty .git folder", ".git"], ["nested repository", "nested/inner/.git"],
    ["dangling .git link", ".git"], ["gitfile to a missing folder", ".git"],
  ];
  it.each(shapes)("%s stays a step that did not run, naming the entry", (shape, entry) => {
    const row = rowOf(build(shape));
    expect(row).toMatchObject({ id: "SEC-TH-GH-00", coverageClass: "core-not-run" });
    expect(row!.evidence).toContain(JSON.stringify(entry));
    expect(row!.evidence).not.toContain("no git history was supplied");
    expect(m1Of([row!]).status).toBe("partial");
  });

  it("the paid runner's note takes the same decision from the same function", () => {
    for (const [shape] of shapes) expect(gitRefusalOf(build(shape)), shape).toMatch(new RegExp(`^${GIT_HISTORY_UNUSABLE_PREFIX}`));
    expect(gitRefusalOf(build("archive"))).toBeUndefined();
  });

  it("an archive and a folder inside a repository still read optional scope, in either order", () => {
    const parent = mkdtempSync(join(tmpdir(), "harvey-history-sub-"));
    dirs.push(parent);
    mkdirSync(join(parent, "app"));
    writeFileSync(join(parent, "app", "app.js"), "export const answer = 42;\n");
    commit(parent);
    const trees = [build("archive"), join(parent, "app")];
    for (const order of [trees, [...trees].reverse()]) for (const dir of order) expect(rowOf(dir)).toMatchObject({ coverageClass: "optional-scope" });
  });

  it("a search that cannot finish is unknown, not absent", () => {
    const dir = build("archive");
    mkdirSync(join(dir, "locked"));
    writeFileSync(join(dir, "locked", "x.js"), "1\n");
    chmodSync(join(dir, "locked"), 0o000);
    try {
      if (process.getuid?.() === 0) return; // root reads any folder, so the shape cannot be built
      expect(rowOf(dir)).toMatchObject({ coverageClass: "core-not-run" });
    } finally {
      chmodSync(join(dir, "locked"), 0o755);
    }
  });

  it("no git binary is a step that did not run, not 'no history was supplied'", () => {
    const dir = build("archive");
    const path = process.env.PATH;
    process.env.PATH = mkdtempSync(join(tmpdir(), "harvey-no-git-"));
    dirs.push(process.env.PATH);
    try {
      expect(rowOf(dir)).toMatchObject({ id: "SEC-TH-GH-00", coverageClass: "core-not-run" });
    } finally {
      process.env.PATH = path;
    }
  });
});
