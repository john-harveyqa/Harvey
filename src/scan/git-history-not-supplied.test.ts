import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { AUDIT_MODULES, type ModuleCoverage } from "../audit-coverage.js";
import { assembleEngagementDocument } from "../audit-report.js";
import type { Finding, ReportMeta } from "../findings.js";
import { gitRepoRootStatus } from "./git-probe.js";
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
    return gitHistoryRootDisclosure(gitRepoRootStatus(dir), scope.gitRefusal, dir);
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
