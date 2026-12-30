// GitLab #3892: a link the scan copy leaves out for what it names is named, on M1's link row and, for a workflow path,
// on M11's unread-workflow row. Every row here goes through the real scope, scan context and configuration registry.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { buildHealthScorecard } from "../health-scorecard.js";
import { copyFilteredSourceTree } from "../source-copy.js";
import { checkComposeFiles } from "./compose-config.js";
import { admittedWorkflowPaths } from "./gha-permissions.js";
import { runRegisteredConfigurationDetectors } from "./mechanical-configuration-registry.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { resolveScanScope } from "./scan-scope.js";

const made: string[] = [];
afterEach(() => { for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true }); });
const temp = (): string => {
  const dir = mkdtempSync(join(tmpdir(), "harvey-left-out-"));
  made.push(dir);
  return dir;
};

interface Shape {
  files?: Record<string, string>;
  links: Record<string, string>;
  /** Written after `git add`, so git does not track them. */
  untracked?: Record<string, string>;
}

const write = (root: string, files: Record<string, string>): void => {
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
};

const WORKFLOW = "on: push\npermissions: read-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n";

function scan(git: boolean, shape: Shape) {
  const root = temp();
  write(root, { "src/a.ts": "export const a = 1;\n", ...shape.files });
  for (const [path, target] of Object.entries(shape.links)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    symlinkSync(target, join(root, path));
  }
  if (git) {
    execFileSync("git", ["init", "-q", root]);
    execFileSync("git", ["-C", root, "add", "-A"]);
  }
  write(root, shape.untracked ?? {});
  const scope = resolveScanScope(root);
  made.push(scope.scanDir);
  const context = new MechanicalScanContext(scope.scanDir, { unassessedAliases: scope.unassessedAliases });
  const { findings } = runRegisteredConfigurationDetectors({ context });
  const row = (id: string) => findings.find((finding) => finding.id === id);
  const unread = row("M11-WORKFLOW-UNREAD-00");
  const workflowFiles = admittedWorkflowPaths(context).length;
  const m11 = buildHealthScorecard({
    m1: { grade: "B", score: 80, gradedCount: 1, indicatorCount: 0 }, sources: [], kloc: 1, handrolledClasses: 0, handrolledTotal: 0,
    pipeline: { workflowFiles, semgrepGap: null, findings: unread ? [unread] : [] },
  }).dimensions.find((dimension) => dimension.module === "M11")!;
  return {
    scanDir: scope.scanDir, context, m11, workflowFiles,
    named: scope.unassessedAliases.map((alias) => alias.path).sort(),
    m1: row("M1-ALIAS-00")?.evidence ?? "",
    unread: unread?.evidence ?? "",
  };
}

interface Case { label: string; git: boolean; shape: Shape; named: string[] }
const CI = { ".github/workflows/ci.yml": WORKFLOW };
const LINK = ".github/workflows/x.yml";
const TO_GEN = "../../gen/real.yml";
const OUT_DIR = { "tsconfig.json": JSON.stringify({ compilerOptions: { outDir: "gen" }, include: ["src"] }) };

const both = (label: string, shape: Shape, named: string[]): Case[] =>
  [true, false].map((git) => ({ label: `${label} (${git ? "git checkout" : "plain folder"})`, git, shape, named }));

const FILE_LINKS: Case[] = [
  ...both("dangling", { files: CI, links: { [LINK]: TO_GEN } }, [LINK]),
  ...both("loop", { files: CI, links: { [LINK]: "y.yml", ".github/workflows/y.yml": "x.yml" } }, [LINK, ".github/workflows/y.yml"]),
  ...both("target excluded as compiler output", { files: { ...CI, ...OUT_DIR, "gen/real.yml": WORKFLOW }, links: { [LINK]: TO_GEN } }, [LINK]),
  { label: "target ignored by git", git: true, shape: { files: { ...CI, ".gitignore": "gen/\n", "gen/real.yml": WORKFLOW }, links: { [LINK]: TO_GEN } }, named: [LINK] },
  { label: "target untracked", git: true, shape: { files: CI, links: { [LINK]: TO_GEN }, untracked: { "gen/real.yml": WORKFLOW } }, named: [LINK] },
];

describe("a workflow file link the copy leaves out (GitLab #3892)", () => {
  it.each(FILE_LINKS)("$label: named on M1 and M11, and M11 reads partial", ({ git, shape, named }) => {
    const result = scan(git, shape);
    expect(result.named).toEqual(named);
    for (const path of named) {
      expect(existsSync(join(result.scanDir, path))).toBe(false);
      expect(result.m1).toContain(`${path} (symbolic link`);
      expect(result.unread).toContain(`${path} (`);
    }
    expect(result.workflowFiles).toBe(1);
    expect(result.m11.partial).toBe(true);
  });
});

const FOLDER = ".github/workflows";
const FOLDER_LINKS: Case[] = [
  { label: "folder ignored by git", git: true, shape: { files: { ".gitignore": "gen/\n", "gen/ci.yml": WORKFLOW }, links: { [FOLDER]: "../gen" } }, named: [FOLDER] },
  ...both("folder excluded as compiler output", { files: { ...OUT_DIR, "gen/ci.yml": WORKFLOW }, links: { [FOLDER]: "../gen" } }, [FOLDER]),
  ...both("folder dangling", { links: { [FOLDER]: "../gen" } }, [FOLDER]),
  ...both("folder link that names itself", { links: { [FOLDER]: "workflows" } }, [FOLDER]),
];

describe("the workflows folder itself a link the copy leaves out (GitLab #3892)", () => {
  it.each(FOLDER_LINKS)("$label: named on M1 and M11, which does not say there was only no workflow file", ({ git, shape, named }) => {
    const result = scan(git, shape);
    expect(result.named).toEqual(named);
    expect(result.m1).toContain(`${FOLDER} (symbolic link`);
    expect(result.unread).toContain(`${FOLDER} (`);
    expect(result.workflowFiles).toBe(0);
    expect(result.m11).toMatchObject({ status: "not-assessed", notAssessedRows: 1 });
    expect(result.m11.reason).toContain("found and NOT read");
  });
});

describe("a left-out link under a copied folder link (GitLab #3892)", () => {
  // Two folder links in a chain above one left-out file link, beside a second left-out link in the same run.
  it.each([true, false])("is named at every path that reaches it, so M11 names the workflow path (git %s)", (git) => {
    const result = scan(git, {
      files: { "wf/ci.yml": WORKFLOW, "cfg/keep.md": "keep\n" },
      links: { ".github": "cfg", "cfg/workflows": "../wf", "wf/x.yml": "../gone/real.yml", "docs-link": "nowhere" },
    });
    expect(result.named).toEqual([".github/workflows/x.yml", "cfg/workflows/x.yml", "docs-link", "wf/x.yml"]);
    expect(result.unread).toContain(".github/workflows/x.yml (");
    expect(result.workflowFiles).toBe(1);
    expect(result.m11.partial).toBe(true);
  });

  // Three left-out links under three folder links are nine alias paths.
  it("lists alias names up to the bound, then names each further folder link once", () => {
    const root = temp();
    write(root, { "real/keep.ts": "keep" });
    for (const name of ["one", "two", "three"]) symlinkSync("gone", join(root, "real", name));
    for (const name of ["a1", "a2", "a3"]) symlinkSync("real", join(root, name));
    const named = (bound: number): string[] => {
      const paths: string[] = [];
      copyFilteredSourceTree(root, temp(), () => true, undefined, undefined, undefined, undefined, bound, (path) => paths.push(path));
      return paths.sort();
    };
    const aliasPaths = (paths: string[]) => paths.filter((path) => /^a\d\//.test(path));
    expect(aliasPaths(named(20))).toHaveLength(9);
    const bounded = named(7);
    expect(aliasPaths(bounded)).toHaveLength(7);
    expect(bounded.filter((path) => /^a\d$/.test(path))).toEqual(["a2", "a3"]);
    expect(bounded).toHaveLength(3 + 7 + 2);
  });
});

describe("links that stay as they were (GitLab #3892)", () => {
  it.each([true, false])("reads and counts a link to an included file and folder, and names neither (git %s)", (git) => {
    const result = scan(git, {
      files: { "shared/ci.yml": WORKFLOW },
      links: { ".github/workflows/x.yml": "../../shared/ci.yml", "alias": "src" },
    });
    expect(result.named).toEqual([]);
    expect(result.m1).toBe("");
    expect(result.unread).toBe("");
    expect(result.workflowFiles).toBe(1);
    expect(result.context.readAdmittedText(".github/workflows/x.yml")).toBe(WORKFLOW);
    expect(result.context.readAdmittedText("alias/a.ts")).toBe("export const a = 1;\n");
  });

  it.each([true, false])("does not name a link excluded by its own name (git %s)", (git) => {
    const result = scan(git, {
      files: { "vendor/pkg/index.js": "x", ...(git ? { ".gitignore": "vendor/\n" } : {}) },
      links: { "node_modules": "vendor", ...(git ? {} : { "old.log": "gone" }) },
    });
    expect(result.named).toEqual([]);
  });
});

// Review finding 481-R3-1: GitLab #3669 reads a linked member's manifest, so the member's link is not also called unread.
describe("a link into node_modules belongs to the linked-member step", () => {
  const INSTALLED = { "node_modules/pkg/package.json": JSON.stringify({ name: "pkg" }), "node_modules/pkg/ci.yml": WORKFLOW };

  it("does not call a declared member unread when its manifest was read", () => {
    const result = scan(false, { files: { ...INSTALLED, "package.json": JSON.stringify({ name: "root", workspaces: ["apps/*"] }) }, links: { "apps/pkg": "../node_modules/pkg" } });
    expect(existsSync(join(result.scanDir, "apps/pkg/package.json"))).toBe(true);
    expect(result.named).toEqual([]);
    expect(result.m1).toBe("");
  });

  it("names nothing for an undeclared link into node_modules, and still names a workflow link there", () => {
    const result = scan(false, { files: { ...CI, ...INSTALLED }, links: { "shortcuts/pkg": "../node_modules/pkg", [LINK]: "../../node_modules/pkg/ci.yml" } });
    expect(result.named).toEqual([LINK]);
    expect(result.unread).toContain(LINK);
  });
});

// Review finding 481-S4-2: every link that can hide a workflow stays named, the folder itself and a declared member too.
describe("a workflow location linked into node_modules stays named", () => {
  const INSTALLED = { "node_modules/pkg/package.json": JSON.stringify({ name: "pkg" }), "node_modules/pkg/workflows/ci.yml": WORKFLOW };

  it.each([true, false])("names a .github folder that is itself the link (git %s)", (git) => {
    const result = scan(git, { files: { ...INSTALLED, ...(git ? { ".gitignore": "node_modules\n" } : {}) }, links: { ".github": "node_modules/pkg" } });
    expect(result.named).toEqual([".github"]);
    expect(result.unread).toContain(".github");
  });

  it("names a workflows folder link that is also a declared workspace member", () => {
    const result = scan(false, {
      files: { ...INSTALLED, "package.json": JSON.stringify({ name: "root", workspaces: [".github/*"] }) },
      links: { ".github/workflows": "../node_modules/pkg" },
    });
    expect(result.named).toContain(".github/workflows");
    expect(result.unread).toContain(".github/workflows");
  });
});

describe("an excluded link that does not resolve leaves the scan running", () => {
  const long = "x".repeat(300);
  it.each([
    ["a tracked node_modules link in a git tree", true, "node_modules"],
    ["a node_modules link in a plain folder", false, "node_modules"],
    ["a log link in a plain folder", false, "debug.log"],
  ])("%s with an over-long target", (_label, git, link) => {
    const result = scan(git, { links: { [link]: long } });
    expect(existsSync(join(result.scanDir, "src/a.ts"))).toBe(true);
    expect(result.named).toEqual([]);
  });
});

describe("a Compose include through a link the copy leaves out (GitLab #3892)", () => {
  const compose = { "docker-compose.yml": "include:\n  - linked.yml\nservices:\n  a:\n    image: postgres:16.4\n" };
  const rows = (git: boolean, shape: Shape) => {
    const findings = checkComposeFiles(scan(git, shape).context);
    return { unread: findings.find((f) => f.id === "COMPOSE-UNREAD-00"), outside: findings.find((f) => f.id === "COMPOSE-OUTSIDE-00") };
  };
  it.each([
    ["to a file git ignores", true, { files: { ...compose, ".gitignore": "real.yml\n" }, links: { "linked.yml": "real.yml" }, untracked: { "real.yml": "services: {}\n" } }],
    ["to a file that is not there", false, { files: compose, links: { "linked.yml": "gone.yml" } }],
  ])("%s is inside the project and counts as not run", (_label, git, shape) => {
    const { unread, outside } = rows(git, shape);
    expect(outside).toBeUndefined();
    expect(unread).toMatchObject({ coverageClass: "core-not-run" });
    expect(unread?.evidence).toContain("the scan left out the link on that path for what it names");
  });
});
