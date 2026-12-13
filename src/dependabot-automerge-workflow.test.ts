// GitLab#2876: what the three workflow scripts that came with Dependabot automerge DO, by running each one under
// bash with a stand-in `gh` (and `pnpm`) that records its calls. src/acceptance-workflow-contract.test.ts pins each
// script's text by sha256 and the rest of each workflow key for key; this file is where a change to a script is
// re-read before it is re-pinned there.
//   - .github/workflows/dependabot-automerge.yml: auto-merge with a merge commit for a semver minor or patch update
//     only; a major, an unnamed type, ajv, an unknown directory, and epic-builder-web while main does not require its
//     build are left for review, and auto-merge an earlier run turned on is turned off again.
//   - .github/workflows/main-ci-watch.yml: start main's ci run when its head has none, fail while it is red.
//   - .github/workflows/epic-builder-web.yml: build when the merge commit changes what the app compiles, skip
//     otherwise; and the paths it reads cover the app's whole import closure into src/.
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, posix, relative, resolve } from "node:path";
import ts from "typescript";
import { afterAll, describe, expect, it } from "vitest";
import { parse } from "yaml";
import { isDirectorySafe, readNamesSafe, readRecursiveSafe, statSafe } from "./fs-walk.js";

const ROOT = process.cwd();
const scratch = mkdtempSync(join(tmpdir(), "harvey-automerge-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

type Doc = { jobs: Record<string, { steps: { run?: string }[] }> };
const workflow = (name: string): Doc => parse(readFileSync(join(ROOT, ".github/workflows", name), "utf8")) as Doc;
const AUTOMERGE = workflow("dependabot-automerge.yml").jobs.automerge!.steps[0]!.run!;
const WATCH = workflow("main-ci-watch.yml").jobs["main-ci-watch"]!.steps[0]!.run!;
const EPIC = workflow("epic-builder-web.yml").jobs["epic-builder-web"]!.steps[2]!.run!;

/** A stand-in `gh`: it logs each call's arguments and answers from STUB_* variables, as `gh ... --jq` would print. */
const GH = `#!/bin/bash
printf '%s\\n' "$*" >> "$STUB_LOG"
case "$*" in
  "pr view "*) printf '%s\\n' "\${STUB_ENABLED_BY-}" ;;
  "pr merge "*) exit "\${STUB_MERGE_EXIT:-0}" ;;
  "api repos/"*"/branches/"*) printf '%s\\n' "\${STUB_REQUIRED-}" ;;
  "api repos/"*"/commits/main "*) printf '%s\\n' "$STUB_HEAD" ;;
  "api repos/"*"/commits/"*) printf '%s\\n' "$STUB_AGE" ;;
  "api repos/"*"/actions/workflows/ci.yml/runs"*) printf '%s\\n' "$STUB_LATEST" ;;
  "workflow run "*) ;;
  *) echo "stand-in gh: unexpected call: $*" >&2; exit 9 ;;
esac
`;
/** A stand-in `pnpm`: it logs each call and fails the one STUB_PNPM_FAIL names. */
const PNPM = `#!/bin/bash
printf '%s\\n' "$*" >> "$STUB_LOG"
[[ "$*" != "\${STUB_PNPM_FAIL-}" ]]
`;

let runs = 0;
interface Run { status: number | null; out: string; calls: string[] }
/** Runs `script` as GitHub's `shell: bash` does (`bash --noprofile --norc -eo pipefail {0}`), with the stand-ins first on PATH. */
function run(script: string, env: Record<string, string>, cwd = scratch): Run {
  const dir = join(scratch, `run-${++runs}`);
  mkdirSync(join(dir, "bin"), { recursive: true });
  for (const [name, text] of [["gh", GH], ["pnpm", PNPM]] as const) {
    writeFileSync(join(dir, "bin", name), text);
    chmodSync(join(dir, "bin", name), 0o755);
  }
  writeFileSync(join(dir, "script.sh"), script);
  const log = join(dir, "calls.log");
  writeFileSync(log, "");
  const r = spawnSync("bash", ["--noprofile", "--norc", "-eo", "pipefail", join(dir, "script.sh")], {
    cwd,
    encoding: "utf8",
    env: { PATH: `${join(dir, "bin")}:/usr/bin:/bin`, HOME: dir, GIT_CONFIG_NOSYSTEM: "1", GITHUB_REPOSITORY: "o/r", STUB_LOG: log, ...env },
  });
  return { status: r.status, out: `${r.stdout}${r.stderr}`, calls: readFileSync(log, "utf8").split("\n").filter(Boolean) };
}

const PR = "https://github.com/o/r/pull/7";
const automerge = (env: Record<string, string>): Run => run(AUTOMERGE, { PR_URL: PR, BASE_REF: "main", UPDATE_TYPE: "version-update:semver-patch", DEPENDENCY_NAMES: "vitest, yaml", DEPENDENCY_GROUP: "npm-minor-and-patch", DIRECTORY: "/", ...env });
const MERGE = `pr merge --auto --merge ${PR}`;
const DISABLE = `pr merge --disable-auto ${PR}`;

describe("dependabot-automerge.yml turns on auto-merge for a minor or patch update only (GitLab#2876)", () => {
  it.each(["version-update:semver-patch", "version-update:semver-minor"])("%s at the root: auto-merge on, with a merge commit", (type) => {
    const r = automerge({ UPDATE_TYPE: type });
    expect(r.status, r.out).toBe(0);
    expect(r.calls).toEqual([MERGE]);
    expect(r.out).toContain("Auto-merge is on");
  });

  const leftForReview: [string, Record<string, string>, RegExp][] = [
    ["a major", { UPDATE_TYPE: "version-update:semver-major" }, /the update type is 'version-update:semver-major'/],
    ["no update type", { UPDATE_TYPE: "" }, /the update type is ''/],
    ["a type the metadata may add", { UPDATE_TYPE: "version-update:semver-minor-or-major" }, /only a semver minor or patch update merges automatically/],
    ["no dependency named", { DEPENDENCY_NAMES: "" }, /names no dependency/],
    ["the ajv group", { DEPENDENCY_GROUP: "ajv-sarif-validator-pin", DEPENDENCY_NAMES: "ajv" }, /the ajv group/],
    ["ajv moved by another group", { DEPENDENCY_NAMES: "vitest, ajv,yaml" }, /the update moves ajv/],
    ["a directory dependabot.yml does not scan", { DIRECTORY: "/site" }, /the directory '\/site' is not one/],
    ["no directory", { DIRECTORY: "" }, /the directory '' is not one/],
    ["epic-builder-web while main does not require its build", { DIRECTORY: "/epic-builder-web", STUB_REQUIRED: "verify\ndelivery" }, /an epic-builder-web update, and main does not require the epic-builder-web build/],
    ["epic-builder-web while main requires only a check whose name starts the same", { DIRECTORY: "/epic-builder-web", STUB_REQUIRED: "verify\nepic-builder-web-lint" }, /does not require the epic-builder-web build/],
  ];
  it.each(leftForReview)("%s: left for review, nothing turned on", (_name, env, reason) => {
    const r = automerge(env);
    expect(r.status, r.out).toBe(0);
    expect(r.out).toMatch(reason);
    expect(r.calls.filter((c) => c.startsWith("pr merge"))).toEqual([]);
  });

  it("a package whose name only contains ajv merges like any other", () => {
    expect(automerge({ DEPENDENCY_NAMES: "ajv-formats, ajv-cli" }).calls).toEqual([MERGE]);
  });

  it("epic-builder-web once main requires its build: auto-merge on, after reading main's required checks", () => {
    const r = automerge({ DIRECTORY: "/epic-builder-web", STUB_REQUIRED: "verify\nepic-builder-web\ndelivery" });
    expect(r.status, r.out).toBe(0);
    expect(r.calls).toEqual(["api repos/o/r/branches/main --jq .protection.required_status_checks.contexts[]", MERGE]);
  });

  it("turns off auto-merge this workflow turned on earlier, and leaves alone one a person turned on", () => {
    for (const by of ["github-actions", "github-actions[bot]"]) {
      expect(automerge({ UPDATE_TYPE: "version-update:semver-major", STUB_ENABLED_BY: by }).calls, by).toContain(DISABLE);
    }
    for (const by of ["", "john-harveyqa", "dependabot[bot]"]) {
      expect(automerge({ UPDATE_TYPE: "version-update:semver-major", STUB_ENABLED_BY: by }).calls, by).not.toContain(DISABLE);
    }
  });

  it("fails the job, not passes it, when gh cannot turn auto-merge on", () => {
    const r = automerge({ STUB_MERGE_EXIT: "1" });
    expect(r.status).not.toBe(0);
    expect(r.out).not.toContain("Auto-merge is on");
  });
});

const watch = (latest: string, age = "3600"): Run => run(WATCH, { STUB_HEAD: "abc123", STUB_AGE: age, STUB_LATEST: latest });
const DISPATCH = "workflow run ci.yml --repo o/r --ref main";

describe("main-ci-watch.yml keeps main's post-merge ci run when no push run starts (GitLab#2876)", () => {
  it("starts ci on main when its head has no run 15 minutes after the commit", () => {
    const r = watch("none", "901");
    expect(r.status, r.out).toBe(0);
    expect(r.calls).toContain(DISPATCH);
    expect(r.out).toContain("started one (workflow_dispatch)");
  });

  it("waits for a young head's push run to register instead of starting a second run", () => {
    const r = watch("none", "899");
    expect(r.status, r.out).toBe(0);
    expect(r.calls).not.toContain(DISPATCH);
  });

  it.each(["failure", "timed_out", "startup_failure"])("fails, naming the run, when main's run ended %s", (conclusion) => {
    const r = watch(`completed ${conclusion} https://github.com/o/r/actions/runs/1`);
    expect(r.status).toBe(1);
    expect(r.out).toContain(`main's head abc123 is red: ci run https://github.com/o/r/actions/runs/1 ended ${conclusion}`);
    expect(r.calls).not.toContain(DISPATCH);
  });

  it.each(["completed success", "in_progress none", "queued none", "completed cancelled"])("passes and starts nothing for a run that is %s", (state) => {
    const r = watch(`${state} https://github.com/o/r/actions/runs/2`);
    expect(r.status, r.out).toBe(0);
    expect(r.calls).not.toContain(DISPATCH);
  });
});

const git = (cwd: string, ...args: string[]): string => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...args], { cwd, encoding: "utf8", env: { PATH: "/usr/bin:/bin", HOME: cwd, GIT_CONFIG_NOSYSTEM: "1" } });
const put = (root: string, path: string, text: string): void => {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), text);
};
const BASE_FILES = ["epic-builder-web/package.json", "src/trackers/github.ts", "src/secret-redact.ts", "src/other.ts", "docs/x.md", ".github/workflows/epic-builder-web.yml"];
/** A repository whose HEAD is a pull request's merge commit: first parent the base, second a branch that changed `changed`. */
function mergeCommit(changed: string[]): string {
  const root = mkdtempSync(join(scratch, "repo-"));
  git(root, "init", "-q", "-b", "base");
  for (const f of BASE_FILES) put(root, f, "base\n");
  git(root, "add", "-A");
  git(root, "commit", "-qm", "base");
  git(root, "checkout", "-qb", "change");
  for (const f of changed) put(root, f, "changed\n");
  git(root, "add", "-A");
  git(root, "commit", "-qm", "change");
  git(root, "checkout", "-q", "base");
  git(root, "merge", "-q", "--no-ff", "-m", "merge", "change");
  return root;
}
const BUILD = ["install --frozen-lockfile", "run typecheck", "test", "run build"];
const epic = (changed: string[], env: Record<string, string> = {}): Run => run(EPIC, { AS_NODE: "", GITHUB_EVENT_NAME: "pull_request", ...env }, mergeCommit(changed));

describe("epic-builder-web.yml builds when a pull request changes what the app compiles, and skips otherwise (GitLab#2876)", () => {
  it.each([["epic-builder-web/package.json", "epic-builder-web/pnpm-lock.yaml"], ["src/trackers/github.ts"], ["src/secret-redact.ts"], ["src/epic-builder/new.ts"], [".github/workflows/epic-builder-web.yml"], ["docs/x.md", "epic-builder-web/package.json"]])("builds for a change to %s", (...changed) => {
    const r = epic(changed);
    expect(r.status, r.out).toBe(0);
    expect(r.calls).toEqual(BUILD);
    expect(r.out).toContain("epic-builder-web: building, changed:");
  });

  it.each([["docs/x.md"], ["src/other.ts"], ["src/trackers-extra.ts"]])("skips, and says so, for a change to %s", (...changed) => {
    const r = epic(changed);
    expect(r.status, r.out).toBe(0);
    expect(r.calls).toEqual([]);
    expect(r.out).toContain("epic-builder-web: SKIPPED, not built");
  });

  it("builds on a manual run whatever changed", () => {
    const r = epic(["docs/x.md"], { GITHUB_EVENT_NAME: "workflow_dispatch" });
    expect(r.calls).toEqual(BUILD);
  });

  it.each(BUILD)("fails the job when `pnpm %s` fails", (step) => {
    const r = epic(["epic-builder-web/package.json"], { STUB_PNPM_FAIL: step });
    expect(r.status).not.toBe(0);
    expect(r.calls.at(-1)).toBe(step);
  });
});

/** The pathspecs the build script diffs over, read from its `git diff` line. */
const PATHSPECS = /git diff --name-only --no-renames HEAD\^1 HEAD -- (.+)\)$/m.exec(EPIC)?.[1]?.split(/\s+/) ?? [];
const covered = (path: string, specs: readonly string[]): boolean => specs.some((s) => path === s || path.startsWith(`${s}/`));

/** Every Harvey source outside epic-builder-web that the app's TypeScript reaches, and every package those sources import. */
function closure(): { sources: string[]; packages: string[] } {
  const app = join(ROOT, "epic-builder-web");
  const starts = [
    ...readNamesSafe(app).map((n) => join(app, n)),
    ...["app", "lib", "test"].flatMap((d) => readRecursiveSafe(join(app, d)).map((p) => join(app, d, p))),
  ].filter((f) => /\.tsx?$/.test(f) && !isDirectorySafe(f));
  const seen = new Set<string>();
  const packages = new Set<string>();
  const queue = [...starts];
  while (queue.length > 0) {
    const file = queue.pop()!;
    if (seen.has(file)) continue;
    seen.add(file);
    for (const { fileName: spec } of ts.preProcessFile(readFileSync(file, "utf8"), true, true).importedFiles) {
      if (!spec.startsWith(".")) {
        if (!file.startsWith(`${app}/`) && !spec.startsWith("node:")) packages.add(`${spec} (${relative(ROOT, file)})`);
        continue;
      }
      const base = resolve(dirname(file), spec);
      const target = [base.replace(/\.js$/, ".ts"), base.replace(/\.js$/, ".tsx"), base, `${base}.ts`, `${base}.tsx`].find((c) => statSafe(c)?.isFile());
      if (!target) throw new Error(`${relative(ROOT, file)} imports ${spec}, which resolves to no file`);
      queue.push(target);
    }
  }
  const sources = [...seen].map((f) => relative(ROOT, f).split("\\").join(posix.sep)).filter((f) => !f.startsWith("epic-builder-web/")).sort();
  return { sources, packages: [...packages].sort() };
}

describe("the paths epic-builder-web.yml reads cover the app's import closure (GitLab#2876)", () => {
  const found = closure();

  it("reads a population: the app reaches the epic-builder and trackers sources", () => {
    expect(PATHSPECS).toContain("epic-builder-web");
    expect(found.sources).toContain("src/epic-builder/workspace.ts");
    expect(found.sources).toContain("src/trackers/github.ts");
    expect(found.sources.length).toBeGreaterThan(10);
  });

  it("every Harvey source the app compiles is under a path the build reads", () => {
    expect(found.sources.filter((f) => !covered(f, PATHSPECS))).toEqual([]);
  });

  it("names the file a narrower path list would miss", () => {
    for (const dropped of ["src/secret-redact.ts", "src/fs-walk.ts", "src/trackers"]) {
      const narrower = PATHSPECS.filter((s) => s !== dropped);
      expect(found.sources.filter((f) => !covered(f, narrower)).length, dropped).toBeGreaterThan(0);
    }
  });

  it("those sources import no package, so a root dependency update cannot reach the app", () => {
    expect(found.packages).toEqual([]);
  });
});
