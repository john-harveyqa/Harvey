// GitLab#2876: what the three workflow scripts that came with Dependabot automerge DO, by running each one under
// bash with a stand-in `gh` (and `pnpm`) that records its calls. src/acceptance-workflow-contract.test.ts pins each
// script's text by sha256 and the rest of each workflow key for key; this file is where a change to a script is
// re-read before it is re-pinned there.
//   - .github/workflows/dependabot-automerge.yml: auto-merge with a merge commit, for the event's head commit only, when
//     the pull request is a pure Dependabot semver minor or patch update of the manifests and lockfiles of a scanned
//     directory; everything else (another actor, a failed metadata job, a commit Dependabot did not sign, a file outside
//     that set, an unreadable or short API answer, epic-builder-web while main does not require its build) is left for
//     review, and auto-merge an earlier run turned on is turned off (review round 1: 88-S1-1, 88-R1-1, 88-R1-2).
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
  "api graphql "*) [[ -z "\${STUB_ENABLER_EXIT-}" ]] || exit "$STUB_ENABLER_EXIT"; printf '%s\\n' "\${STUB_ENABLER-none}" ;;
  "pr merge "*) exit "\${STUB_MERGE_EXIT:-0}" ;;
  "api --paginate repos/"*"/pulls/"*"/commits?"*) [[ -z "\${STUB_COMMITS_EXIT-}" ]] || exit "$STUB_COMMITS_EXIT"; printf '%s\\n' "\${STUB_COMMITS-}" ;;
  "api --paginate repos/"*"/pulls/"*"/files?"*"@tsv") [[ -z "\${STUB_FILES_EXIT-}" ]] || exit "$STUB_FILES_EXIT"; printf '%s\\n' "\${STUB_FILES-}" ;;
  "api --paginate repos/"*"/pulls/"*"/files?"*".patch // empty") [[ -z "\${STUB_PATCHES_EXIT-}" ]] || exit "$STUB_PATCHES_EXIT"; printf '%s\\n' "\${STUB_PATCHES-}" ;;
  "api repos/"*"/branches/"*) [[ -z "\${STUB_BRANCHES_EXIT-}" ]] || exit "$STUB_BRANCHES_EXIT"; printf '%s\\n' "\${STUB_REQUIRED-}" ;;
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
const SHA = "1111111111111111111111111111111111111111";
const OTHER = "2222222222222222222222222222222222222222";
const tsv = (...rows: string[][]): string => rows.map((r) => r.join("\t")).join("\n");
const DEPENDABOT_COMMIT = [SHA, "dependabot[bot]", "web-flow", "true"];
/** One row of the files query: path, status, has a patch, the API's additions and deletions, the patch's + and - lines. */
const f = (path: string, status = "modified", patched = "true", counts = ["2", "2", "2", "2"]): string[] => [path, status, patched, ...counts];
const ROOT_FILES = tsv(f("package.json", "modified", "true"), f("pnpm-lock.yaml", "modified", "true"));
/**
 * The enabler as the script's own GraphQL query and --jq print it, MEASURED 2026-12-13 with gh 2.92.0
 * (`gh api graphql -f query='<the script's query>' -f u=<url> --jq '<the script's expression>'`):
 * `none` for this repository's PR 32 (no auto-merge), `User huijoohwee` for huijoohwee/agentic-graph PR 2288, and
 * `Bot github-actions` for kimkon1011/orgiast-claude-rules PR 3960 and legra-ai/cargo-propagate-features PR 195, both
 * turned on by a workflow token. `gh pr view <url> --json autoMergeRequest --jq '.autoMergeRequest.enabledBy.login'`, the
 * round-1 reader, printed `app/github-actions` for PR 3960 (88-S2-1).
 */
const BOT_ENABLER = "Bot github-actions";
const USER_ENABLER = "User huijoohwee";
const GH_PR_VIEW_BOT_LOGIN = "app/github-actions";
const ENABLER_QUERY = `gh api graphql -f query='query($u:URI!){resource(url:$u){__typename ... on PullRequest{autoMergeRequest{enabledBy{__typename login}}}}}' -f u="$PR_URL" --jq 'if .data.resource.__typename != "PullRequest" then "unreadable" elif .data.resource.autoMergeRequest == null then "none" else "\\(.data.resource.autoMergeRequest.enabledBy.__typename) \\(.data.resource.autoMergeRequest.enabledBy.login)" end'`;
const PATCH = "@@ -1,3 +1,3 @@\n-      version: 1.2.3\n+      version: 1.2.4\n-    resolution: {integrity: sha512-old}\n+    resolution: {integrity: sha512-new}";
/** The script as GitHub runs it for Dependabot's own patch update at the root, then `env` on top. */
const automerge = (env: Record<string, string>): Run => run(AUTOMERGE, {
  PR_URL: PR, PR_NUMBER: "7", HEAD_SHA: SHA, COMMIT_COUNT: "1", CHANGED_FILES: "2", BASE_REF: "main",
  ACTOR: "dependabot[bot]", METADATA_RESULT: "success",
  UPDATE_TYPE: "version-update:semver-patch", DEPENDENCY_NAMES: "vitest, yaml", DEPENDENCY_GROUP: "npm-minor-and-patch",
  STUB_COMMITS: tsv(DEPENDABOT_COMMIT), STUB_FILES: ROOT_FILES, STUB_PATCHES: PATCH, STUB_ENABLER: "none",
  ...env,
});
const MERGE = `pr merge --auto --merge --match-head-commit ${SHA} ${PR}`;
const DISABLE = `pr merge --disable-auto ${PR}`;
const merges = (r: Run): string[] => r.calls.filter((c) => c.startsWith("pr merge"));

describe("dependabot-automerge.yml turns on auto-merge only for a pure Dependabot minor or patch update (GitLab#2876)", () => {
  it.each(["version-update:semver-patch", "version-update:semver-minor"])("%s at the root: auto-merge on for the event's head, with a merge commit", (type) => {
    const r = automerge({ UPDATE_TYPE: type });
    expect(r.status, r.out).toBe(0);
    expect(r.calls).toEqual([
      "api --paginate repos/o/r/pulls/7/commits?per_page=100 --jq .[] | [.sha, (.author.login // \"-\"), (.committer.login // \"-\"), (.commit.verification.verified | tostring)] | @tsv",
      "api --paginate repos/o/r/pulls/7/files?per_page=100 --jq .[] | [.filename, .status, (has(\"patch\") | tostring), (.additions | tostring), (.deletions | tostring), ((.patch // \"\") | split(\"\\n\") | map(select(startswith(\"+\"))) | length | tostring), ((.patch // \"\") | split(\"\\n\") | map(select(startswith(\"-\"))) | length | tostring)] | @tsv",
      "api --paginate repos/o/r/pulls/7/files?per_page=100 --jq .[] | .patch // empty",
      MERGE,
    ]);
    expect(r.out).toContain(`Auto-merge is on for ${SHA}`);
  });

  it("several Dependabot commits and the root workspace's site/package.json still arm", () => {
    const r = automerge({ COMMIT_COUNT: "2", HEAD_SHA: OTHER, STUB_COMMITS: tsv(DEPENDABOT_COMMIT, [OTHER, "dependabot[bot]", "web-flow", "true"]), CHANGED_FILES: "3", STUB_FILES: `${ROOT_FILES}\n${tsv(f("site/package.json", "modified", "true"))}` });
    expect(merges(r), r.out).toEqual([`pr merge --auto --merge --match-head-commit ${OTHER} ${PR}`]);
  });

  // Each row is left for review, and auto-merge an earlier run of this workflow turned on is turned off.
  const leftForReview: [string, Record<string, string>, RegExp][] = [
    ["a major", { UPDATE_TYPE: "version-update:semver-major" }, /the update type is 'version-update:semver-major'/],
    ["no update type", { UPDATE_TYPE: "" }, /the update type is ''/],
    ["a type the metadata may add", { UPDATE_TYPE: "version-update:semver-minor-or-major" }, /only a semver minor or patch update merges automatically/],
    ["no dependency named", { DEPENDENCY_NAMES: "" }, /names no dependency/],
    ["the ajv group", { DEPENDENCY_GROUP: "ajv-sarif-validator-pin", DEPENDENCY_NAMES: "ajv" }, /the ajv group/],
    ["ajv moved by another group", { DEPENDENCY_NAMES: "vitest, ajv,yaml" }, /the update moves ajv/],
    // 88-S1-1, 88-R1-2: who pushed, and whose commits the pull request holds.
    ["a run another actor started (a person or an agent pushed)", { ACTOR: "john-harveyqa" }, /this run's actor is 'john-harveyqa', not dependabot\[bot\]/],
    ["a failed metadata job", { METADATA_RESULT: "failure", UPDATE_TYPE: "" }, /the metadata job ended 'failure'/],
    ["a skipped metadata job", { METADATA_RESULT: "skipped", UPDATE_TYPE: "" }, /the metadata job ended 'skipped'/],
    ["a foreign second commit (a re-run keeps the actor dependabot[bot])", { COMMIT_COUNT: "2", HEAD_SHA: OTHER, STUB_COMMITS: tsv(DEPENDABOT_COMMIT, [OTHER, "john-harveyqa", "john-harveyqa", "true"]) }, /commit 2{40} is by 'john-harveyqa'/],
    ["an unverified Dependabot commit", { STUB_COMMITS: tsv([SHA, "dependabot[bot]", "web-flow", "false"]) }, /verified 'false': not a verified Dependabot commit/],
    ["a commit with Dependabot's author but another committer", { STUB_COMMITS: tsv([SHA, "dependabot[bot]", "john-harveyqa", "true"]) }, /committed by 'john-harveyqa'/],
    ["a commit with no linked author", { STUB_COMMITS: tsv([SHA, "-", "web-flow", "true"]) }, /commit 1{40} is by '-'/],
    ["a commit list that cannot be read", { STUB_COMMITS_EXIT: "1" }, /commits could not be read/],
    ["an empty commit list", { STUB_COMMITS: "" }, /commit list is empty/],
    ["a commit list shorter than the event's count", { COMMIT_COUNT: "2" }, /does not hold the event's 2 commit\(s\)/],
    ["a head that moved after the event", { HEAD_SHA: OTHER }, /last commit is 1{40}, not the event's head 2{40}/],
    ["an event with no head commit", { HEAD_SHA: "" }, /names no head commit/],
    ["an event with no file count", { CHANGED_FILES: "" }, /names no commit or file count/],
    // 88-R1-1: the scope comes from the files the pull request changes.
    ["a root-named group whose files include epic-builder-web, while main does not require its build", { CHANGED_FILES: "4", STUB_FILES: `${ROOT_FILES}\n${tsv(f("epic-builder-web/package.json", "modified", "true"), f("epic-builder-web/pnpm-lock.yaml", "modified", "true"))}`, STUB_REQUIRED: "verify\ndelivery" }, /a change under epic-builder-web\/, and main does not require the epic-builder-web build/],
    ["epic-builder-web while main requires only a check whose name starts the same", { STUB_FILES: tsv(f("epic-builder-web/package.json", "modified", "true"), f("epic-builder-web/pnpm-lock.yaml", "modified", "true")), STUB_REQUIRED: "verify\nepic-builder-web-lint" }, /does not require the epic-builder-web build/],
    ["main's required checks that cannot be read", { STUB_FILES: tsv(f("epic-builder-web/package.json", "modified", "true"), f("epic-builder-web/pnpm-lock.yaml", "modified", "true")), STUB_BRANCHES_EXIT: "1" }, /required checks could not be read/],
    ["a workflow edit riding on the branch", { CHANGED_FILES: "3", STUB_FILES: `${ROOT_FILES}\n${tsv(f(".github/workflows/ci.yml", "modified", "true"))}` }, /\.github\/workflows\/ci\.yml is not a manifest or lockfile/],
    ["a source edit riding on the branch", { CHANGED_FILES: "1", STUB_FILES: tsv(f("src/findings.ts", "modified", "true")) }, /src\/findings\.ts is not a manifest or lockfile/],
    ["the workspace settings (allowBuilds)", { CHANGED_FILES: "1", STUB_FILES: tsv(f("pnpm-workspace.yaml", "modified", "true")) }, /pnpm-workspace\.yaml is not a manifest or lockfile/],
    ["epic-builder-web's workspace settings", { CHANGED_FILES: "1", STUB_FILES: tsv(f("epic-builder-web/pnpm-workspace.yaml", "modified", "true")) }, /epic-builder-web\/pnpm-workspace\.yaml is not a manifest or lockfile/],
    ["a lockfile added rather than modified", { STUB_FILES: tsv(f("package.json", "modified", "true"), f("pnpm-lock.yaml", "added", "true")) }, /pnpm-lock\.yaml is added, not modified/],
    ["a lockfile whose diff is too large to show", { STUB_FILES: tsv(f("package.json", "modified", "true"), f("pnpm-lock.yaml", "modified", "false")) }, /pnpm-lock\.yaml has no patch/],
    ["a file list that cannot be read", { STUB_FILES_EXIT: "1" }, /files could not be read/],
    ["an empty file list", { STUB_FILES: "" }, /file list is empty/],
    ["a file list shorter than the event's count (truncated)", { CHANGED_FILES: "3" }, /does not hold the event's 3 changed file\(s\)/],
    ["patches that cannot be read", { STUB_PATCHES_EXIT: "1" }, /patches could not be read/],
    // 88-S2-1 hardening: a patch GitHub cut short holds fewer lines than its additions and deletions.
    ["a lockfile patch with fewer added lines than the API's additions (a cut patch)", { STUB_FILES: tsv(f("package.json"), f("pnpm-lock.yaml", "modified", "true", ["883", "697", "500", "697"])) }, /pnpm-lock\.yaml's patch shows 500 added and 697 removed lines where the API counts 883 and 697/],
    ["a lockfile patch with fewer removed lines than the API's deletions", { STUB_FILES: tsv(f("package.json"), f("pnpm-lock.yaml", "modified", "true", ["37", "37", "37", "12"])) }, /shows 37 added and 12 removed lines where the API counts 37 and 37/],
    ["a file row with no counts", { STUB_FILES: tsv(f("package.json"), ["pnpm-lock.yaml", "modified", "true"]) }, /pnpm-lock\.yaml's patch shows {2}added and {2}removed lines where the API counts {2}and {2}\(a cut patch\)/],
    ...["tarball: https://x.example/p.tgz", "git+https://x.example/p.git", "repo: https://x.example/p", "commit: 0123abc", "file:../p", "link:../p"].map((added): [string, Record<string, string>, RegExp] => [`an added line naming ${added.split(/[:+]/)[0]}`, { STUB_PATCHES: `${PATCH}\n+    resolution: {${added}}` }, /an added line names a non-registry source/]),
  ];
  it.each(leftForReview)("%s: left for review, and auto-merge this workflow turned on is turned off", (_name, env, reason) => {
    const r = automerge({ ...env, STUB_ENABLER: BOT_ENABLER });
    expect(r.status, r.out).toBe(0);
    expect(r.out).toMatch(reason);
    expect(merges(r)).toEqual([DISABLE]);
  });

  it("a removed line naming a non-registry source, and a package whose name only contains ajv, still arm", () => {
    expect(merges(automerge({ STUB_PATCHES: `${PATCH}\n-    resolution: {tarball: https://x.example/p.tgz}` }))).toEqual([MERGE]);
    expect(merges(automerge({ DEPENDENCY_NAMES: "ajv-formats, ajv-cli" }))).toEqual([MERGE]);
  });

  it("epic-builder-web once main requires its build: auto-merge on, after reading main's required checks", () => {
    const r = automerge({ STUB_FILES: tsv(f("epic-builder-web/package.json", "modified", "true"), f("epic-builder-web/pnpm-lock.yaml", "modified", "true")), STUB_REQUIRED: "verify\nepic-builder-web\ndelivery" });
    expect(r.status, r.out).toBe(0);
    expect(r.calls.slice(-2)).toEqual(["api repos/o/r/branches/main --jq .protection.required_status_checks.contexts[]", MERGE]);
  });

  it("turns off auto-merge a bot turned on, as the real query prints it, and leaves alone one a person turned on (88-S2-1)", () => {
    for (const by of [BOT_ENABLER, "Bot dependabot", "Mannequin someone", "User ", ""]) {
      expect(merges(automerge({ ACTOR: "john-harveyqa", STUB_ENABLER: by })), by).toEqual([DISABLE]);
    }
    const person = automerge({ ACTOR: "john-harveyqa", STUB_ENABLER: USER_ENABLER });
    expect(merges(person)).toEqual([]);
    expect(person.out).toContain("Auto-merge was turned on by the person huijoohwee; left on, as a person's decision.");
    const off = automerge({ ACTOR: "john-harveyqa", STUB_ENABLER: "none" });
    expect(merges(off)).toEqual([]);
    expect(off.out).toContain("Auto-merge is off.");
  });

  it("reads the enabler with the query whose output was captured above, never through gh pr view", () => {
    expect(AUTOMERGE).toContain(ENABLER_QUERY);
    expect(AUTOMERGE).not.toMatch(/gh pr view/);
  });

  it("the round-1 comparison would have left a bot's auto-merge on: gh pr view prints the bot as app/github-actions (88-S2-1)", () => {
    const roundOne = (login: string): boolean => login === "github-actions" || login === "github-actions[bot]";
    expect(roundOne(GH_PR_VIEW_BOT_LOGIN)).toBe(false);
  });

  it("turns auto-merge off and fails the job when the enabler cannot be read, or the URL names no pull request", () => {
    for (const env of [{ STUB_ENABLER_EXIT: "1" }, { STUB_ENABLER: "unreadable" }] as Record<string, string>[]) {
      const r = automerge({ ACTOR: "john-harveyqa", ...env });
      expect(r.status, JSON.stringify(env)).toBe(1);
      expect(merges(r)).toEqual([DISABLE]);
      expect(r.out).toContain("Could not read who turned auto-merge on; failing the job.");
    }
  });

  it("fails the job when GitHub refuses to turn a bot's auto-merge off", () => {
    const r = automerge({ ACTOR: "john-harveyqa", STUB_ENABLER: BOT_ENABLER, STUB_MERGE_EXIT: "1" });
    expect(r.status).toBe(1);
    expect(r.out).toContain("Could not turn off auto-merge enabled by 'Bot github-actions'.");
  });

  it("fails the job, not passes it, when gh cannot turn auto-merge on", () => {
    const r = automerge({ STUB_MERGE_EXIT: "1" });
    expect(r.status).not.toBe(0);
    expect(r.out).not.toContain("Auto-merge is on");
  });

  it("allows exactly the manifests and lockfiles of the directories .github/dependabot.yml scans", () => {
    const allowed = [...AUTOMERGE.matchAll(/^\s*([\w./| -]+)\)(?: epic=yes)? ;;$/gm)].flatMap((m) => m[1]!.split("|").map((p) => p.trim())).sort();
    const dirs = (parse(readFileSync(join(ROOT, ".github/dependabot.yml"), "utf8")) as { updates: { directory: string }[] }).updates.map((u) => u.directory);
    const members = (parse(readFileSync(join(ROOT, "pnpm-workspace.yaml"), "utf8")) as { packages: string[] }).packages;
    const expected = dirs.flatMap((d) => {
      const at = d === "/" ? "" : `${d.slice(1)}/`;
      return [`${at}package.json`, `${at}pnpm-lock.yaml`, ...(d === "/" ? members.map((m) => `${m}/package.json`) : [])];
    }).sort();
    expect(allowed).toEqual(expected);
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
