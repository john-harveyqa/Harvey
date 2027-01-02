// GitLab #2595: the push-time gate list (ci/gitlab/push-time-gates.json) and the two decisions the
// light:push-gates job makes from it. Each test names the direction that must fail: a list that names a file
// that is gone, a list that matches nothing, a digest that skips a change it should have built, and a job that
// stops reading the list.
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { checkDigest, decideDigest, loadPushTimeGates, planFiles, PUSH_TIME_GATES_FILE, type DigestConfig, type PushTimeGates } from "./push-time-gates.js";

const ROOT = join(import.meta.dirname, "..");
const gates = loadPushTimeGates(ROOT);

const scratch: string[] = [];
afterEach(() => {
  for (const dir of scratch.splice(0)) rmSync(dir, { recursive: true, force: true });
});
function tree(files: string[]): string {
  const dir = mkdtempSync(join(tmpdir(), "push-gates-"));
  scratch.push(dir);
  for (const file of files) {
    mkdirSync(dirname(join(dir, file)), { recursive: true });
    writeFileSync(join(dir, file), "");
  }
  return dir;
}
function list(required: string[], optional: string[] = []): PushTimeGates {
  return {
    ...gates,
    wholeTreeTestFiles: required.map((path) => ({ path, guards: "x" })),
    optionalTestFiles: optional.map((path) => ({ path, guards: "x", absentBecause: "not merged yet" })),
  };
}

describe("the committed list", () => {
  it("names only files that exist, runs at least one, and has no problem", () => {
    const { plan, problems } = planFiles(gates, ROOT);
    expect(problems).toEqual([]);
    expect(plan.run.length).toBeGreaterThanOrEqual(gates.wholeTreeTestFiles.length);
  });

  it("keeps the files that each failed a merge request's hosted run before this job existed", () => {
    const paths = gates.wholeTreeTestFiles.map((file) => file.path);
    for (const bitten of [
      "src/secret-spawn-guard.test.ts", "src/client-child-env.test.ts", "src/recorded-reasons.test.ts", "src/client-issue-references.test.ts",
      "src/vitest-timeout-budget.test.ts", "src/review-replay.test.ts", "src/fs-walk.test.ts", "src/python-child.test.ts",
      "src/scan/bounded-fetch.test.ts", "src/client-git.test.ts", "src/heavy-test-plan.test.ts", "src/heavy-test-workload-imports.test.ts",
      "src/effectiveness-pin.test.ts", "src/instruction-mirror-drift.test.ts",
    ]) expect(paths, `${bitten} left the whole-tree list`).toContain(bitten);
  });

  // GitLab #3275: each reads the tree and failed only in hosted verify. This pins the files known by name; no check
  // finds a whole-tree test nobody has named yet.
  it("keeps the whole-tree tests that failed only in the hosted verify job", () => {
    const paths = gates.wholeTreeTestFiles.map((file) => file.path);
    for (const bitten of ["src/cli/ci-context-test-support.test.ts", "src/coverage-notices.test.ts"]) {
      expect(paths, `${bitten} left the whole-tree list`).toContain(bitten);
    }
  });

  // GitLab #3494: both read the tree, passed the changed-file runs and then failed the hosted verify job.
  it("keeps the lockfile whole-tree tests", () => {
    const paths = gates.wholeTreeTestFiles.map((file) => file.path);
    for (const bitten of ["src/installed-lockfiles.test.ts", "src/pnpm-lockfile-readers.test.ts"]) {
      expect(paths, `${bitten} left the whole-tree list`).toContain(bitten);
    }
  });

  // GitLab #3582: fast whole-tree tests, gated by operator ruling.
  it("keeps the guard-collection and GitLab read-site tests", () => {
    const paths = gates.wholeTreeTestFiles.map((file) => file.path);
    for (const gated of ["src/guard-collection-shape.test.ts", "src/gitlab-read-sites.test.ts"]) {
      expect(paths, `${gated} left the whole-tree list`).toContain(gated);
    }
  });

  it("lists the source-quote discovery test as required once it exists, never both required and optional", () => {
    const required = gates.wholeTreeTestFiles.map((file) => file.path);
    const optional = gates.optionalTestFiles.map((file) => file.path);
    expect(required.filter((path) => optional.includes(path))).toEqual([]);
    expect(required).toContain("src/evidence-source-text.test.ts");
  });

  // GitLab #4327: the pre-push hook no longer runs it, so hosted push-gates is where every pushed change meets it.
  it("keeps the source-quote discovery test in the files hosted push-gates runs in heavy mode", () => {
    expect(planFiles(gates, ROOT).plan.heavy).toContain("src/evidence-source-text.test.ts");
  });
});

describe("planFiles", () => {
  it("fails loud on a required file that does not exist", () => {
    const { problems } = planFiles(list(["src/a.test.ts", "src/gone.test.ts"]), tree(["src/a.test.ts"]));
    expect(problems.join("\n")).toMatch(/src\/gone\.test\.ts is listed as required but does not exist/);
  });

  it("fails loud when nothing would run, so a pass can never mean zero files", () => {
    expect(planFiles(list([]), tree([])).problems.join("\n")).toMatch(/names no whole-tree test file/);
    expect(planFiles(list([], ["src/x.test.ts"]), tree([])).problems.join("\n")).toMatch(/would run nothing/);
  });

  it("fails on a duplicate and on a path that is not a src test file", () => {
    const problems = planFiles(list(["src/a.test.ts", "src/a.test.ts", "tools/b.mjs"]), tree(["src/a.test.ts", "tools/b.mjs"])).problems.join("\n");
    expect(problems).toMatch(/src\/a\.test\.ts is listed twice/);
    expect(problems).toMatch(/tools\/b\.mjs is not a src\/\*\*\/\*\.test\.ts path/);
  });

  it("runs an optional file when present, reports it when absent, and treats neither as an error", () => {
    const absent = planFiles(list(["src/a.test.ts"], ["src/opt.test.ts"]), tree(["src/a.test.ts"]));
    expect(absent.problems).toEqual([]);
    expect(absent.plan.run).toEqual(["src/a.test.ts"]);
    expect(absent.plan.absentOptional.map((file) => file.path)).toEqual(["src/opt.test.ts"]);
    const present = planFiles(list(["src/a.test.ts"], ["src/opt.test.ts"]), tree(["src/a.test.ts", "src/opt.test.ts"]));
    expect(present.plan.run).toEqual(["src/a.test.ts", "src/opt.test.ts"]);
    expect(present.plan.absentOptional).toEqual([]);
  });

  it("sends a listed file that the heavy registry owns to the heavy run, in either list position", () => {
    const root = tree(["src/a.test.ts", "src/opt.test.ts", "src/b.test.ts"]);
    const asOptional = planFiles(list(["src/a.test.ts", "src/b.test.ts"], ["src/opt.test.ts"]), root, ["src/opt.test.ts"]);
    expect(asOptional.plan.heavy).toEqual(["src/opt.test.ts"]);
    expect(asOptional.plan.run).toEqual(["src/a.test.ts", "src/b.test.ts", "src/opt.test.ts"]);
    const asRequired = planFiles(list(["src/opt.test.ts", "src/a.test.ts"]), root, ["src/opt.test.ts"]);
    expect(asRequired.plan.heavy).toEqual(["src/opt.test.ts"]);
    expect(planFiles(list(["src/a.test.ts"]), root, []).plan.heavy).toEqual([]);
  });

  it("applies the same path pattern to an optional file as to a required one", () => {
    const bad = list(["src/a.test.ts"], ["src/opt $(x).test.ts", "tools/b.mjs"]);
    const problems = planFiles(bad, tree(["src/a.test.ts"])).problems.join("\n");
    expect(problems).toMatch(/src\/opt \$\(x\)\.test\.ts is not a src\/\*\*\/\*\.test\.ts path/);
    expect(problems).toMatch(/tools\/b\.mjs is not a src\/\*\*\/\*\.test\.ts path/);
  });

  it("refuses an optional file that gives no reason for being optional", () => {
    const bad: PushTimeGates = { ...list(["src/a.test.ts"]), optionalTestFiles: [{ path: "src/opt.test.ts", guards: "x" }] };
    expect(planFiles(bad, tree(["src/a.test.ts"])).problems.join("\n")).toMatch(/gives no absentBecause reason/);
  });
});

describe("decideDigest", () => {
  const config: DigestConfig = gates.effectivenessDigest;
  const decide = (...changed: string[]) => decideDigest(config, changed).action;

  it("builds the digest for a change under src, in either order beside paths it could skip", () => {
    expect(decide("src/cli/quality-scan.ts")).toBe("run");
    expect(decide("site/app/page.tsx", "src/scan/x.ts")).toBe("run");
    expect(decide("src/scan/x.ts", "site/app/page.tsx")).toBe("run");
    expect(decide("SESSION.md", "src/scan/x.ts", "site/a.ts")).toBe("run");
  });

  it("builds it for docs, the lockfile, workflow files and the job's own files, which the census may read", () => {
    for (const path of ["docs/m9-app-router.md", "package.json", "pnpm-lock.yaml", ".gitlab-ci.yml", "ci/gitlab/push-time-gates.json", "targets/calibration/a.ts", "README.md", "CLAUDE.md"]) {
      expect(decide(path), path).toBe("run");
    }
  });

  it("skips only when every changed path is one the census does not read, and says why", () => {
    const skipped = decideDigest(config, ["site/app/page.tsx", "SESSION.md", ".claude/agents/x.md"]);
    expect(skipped.action).toBe("skip");
    expect(skipped.reason).toMatch(/none of which the census is known to read/);
  });

  it("builds it when the change set is empty or unknown, so a missing diff base never skips", () => {
    expect(decideDigest(config, undefined).action).toBe("run");
    expect(decideDigest(config, []).action).toBe("run");
    expect(decideDigest(config, ["", "  "]).action).toBe("run");
  });

  // GitLab #2595 482-R1-1: git lists a rename only under its new name unless told otherwise, so the source
  // path (read by the census) never reaches decideDigest. Both names must be in the list the gate builds.
  it("builds it for a rename whose source is a path the census reads and whose destination is a skipped one", () => {
    expect(decide("src/scan/rules/semgrep/r.yml", "site/rules/r.yml")).toBe("run");
    expect(decide("site/rules/r.yml", "src/scan/rules/semgrep/r.yml")).toBe("run");
    expect(decide("site/rules/r.yml")).toBe("skip");
  });

  it("lists changed paths without rename detection, so the source of a move reaches the decision", () => {
    const script = readFileSync(join(ROOT, "ci/gitlab/effectiveness-digest-gate.sh"), "utf8");
    const listing = script.split("\n").find((line) => /^\s*git diff\b/.test(line));
    expect(listing, "the gate script no longer lists changed paths with git diff").toBeDefined();
    expect(listing).toMatch(/--name-only/);
    expect(listing).toMatch(/--no-renames/);
  });

  it("does not treat a path that merely starts like a skipped directory as inside it", () => {
    expect(decide("site-extra/a.ts")).toBe("run");
    expect(decide("sitemap.xml")).toBe("run");
  });
});

describe("checkDigest", () => {
  const config = gates.effectivenessDigest;
  const output = Buffer.from('{"schema":"x"}\n');
  const sha = "52a8e8fb4b9b4e83a1e9d1a0d3a3ea3e0d7a4b5ce3c5a3b3e1f2d4c6b8a0e1f2";
  const pin = (value: unknown) => JSON.stringify({ [config.pinField]: value });
  const real = (): string => readFileSync(join(ROOT, config.pin), "utf8");

  it("passes the bytes the pin was made from and fails any other bytes", async () => {
    const { createHash } = await import("node:crypto");
    const digest = createHash("sha256").update(output).digest("hex");
    expect(checkDigest(config, output, pin(digest)).ok).toBe(true);
    const changed = checkDigest(config, Buffer.from('{"schema":"y"}\n'), pin(digest));
    expect(changed.ok).toBe(false);
    expect(changed.message).toContain(config.repin);
    expect(changed.message).toContain(digest);
  });

  it("fails on empty output and on a pin with no digest", () => {
    expect(checkDigest(config, Buffer.alloc(0), pin(sha)).ok).toBe(false);
    expect(checkDigest(config, output, pin("not-a-digest")).ok).toBe(false);
    expect(checkDigest(config, output, "{}").ok).toBe(false);
  });

  it("reads the real pin file's sha256", () => {
    expect(JSON.parse(real())[config.pinField]).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("the job reads the list and keeps its fail-loud rules", () => {
  const read = (path: string): string => readFileSync(join(ROOT, path), "utf8");

  it("keeps both scripts in .gitlab-ci.yml as moved jobs that no pipeline creates, and runs them in the hosted push-gates and push-digest jobs (GitLab #2922)", () => {
    const yaml = read(".gitlab-ci.yml");
    for (const [name, script] of [["light:push-gates", "ci/gitlab/run-push-time-gates.sh"], ["light:push-digest", "ci/gitlab/effectiveness-digest-gate.sh"]] as const) {
      const start = yaml.indexOf(`\n${name}:\n`);
      expect(start, `${name} is not a job in .gitlab-ci.yml`).toBeGreaterThan(-1);
      const next = yaml.slice(start + 1).search(/\n[a-z][^\n]*:\n/);
      const job = yaml.slice(start, next < 0 ? undefined : start + 1 + next);
      expect(job, name).toContain(script);
      expect(job, name).toContain("needs: []");
      expect(job, name).not.toMatch(/job: ci:ready/);
      expect(job, name).toContain("extends: .moved-to-github\n");
      expect(job, name).not.toContain("rules:");
      expect(job, name).not.toContain("allow_failure");
    }
    const hosted = read(".github/workflows/ci.yml");
    expect(hosted).toContain("ci/gitlab/run-push-time-gates.sh");
    expect(hosted).toContain("ci/gitlab/effectiveness-digest-gate.sh");
  });

  it("takes its files from the list through the CLI and claims every gate in the verdict", () => {
    const script = read("ci/gitlab/run-push-time-gates.sh");
    expect(script).toContain("src/cli/push-time-gates.ts files");
    expect(script).toContain("src/cli/push-time-gates.ts heavy-files");
    expect(script).toContain("env HARVEY_HEAVY_CLI_TESTS=1 pnpm exec vitest run");
    expect(script).toContain('gates_verdict $claimed');
    expect(script).toContain('[ -z "$light_list$heavy_list" ]');
    expect(script).not.toMatch(/src\/[a-z/-]+\.test\.ts/);
  });

  it("builds the digest with the command the list names and compares it with the list's pin", () => {
    const script = read("ci/gitlab/effectiveness-digest-gate.sh");
    expect(script).toContain(gates.effectivenessDigest.command);
    expect(script).toContain("push-time-gates.ts digest-check");
    expect(script).toContain("SKIPPED, not checked");
    expect(read(gates.effectivenessDigest.pin)).toContain('"sha256"');
    expect(PUSH_TIME_GATES_FILE).toBe("ci/gitlab/push-time-gates.json");
  });
});

// The sweep executor profile points at the list instead of copying it. These checks keep it that way: it must name
// the list file, and a test file its whole-tree paragraph names must be on the list.
const WHOLE_TREE_START = "**Whole-tree gates:**";
// Phrases the paragraph must keep (GitLab #2595, !488 finding 488-R1-1): the pipeline is the one for the pushed head,
// the wait has a ceiling with a named report line, and a skipped digest is a pass.
const REQUIRED_PHRASES: ReadonlyArray<readonly [string, string]> = [
  ["whose `sha` equals the head you pushed", "reading the pipeline of the pushed head"],
  ["at most 60 minutes from the push", "the wait ceiling"],
  ["push-time jobs NOT READ", "the report line for jobs still unread at the ceiling"],
  ["effectiveness digest: SKIPPED", "a skipped digest counting as a pass"],
];
const WHOLE_TREE_END = "`src/audit-runners.ts` and `src/secret-redact.ts` are inputs";

function profileProblems(profile: string, listed: readonly string[]): string[] {
  const start = profile.indexOf(WHOLE_TREE_START);
  const end = profile.indexOf(WHOLE_TREE_END);
  if (start < 0 || end < start) return ["the whole-tree paragraph markers are missing from the profile"];
  const paragraph = profile.slice(start, end);
  const problems: string[] = [];
  if (!paragraph.includes(PUSH_TIME_GATES_FILE)) problems.push(`the whole-tree paragraph does not name ${PUSH_TIME_GATES_FILE}`);
  for (const [phrase, what] of REQUIRED_PHRASES) {
    if (!paragraph.includes(phrase)) problems.push(`the whole-tree paragraph lost ${what} (${phrase})`);
  }
  const named = new Set(Array.from(paragraph.matchAll(/src\/[A-Za-z0-9_./-]+\.test\.ts/g), (m) => m[0]));
  for (const path of named) {
    if (!listed.includes(path)) problems.push(`the profile names ${path}, which is not in ${PUSH_TIME_GATES_FILE}`);
  }
  return problems;
}

describe("the sweep executor profile and the list", () => {
  const profile = readFileSync(join(ROOT, ".claude/agents/sweep-executor.md"), "utf8");
  const listed = gates.wholeTreeTestFiles.map((file) => file.path);

  it("names the list and only whole-tree files that are on it", () => {
    expect(profileProblems(profile, listed)).toEqual([]);
  });

  it("fails when the profile stops naming the list file", () => {
    const stripped = profile.split(PUSH_TIME_GATES_FILE).join("the list");
    expect(profileProblems(stripped, listed).join("\n")).toMatch(/does not name ci\/gitlab\/push-time-gates\.json/);
  });

  it("fails when the profile loses the head-sha rule, the wait ceiling, the unread-jobs report or the skipped-digest pass, each alone", () => {
    for (const [phrase] of REQUIRED_PHRASES) {
      const problems = profileProblems(profile.split(phrase).join("x"), listed);
      expect(problems.length, `removing ${phrase}`).toBe(1);
      expect(problems[0]).toContain(phrase);
    }
  });

  it("fails when the profile names a whole-tree test file that is not on the list, and when a named file leaves the list", () => {
    const extra = profile.replace(WHOLE_TREE_START, `${WHOLE_TREE_START} src/not-on-the-list.test.ts`);
    expect(profileProblems(extra, listed).join("\n")).toMatch(/names src\/not-on-the-list\.test\.ts/);
    const without = listed.filter((path) => path !== "src/evidence-source-text.test.ts");
    expect(profileProblems(profile, without).join("\n")).toMatch(/names src\/evidence-source-text\.test\.ts/);
  });
});
