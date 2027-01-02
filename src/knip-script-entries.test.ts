// knip learns entry points from package.json scripts through its tsx plugin: `tsx src/x.ts` makes
// src/x.ts an entry. Scripts launched through tools/harvey-tsx (#1359) give knip an unknown binary
// (listed in `ignoreBinaries`), so knip no longer sees the file argument at all — a file reachable
// ONLY from such a script reads as unused, and its exports fail `pnpm knip` and
// `pnpm test-only-exports` (MR !8: src/local-verify.ts). knip has no option to declare a custom
// launcher's positional as an entry, so every harvey-tsx target must match an `entry` glob in BOTH
// knip configs. Add the file to `entry` there; do not weaken this check.
//
// The same rule covers CI-script targets: a `src/x.ts` launched by `node`, `tsx` or tools/harvey-tsx
// from .gitlab-ci.yml or a ci/gitlab/*.sh helper. knip has no GitLab plugin, so nothing else makes
// those files entries. (Its GitHub Actions plugin did see workflow targets, but turned them into
// ABSOLUTE globs filtered through the repo .gitignore, so every `.claude/worktrees/agent-*` checkout
// dropped them, #1390. The GitHub tree is gone since #1480; relative user `entry` globs are the
// rule either way.)
//
// GitLab #2725: the hosted workflow's `run:` scripts (.github/workflows/*.yml and
// .github/actions/*/action.yml) are read too, so a `src/x.ts` a hosted job runs is an entry in both
// knip configs by the same rule, whichever host the job is on.

import { readFileSync } from "node:fs";
import { dirname, join, matchesGlob, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { readNamesSafe } from "./fs-walk.js";
import { githubRunScripts, githubWorkflowFiles } from "./github-workflow-scripts.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const readJson = (name: string) => JSON.parse(readFileSync(join(REPO_ROOT, name), "utf8"));

const LAUNCHER = /(?:^|[\s;&|(])tools\/harvey-tsx\s+(\S+)/g;

function launcherTargets(scripts: Record<string, string>): string[] {
  return Object.values(scripts).flatMap((command) => [...command.matchAll(LAUNCHER)].map((m) => m[1]!));
}

function rootEntryGlobs(config: { workspaces: Record<string, { entry: string[] }> }): string[] {
  return config.workspaces["."]!.entry.filter((glob) => !glob.startsWith("!"));
}

const targets = launcherTargets(readJson("package.json").scripts);

const CI_SCRIPT = /(?:\bnode\s+(?:--\S+\s+)*|\btsx\s+|(?:^|[\s;&|(])tools\/harvey-tsx\s+)(src\/\S+\.ts)\b/gm;

function scriptTargets(text: string): string[] {
  return [...text.matchAll(CI_SCRIPT)].map((m) => m[1]!);
}

/** The `src/*.ts` files the given hosted workflow or composite action files launch. */
function githubScriptTargets(files: string[], read: (file: string) => string): string[] {
  return [...new Set(files.flatMap((file) => githubRunScripts(file, read(file)).flatMap((step) => scriptTargets(step.run))))].sort();
}

/** Every CI-script target; `readHosted` reads the hosted workflow files, so a test can plant one through the same path the real check uses. */
function ciScriptTargets(readHosted: (file: string) => string = (file) => readFileSync(join(REPO_ROOT, file), "utf8")): string[] {
  const helpers = join(REPO_ROOT, "ci", "gitlab");
  const files = [
    join(REPO_ROOT, ".gitlab-ci.yml"),
    ...readNamesSafe(helpers).filter((name) => name.endsWith(".sh")).map((name) => join(helpers, name)),
  ];
  const found = files.flatMap((file) => scriptTargets(readFileSync(file, "utf8")));
  return [...new Set([...found, ...githubScriptTargets(githubWorkflowFiles(REPO_ROOT), readHosted)])].sort();
}

const ciTargets = ciScriptTargets();

describe.each(["knip.json", "knip.production.json"])("%s covers every harvey-tsx script and CI-script target", (config) => {
  const globs = rootEntryGlobs(readJson(config));
  const uncovered = (files: string[]) => files.filter((file) => !globs.some((glob) => matchesGlob(file, glob)));

  it("reads the launcher targets out of package.json", () => {
    expect(targets.length).toBeGreaterThan(0);
    expect(targets).toContain("src/local-verify.ts");
  });

  it("has an entry glob matching each target", () => {
    expect(uncovered(targets)).toEqual([]);
  });

  it("reads the CI-script targets out of .gitlab-ci.yml and the ci/gitlab helpers", () => {
    expect(ciTargets).toEqual(expect.arrayContaining(["src/cli/validate-conservation.ts", "src/cli/heavy-shard.ts", "src/cli/pentest.ts"]));
  });

  it("recognises each launcher shape a CI script uses", () => {
    expect(scriptTargets("node --experimental-strip-types src/a.ts\npnpm exec tsx src/b.ts --x\n  tools/harvey-tsx src/c.ts\nexpect-failure.sh x tools/harvey-tsx src/d.ts"))
      .toEqual(["src/a.ts", "src/b.ts", "src/c.ts", "src/d.ts"]);
  });

  it("has an entry glob matching each CI-script target (#1390)", () => {
    expect(uncovered(ciTargets)).toEqual([]);
  });

  it("flags a target no entry glob matches", () => {
    expect(uncovered(["src/only-reachable-from-a-script.ts"])).toEqual(["src/only-reachable-from-a-script.ts"]);
  });

  // GitLab #2725: a target only a hosted run reaches is seen, and flagged when no entry glob covers it.
  it("reads the hosted workflow's run scripts and flags a target planted there that no entry glob matches", () => {
    const real = readFileSync(join(REPO_ROOT, ".github", "workflows", "ci.yml"), "utf8");
    const realTargets = githubScriptTargets([".github/workflows/ci.yml"], () => real);
    expect(realTargets).toEqual(expect.arrayContaining(["src/cli/validate-disclosure-venue.ts", "src/cli/validate-conditional-scan.ts"]));
    expect(uncovered(realTargets)).toEqual([]);
    const planted = real.replace("run: $AS_NODE pnpm test-deps merge </dev/null", "run: $AS_NODE tools/harvey-tsx src/only-reachable-from-a-hosted-job.ts </dev/null");
    expect(planted).not.toBe(real);
    expect(uncovered(githubScriptTargets([".github/workflows/ci.yml"], () => planted))).toEqual(["src/only-reachable-from-a-hosted-job.ts"]);
    // Through ciScriptTargets, the function the #1390 check reads, not githubScriptTargets alone: reverting the hosted half of
    // ciScriptTargets leaves every other assertion green because today's hosted targets are also launched from .gitlab-ci.yml.
    const throughCi = ciScriptTargets((file) => (file === ".github/workflows/ci.yml" ? planted : readFileSync(join(REPO_ROOT, file), "utf8")));
    expect(uncovered(throughCi)).toEqual(["src/only-reachable-from-a-hosted-job.ts"]);
    const action = "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: tools/harvey-tsx src/only-in-an-action.ts\n";
    expect(uncovered(githubScriptTargets(["a/action.yml"], () => action))).toEqual(["src/only-in-an-action.ts"]);
  });
});
