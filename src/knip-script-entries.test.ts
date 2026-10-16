// knip learns entry points from package.json scripts through its tsx plugin: `tsx src/x.ts` makes
// src/x.ts an entry. Scripts launched through tools/harvey-tsx (#1359) give knip an unknown binary
// (listed in `ignoreBinaries`), so knip no longer sees the file argument at all — a file reachable
// ONLY from such a script reads as unused, and its exports fail `pnpm knip` and
// `pnpm test-only-exports` (MR !8: src/local-verify.ts). knip has no option to declare a custom
// launcher's positional as an entry, so every harvey-tsx target must match an `entry` glob in BOTH
// knip configs. Add the file to `entry` there; do not weaken this check.
//
// The same rule covers CI-script targets (`node --experimental-strip-types src/x.ts` in a workflow
// or .gitlab-ci.yml). knip's GitHub Actions plugin does find those, but turns them into ABSOLUTE
// globs and filters them through the repo .gitignore, so in any checkout whose own path matches a
// .gitignore line (every `.claude/worktrees/agent-*` worktree, #1390) they were dropped and their
// exports read as unused while CI (`/builds/...`) passed on the same sha. Relative user `entry`
// globs are not filtered that way, and a GitLab-only pipeline has no knip plugin at all. knip
// prints "Remove redundant entry pattern" for these wherever its plugin DOES see them: that hint is
// expected and is the path-dependent behaviour this check exists to stop depending on.

import { readFileSync } from "node:fs";
import { dirname, join, matchesGlob, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { readNamesSafe } from "./fs-walk.js";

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

const NODE_SCRIPT = /\bnode\s+(?:--\S+\s+)*(src\/\S+\.ts)\b/g;

function ciScriptTargets(): string[] {
  const workflowDir = join(REPO_ROOT, ".github/workflows");
  const files = [
    ...readNamesSafe(workflowDir)
      .filter((name) => /\.ya?ml$/.test(name))
      .map((name) => join(workflowDir, name)),
    join(REPO_ROOT, ".gitlab-ci.yml"),
  ];
  const found = files.flatMap((file) => [...readFileSync(file, "utf8").matchAll(NODE_SCRIPT)].map((m) => m[1]!));
  return [...new Set(found)].sort();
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

  it("reads the node CI-script targets out of the pipeline definitions", () => {
    expect(ciTargets).toEqual(expect.arrayContaining(["src/owasp-ack-watch.ts", "src/workflow-alert.ts"]));
  });

  it("has an entry glob matching each CI-script target (#1390)", () => {
    expect(uncovered(ciTargets)).toEqual([]);
  });

  it("flags a target no entry glob matches", () => {
    expect(uncovered(["src/only-reachable-from-a-script.ts"])).toEqual(["src/only-reachable-from-a-script.ts"]);
  });
});
