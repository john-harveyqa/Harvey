// knip learns entry points from package.json scripts through its tsx plugin: `tsx src/x.ts` makes
// src/x.ts an entry. Scripts launched through tools/harvey-tsx (#1359) give knip an unknown binary
// (listed in `ignoreBinaries`), so knip no longer sees the file argument at all — a file reachable
// ONLY from such a script reads as unused, and its exports fail `pnpm knip` and
// `pnpm test-only-exports` (MR !8: src/local-verify.ts). knip has no option to declare a custom
// launcher's positional as an entry, so every harvey-tsx target must match an `entry` glob in BOTH
// knip configs. Add the file to `entry` there; do not weaken this check.

import { readFileSync } from "node:fs";
import { dirname, join, matchesGlob, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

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

describe.each(["knip.json", "knip.production.json"])("%s covers every tools/harvey-tsx script target", (config) => {
  const globs = rootEntryGlobs(readJson(config));
  const uncovered = (files: string[]) => files.filter((file) => !globs.some((glob) => matchesGlob(file, glob)));

  it("reads the launcher targets out of package.json", () => {
    expect(targets.length).toBeGreaterThan(0);
    expect(targets).toContain("src/local-verify.ts");
  });

  it("has an entry glob matching each target", () => {
    expect(uncovered(targets)).toEqual([]);
  });

  it("flags a target no entry glob matches", () => {
    expect(uncovered(["src/only-reachable-from-a-script.ts"])).toEqual(["src/only-reachable-from-a-script.ts"]);
  });
});
