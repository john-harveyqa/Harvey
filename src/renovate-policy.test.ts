import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parse as parseYaml } from "yaml";
import { readNamesSafe } from "./fs-walk.js";

// GitLab #1382 — the Renovate policy must not drift from the toolchain pins it protects.
//
// MEASURED 2026-11-03 (MR !136): an unconstrained update bumped the root packageManager to a pnpm
// that CI could not fetch (corepack is pinned read-only), and the epic-builder-web lockfile update died with an
// empty stderr because that directory declares no node constraint, so Renovate looked up node releases on
// github.com and was rate-limited. These assertions read the real files, so changing either side fails.
const read = (path: string): string => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
type Rule = Record<string, unknown>;
const policy = JSON.parse(read(".gitlab/renovate.json")) as {
  constraints?: Record<string, string>;
  packageRules: Rule[];
};

// GitLab #2727 — the same policy opened on GitHub by Dependabot (.github/dependabot.yml). The checked rules are
// the ones the issue names: grouped minor and patch updates, a seven-day cooldown at every semver level, majors
// in a group of their own. The rules with only a nearest Dependabot setting are listed in the config's header.
// GitLab#2876 (operator ruling 2026-12-12): minor and patch updates merge automatically through one reviewed
// workflow; majors and the ajv group stay reviewed by hand.
type DependabotUpdate = Record<string, unknown> & { "package-ecosystem": string; directory?: string; groups?: Record<string, unknown>; cooldown?: unknown };
const dependabot = parseYaml(read(".github/dependabot.yml")) as { version?: number; updates: DependabotUpdate[] };

describe("Dependabot policy (GitLab #2727)", () => {
  const npm = dependabot.updates.filter((u) => u["package-ecosystem"] === "npm");

  it("is version 2 and updates npm only, like Renovate's enabledManagers", () => {
    expect(dependabot.version).toBe(2);
    expect(dependabot.updates.map((u) => u["package-ecosystem"])).toEqual(["npm", "npm"]);
  });

  // site/ is a member of the root pnpm workspace, so the root lockfile covers it; epic-builder-web declares its own
  // workspace root (its pnpm-workspace.yaml) and lockfile, so it needs its own directory.
  it("scans the root and the separate epic-builder-web workspace, and not a member the root already covers", () => {
    const members = (parseYaml(read("pnpm-workspace.yaml")) as { packages: string[] }).packages;
    expect(members).not.toContain("epic-builder-web");
    expect(read("epic-builder-web/pnpm-workspace.yaml")).toContain("allowBuilds");
    expect(npm.map((u) => u.directory)).toEqual(["/", "/epic-builder-web"]);
    for (const dir of npm.map((u) => u.directory ?? "")) expect(() => read(`${dir === "/" ? "" : `${dir.slice(1)}/`}package.json`)).not.toThrow();
  });

  it("waits seven days at every semver level", () => {
    for (const entry of npm) expect(entry.cooldown).toEqual({ "default-days": 7, "semver-major-days": 7, "semver-minor-days": 7, "semver-patch-days": 7 });
  });

  // Dependabot matches an existing group pull request by group NAME, so one entry over two directories let an open
  // epic-builder-web group pull request defer the root's (GitLab#2884): each workspace is its own entry and the two
  // entries share no group name.
  it("holds each group exactly: the root's ajv alone first, then minor and patch, then major, each for version updates", () => {
    const grouped = (name: string, types: string[]) => ({ [name]: { "applies-to": "version-updates", patterns: ["*"], "update-types": types } });
    expect(Object.keys(npm[0]?.groups ?? {})).toEqual(["ajv-sarif-validator-pin", "root-minor-and-patch", "root-major"]);
    expect(npm[0]?.groups).toEqual({
      "ajv-sarif-validator-pin": { "applies-to": "version-updates", patterns: ["ajv"] },
      ...grouped("root-minor-and-patch", ["minor", "patch"]),
      ...grouped("root-major", ["major"]),
    });
    expect(Object.keys(npm[1]?.groups ?? {})).toEqual(["npm-minor-and-patch", "npm-major"]);
    expect(npm[1]?.groups).toEqual({ ...grouped("npm-minor-and-patch", ["minor", "patch"]), ...grouped("npm-major", ["major"]) });
    const names = npm.flatMap((u) => Object.keys(u.groups ?? {}));
    expect(new Set(names).size).toBe(names.length);
  });

  it("narrows nothing: no ignore, allow or other filtering key, so every update is opened", () => {
    for (const entry of npm) {
      expect(entry.ignore).toBeUndefined();
      expect(entry.allow).toBeUndefined();
      expect(Object.keys(entry).sort()).toEqual(["commit-message", "cooldown", "directory", "groups", "open-pull-requests-limit", "package-ecosystem", "schedule", "versioning-strategy"]);
    }
    const settings = (u: DependabotUpdate | undefined) => Object.fromEntries(Object.entries(u ?? {}).filter(([key]) => key !== "directory" && key !== "groups"));
    expect(settings(npm[1])).toEqual(settings(npm[0]));
  });

  // What the automerge script does is run in src/dependabot-automerge-workflow.test.ts; this holds the policy's shape.
  it("merges minor and patch only, through one workflow, with a merge commit (GitLab#2876)", () => {
    expect(JSON.stringify(dependabot).toLowerCase()).not.toContain("automerge");
    const merging = readNamesSafe(fileURLToPath(new URL("../.github/workflows", import.meta.url))).filter((f) => /gh pr merge|--auto\b|enablePullRequestAutoMerge/.test(read(`.github/workflows/${f}`)));
    expect(merging).toEqual(["dependabot-automerge.yml"]);
    const automerge = read(".github/workflows/dependabot-automerge.yml");
    expect(automerge.match(/gh pr merge --auto[^\n]*/g)).toEqual(['gh pr merge --auto --merge --match-head-commit "$HEAD_SHA" "$PR_URL"']);
    expect(automerge.match(/^\s*(version-update:[^)]*)\)/m)?.[1]?.split("|").map((t) => t.trim()).sort()).toEqual(["version-update:semver-minor", "version-update:semver-patch"]);
    expect(automerge).toContain("ajv-sarif-validator-pin");
    expect(Object.keys(npm[0]?.groups ?? {})).toContain("ajv-sarif-validator-pin");
  });

  it("says so in the config's header, where it once said nothing automerges", () => {
    const header = read(".github/dependabot.yml").split("\nversion:")[0]!;
    expect(header).not.toMatch(/No automerge|nothing automerges/i);
    expect(header).toMatch(/Automerge, minor and patch only \(operator ruling 2026-12-12, GitLab#2876\)/);
    expect(header).toContain(".github/workflows/dependabot-automerge.yml");
  });
});

describe("Renovate policy (GitLab #1382)", () => {
  it("never updates the packageManager field", () => {
    const rule = policy.packageRules.find((r) => (r.matchDepTypes as string[] | undefined)?.includes("packageManager"));
    expect(rule?.enabled).toBe(false);
  });

  it("pins node and pnpm to the repository's own pins so no directory needs a release lookup", () => {
    expect(policy.constraints?.node).toBe(read(".nvmrc").trim());
    const pnpm = (JSON.parse(read("package.json")) as { packageManager: string }).packageManager;
    expect(`pnpm@${policy.constraints?.pnpm}`).toBe(pnpm);
  });

  it("gates 0.x packages on the dashboard in their own group", () => {
    const rule = policy.packageRules.find((r) => typeof r.matchCurrentVersion === "string" && new RegExp((r.matchCurrentVersion as string).slice(1, -1)).test("0.110.0"));
    expect(rule?.dependencyDashboardApproval).toBe(true);
    expect(rule?.groupName).toBeTruthy();
    expect(rule && new RegExp((rule.matchCurrentVersion as string).slice(1, -1)).test("1.0.0")).toBe(false);
  });

  // MEASURED 2026-11-03 (MR !136, Renovate 44.88.0): for a range-satisfying update Renovate runs a recursive
  // `pnpm update --no-save name@version`, which forces EVERY workspace importer onto that version. Where the root
  // and a member declare different ranges of the same package that breaks the lockfile (@types/node ^24 vs ^22
  // resolved the root to 22.20.5, ERR_PNPM_OUTDATED_LOCKFILE). A bump rangeStrategy edits the declared ranges and
  // never takes that path.
  it("bumps every package the workspace declares with different ranges in different importers", () => {
    const members = (parseYaml(read("pnpm-workspace.yaml")) as { packages: string[] }).packages;
    const declared = new Map<string, Set<string>>();
    for (const file of ["package.json", ...members.map((m) => `${m}/package.json`)]) {
      const pkg = JSON.parse(read(file)) as Record<string, Record<string, string> | undefined>;
      for (const section of ["dependencies", "devDependencies"]) {
        for (const [name, range] of Object.entries(pkg[section] ?? {})) declared.set(name, (declared.get(name) ?? new Set()).add(range));
      }
    }
    const divergent = [...declared].filter(([, ranges]) => ranges.size > 1).map(([name]) => name);
    expect(divergent.length).toBeGreaterThan(0);
    const bumped = new Set(policy.packageRules.filter((r) => r.rangeStrategy === "bump").flatMap((r) => (r.matchPackageNames as string[] | undefined) ?? []));
    expect(divergent.filter((name) => !bumped.has(name))).toEqual([]);
  });
});
