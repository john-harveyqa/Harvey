import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parse as parseYaml } from "yaml";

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
// not opened, no automerge. The rules with only a nearest Dependabot setting are listed in the config's header.
const dependabot = parseYaml(read(".github/dependabot.yml")) as {
  version?: number;
  updates: Array<{
    "package-ecosystem": string;
    directories?: string[];
    cooldown?: Record<string, number>;
    groups?: Record<string, { patterns?: string[]; "update-types"?: string[] }>;
    ignore?: Array<{ "dependency-name": string; "update-types"?: string[] }>;
    [key: string]: unknown;
  }>;
};

describe("Dependabot policy (GitLab #2727)", () => {
  const npm = dependabot.updates.filter((u) => u["package-ecosystem"] === "npm");

  it("is version 2 and updates npm only, like Renovate's enabledManagers", () => {
    expect(dependabot.version).toBe(2);
    expect(dependabot.updates.map((u) => u["package-ecosystem"])).toEqual(["npm"]);
  });

  it("scans the root, every workspace member and the separate epic-builder-web project, each holding a package.json", () => {
    const members = (parseYaml(read("pnpm-workspace.yaml")) as { packages: string[] }).packages;
    const wanted = ["/", ...members.map((m) => `/${m}`), "/epic-builder-web"].sort();
    const dirs = [...(npm[0]?.directories ?? [])].sort();
    expect(dirs).toEqual(wanted);
    for (const dir of dirs) expect(() => read(`${dir === "/" ? "" : `${dir.slice(1)}/`}package.json`)).not.toThrow();
  });

  it("waits seven days at every semver level", () => {
    expect(npm[0]?.cooldown).toEqual({ "default-days": 7, "semver-major-days": 7, "semver-minor-days": 7, "semver-patch-days": 7 });
  });

  it("groups every minor and patch update, and no major, into one group", () => {
    const groups = Object.values(npm[0]?.groups ?? {});
    expect(groups).toHaveLength(1);
    expect(groups[0]?.patterns).toEqual(["*"]);
    expect([...(groups[0]?.["update-types"] ?? [])].sort()).toEqual(["minor", "patch"]);
  });

  it("opens no major update and no update of the ajv receipt pin", () => {
    const ignore = npm[0]?.ignore ?? [];
    expect(ignore.some((i) => i["dependency-name"] === "*" && i["update-types"]?.includes("version-update:semver-major"))).toBe(true);
    expect(ignore.some((i) => i["dependency-name"] === "ajv" && i["update-types"] === undefined)).toBe(true);
  });

  it("never merges by itself: no automerge key and no workflow merging a pull request", () => {
    expect(JSON.stringify(dependabot).toLowerCase()).not.toContain("automerge");
    for (const file of ["ci.yml", "acceptance.yml", "acceptance-selftest.yml"]) {
      expect(read(`.github/workflows/${file}`)).not.toMatch(/gh pr merge|--auto\b|automerge|auto-merge/i);
    }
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
