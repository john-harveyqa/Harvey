import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

// GitLab #1382 — the Renovate policy must not drift from the toolchain pins it protects.
//
// MEASURED 2026-11-03 (MR !136): an unconstrained update bumped the root packageManager to a pnpm
// that CI could not fetch (corepack is pinned read-only), and the epic-builder-web lockfile update died with an
// empty stderr because that directory declares no node constraint, so Renovate looked up node releases on
// github.com and was rate-limited. These assertions read the real files, so changing either side fails.
const read = (path: string): string => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
const policy = JSON.parse(read(".gitlab/renovate.json")) as {
  constraints?: Record<string, string>;
  packageRules: Array<Record<string, unknown>>;
};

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
});
