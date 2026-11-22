import { readFileSync } from "node:fs";
import { join, matchesGlob } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { censusProblems, classifyCandidates, coverageConfigDigest, coverageOptions, measuredPaths, trackedFiles, typeOnlyDetector } from "./coverage-census.js";

// GitLab #1121: the census is the denominator the coverage map is reconciled against, so it must
// be total over the real tree and must refuse a tree it does not account for.
const ROOT = fileURLToPath(new URL("..", import.meta.url));
const tree = trackedFiles(ROOT);
const census = classifyCandidates(tree, undefined, typeOnlyDetector(ROOT));
const file = (path: string, executable = false) => ({ path, executable, blob: "b" });

describe("coverage census over the real tree", () => {
  it("classifies every tracked code candidate, with no stale or duplicate rule", () => {
    expect(censusProblems(census)).toEqual([]);
    expect(measuredPaths(census, "light").length).toBeGreaterThan(0);
    expect(measuredPaths(census, "heavy").every((p) => p.startsWith("src/"))).toBe(true);
  });

  it("gives every excluded row a reason and every not-assessed row a follow-up", () => {
    for (const row of census.rows) {
      const d = row.disposition;
      if (d.kind === "excluded") expect(d.reason.length, row.path).toBeGreaterThan(20);
      if (d.kind === "not-assessed") expect(d.followUp, row.path).toMatch(/^GitLab #\d+/);
    }
  });

  it("derives provider globs that select exactly the measured set, plus the type-only modules the provider omits itself", () => {
    const { include, exclude } = coverageOptions("");
    const selected = (path: string) => include.some((g) => matchesGlob(path, g)) && !exclude.some((g) => matchesGlob(path, g));
    const measured = new Set(measuredPaths(census, "light"));
    const typeOnly = new Set(census.rows.filter((row) => row.rule === "type-only").map((row) => row.path));
    const wrong = census.rows.filter((row) => selected(row.path) !== (measured.has(row.path) || typeOnly.has(row.path))).map((row) => row.path);
    expect(wrong).toEqual([]);
  });

  // GitLab #1916: tools/journey-runners.vitest.config.ts joined the tree as a measured file, and the
  // weekly ratchet read it as new uncovered production code. A Vitest config runs in Vitest's main
  // process, so no worker map ever holds it.
  it("measures no Vitest config, wherever one is added", () => {
    const VITEST_CONFIG = /(?:^|\/)(?:vitest(?:\.[\w-]+)?\.config|[\w-]+\.vitest\.config)\.[cm]?[jt]s$/;
    const configs = census.rows.filter((row) => VITEST_CONFIG.test(row.path));
    expect(configs.map((row) => row.path)).toContain("tools/journey-runners.vitest.config.ts");
    expect(configs.filter((row) => row.disposition.kind === "measured").map((row) => row.path)).toEqual([]);
  });

  it("classifies a declarations-only module as type-only and leaves an executable one measured", () => {
    const rule = (path: string) => census.rows.find((row) => row.path === path)?.rule;
    expect(rule("src/pentest/types.ts")).toBe("type-only");
    expect(rule("src/coverage-census.ts")).toBe("src/");
    const synthetic = classifyCandidates([file("src/only-types.ts"), file("src/code.ts")], rulesOf(census), (p) => p === "src/only-types.ts");
    expect(synthetic.rows.map((r) => [r.path, r.disposition.kind])).toEqual([["src/code.ts", "measured"], ["src/only-types.ts", "excluded"]]);
  });

  it("runs a provider of the same release as vitest, which receipts record and the ratchet compares", () => {
    const version = (name: string) => (JSON.parse(readFileSync(join(ROOT, "node_modules", name, "package.json"), "utf8")) as { version: string }).version;
    expect(version("@vitest/coverage-istanbul")).toBe(version("vitest"));
  });

  it("is what vitest.config.ts hands the provider", async () => {
    const config = (await import("../vitest.config.js")).default as { test: { coverage: unknown } };
    expect(config.test.coverage).toEqual(coverageOptions("coverage/light"));
  });
});

describe("coverage census negative controls", () => {
  it("refuses a new first-party root until someone classifies it, and passes once it is", () => {
    const tracked = [...tree, file("newroot/thing.ts")];
    expect(censusProblems(classifyCandidates(tracked))).toEqual([
      "unclassified first-party code path newroot/thing.ts: add a measured, excluded or not-assessed rule in src/coverage-census.ts",
    ]);
    const withRule = classifyCandidates(tracked, [{ path: "newroot/", disposition: { kind: "measured", consumers: ["light"] } }, ...rulesOf(census)]);
    expect(censusProblems(withRule)).toEqual([]);
  });

  it("reports a rule that classifies nothing as stale", () => {
    const withoutDocs = tree.filter((f) => !f.path.startsWith("docs/"));
    expect(censusProblems(classifyCandidates(withoutDocs))).toContain("stale census rule docs/: it classifies no tracked file");
  });

  it("reports a duplicated rule, and refuses a duplicated path", () => {
    const rules = rulesOf(census);
    expect(censusProblems(classifyCandidates(tree, [...rules, rules[0]!]))).toContain(`duplicate census rule ${rules[0]!.path}`);
    expect(() => classifyCandidates([...tree, tree.find((f) => f.path.startsWith("src/") && f.path.endsWith(".ts"))!])).toThrow(/duplicate path/);
  });

  it("lets an excluded root speak for its shell and Python files, and the language rule for the rest", () => {
    const rows = classifyCandidates([file("targets/x/a.py"), file("tools/b.py"), file("tools/run", true)], rulesOf(census)).rows;
    expect(rows.map((r) => [r.path, r.disposition.kind])).toEqual([["targets/x/a.py", "excluded"], ["tools/b.py", "not-assessed"], ["tools/run", "not-assessed"]]);
  });

  it("digests the counted options, so a changed include changes the digest", () => {
    const moved = rulesOf(census).map((r) => (r.path === "tools/" ? { ...r, path: "tools2/" } : r));
    expect(coverageConfigDigest(moved)).not.toBe(coverageConfigDigest());
  });
});

/** The rules the real census used, recovered from its rows, so a control can extend them. */
function rulesOf(c: typeof census) {
  const seen = new Map<string, (typeof c.rows)[number]["disposition"]>();
  for (const row of c.rows) if (row.rule.includes("/") || row.rule.includes(".")) seen.set(row.rule, row.disposition);
  return [...seen].map(([path, disposition]) => ({ path, disposition }));
}
