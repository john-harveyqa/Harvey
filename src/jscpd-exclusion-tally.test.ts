import { describe, expect, it } from "vitest";

import { jscpdExclusionTally, type TallyGlob } from "./jscpd-exclusion-tally.js";
import { JSCPD_DISCLOSED_GLOBS, JSCPD_GENERATED_GLOB_REASONS, jscpdIgnoreScopeFinding, matchesGlob, type JscpdGlobMatch } from "./quality-scan.js";
import { sourceExclusionGlob, type SourceExclusion } from "./source-inventory.js";

const generated: TallyGlob[] = JSCPD_DISCLOSED_GLOBS.map((glob) => ({ glob, reason: JSCPD_GENERATED_GLOB_REASONS[glob], path: undefined, match: undefined }));
const configured = (entries: readonly SourceExclusion[]): TallyGlob[] => entries.map((entry) => ({ glob: sourceExclusionGlob(entry), ...entry }));
const exclusion = (path: string, match: SourceExclusion["match"], reason = `${match} ${path}`): SourceExclusion => ({ path, match, reason });

function tally(globs: readonly TallyGlob[], files: readonly string[]): JscpdGlobMatch[] {
  const counted = jscpdExclusionTally(globs);
  for (const file of files) counted.count(file);
  return counted.rows();
}

// The contract, spelled the slow and obvious way: every glob against every file, first match in the order given.
function everyGlobAgainstEveryFile(globs: readonly TallyGlob[], files: readonly string[]): JscpdGlobMatch[] {
  const unique = globs.filter((entry, index) => globs.findIndex((other) => other.glob === entry.glob) === index);
  const rows: JscpdGlobMatch[] = unique.map(({ glob, reason }) => ({ glob, count: 0, example: undefined, reason }));
  for (const file of files) {
    const row = rows.find(({ glob }) => matchesGlob(glob, file));
    if (!row) continue;
    row.count += 1;
    if (!row.example) row.example = file;
  }
  return rows;
}

describe("jscpdExclusionTally (GitLab#3905)", () => {
  it("counts a file under the first of nested and generated globs that matches it, and discloses those counts", () => {
    const rows = tally(
      [...configured([exclusion("dist", "anchored"), exclusion("dist/inner", "anchored"), exclusion("lib/out.gen.ts", "exact"), exclusion(".pnpm", "any-depth")]), ...generated],
      ["dist/inner/a.ts", "dist/b.gen.ts", "lib/out.gen.ts", "lib/other.gen.ts", "apps/web/.pnpm/x/y.ts", "distant/a.ts"],
    );
    expect(rows.filter(({ count }) => count > 0).map(({ glob, count, example }) => [glob, count, example])).toEqual([
      ["dist/**", 2, "dist/inner/a.ts"],
      ["lib/out.gen.ts", 1, "lib/out.gen.ts"],
      ["**/.pnpm/**", 1, "apps/web/.pnpm/x/y.ts"],
      ["**/*.gen.ts", 1, "lib/other.gen.ts"],
    ]);
    expect(jscpdIgnoreScopeFinding(rows)?.title).toBe("5 file(s) excluded from M4 duplication scope by ignore globs");
  });

  it("gives the rows that testing every glob against every file gives, on generated trees", () => {
    const names = ["a", "A", "b", ".", "..x", "__proto__", "constructor", "toString", "\u00e9", "e\u0301", "😀", "(m)", "[...s]", "@x", "{y}", "w*d", "q?", "p+", "!n", "back\\slash", "do^l$", "a b", "line\nbreak", "sep\u2028x", ".pnpm", ".pnpm-store", "types_db.ts", "c.gen.ts", "d_pb2.py", "zz_generated_1.go"];
    let seed = 3905;
    const pick = <T>(values: readonly T[]): T => values[(seed = (seed * 48271) % 2147483647) % values.length]!;
    const path = (): string => Array.from({ length: pick([1, 1, 2, 3, 5]) }, () => pick(names.filter((name) => name !== "."))).join("/");
    const matched = new Set<string>();
    for (let round = 0; round < 300; round += 1) {
      const files = Array.from({ length: 40 }, path);
      // Exclusions are cut from the files' own folders, so they nest and hit; "." and several-folder any-depth paths too.
      const cut = (): string => {
        const segments = pick(files).split("/");
        const start = pick([0, 0, 1]) % segments.length;
        return segments.slice(start, start + pick([1, 2, 3, 6])).join("/");
      };
      const entries = Array.from({ length: pick([0, 1, 3, 8, 20]) }, () => exclusion(pick([cut(), cut(), cut(), path(), "."]), pick(["anchored", "any-depth", "exact"] as const), `reason ${pick(names)}`));
      const globs = [...configured(entries), ...generated];
      const rows = tally(globs, files);
      expect(rows).toEqual(everyGlobAgainstEveryFile(globs, files));
      for (const [index, row] of rows.entries()) if (row.count > 0) matched.add(globs[index]?.match ?? "no path");
    }
    expect([...matched].sort()).toEqual(["anchored", "any-depth", "exact", "no path"]);
  });

  it("takes no row that leaves out path or match, so a caller cannot lose the keyed lookup unseen (GitLab#3935)", () => {
    // @ts-expect-error -- `path` is required: the typecheck fails on this line if it becomes optional.
    const noPath: TallyGlob = { glob: "a/**", match: "anchored" };
    // @ts-expect-error -- `match` is required: the typecheck fails on this line if it becomes optional.
    const noMatch: TallyGlob = { glob: "b/**", path: "b" };
    // A row missing one anyway is still counted, by testing every file against it.
    expect(tally([noPath, noMatch], ["a/x.ts", "b/y.ts"]).map(({ count }) => count)).toEqual([1, 1]);
  });

  it("tests a file under a very deep configured path without indexing the folders above it", () => {
    const deep = "d/".repeat(200_000) + "d";
    const globs = configured([exclusion(deep, "anchored"), exclusion(`${deep}.ts`, "exact"), exclusion("d", "anchored")]);
    expect(tally(globs, ["d/d/a.ts"]).map(({ count }) => count)).toEqual([0, 0, 1]);
  });

  // Reads of a glob and calls of the matcher are the work: a repeated-glob search reads, a per-file search matches.
  const work = (exclusions: number): { reads: number; matched: number; excluded: number } => {
    let reads = 0;
    let matched = 0;
    const globs = configured(Array.from({ length: exclusions }, (_, index) => exclusion(`links/l${index}`, "anchored"))).map(({ glob, ...rest }) => ({
      ...rest,
      get glob(): string {
        reads += 1;
        return glob;
      },
    }));
    const counted = jscpdExclusionTally([...globs, ...generated], (glob, file) => {
      matched += 1;
      return matchesGlob(glob, file);
    });
    for (let file = 0; file < 10; file += 1) counted.count(`links/l${file}/a.ts`);
    return { reads, matched, excluded: counted.rows().reduce((sum, row) => sum + row.count, 0) };
  };

  it("does work in proportion to the number of exclusions, and tests a file against the same number of globs at any size", () => {
    const small = work(500);
    const large = work(2000);
    expect(small.excluded).toBe(10);
    expect(large.excluded).toBe(10);
    expect(small.reads).toBe(500);
    expect(large.reads).toBe(2000);
    expect(large.matched).toBe(small.matched);
    expect(large.matched).toBeLessThanOrEqual(10 * (generated.length + 1));
  });
});
