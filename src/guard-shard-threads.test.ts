// #1578 — a guard-mutation shard runs the light suite under Stryker's Vitest runner, which forces
// `pool: 'threads'`, and the directory-changing call throws in a worker thread. The light suite runs on
// forks, so such a test merged green (09e76db5f) while every shard whose related tests included it failed
// its instrumented dry run before scoring a mutant. The class is "a test that changes directory and can
// run under a shard", not the one instance, so this reads the tests instead of waiting for a shard to fail.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, normalize } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { GUARD_SET } from "./guard-mutation-census.js";
import { GUARD_SHARD_EXCLUDED_TESTS } from "./guard-shard-vitest.js";

const CALL = "process" + ".chdir"; // split so this file does not match its own scan
const CHDIR_NAME = CALL.slice(CALL.indexOf(".") + 1);

/**
 * Whether a source can reach the directory-changing call by name, in any spelling: `process.chdir(`, `process["chdir"]`,
 * `const { chdir } = process`, `import { chdir as go } from "node:process"` and a `.chdir` on an aliased process object.
 * It reads the syntax tree, not the text, so a comment or string that merely mentions the call does not count. A name assembled
 * at run time (`process["ch" + "dir"]`) is not seen.
 */
function namesChdir(text: string): boolean {
  const source = ts.createSourceFile("probe.ts", text, ts.ScriptTarget.Latest, true);
  const visit = (node: ts.Node): boolean => {
    if (ts.isIdentifier(node) && node.text === CHDIR_NAME) return true;
    if ((ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) && node.text === CHDIR_NAME) return true;
    return ts.forEachChild(node, (child) => visit(child) || undefined) === true;
  };
  return visit(source);
}

type Reader = (path: string) => string | undefined;

/** Every repo-relative `.ts` file a source reaches through relative imports (over-approximates what a test executes). */
function importClosure(entry: string, read: Reader): Set<string> {
  const seen = new Set<string>();
  const queue = [entry];
  while (queue.length > 0) {
    const file = queue.pop()!;
    if (seen.has(file)) continue;
    const text = read(file);
    if (text === undefined) continue;
    seen.add(file);
    for (const match of text.matchAll(/(?:from\s+|import\s*\(\s*|import\s+)["'](\.{1,2}\/[^"']+)["']/g)) {
      queue.push(normalize(join(dirname(file), match[1]!.replace(/\.js$/, ".ts"))).replaceAll("\\", "/"));
    }
  }
  return seen;
}

/** Test files that change directory, can reach a guard, and are not excluded from the guard shards. */
function chdirTestsUnderShards(tests: readonly string[], read: Reader, exclusions: readonly { path: string }[] = GUARD_SHARD_EXCLUDED_TESTS): string[] {
  const excluded = new Set(exclusions.map(({ path }) => path));
  const guards = new Set<string>(GUARD_SET);
  return tests.filter((test) => {
    if (excluded.has(test) || !namesChdir(read(test) ?? "")) return false;
    return [...importClosure(test, read)].some((file) => guards.has(file));
  });
}

describe("guard shards run tests under a threads pool (#1578)", () => {
  it("no test that reaches a guard changes the process directory, which throws in a worker thread", () => {
    const tracked = execFileSync("git", ["ls-files", "src"], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }).split("\n");
    const tests = tracked.filter((file) => /^src\/.*\.test\.ts$/.test(file));
    expect(tests.length).toBeGreaterThan(100);
    const read: Reader = (path) => (existsSync(path) ? readFileSync(path, "utf8") : undefined);
    expect(chdirTestsUnderShards(tests, read)).toEqual([]);
  });

  it("fails in both directions: a changing test reaching a guard is reported, an unrelated or excluded one is not", () => {
    const files: Record<string, string> = {
      "src/a.test.ts": `import { x } from "./mid.js"; ${CALL}("/");`,
      "src/mid.ts": `export * from "./scan/calibration.js";`,
      "src/scan/calibration.ts": `export const x = 1;`,
      "src/b.test.ts": `import "./leaf.js"; ${CALL}("/");`,
      "src/leaf.ts": `export const y = 1;`,
      "src/c.test.ts": `import "./mid.js";`,
      "src/environment-dependency-census.test.ts": `import "./mid.js"; ${CALL}("/");`,
    };
    const read: Reader = (path) => files[path];
    // #1534: the live exclusion list is empty, so the excluded case names its own entry.
    const exclusions = [{ path: "src/environment-dependency-census.test.ts" }];
    const everyTest = Object.keys(files).filter((file) => file.endsWith(".test.ts"));
    expect(chdirTestsUnderShards(everyTest, read, exclusions)).toEqual(["src/a.test.ts"]);
    expect(chdirTestsUnderShards(everyTest, read, [])).toEqual(["src/a.test.ts", "src/environment-dependency-census.test.ts"]);
    expect(chdirTestsUnderShards(["src/b.test.ts", "src/c.test.ts"], read)).toEqual([]);
  });

  // #1606: the first ratchet matched only the literal call, so each of these slipped past it. Each is planted in a test
  // that reaches a guard and must be reported; the last two are the same test shape with nothing to report.
  const ALIASED: Record<string, string> = {
    "destructured from process": `const { ${CHDIR_NAME} } = process; ${CHDIR_NAME}("/");`,
    "renamed destructure": `const { ${CHDIR_NAME}: go } = process; go("/");`,
    "bracket access": `process["${CHDIR_NAME}"]("/");`,
    "template bracket access": `process[\`${CHDIR_NAME}\`]("/");`,
    "named import": `import { ${CHDIR_NAME} } from "node:process"; ${CHDIR_NAME}("/");`,
    "renamed import": `import { ${CHDIR_NAME} as go } from "node:process"; go("/");`,
    "aliased process object": `import proc from "node:process"; proc.${CHDIR_NAME}("/");`,
    "namespace import": `import * as proc from "node:process"; proc.${CHDIR_NAME}("/");`,
    "spied": `vi.spyOn(process, "${CHDIR_NAME}");`,
  };
  for (const [shape, body] of Object.entries(ALIASED)) {
    it(`reports a guard-reaching test that changes directory through ${shape}`, () => {
      const files: Record<string, string> = {
        "src/t.test.ts": `import "./mid.js"; ${body}`,
        "src/mid.ts": `export * from "./scan/calibration.js";`,
        "src/scan/calibration.ts": `export const x = 1;`,
      };
      expect(chdirTestsUnderShards(["src/t.test.ts"], (path) => files[path])).toEqual(["src/t.test.ts"]);
    });
  }

  it("does not report a test that only mentions the call in a comment or string, or names a longer identifier", () => {
    const files: Record<string, string> = {
      "src/t.test.ts": `import "./mid.js";\n// ${CALL}("/") would throw in a worker\nconst note = "${CALL}(x)"; const ${CHDIR_NAME}TestsUnderShards = 1;`,
      "src/mid.ts": `export * from "./scan/calibration.js";`,
      "src/scan/calibration.ts": `export const x = 1;`,
    };
    expect(chdirTestsUnderShards(["src/t.test.ts"], (path) => files[path])).toEqual([]);
  });
});
