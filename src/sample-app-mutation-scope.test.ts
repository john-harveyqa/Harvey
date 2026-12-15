import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { readRecursiveSafe, statSafe } from "./fs-walk.js";

// GitLab #2986 (138-R2-3): M8 reports `ran` when Stryker ran over the files its mutate globs match, so a source file
// the globs miss is never mutated and nothing says so. Every source file of the sample app is either matched by the
// mutate globs of its stryker.config.json or listed with a reason in mutation-scope.json; a file in neither fails here.
const TARGET = resolve(import.meta.dirname, "../targets/sample-app");
const SOURCE = /\.(?:[cm]?[jt]sx?)$/;
const NOT_APP = /^(?:node_modules|\.next|\.stryker-tmp|reports|tests)\//;
const TEST_FILE = /(?:\.test\.[cm]?[jt]sx?|\.d\.ts)$/;

interface Scope {
  mutate: string[];
  exclusions: Record<string, string>;
}

function readScope(root: string): Scope {
  const stryker = JSON.parse(readFileSync(resolve(root, "stryker.config.json"), "utf8")) as { mutate: string[] };
  const scope = JSON.parse(readFileSync(resolve(root, "mutation-scope.json"), "utf8")) as { exclusions: Record<string, string> };
  return { mutate: stryker.mutate, exclusions: scope.exclusions };
}

// The glob shapes the app's config uses: a folder, then a recursive wildcard, then one or several extensions in braces, and
// a literal path. Any other shape is refused, never guessed.
function matcher(glob: string): (file: string) => boolean {
  const shaped = /^([^*{}]+)\/\*\*\/\*\.(?:\{([a-z,]+)\}|([a-z]+))$/.exec(glob);
  if (shaped) {
    const dir = `${shaped[1]}/`;
    const exts = new Set((shaped[2] ?? shaped[3]!).split(","));
    return (file) => file.startsWith(dir) && exts.has(file.slice(file.lastIndexOf(".") + 1));
  }
  if (/^[^*{}!]+$/.test(glob)) return (file) => file === glob;
  throw new Error(`mutate glob in a shape this check does not read: ${glob}`);
}

/** The source files of the app that are neither mutated nor excluded with a reason. */
export function unscopedFiles(files: readonly string[], scope: Scope): string[] {
  const include = scope.mutate.filter((g) => !g.startsWith("!")).map(matcher);
  // A negated test-file pattern is not read: test files are not source files of the app.
  const negated = scope.mutate.filter((g) => g.startsWith("!") && !/\.test\./.test(g)).map((g) => g.slice(1));
  return files.filter((file) => {
    const mutated = include.some((m) => m(file)) && !negated.some((g) => matcher(g)(file));
    const reasoned = (scope.exclusions[file] ?? "").trim() !== "";
    return !mutated && !reasoned;
  });
}

const appFiles = (): string[] =>
  readRecursiveSafe(TARGET)
    .filter((file) => SOURCE.test(file) && !NOT_APP.test(file) && !TEST_FILE.test(file) && statSafe(resolve(TARGET, file))?.isFile() === true)
    .sort();

describe("the sample app's mutation scope", () => {
  const scope = readScope(TARGET);

  it("mutates every source file or lists it with a reason", () => {
    const files = appFiles();
    expect(files.length).toBeGreaterThan(150);
    expect(unscopedFiles(files, scope)).toEqual([]);
  });

  it("lists a reason for every file the mutate globs exclude, and no reason for a file that does not exist", () => {
    for (const glob of scope.mutate.filter((g) => g.startsWith("!"))) {
      const path = glob.slice(1);
      if (path.includes("*")) {
        expect(path, "a pattern exclusion may only name test files").toMatch(/\.test\./);
      } else {
        expect(scope.exclusions[path], `${path} is excluded in stryker.config.json with no reason in mutation-scope.json`).toBeTruthy();
      }
    }
    for (const [path, reason] of Object.entries(scope.exclusions)) {
      expect(statSafe(resolve(TARGET, path))?.isFile(), `${path} is listed with a reason but is not a file of the app`).toBe(true);
      expect(reason.trim().length, `${path} has an empty reason`).toBeGreaterThan(10);
    }
  });

  it("finds the files a narrower glob set would miss, in more than one order", () => {
    const files = ["lib/a.ts", "lib/b.js", "components/C.jsx", "client-url-source/d.ts", "inngest/f/g.ts", "middleware.ts"];
    const narrow = { mutate: ["lib/**/*.ts", "components/**/*.tsx", "middleware.ts"], exclusions: {} };
    expect(unscopedFiles(files, narrow)).toEqual(["lib/b.js", "components/C.jsx", "client-url-source/d.ts", "inngest/f/g.ts"]);
    expect(unscopedFiles([...files].reverse(), narrow)).toEqual(["inngest/f/g.ts", "client-url-source/d.ts", "components/C.jsx", "lib/b.js"]);
    const reasoned = { mutate: narrow.mutate, exclusions: { "lib/b.js": "a reason long enough", "components/C.jsx": "", "client-url-source/d.ts": "x ".repeat(10), "inngest/f/g.ts": "x ".repeat(10) } };
    expect(unscopedFiles(files, reasoned)).toEqual(["components/C.jsx"]);
    expect(() => unscopedFiles(files, { mutate: ["lib/**/{a,b}/*.ts"], exclusions: {} })).toThrow(/shape this check does not read/);
  });
});
