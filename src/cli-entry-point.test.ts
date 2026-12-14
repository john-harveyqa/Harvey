// GitLab #2948: a CLI started through a path that contains a link compared two spellings of its own file, found them
// different, and exited 0 having run nothing. The helper compares real paths and throws when one does not resolve.
// Failing direction: with the helper's comparison reverted to `resolve(argv1) === fileURLToPath(moduleUrl)`, the
// "linked prefix" rows and the real-CLI row fail (the CLI exits 0 with empty stderr instead of 2 with the flag error).
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { isCliEntryPoint } from "./cli-entry-point.js";
import { readEntriesSafe } from "./fs-walk.js";

const ROOT = new URL("..", import.meta.url).pathname;
const roots: string[] = [];
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });

function scratch(): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-entry-point-")));
  roots.push(root);
  return root;
}

describe("isCliEntryPoint", () => {
  it("matches a file started by its own path", () => {
    const root = scratch();
    const file = join(root, "cli.ts");
    writeFileSync(file, "");
    expect(isCliEntryPoint(pathToFileURL(file).href, file)).toBe(true);
  });

  it("matches when the start path goes through a linked folder and the module URL is the real file", () => {
    const root = scratch();
    mkdirSync(join(root, "real"));
    writeFileSync(join(root, "real", "cli.ts"), "");
    symlinkSync(join(root, "real"), join(root, "linked"));
    expect(isCliEntryPoint(pathToFileURL(join(root, "real", "cli.ts")).href, join(root, "linked", "cli.ts"))).toBe(true);
  });

  it("matches the other way round: a link as the module URL, the real path started", () => {
    const root = scratch();
    mkdirSync(join(root, "real"));
    writeFileSync(join(root, "real", "cli.ts"), "");
    symlinkSync(join(root, "real"), join(root, "linked"));
    expect(isCliEntryPoint(pathToFileURL(join(root, "linked", "cli.ts")).href, join(root, "real", "cli.ts"))).toBe(true);
  });

  it("does not match another file, and is false when there is no start path", () => {
    const root = scratch();
    writeFileSync(join(root, "a.ts"), "");
    writeFileSync(join(root, "b.ts"), "");
    expect(isCliEntryPoint(pathToFileURL(join(root, "a.ts")).href, join(root, "b.ts"))).toBe(false);
    expect(isCliEntryPoint(pathToFileURL(join(root, "a.ts")).href, undefined)).toBe(false);
    expect(isCliEntryPoint(pathToFileURL(join(root, "a.ts")).href, "")).toBe(false);
  });

  it("fails loud when a path cannot be resolved, instead of answering no", () => {
    const root = scratch();
    writeFileSync(join(root, "a.ts"), "");
    expect(() => isCliEntryPoint(pathToFileURL(join(root, "a.ts")).href, join(root, "missing.ts"))).toThrow(/Cannot tell whether .* was started as the program: its start path .*missing\.ts/);
    expect(() => isCliEntryPoint(pathToFileURL(join(root, "gone.ts")).href, join(root, "a.ts"))).toThrow(/its module path .*gone\.ts/);
  });
});

// A process started through a linked prefix. A small script of our own proves the helper in a real child; the real
// quick-scan proves the production seam. A full quick-scan takes about 25 s, so the real CLI row gives it a flag it
// refuses (exit 2 and a message), which a CLI that never ran could not do.
describe("a CLI started through a path that contains a link", () => {
  it("runs a script that asks the helper whether it is the entry point", () => {
    const root = scratch();
    mkdirSync(join(root, "real"));
    const out = join(root, "ran.txt");
    writeFileSync(join(root, "real", "probe.ts"), [
      `import { writeFileSync } from "node:fs";`,
      `import { isCliEntryPoint } from ${JSON.stringify(join(ROOT, "src", "cli-entry-point.ts"))};`,
      `if (isCliEntryPoint(import.meta.url)) writeFileSync(${JSON.stringify(out)}, "ran");`,
    ].join("\n"));
    symlinkSync(join(root, "real"), join(root, "linked"));
    const result = spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(root, "linked", "probe.ts")], { encoding: "utf8" });
    expect(result.status, result.stderr).toBe(0);
    expect(readFileSync(out, "utf8")).toBe("ran");
  });

  it("quick-scan started through a linked checkout runs its body and refuses an unknown flag with exit 2", () => {
    const root = scratch();
    symlinkSync(ROOT, join(root, "checkout"));
    const result = spawnSync(join(root, "checkout", "tools", "harvey-tsx"), [join(root, "checkout", "src", "cli", "quick-scan.ts"), "--dir", root, "--no-such-flag"], { encoding: "utf8" });
    expect(result.stderr).toContain("Unrecognized flag: --no-such-flag");
    expect(result.status).toBe(2);
  });
});

// Discovery ratchet (GitLab #2948): an entry check in src/cli that compares argv[1] with import.meta.url by hand
// repeats the defect. New CLIs use isCliEntryPoint. These entries still carry the bare comparison and are listed
// rather than fixed in the same change; the list may only shrink: a file fixed but still listed fails too.
const BARE_COMPARISON_STILL_TO_FIX = [
  "detect-deeper.ts", "discover-journeys.ts", "dry-run-scorecard.ts", "dry-run.ts", "fix-verify.ts", "grade-journeys.ts",
  "mechanical-scope.ts", "path-scope-census.ts", "pentest.ts", "run-journeys.ts", "scan.ts", "validate-alert-paths.ts", "verify-sync-stdio.ts",
];

// The one reviewed hand-written form: the test-deps entry resolves both sides itself (GitLab #2695). Named by file and text,
// not by a substring anywhere in a file.
const SANCTIONED_REALPATH_FORM = { stem: "test-deps", condition: "process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))" };

// The text of each `if (...)` condition in `source`, found by counting parentheses; one that never closes runs to the end.
function ifConditions(source: string): string[] {
  const found: string[] = [];
  for (const match of source.matchAll(/\bif\s*\(/g)) {
    let depth = 1;
    let end = (match.index ?? 0) + match[0].length;
    while (end < source.length && depth > 0) {
      const char = source[end];
      if (char === "(") depth += 1;
      else if (char === ")") depth -= 1;
      end += 1;
    }
    found.push(source.slice((match.index ?? 0) + match[0].length, end));
  }
  return found;
}

// Judges each place that compares or tests the module URL, not the file as a whole: an `if` condition that holds
// `import.meta.url`, or a line that puts it beside `==`/`===`/`!=`/`!==`. A place passes only through isCliEntryPoint( or
// the reviewed form above. Fail safe: a place that is not through the helper and sits in a file that uses `process.argv`
// in any spelling (`.at(1)`, `?.[1]`, a destructured entry, a variable holding it) is flagged, since the two kinds look alike to this scan.
function hasBareEntryComparison(source: string, file = ""): boolean {
  const places = [
    ...ifConditions(source).filter((condition) => condition.includes("import.meta.url")),
    ...source.split("\n").filter((line) => line.includes("import.meta.url") && /[!=]==?/.test(line) && !line.includes("=>")),
  ];
  const usesArgv = /\bprocess\s*(\??\.)\s*argv\b|\bprocess\s*\[\s*["']argv["']\s*\]/.test(source);
  return places.some((place) => {
    if (place.includes("isCliEntryPoint(")) return false;
    if (file === SANCTIONED_REALPATH_FORM.stem && place.replace(/\s+/g, " ").includes(SANCTIONED_REALPATH_FORM.condition)) return false;
    return usesArgv;
  });
}

describe("hasBareEntryComparison", () => {
  const URL_TEXT = "import.meta.url";
  const bad: Array<[string, string]> = [
    ["process.argv[1]", `if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(${URL_TEXT})) main();`],
    ["process.argv.at(1)", `if (resolve(process.argv.at(1) ?? "") === fileURLToPath(${URL_TEXT})) main();`],
    ["process.argv?.[1]", `if (process.argv?.[1] && fileURLToPath(${URL_TEXT}) === resolve(process.argv?.[1])) main();`],
    ["a destructured entry", `const [, entry] = process.argv;\nif (entry && resolve(entry) === fileURLToPath(${URL_TEXT})) main();`],
    ["a file URL template", `if (${URL_TEXT} === \`file://\${process.argv[1]}\`) main();`],
    ["the helper for one check and a bare comparison for another", `if (isCliEntryPoint(${URL_TEXT})) main();\nif (process.argv[1] === fileURLToPath(${URL_TEXT})) other();`],
    ["a comparison held in a variable, argv read elsewhere", `const entry = process.argv[1];\nconst invoked = entry === ${URL_TEXT};\nif (invoked) main();`],
  ];
  it.each(bad)("flags %s", (_name, source) => {
    expect(hasBareEntryComparison(source)).toBe(true);
  });

  it("passes the helper alone, with or without other uses of the module URL", () => {
    expect(hasBareEntryComparison(`import { isCliEntryPoint } from "../cli-entry-point.js";\nif (isCliEntryPoint(${URL_TEXT})) main();`)).toBe(false);
    expect(hasBareEntryComparison(`const root = fileURLToPath(new URL("../..", ${URL_TEXT}));\nconst x = process.argv.slice(2);`)).toBe(false);
  });

  it("passes the reviewed realpath form only in the test-deps entry", () => {
    const reviewed = `if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(${URL_TEXT}))) {\n  main();\n}`;
    expect(hasBareEntryComparison(reviewed, "test-deps")).toBe(false);
    expect(hasBareEntryComparison(reviewed, "other")).toBe(true);
  });
});

describe("src/cli entry checks", () => {
  it("the flagged entries are exactly the known list: a new bare comparison fails, and so does a fixed file left on it", () => {
    const bare = readEntriesSafe(join(ROOT, "src", "cli")).entries
      .filter((entry) => entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts"))
      .filter((entry) => hasBareEntryComparison(readFileSync(entry.path, "utf8"), entry.name.replace(/\.ts$/, "")))
      .map((entry) => entry.name)
      .sort();
    expect(bare).toEqual([...BARE_COMPARISON_STILL_TO_FIX].sort());
  });
});
