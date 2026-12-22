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

// Fail safe at file level. A file is clean when it does not mention `import.meta`, or does not read the start arguments
// in any spelling (`process.argv`, `process["argv"]`, an `argv` import, a destructure: each holds the word `argv` or
// indexes `process` by a computed key), or when every use of `import.meta` is one of these, read as a folder or a
// resource rather than an entry check: `if (isCliEntryPoint(import.meta.url))` as the whole condition;
// `import.meta.dirname` or `dirname(fileURLToPath(import.meta.url))`; `new URL("<literal path>", import.meta.url)` whose
// literal is a path that does not name the file itself. Any other use (`import.meta.filename`, a destructure, a held
// variable, the helper inside `||`, `&&` or a ternary, a comparison) flags the file, unless `allowed` holds that exact
// line, which OWN_PATH_USES supplies for a reviewed stem.
function hasBareEntryComparison(source: string, stem = "", allowed: readonly string[] = []): boolean {
  if (!source.includes("import.meta")) return false;
  if (!/\bargv\b/.test(source) && !/\bprocess\s*\[/.test(source)) return false;
  if (stem === SANCTIONED_REALPATH_FORM.stem && source.replace(/\s+/g, " ").includes(SANCTIONED_REALPATH_FORM.condition)) return false;
  const remaining = source
    .replace(/\bif\s*\(\s*isCliEntryPoint\(\s*import\.meta\.url\s*\)\s*\)/g, "")
    .replace(/\bdirname\(\s*fileURLToPath\(\s*import\.meta\.url\s*\)\s*\)/g, "")
    .replace(/\bimport\.meta\.dirname\b/g, "")
    .replace(/new URL\(\s*(["'`])((?:(?!\1).)*)\1\s*,\s*import\.meta\.url\s*\)/g, (whole: string, _quote: string, literal: string) =>
      /^(?:[?#]|$)/.test(literal) || literal.includes("${") || (stem !== "" && literal.includes(stem)) ? whole : "");
  return remaining.split("\n").some((line) => line.includes("import.meta") && !allowed.includes(line.trim()));
}

// CLIs that read their start arguments and also use the module URL, and run unconditionally rather than behind an entry
// check. Keyed by stem; `lines` are the exact remaining uses, so a comparison added to the file is flagged again.
const OWN_PATH_USES: Record<string, { note: string; lines: string[] }> = {
  "reader-report": {
    note: "names its own path relative to the repository root for the reader lookup; runs unconditionally",
    lines: ["const ENTRY = relative(ROOT, fileURLToPath(import.meta.url));"],
  },
  "mutation-scan": {
    note: "hands its own path to the child it starts for each workspace; runs unconditionally",
    lines: ['const output = runMutationWorkspaces(plan, { storage, cliPath: fileURLToPath(import.meta.url), flags: forwarded, planOnly: args.includes("--plan") });'],
  },
  "review-scope": {
    note: "names its own path relative to the repository root and sets the parent URL of a loader hook; runs unconditionally",
    lines: [
      "const ENTRY = relative(ROOT, fileURLToPath(import.meta.url));",
      'if (!specifier.startsWith("./") && !specifier.startsWith("../")) return next(specifier, { ...context, parentURL: import.meta.url });',
    ],
  },
};

describe("hasBareEntryComparison", () => {
  const U = "import.meta.url";
  const flagged: Array<[string, string]> = [
    ["process.argv[1]", `if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(${U})) main();`],
    ["process.argv.at(1)", `if (resolve(process.argv.at(1) ?? "") === fileURLToPath(${U})) main();`],
    ["process.argv?.[1]", `if (process.argv?.[1] && fileURLToPath(${U}) === resolve(process.argv?.[1])) main();`],
    ["a destructured entry", `const [, entry] = process.argv;\nif (entry && resolve(entry) === fileURLToPath(${U})) main();`],
    ["a file URL template", `if (${U} === \`file://\${process.argv[1]}\`) main();`],
    ["the helper for one check and a bare comparison for another", `if (isCliEntryPoint(${U})) main();\nif (process.argv[1] === fileURLToPath(${U})) other();`],
    ["a comparison held in a variable", `const entry = process.argv[1];\nconst invoked = entry === ${U};\nif (invoked) main();`],
    ["an argv import from node:process", `import { argv } from "node:process";\nif (resolve(argv[1] ?? "") === fileURLToPath(${U})) main();`],
    ["a held module path compared later", `const me = fileURLToPath(${U});\nif (resolve(process.argv[1] ?? "") === me) main();`],
    ["the helper inside an ||", `if (isCliEntryPoint(${U}) || process.argv[1] === fileURLToPath(${U})) main();`],
    ["the helper inside an &&", `if (isCliEntryPoint(${U}) && process.argv.length > 1) main();`],
    ["a computed process key", `const a = process["argv"];\nif (a[1] === fileURLToPath(${U})) main();`],
    ["a resource URL that names the file itself", `const x = process.argv;\nif (new URL("./tool.ts", ${U}).pathname === x[1]) main();`],
    ["an empty resource URL, which is the file itself", `if (new URL("", ${U}).pathname === process.argv[1]) main();`],
    ["import.meta.filename", "if (process.argv[1] === import.meta.filename) main();"],
    ["a destructured import.meta", "const { filename } = import.meta;\nif (process.argv[1] === filename) main();"],
  ];
  it.each(flagged)("flags %s", (_name, source) => {
    expect(hasBareEntryComparison(source, "tool")).toBe(true);
  });

  const clean: Array<[string, string]> = [
    ["the helper as the whole condition", `import { isCliEntryPoint } from "../cli-entry-point.js";\nconst a = process.argv.slice(2);\nif (isCliEntryPoint(${U})) {\n  main();\n}`],
    ["argument parsing beside a resource path and a folder", `const a = process.argv.slice(2);\nconst r = new URL("../data/x.json", ${U});\nconst d = resolve(dirname(fileURLToPath(${U})), "..");`],
    ["argument parsing beside import.meta.dirname", `const a = process.argv.slice(2);\nconst d = resolve(import.meta.dirname, "../..");`],
    ["no start arguments at all", `const me = fileURLToPath(${U});`],
  ];
  it.each(clean)("passes %s", (_name, source) => {
    expect(hasBareEntryComparison(source, "tool")).toBe(false);
  });

  it("passes the real-path form only in the test-deps entry", () => {
    const form = `if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(${U}))) {\n  main();\n}`;
    expect(hasBareEntryComparison(form, "test-deps")).toBe(false);
    expect(hasBareEntryComparison(form, "other")).toBe(true);
  });

  it("passes a file whose own-path use is listed, and flags the same file once a comparison is added", () => {
    const line = "const ENTRY = relative(ROOT, fileURLToPath(import.meta.url));";
    const source = `const a = process.argv.slice(2);\n  ${line}\n`;
    expect(hasBareEntryComparison(source, "tool", [line])).toBe(false);
    expect(hasBareEntryComparison(`${source}if (process.argv[1] === fileURLToPath(${U})) main();\n`, "tool", [line])).toBe(true);
    expect(hasBareEntryComparison(source, "tool")).toBe(true);
  });
});

describe("src/cli entry checks", () => {
  const files = readEntriesSafe(join(ROOT, "src", "cli")).entries.filter((entry) => entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts"));
  const stemOf = (name: string): string => name.replace(/\.ts$/, "");

  it("the flagged entries are exactly the known list: a new bare comparison fails, and so does a fixed file left on it", () => {
    const bare = files
      .filter((entry) => hasBareEntryComparison(readFileSync(entry.path, "utf8"), stemOf(entry.name), OWN_PATH_USES[stemOf(entry.name)]?.lines))
      .map((entry) => entry.name)
      .sort();
    expect(bare).toEqual([...BARE_COMPARISON_STILL_TO_FIX].sort());
  });

  it("each listed own-path use is still needed: the file is flagged without it, and every listed line is in the file", () => {
    for (const [stem, { lines, note }] of Object.entries(OWN_PATH_USES)) {
      const entry = files.find((candidate) => stemOf(candidate.name) === stem);
      expect(entry, `${stem} is a src/cli file`).toBeDefined();
      const source = readFileSync(entry!.path, "utf8");
      expect(hasBareEntryComparison(source, stem), `${stem} is flagged without its listing`).toBe(true);
      for (const line of lines) expect(source.split("\n").map((text) => text.trim()), `${stem}: ${line}`).toContain(line);
      expect(note.length, `${stem} has a note`).toBeGreaterThan(20);
    }
    expect(Object.keys(OWN_PATH_USES).length).toBeLessThanOrEqual(5);
  });
});
