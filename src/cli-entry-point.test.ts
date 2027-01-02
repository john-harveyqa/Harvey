// GitLab #2948: a CLI started through a path that contains a link compared two spellings of its own file, found them
// different, and exited 0 having run nothing. The helper compares real paths and throws when one does not resolve.
// Failing direction: with the helper's comparison reverted to `resolve(argv1) === fileURLToPath(moduleUrl)`, the
// "linked prefix" rows and the real-CLI row fail (the CLI exits 0 with empty stderr instead of 2 with the flag error).
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { cleanCiEnv } from "./cli/ci-context-test-support.js";
import { isCliEntryPoint } from "./cli-entry-point.js";
import { readRecursiveSafe } from "./fs-walk.js";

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

  // review-scope loads its base's rule code from paths that hold no file; importing such a module must not throw.
  it("answers no for a module with no file whose name is not the started file's", () => {
    const root = scratch();
    writeFileSync(join(root, "a.ts"), "");
    expect(isCliEntryPoint(pathToFileURL(join(root, "virtual", "local-verify.ts")).href, join(root, "a.ts"))).toBe(false);
  });

  it("fails loud when a path cannot be resolved, instead of answering no", () => {
    const root = scratch();
    writeFileSync(join(root, "a.ts"), "");
    expect(() => isCliEntryPoint(pathToFileURL(join(root, "a.ts")).href, join(root, "missing.ts"))).toThrow(/Cannot tell whether .* was started as the program: its start path .*missing\.ts/);
    expect(() => isCliEntryPoint(pathToFileURL(join(root, "absent", "a.ts")).href, join(root, "a.ts"))).toThrow(/its module path .*absent.a\.ts/);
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
    const result = spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(root, "linked", "probe.ts")], { encoding: "utf8", env: cleanCiEnv() });
    expect(result.status, result.stderr).toBe(0);
    expect(readFileSync(out, "utf8")).toBe("ran");
  });

  it("quick-scan started through a linked checkout runs its body and refuses an unknown flag with exit 2", () => {
    const root = scratch();
    symlinkSync(ROOT, join(root, "checkout"));
    const result = spawnSync(join(root, "checkout", "tools", "harvey-tsx"), [join(root, "checkout", "src", "cli", "quick-scan.ts"), "--dir", root, "--no-such-flag"], { encoding: "utf8", env: cleanCiEnv() });
    expect(result.stderr).toContain("Unrecognized flag: --no-such-flag");
    expect(result.status).toBe(2);
  });
});

// GitLab #2975: every entry that compared the two spellings by hand, started by its own path and through a linked
// checkout. Each gets only an argument (or an environment) that makes it refuse or print usage, and the programs it could
// start (git, npm, pnpm, docker, gh, glab) are stand-ins that exit 97. `says` is output only the tool's own body writes,
// so a tool that exits without running it fails the row. `node` rows are the ones started without tsx.
type Row = { file: string; node?: true; args: (scratchDir: string) => string[]; status: number; says: RegExp };
const argv = (...args: string[]) => (): string[] => args;
const TOOLS: Row[] = [
  { file: "src/cli/detect-deeper.ts", args: argv(), status: 2, says: /usage: SUPABASE_DB_URL/ },
  { file: "src/cli/discover-journeys.ts", args: argv("--no-such-flag"), status: 2, says: /Unrecognized flag: --no-such-flag/ },
  { file: "src/cli/dry-run-scorecard.ts", args: (dir) => (writeFileSync(join(dir, "findings-report.json"), "{}"), ["--out", dir]), status: 1, says: /atomic artifact family/ },
  { file: "src/cli/dry-run.ts", args: (dir) => ["--dynamic-scorecard", join(dir, "absent.json")], status: 1, says: /--dynamic-scorecard .*absent\.json does not exist/ },
  { file: "src/cli/fix-verify.ts", args: argv(), status: 1, says: /usage: fix-verify/ },
  { file: "src/cli/grade-journeys.ts", args: argv("--no-such-flag"), status: 2, says: /Unrecognized flag: --no-such-flag/ },
  { file: "src/cli/mechanical-scope.ts", args: argv("--json-out"), status: 1, says: /--json-out requires a path/ },
  { file: "src/cli/path-scope-census.ts", args: argv("--no-such-flag"), status: 2, says: /Unrecognized flag: --no-such-flag/ },
  { file: "src/cli/pentest.ts", args: argv("--mode=no-such-mode"), status: 1, says: /missing required env/ },
  { file: "src/cli/run-journeys.ts", args: argv("--no-such-flag"), status: 2, says: /Unrecognized flag: --no-such-flag/ },
  { file: "src/cli/scan.ts", args: argv(), status: 2, says: /usage: scan --mechanical/ },
  { file: "src/cli/test-deps.ts", args: argv("--no-such-flag"), status: 1, says: /unknown argument --no-such-flag/ },
  { file: "src/cli/validate-alert-paths.ts", args: argv("--no-such-flag"), status: 2, says: /Unrecognized flag: --no-such-flag/ },
  { file: "src/cli/verify-sync-stdio.ts", args: (dir) => (writeFileSync(join(dir, "unguarded.ts"), "process.exit(1);\n"), [dir]), status: 1, says: /sync-stdio missing or late in: .*unguarded\.ts/ },
  { file: "src/local-verify.ts", args: argv(), status: 97, says: /local verify: full gate/ },
  { file: "src/heavy-test-plan.mjs", node: true, args: argv("--no-such-flag"), status: 1, says: /unknown or incomplete argument: --no-such-flag/ },
  { file: "src/owasp-ack-watch.ts", node: true, args: argv(), status: 1, says: /Usage: owasp-ack-watch\.ts/ },
  { file: "src/workflow-alert.ts", node: true, args: argv(), status: 1, says: /--scope must be heavy or aggregate/ },
  { file: "tools/issue-reference-census.mjs", node: true, args: argv(), status: 1, says: /Command failed: git ls-files/ },
  { file: "tools/local-yield.mjs", node: true, args: argv(), status: 2, says: /usage: node tools\/local-yield\.mjs/ },
  { file: "tools/pii-classify.mjs", args: (dir) => ["--schema", join(dir, "absent")], status: 1, says: /Usage: pii-classify --schema/ },
  { file: "tools/sample-app-history.mjs", node: true, args: argv(), status: 2, says: /usage: node tools\/sample-app-history\.mjs/ },
  { file: "tools/sample-app-proof.mjs", node: true, args: argv(), status: 1, says: /Command failed: git / },
  { file: "tools/sample-neutral-root.mjs", node: true, args: argv("no-such-command"), status: 1, says: /usage: node tools\/sample-neutral-root\.mjs/ },
  { file: "site/assert-sample-pdf-bundle.mjs", node: true, args: argv("--vercel-output"), status: 2, says: /usage: node assert-sample-pdf-bundle\.mjs/ },
];

describe("each tool runs its body however its path is spelled", () => {
  it.each(TOOLS)("$file, by its own path and through a linked checkout", async ({ file, node, args, status, says }) => {
    const root = scratch();
    symlinkSync(ROOT, join(root, "checkout"));
    const bin = join(root, "bin");
    mkdirSync(bin);
    for (const name of ["git", "npm", "pnpm", "docker", "gh", "glab"]) {
      writeFileSync(join(bin, name), "#!/bin/sh\nexit 97\n");
      chmodSync(join(bin, name), 0o755);
    }
    const env = { PATH: [bin, dirname(process.execPath), "/usr/bin", "/bin"].join(":"), HOME: root, TMPDIR: root, NODE_OPTIONS: process.env.NODE_OPTIONS ?? "" };
    // Both spellings at once: a tool that validates its registry before refusing takes most of the test budget alone.
    await Promise.all(([["own path", realpathSync(ROOT)], ["linked checkout", join(root, "checkout")]] as const).map(async ([spelling, checkout]) => {
      const work = mkdtempSync(join(root, "work-"));
      const script = join(checkout, file);
      const [program, lead] = node ? [process.execPath, [script]] : [join(checkout, "tools", "harvey-tsx"), [script]];
      const result = await new Promise<{ status: number | null; output: string }>((done, failed) => {
        const child = spawn(program, [...lead, ...args(work)], { cwd: ROOT, env });
        let output = "";
        child.stdout.on("data", (chunk: Buffer) => { output += chunk; });
        child.stderr.on("data", (chunk: Buffer) => { output += chunk; });
        child.on("error", failed);
        child.on("close", (code) => done({ status: code, output }));
      });
      expect(result.output, spelling).toMatch(says);
      expect(result.status, `${spelling}: ${result.output}`).toBe(status);
    }));
  });
});

// Discovery ratchet (GitLab #2948, #2975): an entry check that compares argv[1] with import.meta.url by hand repeats
// the defect, anywhere in src, tools or site/*.mjs. New CLIs use isCliEntryPoint.

const withoutCommentLines = (source: string): string => source.split("\n").filter((line) => !/^\s*(?:\/\/|\/\*|\*)/.test(line)).join("\n");
// `process.argv`, a computed key on `process`, an `argv` import from `node:process` or a destructure of it.
const READS_START_ARGUMENTS = /\bprocess\s*(?:\?\.|\.)\s*argv\b|\bprocess\s*\[|\bimport\s*\{[^}]*\bargv\b[^}]*\}\s*from\s*["'](?:node:)?process["']|\{[^}]*\bargv\b[^}]*\}\s*=\s*process\b/;

// Fail safe at file level. Comment lines aside, a file is clean when it does not mention `import.meta`, or does not read
// the start arguments, or when every use of `import.meta` is one of these, read as a folder or a
// resource rather than an entry check: `if (isCliEntryPoint(import.meta.url))` as the whole condition;
// `import.meta.dirname` or `dirname(fileURLToPath(import.meta.url))`; `createRequire(import.meta.url)`; `import.meta.resolve(`; `new URL("<literal path>", import.meta.url)` whose
// literal is a path that does not name the file itself. Any other use (`import.meta.filename`, a destructure, a held
// variable, the helper inside `||`, `&&` or a ternary, a comparison) flags the file, unless `allowed` holds that exact
// line, which OWN_PATH_USES supplies for a reviewed stem.
function hasBareEntryComparison(source: string, stem = "", allowed: readonly string[] = []): boolean {
  const text = withoutCommentLines(source);
  if (!text.includes("import.meta") || !READS_START_ARGUMENTS.test(text)) return false;
  const remaining = text
    .replace(/\bif\s*\(\s*isCliEntryPoint\(\s*import\.meta\.url\s*\)\s*\)/g, "")
    .replace(/\bdirname\(\s*fileURLToPath\(\s*import\.meta\.url\s*\)\s*\)/g, "")
    .replace(/\bimport\.meta\.dirname\b/g, "")
    .replace(/\bcreateRequire\(\s*import\.meta\.url\s*\)/g, "")
    .replace(/\bimport\.meta\.resolve\(/g, "(")
    .replace(/new URL\(\s*(["'`])((?:(?!\1).)*)\1\s*,\s*import\.meta\.url\s*\)/g, (whole: string, _quote: string, literal: string) =>
      /^(?:[?#]|$)/.test(literal) || literal.includes("${") || (stem !== "" && literal.includes(stem)) ? whole : "");
  return remaining.split("\n").some((line) => line.includes("import.meta") && !allowed.includes(line.trim()));
}

// CLIs that read their start arguments and also use the module URL, and run unconditionally rather than behind an entry
// check, plus the one file that keeps its own real-path comparison. Keyed by repository path; `lines` are the exact remaining uses, so a comparison added to the file is flagged again.
const OWN_PATH_USES: Record<string, { note: string; lines: string[] }> = {
  "src/environment-dependency-census-source.ts": {
    note: "holds the two guard spellings its registry grammar admits, as strings it compares other files' conditions with",
    lines: [
      'const entryGuard = sourcePath !== path && (condition === "isCliEntryPoint(import.meta.url)" && importsEntryHelper(file)',
      "|| condition === 'import.meta.url===`file://${process.argv[1]}`' && !shadows(\"process\", file));",
    ],
  },
  "src/scan/jscpd-primed.mjs": {
    note: "resolves both sides to real paths itself and answers false under `node -e`; a child process that loads only node: modules and jscpd",
    lines: [
      "return process.argv[1] !== undefined && realpathSync.native(process.argv[1]) === realpathSync.native(fileURLToPath(import.meta.url));",
    ],
  },
  "tools/pii-classify.mjs": {
    note: "takes its own file name to keep itself out of its self-test fixtures; the entry check beside it uses the helper",
    lines: ["const ownFile = basename(fileURLToPath(import.meta.url));"],
  },
  "tools/report-pdf-acceptance.mjs": {
    note: "resolves helper modules against its own URL and rewrites the specifiers of code it generates; runs unconditionally",
    lines: [
      'const { GroupCpuMeter, createCpuBoundJudge } = await loadTs("../src/process-group-cpu.ts", import.meta.url);',
      'const { readNamesVolatile } = await loadTs("../src/fs-walk.ts", import.meta.url);',
      "(_match, call, specifier) => `${call}(${JSON.stringify(pathToFileURL(resolve(root, \"report-template\", specifier)).href)}, import.meta.url)`)",
    ],
  },
  "src/cli/reader-report.ts": {
    note: "names its own path relative to the repository root for the reader lookup; runs unconditionally",
    lines: ["const ENTRY = relative(ROOT, fileURLToPath(import.meta.url));"],
  },
  "src/cli/mutation-scan.ts": {
    note: "hands its own path to the child it starts for each workspace; runs unconditionally",
    lines: ['const output = runMutationWorkspaces(plan, { storage, cliPath: fileURLToPath(import.meta.url), flags: forwarded, planOnly: args.includes("--plan"), onUnreachable: (path, unreachable, bytes) => { recordUnreadable(plan.root, join(plan.root, path), path.endsWith("/"), unreachable, bytes); } });'],
  },
  "src/cli/review-scope.ts": {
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

  it("passes a file whose own-path use is listed, and flags the same file once a comparison is added", () => {
    const line = "const ENTRY = relative(ROOT, fileURLToPath(import.meta.url));";
    const source = `const a = process.argv.slice(2);\n  ${line}\n`;
    expect(hasBareEntryComparison(source, "tool", [line])).toBe(false);
    expect(hasBareEntryComparison(`${source}if (process.argv[1] === fileURLToPath(${U})) main();\n`, "tool", [line])).toBe(true);
    expect(hasBareEntryComparison(source, "tool")).toBe(true);
  });
});

// A second entry helper takes the module URL as a parameter, so it need not mention `import.meta` itself; it does have
// to read the start path. The listed files read it for something else.
const START_PATH_READERS = ["src/cli-entry-point.ts", "src/corpus-package-manager.ts", "src/environment-dependency-census-source.ts", "src/scan/jscpd-primed.mjs"];
const readsStartPath = (source: string): boolean => /process\.argv(?:\?\.)?(?:\[1\]|\.at\(1\))/.test(withoutCommentLines(source));

describe("entry checks in src, tools and site/*.mjs", () => {
  const code = /\.(?:ts|mjs|cjs|js)$/;
  const files = ["src", "tools", "site"].flatMap((top) => readRecursiveSafe(join(ROOT, top))
    .filter((path) => code.test(path) && !/\.test\.[a-z]+$/.test(path) && !/(?:^|\/)(?:__fixtures__|node_modules|\.next)\//.test(path))
    .filter((path) => top !== "site" || (!path.includes("/") && path.endsWith(".mjs")))
    .map((path) => `${top}/${path}`));
  const source = (file: string): string => readFileSync(join(ROOT, file), "utf8");
  const stemOf = (file: string): string => file.slice(file.lastIndexOf("/") + 1).replace(code, "");

  it("walks all three roots", () => {
    expect(files).toEqual(expect.arrayContaining(["src/cli/scan.ts", "src/heavy-test-plan.mjs", "tools/local-yield.mjs", "site/assert-sample-pdf-bundle.mjs"]));
    expect(TOOLS.map((row) => row.file).filter((file) => !files.includes(file))).toEqual([]);
  });

  it("no file compares its own path with the start path by hand", () => {
    expect(files.filter((file) => hasBareEntryComparison(source(file), stemOf(file), OWN_PATH_USES[file]?.lines))).toEqual([]);
  });

  it("only the helper and the listed files read the start path, so there is no second entry helper", () => {
    expect(readsStartPath("export const isMain = (url, entry = process.argv[1]) => url.endsWith(entry);")).toBe(true);
    expect(files.filter((file) => readsStartPath(source(file))).sort()).toEqual(START_PATH_READERS);
  });

  it("each listed own-path use is still needed: the file is flagged without it, and every listed line is in the file", () => {
    for (const [file, { lines, note }] of Object.entries(OWN_PATH_USES)) {
      expect(files, `${file} is walked`).toContain(file);
      expect(hasBareEntryComparison(source(file), stemOf(file)), `${file} is flagged without its listing`).toBe(true);
      for (const line of lines) expect(source(file).split("\n").map((text) => text.trim()), `${file}: ${line}`).toContain(line);
      expect(note.length, `${file} has a note`).toBeGreaterThan(20);
    }
    expect(Object.keys(OWN_PATH_USES).length).toBeLessThanOrEqual(7);
  });
});
