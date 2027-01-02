// GitLab #3781: what the review-scope test files share. It starts no child process: each test file passes in the git and
// CLI calls it makes, so every spawn stays in a test file.
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect } from "vitest";
import { readNamesSafe } from "../fs-walk.js";
import { isFocusedLocalVerificationPath } from "../local-verify.js";
import { importClosure, parseUnifiedDiff, policyPaths, riskTier, tierInputs, type FileDiff, type TreeReader } from "../review-scope.js";
import { gateFixturePolicy } from "./spawn-policy-test-support.js";

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

export const read = (rel: string): string => readFileSync(join(ROOT, rel), "utf8");
export const POLICY = policyPaths(JSON.parse(read("src/secret-spawn-policy.json")));

export const diffOf = (path: string, ...changed: string[]): string =>
  [`diff --git a/${path} b/${path}`, `--- a/${path}`, `+++ b/${path}`, "@@ -1 +1 @@", ...changed, ""].join("\n");
export const noSource = (): undefined => undefined;
// The CLI's rule code (GitLab #1961): a fixture repository's base carries it, since the running code must be the base's.
export const ENTRY = "src/cli/review-scope.ts";
export const closure = importClosure(ENTRY, (path) => (existsSync(join(ROOT, path)) ? read(path) : undefined));
// The test-selection CLI and its imports (GitLab #2662): the tier rule reads them from every tree, so a fixture carries them.
export const selectionClosure = importClosure("src/cli/test-deps.ts", (path) => (existsSync(join(ROOT, path)) ? read(path) : undefined));
const rendererModuleFiles = (): string[] => readNamesSafe(join(ROOT, "report-template")).filter((n) => n.endsWith(".mjs")).map((n) => `report-template/${n}`);

/** git in the repository at `dir`, throwing on a failed command. */
export type GitIn = (dir: string, ...args: string[]) => string;
// GitLab #3782: the CLI runs git in the checkout it is started from, and the test tracer can record that only as "runs
// git in the repo", which ran this file on every change. So it runs from a copy this file commits: what it reads is
// what is copied here, and each copy is a recorded read. The two prose merges are the history mode's input.
const toolData = (): string[] => [
  "CLAUDE.md", "tsconfig.json", "package.json", "src/secret-spawn-policy.json", "src/cli/sync-stdio.ts", "src/launch-diagnostics.ts", "src/secret-redact.ts", "src/secret-argv.ts", "src/symlinked-modules-guard.ts",
  "src/pentest/targets.ts", "src/findings.ts", "src/audit-context.ts",
  ...closure, ...selectionClosure, ...rendererModuleFiles(),
];
/** The copy, built on first use; `remove` deletes it when one was built. */
export function reviewToolCopy(gitIn: GitIn): { dir: () => string; remove: () => void } {
  let toolCopy: string | undefined;
  const dir = (): string => {
    if (toolCopy) return toolCopy;
    const copy = mkdtempSync(join(tmpdir(), "review-tool-"));
    const git = (...args: string[]): void => void gitIn(copy, ...args);
    for (const path of new Set(toolData())) {
      mkdirSync(dirname(join(copy, path)), { recursive: true });
      writeFileSync(join(copy, path), read(path));
    }
    symlinkSync(join(ROOT, "node_modules"), join(copy, "node_modules"));
    writeFileSync(join(copy, ".gitignore"), "node_modules\n");
  git("init", "-q", "-b", "main");
  git("add", ".");
  git("commit", "-qm", "base");
  for (const n of [1, 2]) {
    git("checkout", "-q", "-b", `side-${n}`);
    writeFileSync(join(copy, `NOTES-${n}.md`), "prose\n");
    git("add", ".");
    git("commit", "-qm", `prose ${n}`);
    git("checkout", "-q", "main");
    git("merge", "-q", "--no-ff", "-m", `Merge side ${n}`, `side-${n}`);
  }
    toolCopy = copy;
    return copy;
  };
  return { dir, remove: () => void (toolCopy && rmSync(toolCopy, { recursive: true, force: true })) };
}

export const linkedIn = (links: ReadonlySet<string>) => (path: string): boolean => path.split("/").some((_, i, parts) => links.has(parts.slice(0, i + 1).join("/")));
/** The tier rules over this checkout. `lsFiles` is the output of `git ls-files -s -z` at ROOT. */
export function treeFixture(lsFiles: string) {
  // The symbolic links this checkout tracks (mode 120000), so the reader answers `linked` as the CLI's commit reader does.
  const trackedLinks = new Set(lsFiles.split("\0").filter((entry) => entry.startsWith("120000 ")).map((entry) => entry.slice(entry.indexOf("\t") + 1)));
  const fsReader: TreeReader = {
    read: (path) => (existsSync(join(ROOT, path)) ? read(path) : undefined),
    list: (dir) => readNamesSafe(join(ROOT, dir)),
    linked: linkedIn(trackedLinks),
  };
  const inputsOf = (reader: TreeReader) => tierInputs(reader).inputs;
  const INPUTS = inputsOf(fsReader);
  const tierWith = (inputs: ReturnType<typeof inputsOf>, diff: string, source: (file: FileDiff) => string | undefined = noSource) => {
    const files = parseUnifiedDiff(diff);
    return riskTier(files, inputs, source, isFocusedLocalVerificationPath);
  };
  /** This checkout's content of each changed file, as the CLI reads it from the head. */
  const checkoutSource = (file: FileDiff): string | undefined => fsReader.read(file.path);
  const tierOf = (diff: string) => tierWith(INPUTS, diff);
  return { fsReader, inputsOf, INPUTS, tierWith, checkoutSource, tierOf };
}

export type RuleCodeRun = (cwd: string, input: string, ...args: string[]) => { status: number | null; stdout: string; stderr: string };

/**
 * GitLab #1961: the tool copied into a repository of its own, its base and one MR head with a spawn committed, and the
 * helpers that commit further MRs and later mains. The caller removes `dir`.
 */
export function ruleCodeFixture(gitIn: GitIn, run: RuleCodeRun) {
  const dir = mkdtempSync(join(tmpdir(), "review-own-code-"));
  const tool = join(dir, "tool");
  const COMPARED = closure.length + 1;
  const data = ["CLAUDE.md", ...selectionClosure, "src/secret-spawn-policy.json", "src/launch-diagnostics.ts", "src/secret-redact.ts", "src/secret-argv.ts", "src/symlinked-modules-guard.ts", "package.json", ...rendererModuleFiles()];
  const populate = (repo: string): void => {
    for (const [path, text] of Object.entries({ ...Object.fromEntries([...closure, ...data].map((path) => [path, read(path)])), ...gateFixturePolicy() })) {
      mkdirSync(dirname(join(repo, path)), { recursive: true });
      writeFileSync(join(repo, path), text);
    }
    symlinkSync(join(ROOT, "node_modules"), join(repo, "node_modules"));
    writeFileSync(join(repo, ".gitignore"), "node_modules\n");
    gitIn(repo, "init", "-q", "-b", "main");
    gitIn(repo, "add", ".");
    gitIn(repo, "commit", "-qm", "base");
  };
  populate(tool);
  mkdirSync(join(tool, "src/zz"), { recursive: true });
  writeFileSync(join(tool, "src/zz/probe.ts"), 'execFileSync("curl", ["-d", String(process.env.PROBE_VALUE)]);\n');
  gitIn(tool, "add", ".");
  gitIn(tool, "commit", "-qm", "an MR head with a spawn");
  const diff = `${gitIn(tool, "diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", "HEAD~1...HEAD")}\n`;
  const head = gitIn(tool, "rev-parse", "HEAD");
  const base = gitIn(tool, "rev-parse", "HEAD~1");
  const FORCE_LOW = (text: string): string => text.replace("const tier = paths.reduce<Tier>", 'const tier = "low" as Tier; paths.reduce<Tier>');
  // A later main's rules: a `.zz` path is High and takes the operator's sign-off (GitLab #2833 reads both).
  const ZZ_RULE = (text: string): string => text.replace("import ts from \"typescript\";", 'import ts from "typescript";\nimport "./zz-rule.js";').replace("  if (isCiPath(form)) return", '  if (path.endsWith(".zz")) return { tier: "high", reason: "the zz rule" };\n  if (isCiPath(form)) return').replace('  if (isCiPath(folded)) return "the CI pipeline";', '  if (path.endsWith(".zz")) return "the zz sign-off";\n  if (isCiPath(folded)) return "the CI pipeline";');
  const checkoutAt = (name: string, sha: string): string => {
    const path = join(dir, name);
    gitIn(tool, "worktree", "add", "-q", "--detach", path, sha);
    symlinkSync(join(ROOT, "node_modules"), join(path, "node_modules"));
    return path;
  };
  /** Commit `edits` and `added` on top of `from` in a new checkout; returns it, its head and the MR's diff. */
  const commitIn = (name: string, from: string, edits: Readonly<Record<string, (text: string) => string>>, added: Readonly<Record<string, string>> = {}, executable: readonly string[] = [], links: Readonly<Record<string, string>> = {}) => {
    const path = checkoutAt(name, from);
    for (const [file, change] of Object.entries(edits)) {
      const before = readFileSync(join(path, file), "utf8");
      expect(change(before), `${name}: ${file}`).not.toBe(before);
      writeFileSync(join(path, file), change(before));
    }
    for (const [file, text] of Object.entries(added)) {
      mkdirSync(dirname(join(path, file)), { recursive: true });
      writeFileSync(join(path, file), text);
    }
    for (const file of executable) chmodSync(join(path, file), 0o755);
    for (const [link, target] of Object.entries(links)) {
      mkdirSync(dirname(join(path, link)), { recursive: true });
      symlinkSync(target, join(path, link));
    }
    gitIn(path, "add", ".");
    gitIn(path, "commit", "-qm", name);
    const sha = gitIn(path, "rev-parse", "HEAD");
    return { path, sha, diff: `${gitIn(path, "diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", `${from}...${sha}`)}\n` };
  };
  // GitLab #2735: a full answer is a tsx cold start and dozens of git children, so a row here runs at most two of
  // them; an MR that two rows read is committed once, by whichever of them runs first.
  const committed = new Map<string, ReturnType<typeof commitIn>>();
  const commitOnce = (name: string, ...rest: Parameters<typeof commitIn> extends [string, ...infer R] ? R : never): ReturnType<typeof commitIn> => {
    const mr = committed.get(name) ?? commitIn(name, ...rest);
    committed.set(name, mr);
    return mr;
  };
  // The gate takes main from --main-sha (GitLab #3767); a row that names another tip passes its own.
  const gateOf = (cwd: string, mr: { sha: string }, main: string, ...args: string[]) => run(cwd, "", "gate", ...args, ...(args.includes("--main-sha") ? [] : ["--main-sha", main]), "--head", mr.sha, "--main", main, "--closes", "none");
  const refused = (where: string, result: ReturnType<typeof run>, message: string): void => {
    expect({ where, status: result.status, stdout: result.stdout }).toEqual({ where, status: 1, stdout: "" });
    expect(result.stderr, where).toContain(message);
  };
  // `head` is main here, checked out once; `current` is a later main whose rule code adds a module and a rule.
  const laterMains = () => {
    const mainSide = checkoutAt("main-side", head);
    const current = commitIn("current-main", head, { "src/review-scope.ts": ZZ_RULE }, { "src/zz-rule.ts": "export {};\n" });
    return { mainSide, current };
  };
  return { dir, tool, populate, COMPARED, diff, head, base, FORCE_LOW, ZZ_RULE, checkoutAt, commitIn, commitOnce, gateOf, refused, laterMains };
}

export const renameOf = (from: string, to: string): string => [`diff --git a/${from} b/${to}`, "similarity index 100%", `rename from ${from}`, `rename to ${to}`, ""].join("\n");
// A guard call in a file outside every list, read by the method-guard rows and by the gate rows.
export const ADMISSION = ["import { SecretRegistry } from \"./secret-argv.js\";", "", "export function admit(state: { secrets: SecretRegistry }, argv: string[]): void {", '  state.secrets.assertArgvClean("zz admission", argv);', "}", ""].join("\n");
export const CHECK_LINE = '  state.secrets.assertArgvClean("zz admission", argv);';
export const METHOD_REASON = "changes a call to `.assertArgvClean()`, a method of an exported class or object of `src/secret-argv.ts`";
