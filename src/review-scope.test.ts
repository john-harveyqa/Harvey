import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateSync } from "node:zlib";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { cleanCiEnv } from "./cli/ci-context-test-support.js";
import { storedObjectsGit } from "./client-git.js";
import { readNamesSafe } from "./fs-walk.js";
import { isFocusedLocalVerificationPath } from "./local-verify.js";
import { foldPath } from "./path-fold.js";
import { importClosure, launchConfigChain, parseTreeListing, parseUnifiedDiff, policyPaths, readBlobs, reviewAnswer, reviewBinding, riskTier, securityDecidingPaths, securityRedactionInputs, securityGuardPaths, securityScope, tierInputs, underLink, type Binding, type FileDiff, type Git, type TierSource, type TreeReader } from "./review-scope.js";

// GitLab #1920: the security pass's trigger, and the review profiles that depend on it.
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

/** Whether this git reads `diff.srcPrefix` and `diff.dstPrefix`, measured (GitLab#2753); see the rows that skip on it. */
const PREFIX_KEYS_HONOURED = ((): boolean => {
  const dir = mkdtempSync(join(tmpdir(), "review-prefix-keys-"));
  const git = (...args: string[]) => spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...args], { cwd: dir, encoding: "utf8", env: { PATH: process.env.PATH, HOME: dir, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", LC_ALL: "C" } });
  try {
    git("init", "-q");
    writeFileSync(join(dir, "f"), "a\n");
    git("add", "f");
    git("commit", "-qm", "a");
    writeFileSync(join(dir, "f"), "b\n");
    const out = git("-c", "diff.srcPrefix=SRC/", "-c", "diff.dstPrefix=DST/", "diff").stdout;
    return out.includes("--- SRC/f") && out.includes("+++ DST/f");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
})();
const read = (rel: string): string => readFileSync(join(ROOT, rel), "utf8");
const POLICY = policyPaths(JSON.parse(read("src/secret-spawn-policy.json")));
const PROFILES = { defect: ".claude/agents/defect-reviewer.md", security: ".claude/agents/security-reviewer.md" } as const;

const diffOf = (path: string, ...changed: string[]): string =>
  [`diff --git a/${path} b/${path}`, `--- a/${path}`, `+++ b/${path}`, "@@ -1 +1 @@", ...changed, ""].join("\n");
/** The same diff with the `index` line git writes, naming this checkout's HEAD blob id for the file as the head (tier mode reads HEAD, GitLab #1939). */
const headBlob = (path: string): string => {
  const run = spawnSync("git", ["rev-parse", "--verify", `HEAD:${path}`], { cwd: reviewTool(), encoding: "utf8" });
  if (run.status !== 0) throw new Error(`no HEAD blob for ${path}: ${run.stderr}`);
  return run.stdout.trim();
};
const headDiffOf = (path: string, ...changed: string[]): string =>
  [`diff --git a/${path} b/${path}`, `index 1111111..${headBlob(path).slice(0, 12)} 100644`, `--- a/${path}`, `+++ b/${path}`, "@@ -1 +1 @@", ...changed, ""].join("\n");
const noSource = (): undefined => undefined;
// The CLI's rule code (GitLab #1961): a fixture repository's base carries it, since the running code must be the base's.
const ENTRY = "src/cli/review-scope.ts";
const closure = importClosure(ENTRY, (path) => (existsSync(join(ROOT, path)) ? read(path) : undefined));
// The test-selection CLI and its imports (GitLab #2662): the tier rule reads them from every tree, so a fixture carries them.
const selectionClosure = importClosure("src/cli/test-deps.ts", (path) => (existsSync(join(ROOT, path)) ? read(path) : undefined));
// GitLab #3782: the CLI runs git in the checkout it is started from, and the test tracer can record that only as "runs
// git in the repo", which ran this file on every change. So it runs from a copy this file commits: what it reads is
// what is copied here, and each copy is a recorded read. The two prose merges are the history mode's input.
const toolData = (): string[] => [
  "CLAUDE.md", "tsconfig.json", "package.json", "src/secret-spawn-policy.json", "src/cli/sync-stdio.ts", "src/launch-diagnostics.ts", "src/secret-redact.ts", "src/secret-argv.ts", "src/symlinked-modules-guard.ts",
  "src/pentest/targets.ts", "src/findings.ts", "src/audit-context.ts",
  ...closure, ...selectionClosure, ...readNamesSafe(join(ROOT, "report-template")).filter((n) => n.endsWith(".mjs")).map((n) => `report-template/${n}`),
];
let toolCopy: string | undefined;
const reviewTool = (): string => {
  if (toolCopy) return toolCopy;
  const dir = mkdtempSync(join(tmpdir(), "review-tool-"));
  const git = (...args: string[]): void => {
    const r = spawnSync("git", ["-C", dir, "-c", "user.name=Tool fixture", "-c", "user.email=tool@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...args], { encoding: "utf8" });
    if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr}`);
  };
  for (const path of new Set(toolData())) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), read(path));
  }
  symlinkSync(join(ROOT, "node_modules"), join(dir, "node_modules"));
  writeFileSync(join(dir, ".gitignore"), "node_modules\n");
  git("init", "-q", "-b", "main");
  git("add", ".");
  git("commit", "-qm", "base");
  for (const n of [1, 2]) {
    git("checkout", "-q", "-b", `side-${n}`);
    writeFileSync(join(dir, `NOTES-${n}.md`), "prose\n");
    git("add", ".");
    git("commit", "-qm", `prose ${n}`);
    git("checkout", "-q", "main");
    git("merge", "-q", "--no-ff", "-m", `Merge side ${n}`, `side-${n}`);
  }
  toolCopy = dir;
  return dir;
};
afterAll(() => {
  if (toolCopy) rmSync(toolCopy, { recursive: true, force: true });
});
const cli = (input: string, ...args: string[]) => spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(reviewTool(), ENTRY), ...args], { cwd: reviewTool(), input, encoding: "utf8", env: cleanCiEnv() });
const hereCli = cli;
const scope = (diff: string, policy: ReadonlySet<string> = new Set(), source: (file: FileDiff) => string | undefined = noSource) =>
  securityScope(parseUnifiedDiff(diff), policy, source);

describe("securityScope (GitLab #1920)", () => {
  it("puts every launch, spawn-policy and redaction guard in scope by path, whatever the changed line says", () => {
    for (const path of securityGuardPaths().keys()) {
      expect(scope(diffOf(path, "+// a comment")).map((m) => m.path), path).toEqual([path]);
    }
  });

  it("puts a file the spawn policy names in scope even when its changed line looks harmless", () => {
    const named = [...POLICY].find((p) => p.startsWith("src/cli/") && !p.endsWith(".test.ts"));
    expect(named).toBeDefined();
    expect(scope(diffOf(named!, "+const x = 1;"), POLICY)).toEqual([{ path: named, reason: "an input of an audited child-process policy row" }]);
  });

  // The !243 verifier's case: narrowing a local redactor's key list changes no line that says "redact".
  it("puts a key-list edit in a redactor outside every list in scope, found from the file's head source", () => {
    const diff = diffOf("src/pentest/report.ts", "-const CREDENTIAL_KEY = String.raw`token|secret|cookie`;", "+const CREDENTIAL_KEY = String.raw`token|secret`;");
    expect(POLICY.has("src/pentest/report.ts")).toBe(false);
    expect(scope(diff, POLICY)).toEqual([]);
    expect(scope(diff, POLICY, () => read("src/pentest/report.ts"))).toEqual([{ path: "src/pentest/report.ts", reason: expect.stringMatching(/^declares the redactor `\w*redact\w*`$/i) }]);
  });

  it.each([
    ["a function", "export function scrubHeaders(h) {\n  return h;\n}\n", "scrubHeaders"],
    ["an arrow const", "const maskThenRedact = (s: string) => s;\n", "maskThenRedact"],
    ["a class method", "class Registry {\n  redact(text: string): string {\n    return text;\n  }\n}\n", "redact"],
  ])("discovers a redactor declared as %s", (_label, source, name) => {
    expect(scope(diffOf("src/x/unlisted.ts", "+const total = a + b;"), POLICY, () => source)).toEqual([{ path: "src/x/unlisted.ts", reason: `declares the redactor \`${name}\`` }]);
  });

  it("does not take a redaction call or a variable named after one for a redactor declaration", () => {
    expect(scope(diffOf("src/x/unlisted.ts", "+const total = a + b;"), POLICY, () => "if (x) {\n  onRedactionError();\n}\nconst total = 1;\n")).toEqual([]);
  });

  it.each([
    ["a new spawn", '+const r = spawnSync("git", ["log"]);', "changes a child-process call"],
    ["a removed redaction call", "-  return redactSecrets(text);", "changes a redaction call or rule"],
    ["a NODE_OPTIONS read", "+const o = process.env.NODE_OPTIONS;", "changes Node launch options"],
    ["a credential-named variable", "+const t = process.env.HARVEY_GITLAB_TOKEN;", "changes a credential value"],
  ])("puts a file outside every list in scope for %s", (_label, line, reason) => {
    expect(scope(diffOf("src/scan/unlisted-file.ts", line))).toEqual([{ path: "src/scan/unlisted-file.ts", reason }]);
  });

  it("leaves an ordinary change out of scope", () => {
    expect(scope(diffOf("docs/design/x.md", "+A paragraph about modules.") + diffOf("src/scan/unlisted-file.ts", "+const total = a + b;"), POLICY, () => "const total = 1;\n")).toEqual([]);
  });

  it("matches a renamed or deleted guard by its old path", () => {
    const rename = ["diff --git a/src/cli/sync-stdio.ts b/src/cli/moved.ts", "similarity index 100%", "rename from src/cli/sync-stdio.ts", "rename to src/cli/moved.ts", ""].join("\n");
    const deletion = ["diff --git a/src/secret-argv.ts b/src/secret-argv.ts", "deleted file mode 100644", "index 1234567..0000000", "--- a/src/secret-argv.ts", "+++ /dev/null", "@@ -1 +0,0 @@", "-x", ""].join("\n");
    expect(scope(rename + deletion).map((m) => m.path)).toEqual(["src/cli/sync-stdio.ts", "src/secret-argv.ts"]);
  });
});

// GitLab #1927: the !243 verifier's case. Removing `SERVICE_ROLE_KEY: "serviceKey"` from the credential env
// mapping at src/pentest/targets.ts:76 printed securityPass false: the file is in no list, declares no
// redactor, and the credential-line rule read only HARVEY_ names.
const TARGETS = "src/pentest/targets.ts";
const MAPPING = read(TARGETS).split("\n").find((line) => line.includes('SERVICE_ROLE_KEY: "serviceKey"'))!;
const UNMAPPED = MAPPING.replace(' SERVICE_ROLE_KEY: "serviceKey",', "");
const CREDENTIAL_NAME = "changes a credential-named key or environment mapping";

describe("the credential-name rule (GitLab #1927)", () => {
  it("puts the src/pentest/targets.ts:76 mapping change in scope, and only that rule does", () => {
    expect(read(TARGETS).split("\n")[75]).toBe(MAPPING);
    expect(POLICY.has(TARGETS)).toBe(false);
    expect(scope(diffOf(TARGETS, `-${MAPPING}`, `+${UNMAPPED}`), POLICY, () => read(TARGETS))).toEqual([{ path: TARGETS, reason: CREDENTIAL_NAME }]);
  });

  it("answers the same through the CLI, from the head checkout", () => {
    const run = cli(headDiffOf(TARGETS, `-${MAPPING}`, `+${UNMAPPED}`), "--main", "HEAD");
    expect(run.status, run.stderr).toBe(0);
    expect(JSON.parse(run.stdout)).toMatchObject({ tier: "high", securityPass: true, matches: [{ path: TARGETS, reason: CREDENTIAL_NAME }] });
  });

  it.each([
    'SERVICE_ROLE_KEY: "serviceKey",',
    "const t = process.env.GITLAB_TOKEN;",
    "  SUPABASE_JWT_SECRET: env.secret,",
    "DB_PASSWORD=",
    "const { accessToken } = session;",
    "headers: { serviceKey },",
  ])("matches %s", (line) => {
    expect(scope(diffOf("src/scan/unlisted-file.ts", `+${line}`))).toEqual([{ path: "src/scan/unlisted-file.ts", reason: CREDENTIAL_NAME }]);
  });

  it.each(["const CACHE_KEY = `${a}:${b}`;", "rows.sort((a, b) => a.sortKey - b.sortKey);", "const tokens = tokenize(source);", "const PRIMARY_KEY = 'id';"])("does not match %s", (line) => {
    expect(scope(diffOf("src/scan/unlisted-file.ts", `+${line}`))).toEqual([]);
  });
});

describe("parseUnifiedDiff (GitLab #1920)", () => {
  it.each(["../../../../etc/hosts", "/etc/hosts", "src/../../outside.ts"])("refuses a diff path outside the repository: %s (!246 review 246-S1-3)", (path) => {
    expect(() => parseUnifiedDiff([`diff --git a/x b/x`, "index 1111111..2222222 100644", "--- a/x", `+++ b/${path}`, ""].join("\n"))).toThrow(/outside the repository/);
  });

  // !246 review 246-S2-1: a change the diff does not show as lines is unreadable, and High.
  it("marks a binary or line-less change unreadable, and puts it at High", () => {
    const entry = (path: string, ...body: string[]): string => [`diff --git a/${path} b/${path}`, ...body, ""].join("\n");
    // No `index` line: the binary markers alone must mark these.
    const binary = entry("src/zz.ts", "Binary files a/src/zz.ts and b/src/zz.ts differ");
    const patch = entry("src/zz.ts", "GIT binary patch", "literal 4", "zcmZ>");
    const lineless = entry("src/zz.ts", "index 1111111..2222222 100644");
    const emptyNew = entry("src/zz.ts", "new file mode 100644", "index 0000000..e69de29");
    for (const diff of [binary, patch, lineless]) {
      expect(parseUnifiedDiff(diff)[0]!.unreadable, diff).toBe(true);
      expect(tierOf(diff)).toMatchObject({ tier: "high", paths: [{ reason: "a change the diff shows as binary or without lines, so no line rule read it" }] });
    }
    expect(parseUnifiedDiff(emptyNew)[0]!.unreadable).toBeUndefined();
    expect(tierOf(emptyNew).tier).toBe("medium");
  });

  it("reads the exact paths of a real git diff with a spaced and a tab-quoted name (GitLab #1933)", () => {
    const repo = mkdtempSync(join(tmpdir(), "review-paths-"));
    try {
      const git = (...args: string[]): string => {
        const r = spawnSync("git", ["-C", repo, "-c", "user.name=Path fixture", "-c", "user.email=paths@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...args], { encoding: "utf8" });
        if (r.status !== 0) throw new Error(r.stderr);
        return r.stdout;
      };
      const spaced = "docs x.md";
      const tabbed = "dir with space/tab\tname.md";
      git("init", "-q");
      mkdirSync(join(repo, "dir with space"));
      for (const path of [spaced, tabbed]) writeFileSync(join(repo, path), "one\n");
      git("add", ".");
      git("commit", "-qm", "base");
      for (const path of [spaced, tabbed]) writeFileSync(join(repo, path), "two\n");
      const diff = git("diff", "--unified=0");
      expect(diff).toContain(`+++ b/${spaced}\t`);
      expect(parseUnifiedDiff(diff).map((f) => [f.path, f.oldPath]).sort()).toEqual([[spaced, undefined], [tabbed, undefined]].sort());
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("reads quoted, spaced, renamed and deleted paths, and the head blob id", () => {
    const diff = [
      'diff --git "a/src/x\\tb.ts" "b/src/caf\\303\\251.ts"', "similarity index 90%", 'rename from "src/x\\tb.ts"', 'rename to "src/caf\\303\\251.ts"', "index abc1234..def5678 100644", "@@ -1 +1 @@", "-a", "+b",
      "diff --git a/src/with space.ts b/src/with space.ts", "index 1111111..2222222 100644", "--- a/src/with space.ts", "+++ b/src/with space.ts", "@@ -1 +1 @@", "+c",
      "diff --git a/gone.ts b/gone.ts", "deleted file mode 100644", "index 3333333..0000000", "--- a/gone.ts", "+++ /dev/null",
      "diff --git a/link b/link", "new file mode 120000", "index 0000000..4444444", "--- /dev/null", "+++ b/link", "",
    ].join("\n");
    expect(parseUnifiedDiff(diff)).toEqual([
      { path: "src/café.ts", oldPath: "src/x\tb.ts", lines: ["a", "b"], added: ["b"], addedAt: [1], removed: ["a"], postImage: "def5678", symlink: false },
      { path: "src/with space.ts", lines: ["c"], added: ["c"], addedAt: [1], removed: [], postImage: "2222222", symlink: false },
      { path: "gone.ts", lines: [], added: [], removed: [], symlink: false },
      { path: "link", lines: [], added: [], removed: [], postImage: "4444444", symlink: true },
    ]);
  });
});

describe("the review CLI is the trigger the profiles name (GitLab #1920)", () => {

  it("refuses an argument it does not read instead of ignoring it", () => {
    const run = cli(diffOf("src/secret-redact.ts", "+x"), "--base", "HEAD~1");
    expect(run.status).toBe(2);
    expect(run.stdout).toBe("");
    expect(run.stderr).toContain("Unrecognized flag: --base");
  });

  it("reads a diff on stdin and answers with JSON", () => {
    const run = cli(diffOf("src/secret-redact.ts", "-  return out;", "+  return out.trim();"), "--main", "HEAD");
    expect(run.status, run.stderr).toBe(0);
    expect(JSON.parse(run.stdout)).toMatchObject({ tier: "high", reviews: ["defect", "security", "acceptance", "operator"], securityPass: true, matches: [{ path: "src/secret-redact.ts", reason: securityGuardPaths().get("src/secret-redact.ts") }] });
  });

  // The !243 verifier's second case, through the shipping seam: findings.ts declares redactDependencyRange.
  it("discovers a redactor in a changed file it reads from the head checkout", () => {
    const run = cli(headDiffOf("src/findings.ts", '-        url.password = "";'), "--main", "HEAD");
    expect(run.status, run.stderr).toBe(0);
    expect(JSON.parse(run.stdout)).toMatchObject({ securityPass: true, matches: [{ path: "src/findings.ts", reason: expect.stringMatching(/^declares the redactor `\w*redact\w*`$/i) }] });
  });

  it("refuses to answer from a checkout that is not the diff's head", () => {
    const run = cli(diffOf("src/findings.ts", "+x").replace("--- a/", "index 1111111..2222222 100644\n--- a/"), "--main", "HEAD");
    expect(run.status).toBe(1);
    expect(run.stdout).toBe("");
    expect(run.stderr).toContain("this checkout is not the diff's head; differing: src/findings.ts");
  });
});

// GitLab #1921: the risk tier, read from the same tree the CLI reads.
// The symbolic links this checkout tracks (mode 120000), so the reader answers `linked` as the CLI's commit reader does.
const TRACKED_LINKS = new Set(spawnSync("git", ["ls-files", "-s", "-z"], { cwd: ROOT, encoding: "utf8" }).stdout.split("\0").filter((entry) => entry.startsWith("120000 ")).map((entry) => entry.slice(entry.indexOf("\t") + 1)));
const linkedIn = (links: ReadonlySet<string>) => (path: string): boolean => path.split("/").some((_, i, parts) => links.has(parts.slice(0, i + 1).join("/")));
const fsReader: TreeReader = {
  read: (path) => (existsSync(join(ROOT, path)) ? read(path) : undefined),
  list: (dir) => readNamesSafe(join(ROOT, dir)),
  linked: linkedIn(TRACKED_LINKS),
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
const renameOf = (from: string, to: string): string => [`diff --git a/${from} b/${to}`, "similarity index 100%", `rename from ${from}`, `rename to ${to}`, ""].join("\n");

describe("riskTier (GitLab #1921)", () => {
  it.each(["zz-planted/thing.xyz", "briefs/planted-brief.md", ".claude/agents/planted.md", "MEMORY.md", "Makefile", "src/planted-module.ts", "tools/planted-tool"])(
    "puts a path no rule names, %s, at Medium and never Low",
    (path) => {
      expect(tierOf(diffOf(path, "+an ordinary line")).tier).toBe("medium");
    },
  );

  it("is Low only when every changed path is: one unknown path beside Markdown makes it Medium", () => {
    expect(tierOf(diffOf("SESSION.md", "+prose") + diffOf("MODULES.md", "+prose"))).toMatchObject({ tier: "low", reviews: [] });
    expect(tierOf(diffOf("SESSION.md", "+prose") + diffOf("zz-planted/x.cfg", "+a")).tier).toBe("medium");
  });

  // Operator ruling on GitLab #1921 (note 4249312881), from !246 review 246-R1-5.
  it.each(["CLAUDE.md", "AGENTS.md", "README.md", "docs/design/planted.md", "docs/runbooks/planted.md"])("puts a docs-only edit to the Sensitive path %s at Medium", (path) => {
    expect(tierOf(diffOf(path, "+prose"))).toMatchObject({ tier: "medium", reviews: ["acceptance"], paths: [{ path, reason: expect.stringMatching(/^Markdown on a sensitive path \(`/) }] });
  });

  it("keeps Markdown Low when its text reads like a credential, and a code file with the same line High", () => {
    const line = "+Pass the token in an Authorization: Bearer header.";
    expect(securityScope(parseUnifiedDiff(diffOf("SESSION.md", line)), INPUTS.spawnPolicyPaths, noSource)).not.toEqual([]);
    expect(tierOf(diffOf("SESSION.md", line)).tier).toBe("low");
    expect(tierOf(diffOf("src/scan/unlisted-file.ts", line))).toMatchObject({ tier: "high", paths: [{ reason: "security pass: changes a credential value" }] });
  });

  it.each([
    [".gitlab-ci.yml", "the CI pipeline definition or a script it runs"],
    ["ci/gitlab/planted.sh", "the CI pipeline definition or a script it runs"],
    [".github/workflows/planted.yml", "the CI pipeline definition or a script it runs"],
    [".github/actions/planted/action.yml", "the CI pipeline definition or a script it runs"],
    [".github/dependabot.yml", "the CI pipeline definition or a script it runs"],
    [".GitHub/Workflows/planted.yml", "the CI pipeline definition or a script it runs"],
    ["supabase/migrations/20261116000000_planted.sql", "a sensitive path (`supabase/migrations/**`, CLAUDE.md)"],
    ["report-template/findings.planted.json", "a sensitive path (`report-template/findings.*.json`, CLAUDE.md)"],
    ["report-template/planted-section.mjs", "the client report renderer or its data"],
    ["src/review-scope.ts", "the review-tier and security-trigger rule itself"],
  ])("puts %s at High by its own rule, with no help from the spawn policy", (path, reason) => {
    expect(tierWith({ ...INPUTS, spawnPolicyPaths: new Set() }, diffOf(path, "+an ordinary line"))).toMatchObject({ tier: "high", reviews: expect.arrayContaining(["defect", "security", "acceptance"]), paths: [{ path, reason }] });
  });

  it("anchors a sensitive glob at the root: a calibration target's migrations are not the product's", () => {
    expect(tierOf(diffOf("targets/calibration/supabase/migrations/0001_schema.sql", "+create table t ();")).tier).toBe("medium");
  });

  it("reads the High paths from CLAUDE.md's Sensitive paths section, not from a list in the code", () => {
    expect(INPUTS.sensitive).toEqual(expect.arrayContaining([".gitlab-ci.yml", "supabase/migrations/**", "report-template/findings.*.json"]));
    const planted: TreeReader = { ...fsReader, read: (path) => (path === "CLAUDE.md" ? read(path).replace("## Sensitive paths\n", "## Sensitive paths\n\n- `planted-vault/**`\n") : fsReader.read(path)) };
    expect(tierWith(inputsOf(planted), diffOf("planted-vault/a.txt", "+x")).tier).toBe("high");
    expect(tierOf(diffOf("planted-vault/a.txt", "+x")).tier).toBe("medium");
    const gone: TreeReader = { ...fsReader, read: (path) => (path === "CLAUDE.md" ? "# CLAUDE.md\n" : fsReader.read(path)) };
    expect(() => tierInputs(gone)).toThrow(/no "## Sensitive paths" bullets/);
  });

  it("finds the finding schema and the renderer's other src/ modules from what report-template loads", () => {
    expect(read("src/findings.ts")).toContain("export function validateFindings(");
    expect(tierOf(diffOf("src/findings.ts", "+const total = 1;"))).toMatchObject({ tier: "high", paths: [{ reason: expect.stringMatching(/^a module the client report renderer loads \(`report-template\/\w+\.mjs`\)$/) }] });
    const planted: TreeReader = {
      read: (path) => (path === "report-template/zz-planted.mjs" ? 'const { x } = await loadTs("../src/planted-module.ts", import.meta.url);\n' : path === "src/planted-module.ts" ? "export const x = 1;\n" : fsReader.read(path)),
      list: (dir) => [...fsReader.list(dir), ...(dir === "report-template" ? ["zz-planted.mjs"] : [])],
      linked: fsReader.linked,
    };
    expect(tierWith(inputsOf(planted), diffOf("src/planted-module.ts", "+x")).tier).toBe("high");
    expect(tierOf(diffOf("src/planted-module.ts", "+x")).tier).toBe("medium");
  });

  it("puts a generated baseline that only loses rows at Low, and any other baseline edit higher", () => {
    expect(INPUTS.namedBaselines).toEqual(new Set(["test-only-exports.baseline.json"]));
    const named = "test-only-exports.baseline.json";
    expect(tierOf(diffOf(named, '-    "src/a.ts",', '-    "src/b.ts"', '+    "src/a.ts"'))).toMatchObject({ tier: "low", paths: [{ reason: "a generated baseline that only decreases" }] });
    expect(tierOf(diffOf(named, '+    "src/c.ts",')).tier).toBe("high");
    expect(tierOf(diffOf(named, '-    "src/a.ts",', '+    "src/c.ts",')).tier).toBe("high");
    expect(tierOf(diffOf("coverage.baseline.json", '-    "src/a.ts": 80,')).tier).toBe("medium");
    expect(tierOf(diffOf("coverage.baseline.json", '-    "src/a.ts": 80,', '+    "src/a.ts": 79,')).tier).toBe("high");
    expect(tierOf(diffOf("targets/test-only-export-control/baseline.json", '+  "x",')).tier).toBe("medium");
  });

  it("takes the higher tier of a rename's two paths", () => {
    expect(tierOf(renameOf("src/planted-module.ts", "docs/design/planted.md")).tier).toBe("medium");
    expect(tierOf(renameOf("ci/gitlab/planted.sh", "docs/design/planted.md")).tier).toBe("high");
  });

  it("reads a removed `-- ` or added `++ ` line inside a hunk as content, not as a file header", () => {
    const path = "supabase/migrations/20261116000000_planted.sql";
    const diff = [`diff --git a/${path} b/${path}`, "index 1111111..2222222 100644", `--- a/${path}`, `+++ b/${path}`, "@@ -1 +1 @@", "--- a removed SQL comment", "+++ an added line", ""].join("\n");
    expect(parseUnifiedDiff(diff)).toEqual([{ path, lines: ["-- a removed SQL comment", "++ an added line"], added: ["++ an added line"], addedAt: [1], removed: ["-- a removed SQL comment"], postImage: "2222222", symlink: false }]);
    expect(tierOf(diff).tier).toBe("high");
  });
});

// GitLab #2609 (472-S1-2, 472-R1-3): the rules read their data from a tree. Read from the head alone, an MR that dropped
// a Sensitive-paths bullet and touched the path it protected was rated by its own weaker list. Each row passes the same
// diff to `reviewAnswer` with the base's data and the MR's own, and to the head's data alone (what the tool did before).
describe("rule data is read from the base and the head, the higher answer kept (GitLab #2609)", () => {
  const CLAUDE = read("CLAUDE.md");
  const claudeWith = (...edits: ((text: string) => string)[]): TreeReader => ({ ...fsReader, read: (path) => (path === "CLAUDE.md" ? edits.reduce((text, edit) => edit(text), CLAUDE) : fsReader.read(path)) });
  const drop = (bullet: string) => (text: string): string => {
    const out = text.split("\n").filter((line) => !line.startsWith(bullet)).join("\n");
    expect(out, bullet).not.toBe(text);
    return out;
  };
  const add = (glob: string) => (text: string): string => text.replace("## Sensitive paths\n", `## Sensitive paths\n\n- \`${glob}\`\n`);
  const BASE = { label: "the base", reader: fsReader };
  const answerOf = (diff: string, head: TreeReader, trusted: readonly TierSource[] = [BASE]) => reviewAnswer(parseUnifiedDiff(diff), [trusted[0]!, ...trusted.slice(1)], { label: "the head", reader: head }, isFocusedLocalVerificationPath);
  /** The tool before GitLab #2609: every input from the head. */
  const headOnly = (diff: string, head: TreeReader) => answerOf(diff, head, [{ label: "the head", reader: head }]);
  const MIGRATION = "supabase/migrations/99999999_probe.sql";
  const RUNBOOK = "docs/runbooks/sweep-supervisor-checks.md";
  const DATA_CHANGE = /^changes rule data the review tier reads \(sensitive, from CLAUDE\.md, the Sensitive paths bullets\)/;
  const claudeEdit = diffOf("CLAUDE.md", "-- `supabase/migrations/**`");

  it("rates an MR that drops `supabase/migrations/**` and adds a migration by the base's list, with the sign-off, and the list edit High", () => {
    const head = claudeWith(drop("- `supabase/migrations/**`"));
    const diff = claudeEdit + diffOf(MIGRATION, "+create table probe ();");
    expect(headOnly(diff, head)).toMatchObject({ tier: "medium", paths: [{ path: "CLAUDE.md", tier: "medium" }, { path: MIGRATION, tier: "medium", reason: "no Low or High rule matched (the default)" }] });
    expect(answerOf(diff, head)).toMatchObject({
      tier: "high",
      reviews: ["defect", "security", "acceptance", "operator"],
      operatorSignoffReasons: [{ path: MIGRATION, reason: "a database migration" }],
      paths: [{ path: "CLAUDE.md", tier: "high", reason: expect.stringMatching(DATA_CHANGE) }, { path: MIGRATION, tier: "high", reason: "a sensitive path (`supabase/migrations/**`, CLAUDE.md)" }],
    });
  });

  it("keeps a runbook edit beside a dropped docs bullet off Low: it was Low with no review", () => {
    const head = claudeWith(drop("- `docs/**/*.md`"));
    const diff = diffOf("CLAUDE.md", "-- `docs/**/*.md`, ...") + diffOf(RUNBOOK, "+prose");
    expect(headOnly(diff, head)).toMatchObject({ tier: "low", reviews: [] });
    expect(answerOf(diff, head)).toMatchObject({ tier: "high", paths: [{ path: "CLAUDE.md", tier: "high", reason: expect.stringMatching(DATA_CHANGE) }, { path: RUNBOOK, tier: "medium", reason: "Markdown on a sensitive path (`docs/**/*.md`, CLAUDE.md)" }] });
  });

  it("rates an MR that adds a protection by its own stricter list, and names the tree that set the tier", () => {
    const head = claudeWith(add("zz-vault/**"));
    const diff = diffOf("CLAUDE.md", "+- `zz-vault/**`") + diffOf("zz-vault/a.txt", "+x");
    expect(answerOf(diff, head)).toMatchObject({ tier: "high", paths: [{ path: "CLAUDE.md", tier: "high" }, { path: "zz-vault/a.txt", tier: "high", reason: "a sensitive path (`zz-vault/**`, CLAUDE.md) (by the rule data of the head)" }] });
  });

  // Several paths in one run, in both orders, each set High by a different tree: one answer taken whole from either
  // tree would leave one of them Medium.
  it.each([
    ["the migration first", (m: string, v: string, c: string) => m + v + c],
    ["the vault first", (m: string, v: string, c: string) => v + c + m],
  ])("takes each path's highest answer on its own, %s", (_label, order) => {
    const head = claudeWith(drop("- `supabase/migrations/**`"), add("zz-vault/**"));
    const result = answerOf(order(diffOf(MIGRATION, "+x"), diffOf("zz-vault/a.txt", "+x"), claudeEdit), head);
    expect(result.tier).toBe("high");
    expect(Object.fromEntries(result.paths.map((p) => [p.path, `${p.tier}: ${p.reason}`]))).toEqual({
      [MIGRATION]: "high: a sensitive path (`supabase/migrations/**`, CLAUDE.md)",
      "zz-vault/a.txt": "high: a sensitive path (`zz-vault/**`, CLAUDE.md) (by the rule data of the head)",
      "CLAUDE.md": expect.stringMatching(/^high: changes rule data the review tier reads \(sensitive/),
    });
  });

  it("leaves a CLAUDE.md edit that keeps the list at Medium, and reports every input unchanged", () => {
    const head = claudeWith((text) => text.replace("## User preferences\n", "## User preferences\n\nA planted sentence.\n"));
    const result = answerOf(diffOf("CLAUDE.md", "+A planted sentence."), head);
    expect(result).toMatchObject({ tier: "medium", paths: [{ path: "CLAUDE.md", tier: "medium", reason: "Markdown on a sensitive path (`CLAUDE.md`, CLAUDE.md)" }] });
    expect(result.ruleData.inputs.filter((input) => input.changedByMr)).toEqual([]);
  });

  // A main checkout ahead of the MR's base, which has since protected a path the stale MR touches.
  it("rates a stale MR by main's newer list too", () => {
    const main = { label: "main", reader: claudeWith(add("zz-vault/**")) };
    const diff = diffOf("zz-vault/a.txt", "+x");
    expect(answerOf(diff, fsReader).tier).toBe("medium");
    expect(answerOf(diff, fsReader, [BASE, main])).toMatchObject({ tier: "high", paths: [{ path: "zz-vault/a.txt", tier: "high", reason: "a sensitive path (`zz-vault/**`, CLAUDE.md) (by the rule data of main)" }], ruleData: { readFrom: ["the base", "main", "the head"] } });
  });

  it("refuses rule data that changed with no changed file holding it, instead of answering", () => {
    expect(() => answerOf(diffOf("zz-vault/a.txt", "+x"), claudeWith(add("zz-vault/**")))).toThrow(/changes the rule data sensitive but no changed file is among the files it was computed from/);
  });

  // Discovery: every input the rules read is read from the base as well as the head. A read of the head alone (a new
  // input outside tierInputs, or one read only for the head) fails here, whatever file it names.
  it("reads nothing from the head that it does not read from the base, except the changed files themselves", () => {
    const reads = { base: new Set<string>(), head: new Set<string>() };
    const recording = (side: keyof typeof reads, inner: TreeReader): TreeReader => ({
      read: (path) => (reads[side].add(`read ${path}`), inner.read(path)),
      list: (dir) => (reads[side].add(`list ${dir}`), inner.list(dir)),
      linked: (path) => (reads[side].add(`linked ${path}`), inner.linked(path)),
    });
    const diff = claudeEdit + headDiffOf("package.json", "+x") + diffOf(MIGRATION, "+x");
    const result = reviewAnswer(parseUnifiedDiff(diff), [{ label: "base", reader: recording("base", fsReader) }], { label: "head", reader: recording("head", claudeWith(drop("- `supabase/migrations/**`"))) }, isFocusedLocalVerificationPath);
    expect(reads.head.size).toBeGreaterThan(10);
    // GitLab #2677: the head's directory listings along each changed path, the root's among them, find case collisions;
    // 502-S2-1: whether each changed path is a link in the head tree.
    // GitLab #2674: a changed package manifest is read from the base as well as the head, to compare the two.
    // GitLab #2819: the root's listing is read from the base too, for the words of its verify scripts.
    expect([...reads.head].filter((read) => !reads.base.has(read)).sort()).toEqual(["linked CLAUDE.md", `linked ${MIGRATION}`]);
    expect(reads.base).toContain("read package.json");
    expect(result.ruleData.inputs.map((input) => input.input).sort()).toEqual(Object.keys(inputsOf(fsReader)).sort());
    expect(result.ruleData.inputs.filter((input) => input.changedByMr).map((input) => input.input)).toEqual(["sensitive"]);
  });

  // 480-R1-1: the renderer walk stops at spawn-policy paths, so a policy row that names a module the renderer reaches
  // changes rendererModules with no renderer file in the diff. A hand-kept holder left the policy out and the answer was
  // refused; the holder is now read from what computing each input read. Fails with the walk handed the policy's
  // paths instead of reading the policy itself.
  it("answers a policy-only MR that names a renderer module High, not refused", () => {
    expect(INPUTS.rendererModules.has("src/bounded-process.ts")).toBe(true);
    expect(INPUTS.spawnPolicyPaths.has("src/bounded-process.ts")).toBe(false);
    const policy = JSON.parse(read("src/secret-spawn-policy.json")) as { entries: { provenance: { inputs: { path: string; sourceSha256: string }[] } }[] };
    policy.entries[0]!.provenance.inputs.push({ path: "src/bounded-process.ts", sourceSha256: "0".repeat(64) });
    const head: TreeReader = { ...fsReader, read: (path) => (path === "src/secret-spawn-policy.json" ? `${JSON.stringify(policy, null, 2)}\n` : fsReader.read(path)) };
    const result = answerOf(diffOf("src/secret-spawn-policy.json", '+        { "path": "src/bounded-process.ts" }'), head);
    expect(result).toMatchObject({ tier: "high", paths: [{ path: "src/secret-spawn-policy.json", tier: "high" }] });
    expect(result.ruleData.inputs.filter((input) => input.changedByMr).map((input) => input.input)).toEqual(["spawnPolicyPaths", "rendererModules"]);
  });
});

// 480-S1-1: `git ls-tree -z` prints a path raw, so it may hold a tab or a newline. Splitting each entry at every tab
// let a committed `CLAUDE.md<TAB>z` replace CLAUDE.md's blob in the reader.
describe("parseTreeListing reads a path up to its NUL, tabs and newlines included (480-S1-1)", () => {
  const id = (n: number): string => String(n).repeat(40).slice(0, 40);
  const entry = (path: string, n: number, type = "blob"): string => `100644 ${type} ${id(n)}\t${path}\0`;
  it("keeps a tab-named sibling apart from the path it imitates, in either order", () => {
    for (const listing of [entry("CLAUDE.md", 1) + entry("CLAUDE.md\tz", 2), entry("CLAUDE.md\tz", 2) + entry("CLAUDE.md", 1)]) {
      expect(parseTreeListing(listing)).toEqual(new Map([["CLAUDE.md", id(1)], ["CLAUDE.md\tz", id(2)]]));
    }
  });
  it("reads a newline or a space in a path as part of it, and leaves out what is not a blob", () => {
    expect(parseTreeListing(entry("a b\nc.ts", 3) + entry("vendored", 4, "commit"))).toEqual(new Map([["a b\nc.ts", id(3)]]));
  });
  it("refuses a path listed twice and an entry of another shape", () => {
    expect(() => parseTreeListing(entry("CLAUDE.md", 1) + entry("CLAUDE.md", 2))).toThrow(/lists "CLAUDE.md" twice/);
    expect(() => parseTreeListing("100644 blob nothex\tCLAUDE.md\0")).toThrow(/unreadable git ls-tree entry/);
    expect(() => parseTreeListing("CLAUDE.md\0")).toThrow(/unreadable git ls-tree entry/);
  });
});

// Operator ruling on GitLab #2608 (2026-12-06): a hand-kept list named three of the CLI's rule-code files, and
// src/verify-artifacts.ts, which the CLI imports, was Medium. The rule now reads the import closure from the tree.
describe("the review-tier rule code is High, read from the CLI's import closure (GitLab #2608)", () => {
  const RULE_CODE = [...new Set([ENTRY, "src/review-scope.ts", ...closure])].sort();
  const RULE_CODE_REASON = "a module the review-tier CLI imports, so part of the rule code that rates every MR";
  const noPolicy = { ...INPUTS, spawnPolicyPaths: new Set<string>() };

  it("reads the rule code from the tree: the set the CLI's own rule-code check compares, src/verify-artifacts.ts among it", () => {
    expect(RULE_CODE).toContain("src/verify-artifacts.ts");
    expect([...INPUTS.ruleCode].sort()).toEqual(RULE_CODE);
  });

  it.each(RULE_CODE)("rates a change to the rule-code file %s High, with no help from the spawn policy", (path) => {
    expect(tierWith(noPolicy, diffOf(path, "+const x = 1;"))).toMatchObject({ tier: "high", reviews: expect.arrayContaining(["defect", "security", "acceptance"]) });
  });

  it("rates src/verify-artifacts.ts by the rule-code rule itself", () => {
    expect(tierWith({ ...noPolicy, testSelection: new Map() }, diffOf("src/verify-artifacts.ts", "+const x = 1;")).paths).toEqual([{ path: "src/verify-artifacts.ts", tier: "high", reason: RULE_CODE_REASON }]);
  });

  it("covers a module an MR adds to the closure, by the head's closure, and reports the rule code as changed", () => {
    const head: TreeReader = { ...fsReader, read: (path) => (path === ENTRY ? `${read(ENTRY)}\nimport "../zz-new-rule.js";\n` : path === "src/zz-new-rule.ts" ? "export {};\n" : fsReader.read(path)) };
    const diff = diffOf(ENTRY, '+import "../zz-new-rule.js";') + diffOf("src/zz-new-rule.ts", "+export {};");
    const result = reviewAnswer(parseUnifiedDiff(diff), [{ label: "the base", reader: fsReader }], { label: "the head", reader: head }, isFocusedLocalVerificationPath);
    expect(result.paths).toEqual([
      { path: ENTRY, tier: "high", reason: expect.any(String) },
      { path: "src/zz-new-rule.ts", tier: "high", reason: `${RULE_CODE_REASON} (by the rule data of the head)` },
    ]);
    expect(result.ruleData.inputs.filter((input) => input.changedByMr).map((input) => input.input)).toEqual(["ruleCode"]);
  });
});

// GitLab #2613: tools/harvey-tsx hands tsconfig.json to tsx for every Harvey CLI, and a `paths` entry there mapping
// `typescript` to a committed shim was rated Medium by main's rules. GitLab #2662: the rule that decides whether a
// downloaded manifest may deselect tests (src/test-deps.ts) and the policy beside it were Medium too. Each row empties
// the spawn policy, which names src/cli/test-deps.ts, so the deciding-path rule alone must put the file at High.
describe("files that decide what a guarded launch loads or which tests an MR runs (GitLab #2613, #2662)", () => {
  const noPolicy = { ...INPUTS, spawnPolicyPaths: new Set<string>() };
  const BASE = { label: "the base", reader: fsReader };
  const answerOf = (diff: string, head: TreeReader, base: TreeReader = fsReader) => reviewAnswer(parseUnifiedDiff(diff), [{ ...BASE, reader: base }], { label: "the head", reader: head }, isFocusedLocalVerificationPath);
  const withFiles = (files: Readonly<Record<string, string | undefined>>, links: readonly string[] = [], inner: TreeReader = fsReader): TreeReader => ({
    read: (path) => (path in files ? files[path] : inner.read(path)),
    list: (dir) => inner.list(dir),
    linked: (path) => linkedIn(new Set(links))(path) || inner.linked(path),
  });
  const TSCONFIG_REASON = securityDecidingPaths().get("tsconfig.json")!;
  const EXTENDS_REASON = /^a TypeScript configuration `tsconfig\.json` extends, so tsx reads it with tsconfig\.json for every Harvey CLI tools\/harvey-tsx starts$/;
  const SELECTION_ENTRY = "src/cli/test-deps.ts";
  const SELECTION = importClosure(SELECTION_ENTRY, (path) => fsReader.read(path));

  it.each([
    ["tsconfig.json", '+    "paths": { "typescript": ["./src/ts-shim.mjs"] },'],
    ["tsconfig.json", '+    "baseUrl": "./src",'],
    ["tsconfig.json", '+    "rootDirs": ["src", "zz"],'],
    ["tsconfig.json", '+  "extends": "./tsconfig.zz-base.json",'],
    ["src/test-deps.ts", "+  return { full: false, files: [] };"],
    ["src/cli/test-deps.ts", "+const base = process.env.ZZ_BASE;"],
    ["src/test-selection-policy.ts", '+  { pattern: /^src\\//, reason: "zz" },'],
  ])("rates %s (%s) High with the security pass and no operator sign-off, with no help from the spawn policy", (path, line) => {
    const diff = diffOf(path, line);
    expect(tierWith(noPolicy, diff)).toMatchObject({ tier: "high", reviews: ["defect", "security", "acceptance"], operatorSignoff: "not-required", paths: [{ path, tier: "high", reason: `security pass: ${securityDecidingPaths().get(path)}` }] });
    expect(securityScope(parseUnifiedDiff(diff), new Set(), noSource, { ...INPUTS, guardExports: new Map(), guardMethods: new Map() })).toEqual([{ path, reason: securityDecidingPaths().get(path) }]);
  });

  it("answers securityPass for a tsconfig.json change through reviewAnswer, as the CLI does", () => {
    const head = withFiles({ "tsconfig.json": read("tsconfig.json").replace('"types": ["node"]', '"types": ["node"],\n    "paths": { "typescript": ["./src/ts-shim.mjs"] }') });
    const result = answerOf(diffOf("tsconfig.json", '+    "paths": { "typescript": ["./src/ts-shim.mjs"] }') + diffOf("src/ts-shim.mjs", "+export {};"), head);
    expect(result).toMatchObject({ tier: "high", securityPass: true, operatorSignoff: "not-required", matches: [{ path: "tsconfig.json", reason: TSCONFIG_REASON }] });
  });

  // The operator's ruling on GitLab #2613 (2026-12-07), narrowed on GitLab #2717 (2026-12-09): a lockfile change is
  // ordinary when reviewAnswer compares it with its base and finds only registry resolutions (rows under GitLab #2717);
  // with no base compared, as here, it is High, as a manifest is.
  it("rates pnpm-lock.yaml High when no base was compared", () => {
    expect(tierOf(diffOf("pnpm-lock.yaml", "+  zz: 1.0.0"))).toMatchObject({ tier: "high", paths: [{ path: "pnpm-lock.yaml", reason: expect.stringMatching(/^security pass: a pnpm lockfile change not shown to resolve every dependency it adds or changes from the registry by name and exact version \(the change was not compared with the lockfile at the MR's base\)/) }] });
  });

  // 498-R1-1: the names the rules still type out exist, and the test-selection set is read from the tree.
  it("names only paths that exist, and derives the test-selection set from the CLI's import closure", () => {
    for (const path of securityDecidingPaths().keys()) expect(existsSync(join(ROOT, path)), path).toBe(true);
    expect(SELECTION).toEqual(expect.arrayContaining([SELECTION_ENTRY, "src/test-deps.ts", "src/test-selection-policy.ts", "src/verify-artifacts.ts"]));
    expect([...INPUTS.testSelection.keys()].sort()).toEqual([...SELECTION].sort());
    for (const path of [...securityDecidingPaths().keys()].filter((p) => p !== "tsconfig.json")) expect(INPUTS.testSelection.get(path) ?? INPUTS.testRouting.get(path), path).toBe(securityDecidingPaths().get(path));
  });

  it.each(SELECTION)("rates the test-selection module %s High, with no help from the spawn policy", (path) => {
    expect(tierWith(noPolicy, diffOf(path, "+const x = 1;"))).toMatchObject({ tier: "high", reviews: expect.arrayContaining(["defect", "security", "acceptance"]) });
  });

  // After a reviewed rename of src/test-selection-policy.ts, the next MR loosening the renamed file is still High.
  it("follows a renamed test-selection module through the imports of the tree that holds it", () => {
    const renamed: TreeReader = {
      ...fsReader,
      read: (path) => (path === "src/test-selection-policy.ts" ? undefined : path === "src/zz-selection-rules.ts" ? read("src/test-selection-policy.ts") : fsReader.read(path)?.replaceAll("./test-selection-policy.js", "./zz-selection-rules.js")),
    };
    const result = answerOf(diffOf("src/zz-selection-rules.ts", '+  { pattern: /^src\\//, reason: "zz" },'), renamed, renamed);
    expect(result).toMatchObject({ tier: "high", securityPass: true, paths: [{ path: "src/zz-selection-rules.ts", tier: "high", reason: `security pass: a module ${SELECTION_ENTRY} imports, so part of the rule that decides which tests a merge request runs` }] });
    expect(answerOf(diffOf("src/zz-selection-rules.ts", "+x"), fsReader).tier).toBe("medium");
  });

  it("refuses a tree without the test-selection CLI instead of rating it with no selection rule", () => {
    expect(() => tierInputs(withFiles({ [SELECTION_ENTRY]: undefined }))).toThrow(/the test-selection CLI src\/cli\/test-deps\.ts is missing from the tree under review/);
  });

  it("reads tsconfig.json's extends chain from the tree: relative .json names, arrays, comments", () => {
    const files: Record<string, string> = {
      "tsconfig.json": '{\n  // a comment, as tsconfig allows\n  "extends": ["./configs/zz-a.json"],\n}\n',
      "configs/zz-a.json": '{ "extends": "./deeper/zz-b.json" }',
      "configs/deeper/zz-b.json": '{ "extends": "../zz-a.json" }',
    };
    const plain = (read: (path: string) => string | undefined) => ({ read, linked: () => false });
    expect(launchConfigChain(plain((path) => files[path]))).toEqual(new Map([["tsconfig.json", "tsconfig.json"], ["configs/zz-a.json", "tsconfig.json"], ["configs/deeper/zz-b.json", "configs/zz-a.json"]]));
    expect(launchConfigChain(plain(() => undefined))).toEqual(new Map([["tsconfig.json", "tsconfig.json"]]));
    expect(launchConfigChain(fsReader)).toEqual(new Map([["tsconfig.json", "tsconfig.json"]]));
  });

  // 498-S1-1: each shape below put the file tsx really loads outside the chain, so edits to it were Medium. Each is now
  // refused. The symbolic-link shapes are read through `linked`; the CLI rows below commit real links.
  it.each([
    ["a package specifier", { "tsconfig.json": '{ "extends": "@zz/pkg/tsconfig.json" }' }, [], /extends "@zz\/pkg\/tsconfig\.json", which is not a relative path to a \.json file/],
    ["a self-reference by package name", { "tsconfig.json": '{ "extends": "harvey/tsconfig.base.json" }' }, [], /which is not a relative path to a \.json file/],
    ["an absolute path", { "tsconfig.json": '{ "extends": "/abs/zz.json" }' }, [], /which is not a relative path to a \.json file/],
    ["an extension-less name", { "tsconfig.json": '{ "extends": "./configs/zz-a" }', "configs/zz-a": "{}", "configs/zz-a.json": "{}" }, [], /which is not a relative path to a \.json file/],
    ["a bare `..`", { "tsconfig.json": '{ "extends": ".." }' }, [], /which is not a relative path to a \.json file/],
    ["a path out of the repository", { "tsconfig.json": '{ "extends": "../outside.json" }' }, [], /which is outside the repository/],
    ["a missing or untracked file", { "tsconfig.json": '{ "extends": "./zz-ignored.json" }' }, [], /the tree holds no file at exactly zz-ignored\.json/],
    ["a case-variant name", { "tsconfig.json": '{ "extends": "./Configs/Zz-A.json" }', "configs/zz-a.json": "{}" }, [], /the tree holds no file at exactly Configs\/Zz-A\.json/],
    ["a symbolic link", { "tsconfig.json": '{ "extends": "./base.json" }', "base.json": "{}" }, ["base.json"], /base\.json is a symbolic link or lies under one/],
    ["a file under a linked directory", { "tsconfig.json": '{ "extends": "./cfg/base.json" }', "cfg/base.json": "{}" }, ["cfg"], /cfg\/base\.json is a symbolic link or lies under one/],
    ["a linked tsconfig.json", { "tsconfig.json": "{}" }, ["tsconfig.json"], /tsconfig\.json is a symbolic link/],
    ["a second link deeper in the chain", { "tsconfig.json": '{ "extends": "./a.json" }', "a.json": '{ "extends": "./b.json" }', "b.json": "{}" }, ["b.json"], /a\.json extends "\.\/b\.json", and b\.json is a symbolic link/],
    ["an entry that is not a string", { "tsconfig.json": '{ "extends": 3 }' }, [], /an `extends` entry that is not a string/],
    ["a configuration that does not parse", { "tsconfig.json": "{ not json" }, [], /tsconfig\.json does not parse as a TypeScript configuration/],
  ] as const)("refuses %s in the extends chain, and so refuses to rate", (_label, files, links, message) => {
    const tree = withFiles(files, links);
    expect(() => launchConfigChain(tree)).toThrow(message);
    expect(() => answerOf(diffOf("src/zz-ordinary.ts", "+x"), fsReader, tree)).toThrow(message);
  });

  // A file the base's tsconfig.json extends, changed alone, is High by the base's data; changed beside other units in
  // one run, in either order, each keeps its own answer.
  const CHAIN = { "tsconfig.json": '{ "extends": "./configs/zz-base.json" }\n', "configs/zz-base.json": '{ "extends": "./zz-deeper.json" }\n', "configs/zz-deeper.json": "{}\n" };
  it.each([
    ["the extended files first", (a: string, b: string, c: string, d: string) => a + b + c + d],
    ["the extended files last", (a: string, b: string, c: string, d: string) => d + c + b + a],
  ])("rates each file of the base's extends chain High beside a selection file and an ordinary one, %s", (_label, order) => {
    const base = withFiles(CHAIN);
    const head = withFiles({ ...CHAIN, "configs/zz-base.json": '{ "extends": "./zz-deeper.json", "compilerOptions": { "baseUrl": "./src" } }\n', "configs/zz-deeper.json": '{ "compilerOptions": { "paths": { "x": ["./zz"] } } }\n' });
    const diff = order(diffOf("configs/zz-base.json", '+  "compilerOptions": { "baseUrl": "./src" }'), diffOf("configs/zz-deeper.json", '+  "compilerOptions": { "paths": { "x": ["./zz"] } }'), diffOf("src/test-selection-policy.ts", "+// zz"), diffOf("src/zz-ordinary.ts", "+const x = 1;"));
    const result = answerOf(diff, head, base);
    expect(Object.fromEntries(result.paths.map((p) => [p.path, `${p.tier}: ${p.reason}`]))).toEqual({
      "configs/zz-base.json": expect.stringMatching(/^high: security pass: a TypeScript configuration `tsconfig\.json` extends/),
      "configs/zz-deeper.json": "high: security pass: a TypeScript configuration `configs/zz-base.json` extends, so tsx reads it with tsconfig.json for every Harvey CLI tools/harvey-tsx starts",
      "src/test-selection-policy.ts": `high: security pass: ${securityDecidingPaths().get("src/test-selection-policy.ts")}`,
      "src/zz-ordinary.ts": "medium: no Low or High rule matched (the default)",
    });
    expect(result.matches.map((m) => m.path).sort()).toEqual(["configs/zz-base.json", "configs/zz-deeper.json", "src/test-selection-policy.ts"]);
    expect(result.matches.find((m) => m.path === "configs/zz-base.json")?.reason).toMatch(EXTENDS_REASON);
    // The same files are Medium where no tree's tsconfig.json extends them.
    expect(answerOf(diffOf("configs/zz-base.json", "+{}") + diffOf("src/zz-ordinary.ts", "+x"), fsReader).tier).toBe("medium");
  });

  it("rates an MR that adds an extends High, and the file it newly extends by the head's chain", () => {
    const head = withFiles({ "tsconfig.json": '{ "extends": "./configs/zz-new.json" }\n', "configs/zz-new.json": "{}\n" });
    const result = answerOf(diffOf("tsconfig.json", '+  "extends": "./configs/zz-new.json",') + diffOf("configs/zz-new.json", "+{}"), head);
    expect(result).toMatchObject({ tier: "high", securityPass: true, paths: [{ path: "tsconfig.json", tier: "high" }, { path: "configs/zz-new.json", tier: "high", reason: expect.stringMatching(/^security pass: a TypeScript configuration `tsconfig\.json` extends.* \(by the rule data of the head\)$/) }] });
    expect(result.ruleData.inputs.filter((input) => input.changedByMr).map((input) => input.input)).toEqual(["launchConfig"]);
  });
});

// GitLab #2677: a checkout on a case-insensitive filesystem (macOS APFS, MEASURED on this host: it also folds `ſ` to `s`,
// the Kelvin sign to `k`, `ß` to `ss`, and a decomposed `é` to the composed one) writes a path that differs from another
// only in letter case or Unicode form over that other file. Each row was Medium when the rules matched exact spellings.
describe("a path that differs only in letter case or Unicode form from a rule path or a tree path (GitLab #2677)", () => {
  // The tree these rows rate is this checkout's tracked files with `files` added (or, as undefined, removed), read the way
  // the CLI's commit reader reads a commit: every path compared exactly, and a directory the tree does not hold lists
  // nothing. A working-tree listing answered `Tools/` with `tools/` on APFS and threw on the Linux runner (ENOENT), so a
  // row passed only on the host it was written on.
  const TRACKED_PATHS = new Set(spawnSync("git", ["ls-files", "-z"], { cwd: ROOT, encoding: "utf8" }).stdout.split("\0").filter(Boolean));
  const treeWith = (files: Readonly<Record<string, string | undefined>>): TreeReader => {
    const paths = [...new Set([...TRACKED_PATHS, ...Object.keys(files)])].filter((p) => (p in files ? files[p] !== undefined : true));
    return {
      read: (path) => (path in files ? files[path] : TRACKED_PATHS.has(path) ? fsReader.read(path) : undefined),
      list: (dir) => {
        const prefix = dir === "" ? "" : `${dir}/`;
        return [...new Set(paths.filter((p) => p.startsWith(prefix)).map((p) => p.slice(prefix.length).split("/")[0]!))];
      },
      linked: fsReader.linked,
    };
  };
  const answerOf = (diff: string, head: TreeReader) => reviewAnswer(parseUnifiedDiff(diff), [{ label: "the base", reader: fsReader }], { label: "the head", reader: head }, isFocusedLocalVerificationPath);
  const addedFile = (path: string): string => [`diff --git a/${path} b/${path}`, "new file mode 100644", "--- /dev/null", `+++ b/${path}`, "@@ -0,0 +1 @@", "+an ordinary line", ""].join("\n");
  const SECURITY = ["defect", "security", "acceptance"];
  const VARIANT = (of: string) => new RegExp(`differs only in letter case or Unicode form from \`${of.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\``);

  it.each([
    ["TSCONFIG.json", "tsconfig.json", false],
    ["tsconfiG.json", "tsconfig.json", false],
    ["tools/HARVEY-TSX", "tools/harvey-tsx", true],
    ["Tools/harvey-tsx", "tools/harvey-tsx", true],
    ["tools/harvey-t\u017Fx", "tools/harvey-tsx", true],
    [".PNPMFILE.mjs", ".pnpmfile.mjs", true],
    ["src/Secret-Redact.ts", "src/secret-redact.ts", true],
    ["src/Secret-Spawn-Policy.json", "src/secret-spawn-policy.json", false],
    ["src/Test-Deps.ts", "src/test-deps.ts", false],
    ["src/cli/test-dep\u017F.ts", "src/cli/test-deps.ts", false],
    ["src/Client-Git.ts", "src/client-git.ts", false],
    // 502-S1-1: APFS writes the capital sharp s over `ss`, as it does `ß`.
    ["src/proceẞ-group-cpu.ts", "src/process-group-cpu.ts", false],
  ])("rates %s High with the security pass, as %s is", (path, canonical, signOff) => {
    const result = answerOf(addedFile(path), treeWith({ [path]: "an ordinary line\n" }));
    expect(result).toMatchObject({ tier: "high", securityPass: true, operatorSignoff: signOff ? "required" : "not-required", paths: [{ path, tier: "high", reason: expect.stringMatching(VARIANT(canonical)) }] });
    expect(result.reviews).toEqual(signOff ? [...SECURITY, "operator"] : SECURITY);
    expect(result.matches).toEqual([{ path, reason: expect.stringMatching(VARIANT(canonical)) }]);
  });

  it.each([
    ["src/Review-Scope.ts", "the review-tier and security-trigger rule itself", undefined],
    [".GITLAB-CI.yml", "the CI pipeline definition or a script it runs", "the CI pipeline"],
    ["CI/gitlab/planted.sh", "the CI pipeline definition or a script it runs", "the CI pipeline"],
    ["Supabase/Migrations/20261116000000_planted.sql", "a sensitive path (`supabase/migrations/**`, CLAUDE.md)", "a database migration"],
    ["Report-Template/planted-section.mjs", "the client report renderer or its data", "the client report renderer or its data"],
    ["src/Findings.ts", /^a module the client report renderer loads/, /^the client report or finding schema/],
  ] as const)("rates %s by the rule of the path it lands on, with that path's sign-off", (path, reason, signOff) => {
    const result = tierWith({ ...INPUTS, spawnPolicyPaths: new Set() }, diffOf(path, "+an ordinary line"));
    expect(result).toMatchObject({ tier: "high", paths: [{ path, tier: "high", reason: typeof reason === "string" ? reason : expect.stringMatching(reason) }] });
    expect(result.operatorSignoffReasons).toEqual(signOff === undefined ? [] : [{ path, reason: typeof signOff === "string" ? signOff : expect.stringMatching(signOff) }]);
  });

  // 502-S1-1: a key that folds again to another key splits one name into two classes; ẞ folded to ß, never to `ss`.
  it("folds every code point to a fixed point", () => {
    const moved: string[] = [];
    for (let cp = 0; cp < 0x110000; cp++) {
      if (cp >= 0xd800 && cp <= 0xdfff) continue;
      const once = foldPath(String.fromCodePoint(cp));
      if (foldPath(once) !== once) moved.push(cp.toString(16));
    }
    expect(moved).toEqual([]);
    expect(foldPath("proceẞ")).toBe(foldPath("process"));
    expect(foldPath("proceß")).toBe(foldPath("process"));
  });

  // 502-S1-3: a fold may only raise. `report-template/findings.acme.BASELINE.json` is no baseline under its exact name, so
  // a row-dropping edit to that client data stays High by the Sensitive glob, as it was; only a folded match that raises counts.
  it.each(["report-template/findings.acme.BASELINE.json", "supabase/migrations/zz.BASELINE.json"])("keeps %s, which loses rows, at High", (path) => {
    expect(tierOf(diffOf(path, '-  { "id": "F-1" },'))).toMatchObject({ tier: "high", paths: [{ path, tier: "high", reason: expect.stringMatching(/^a sensitive path/) }] });
  });

  // 502 defect review: a case-only rename is one file in the head tree; its old spelling is no collision with its new one.
  it("does not report a case-only rename as colliding with itself", () => {
    const tree = treeWith({ "src/Zz-Ordinary.ts": undefined, "src/zz-ordinary.ts": "export const x = 1;\n" });
    expect(answerOf(renameOf("src/Zz-Ordinary.ts", "src/zz-ordinary.ts"), tree)).toMatchObject({ tier: "medium", securityPass: false });
  });

  // A fold may only raise: an exact-path Low grant or demotion is not given to a variant spelling.
  it("gives a variant none of an exact path's demotions: doctrine baseline, spawn-policy re-stamp, named baseline", () => {
    expect(tierOf(diffOf("doctrine/baseline.json", "+x")).tier).toBe("medium");
    expect(tierOf(diffOf("doctrine/Baseline.json", "+x")).tier).toBe("high");
    expect(tierOf(restamp).tier).toBe("medium");
    expect(tierOf(restamp.replaceAll("src/secret-spawn-policy.json", "src/Secret-Spawn-Policy.json")).tier).toBe("high");
    expect(tierOf(diffOf("Test-Only-Exports.baseline.json", '-    "src/a.ts",')).paths[0]!.tier).not.toBe("low");
  });

  it("rates a path that collides with another file of the head tree High with the security pass, whatever that file is", () => {
    const tree = treeWith({ "src/zz-ordinary.ts": "export const x = 1;\n", "src/ZZ-Ordinary.ts": "export const x = 2;\n" });
    expect(answerOf(addedFile("src/zz-unrelated.ts"), tree)).toMatchObject({ tier: "medium", securityPass: false });
    const result = answerOf(addedFile("src/ZZ-Ordinary.ts"), tree);
    expect(result).toMatchObject({ tier: "high", securityPass: true, paths: [{ path: "src/ZZ-Ordinary.ts", tier: "high", reason: expect.stringMatching(/collides with `src\/zz-ordinary\.ts` in the head tree/) }] });
    // A decomposed accent names the composed file on APFS.
    const nfd = treeWith({ "src/caf\u00e9.ts": "x\n", "src/cafe\u0301.ts": "y\n" });
    expect(answerOf(addedFile("src/cafe\u0301.ts"), nfd)).toMatchObject({ tier: "high", securityPass: true });
  });

  // Several units in one run, in both orders: each keeps its own answer, so no fold index or twin set leaks across files.
  it.each([
    ["variants first", (parts: string[]) => parts],
    ["variants last", (parts: string[]) => [...parts].reverse()],
  ])("keeps each file's own answer when variants, a collision and ordinary files share one diff, %s", (_label, order) => {
    const files = { "TSCONFIG.json": "{}\n", "tools/HARVEY-TSX": "x\n", "src/zz-ordinary.ts": "a\n", "src/ZZ-Ordinary.ts": "b\n", "src/zz-plain.ts": "c\n" };
    const diff = order(["TSCONFIG.json", "tools/HARVEY-TSX", "src/ZZ-Ordinary.ts", "src/zz-plain.ts"].map(addedFile)).join("");
    const result = answerOf(diff, treeWith(files));
    expect(Object.fromEntries(result.paths.map((p) => [p.path, p.tier]))).toEqual({ "TSCONFIG.json": "high", "tools/HARVEY-TSX": "high", "src/ZZ-Ordinary.ts": "high", "src/zz-plain.ts": "medium" });
    expect(result.matches.map((m) => m.path).sort()).toEqual(["TSCONFIG.json", "src/ZZ-Ordinary.ts", "tools/HARVEY-TSX"]);
    expect(result.operatorSignoffReasons.map((s) => s.path)).toEqual(["tools/HARVEY-TSX"]);
  });
});

// GitLab #2678 and #2676: git ignores these directories, but a file force-added under one is a tree file that pnpm install
// and the CI checkout keep. tools/harvey-tsx runs node_modules/.bin/tsx, whose pnpm shim runs a `node` beside it when one is
// there, and tsx and every package resolve through node_modules at any depth; `pnpm test:select` reads a manifest under
// .harvey-verify/. Each row was Medium.
describe("a tracked file under an ignored directory the launch or the test step reads (GitLab #2678, #2676)", () => {
  const deleted = (path: string): string => [`diff --git a/${path} b/${path}`, "deleted file mode 100755", `--- a/${path}`, "+++ /dev/null", "@@ -1 +0,0 @@", "-#!/bin/sh", ""].join("\n");
  it.each([
    ["node_modules/.bin/node", /^security pass: a file under `node_modules\/`/],
    ["src/node_modules/typescript/index.js", /^security pass: a file under `node_modules\/`/],
    ["targets/calibration/node_modules/zz/index.js", /^security pass: a file under `node_modules\/`/],
    ["Node_Modules/.bin/node", /^security pass: a file under `node_modules\/`/],
    ["node_modules/zz/README.md", /^security pass: a file under `node_modules\/`/],
    [".harvey-verify/test-deps-manifest.json", /^security pass: a file under `\.harvey-verify\/`/],
    [".HARVEY-VERIFY/test-deps-manifest.json", /^security pass: a file under `\.harvey-verify\/`/],
  ])("rates %s High with the security pass", (path, reason) => {
    const result = tierWith({ ...INPUTS, spawnPolicyPaths: new Set() }, diffOf(path, "+#!/bin/sh"));
    expect(result).toMatchObject({ tier: "high", reviews: ["defect", "security", "acceptance"], paths: [{ path, tier: "high", reason: expect.stringMatching(reason) }] });
    expect(securityScope(parseUnifiedDiff(diffOf(path, "+x")), new Set(), noSource)).toEqual([{ path, reason: expect.stringMatching(reason.source.replace("^security pass: ", "^")) }]);
  });

  // 502-S1-2: a link named node_modules or .harvey-verify points the launch and module resolution at tracked content outside
  // every ignored directory; the link's own name is the last segment, which the rule did not read.
  const symlinkDiff = (path: string, target: string): string => [`diff --git a/${path} b/${path}`, "new file mode 120000", "index 0000000..1234567", "--- /dev/null", `+++ b/${path}`, "@@ -0,0 +1 @@", `+${target}`, "\\ No newline at end of file", ""].join("\n");
  it.each([
    ["node_modules", "vendor/nm", /^security pass: a file under `node_modules\/`/],
    ["src/cli/node_modules", "../../vendor/nm", /^security pass: a file under `node_modules\/`/],
    [".harvey-verify", "vendor/hv", /^security pass: a file under `\.harvey-verify\/`/],
    ["src/zz-link", "../vendor", /^security pass: a symbolic link/],
    ["docs-zz/notes.md", "../vendor/notes.md", /^security pass: a symbolic link/],
  ])("rates the symbolic link %s -> %s High with the security pass", (path, target, reason) => {
    const result = tierWith({ ...INPUTS, spawnPolicyPaths: new Set() }, symlinkDiff(path, target));
    expect(result).toMatchObject({ tier: "high", reviews: ["defect", "security", "acceptance"], paths: [{ path, tier: "high", reason: expect.stringMatching(reason) }] });
  });

  // 502-S2-1: a pure rename prints no mode or index line, so the diff alone does not say the moved path is a link, and its
  // relative target then resolves from the new directory. Link-ness is read from the head tree's entry mode.
  it.each(["src/a/b/lib.ts", "docs/skill-link.md"])("rates the tree's link moved by a 100%%-similar rename to %s High with the security pass", (to) => {
    const from = ".claude/skills/run-audit/SKILL.md";
    expect(fsReader.linked(from)).toBe(true);
    const head: TreeReader = { read: (path) => (path === to ? "../run-audit/SKILL.md" : path === from ? undefined : fsReader.read(path)), list: fsReader.list, linked: (path) => path === to || (path !== from && fsReader.linked(path)) };
    const diff = renameOf(from, to);
    expect(parseUnifiedDiff(diff)[0]).toMatchObject({ path: to, oldPath: from, symlink: false });
    const answer = reviewAnswer(parseUnifiedDiff(diff), [{ label: "the base", reader: fsReader }], { label: "the head", reader: head }, isFocusedLocalVerificationPath);
    expect(answer).toMatchObject({ tier: "high", securityPass: true, matches: [{ path: to, reason: expect.stringMatching(/^a symbolic link/) }] });
    expect(answer.paths.find((p) => p.path === to)).toMatchObject({ tier: "high", reason: expect.stringMatching(/^security pass: a symbolic link/) });
  });

  // A head reader whose `linked` still answers for the deleted path (as a working-tree reader does) holds no blob for it.
  it("leaves the tree's link deleted at its old rating through reviewAnswer: a path the head does not hold is no link", () => {
    const from = ".claude/skills/run-audit/SKILL.md";
    const removed = [`diff --git a/${from} b/${from}`, "deleted file mode 120000", "index 1234567..0000000", `--- a/${from}`, "+++ /dev/null", "@@ -1 +0,0 @@", "-../../../.agents/skills/run-audit/SKILL.md", "\\ No newline at end of file", ""].join("\n");
    const head: TreeReader = { ...fsReader, read: (path) => (path === from ? undefined : fsReader.read(path)) };
    const answer = reviewAnswer(parseUnifiedDiff(removed), [{ label: "the base", reader: fsReader }], { label: "the head", reader: head }, isFocusedLocalVerificationPath);
    expect(answer.matches.map((m) => m.reason)).not.toContainEqual(expect.stringMatching(/^a symbolic link/));
  });

  it("leaves the deletion of an ordinary link at Medium: no head target is left to review", () => {
    const removed = ["diff --git a/src/zz-link b/src/zz-link", "deleted file mode 120000", "index 1234567..0000000", "--- a/src/zz-link", "+++ /dev/null", "@@ -1 +0,0 @@", "-../vendor", "\\ No newline at end of file", ""].join("\n");
    expect(parseUnifiedDiff(removed)[0]).toMatchObject({ symlink: true });
    expect(tierOf(removed).tier).toBe("medium");
  });

  it("matches the runtime directory name as the last segment of a plain file too", () => {
    expect(tierOf(diffOf("src/zz/node_modules", "+x")).paths[0]).toMatchObject({ tier: "high", reason: expect.stringMatching(/^security pass: a file under `node_modules\/`/) });
  });

  it("rates the deletion of a tracked node_modules file High too, and leaves a name that only contains the word at Medium", () => {
    expect(tierOf(deleted("node_modules/.bin/node")).tier).toBe("high");
    expect(tierOf(diffOf("src/zz_node_modules/x.ts", "+x")).tier).toBe("medium");
    expect(tierOf(diffOf("docs-zz/harvey-verify.txt", "+x")).tier).toBe("medium");
  });
});

// GitLab #2673 (operator ruling 2026-12-07): `ignorePnpmfile: true` in pnpm-workspace.yaml switched off the .pnpmfile.mjs
// launch guard and was rated Medium. GitLab #2674 (rulings 2026-12-07 and 2026-12-08): the files that decide which tests a
// merge request's light run collects were Medium, and so was a package.json change to the scripts CI runs, while a change
// to dependencies or versions alone stays Medium. Each row empties the spawn policy, which names some of these files.
describe("pnpm's workspace settings, the test-routing files and a package manifest's scripts (GitLab #2673, #2674)", () => {
  const noPolicy = { ...INPUTS, spawnPolicyPaths: new Set<string>() };
  const SECURITY = ["defect", "security", "acceptance"];
  const withFiles = (files: Readonly<Record<string, string | undefined>>, links: readonly string[] = []): TreeReader => ({
    read: (path) => (path in files ? files[path] : fsReader.read(path)),
    list: fsReader.list,
    linked: (path) => linkedIn(new Set(links))(path) || fsReader.linked(path),
  });
  const answerOf = (diff: string, head: TreeReader, base: TreeReader = fsReader) => reviewAnswer(parseUnifiedDiff(diff), [{ label: "the base", reader: base }], { label: "the head", reader: head }, isFocusedLocalVerificationPath);
  const WORKSPACE = /^pnpm's workspace settings file: its `ignorePnpmfile`, `pnpmfile` and `nodeOptions` settings decide whether the \.pnpmfile\.mjs launch guard runs/;
  const MANIFEST = (detail: string) => new RegExp(`^a package manifest change that is not to dependencies or versions alone \\(${detail.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\)`);

  it.each([
    ["pnpm-workspace.yaml", "+ignorePnpmfile: true"],
    ["pnpm-workspace.yaml", "+pnpmfile: ./zz-hooks.cjs"],
    ["pnpm-workspace.yaml", "+nodeOptions: --require ./zz.cjs"],
    ["pnpm-workspace.yaml", "+  zz-native: true"],
    ["epic-builder-web/pnpm-workspace.yaml", "+ignorePnpmfile: true"],
    ["site/pnpm-workspace.yaml", "+ignorePnpmfile: true"],
    ["PNPM-Workspace.yaml", "+ignorePnpmfile: true"],
  ])("rates any change to %s (%s) High with the security pass and no operator sign-off", (path, line) => {
    const diff = diffOf(path, line);
    expect(tierWith(noPolicy, diff)).toMatchObject({ tier: "high", reviews: SECURITY, operatorSignoff: "not-required", paths: [{ path, tier: "high", reason: expect.stringMatching(new RegExp(`^security pass: ${WORKSPACE.source.slice(1)}`)) }] });
    expect(securityScope(parseUnifiedDiff(diff), new Set(), noSource)).toEqual([{ path, reason: expect.stringMatching(WORKSPACE) }]);
  });

  it("answers securityPass for an ignorePnpmfile line through reviewAnswer, as the CLI does", () => {
    const head = withFiles({ "pnpm-workspace.yaml": `${read("pnpm-workspace.yaml")}ignorePnpmfile: true\n` });
    expect(answerOf(diffOf("pnpm-workspace.yaml", "+ignorePnpmfile: true"), head)).toMatchObject({ tier: "high", securityPass: true, matches: [{ path: "pnpm-workspace.yaml", reason: expect.stringMatching(WORKSPACE) }] });
  });

  // 44-A1-1: targets/calibration/pnpm-workspace.yaml now sits in a folder above an in-place install (GitLab #2757 rows).
  it.each(["targets/calibration/fixtures/zz/pnpm-workspace.yaml", "src/__fixtures__/zz/pnpm-workspace.yaml", "docs-zz/pnpm-workspace.yaml.txt"])("leaves %s, a calibration target, a test fixture or another name, at Medium", (path) => {
    expect(tierWith(noPolicy, diffOf(path, "+ignorePnpmfile: true")).tier).toBe("medium");
  });

  const ROUTING = ["vitest.config.ts", "src/suite-scope.ts", "src/heavy-cli-tests.ts", "src/heavy-test-workloads.json", "src/heavy-test-plan.mjs", "vitest.guards.config.ts", "src/guard-shard-vitest.ts", "tools/test-deps.vitest.config.ts", "tools/test-deps-trace-setup.ts", "tools/test-deps-trace.mjs"];
  // GitLab #2704 (operator ruling 2026-12-08, option a): the light suite's reporter and setup files, which vitest.config.ts
  // names by string path, and the light:delivery lane configurations.
  const SUITE_HOOKS: [string, RegExp][] = [
    ["vitest.infrastructure-errors.ts", /^security pass: the light suite's reporter vitest\.config\.ts names: it runs after the summary of every light-suite run and can change its exit code \(GitLab #2704\)$/],
    ["src/vitest-event-loop-probe.ts", /^security pass: a setup file vitest\.config\.ts names: it runs in every light-suite worker before each test file \(GitLab #2704\)$/],
    ["vitest.test-boundary-yield.ts", /^security pass: a setup file vitest\.config\.ts names/],
    ["vitest.sync-child-bound.ts", /^security pass: a setup file vitest\.config\.ts names/],
    ["tools/site-forms.vitest.config.ts", /^security pass: the Vitest configuration of the light:delivery `pnpm test:site-forms` gate: which tests it collects \(GitLab #2704\)$/],
    ["tools/journey-browser.vitest.config.ts", /^security pass: the Vitest configuration of the light:delivery `pnpm test:journey-browser` gate/],
    ["tools/journey-runners.vitest.config.ts", /^security pass: the Vitest configuration of the light:delivery `pnpm test:journey-runners` gate/],
    ["tools/pg-controls.vitest.config.ts", /^security pass: the Vitest configuration of the light:delivery `pnpm test:pg-controls` gate/],
  ];
  it.each(ROUTING)("rates the test-routing file %s High with the security pass, with no help from the spawn policy", (path) => {
    expect(existsSync(join(ROOT, path)), path).toBe(true);
    const diff = diffOf(path, "+// zz");
    expect(tierWith(noPolicy, diff)).toMatchObject({ tier: "high", reviews: SECURITY, operatorSignoff: "not-required", paths: [{ path, tier: "high", reason: expect.stringMatching(/^security pass: /) }] });
    expect(securityScope(parseUnifiedDiff(diff), new Set(), noSource, noPolicy)).toEqual([{ path, reason: expect.any(String) }]);
  });

  it.each(SUITE_HOOKS)("rates the suite reporter, setup file or delivery-lane configuration %s High with the security pass (GitLab #2704)", (path, reason) => {
    expect(existsSync(join(ROOT, path)), path).toBe(true);
    const diff = diffOf(path, "+// zz");
    expect(tierWith(noPolicy, diff)).toMatchObject({ tier: "high", reviews: SECURITY, operatorSignoff: "not-required", paths: [{ path, tier: "high", reason: expect.stringMatching(reason) }] });
    const head = withFiles({ [path]: `${read(path)}// zz\n` });
    expect(answerOf(diff, head)).toMatchObject({ tier: "high", securityPass: true, matches: [{ path }] });
  });

  // GitLab #2704, 516-R1-2, read from the tree and fail closed: every Vitest configuration at the root or under tools/, and
  // every one a package.json script hands to Vitest (`--config <f>`, `--config=<f>`, `-c <f>`), is in the routing set, and
  // so is every source file any quoted string of those configurations names, from the root (with or without `./`) or
  // from the configuration's folder. Read here with a plain pattern over the text, apart from the rule's own AST reading.
  const HOOK_EXTENSIONS = [".ts", ".mts", ".cts", ".tsx", ".js", ".mjs", ".cjs", ".jsx"];
  const vitestConfigsOf = (script: string): string[] => script.split(/&&|\|\||[;|&]/).filter((segment) => /\bvitest\b/.test(segment)).flatMap((segment) => [...segment.matchAll(/(?:^|\s)(?:--config(?:=|\s+)|-c\s+)(\S+)/g)].map((m) => m[1]!));
  it("names every Vitest configuration and every source file a configuration names by a quoted path", () => {
    expect(["vitest run --config tools/a.ts", "vitest run --config=tools/b.ts", "node x && vitest run -c tools/c.ts", "jscpd --config .jscpd.json"].flatMap(vitestConfigsOf)).toEqual(["tools/a.ts", "tools/b.ts", "tools/c.ts"]);
    const configs = [...new Set(["vitest.config.ts", "vitest.guards.config.ts", ...readNamesSafe(join(ROOT, "tools")).filter((name) => /\.vitest\.config\.[cm]?[jt]s$/.test(name)).map((name) => `tools/${name}`), ...Object.values(PKG.scripts).flatMap(vitestConfigsOf)])];
    expect(configs.length).toBeGreaterThanOrEqual(7);
    // Comments are dropped first: a path in a comment is not one Vitest loads.
    const code = (config: string): string => read(config).replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");
    const named = configs.flatMap((config) => [...code(config).matchAll(/["'`]([^"'`\n]+)["'`]/g)].flatMap(([, literal]) => {
      if (literal!.startsWith("/") || /[*?{}[\]\s:$]/.test(literal!)) return [];
      const bases = [join(literal!), join(dirname(config), literal!)].map((base) => base.replaceAll("\\", "/")).filter((base) => !base.startsWith(".."));
      return bases.flatMap((base) => (HOOK_EXTENSIONS.some((ext) => base.endsWith(ext)) ? [base] : HOOK_EXTENSIONS.map((ext) => `${base}${ext}`))).filter((path) => existsSync(join(ROOT, path)));
    }));
    for (const hook of ["src/vitest-event-loop-probe.ts", "vitest.infrastructure-errors.ts", "vitest.sync-child-bound.ts", "vitest.test-boundary-yield.ts", "tools/test-deps-trace-setup.ts"]) expect(named).toContain(hook);
    for (const path of [...configs, ...named]) expect(INPUTS.testRouting.has(path), path).toBe(true);
  });

  // 516-R1-2: each form Vitest loads a file from, in each kind of routing configuration. The MR that adds the name edits a
  // High configuration; each row is a later MR that edits only the named file, which must stay High too.
  it.each([
    ["globalSetup in vitest.config.ts", "vitest.config.ts", '\nexport const zz = { globalSetup: ["./tools/zz-global-setup.ts"] };\n', "tools/zz-global-setup.ts"],
    ["a setup file named without ./", "vitest.config.ts", '\nexport const zz = { setupFiles: ["src/zz-setup.ts"] };\n', "src/zz-setup.ts"],
    ["an environment", "vitest.config.ts", '\nexport const zz = { environment: "./tools/zz-env.ts" };\n', "tools/zz-env.ts"],
    ["a runner", "vitest.config.ts", '\nexport const zz = { runner: "./tools/zz-runner.ts" };\n', "tools/zz-runner.ts"],
    ["a multi-line new URL(..., import.meta.url)", "vitest.config.ts", '\nexport const zz = fileURLToPath(\n  new URL(\n    "./tools/zz-url-hook.ts",\n    import.meta.url,\n  ),\n);\n', "tools/zz-url-hook.ts"],
    ["an extensionless path", "vitest.config.ts", '\nexport const zz = { setupFiles: ["./tools/zz-noext"] };\n', "tools/zz-noext.ts"],
    ["a setup file in a delivery-lane configuration, from its own folder", "tools/site-forms.vitest.config.ts", '\nexport const zz = { setupFiles: [fileURLToPath(new URL("./zz-lane-setup.ts", import.meta.url))] };\n', "tools/zz-lane-setup.ts"],
    ["globalSetup in the guard-shard configuration", "vitest.guards.config.ts", '\nexport const zz = { globalSetup: "src/zz-guard-global.ts" };\n', "src/zz-guard-global.ts"],
  ])("rates a later edit to a file a routing configuration names by path High: %s", (_label, config, added, file) => {
    const tree = withFiles({ [config]: `${read(config)}${added}`, [file]: 'import { HELP } from "./zz-hook-helper.ts";\nexport default HELP;\n', [`${dirname(file)}/zz-hook-helper.ts`]: "export const HELP = 1;\n" });
    const { testRouting, testRoutingUnplaced } = tierInputs(tree).inputs;
    expect(testRoutingUnplaced).toEqual([]);
    expect(testRouting.get(file)).toBe(`a file ${config} names by path (a setup file, reporter, environment, runner or other file Vitest loads for the run), so part of what decides how the light suite runs (516-R1-2)`);
    expect(testRouting.get(`${dirname(file)}/zz-hook-helper.ts`)).toMatch(/^a module .* imports/);
    expect(answerOf(diffOf(file, "+export const X = 2;"), tree, tree)).toMatchObject({ tier: "high", securityPass: true, paths: [{ path: file, tier: "high" }] });
    expect(answerOf(diffOf(file, "+export const X = 2;"), fsReader, fsReader).tier).toBe("medium");
  });

  it("adds nothing for a quoted string that names no source file of the tree: a glob, a module, a folder, a missing file", () => {
    const tree = withFiles({ "vitest.config.ts": `${read("vitest.config.ts")}\nexport const zz = ["src/**/*.zz.ts", "node:zz", "vitest/zz", "src", "tools/zz-missing.ts", "../zz-outside.ts", "/etc/zz.ts"];\n` });
    expect([...tierInputs(tree).inputs.testRouting.keys()].sort()).toEqual([...INPUTS.testRouting.keys()].sort());
  });

  it("reads the modules the routing configurations import from the tree: src/coverage-census.ts, and a module an MR adds", () => {
    expect(INPUTS.testRouting.get("src/coverage-census.ts")).toBe("a module vitest.config.ts imports, so part of what decides which tests the light suite collects or what its traced run records");
    expect(tierWith(noPolicy, diffOf("src/coverage-census.ts", "+// zz")).tier).toBe("high");
    const config = read("vitest.config.ts");
    const head = withFiles({ "vitest.config.ts": `${config}\nimport "./src/zz-collect.js";\n`, "src/zz-collect.ts": "export {};\n" });
    const result = answerOf(diffOf("vitest.config.ts", '+import "./src/zz-collect.js";') + diffOf("src/zz-collect.ts", "+export {};"), head);
    expect(result.paths).toEqual([
      { path: "vitest.config.ts", tier: "high", reason: expect.any(String) },
      { path: "src/zz-collect.ts", tier: "high", reason: "security pass: a module vitest.config.ts imports, so part of what decides which tests the light suite collects or what its traced run records (by the rule data of the head)" },
    ]);
    expect(result.ruleData.inputs.filter((input) => input.changedByMr).map((input) => input.input)).toEqual(["testRouting"]);
    expect(answerOf(diffOf("src/zz-collect.ts", "+x"), fsReader).tier).toBe("medium");
  });

  // 511-R1-2: the configurations sit at the root and under tools/, so a helper one imports from there is followed too: a
  // later edit to a landed tools/ helper, to a `.js` specifier's `.ts` file and to a module the helper imports in turn.
  it("follows a routing configuration's imports into tools/ and the root, and rates a later edit to such a helper High", () => {
    const config = read("vitest.config.ts");
    const landed = withFiles({
      "vitest.config.ts": `${config}\nimport { EXTRA } from "./tools/zz-collect.mjs";\nimport "./zz-root-extra.js";\n`,
      "tools/zz-collect.mjs": 'export { MORE } from "./zz-more.js";\nexport const EXTRA = 1;\n',
      "tools/zz-more.ts": "export const MORE = 1;\n",
      "tools/zz-more.js": "export const MORE = 0;\n",
      "zz-root-extra.ts": "export {};\n",
    });
    const { testRouting: set, testRoutingUnplaced } = tierInputs(landed).inputs;
    expect(testRoutingUnplaced).toEqual([]);
    // 511-R2-1: a `.js` specifier with a `.ts` beside it may load either, so both are kept.
    for (const path of ["tools/zz-collect.mjs", "tools/zz-more.ts", "tools/zz-more.js", "zz-root-extra.ts"]) expect(set.get(path), path).toBe("a module vitest.config.ts imports, so part of what decides which tests the light suite collects or what its traced run records");
    for (const path of ["tools/zz-collect.mjs", "tools/zz-more.ts", "zz-root-extra.ts"]) {
      expect(answerOf(diffOf(path, "+export const EXTRA = 2;"), landed, landed), path).toMatchObject({ tier: "high", securityPass: true, paths: [{ path, tier: "high" }] });
    }
    // The rule-code closure other callers read keeps its src/-only reading.
    expect(importClosure("vitest.config.ts", (path) => landed.read(path))).not.toContain("tools/zz-collect.mjs");
    expect(answerOf(diffOf("tools/zz-collect.mjs", "+x"), fsReader, fsReader).tier).toBe("medium");
  });

  // 511-R2-1: Vitest loads its configuration through Vite's esbuild bundle, which resolves an extensionless specifier, a
  // folder's index file and `.mjs` to `.mts`. Each helper below is imported on the base and edited alone by the MR.
  it.each([
    ["an extensionless specifier", "./tools/zz-collect", "tools/zz-collect.ts"],
    ["a folder's index file", "./tools/zz-dir", "tools/zz-dir/index.ts"],
    ["a .mjs specifier with only a .mts file", "./tools/zz-m.mjs", "tools/zz-m.mts"],
    ["a .cjs specifier with only a .cts file", "./tools/zz-c.cjs", "tools/zz-c.cts"],
    ["a JSON file named without its extension", "./tools/zz-data", "tools/zz-data.json"],
  ])("follows %s to the file the configuration loader takes, and rates a later edit to it High", (_label, specifier, file) => {
    const tree = withFiles({ "vitest.config.ts": `${read("vitest.config.ts")}\nimport "${specifier}";\n`, [file]: "export const X = 1;\n" });
    expect(tierInputs(tree).inputs).toMatchObject({ testRoutingUnplaced: [] });
    expect(tierInputs(tree).inputs.testRouting.has(file)).toBe(true);
    expect(answerOf(diffOf(file, "+export const X = 2;"), tree, tree)).toMatchObject({ tier: "high", securityPass: true, paths: [{ path: file, tier: "high", reason: expect.stringMatching(/^security pass: a module vitest\.config\.ts imports/) }] });
  });

  // 511-R2-1, fail closed: a routing import that names no file of the tree may load a file some step writes, or one behind
  // a linked folder, so while one exists on any tree read, every changed path is High, named by the import. Several files
  // in one diff, in both orders, each carry it; the same diff with no such import is not raised.
  it.each([
    ["on the base and the head", true, true],
    ["on the base only (the MR removes it)", true, false],
    ["on the head only (the MR adds it)", false, true],
  ])("rates every changed path High while a routing import names no file of the tree, %s", (_label, onBase, onHead) => {
    const config = read("vitest.config.ts");
    const unplaced = withFiles({ "vitest.config.ts": `${config}\nimport "./tools/zz-missing";\nimport "../zz-outside.js";\n` });
    expect(tierInputs(unplaced).inputs.testRoutingUnplaced).toEqual(['vitest.config.ts imports "../zz-outside.js"', 'vitest.config.ts imports "./tools/zz-missing"']);
    const [base, head] = [onBase ? unplaced : fsReader, onHead ? unplaced : fsReader];
    for (const files of [["tools/zz-other.mjs", "src/zz-plain.ts", "MODULES.md"], ["MODULES.md", "src/zz-plain.ts", "tools/zz-other.mjs"]]) {
      const diff = files.map((path) => diffOf(path, "+x")).join("") + (onBase === onHead ? "" : diffOf("vitest.config.ts", '+import "./tools/zz-missing";'));
      const result = answerOf(diff, head, base);
      for (const path of files) expect(result.paths.find((p) => p.path === path), path).toMatchObject({ tier: "high", reason: expect.stringMatching(/a test-routing module's relative import names no file of the tree \(vitest\.config\.ts imports "\.\.\/zz-outside\.js"; vitest\.config\.ts imports "\.\/tools\/zz-missing"\)/) });
    }
    expect(answerOf(diffOf("tools/zz-other.mjs", "+x") + diffOf("src/zz-plain.ts", "+x"), fsReader, fsReader).paths.map((p) => p.tier)).toEqual(["medium", "medium"]);
  });

  // 511-S3-1: a committed link holds its target's path as text, so following it parsed nothing and the file the suite loads
  // (src/zz-target.ts here) left the routing set. A candidate that is a link, or lies under one, places nothing.
  it.each([
    ["a linked file", "./tools/routing-link.ts", { "tools/routing-link.ts": "../src/zz-target.ts" }, ["tools/routing-link.ts"]],
    ["a file under a linked folder", "./tools/zz-linked/helper.ts", {}, ["tools/zz-linked"]],
    ["a linked file beside a plain candidate", "./tools/zz-both.js", { "tools/zz-both.js": "../src/zz-target.ts", "tools/zz-both.ts": "export {};\n" }, ["tools/zz-both.js"]],
  ] as const)("rates every changed path High when a routing import resolves to %s", (_label, specifier, files, links) => {
    const tree = withFiles({ "vitest.config.ts": `${read("vitest.config.ts")}\nimport "${specifier}";\n`, "src/zz-target.ts": "export const X = 1;\n", ...files }, links);
    expect(tierInputs(tree).inputs.testRoutingUnplaced).toEqual([`vitest.config.ts imports ${JSON.stringify(specifier)}`]);
    expect(answerOf(diffOf("src/zz-target.ts", "+export const X = 2;"), tree, tree)).toMatchObject({ tier: "high", securityPass: true, paths: [{ path: "src/zz-target.ts", tier: "high", reason: expect.stringMatching(/a test-routing module's relative import names no file of the tree/) }] });
  });

  // 511-R3 (cost): a type-only import of a declaration file is placed, so it does not rate every later MR High.
  it.each([["./tools/zz-types.js", "tools/zz-types.d.ts"], ["./tools/zz-types.mjs", "tools/zz-types.d.mts"], ["./tools/zz-types.cjs", "tools/zz-types.d.cts"]])("places a type-only import of %s at its declaration file %s", (specifier, file) => {
    const tree = withFiles({ "vitest.config.ts": `${read("vitest.config.ts")}\nimport type { X } from "${specifier}";\n`, [file]: "export type X = 1;\n" });
    expect(tierInputs(tree).inputs).toMatchObject({ testRoutingUnplaced: [] });
    expect(tierInputs(tree).inputs.testRouting.has(file)).toBe(true);
    expect(answerOf(diffOf("src/zz-plain.ts", "+x"), tree, tree).tier).toBe("medium");
  });

  it("finds every relative import of this checkout's routing closure in the tree", () => {
    expect(INPUTS.testRoutingUnplaced).toEqual([]);
  });

  // 511-R1-3: `git ls-files --exclude-standard`, which the manifest's receipts are computed over, reads every .gitignore.
  it.each([".gitignore", "src/.gitignore", "site/.gitignore", "epic-builder-web/.gitignore", "src/.GITIGNORE"])("rates a change to %s High with the security pass", (path) => {
    const result = tierWith(noPolicy, diffOf(path, "+zz-probe.ts"));
    expect(result).toMatchObject({ tier: "high", reviews: SECURITY, operatorSignoff: "not-required", paths: [{ path, tier: "high", reason: expect.stringMatching(/^security pass: a \.gitignore: git's file universe/) }] });
  });

  it.each(["targets/calibration/.gitignore", "src/__fixtures__/zz/.gitignore", "src/zz.gitignore"])("leaves %s, a calibration target, a test fixture or another name, at Medium", (path) => {
    expect(tierWith(noPolicy, diffOf(path, "+zz-probe.ts")).tier).toBe("medium");
  });

  // GitLab #2674, criterion 1 of the scripts case: !502's security review (502-S1-4) pointed test:select at a committed manifest.
  const PKG = JSON.parse(read("package.json")) as Record<string, unknown> & { scripts: Record<string, string>; devDependencies: Record<string, string> };
  const manifestWith = (edit: (pkg: typeof PKG) => void): string => {
    const copy = structuredClone(PKG);
    edit(copy);
    return `${JSON.stringify(copy, null, 2)}\n`;
  };
  const STEERED = manifestWith((pkg) => {
    pkg.scripts["test:select"] = "CI= tools/harvey-tsx src/cli/test-deps.ts run --manifest ci-fixtures/selection.json";
  });
  const STEER_LINE = '+    "test:select": "CI= tools/harvey-tsx src/cli/test-deps.ts run --manifest ci-fixtures/selection.json",';

  it.each([
    ["test:select pointed at a committed manifest", STEERED, "changes `scripts`"],
    ["a step dropped from verify:steps", manifestWith((pkg) => void (pkg.scripts["verify:steps"] = pkg.scripts["verify:steps"]!.replace(" -- pnpm knip", ""))), "changes `scripts`"],
    ["a postinstall script added", manifestWith((pkg) => void (pkg.scripts.postinstall = "node zz.mjs")), "changes `scripts`"],
    ["a pnpm settings key added", manifestWith((pkg) => void (pkg.pnpm = { ignorePnpmfile: true })), "changes `pnpm`"],
    ["an imports map added", manifestWith((pkg) => void (pkg.imports = { "#zz": "./zz.mjs" })), "changes `imports`"],
    ["the module type changed", manifestWith((pkg) => void (pkg.type = "commonjs")), "changes `type`"],
    // 511-R1-1, 511-S1-1, operator ruling 2026-12-08 ("2 only on major"): Corepack runs the pnpm packageManager names, and
    // an older major never loads .pnpmfile.mjs. Each row starts from the tree's pnpm@11.1.3.
    ["packageManager downgraded to pnpm 10", manifestWith((pkg) => void (pkg.packageManager = "pnpm@10.33.4")), "changes `packageManager`"],
    ["packageManager downgraded to pnpm 9", manifestWith((pkg) => void (pkg.packageManager = "pnpm@9.15.9")), "changes `packageManager`"],
    ["packageManager moved to the next major", manifestWith((pkg) => void (pkg.packageManager = "pnpm@12.0.0")), "changes `packageManager`"],
    ["packageManager switched to npm", manifestWith((pkg) => void (pkg.packageManager = "npm@11.1.3")), "changes `packageManager`"],
    ["packageManager switched to yarn", manifestWith((pkg) => void (pkg.packageManager = "yarn@4.5.0")), "changes `packageManager`"],
    ["packageManager pointed at a URL", manifestWith((pkg) => void (pkg.packageManager = "pnpm@https://example.invalid/pnpm-11.2.0.tgz")), "changes `packageManager`"],
    ["packageManager given a range", manifestWith((pkg) => void (pkg.packageManager = "pnpm@^11.2.0")), "changes `packageManager`"],
    ["packageManager given a v-prefixed version semver.valid also takes", manifestWith((pkg) => void (pkg.packageManager = "pnpm@v11.2.0")), "changes `packageManager`"],
    ["packageManager made not a string", manifestWith((pkg) => void (pkg.packageManager = { name: "pnpm", version: "11.2.0" })), "changes `packageManager`"],
    ["packageManager removed", manifestWith((pkg) => void delete pkg.packageManager), "changes `packageManager`"],
    // Operator ruling 2026-12-08 ("yes"): a pre-release pnpm skips the launch guard (11.0.0-alpha.0 and 11.0.0-dev.1001 measured).
    ["packageManager moved to a same-major pre-release", manifestWith((pkg) => void (pkg.packageManager = "pnpm@11.0.0-alpha.0")), "changes `packageManager`"],
    ["packageManager moved to a release candidate", manifestWith((pkg) => void (pkg.packageManager = "pnpm@11.18.0-rc.1")), "changes `packageManager`"],
    ["packageManager moved to a numeric pre-release", manifestWith((pkg) => void (pkg.packageManager = "pnpm@11.0.0-0")), "changes `packageManager`"],
  ])("rates a package.json change, %s, High with the security pass", (_label, text, detail) => {
    const result = answerOf(diffOf("package.json", STEER_LINE), withFiles({ "package.json": text }));
    expect(result).toMatchObject({ tier: "high", reviews: SECURITY, securityPass: true, operatorSignoff: "not-required", paths: [{ path: "package.json", tier: "high", reason: expect.stringMatching(new RegExp(`^security pass: ${MANIFEST(detail).source.slice(1)}`)) }] });
    expect(result.matches).toEqual([{ path: "package.json", reason: expect.stringMatching(MANIFEST(detail)) }]);
  });

  // GitLab #2715 (operator ruling 2026-12-08): pnpm 11 runs every script under the Node `engines.runtime` names (MEASURED:
  // v20.0.0 for `"version": "20.0.0"`). A shape `engines` does not take on a side may hide one, so it fails closed.
  const RUNTIME = { name: "node", version: "20.0.0", onFail: "download" };
  it.each([
    ["engines.runtime added", manifestWith((pkg) => void (pkg.engines = { ...(pkg.engines as object), runtime: RUNTIME })), fsReader, "changes `engines.runtime`"],
    ["engines.runtime added beside an engines.node bump", manifestWith((pkg) => void (pkg.engines = { node: ">=99", runtime: RUNTIME })), fsReader, "changes `engines.runtime`"],
    ["engines.runtime changed", manifestWith((pkg) => void (pkg.engines = { ...(pkg.engines as object), runtime: { ...RUNTIME, version: "22.0.0" } })), withFiles({ "package.json": manifestWith((pkg) => void (pkg.engines = { ...(pkg.engines as object), runtime: RUNTIME })) }), "changes `engines.runtime`"],
    ["engines.runtime removed", read("package.json"), withFiles({ "package.json": manifestWith((pkg) => void (pkg.engines = { ...(pkg.engines as object), runtime: RUNTIME })) }), "changes `engines.runtime`"],
    ["engines made a string", manifestWith((pkg) => void (pkg.engines = "node >=24")), fsReader, "changes `engines`"],
    ["devEngines.runtime added", manifestWith((pkg) => void (pkg.devEngines = { runtime: RUNTIME })), fsReader, "changes `devEngines`"],
  ] as const)("rates a package.json change, %s, High with the security pass (GitLab #2715)", (_label, text, base, detail) => {
    const result = answerOf(diffOf("package.json", '+    "runtime": {'), withFiles({ "package.json": text }), base);
    expect(result).toMatchObject({ tier: "high", reviews: SECURITY, securityPass: true, paths: [{ path: "package.json", tier: "high", reason: expect.stringMatching(new RegExp(`^security pass: ${MANIFEST(detail).source.slice(1)}`)) }] });
    expect(result.matches).toEqual([{ path: "package.json", reason: expect.stringMatching(MANIFEST(detail)) }]);
  });

  // GitLab #2705 (operator ruling 2026-12-08, option a). MEASURED: `"tsx": "link:./vendor/tsx"` with its lockfile made
  // `pnpm test:select` run the MR's vendor/tsx and exit 0 after `pnpm install --frozen-lockfile`; `file:` did the same.
  const SPECIFIER = (entry: string) => new RegExp(`^a package manifest dependency whose name is not shown to install the same registry package by a plain version range \\(${entry.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\): `);
  const devDep = (name: string, spec: unknown) => manifestWith((pkg) => void ((pkg.devDependencies as Record<string, unknown>)[name] = spec));
  // 516-S1-1, structural and timer-free: a pattern that can match whitespace, run over a whole range, can take the
  // whitespace around `||` two ways and backtrack exponentially. The range check splits the text before any pattern sees
  // it, so no such pattern is handed the specifier or its alias range. Such a pattern is refused here before it runs; the
  // count of patterns that did see the range shows the spy sees `test` calls (the tarball-name check reads the whole range).
  it("runs no pattern that can match whitespace over a whole specifier or alias range, bare or inside an alias (516-S1-1)", () => {
    const hostile = `${" ||".repeat(85)}!`;
    const exec = RegExp.prototype.exec;
    const seen: string[] = [];
    let calls = 0;
    const spy = vi.spyOn(RegExp.prototype, "exec").mockImplementation(function (this: RegExp, input: string) {
      if (input === hostile) calls++;
      if (input === hostile &&(this.source.includes("\\s") || this.source.includes(" "))) {
        seen.push(this.source);
        throw new Error("a whitespace pattern was run over the whole range");
      }
      return exec.call(this, input);
    });
    const results = [] as unknown[];
    try {
      for (const [name, spec] of [["tsx", hostile], ["next-auth-v5", `npm:next-auth@${hostile}`]] as const) {
        results.push(answerOf(diffOf("package.json", "+x"), withFiles({ "package.json": devDep(name, spec) })).tier);
      }
    } finally {
      spy.mockRestore();
    }
    expect(seen).toEqual([]);
    expect(calls).toBeGreaterThanOrEqual(2);
    expect(results).toEqual(["high", "high"]);
  });
  it.each([
    ["tsx linked to a tracked directory", devDep("tsx", "link:./vendor/tsx"), "`devDependencies.tsx`: \"link:./vendor/tsx\""],
    ["tsx copied from a tracked directory", devDep("tsx", "file:./vendor/tsx"), "`devDependencies.tsx`: \"file:./vendor/tsx\""],
    ["tsx as a bare relative path", devDep("tsx", "./vendor/tsx"), "`devDependencies.tsx`: \"./vendor/tsx\""],
    ["tsx through yarn's portal protocol", devDep("tsx", "portal:./vendor/tsx"), "`devDependencies.tsx`: \"portal:./vendor/tsx\""],
    ["tsx as a workspace package", devDep("tsx", "workspace:*"), "`devDependencies.tsx`: \"workspace:*\""],
    ["tsx from a catalog", devDep("tsx", "catalog:"), "`devDependencies.tsx`: \"catalog:\""],
    ["tsx from a git URL", devDep("tsx", "git+https://example.invalid/tsx.git#v4.20.0"), "`devDependencies.tsx`: \"git+https://example.invalid/tsx.git#v4.20.0\""],
    ["tsx from a hosted-git shorthand", devDep("tsx", "zz-owner/tsx#main"), "`devDependencies.tsx`: \"zz-owner/tsx#main\""],
    ["tsx from a tarball URL", devDep("tsx", "https://example.invalid/tsx-4.20.0.tgz"), "`devDependencies.tsx`: \"https://example.invalid/tsx-4.20.0.tgz\""],
    ["tsx from a committed tarball", devDep("tsx", "vendor/tsx-4.20.0.tgz"), "`devDependencies.tsx`: \"vendor/tsx-4.20.0.tgz\""],
    ["tsx at a pre-release whose name ends in a tarball extension", devDep("tsx", "4.20.0-zz.tgz"), "`devDependencies.tsx`: \"4.20.0-zz.tgz\""],
    ["tsx at a dist-tag", devDep("tsx", "latest"), "`devDependencies.tsx`: \"latest\""],
    ["tsx from JSR", devDep("tsx", "jsr:@zz/tsx@^4.20.0"), "`devDependencies.tsx`: \"jsr:@zz/tsx@^4.20.0\""],
    ["tsx aliased to another package", devDep("tsx", "npm:zz-tsx@^4.20.0"), "`devDependencies.tsx`: \"npm:zz-tsx@^4.20.0\""],
    ["a new alias added", devDep("zz-alias", "npm:zz-other@1.0.0"), "`devDependencies.zz-alias`: \"npm:zz-other@1.0.0\""],
    ["an alias retargeted", devDep("next-auth-v4", "npm:zz-next-auth@4.24.15"), "`devDependencies.next-auth-v4`: \"npm:zz-next-auth@4.24.15\""],
    ["an alias given a tag", devDep("next-auth-v4", "npm:next-auth@latest"), "`devDependencies.next-auth-v4`: \"npm:next-auth@latest\""],
    ["a node runtime added as a dependency", devDep("node", "runtime:20.0.0"), "`devDependencies.node`: \"runtime:20.0.0\""],
    ["the linked verify-guard dependency pointed at a git ref", devDep("@harvieux/verify-guard", "git+https://gitlab.com/harvieux-enterprises-group/ci-infrastructure.git#v1.0.2"), "`devDependencies.@harvieux/verify-guard`: \"git+https://gitlab.com/harvieux-enterprises-group/ci-infrastructure.git#v1.0.2\""],
    ["a specifier that is not a string", devDep("tsx", { path: "./vendor/tsx" }), "`devDependencies.tsx`: {\"path\":\"./vendor/tsx\"}"],
    ["a runtime dependency linked", manifestWith((pkg) => void ((pkg.dependencies as Record<string, string>).postcss = "link:./vendor/postcss")), "`dependencies.postcss`: \"link:./vendor/postcss\""],
    ["an optional dependency linked", manifestWith((pkg) => void (pkg.optionalDependencies = { zz: "file:./vendor/zz" })), "`optionalDependencies.zz`: \"file:./vendor/zz\""],
    ["a peer dependency linked", manifestWith((pkg) => void (pkg.peerDependencies = { zz: "link:./vendor/zz" })), "`peerDependencies.zz`: \"link:./vendor/zz\""],
    ["devDependencies made an array", manifestWith((pkg) => void ((pkg as Record<string, unknown>).devDependencies = ["tsx"])), "`devDependencies` is not one object of names to specifiers at the base or the head"],
    // 516-R1-1, read as an alias pointed at a different package under the operator ruling of 2026-12-09: pnpm then resolves
    // the registry package with the alias's own name, which the pentest tests import and nobody has registered.
    ["an alias removed for a plain version", devDep("next-auth-v5", "5.0.0"), "`devDependencies.next-auth-v5`: \"5.0.0\""],
    ["a scoped alias removed for a plain range", devDep("supabase-ssr-0-3", "^0.3.1"), "`devDependencies.supabase-ssr-0-3`: \"^0.3.1\""],
    // 516-S1-1: the shape that made one regular expression backtrack exponentially, at the 256-character cap, bare and
    // inside an alias. With that expression this row did not finish (the security review measured 14.7 s at 79 characters).
    ["a 256-character run of empty or-ranges that ends in a character no range takes", devDep("tsx", `${" ||".repeat(85)}!`), `\`devDependencies.tsx\`: ${JSON.stringify(`${" ||".repeat(85)}!`)}`],
    ["the same run inside an npm: alias", devDep("next-auth-v5", `npm:next-auth@${" ||".repeat(85)}!`), `\`devDependencies.next-auth-v5\`: ${JSON.stringify(`npm:next-auth@${" ||".repeat(85)}!`)}`],
    // The reviewers' rejected forms (516 round 1), each a non-registry or malformed specifier.
    ["an or-range with a file part", devDep("tsx", "1.2.3 || file:./x"), "`devDependencies.tsx`: \"1.2.3 || file:./x\""],
    ["an upper-case link protocol", devDep("tsx", "LINK:./vendor/tsx"), "`devDependencies.tsx`: \"LINK:./vendor/tsx\""],
    ["a home-relative path", devDep("tsx", "~/vendor/tsx"), "`devDependencies.tsx`: \"~/vendor/tsx\""],
    ["an absolute path", devDep("tsx", "/vendor/tsx"), "`devDependencies.tsx`: \"/vendor/tsx\""],
    ["a drive-letter path", devDep("tsx", "C:vendor"), "`devDependencies.tsx`: \"C:vendor\""],
    ["an upper-case tarball extension", devDep("tsx", "4.20.0-a.TGZ"), "`devDependencies.tsx`: \"4.20.0-a.TGZ\""],
    ["a four-part version", devDep("tsx", "1.2.3.4"), "`devDependencies.tsx`: \"1.2.3.4\""],
    ["a range with a word after it", devDep("tsx", "^1.2.3 foo"), "`devDependencies.tsx`: \"^1.2.3 foo\""],
    ["two hyphens", devDep("tsx", "1 - 2 - 3"), "`devDependencies.tsx`: \"1 - 2 - 3\""],
    ["an operator followed by another operator", devDep("tsx", "< =1.2.3"), "`devDependencies.tsx`: \"< =1.2.3\""],
    ["an alias with no package name", devDep("tsx", "npm:^4.20.0"), "`devDependencies.tsx`: \"npm:^4.20.0\""],
    ["an alias with a second @", devDep("next-auth-v5", "npm:next-auth@5.0.0@evil"), "`devDependencies.next-auth-v5`: \"npm:next-auth@5.0.0@evil\""],
  ] as const)("rates a package.json change, %s, High with the security pass (GitLab #2705)", (_label, text, entry) => {
    const result = answerOf(diffOf("package.json", '+    "tsx": "link:./vendor/tsx",'), withFiles({ "package.json": text }));
    expect(result).toMatchObject({ tier: "high", reviews: SECURITY, securityPass: true, operatorSignoff: "not-required", paths: [{ path: "package.json", tier: "high", reason: expect.stringMatching(new RegExp(`^security pass: ${SPECIFIER(entry).source.slice(1)}`)) }] });
    expect(result.matches).toEqual([{ path: "package.json", reason: expect.stringMatching(SPECIFIER(entry)) }]);
  });

  it("names both reasons when one manifest change touches scripts and links a dependency", () => {
    const text = manifestWith((pkg) => {
      pkg.scripts.postinstall = "node zz.mjs";
      pkg.devDependencies.tsx = "link:./vendor/tsx";
    });
    const [match] = answerOf(diffOf("package.json", "+x"), withFiles({ "package.json": text })).matches;
    expect(match?.reason).toMatch(MANIFEST("changes `scripts`"));
    expect(match?.reason).toContain('; and a package manifest dependency whose name is not shown to install the same registry package by a plain version range (`devDependencies.tsx`: "link:./vendor/tsx")');
  });

  it("keeps a change that puts a registry range back in place of a link at Medium, and does not re-rate an untouched linked dependency", () => {
    const linkedBase = withFiles({ "package.json": devDep("tsx", "link:./vendor/tsx") });
    expect(answerOf(diffOf("package.json", '+    "tsx": "^4.20.0",'), fsReader, linkedBase)).toMatchObject({ tier: "medium", securityPass: false });
    expect(PKG.devDependencies["@harvieux/verify-guard"]).toMatch(/^link:/);
    expect(answerOf(diffOf("package.json", "+x"), withFiles({ "package.json": devDep("vitest", "^99.0.0") }))).toMatchObject({ tier: "medium", securityPass: false });
  });

  // 516-R1-1: the base alias is read whatever its range, so an alias at a tag, or one whose target is not read, removed for
  // a plain version is High; the same alias given a plain range inside its package stays ordinary.
  it.each([
    ["an alias at a tag removed for a plain version", "npm:next-auth@beta", "5.0.0", "high"],
    ["an alias whose target is not read removed for a plain version", "npm:next-auth", "5.0.0", "high"],
    ["an upper-case alias removed for a plain version", "NPM:next-auth@beta", "5.0.0", "high"],
    ["an alias at a tag given a plain range inside its package", "npm:next-auth@beta", "npm:next-auth@5.0.0", "medium"],
  ] as const)("rates a change from a base alias, %s, by the package the name goes to", (_label, was, now, tier) => {
    const base = withFiles({ "package.json": devDep("next-auth-v5", was) });
    expect(answerOf(diffOf("package.json", "+x"), withFiles({ "package.json": devDep("next-auth-v5", now) }), base)).toMatchObject({ tier, securityPass: tier === "high" });
  });

  // 516-S2-1 and 516-R1-1's cross-section shapes: a name is resolved to the package pnpm installs for it across every
  // specifier section, so a move or a twin in another section that changes that package is High, and one that keeps it
  // is ordinary. The base is this checkout's package.json, whose devDependencies alias next-auth-v5 and supabase-ssr-0-3.
  type Sections = Record<"dependencies" | "devDependencies" | "optionalDependencies" | "peerDependencies", Record<string, unknown> | undefined>;
  const moved = (edit: (pkg: typeof PKG & Partial<Sections>) => void) => manifestWith((pkg) => edit(pkg as typeof PKG & Partial<Sections>));
  const into = (pkg: Partial<Sections>, section: keyof Sections, name: string, spec: string) => void (pkg[section] = { ...(pkg[section] ?? {}), [name]: spec });
  it.each([
    ["next-auth-v5 removed from devDependencies and added to dependencies as a plain version", moved((pkg) => (delete pkg.devDependencies["next-auth-v5"], into(pkg, "dependencies", "next-auth-v5", "5.0.0"))), "`dependencies.next-auth-v5`: \"5.0.0\""],
    ["supabase-ssr-0-3 moved to optionalDependencies as a plain version", moved((pkg) => (delete pkg.devDependencies["supabase-ssr-0-3"], into(pkg, "optionalDependencies", "supabase-ssr-0-3", "0.3.1"))), "`optionalDependencies.supabase-ssr-0-3`: \"0.3.1\""],
    ["supabase-ssr-0-3 moved to peerDependencies as a plain version", moved((pkg) => (delete pkg.devDependencies["supabase-ssr-0-3"], into(pkg, "peerDependencies", "supabase-ssr-0-3", "0.3.1"))), "`peerDependencies.supabase-ssr-0-3`: \"0.3.1\""],
    ["the alias left in devDependencies and the same name added plain to dependencies", moved((pkg) => into(pkg, "dependencies", "next-auth-v5", "5.0.0")), "`dependencies.next-auth-v5`: \"5.0.0\""],
    ["the alias left in devDependencies and the same name added plain to optionalDependencies", moved((pkg) => into(pkg, "optionalDependencies", "supabase-ssr-0-3", "0.3.1")), "`optionalDependencies.supabase-ssr-0-3`: \"0.3.1\""],
    ["the alias left in devDependencies and the same name added plain to peerDependencies", moved((pkg) => into(pkg, "peerDependencies", "supabase-ssr-0-3", "^0.3.0")), "`peerDependencies.supabase-ssr-0-3`: \"^0.3.0\""],
    ["the alias moved to dependencies and retargeted", moved((pkg) => (delete pkg.devDependencies["next-auth-v5"], into(pkg, "dependencies", "next-auth-v5", "npm:zz-next-auth@5.0.0"))), "`dependencies.next-auth-v5`: \"npm:zz-next-auth@5.0.0\""],
    ["the alias replaced by a name that differs only in letter case", moved((pkg) => (delete pkg.devDependencies["supabase-ssr-0-3"], into(pkg, "dependencies", "Supabase-SSR-0-3", "0.3.1"))), "`dependencies.Supabase-SSR-0-3`: \"0.3.1\""],
    ["the linked dependency left in place and the same name added as a registry range", moved((pkg) => into(pkg, "dependencies", "@harvieux/verify-guard", "1.0.2")), "`dependencies.@harvieux/verify-guard`: \"1.0.2\""],
  ] as const)("rates a dependency name moved or doubled across sections, %s, High with the security pass (516-S2-1)", (_label, text, entry) => {
    const result = answerOf(diffOf("package.json", "+x"), withFiles({ "package.json": text }));
    expect(result).toMatchObject({ tier: "high", securityPass: true, paths: [{ path: "package.json", tier: "high" }] });
    expect(result.matches[0]?.reason).toMatch(/^a package manifest dependency whose name is not shown to install the same registry package by a plain version range \(/);
    expect(result.matches[0]?.reason).toContain(entry);
  });

  it.each([
    ["an alias moved unchanged to dependencies", moved((pkg) => (delete pkg.devDependencies["next-auth-v5"], into(pkg, "dependencies", "next-auth-v5", PKG.devDependencies["next-auth-v5"]!)))],
    ["an alias moved to optionalDependencies and bumped within its package", moved((pkg) => (delete pkg.devDependencies["supabase-ssr-0-3"], into(pkg, "optionalDependencies", "supabase-ssr-0-3", "npm:@supabase/ssr@0.3.1")))],
    ["an alias given a twin of the same package in dependencies", moved((pkg) => into(pkg, "dependencies", "next-auth-v5", "npm:next-auth@5.0.0"))],
    ["a plain devDependency moved to dependencies and bumped", moved((pkg) => (delete pkg.devDependencies.tsx, into(pkg, "dependencies", "tsx", "^4.21.0")))],
    ["a plain devDependency given a peer range of itself", moved((pkg) => into(pkg, "peerDependencies", "tsx", "^4.0.0"))],
  ] as const)("keeps a dependency name moved or doubled across sections that installs the same package, %s, at Medium (516-S2-1)", (_label, text) => {
    expect(answerOf(diffOf("package.json", "+x"), withFiles({ "package.json": text }))).toMatchObject({ tier: "medium", securityPass: false, paths: [{ path: "package.json", tier: "medium", reason: "no Low or High rule matched (the default)" }] });
  });

  // 516-S2-1, generated: names x sections x specifier kinds at the base and the head, thousands of names in one manifest so
  // the per-name verdicts share one run, read in two orders. The expectation is written from what pnpm installs, not from
  // the rule's code: pnpm 11.1.3 takes a name from optionalDependencies, then dependencies, then devDependencies, then
  // peerDependencies (MEASURED by the 516 round-2 executor with `pnpm install --lockfile-only`). A name whose installed
  // package changes, or that a non-registry head entry decides, must be High; a name is ordinary only when every head entry
  // is a registry range of one package and every base entry was that package too.
  it("rates each name of a generated manifest by the package it installs across sections, in two orders (516-S2-1)", () => {
    const SECTIONS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] as const;
    const RANK = ["optionalDependencies", "dependencies", "devDependencies", "peerDependencies"] as const;
    const KINDS = ["plain", "plain2", "aliasA", "aliasA2", "aliasB", "self", "link"] as const;
    type Kind = (typeof KINDS)[number];
    type Side = Partial<Record<(typeof SECTIONS)[number], Kind>>;
    const specOf = (kind: Kind, name: string): string => ({ plain: "1.0.0", plain2: "^2.0.0", aliasA: "npm:zz-pkg-a@1.0.0", aliasA2: "npm:zz-pkg-a@2.0.0", aliasB: "npm:@zz/pkg-b@1.0.0", self: `npm:${name}@1.0.0`, link: "link:./vendor/zz" })[kind];
    // The package an entry installs: a link's is not a registry package at the head; at the base it counts as the name,
    // so putting a registry range back in place of a link stays ordinary (GitLab #2705's existing row).
    const packageOf = (kind: Kind, name: string, side: "base" | "head"): string | undefined => (kind === "aliasA" || kind === "aliasA2" ? "zz-pkg-a" : kind === "aliasB" ? "@zz/pkg-b" : kind === "link" && side === "head" ? undefined : name);
    const installed = (entries: Side, name: string, side: "base" | "head"): string | undefined => {
      const winner = RANK.find((section) => entries[section] !== undefined);
      return winner === undefined ? name : packageOf(entries[winner]!, name, side);
    };
    const expectHigh = (name: string, base: Side, head: Side): boolean => {
      if (JSON.stringify(SECTIONS.map((s) => base[s])) === JSON.stringify(SECTIONS.map((s) => head[s]))) return false;
      const headKinds = SECTIONS.flatMap((s) => (head[s] ? [head[s]] : []));
      if (headKinds.length === 0) return false;
      const headPackages = new Set(headKinds.map((kind) => packageOf(kind, name, "head")));
      const baseKinds = SECTIONS.flatMap((s) => (base[s] ? [base[s]] : []));
      const basePackages = new Set(baseKinds.length === 0 ? [name] : baseKinds.map((kind) => packageOf(kind, name, "base")));
      const ordinary = !headPackages.has(undefined) && headPackages.size === 1 && basePackages.size === 1 && [...headPackages][0] === [...basePackages][0];
      // The pnpm view: a change of the installed package can never be ordinary.
      if (ordinary) expect(installed(head, name, "head"), name).toBe(installed(base, name, "base"));
      return !ordinary;
    };
    const states = (pair: readonly (typeof SECTIONS)[number][]): Side[] => {
      const out: Side[] = [{}];
      for (const section of pair) out.splice(0, out.length, ...out.flatMap((side) => [side, ...KINDS.map((kind) => ({ ...side, [section]: kind }))]));
      return out;
    };
    const cases: { name: string; base: Side; head: Side }[] = [];
    for (const pair of [["devDependencies", "dependencies"], ["devDependencies", "optionalDependencies"], ["dependencies", "peerDependencies"]] as const) {
      for (const base of states(pair)) for (const head of states(pair)) cases.push({ name: `zz-d${cases.length}`, base, head });
    }
    let seed = 2516;
    const pick = (n: number): number => ((seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) % n);
    const random = (): Side => Object.fromEntries(SECTIONS.flatMap((s) => (pick(3) === 0 ? [] : [[s, KINDS[pick(KINDS.length)]!]])));
    for (let i = 0; i < 1500; i++) cases.push({ name: `zz-d${cases.length}`, base: random(), head: random() });
    const expected = new Set(cases.filter((c) => expectHigh(c.name, c.base, c.head)).map((c) => c.name));
    expect(expected.size).toBeGreaterThan(1000);
    expect(cases.length - expected.size).toBeGreaterThan(500);
    const manifest = (picked: typeof cases, side: "base" | "head", reversed: boolean): string => {
      const pkg = structuredClone(PKG) as typeof PKG & Partial<Sections>;
      const order = reversed ? [...picked].reverse() : picked;
      for (const section of reversed ? [...SECTIONS].reverse() : SECTIONS) {
        const entries: Record<string, string> = { ...((pkg[section] ?? {}) as Record<string, string>) };
        for (const c of order) if (c[side][section]) entries[c.name] = specOf(c[side][section]!, c.name);
        pkg[section] = entries;
      }
      return `${JSON.stringify(pkg, null, 2)}\n`;
    };
    const flagged = (reason: string | undefined): Set<string> => new Set([...(reason ?? "").matchAll(/`(?:dependencies|devDependencies|optionalDependencies|peerDependencies)\.([^`]+)`/g)].map((m) => m[1]!));
    for (const reversed of [false, true]) {
      const all = answerOf(diffOf("package.json", "+x"), withFiles({ "package.json": manifest(cases, "head", reversed) }), withFiles({ "package.json": manifest(cases, "base", !reversed) }));
      expect(all).toMatchObject({ tier: "high", securityPass: true });
      const got = flagged(all.matches[0]?.reason);
      expect([...got].filter((name) => !expected.has(name)), "rated High but installs the same package").toEqual([]);
      expect([...expected].filter((name) => !got.has(name)), "installs another package but not rated High").toEqual([]);
      // Never below main: main rates a change to dependencies alone Medium, and so does this rule when every name is ordinary.
      const ordinary = cases.filter((c) => !expected.has(c.name));
      const quiet = answerOf(diffOf("package.json", "+x"), withFiles({ "package.json": manifest(ordinary, "head", reversed) }), withFiles({ "package.json": manifest(ordinary, "base", !reversed) }));
      expect(quiet).toMatchObject({ tier: "medium", paths: [{ path: "package.json", tier: "medium", reason: "no Low or High rule matched (the default)" }] });
    }
  });

  // 516-S2-2: the CLI's commit reader answers `linked` through underLink. A path built from a routing configuration's text
  // is looked up at most once per `/` within the longest link's length, never once per segment with its whole prefix.
  it("looks a path up against the tree's links at most once per `/` within the longest link, however long the path (516-S2-2)", () => {
    const links = new Set(["vendor/zz-link", "a/b"]);
    const longest = Math.max(...[...links].map((link) => link.length));
    const byDefinition = (path: string): boolean => path.split("/").some((_, i, parts) => links.has(parts.slice(0, i + 1).join("/")));
    for (const path of ["vendor/zz-link", "vendor/zz-link/x.ts", "vendor/zz", "vendor/zz-link2", "a/b", "a/b/c", "a/bc", "a/b/", "/a/b", "a//b", "", "a", "zz/vendor/zz-link"]) expect(underLink(path, links, longest), path).toBe(byDefinition(path));
    const looked: string[] = [];
    const counting = { has: (key: string) => (looked.push(key), links.has(key)) } as unknown as ReadonlySet<string>;
    expect(underLink(`${"a/".repeat(5000)}x.ts`, counting, longest)).toBe(false);
    expect(underLink(`${"a/".repeat(5000)}x.ts`, links, longest)).toBe(byDefinition(`${"a/".repeat(5000)}x.ts`));
    expect(looked.length).toBeLessThanOrEqual(longest + 1);
    expect(looked.filter((key) => key.length > longest)).toEqual([]);
  });

  // 516-S3-1: an MR can list many spellings of one dependency name, which the rule groups under one folded key. Both
  // rows count operations rather than time: array iteration steps (a copy of the group per entry is quadratic) and the
  // arguments one push receives (spreading a group into one call throws a RangeError once it is large: MEASURED at 130,000
  // arguments, Node 24.19).
  const caseVariants = (count: number): TreeReader => {
    const pkg = structuredClone(PKG);
    for (let i = 0; i < count; i++) pkg.devDependencies[Array.from({ length: 20 }, (_, bit) => ((i >> bit) & 1 ? "Z" : "z")).join("")] = "1.0.0";
    return withFiles({ "package.json": `${JSON.stringify(pkg, null, 2)}\n` });
  };
  const rateVariants = (count: number) => answerOf(diffOf("package.json", "+x"), caseVariants(count));

  it("groups many spellings of one dependency name in steps that grow linearly with their number (516-S3-1)", () => {
    const iterate = Array.prototype[Symbol.iterator];
    const stepsFor = (count: number): number => {
      let steps = 0;
      Object.defineProperty(Array.prototype, Symbol.iterator, {
        configurable: true,
        writable: true,
        value(this: unknown[]) {
          const inner = iterate.call(this);
          return { next: () => (steps++, inner.next()), [Symbol.iterator]() { return this; } };
        },
      });
      try {
        expect(rateVariants(count)).toMatchObject({ tier: "high", securityPass: true });
      } finally {
        Object.defineProperty(Array.prototype, Symbol.iterator, { configurable: true, writable: true, value: iterate });
      }
      return steps;
    };
    // The rest of the answer costs the same at both sizes, so the difference is what 1,000 more spellings cost.
    const added = stepsFor(2000) - stepsFor(1000);
    expect(added).toBeGreaterThan(0);
    expect(added).toBeLessThanOrEqual(50 * 1000);
  });

  it("lists every spelling of one dependency name without spreading the group into one call (516-S3-1)", () => {
    const push = Array.prototype.push;
    let widest = 0;
    Array.prototype.push = function (this: unknown[], ...items: unknown[]) {
      widest = Math.max(widest, items.length);
      return push.apply(this, items);
    };
    const answer = (() => {
      try {
        return rateVariants(3000);
      } finally {
        Array.prototype.push = push;
      }
    })();
    expect(answer).toMatchObject({ tier: "high", securityPass: true });
    expect(answer.matches[0]?.reason.match(/`devDependencies\.[zZ]{20}`/g)?.length).toBe(3000);
    expect(widest).toBeLessThan(3000);
  });

  it("rates a link specifier High in each of several manifests of one diff, in both orders, and leaves the registry bump beside them Medium", () => {
    const site = siteWith((pkg) => void (pkg.dependencies.next = "link:../vendor/next"));
    const siteBump = siteWith((pkg) => void (pkg.dependencies.next = "^99.0.0"));
    for (const [rootText, siteText, expected] of [[devDep("tsx", "link:./vendor/tsx"), siteBump, { "package.json": "high", "site/package.json": "medium" }], [devDep("tsx", "^99.0.0"), site, { "package.json": "medium", "site/package.json": "high" }]] as const) {
      for (const order of [(p: string[]) => p, (p: string[]) => [...p].reverse()]) {
        const diff = order([diffOf("package.json", "+x"), diffOf("site/package.json", "+x")]).join("");
        const result = answerOf(diff, withFiles({ "package.json": rootText, "site/package.json": siteText }));
        expect(Object.fromEntries(result.paths.map((p) => [p.path, p.tier]))).toEqual(expected);
      }
    }
  });

  it("rates a packageManager change High when the base side is a pre-release, even to a release of its major", () => {
    const preBase = withFiles({ "package.json": manifestWith((pkg) => void (pkg.packageManager = "pnpm@11.0.0-dev.1001")) });
    expect(answerOf(diffOf("package.json", '+  "packageManager": "pnpm@11.1.3",'), fsReader, preBase)).toMatchObject({ tier: "high", matches: [{ path: "package.json", reason: expect.stringMatching(MANIFEST("changes `packageManager`")) }] });
  });

  it("rates a packageManager added to a manifest that had none High, and one compared against a base value it cannot parse", () => {
    const without = withFiles({ "package.json": manifestWith((pkg) => void delete pkg.packageManager) });
    expect(answerOf(diffOf("package.json", '+  "packageManager": "pnpm@11.1.3",'), fsReader, without)).toMatchObject({ tier: "high", matches: [{ path: "package.json", reason: expect.stringMatching(MANIFEST("changes `packageManager`")) }] });
    const garbled = withFiles({ "package.json": manifestWith((pkg) => void (pkg.packageManager = "pnpm@11")) });
    expect(answerOf(diffOf("package.json", '+  "packageManager": "pnpm@11.1.3",'), fsReader, garbled)).toMatchObject({ tier: "high", matches: [{ path: "package.json", reason: expect.stringMatching(MANIFEST("changes `packageManager`")) }] });
  });

  // Criterion 2 of the scripts case: the operator rulings of 2026-07-27 and 2026-10-27 keep a dependency change ordinary.
  it.each([
    ["a devDependency added", manifestWith((pkg) => void (pkg.devDependencies["zz-dep"] = "^1.0.0"))],
    ["a devDependency bumped", manifestWith((pkg) => void (pkg.devDependencies.vitest = "^99.0.0"))],
    ["a dependency removed", manifestWith((pkg) => void delete (pkg.dependencies as Record<string, string>)[Object.keys(pkg.dependencies as object)[0]!])],
    ["the version and engines bumped", manifestWith((pkg) => Object.assign(pkg, { version: "9.9.9", engines: { node: ">=99" } }))],
    // Operator ruling 2026-12-08: a pnpm bump within one major keeps its rating, with or without corepack's hash suffix.
    ["packageManager bumped within pnpm 11", manifestWith((pkg) => void (pkg.packageManager = "pnpm@11.18.0"))],
    ["packageManager bumped within pnpm 11 with corepack's hash", manifestWith((pkg) => void (pkg.packageManager = `pnpm@11.18.0+sha512.${"ab".repeat(64)}`))],
    ["the keys reordered, scripts untouched", `${JSON.stringify(Object.fromEntries(Object.entries(PKG).reverse()), null, 2)}\n`],
    // GitLab #2715, criterion 2: only `engines.runtime` swaps the Node (engines.node only warned, engines.pnpm only refused).
    ["engines.pnpm added", manifestWith((pkg) => void (pkg.engines = { ...(pkg.engines as object), pnpm: ">=11" }))],
    ["engines.node narrowed and engines.pnpm added", manifestWith((pkg) => void (pkg.engines = { node: ">=24.19", pnpm: "11.x" }))],
    // GitLab #2705: every plain node-semver range shape stays ordinary, and so does a bump inside an existing alias.
    ["a devDependency pinned exactly", manifestWith((pkg) => void (pkg.devDependencies.tsx = "4.23.15"))],
    ["a devDependency given an or-range, a hyphen range and an x-range", manifestWith((pkg) => Object.assign(pkg.devDependencies, { tsx: "^4.20.0 || ^5.0.0", yaml: "2.9.0 - 2.10.0", vitest: "3.x" }))],
    ["a devDependency given comparators, a tilde and a star", manifestWith((pkg) => Object.assign(pkg.devDependencies, { tsx: ">=4.20.0 <5", yaml: "~2.9.1", knip: "*" }))],
    ["a devDependency moved to a pre-release", manifestWith((pkg) => void (pkg.devDependencies.typescript = "6.0.0-beta.1"))],
    ["an alias bumped within its package", manifestWith((pkg) => void (pkg.devDependencies["next-auth-v5"] = "npm:next-auth@5.0.0"))],
    ["a scoped alias bumped within its package", manifestWith((pkg) => void (pkg.devDependencies["supabase-ssr-0-3"] = "npm:@supabase/ssr@0.3.1"))],
    // 516-S1-1: the range forms the round-0 expression took and the reviewers measured as registry ranges stay ordinary
    // under the linear check (a 1,040,266-sample comparison of the two agreed on every one).
    ["a devDependency given the any-version empty range", manifestWith((pkg) => void (pkg.devDependencies.tsx = ""))],
    ["a devDependency given a v-prefixed version and an upper-case X-range", manifestWith((pkg) => Object.assign(pkg.devDependencies, { tsx: "v4.20.0", yaml: "2.X" }))],
    ["a devDependency given operators followed by a space", manifestWith((pkg) => Object.assign(pkg.devDependencies, { tsx: ">= 4.20.0 < 5", yaml: "~> 2.9" }))],
    ["a devDependency given build metadata and a trailing empty or-range", manifestWith((pkg) => Object.assign(pkg.devDependencies, { tsx: "4.20.0+build.1", yaml: "2.9.1 || " }))],
    ["a devDependency given a range with leading no-break space and a trailing newline", manifestWith((pkg) => Object.assign(pkg.devDependencies, { tsx: " 4.20.0", yaml: "2.9.1\n" }))],
    ["a devDependency given a pre-release that only looks like a tarball name", manifestWith((pkg) => void (pkg.devDependencies.tsx = "4.20.0-a.tar-gz"))],
    ["a devDependency given two hyphen ranges", manifestWith((pkg) => void (pkg.devDependencies.tsx = "4.20.0 - 4.21.0 || 4.22.0 - 4.23.0"))],
  ])("keeps a package.json change that is dependencies or versions only, %s, at Medium", (_label, text) => {
    expect(text).not.toBe(read("package.json"));
    const result = answerOf(diffOf("package.json", '+    "zz-dep": "^1.0.0",'), withFiles({ "package.json": text }));
    expect(result).toMatchObject({ tier: "medium", reviews: ["acceptance"], securityPass: false, paths: [{ path: "package.json", tier: "medium", reason: "no Low or High rule matched (the default)" }] });
  });

  // Fail closed: a manifest whose base and head do not compare key by key.
  const dupScripts = read("package.json").replace('"scripts": {', '"scripts": { "verify": "true" },\n  "scripts": {');
  it.each([
    ["deleted", [`diff --git a/package.json b/package.json`, "deleted file mode 100644", "--- a/package.json", "+++ /dev/null", "@@ -1 +0,0 @@", "-{", ""].join("\n"), withFiles({ "package.json": undefined }), fsReader, "deleted"],
    ["added", diffOf("tools/zz-pkg/package.json", "+{}"), withFiles({ "tools/zz-pkg/package.json": "{}\n" }), fsReader, "added"],
    ["renamed", renameOf("package.json", "tools/package.json"), withFiles({ "package.json": undefined, "tools/package.json": read("package.json") }), fsReader, "renamed from `package.json`"],
    ["a symbolic link at the head", diffOf("package.json", "+x"), withFiles({}, ["package.json"]), fsReader, "a symbolic link, or under one, at the base or the head"],
    ["a symbolic link at the base", diffOf("package.json", "+x"), fsReader, withFiles({}, ["package.json"]), "a symbolic link, or under one, at the base or the head"],
    ["unparseable", diffOf("package.json", "+x"), withFiles({ "package.json": "{ not json" }), fsReader, "does not parse as one JSON object with unique keys at the base or the head, so what changed is not known"],
    ["a repeated scripts key whose last copy is the base's", diffOf("package.json", "+x"), withFiles({ "package.json": dupScripts }), fsReader, "does not parse as one JSON object with unique keys at the base or the head, so what changed is not known"],
  ] as const)("rates a package.json that is %s High with the security pass", (_label, diff, head, base, detail) => {
    if (_label.startsWith("a repeated")) expect((JSON.parse(dupScripts) as typeof PKG).scripts).toEqual(PKG.scripts);
    const result = answerOf(diff, head, base);
    expect(result).toMatchObject({ tier: "high", securityPass: true });
    expect(result.matches[0]).toEqual({ path: expect.stringMatching(/package\.json$/), reason: expect.stringMatching(MANIFEST(detail)) });
  });

  it("rates a package.json change High when no base was compared, as riskTier is called without reviewAnswer", () => {
    expect(tierOf(diffOf("package.json", '+    "zz-dep": "^1.0.0",'))).toMatchObject({ tier: "high", paths: [{ path: "package.json", reason: expect.stringMatching(new RegExp(`^security pass: ${MANIFEST("the change was not compared with the manifest at the MR's base").source.slice(1)}`)) }] });
  });

  // Several manifests in one run, in both orders: each is compared on its own, so no verdict carries to another file.
  const SITE = JSON.parse(read("site/package.json")) as { scripts: Record<string, string>; dependencies: Record<string, string> };
  const siteWith = (edit: (pkg: typeof SITE) => void): string => {
    const copy = structuredClone(SITE);
    edit(copy);
    return `${JSON.stringify(copy, null, 2)}\n`;
  };
  const FIXTURE = "targets/calibration/zz-app/package.json";
  it.each([
    ["the root first", (parts: string[]) => parts],
    ["the root last", (parts: string[]) => [...parts].reverse()],
  ])("keeps each manifest's own answer when several share one diff, %s", (_label, order) => {
    const base = withFiles({ [FIXTURE]: '{ "scripts": { "test": "vitest" } }\n' });
    const head = withFiles({ "package.json": STEERED, "site/package.json": siteWith((pkg) => void (pkg.dependencies.next = "^99.0.0")), [FIXTURE]: '{ "scripts": { "test": "true" } }\n', "MODULES.md": "prose\n" });
    const diff = order([diffOf("package.json", STEER_LINE), diffOf("site/package.json", '+    "next": "^99.0.0",'), diffOf(FIXTURE, '+    "test": "true"'), diffOf("MODULES.md", "+prose")]).join("");
    const result = answerOf(diff, head, base);
    expect(Object.fromEntries(result.paths.map((p) => [p.path, p.tier]))).toEqual({ "package.json": "high", "site/package.json": "medium", [FIXTURE]: "medium", "MODULES.md": "low" });
    expect(result.matches.map((m) => m.path)).toEqual(["package.json"]);
    // The workspace member's scripts are read the same way.
    const siteScripts = withFiles({ "site/package.json": siteWith((pkg) => void (pkg.scripts.postinstall = "node zz.mjs")) });
    expect(answerOf(order([diffOf("site/package.json", "+x"), diffOf("package.json", "+x")]).join(""), siteScripts)).toMatchObject({ tier: "high", matches: [{ path: "site/package.json", reason: expect.stringMatching(MANIFEST("changes `scripts`")) }] });
  });
});

// GitLab #2717 (operator ruling 2026-12-09): a pnpm-lock.yaml line that points a dependency at a local or other
// non-registry source is High; a registry version change stays ordinary. MEASURED on the issue: package.json untouched,
// one importer line changed to `version: link:vendor/tsx`, and `CI=true pnpm install --frozen-lockfile` linked the MR's
// vendor/tsx, which tools/harvey-tsx ran. Each row edits a small lockfile of the shapes pnpm 11 writes, and every row's
// body is its own: a High row is a form the rule must not read as a registry resolution, a Medium row one it must.
describe("a pnpm lockfile entry that is not a registry resolution (GitLab #2717)", () => {
  const SECURITY = ["defect", "security", "acceptance"];
  const withFiles = (files: Readonly<Record<string, string | undefined>>, links: readonly string[] = []): TreeReader => ({
    read: (path) => (path in files ? files[path] : fsReader.read(path)),
    list: fsReader.list,
    linked: (path) => linkedIn(new Set(links))(path) || fsReader.linked(path),
  });
  const answerOf = (diff: string, head: TreeReader, base: TreeReader = fsReader) => reviewAnswer(parseUnifiedDiff(diff), [{ label: "the base", reader: base }], { label: "the head", reader: head }, isFocusedLocalVerificationPath);
  const LOCKFILE_REASON = /^a pnpm lockfile change not shown to resolve every dependency it adds or changes from the registry by name and exact version \(/;
  const GIT = "5".repeat(40);
  const LOCK = [
    "lockfileVersion: '9.0'",
    "",
    "settings:",
    "  autoInstallPeers: true",
    "  excludeLinksFromLockfile: false",
    "",
    "importers:",
    "",
    "  .:",
    "    devDependencies:",
    "      '@harvieux/verify-guard':",
    "        specifier: git+https://example.invalid/verify-guard.git#v1.0.1",
    `        version: git+https://example.invalid/verify-guard.git#${GIT}`,
    "      next-auth-v4:",
    "        specifier: npm:next-auth@4.24.15",
    "        version: next-auth@4.24.15(react@19.3.1)",
    "      tsx:",
    "        specifier: ^4.20.0",
    "        version: 4.23.15",
    "",
    "  site:",
    "    dependencies:",
    "      zz-local:",
    "        specifier: link:../vendor/zz-local",
    "        version: link:../vendor/zz-local",
    "",
    "packages:",
    "",
    `  '@harvieux/verify-guard@git+https://example.invalid/verify-guard.git#${GIT}':`,
    `    resolution: {commit: ${GIT}, repo: https://example.invalid/verify-guard.git, type: git}`,
    "    version: 1.0.1",
    "",
    "  '@isaacs/cliui@8.0.2':",
    "    resolution: {integrity: sha512-CCCC}",
    "    engines: {node: '>=12'}",
    "",
    "  esbuild@0.25.0:",
    "    resolution: {integrity: sha512-EEEE}",
    "    engines: {node: '>=18'}",
    "    hasBin: true",
    "",
    "  next-auth@4.24.15:",
    "    resolution: {integrity: sha512-NNNN}",
    "    peerDependencies:",
    "      react: ^17 || ^18 || ^19",
    "",
    "  react@19.3.1:",
    "    resolution: {integrity: sha512-RRRR}",
    "",
    "  string-width@4.2.3:",
    "    resolution: {integrity: sha512-SSSS}",
    "",
    "  tsx@4.23.15:",
    "    resolution: {integrity: sha512-TTTT}",
    "    engines: {node: '>=18.0.0'}",
    "    hasBin: true",
    "",
    "snapshots:",
    "",
    `  '@harvieux/verify-guard@git+https://example.invalid/verify-guard.git#${GIT}': {}`,
    "",
    "  '@isaacs/cliui@8.0.2':",
    "    dependencies:",
    "      string-width-cjs: string-width@4.2.3",
    "",
    "  esbuild@0.25.0:",
    "    optional: true",
    "",
    "  next-auth@4.24.15(react@19.3.1):",
    "    dependencies:",
    "      react: 19.3.1",
    "",
    "  react@19.3.1: {}",
    "",
    "  string-width@4.2.3: {}",
    "",
    "  tsx@4.23.15:",
    "    dependencies:",
    "      esbuild: 0.25.0",
    "    transitivePeerDependencies:",
    "      - supports-color",
    "",
  ].join("\n");
  type Edit = readonly [string, string];
  /** LOCK with each edit applied; an edit whose text LOCK does not hold throws, so no row is vacuous. */
  const lockWith = (...edits: readonly Edit[]): string => edits.reduce((text, [from, to]) => {
    if (!text.includes(from)) throw new Error(`the lockfile fixture holds no ${JSON.stringify(from)}`);
    return text.split(from).join(to);
  }, LOCK);
  const IMPORTER_TSX = "        version: 4.23.15";
  const PACKAGE_TSX = "  tsx@4.23.15:\n    resolution: {integrity: sha512-TTTT}";
  const SNAPSHOT_TSX = "  tsx@4.23.15:\n    dependencies:";
  // What Renovate's bump of tsx writes: the importer's version, a new package key with its integrity, a new snapshot key.
  const BUMP: readonly Edit[] = [[IMPORTER_TSX, "        version: 4.23.16"], [PACKAGE_TSX, "  tsx@4.23.16:\n    resolution: {integrity: sha512-UUUU}"], [SNAPSHOT_TSX, "  tsx@4.23.16:\n    dependencies:"]];
  const rated = (head: string, base: string = LOCK, path = "pnpm-lock.yaml") => answerOf(diffOf(path, "+x"), withFiles({ [path]: head }), withFiles({ [path]: base }));

  it("holds a fixture the rule reads as plain: the lockfile against itself changes nothing, and Renovate's bump of it is Medium", () => {
    expect(rated(LOCK)).toMatchObject({ tier: "medium", securityPass: false });
    expect(rated(lockWith(...BUMP))).toMatchObject({ tier: "medium", reviews: ["acceptance"], securityPass: false, paths: [{ path: "pnpm-lock.yaml", tier: "medium", reason: "no Low or High rule matched (the default)" }] });
  });

  const HIGH = [
    // The importer section: the version pnpm installs for a dependency of the project.
    ["the issue's measured line: an importer version linked to a tracked directory", [[IMPORTER_TSX, "        version: link:vendor/tsx"]], '`importers["."].devDependencies.tsx`: {"specifier":"^4.20.0","version":"link:vendor/tsx"}'],
    ["an importer version copied from a directory, with its package entry", [[IMPORTER_TSX, "        version: file:vendor/tsx"], [PACKAGE_TSX, "  tsx@file:vendor/tsx:\n    resolution: {directory: vendor/tsx, type: directory}"]], '`importers["."].devDependencies.tsx`: {"specifier":"^4.20.0","version":"file:vendor/tsx"}'],
    ["an importer version from a git URL", [[IMPORTER_TSX, `        version: git+https://example.invalid/tsx.git#${"a".repeat(40)}`]], '`importers["."].devDependencies.tsx`'],
    ["an importer version from a tarball URL", [[IMPORTER_TSX, "        version: https://example.invalid/tsx/-/tsx-4.23.15.tgz"]], '"version":"https://example.invalid/tsx/-/tsx-4.23.15.tgz"'],
    ["an importer version that is a range, not one version", [[IMPORTER_TSX, "        version: ^4.23.15"]], '"version":"^4.23.15"'],
    ["an importer version whose peer suffix names a directory", [[IMPORTER_TSX, "        version: 4.23.15(zz@file:vendor/zz)"]], '"version":"4.23.15(zz@file:vendor/zz)"'],
    ["an importer version that installs another package under a plain specifier", [[IMPORTER_TSX, "        version: zz-tsx@4.23.15"]], '"version":"zz-tsx@4.23.15"'],
    ["an importer alias retargeted to another package", [["        version: next-auth@4.24.15(react@19.3.1)", "        version: zz-next-auth@4.24.15(react@19.3.1)"]], '`importers["."].devDependencies.next-auth-v4`'],
    ["an importer specifier and version both linked", [["        specifier: ^4.20.0\n        version: 4.23.15", "        specifier: link:vendor/tsx\n        version: link:vendor/tsx"]], '{"specifier":"link:vendor/tsx","version":"link:vendor/tsx"}'],
    ["an importer entry given a field beside its specifier and version", [[IMPORTER_TSX, `${IMPORTER_TSX}\n        injected: true`]], '"injected":true'],
    ["a new importer whose dependency is linked", [["  site:\n", "  tools/zz:\n    dependencies:\n      tsx:\n        specifier: link:../../vendor/tsx\n        version: link:../../vendor/tsx\n\n  site:\n"]], '`importers["tools/zz"].dependencies.tsx`'],
    ["an importer given another setting", [["  site:\n    dependencies:", "  site:\n    publishDirectory: dist\n    dependencies:"]], 'changes `importers["site"].publishDirectory`'],
    ["an importer section that is not one map", [["    dependencies:\n      zz-local:\n        specifier: link:../vendor/zz-local\n        version: link:../vendor/zz-local", "    dependencies: [zz-local]"]], '`importers["site"].dependencies` is not one map'],
    // The packages section: where each package is fetched from.
    ["a package resolution given a tarball beside its integrity", [["{integrity: sha512-TTTT}", "{integrity: sha512-TTTT, tarball: https://example.invalid/tsx-4.23.15.tgz}"]], "`packages.tsx@4.23.15`"],
    ["a package resolution made a tracked directory", [["{integrity: sha512-TTTT}", "{directory: vendor/tsx, type: directory}"]], '`packages.tsx@4.23.15`: {"resolution":{"directory":"vendor/tsx","type":"directory"},"baseResolution":{"integrity":"sha512-TTTT"}}'],
    ["a package resolution made a git repository", [["{integrity: sha512-TTTT}", `{commit: ${"b".repeat(40)}, repo: https://example.invalid/tsx.git, type: git}`]], "`packages.tsx@4.23.15`"],
    ["a package's integrity changed for a version the base already resolved", [["sha512-TTTT", "sha512-ZZZZ"]], '"resolution":{"integrity":"sha512-ZZZZ"},"baseResolution":{"integrity":"sha512-TTTT"}'],
    ["a package entry given a field that is not its own manifest's", [[PACKAGE_TSX, `${PACKAGE_TSX}\n    version: 4.23.15`]], "`packages.tsx@4.23.15`"],
    ["a new package keyed by a directory", [["  react@19.3.1:\n", "  zz@file:vendor/zz:\n    resolution: {directory: vendor/zz, type: directory}\n\n  react@19.3.1:\n"]], "`packages.zz@file:vendor/zz`"],
    // The snapshots section: what each installed package's own dependencies resolve to.
    ["a snapshot dependency linked to a tracked directory", [["      esbuild: 0.25.0", "      esbuild: link:../vendor/esbuild"]], '`snapshots.tsx@4.23.15`: {"dependencies":{"esbuild":"link:../vendor/esbuild"}'],
    ["a snapshot dependency copied from a directory", [["      esbuild: 0.25.0", "      esbuild: file:vendor/esbuild"]], '"esbuild":"file:vendor/esbuild"'],
    ["a snapshot dependency given a new alias", [["      esbuild: 0.25.0", "      esbuild: zz-esbuild@0.25.0"]], '"esbuild":"zz-esbuild@0.25.0"'],
    ["a snapshot alias retargeted", [["      string-width-cjs: string-width@4.2.3", "      string-width-cjs: zz-width@4.2.3"]], "`snapshots.@isaacs/cliui@8.0.2`"],
    ["a snapshot keyed with a patch hash", [[SNAPSHOT_TSX, "  tsx@4.23.15(patch_hash=abc123):\n    dependencies:"]], "`snapshots.tsx@4.23.15(patch_hash=abc123)`"],
    ["a snapshot given a field the rule does not read", [["    optional: true", "    optional: true\n    patched: true"]], "`snapshots.esbuild@0.25.0`"],
    // Outside the three sections: settings pnpm applies to every install.
    ["an override added", [["settings:", "overrides:\n  tsx: link:vendor/tsx\n\nsettings:"]], "changes `overrides`"],
    ["a setting changed", [["excludeLinksFromLockfile: false", "excludeLinksFromLockfile: true"]], "changes `settings`"],
    ["a patched dependency added", [["settings:", "patchedDependencies:\n  tsx:\n    hash: abc123\n    path: patches/tsx.patch\n\nsettings:"]], "changes `patchedDependencies`"],
    ["the lockfile version changed", [["lockfileVersion: '9.0'", "lockfileVersion: '6.0'"]], 'lockfile version "9.0" at the base and "6.0" at the head, where the rule reads only "9.0"'],
    // YAML that pnpm's own reader (js-yaml) may read otherwise, refused whatever it holds.
    ["an anchor and an alias", [["    resolution: {integrity: sha512-EEEE}", "    resolution: &r {integrity: sha512-EEEE}"], ["  react@19.3.1:\n    resolution: {integrity: sha512-RRRR}", "  react@19.3.1:\n    resolution: *r"]], "at the head it uses an anchor, which pnpm's YAML reader may read otherwise"],
    ["a merge key", [[PACKAGE_TSX, `  tsx@4.23.15:\n    <<: {resolution: {tarball: https://example.invalid/tsx.tgz}}\n    resolution: {integrity: sha512-TTTT}`]], "at the head it uses a merge key"],
    ["an explicit tag", [[IMPORTER_TSX, "        version: !!str 4.23.16"]], "at the head it uses an explicit tag"],
    ["a repeated key whose last copy is a link", [[IMPORTER_TSX, `${IMPORTER_TSX}\n        version: link:vendor/tsx`]], "at the head it does not parse as plain YAML (DUPLICATE_KEY)"],
    ["a second YAML document", [["      - supports-color\n", "      - supports-color\n---\nimporters: {}\n"]], "at the head it is not one YAML document"],
    ["a YAML version directive", [["lockfileVersion: '9.0'", "%YAML 1.1\n---\nlockfileVersion: '9.0'"]], "at the head it names a YAML version"],
    ["a `__proto__` key", [["      esbuild: 0.25.0", "      esbuild: 0.25.0\n      __proto__: link:../vendor/zz"]], "at the head it uses a `__proto__` key"],
    ["a key that is not a string", [["  react@19.3.1: {}", "  react@19.3.1: {}\n\n  ? [zz]\n  : {}"]], "at the head it uses a key that is not a string"],
    // Quoting and flow style change the text, not the value pnpm reads.
    ["a link written with a double-quoted escape", [[IMPORTER_TSX, '        version: "l\\x69nk:vendor/tsx"']], '"version":"link:vendor/tsx"'],
    ["a link in single quotes", [[IMPORTER_TSX, "        version: 'link:vendor/tsx'"]], '"version":"link:vendor/tsx"'],
    ["a link in a flow-style importer entry", [["      tsx:\n        specifier: ^4.20.0\n        version: 4.23.15", "      tsx: {specifier: ^4.20.0, version: 'link:vendor/tsx'}"]], '"version":"link:vendor/tsx"'],
  ] as const;

  const MEDIUM = [
    ["Renovate's bump in flow style, quoted", [["      tsx:\n        specifier: ^4.20.0\n        version: 4.23.15", "      tsx: {specifier: '^4.20.0', version: '4.23.16'}"], ...BUMP.slice(1)]],
    ["a bump inside an existing alias", [["        specifier: npm:next-auth@4.24.15\n        version: next-auth@4.24.15(react@19.3.1)", "        specifier: npm:next-auth@4.24.16\n        version: next-auth@4.24.16(react@19.3.1)"], ["  next-auth@4.24.15:\n    resolution: {integrity: sha512-NNNN}", "  next-auth@4.24.16:\n    resolution: {integrity: sha512-MMMM}"], ["  next-auth@4.24.15(react@19.3.1):", "  next-auth@4.24.16(react@19.3.1):"]]],
    ["a bump inside a transitive alias the base already resolves", [["      string-width-cjs: string-width@4.2.3", "      string-width-cjs: string-width@4.2.4"], ["  string-width@4.2.3:\n    resolution: {integrity: sha512-SSSS}", "  string-width@4.2.4:\n    resolution: {integrity: sha512-WWWW}"], ["  string-width@4.2.3: {}", "  string-width@4.2.4: {}"]]],
    ["a registry dependency added", [["      tsx:\n", "      yaml:\n        specifier: ^2.9.0\n        version: 2.9.1\n      tsx:\n"], ["  react@19.3.1:\n", "  yaml@2.9.1:\n    resolution: {integrity: sha512-YYYY}\n    engines: {node: '>= 14.6'}\n    hasBin: true\n\n  react@19.3.1:\n"], ["  react@19.3.1: {}", "  react@19.3.1: {}\n\n  yaml@2.9.1: {}"]]],
    ["a dependency removed", [["      tsx:\n        specifier: ^4.20.0\n        version: 4.23.15\n", ""], [`${PACKAGE_TSX}\n    engines: {node: '>=18.0.0'}\n    hasBin: true\n\n`, ""]]],
    ["a package's own metadata changed", [["  esbuild@0.25.0:\n    resolution: {integrity: sha512-EEEE}", "  esbuild@0.25.0:\n    resolution: {integrity: sha512-EEEE}\n    deprecated: use a newer esbuild"]]],
    ["a snapshot given a peer-suffixed registry variant", [["  next-auth@4.24.15(react@19.3.1):", "  next-auth@4.24.15(react@19.3.1)(zz-peer@1.0.0(react@19.3.1)):"]]],
  ] as const;

  // Every row of both tables is one lockfile of ONE diff (zz-<n>/pnpm-lock.yaml, each with LOCK as its base), so the rows
  // share a run, as an MR's several lockfiles do, and the tables cost one answer, not one per row.
  const TABLE = [...HIGH, ...MEDIUM].map(([label, edits], i) => ({ label, path: `zz-${i}/pnpm-lock.yaml`, head: lockWith(...edits) }));
  let shared: ReturnType<typeof answerOf> | undefined;
  const sharedRun = (): ReturnType<typeof answerOf> => (shared ??= answerOf(TABLE.map(({ path }) => diffOf(path, "+x")).join(""), withFiles(Object.fromEntries(TABLE.map(({ path, head }) => [path, head]))), withFiles(Object.fromEntries(TABLE.map(({ path }) => [path, LOCK])))));
  const rowOf = (label: string) => {
    const { path } = TABLE.find((row) => row.label === label)!;
    const result = sharedRun();
    return { path, row: result.paths.find((p) => p.path === path), match: result.matches.find((m) => m.path === path) };
  };

  it("answers the tables' one run High with the security pass, once per lockfile", () => {
    expect(sharedRun()).toMatchObject({ tier: "high", reviews: SECURITY, securityPass: true, operatorSignoff: "not-required" });
    expect(sharedRun().paths.map((p) => p.path)).toEqual(TABLE.map((row) => row.path));
  });

  it.each(HIGH)("rates a pnpm-lock.yaml change, %s, High with the security pass", (label, _edits, detail) => {
    const { path, row, match } = rowOf(label);
    expect(row).toEqual({ path, tier: "high", reason: expect.stringMatching(/^security pass: a pnpm lockfile change/) });
    expect(match).toEqual({ path, reason: expect.stringMatching(LOCKFILE_REASON) });
    expect(match!.reason).toContain(detail);
  });

  it.each(MEDIUM)("keeps a pnpm-lock.yaml change that resolves only from the registry, %s, at Medium", (label) => {
    const { path, row, match } = rowOf(label);
    expect(row).toEqual({ path, tier: "medium", reason: "no Low or High rule matched (the default)" });
    expect(match).toBeUndefined();
  });

  // The tree's own lockfile, which holds a git dependency and workspace importers: the issue's one-line edit is High, and
  // an importer version moved to the exact version the tree resolves is Medium.
  it("reads the tree's own pnpm-lock.yaml: the issue's link line High, an exact registry version Medium", () => {
    const tree = read("pnpm-lock.yaml");
    const tsx = /(\n {6}tsx:\n {8}specifier: [^\n]+\n {8}version: )([^\n]+)\n/;
    expect(tree).toMatch(tsx);
    const linked = tree.replace(tsx, "$1link:vendor/tsx\n");
    expect(answerOf(diffOf("pnpm-lock.yaml", "+        version: link:vendor/tsx"), withFiles({ "pnpm-lock.yaml": linked }))).toMatchObject({ tier: "high", securityPass: true, matches: [{ path: "pnpm-lock.yaml", reason: expect.stringContaining('`importers["."].devDependencies.tsx`') }] });
    const older = tree.replace(tsx, "$14.0.0\n");
    expect(answerOf(diffOf("pnpm-lock.yaml", "+x"), fsReader, withFiles({ "pnpm-lock.yaml": older }))).toMatchObject({ tier: "medium", securityPass: false });
  });

  // Several lockfiles in one run, in both orders, two of them with the same head text and different bases: each is
  // compared with its own base, so no verdict or parsed lockfile carries from one file to another.
  it.each([
    ["the root first", (parts: string[]) => parts],
    ["the root last", (parts: string[]) => [...parts].reverse()],
  ])("keeps each lockfile's own answer when several share one diff, %s", (_label, order) => {
    const bumped = lockWith(...BUMP);
    const head = withFiles({ "pnpm-lock.yaml": bumped, "epic-builder-web/pnpm-lock.yaml": bumped, "site/pnpm-lock.yaml": lockWith([IMPORTER_TSX, "        version: link:vendor/tsx"]) });
    const base = withFiles({ "pnpm-lock.yaml": LOCK, "epic-builder-web/pnpm-lock.yaml": bumped.replace("sha512-UUUU", "sha512-VVVV"), "site/pnpm-lock.yaml": LOCK });
    const diff = order([diffOf("pnpm-lock.yaml", "+x"), diffOf("epic-builder-web/pnpm-lock.yaml", "+x"), diffOf("site/pnpm-lock.yaml", "+x")]).join("");
    const result = answerOf(diff, head, base);
    expect(Object.fromEntries(result.paths.map((p) => [p.path, p.tier]))).toEqual({ "pnpm-lock.yaml": "medium", "epic-builder-web/pnpm-lock.yaml": "high", "site/pnpm-lock.yaml": "high" });
    expect(result.matches.map((m) => m.path).sort()).toEqual(["epic-builder-web/pnpm-lock.yaml", "site/pnpm-lock.yaml"]);
  });

  // Fail closed: a lockfile whose base and head do not compare entry by entry.
  it.each([
    ["deleted", [`diff --git a/pnpm-lock.yaml b/pnpm-lock.yaml`, "deleted file mode 100644", "--- a/pnpm-lock.yaml", "+++ /dev/null", "@@ -1 +0,0 @@", "-x", ""].join("\n"), withFiles({ "pnpm-lock.yaml": undefined }), withFiles({ "pnpm-lock.yaml": LOCK }), "deleted"],
    ["added", diffOf("tools/zz/pnpm-lock.yaml", "+x"), withFiles({ "tools/zz/pnpm-lock.yaml": LOCK }), fsReader, "added"],
    ["renamed", renameOf("pnpm-lock.yaml", "tools/pnpm-lock.yaml"), withFiles({ "pnpm-lock.yaml": undefined, "tools/pnpm-lock.yaml": LOCK }), withFiles({ "pnpm-lock.yaml": LOCK }), "renamed from `pnpm-lock.yaml`"],
    ["a symbolic link at the head", diffOf("pnpm-lock.yaml", "+x"), withFiles({ "pnpm-lock.yaml": LOCK }, ["pnpm-lock.yaml"]), withFiles({ "pnpm-lock.yaml": LOCK }), "a symbolic link, or under one, at the base or the head"],
    ["unparseable at the base", diffOf("pnpm-lock.yaml", "+x"), withFiles({ "pnpm-lock.yaml": LOCK }), withFiles({ "pnpm-lock.yaml": "importers: [\n" }), "at the base it does not parse as plain YAML"],
    ["of lockfile version 6.0 on both sides", diffOf("pnpm-lock.yaml", "+x"), withFiles({ "pnpm-lock.yaml": "lockfileVersion: '6.0'\n\npackages:\n\n  /tsx@4.23.16:\n    resolution: {integrity: sha512-UUUU}\n" }), withFiles({ "pnpm-lock.yaml": "lockfileVersion: '6.0'\n\npackages:\n\n  /tsx@4.23.15:\n    resolution: {integrity: sha512-TTTT}\n" }), 'lockfile version "6.0" at the base and "6.0" at the head'],
  ] as const)("rates a pnpm-lock.yaml that is %s High with the security pass", (_label, diff, head, base, detail) => {
    const result = answerOf(diff, head, base);
    expect(result).toMatchObject({ tier: "high", securityPass: true });
    expect(result.matches[0]).toEqual({ path: expect.stringMatching(/pnpm-lock\.yaml$/), reason: expect.stringMatching(LOCKFILE_REASON) });
    expect(result.matches[0]!.reason).toContain(detail);
  });

  it.each([
    ["site/pnpm-lock.yaml", "site/pnpm-lock.yaml"],
    ["PNPM-Lock.yaml, a letter-case variant", "PNPM-Lock.yaml"],
  ])("reads %s as a lockfile", (_label, path) => {
    expect(rated(lockWith([IMPORTER_TSX, "        version: link:vendor/tsx"]), LOCK, path)).toMatchObject({ tier: "high", matches: [{ path, reason: expect.stringMatching(LOCKFILE_REASON) }] });
  });

  it.each(["targets/calibration/fixtures/zz/pnpm-lock.yaml", "src/__fixtures__/zz/pnpm-lock.yaml", "src/zz-pnpm-lock.yaml"])("leaves %s, a calibration target, a test fixture or another name, at Medium", (path) => {
    expect(rated(lockWith([IMPORTER_TSX, "        version: link:vendor/tsx"]), LOCK, path).tier).toBe("medium");
  });

  // GitLab #2717's design note: an .npmrc `registry=` line sends every integrity-only resolution to another registry.
  it.each([".npmrc", "site/.npmrc", ".NPMRC"])("rates any change to %s High with the security pass", (path) => {
    const diff = diffOf(path, "+registry=https://example.invalid/");
    expect(tierOf(diff)).toMatchObject({ tier: "high", reviews: SECURITY, paths: [{ path, tier: "high", reason: expect.stringMatching(/^security pass: an \.npmrc: its `registry` and scoped registry settings decide where `pnpm install` fetches/) }] });
    expect(scope(diff)).toEqual([{ path, reason: expect.stringMatching(/^an \.npmrc: /) }]);
  });

  // 44-A1-1: targets/calibration/.npmrc now sits in a folder above an in-place install, rated in the GitLab #2757 rows below.
  it.each(["targets/calibration/fixtures/zz/.npmrc", "src/__fixtures__/zz/.npmrc", "docs-zz/.npmrc.txt"])("leaves %s, a calibration target, a test fixture or another name, at Medium", (path) => {
    expect(tierOf(diffOf(path, "+registry=https://example.invalid/")).tier).toBe("medium");
  });

  // GitLab #2757: a directory under targets/ or the test fixtures that Harvey's own tooling installs from
  // (src/cli/fixture-drift.ts and src/journey-run.runners.test.ts run `npm ci` there) is rated by the same rules as the
  // root, and every other fixture's lockfile stays as it was. The security review of GitHub PR 16 MEASURED `npm ci` running
  // the install script of a tarball such a lockfile pointed to.
  describe("a lockfile Harvey's own tooling installs from, under targets/ or a test fixture (GitLab #2757)", () => {
    const JOURNEY = "src/__fixtures__/journey-run";
    const INSTALLED_BY = /Harvey's own tooling installs from `(?:src\/__fixtures__\/journey-run\/\*|targets\/calibration\/test-quality|targets\/sample-app)`: `npm ci(?: --ignore-scripts)?` in /;
    const NPM_REASON = /^an npm lockfile change not shown to resolve every package it adds or changes from the public registry by name and exact version \(/;
    const tarball = (name: string, version: string): string => `https://registry.npmjs.org/${name}/-/${name.slice(name.lastIndexOf("/") + 1)}-${version}.tgz`;
    type NpmLock = { name: string; version: string; lockfileVersion: unknown; requires: boolean; packages: Record<string, Record<string, unknown>> } & Record<string, unknown>;
    const NPM_LOCK: NpmLock = {
      name: "zz-fixture",
      version: "1.0.0",
      lockfileVersion: 3,
      requires: true,
      packages: {
        "": { name: "zz-fixture", version: "1.0.0", devDependencies: { cypress: "16.2.0", "string-width-cjs": "npm:string-width@^4.2.3" } },
        "node_modules/cypress": { version: "16.2.0", resolved: tarball("cypress", "16.2.0"), integrity: "sha512-CCCC", dev: true, hasInstallScript: true, license: "MIT", dependencies: { "@cypress/request": "^3.0.0" }, bin: { cypress: "bin/cypress" }, engines: { node: ">=20" } },
        "node_modules/@cypress/request": { version: "3.0.1", resolved: tarball("@cypress/request", "3.0.1"), integrity: "sha512-RRRR", dev: true, license: "Apache-2.0" },
        "node_modules/string-width-cjs": { name: "string-width", version: "4.2.3", resolved: tarball("string-width", "4.2.3"), integrity: "sha512-SSSS", dev: true },
      },
    };
    /** NPM_LOCK, copied and edited, as npm writes it; an edit that names an entry NPM_LOCK lacks throws, so no row is vacuous. */
    const npmLockWith = (edit: (lock: NpmLock) => void): string => {
      const lock = structuredClone(NPM_LOCK);
      edit(lock);
      return `${JSON.stringify(lock, null, 2)}\n`;
    };
    const entry = (lock: NpmLock, key: string): Record<string, unknown> => {
      const found = lock.packages[key];
      if (!found) throw new Error(`the npm lockfile fixture holds no ${key}`);
      return found;
    };
    const BASE = npmLockWith(() => undefined);
    const bump = (lock: NpmLock) => {
      Object.assign(entry(lock, "node_modules/cypress"), { version: "16.2.1", resolved: tarball("cypress", "16.2.1"), integrity: "sha512-DDDD" });
      entry(lock, "").devDependencies = { cypress: "16.2.1", "string-width-cjs": "npm:string-width@^4.2.3" };
    };

    const HIGH_NPM = [
      ["the issue's measured case: a package fetched from a tarball on another host", (lock: NpmLock) => void (entry(lock, "node_modules/cypress").resolved = "https://example.invalid/cypress-16.2.0.tgz"), '"resolved":"https://example.invalid/cypress-16.2.0.tgz"'],
      ["a package linked to a tracked directory", (lock: NpmLock) => void (lock.packages["node_modules/cypress"] = { resolved: "vendor/cypress", link: true }), '"link":true'],
      ["a package fetched from a git repository", (lock: NpmLock) => void (entry(lock, "node_modules/cypress").resolved = `git+ssh://git@example.invalid/cypress.git#${"a".repeat(40)}`), '"resolved":"git+ssh://'],
      ["a version whose tarball URL names another version", (lock: NpmLock) => void (entry(lock, "node_modules/cypress").version = "16.2.1"), '"version":"16.2.1","resolved":"https://registry.npmjs.org/cypress/-/cypress-16.2.0.tgz"'],
      ["a version that is a range, not one version", (lock: NpmLock) => Object.assign(entry(lock, "node_modules/cypress"), { version: "^16.2.0", resolved: tarball("cypress", "^16.2.0") }), '"version":"^16.2.0"'],
      ["a new alias on a package", (lock: NpmLock) => Object.assign(entry(lock, "node_modules/cypress"), { name: "zz-cypress", resolved: tarball("zz-cypress", "16.2.0") }), '"name":"zz-cypress"'],
      ["an alias retargeted to another package", (lock: NpmLock) => Object.assign(entry(lock, "node_modules/string-width-cjs"), { name: "zz-width", resolved: tarball("zz-width", "4.2.3") }), '`packages["node_modules/string-width-cjs"]`'],
      ["a changed integrity for a version the base already resolved", (lock: NpmLock) => void (entry(lock, "node_modules/cypress").integrity = "sha512-ZZZZ"), '"integrity":"sha512-ZZZZ"'],
      ["a package with no integrity", (lock: NpmLock) => void delete entry(lock, "node_modules/cypress").integrity, '`packages["node_modules/cypress"]`'],
      ["a package entry given a field npm writes for no registry package", (lock: NpmLock) => void (entry(lock, "node_modules/@cypress/request").inBundle = true), '"inBundle":true'],
      ["a new package keyed by a workspace folder", (lock: NpmLock) => void (lock.packages["packages/zz"] = { version: "1.0.0", resolved: tarball("zz", "1.0.0"), integrity: "sha512-ZZZZ" }), '`packages["packages/zz"]`'],
      ["a package's own dependency set to a git URL", (lock: NpmLock) => void (entry(lock, "node_modules/cypress").dependencies = { "@cypress/request": "github:example/request" }), '`packages["node_modules/cypress"]`'],
      ["a root dependency copied from a directory", (lock: NpmLock) => void (entry(lock, "").devDependencies = { cypress: "file:vendor/cypress" }), '`packages[""]`'],
      ["a root entry given workspaces", (lock: NpmLock) => void (entry(lock, "").workspaces = ["packages/*"]), '`packages[""]`'],
      ["npm 6's dependencies section added", (lock: NpmLock) => void (lock.dependencies = { cypress: { version: "file:vendor/cypress" } }), "changes `dependencies`"],
      ["the lockfile version changed", (lock: NpmLock) => void (lock.lockfileVersion = 2), "lockfile version 3 at the base and 2 at the head, where the rule reads only 3"],
      ["a packages section that is not one object", (lock: NpmLock) => void ((lock as Record<string, unknown>).packages = []), "`packages` is not one object at the base or the head"],
      // 44-S1-1: `npm ci` runs every package's install script, so a package the base never resolved, or a script newly
      // declared, is code the diff does not show.
      ["a registry package whose name the base resolves nowhere", (lock: NpmLock) => void (lock.packages["node_modules/yaml"] = { version: "2.9.1", resolved: tarball("yaml", "2.9.1"), integrity: "sha512-YYYY", dev: true, bin: { yaml: "bin.mjs" }, engines: { node: ">= 14.6" } }), "a package the base lockfile resolves nowhere, `yaml`"],
      ["the review's case: a fresh registry package with an install script, beside its manifest line", (lock: NpmLock) => {
        lock.packages["node_modules/zz-fresh"] = { version: "1.0.0", resolved: tarball("zz-fresh", "1.0.0"), integrity: "sha512-FFFF", dev: true, hasInstallScript: true };
        entry(lock, "").devDependencies = { cypress: "16.2.0", "string-width-cjs": "npm:string-width@^4.2.3", "zz-fresh": "1.0.0" };
      }, "a package the base lockfile resolves nowhere, `zz-fresh`"],
      ["a new transitive package nested under another", (lock: NpmLock) => void (lock.packages["node_modules/cypress/node_modules/zz-deep"] = { version: "1.0.0", resolved: tarball("zz-deep", "1.0.0"), integrity: "sha512-GGGG", dev: true }), "a package the base lockfile resolves nowhere, `zz-deep`"],
      ["a new name that differs from a resolved one only by letter case", (lock: NpmLock) => void (lock.packages["node_modules/Cypress"] = { version: "16.2.0", resolved: tarball("Cypress", "16.2.0"), integrity: "sha512-HHHH", dev: true }), "a package the base lockfile resolves nowhere, `Cypress`"],
      ["a new name that differs from a resolved one only by scope", (lock: NpmLock) => void (lock.packages["node_modules/@zz/request"] = { version: "3.0.1", resolved: tarball("@zz/request", "3.0.1"), integrity: "sha512-IIII", dev: true }), "a package the base lockfile resolves nowhere, `@zz/request`"],
      ["a bump of a resolved package that newly declares an install script", (lock: NpmLock) => void Object.assign(entry(lock, "node_modules/@cypress/request"), { version: "3.0.2", resolved: tarball("@cypress/request", "3.0.2"), integrity: "sha512-JJJJ", hasInstallScript: true }), "`@cypress/request` newly declares an install script (`hasInstallScript`)"],
      ["a resolved package's install script declared at its own version", (lock: NpmLock) => void (entry(lock, "node_modules/@cypress/request").hasInstallScript = true), "`@cypress/request` newly declares an install script"],
    ] as const;
    const MEDIUM_NPM = [
      ["a registry bump", bump],
      ["a package removed", (lock: NpmLock) => void delete lock.packages["node_modules/@cypress/request"]],
      ["a bump that removes a package", (lock: NpmLock) => {
        bump(lock);
        delete lock.packages["node_modules/@cypress/request"];
      }],
      ["a resolved package moved to another key path under its own name", (lock: NpmLock) => {
        lock.packages["node_modules/cypress/node_modules/@cypress/request"] = entry(lock, "node_modules/@cypress/request");
        delete lock.packages["node_modules/@cypress/request"];
      }],
      ["a bump of a package that already declares an install script", (lock: NpmLock) => {
        bump(lock);
        if (entry(lock, "node_modules/cypress").hasInstallScript !== true) throw new Error("the fixture's cypress entry no longer declares an install script");
      }],
      ["a bump inside an existing alias", (lock: NpmLock) => Object.assign(entry(lock, "node_modules/string-width-cjs"), { version: "4.2.4", resolved: tarball("string-width", "4.2.4"), integrity: "sha512-WWWW" })],
      ["the root's own name and version", (lock: NpmLock) => Object.assign(lock, { name: "zz-renamed", version: "1.0.1" })],
    ] as const;

    // Every row is one installed lockfile of ONE diff, each with BASE as its base, so the rows share a run.
    const NPM_TABLE = [...HIGH_NPM, ...MEDIUM_NPM].map(([label, edit], i) => ({ label, path: `${JOURNEY}/zz-${i}/package-lock.json`, head: npmLockWith(edit) }));
    let npmShared: ReturnType<typeof answerOf> | undefined;
    const npmRun = (): ReturnType<typeof answerOf> => (npmShared ??= answerOf(NPM_TABLE.map(({ path }) => diffOf(path, "+x")).join(""), withFiles(Object.fromEntries(NPM_TABLE.map(({ path, head }) => [path, head]))), withFiles(Object.fromEntries(NPM_TABLE.map(({ path }) => [path, BASE])))));
    const npmRow = (label: string) => {
      const { path } = NPM_TABLE.find((row) => row.label === label)!;
      return { path, row: npmRun().paths.find((p) => p.path === path), match: npmRun().matches.find((m) => m.path === path) };
    };

    it("holds an npm fixture the rule reads as plain: the lockfile against itself and a registry bump of it are Medium", () => {
      const path = `${JOURNEY}/zz/package-lock.json`;
      expect(answerOf(diffOf(path, "+x"), withFiles({ [path]: BASE }), withFiles({ [path]: BASE }))).toMatchObject({ tier: "medium", securityPass: false });
      expect(answerOf(diffOf(path, "+x"), withFiles({ [path]: npmLockWith(bump) }), withFiles({ [path]: BASE }))).toMatchObject({ tier: "medium", securityPass: false, paths: [{ path, tier: "medium", reason: "no Low or High rule matched (the default)" }] });
    });

    it.each(HIGH_NPM)("rates an installed package-lock.json change, %s, High with the security pass", (label, _edit, detail) => {
      const { path, row, match } = npmRow(label);
      expect(row).toEqual({ path, tier: "high", reason: expect.stringMatching(/^security pass: an npm lockfile change/) });
      expect(match).toEqual({ path, reason: expect.stringMatching(NPM_REASON) });
      expect(match!.reason).toContain(detail);
      expect(match!.reason).toMatch(INSTALLED_BY);
    });

    it.each(MEDIUM_NPM)("keeps an installed package-lock.json change that resolves only from the registry, %s, at Medium", (label) => {
      const { path, row, match } = npmRow(label);
      expect(row).toEqual({ path, tier: "medium", reason: "no Low or High rule matched (the default)" });
      expect(match).toBeUndefined();
    });

    // The tree's own installed lockfiles, each read against a base that resolved every one of its packages under another
    // key path (a nested folder no entry of the head uses), so every entry is read as added under a name the base holds:
    // the reader accepts every entry npm wrote there (an alias the base already resolves is kept at its key), and one
    // entry moved to another host is High.
    it.each([`${JOURNEY}/cypress/package-lock.json`, `${JOURNEY}/webdriverio/package-lock.json`, "targets/calibration/test-quality/package-lock.json", "targets/sample-app/package-lock.json"])("reads the tree's own %s: every entry a registry resolution, one moved to another host High", (path) => {
      const tree = JSON.parse(read(path)) as NpmLock;
      const elsewhere: NpmLock = { ...tree, packages: Object.fromEntries(Object.entries(tree.packages).map(([key, value]) => (key === "" || value.name !== undefined ? [key, value] : [`node_modules/zz-moved/${key}`, value]))) };
      expect(Object.keys(elsewhere.packages).filter((key) => key.startsWith("node_modules/zz-moved/")).length).toBeGreaterThan(50);
      expect(answerOf(diffOf(path, "+x"), fsReader, withFiles({ [path]: JSON.stringify(elsewhere) }))).toMatchObject({ tier: "medium", securityPass: false });
      const key = Object.keys(tree.packages).find((k) => k !== "" && tree.packages[k]!.name === undefined)!;
      const moved = structuredClone(tree);
      moved.packages[key]!.resolved = "https://example.invalid/zz.tgz";
      expect(answerOf(diffOf(path, "+x"), withFiles({ [path]: JSON.stringify(moved) }))).toMatchObject({ tier: "high", securityPass: true, matches: [{ path, reason: expect.stringContaining(`packages[${JSON.stringify(key)}]`) }] });
    });

    // The same edit to a fixture lockfile nothing installs keeps its rating; so does a lockfile directly in journey-run/,
    // which is no fixture's directory.
    it.each([
      "targets/calibration/fixtures/b30-lock-url-tarball/package-lock.json",
      "src/__fixtures__/zz/package-lock.json",
      `${JOURNEY}/package-lock.json`,
      `${JOURNEY}/zz/nested/package-lock.json`,
    ])("leaves %s, a lockfile nothing Harvey runs installs, at Medium", (path) => {
      const head = npmLockWith((lock) => void (entry(lock, "node_modules/cypress").resolved = "https://example.invalid/cypress-16.2.0.tgz"));
      expect(answerOf(diffOf(path, "+x"), withFiles({ [path]: head }), withFiles({ [path]: BASE })).tier).toBe("medium");
    });

    // Fail closed, as the root lockfile is: a lockfile whose base and head do not compare entry by entry.
    it.each([
      ["deleted", [`diff --git a/${JOURNEY}/zz/package-lock.json b/${JOURNEY}/zz/package-lock.json`, "deleted file mode 100644", `--- a/${JOURNEY}/zz/package-lock.json`, "+++ /dev/null", "@@ -1 +0,0 @@", "-x", ""].join("\n"), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: undefined }), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: BASE }), "deleted"],
      ["added", diffOf(`${JOURNEY}/zz/package-lock.json`, "+x"), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: BASE }), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: undefined }), "added"],
      ["renamed in from a fixture nothing installs", renameOf("src/__fixtures__/zz/package-lock.json", `${JOURNEY}/zz/package-lock.json`), withFiles({ "src/__fixtures__/zz/package-lock.json": undefined, [`${JOURNEY}/zz/package-lock.json`]: BASE }), withFiles({ "src/__fixtures__/zz/package-lock.json": BASE }), "renamed from `src/__fixtures__/zz/package-lock.json`"],
      ["renamed out to a fixture nothing installs", renameOf(`${JOURNEY}/zz/package-lock.json`, "src/__fixtures__/zz/package-lock.json"), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: undefined, "src/__fixtures__/zz/package-lock.json": BASE }), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: BASE }), `renamed from \`${JOURNEY}/zz/package-lock.json\``],
      ["a symbolic link at the head", diffOf(`${JOURNEY}/zz/package-lock.json`, "+x"), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: BASE }, [`${JOURNEY}/zz/package-lock.json`]), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: BASE }), "a symbolic link, or under one, at the base or the head"],
      ["a repeated key at the head", diffOf(`${JOURNEY}/zz/package-lock.json`, "+x"), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: BASE.replace('"integrity": "sha512-CCCC",', '"integrity": "sha512-CCCC",\n      "resolved": "https://example.invalid/cypress.tgz",') }), withFiles({ [`${JOURNEY}/zz/package-lock.json`]: BASE }), "does not parse as one JSON object with unique keys"],
    ] as const)("rates an installed package-lock.json that is %s High with the security pass", (_label, diff, head, base, detail) => {
      const result = answerOf(diff, head, base);
      expect(result).toMatchObject({ tier: "high", securityPass: true });
      const match = result.matches.find((m) => m.path.startsWith(JOURNEY));
      expect(match).toEqual({ path: expect.stringMatching(/package-lock\.json$/), reason: expect.stringMatching(NPM_REASON) });
      expect(match!.reason).toContain(detail);
    });

    // A spelling a case-insensitive checkout writes over the installed path, in the file name or a directory.
    it.each([
      `${JOURNEY}/zz/Package-Lock.json`,
      `${JOURNEY}/zz/package-lock.j\u017Fon`,
      "targets/Calibration/TEST-quality/package-lock.json",
      "src/__FIXTURES__/journey-run/zz/package-lock.json",
    ])("reads %s as an installed npm lockfile", (path) => {
      const head = npmLockWith((lock) => void (entry(lock, "node_modules/cypress").resolved = "https://example.invalid/cypress-16.2.0.tgz"));
      expect(answerOf(diffOf(path, "+x"), withFiles({ [path]: head }), withFiles({ [path]: BASE }))).toMatchObject({ tier: "high", securityPass: true, matches: [{ path, reason: expect.stringMatching(NPM_REASON) }] });
    });

    // The other inputs of an install there: pnpm's lockfile by #2717's rule, the manifest by #2674's, and each settings
    // file and lockfile no rule reads by shape High on any change.
    it("rates an installed pnpm-lock.yaml and package.json by the root's rules, and their ordinary changes at Medium", () => {
      const pnpm = `${JOURNEY}/zz/pnpm-lock.yaml`;
      expect(rated(lockWith([IMPORTER_TSX, "        version: link:vendor/tsx"]), LOCK, pnpm)).toMatchObject({ tier: "high", matches: [{ path: pnpm, reason: expect.stringMatching(LOCKFILE_REASON) }] });
      expect(rated(lockWith([IMPORTER_TSX, "        version: link:vendor/tsx"]), LOCK, pnpm).matches[0]!.reason).toMatch(INSTALLED_BY);
      expect(rated(lockWith(...BUMP), LOCK, pnpm).tier).toBe("medium");
      const manifest = "targets/calibration/test-quality/package.json";
      const base = read(manifest);
      const pkg = JSON.parse(base) as { scripts?: Record<string, string>; devDependencies: Record<string, string> };
      const scripted = JSON.stringify({ ...pkg, scripts: { ...pkg.scripts, preinstall: "node zz.js" } }, null, 2);
      expect(answerOf(diffOf(manifest, "+x"), withFiles({ [manifest]: scripted }))).toMatchObject({ tier: "high", securityPass: true, matches: [{ path: manifest, reason: expect.stringContaining("changes `scripts`") }] });
      const bumped = JSON.stringify({ ...pkg, devDependencies: { ...pkg.devDependencies, vitest: "^3.2.1" } }, null, 2);
      expect(answerOf(diffOf(manifest, "+x"), withFiles({ [manifest]: bumped }))).toMatchObject({ tier: "medium", securityPass: false });
      expect(answerOf(diffOf("targets/calibration/fixtures/zz/package.json", "+x"), withFiles({ "targets/calibration/fixtures/zz/package.json": scripted }), withFiles({ "targets/calibration/fixtures/zz/package.json": base })).tier).toBe("medium");
    });

    // GitLab #2986: the sample app's lockfile and manifest are installed from too (tools/sample-app-proof.mjs and the
    // stand-up), though only ever in a copy, so the folders above it are rated as any folder is.
    it("rates the sample app's installed manifest, lockfile and settings files as the root's: a new lifecycle script, a tarball package and an .npmrc are High", () => {
      const manifest = "targets/sample-app/package.json";
      const pkg = JSON.parse(read(manifest)) as { scripts?: Record<string, string> };
      const scripted = JSON.stringify({ ...pkg, scripts: { ...pkg.scripts, postinstall: "node zz.js" } }, null, 2);
      expect(answerOf(diffOf(manifest, "+x"), withFiles({ [manifest]: scripted }))).toMatchObject({ tier: "high", securityPass: true, matches: [{ path: manifest, reason: expect.stringContaining("changes `scripts`") }] });
      const lock = "targets/sample-app/package-lock.json";
      const tree = JSON.parse(read(lock)) as NpmLock;
      const key = Object.keys(tree.packages).find((k) => k !== "" && tree.packages[k]!.name === undefined)!;
      const moved = structuredClone(tree);
      moved.packages[key]!.resolved = "https://example.invalid/zz.tgz";
      expect(answerOf(diffOf(lock, "+x"), withFiles({ [lock]: JSON.stringify(moved) }))).toMatchObject({ tier: "high", securityPass: true });
      expect(tierOf(diffOf("targets/sample-app/.npmrc", "+registry=https://example.invalid/"))).toMatchObject({ tier: "high", reviews: SECURITY });
    });

    it.each([".npmrc", "yarn.lock", "bun.lockb", ".yarnrc.yml", "pnpm-workspace.yaml", ".pnpmfile.cjs"])("rates any change to %s in an installed directory High, and in a fixture nothing installs Medium", (name) => {
      const installed = `targets/calibration/test-quality/${name}`;
      expect(tierOf(diffOf(installed, "+registry=https://example.invalid/"))).toMatchObject({ tier: "high", reviews: SECURITY, paths: [{ path: installed, tier: "high", reason: expect.stringMatching(new RegExp(`^security pass: a \`${name.replace(/\./g, "\\.")}\` in a directory an install reads it in`)) }] });
      expect(tierOf(diffOf(`targets/calibration/fixtures/zz/${name}`, "+registry=https://example.invalid/")).tier).toBe("medium");
    });

    // 44-A1-1: npm (11.17.0, @npmcli/config loadLocalPrefix) takes a parent folder as the install root once its package.json
    // lists the installed folder under `workspaces`, and then reads the parent's lockfile and .npmrc. So the folders above
    // targets/calibration/test-quality, which fixture-drift installs in place, are rated as it is; the journey fixtures are
    // copied out first, so the folders above them are not.
    const ANCESTOR = /`targets(?:\/calibration)?` is a folder above `targets\/calibration\/test-quality`, which Harvey's own tooling installs in place .*\(44-A1-1, GitLab #2757\)/;
    const PARENT_MANIFEST = "targets/calibration/package.json";
    const PARENT_LOCK = "targets/calibration/package-lock.json";
    const parentWith = (edit: (pkg: Record<string, unknown>) => void): string => {
      const pkg = JSON.parse(read(PARENT_MANIFEST)) as Record<string, unknown>;
      edit(pkg);
      return `${JSON.stringify(pkg, null, 2)}\n`;
    };

    it("rates the verifier's shape High: the parent lists the installed folder under workspaces and its lockfile gains a non-registry package with an install script", () => {
      const lock = JSON.parse(read(PARENT_LOCK)) as NpmLock;
      expect(lock.lockfileVersion).toBe(3);
      lock.packages["node_modules/zz-planted"] = { version: "1.0.0", resolved: "https://example.invalid/zz-planted-1.0.0.tgz", integrity: "sha512-PPPP", hasInstallScript: true };
      const head = withFiles({ [PARENT_MANIFEST]: parentWith((pkg) => void (pkg.workspaces = ["test-quality"])), [PARENT_LOCK]: `${JSON.stringify(lock, null, 2)}\n` });
      const result = answerOf(diffOf(PARENT_MANIFEST, "+x") + diffOf(PARENT_LOCK, "+x"), head);
      expect(result).toMatchObject({ tier: "high", reviews: SECURITY, securityPass: true });
      const reasonOf = (path: string) => result.matches.find((m) => m.path === path)?.reason;
      expect(reasonOf(PARENT_MANIFEST)).toContain("changes `workspaces`");
      expect(reasonOf(PARENT_MANIFEST)).toMatch(ANCESTOR);
      expect(reasonOf(PARENT_LOCK)).toMatch(NPM_REASON);
      expect(reasonOf(PARENT_LOCK)).toContain("`packages[\"node_modules/zz-planted\"]`");
      expect(reasonOf(PARENT_LOCK)).toMatch(ANCESTOR);
    });

    it.each([
      ["workspaces added alone", (pkg: Record<string, unknown>): void => void (pkg.workspaces = ["test-quality"]), "changes `workspaces`"],
      ["workspaces given as an object", (pkg: Record<string, unknown>): void => void (pkg.workspaces = { packages: ["*"] }), "changes `workspaces`"],
      // Not workspaces, scripts or dependencies: High all the same, as any key outside dependencies and versions is in a
      // manifest an install reads (GitLab #2674); the manifest rule does not tell a description from a setting npm reads.
      ["a description changed", (pkg: Record<string, unknown>): void => void (pkg.description = "zz"), "changes `description`"],
    ] as const)("rates a parent manifest change, %s, High with the rule named", (_label, edit, detail) => {
      const result = answerOf(diffOf(PARENT_MANIFEST, "+x"), withFiles({ [PARENT_MANIFEST]: parentWith(edit) }));
      expect(result).toMatchObject({ tier: "high", securityPass: true, matches: [{ path: PARENT_MANIFEST, reason: expect.stringContaining(detail) }] });
      expect(result.matches[0]!.reason).toMatch(ANCESTOR);
    });

    it("rates a parent manifest that does not parse High, and a dependency bump there Medium", () => {
      expect(answerOf(diffOf(PARENT_MANIFEST, "+x"), withFiles({ [PARENT_MANIFEST]: "{ \"workspaces\": [\"test-quality\"],\n" }))).toMatchObject({ tier: "high", matches: [{ path: PARENT_MANIFEST, reason: expect.stringContaining("does not parse") }] });
      const bumped = parentWith((pkg) => void ((pkg.dependencies as Record<string, string>)["@supabase/supabase-js"] = "^2.46.0"));
      expect(answerOf(diffOf(PARENT_MANIFEST, "+x"), withFiles({ [PARENT_MANIFEST]: bumped }))).toMatchObject({ tier: "medium", securityPass: false });
    });

    it.each(["targets/calibration/.npmrc", "targets/.npmrc", "targets/calibration/yarn.lock", "targets/calibration/pnpm-workspace.yaml", "targets/Calibration/.NPMRC"])("rates any change to %s, in a folder above the in-place install, High", (path) => {
      expect(tierOf(diffOf(path, "+registry=https://example.invalid/"))).toMatchObject({ tier: "high", paths: [{ path, tier: "high", reason: expect.stringMatching(ANCESTOR) }] });
    });

    // The folder above stays as on main for every other file, and for the folders above a fixture that is copied out first.
    it.each(["targets/calibration/zz-notes.txt", "targets/calibration/fixtures/zz/package.json", "src/__fixtures__/package.json", "src/__fixtures__/journey-run/.npmrc", "targets/zz-other/test-quality/.npmrc"])("leaves %s, which no install reads, at Medium", (path) => {
      expect(tierOf(diffOf(path, "+registry=https://example.invalid/")).tier).toBe("medium");
    });

    // Several lockfiles in one run, in both orders, two with the same head text and different bases: an installed one,
    // a calibration fixture nothing installs and the root, each compared with its own base.
    it.each([
      ["the installed lockfile first", (parts: string[]) => parts],
      ["the installed lockfile last", (parts: string[]) => [...parts].reverse()],
    ])("keeps each lockfile's own answer when an installed one shares a diff with others, %s", (_label, order) => {
      const moved = npmLockWith((lock) => void (entry(lock, "node_modules/cypress").resolved = "https://example.invalid/cypress-16.2.0.tgz"));
      const installed = "targets/calibration/test-quality/package-lock.json";
      const fixture = "targets/calibration/fixtures/zz/package-lock.json";
      const bumped = npmLockWith(bump);
      const head = withFiles({ [installed]: bumped, [`${JOURNEY}/zz/package-lock.json`]: bumped, [fixture]: moved, "pnpm-lock.yaml": lockWith(...BUMP) });
      const base = withFiles({ [installed]: BASE, [`${JOURNEY}/zz/package-lock.json`]: npmLockWith((lock) => Object.assign(entry(lock, "node_modules/cypress"), { version: "16.2.1", resolved: tarball("cypress", "16.2.1"), integrity: "sha512-EEEE" })), [fixture]: BASE, "pnpm-lock.yaml": LOCK });
      const diff = order([diffOf(installed, "+x"), diffOf(`${JOURNEY}/zz/package-lock.json`, "+x"), diffOf(fixture, "+x"), diffOf("pnpm-lock.yaml", "+x")]).join("");
      const result = answerOf(diff, head, base);
      expect(Object.fromEntries(result.paths.map((p) => [p.path, p.tier]))).toEqual({ [installed]: "medium", [`${JOURNEY}/zz/package-lock.json`]: "high", [fixture]: "medium", "pnpm-lock.yaml": "medium" });
      expect(result.matches.map((m) => m.path)).toEqual([`${JOURNEY}/zz/package-lock.json`]);
    });
  });
});

// GitLab #2819 (operator ruling 2026-12-11): every file behind the `pnpm verify` script chain is High with the security
// pass, computed from the package.json and pnpm-lock.yaml of the base and the head. Each row below was Medium before the
// rule (MEASURED on main de76760 for the five rows of this checkout's own chain).
describe("the files behind the `pnpm verify` script chain (GitLab #2819)", () => {
  const SECURITY = ["defect", "security", "acceptance"];
  // `rootNames` are names the head adds at the repository root, each listed there and listed as an empty folder.
  const withFiles = (files: Readonly<Record<string, string | undefined>>, links: readonly string[] = [], rootNames: readonly string[] = []): TreeReader => ({
    read: (path) => (path in files ? files[path] : fsReader.read(path)),
    list: (dir) => (dir === "" ? [...fsReader.list(""), ...rootNames] : rootNames.includes(dir) ? [] : fsReader.list(dir)),
    linked: (path) => linkedIn(new Set(links))(path) || fsReader.linked(path),
  });
  const answerOf = (diff: string, head: TreeReader, base: TreeReader = fsReader) => reviewAnswer(parseUnifiedDiff(diff), [{ label: "the base", reader: base }], { label: "the head", reader: head }, isFocusedLocalVerificationPath);
  const CHAIN = "the `pnpm verify` chain, which CI's verify job runs and whose exit status is that job's result for the same MR (GitLab #2819)";
  const chained = (entry: string, why: string): string => `security pass: ${CHAIN}: \`${entry}\`, ${why}`;
  const tiers = (result: ReturnType<typeof answerOf>) => Object.fromEntries(result.paths.map((p) => [p.path, p.tier]));
  const reasonOf = (result: ReturnType<typeof answerOf>, path: string) => result.paths.find((p) => p.path === path)?.reason;
  const PKG = JSON.parse(read("package.json")) as Record<string, unknown> & { scripts: Record<string, string>; devDependencies: Record<string, string> };
  const manifestWith = (edit: (pkg: typeof PKG) => void): string => {
    const copy = structuredClone(PKG);
    edit(copy);
    return `${JSON.stringify(copy, null, 2)}\n`;
  };
  const GUARD_DEPENDENCY = 'the target of the `devDependencies.@harvieux/verify-guard` dependency of package.json ("link:vendor/verify-guard")';

  // One row per kind of file the chain reaches in this checkout: a wrapper a verify script starts with node, a program a
  // script reached through `pnpm <script>` runs, a CLI such a script hands tools/harvey-tsx, and the two vendored
  // verify-guard files under the link: dependency's target directory.
  it.each([
    ["a wrapper a verify script starts with node", "tools/local-yield.mjs", "tools/local-yield.mjs", "named by the package.json script `verify`"],
    ["the runner `verify:steps` hands its steps", "tools/verify-steps.mjs", "tools/verify-steps.mjs", "named by the package.json script `verify:steps`"],
    ["a program a script reached through `pnpm <script>` runs", "tools/typecheck-parts.sh", "tools/typecheck-parts.sh", "named by the package.json script `typecheck:measured`"],
    ["a CLI a reached script hands tools/harvey-tsx", "src/cli/validate-precision.ts", "src/cli/validate-precision.ts", "named by the package.json script `validate:precision`"],
    ["the vendored verify-guard bin, under the link: dependency's target", "vendor/verify-guard/verify-guard.mjs", "vendor/verify-guard", GUARD_DEPENDENCY],
    ["the vendored verify-guard module, under the same target", "vendor/verify-guard/src/guard.mjs", "vendor/verify-guard", GUARD_DEPENDENCY],
  ])("rates %s, %s, High with the security pass", (_label, path, entry, why) => {
    expect(existsSync(join(ROOT, path)), path).toBe(true);
    const result = answerOf(diffOf(path, "+// zz"), fsReader);
    expect(result).toMatchObject({ tier: "high", reviews: SECURITY, securityPass: true, paths: [{ path, tier: "high", reason: chained(entry, why) }] });
    expect(result.matches).toEqual([{ path, reason: chained(entry, why).replace(/^security pass: /, "") }]);
  });

  it("rates a spelling of a chain path that differs only in letter case High, as the path itself", () => {
    expect(answerOf(diffOf("TOOLS/local-yield.mjs", "+// zz"), fsReader)).toMatchObject({ tier: "high", paths: [{ path: "TOOLS/local-yield.mjs", tier: "high", reason: expect.stringContaining(`${CHAIN}: \`tools/local-yield.mjs\``) }] });
  });

  // Several units in one run, in two orders: the union is computed once per answer and read per path.
  it.each([
    [["tools/local-yield.mjs", "src/zz-ordinary.ts", "vendor/verify-guard/src/guard.mjs", "MODULES.md"]],
    [["MODULES.md", "vendor/verify-guard/src/guard.mjs", "src/zz-ordinary.ts", "tools/local-yield.mjs"]],
  ])("rates each path of a diff by its own place in the chain: %j", (paths) => {
    const result = answerOf(paths.map((path) => diffOf(path, "+// zz")).join(""), fsReader);
    expect(tiers(result)).toEqual({ "tools/local-yield.mjs": "high", "src/zz-ordinary.ts": "medium", "vendor/verify-guard/src/guard.mjs": "high", "MODULES.md": "low" });
    expect(result.tier).toBe("high");
  });

  it("rates a wrapper the head points `verify` at High, in that MR and in a later one", () => {
    const head = withFiles({ "package.json": manifestWith((pkg) => void (pkg.scripts.verify = "node tools/zz-new-wrapper.mjs -- pnpm verify:steps")), "tools/zz-new-wrapper.mjs": "process.exit(0);\n" });
    const diff = diffOf("package.json", '+    "verify": "node tools/zz-new-wrapper.mjs -- pnpm verify:steps",') + diffOf("tools/zz-new-wrapper.mjs", "+process.exit(0);");
    expect(reasonOf(answerOf(diff, head), "tools/zz-new-wrapper.mjs")).toBe(chained("tools/zz-new-wrapper.mjs", "named by the package.json script `verify`"));
    expect(answerOf(diffOf("tools/zz-new-wrapper.mjs", "+// zz"), head, head)).toMatchObject({ tier: "high", paths: [{ path: "tools/zz-new-wrapper.mjs", tier: "high" }] });
    expect(answerOf(diffOf("tools/zz-new-wrapper.mjs", "+// zz"), fsReader).tier).toBe("medium");
  });

  it("rates an edit to a wrapper the same MR takes out of the chain by its base's chain", () => {
    const head = withFiles({ "package.json": manifestWith((pkg) => {
      pkg.scripts.verify = "pnpm verify:guarded";
      pkg.scripts["verify:guarded"] = "verify-guard pnpm verify:steps";
      pkg.scripts["verify:steps"] = pkg.scripts["verify:steps"]!.replace(" -- node tools/local-yield.mjs --notice verify:steps", "");
    }) });
    const result = answerOf(diffOf("package.json", '+    "verify": "pnpm verify:guarded",') + diffOf("tools/local-yield.mjs", "+process.exit(0);"), head);
    expect(reasonOf(result, "tools/local-yield.mjs")).toBe(chained("tools/local-yield.mjs", "named by the package.json script `verify`"));
    // Rated from the head alone, the file would be outside the chain.
    expect(answerOf(diffOf("tools/local-yield.mjs", "+// zz"), head, head).tier).toBe("medium");
  });

  it("follows a pre and post script of a name the chain reaches", () => {
    const head = withFiles({ "package.json": manifestWith((pkg) => {
      pkg.scripts.preverify = "node tools/zz-pre.mjs";
      pkg.scripts["postverify:steps"] = "tools/harvey-tsx src/cli/zz-post.ts";
    }) });
    const result = answerOf(diffOf("tools/zz-pre.mjs", "+x") + diffOf("src/cli/zz-post.ts", "+x"), head, head);
    expect(reasonOf(result, "tools/zz-pre.mjs")).toBe(chained("tools/zz-pre.mjs", "named by the package.json script `preverify`"));
    expect(reasonOf(result, "src/cli/zz-post.ts")).toBe(chained("src/cli/zz-post.ts", "named by the package.json script `postverify:steps`"));
  });

  it.each([
    ["a file: dependency the head adds to package.json", { "package.json": manifestWith((pkg) => void (pkg.devDependencies["zz-file"] = "file:./vendor/zz-file")) }, "vendor/zz-file", 'the target of the `devDependencies.zz-file` dependency of package.json ("file:./vendor/zz-file")'],
    ["a link the head adds only in the lockfile", { "pnpm-lock.yaml": read("pnpm-lock.yaml").replace("      '@harvieux/verify-guard':\n", "      zz-lock:\n        specifier: link:vendor/zz-lock\n        version: link:vendor/zz-lock\n      '@harvieux/verify-guard':\n") }, "vendor/zz-lock", 'the target of `pnpm-lock.yaml importers["."].devDependencies.zz-lock.specifier` ("link:vendor/zz-lock")'],
    // 53-S1-2: a link: or file: value in any other place pnpm reads one.
    ["a link the head adds only to a lockfile snapshot", { "pnpm-lock.yaml": read("pnpm-lock.yaml").replace("\nsnapshots:\n\n", "\nsnapshots:\n\n  zz-host@1.0.0:\n    dependencies:\n      zz-snap: link:vendor/zz-snap\n\n") }, "vendor/zz-snap", 'the target of `pnpm-lock.yaml snapshots.zz-host@1.0.0.dependencies.zz-snap` ("link:vendor/zz-snap")'],
    ["a link the head adds only to the lockfile's overrides", { "pnpm-lock.yaml": read("pnpm-lock.yaml").replace("overrides:\n  tldts-core: ^7.4.22\n", "overrides:\n  tldts-core: ^7.4.22\n  zz-over: link:vendor/zz-over\n") }, "vendor/zz-over", 'the target of `pnpm-lock.yaml overrides.zz-over` ("link:vendor/zz-over")'],
    ["a file: override the head adds to pnpm-workspace.yaml", { "pnpm-workspace.yaml": read("pnpm-workspace.yaml").replace("overrides:\n  tldts-core: ^7.4.22\n", "overrides:\n  tldts-core: ^7.4.22\n  zz-ws: file:vendor/zz-ws\n") }, "vendor/zz-ws", 'the target of `pnpm-workspace.yaml overrides.zz-ws` ("file:vendor/zz-ws")'],
    ["a link override the head adds to package.json's pnpm.overrides", { "package.json": manifestWith((pkg) => void (pkg.pnpm = { overrides: { "zz-pkg": "link:vendor/zz-pkg" } })) }, "vendor/zz-pkg", 'the target of `package.json pnpm.overrides.zz-pkg` ("link:vendor/zz-pkg")'],
    ["a file: resolution the head adds to package.json", { "package.json": manifestWith((pkg) => void (pkg.resolutions = { "zz-res": "file:vendor/zz-res" })) }, "vendor/zz-res", 'the target of `package.json resolutions.zz-res` ("file:vendor/zz-res")'],
    ["a directory resolution the head adds to the lockfile", { "pnpm-lock.yaml": read("pnpm-lock.yaml").replace("\npackages:\n\n", "\npackages:\n\n  zz-dir@file:vendor/zz-dir:\n    resolution: {directory: vendor/zz-dir, type: directory}\n\n") }, "vendor/zz-dir", "the directory `packages.zz-dir@file:vendor/zz-dir` in pnpm-lock.yaml resolves to"],
  ])("rates a file under %s High", (_label, files, dir, why) => {
    const head = withFiles(files);
    const path = `${dir}/index.mjs`;
    expect(reasonOf(answerOf(diffOf(path, "+x"), head, head), path)).toBe(chained(dir, why));
    expect(answerOf(diffOf(path, "+x"), fsReader).tier).toBe("medium");
  });

  // Fail closed: a chain the rule does not read whole makes every changed path High, with why; main's own chain reads whole.
  const UNKNOWN = `security pass: ${CHAIN}, which is not known (`;
  it.each([
    ["package.json does not parse", { "package.json": "{\n" }, [], "package.json does not parse as one JSON object with unique keys, at the head"],
    ["package.json repeats a key", { "package.json": `{"scripts": {"verify": "node tools/local-yield.mjs"}, "scripts": {"verify": "true"}}\n` }, [], "package.json does not parse as one JSON object with unique keys, at the head"],
    ["a link target outside the repository", { "package.json": manifestWith((pkg) => void (pkg.devDependencies.zz = "link:../zz")) }, [], 'the target of the `devDependencies.zz` dependency of package.json ("link:../zz") names `../zz`, outside the repository, at the head'],
    ["an absolute file: target", { "package.json": manifestWith((pkg) => void (pkg.devDependencies.zz = "file:/opt/zz")) }, [], 'the target of the `devDependencies.zz` dependency of package.json ("file:/opt/zz") names `/opt/zz`, outside the repository, at the head'],
    ["a link target through a symbolic link", { "package.json": manifestWith((pkg) => void (pkg.devDependencies.zz = "link:vendor/zz-linked/pkg")) }, ["vendor/zz-linked"], 'the target of the `devDependencies.zz` dependency of package.json ("link:vendor/zz-linked/pkg") names `vendor/zz-linked/pkg`, a symbolic link or under one, at the head'],
    ["a lockfile link target outside the repository", { "pnpm-lock.yaml": read("pnpm-lock.yaml").replace("        version: link:vendor/verify-guard\n", "        version: link:../zz\n") }, [], 'the target of `pnpm-lock.yaml importers["."].devDependencies.@harvieux/verify-guard.version` ("link:../zz") names `../zz`, outside the repository, at the head'],
    ["a lockfile value holds link: after its start", { "pnpm-lock.yaml": read("pnpm-lock.yaml").replace("overrides:\n  tldts-core: ^7.4.22\n", "overrides:\n  tldts-core: ^7.4.22\n  zz-mid: npm:zz@link:vendor/zz-mid\n") }, [], '`pnpm-lock.yaml overrides.zz-mid` holds "npm:zz@link:vendor/zz-mid", a `link:` or `file:` value the rule does not place, at the head'],
    ["the lockfile does not parse as plain YAML", { "pnpm-lock.yaml": "lockfileVersion: &v '9.0'\nother: *v\n" }, [], "pnpm-lock.yaml uses an anchor, which pnpm's YAML reader may read otherwise, at the head"],
    ["a reached script uses a command substitution", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && $(cat zz)")) }, [], 'the package.json script `verify:steps` uses shell syntax the rule does not follow ("$"), at the head'],
    ["a reached script quotes a word", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && node 'tools/zz.mjs'")) }, [], "the package.json script `verify:steps` uses shell syntax the rule does not follow (\"'\"), at the head"],
    ["a reached script runs npx", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && npx zz")) }, [], "the package.json script `verify:steps` runs `npx`, whose scripts or packages the rule does not follow, at the head"],
    ["a reached script runs pnpm with an option", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && pnpm --filter zz test")) }, [], "the package.json script `verify:steps` runs `pnpm --filter`, which does not name a script of package.json, at the head"],
    ["a reached script runs pnpm on a name that is no script", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && pnpm zz-missing")) }, [], "the package.json script `verify:steps` runs `pnpm zz-missing`, which does not name a script of package.json, at the head"],
    // 53-S1-1 (a)-(e): an assignment whose value is a path or an option, before the command or after env; env with an
    // option; a pnpm built-in that shares a script's name; a command that changes folder or sources a file.
    ["a reached script sets NODE_OPTIONS before a command", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && NODE_OPTIONS=--import=./tools/zz-preload.mjs pnpm validate:env-census")) }, [], 'the package.json script `verify:steps` sets `NODE_OPTIONS` to "--import=./tools/zz-preload.mjs", a value the rule does not read, at the head'],
    ["a reached script sets NODE_OPTIONS through env", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && env NODE_OPTIONS=--require=./zz/p.cjs pnpm lint")) }, [], 'the package.json script `verify:steps` sets `NODE_OPTIONS` to "--require=./zz/p.cjs", a value the rule does not read, at the head'],
    ["a reached script runs env with an option", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && env -S zz pnpm lint")) }, [], "the package.json script `verify:steps` runs `env -S`, an option of env the rule does not read, at the head"],
    ["a reached script runs a bare pnpm name that is also a script", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && pnpm test")) }, [], "the package.json script `verify:steps` runs `pnpm test`, which pnpm runs as its own command when it has one of that name; only `pnpm run test`, or a name holding `:`, is read as the script, at the head"],
    // 53-S2-1 (1), (2): pnpm commands of the reviewers' measurements, each beside a script of the same name.
    ["a reached script runs `pnpm ci` beside a script `ci`", { "package.json": manifestWith((pkg) => {
      pkg.scripts["verify:steps"] += " && pnpm ci";
      pkg.scripts.ci = "node tools/zz-ci.mjs";
    }) }, [], "the package.json script `verify:steps` runs `pnpm ci`, which pnpm runs as its own command when it has one of that name; only `pnpm run ci`, or a name holding `:`, is read as the script, at the head"],
    ["a reached script runs `pnpm with current <script>` beside a script `with`", { "package.json": manifestWith((pkg) => {
      pkg.scripts["verify:steps"] += " && pnpm with current zz-hidden";
      pkg.scripts.with = "node tools/zz-with.mjs";
      pkg.scripts["zz-hidden"] = "node tools/zz-hidden.mjs";
    }) }, [], "the package.json script `verify:steps` runs `pnpm with`, which pnpm runs as its own command when it has one of that name; only `pnpm run with`, or a name holding `:`, is read as the script, at the head"],
    // 53-S2-1 (3): node runs a package.json script by --run; one that names no script, and code given as text, are not read.
    ["a reached script runs `node --run` on a name that is no script", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && node --run zz-missing")) }, [], "the package.json script `verify:steps` runs `node --run zz-missing`, which does not name a script of package.json, at the head"],
    ["a reached script runs node on code given as text", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && node --eval=zz")) }, [], "the package.json script `verify:steps` runs `node --eval=zz`, which runs text as code, at the head"],
    ["a reached script changes folder", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && cd tools && node zz-preload.mjs")) }, [], "the package.json script `verify:steps` runs `cd`, which changes the folder the rest runs in or runs other text as a command, at the head"],
    ["a reached script sources a file with `.`", { "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && . tools/zz-env.sh")) }, [], "the package.json script `verify:steps` runs `.`, which changes the folder the rest runs in or runs other text as a command, at the head"],
    ["a reached script is not a string", { "package.json": manifestWith((pkg) => void ((pkg.scripts as Record<string, unknown>)["verify:steps"] = ["pnpm", "lint"])) }, [], "the package.json script `verify:steps` is not a string, at the head"],
  ] as const)("rates every changed path High when %s", (_label, files, links, detail) => {
    const head = withFiles(files, links);
    const result = answerOf(diffOf("package.json", "+x") + diffOf("src/zz-ordinary.ts", "+x"), head);
    expect(tiers(result)).toEqual({ "package.json": "high", "src/zz-ordinary.ts": "high" });
    expect(reasonOf(result, "src/zz-ordinary.ts")).toBe(`${UNKNOWN}${detail}), so no changed path is known to be outside it`);
  });

  // 53-S1-1 (c): an operand naming a file or folder is a path whatever its shape: no extension, a dotfile, a folder.
  // 53-S2-1 (4): so is the plain value of an assignment. 53-S2-1 (3): `node --run` is a script call, after a wrapper too.
  it.each([
    ["a root file with no extension handed to node", " && node zz-runner", ["zz-runner"], "zz-runner", "zz-runner", "verify:steps"],
    ["a root file with no extension handed to a path in the tree", " && tools/harvey-tsx zz-verifyrun", ["zz-verifyrun"], "zz-verifyrun", "zz-verifyrun", "verify:steps"],
    ["a root folder handed to node", " && node zz-entry", ["zz-entry"], "zz-entry/index.ts", "zz-entry", "verify:steps"],
    ["a dotfile an option takes as its next word", " && node --env-file .env.zz-verify zz.mjs", [], ".env.zz-verify", ".env.zz-verify", "verify:steps"],
    ["a root file the plain value of an assignment names", " && TSX_TSCONFIG_PATH=zz_alttsconfig tools/harvey-tsx src/cli/doctrine.ts", ["zz_alttsconfig"], "zz_alttsconfig", "zz_alttsconfig", "verify:steps"],
    ["a file of a script `node --run` calls", " && node --run zz-hidden", [], "tools/zz-hidden.mjs", "tools/zz-hidden.mjs", "zz-hidden"],
    ["a file of a script `node --run=` calls", " && node --run=zz-hidden", [], "tools/zz-hidden.mjs", "tools/zz-hidden.mjs", "zz-hidden"],
    ["a file of a script `node --run` calls after a wrapper", " && verify-guard node --run zz-hidden", [], "tools/zz-hidden.mjs", "tools/zz-hidden.mjs", "zz-hidden"],
    // 53-S3-1: a word a program in the tree is handed may be a script name it runs (`pnpm run "$1"` in a wrapper).
    ["a file of a script whose name a path program is handed", " && tools/zz-wrap.sh zz-evilrun", [], "tools/zz-e1.mjs", "tools/zz-e1.mjs", "zz-evilrun"],
    ["a file of a script whose name a path program is handed after `--`", " && node tools/local-yield.mjs --notice zz -- tools/zz-wrap.sh zz-evilrun", [], "tools/zz-e1.mjs", "tools/zz-e1.mjs", "zz-evilrun"],
    ["a file of a script whose name node's program is handed", " && node tools/zz-wrap.mjs zz-evilrun", [], "tools/zz-e1.mjs", "tools/zz-e1.mjs", "zz-evilrun"],
    ["a file of a script whose name a plain assignment value holds", " && ZZ_RUN=zz_evilrun tools/zz-wrap.sh", [], "tools/zz-e1.mjs", "tools/zz-e1.mjs", "zz_evilrun"],
  ] as const)("rates %s High", (_label, extra, rootNames, path, entry, script) => {
    const head = withFiles({ "package.json": manifestWith((pkg) => {
      pkg.scripts["verify:steps"] += extra;
      pkg.scripts["zz-hidden"] = "node tools/zz-hidden.mjs";
      pkg.scripts["zz-evilrun"] = "node tools/zz-e1.mjs";
      pkg.scripts.zz_evilrun = "node tools/zz-e1.mjs";
    }) }, [], rootNames);
    expect(reasonOf(answerOf(diffOf(path, "+x"), head, head), path)).toBe(chained(entry, `named by the package.json script \`${script}\``));
    expect(answerOf(diffOf(path, "+x"), fsReader).tier).toBe("medium");
  });

  // 53-S2-1: the command words the rule has a model for (the comment above OPERAND_BINS in src/review-scope.ts). Each one
  // below is read whole; any other word in command position is not read, with its reason.
  const UNDERSTOOD = [" && env CI=true node tools/local-yield.mjs --notice zz", " && verify-guard eslint .", " && knip", " && tools/harvey-tsx src/cli/doctrine.ts check", " && pnpm run lint", " && node tools/local-yield.mjs -- pnpm verify:guarded"];
  it.each(UNDERSTOOD)("reads the command words of %j whole", (extra) => {
    const head = withFiles({ "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += extra)) });
    expect(tiers(answerOf(diffOf("src/zz-ordinary.ts", "+x"), head, head))).toEqual({ "src/zz-ordinary.ts": "medium" });
  });
  it.each(["eslint", "knip", "verify-guard"])("finds the dependency binary %s the model names in node_modules/.bin", (bin) => {
    expect(existsSync(join(ROOT, "node_modules", ".bin", bin)), bin).toBe(true);
  });
  // The bare `pnpm <name>` calls the model reads as scripts (PNPM_BARE_SCRIPTS) were measured under this pin: a pnpm
  // upgrade fails here until each is measured to run its script under the new pnpm, and this row and the comment move.
  it("reads bare `pnpm lint`, `pnpm knip` and `pnpm test-only-exports` as scripts only under the pnpm they were measured with", () => {
    expect(PKG.packageManager, "measure the bare pnpm names in src/review-scope.ts PNPM_BARE_SCRIPTS under the new pnpm").toBe("pnpm@11.1.3");
    const head = withFiles({ "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && pnpm lint && pnpm knip && pnpm test-only-exports")) });
    expect(tiers(answerOf(diffOf("src/zz-ordinary.ts", "+x"), head, head))).toEqual({ "src/zz-ordinary.ts": "medium" });
  });
  it.each([
    ["sh", " && sh zz-runner"],
    ["vitest", " && vitest run"],
    ["tsx", " && tsx zz-entry"],
    ["-x", " && -x zz"],
    ["python3", " && node tools/local-yield.mjs -- python3 zz.py"],
    ["bash", " && verify-guard bash zz.sh"],
    ["tsx", " && env CI=true tsx zz.ts"],
  ])("does not read past the command word %s, which has no model, in %j", (word, extra) => {
    const head = withFiles({ "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += extra)) });
    const result = answerOf(diffOf("src/zz-ordinary.ts", "+x"), head);
    expect(reasonOf(result, "src/zz-ordinary.ts")).toBe(`${UNKNOWN}the package.json script \`verify:steps\` runs \`${word}\`, a command the rule has no model for, at the head), so no changed path is known to be outside it`);
  });

  // Main's own chain reads whole: `eslint .` names the root, not a sourced file, and a plain assignment, `pnpm run lint`
  // and `node --run lint` are read; so an ordinary path, a dependency bump and a document keep the tiers the other rules
  // give them.
  it("reads this checkout's own chain whole, so an ordinary path stays Medium", () => {
    expect(answerOf(diffOf("src/zz-ordinary.ts", "+x"), fsReader)).toMatchObject({ tier: "medium", paths: [{ path: "src/zz-ordinary.ts", tier: "medium", reason: "no Low or High rule matched (the default)" }] });
    const bumped = withFiles({ "package.json": manifestWith((pkg) => void (pkg.devDependencies.vitest = "4.9.9")) });
    expect(tiers(answerOf(diffOf("package.json", '+    "vitest": "4.9.9",'), bumped))).toEqual({ "package.json": "medium" });
    const pinned = withFiles({ "package.json": manifestWith((pkg) => void (pkg.packageManager = "pnpm@11.2.0")) });
    expect(tiers(answerOf(diffOf("package.json", '+  "packageManager": "pnpm@11.2.0",'), pinned))).toEqual({ "package.json": "medium" });
    expect(tiers(answerOf(diffOf("MODULES.md", "+x"), fsReader))).toEqual({ "MODULES.md": "low" });
    for (const extra of [" && CI=true FORCE_COLOR=0 pnpm lint", " && pnpm run lint", " && node --run lint"]) {
      const head = withFiles({ "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += extra)) });
      expect(tiers(answerOf(diffOf("src/zz-ordinary.ts", "+x"), head, head)), extra).toEqual({ "src/zz-ordinary.ts": "medium" });
    }
  });

  it("follows each script once, so a cycle and a long chain end", () => {
    const cycle = withFiles({ "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && pnpm run verify && pnpm run verify:guarded")) });
    expect(tiers(answerOf(diffOf("src/zz-ordinary.ts", "+x") + diffOf("tools/local-yield.mjs", "+x"), cycle, cycle))).toEqual({ "src/zz-ordinary.ts": "medium", "tools/local-yield.mjs": "high" });
    const long = withFiles({ "package.json": manifestWith((pkg) => {
      pkg.scripts.verify = "pnpm run zz-0";
      for (let i = 0; i < 500; i++) pkg.scripts[`zz-${i}`] = i === 499 ? "node tools/zz-last.mjs && pnpm run zz-0" : `pnpm run zz-${i + 1}`;
    }) });
    expect(reasonOf(answerOf(diffOf("tools/zz-last.mjs", "+x"), long, long), "tools/zz-last.mjs")).toBe(chained("tools/zz-last.mjs", "named by the package.json script `zz-499`"));
  });

  it("has no chain to follow in a tree without a package.json or without a verify script", () => {
    const none = withFiles({ "package.json": undefined });
    expect(answerOf(diffOf("tools/local-yield.mjs", "+x"), none, none).tier).toBe("medium");
    const noVerify = withFiles({ "package.json": manifestWith((pkg) => void delete pkg.scripts.verify) });
    expect(answerOf(diffOf("tools/local-yield.mjs", "+x"), noVerify, noVerify).tier).toBe("medium");
    // The link: dependency's target is read whatever the scripts say.
    expect(answerOf(diffOf("vendor/verify-guard/src/guard.mjs", "+x"), noVerify, noVerify).tier).toBe("high");
  });
});

// GitLab #2436: scanner-root.ts builds every scanner child's environment and refuses a scanner rooted in a client
// checkout, but starts no child, so the spawn policy does not name it; it was Medium. Each row runs with the spawn
// policy emptied, so the client-isolation rule alone must put it at High.
describe("client-isolation modules and their importers (GitLab #2436)", () => {
  const NO_POLICY = { ...INPUTS, spawnPolicyPaths: new Set<string>() };
  it.each([
    ["src/scan/scanner-root.ts", /^security pass: imports the client-isolation module `src\/client-child-env\.ts`/],
    ["src/client-child-env.ts", /^security pass: a client-isolation module: the environment of every child that runs client code/],
    ["src/client-git.ts", /^security pass: a client-isolation module: the one place Harvey starts git in a client checkout/],
    ["src/client-sandbox.ts", /^security pass: a client-isolation module: the sandbox of a child that runs client code/],
    ["tools/pii-classify.mjs", /^security pass: imports the client-isolation module `src\/client-child-env\.ts`/],
  ])("puts an ordinary edit to %s at High with the security pass, by the client-isolation rule alone", (path, reason) => {
    const diff = diffOf(path, "+const unrelated = 1;");
    expect(tierWith(NO_POLICY, diff, checkoutSource)).toMatchObject({ tier: "high", reviews: expect.arrayContaining(["defect", "security", "acceptance"]), paths: [{ path, reason: expect.stringMatching(reason) }] });
    expect(securityScope(parseUnifiedDiff(diff), new Set(), checkoutSource)).toEqual([{ path, reason: expect.stringMatching(/client-isolation module/) }]);
  });

  it("reads the import from the head source: a module that builds no client child's environment stays Medium", () => {
    const importing = (path: string): string => `import { clientChildEnv } from "${path}";\nexport const env = clientChildEnv(process.env, {});\n`;
    const planted = (text: string) => (): string => text;
    expect(tierWith(NO_POLICY, diffOf("src/scan/planted.ts", "+x"), planted(importing("../client-child-env.js"))).tier).toBe("high");
    expect(tierWith(NO_POLICY, diffOf("src/scan/planted.ts", "+x"), planted('import { OVERRIDES } from "../client-git.js";\n')).tier).toBe("high");
    expect(tierWith(NO_POLICY, diffOf("src/scan/planted.ts", "+x"), planted('import { statSafe } from "../fs-walk.js";\n')).tier).toBe("medium");
    // A deletion has no head source: the removed lines are read instead.
    expect(tierWith(NO_POLICY, diffOf("src/scan/planted.ts", '-import { scannerChildEnv, clientChildEnv } from "../client-child-env.js";')).tier).toBe("high");
    // 413-R1-2: the edit that drops the isolation import, read against a head source that no longer has it.
    const without = (text: string, specifier: string): string => text.split("\n").filter((line) => !line.includes(specifier)).join("\n");
    const dropped = [
      ["tools/pii-classify.mjs", ['-import { clientChildEnv } from "../src/client-child-env.js";', "-const env = clientChildEnv(process.env);", "+const env = process.env;"], without(read("tools/pii-classify.mjs"), "client-child-env.js")],
      ["src/scan/scanner-root.ts", ['-import { clientChildEnv } from "../client-child-env.js";', '-import { gitNotInstalled, OVERRIDES, overrideChannelRefusal } from "../client-git.js";'], without(without(read("src/scan/scanner-root.ts"), "client-child-env.js"), "client-git.js")],
      ["src/scan/planted.ts", ["-} from \"../client-git.js\";", '+} from "../fs-walk.js";'], 'import {\n  statSafe,\n} from "../fs-walk.js";\n'],
    ] as const;
    for (const [path, lines, head] of dropped) {
      expect(head, path).not.toMatch(/client-(?:child-env|git)\.js/);
      expect(tierWith(NO_POLICY, diffOf(path, ...lines), planted(head)), path).toMatchObject({ tier: "high", paths: [{ reason: expect.stringMatching(/^security pass: imports the client-isolation module /) }] });
    }
    expect(tierWith(NO_POLICY, diffOf("src/scan/planted.ts", '-import { statSafe } from "../fs-walk.js";'), planted("export const x = 1;\n")).tier).toBe("medium");
    // 413-R2-1: a move to another folder that drops the import in the same change; the removed line is the old path's.
    const moved = ["diff --git a/src/scan/planted.ts b/src/planted.ts", "similarity index 90%", "rename from src/scan/planted.ts", "rename to src/planted.ts", "--- a/src/scan/planted.ts", "+++ b/src/planted.ts", "@@ -1 +1 @@", '-import { OVERRIDES } from "../client-git.js";', '+import { statSafe } from "./fs-walk.js";', ""].join("\n");
    expect(tierWith(NO_POLICY, moved, planted('import { statSafe } from "./fs-walk.js";\n'))).toMatchObject({ tier: "high", paths: [{ path: "src/planted.ts", reason: expect.stringMatching(/imports the client-isolation module `src\/client-git\.ts`/) }, { path: "src/scan/planted.ts" }] });
    // A test file that imports one is left to the test rules.
    expect(tierWith(NO_POLICY, diffOf("src/scan/planted.test.ts", "+x"), planted(importing("../client-child-env.js"))).tier).toBe("medium");
  });
});

// GitLab #1929, operator ruling "narrow both" (2026-11-16).
const sha = (c: string): string => c.repeat(64);
const restamp = diffOf("src/secret-spawn-policy.json", `-      "reviewedSourceSha256": "${sha("a")}",`, `+      "reviewedSourceSha256": "${sha("b")}",`, `-        "sourceSha256": "${sha("c")}"`, `+        "sourceSha256": "${sha("d")}"`);
const rewritten = diffOf("src/secret-spawn-policy.json", '-      "reason": "the old rationale",', '+      "reason": "a new rationale",');
const CALL_SITE = [...POLICY].find((p) => p.startsWith("src/cli/") && !p.endsWith(".test.ts") && !securityGuardPaths().has(p) && !INPUTS.rendererModules.has(p))!;

describe("narrowed High tier (GitLab #1929, option 3)", () => {
  it("puts a spawn-policy change that only re-stamps fingerprints at Medium when no file it names changed", () => {
    expect(tierOf(restamp)).toMatchObject({ tier: "medium", paths: [{ path: "src/secret-spawn-policy.json", reason: "a spawn-policy re-stamp: only fingerprint values changed, and no file the policy names" }] });
    expect(tierOf(restamp + diffOf("src/planted.test.ts", '+spawn("node", ["x"]);')).tier).toBe("medium");
  });

  // !246 review 246-S1-1, failing closed: any changed line of a non-test file the policy names is High.
  it("keeps any change to a non-test file the spawn policy names High, re-stamp or not", () => {
    expect(tierWith(INPUTS, restamp + diffOf(CALL_SITE, "+// a comment"), checkoutSource)).toMatchObject({
      tier: "high",
      paths: [{ path: "src/secret-spawn-policy.json", tier: "high" }, { path: CALL_SITE, tier: "high", reason: "security pass: an input of an audited child-process policy row" }],
    });
  });

  const lineEdit = (path: string, find: string, replace: (line: string) => string): string => {
    const lines = read(path).split("\n");
    const n = lines.findIndex((l) => l.includes(find)) + 1;
    expect(n, `${path}: ${find}`).toBeGreaterThan(0);
    return [`diff --git a/${path} b/${path}`, `--- a/${path}`, `+++ b/${path}`, `@@ -${n} +${n} @@`, `-${lines[n - 1]}`, `+${replace(lines[n - 1]!)}`, ""].join("\n");
  };
  it.each([
    ["src/lighthouse.ts", ': ["run", "start", "--", "-p", String(port)]', (l: string) => l.replace("String(port)]", 'String(port), process.env.SUPABASE_DB_URL ?? ""]')],
    ["src/cli/validate-acceptance.ts", '"issue", "view", String(issue), ...where,', (l: string) => l.replace("...where,", '...where, process.env.GITLAB_HOST ?? "",')],
    ["src/history-publication-inspection.ts", "const env = { PATH: process.env.PATH", (l: string) => l.replace("const env = { PATH:", "const env = { ...process.env, PATH:")],
    ["src/history-publication-inspection.ts", 'version = (await run(pin.path, ["version"]', (l: string) => l.replace('["version"]', '["version", dir]')],
    // The fix tier's git argv: since GitLab #2348 execute.ts hands it to src/client-git.ts (an input of the launcher's
    // policy rows) instead of spawning git itself, so the repro now slips the variable into that call's arguments.
    ["src/fix/execute.ts", "return (await runClientGitAsync(cwd, args)).trim();", (l: string) => l.replace("cwd, args)", 'cwd, [...args, process.env.GIT_DIR ?? ""])')],
  ])("keeps the !246 review's repro in %s High, with and without a policy re-stamp", (path, find, replace) => {
    expect(POLICY.has(path), path).toBe(true);
    const edit = lineEdit(path, find, replace);
    expect(tierWith(INPUTS, edit, checkoutSource).tier).toBe("high");
    expect(tierWith(INPUTS, restamp + edit, checkoutSource)).toMatchObject({ tier: "high", paths: [{ tier: "high" }, { path, tier: "high" }] });
  });

  it("keeps any other spawn-policy change High, and the files the policy names with it", () => {
    expect(tierOf(rewritten + diffOf(CALL_SITE, "+const total = a + b;")).paths.map((p) => p.tier)).toEqual(["high", "high"]);
    expect(tierOf(diffOf("src/secret-spawn-policy.json", `-      "reviewedSourceSha256": "${sha("a")}",`, `+      "reviewedSourceSha256": "${sha("b")}",`, '+      "disposition": "no-target-secret",')).tier).toBe("high");
  });

  // The #1929 verifier's repros at src/scan/supabase-splinter.ts: both re-stamp the policy and nothing else.
  const SPLINTER = "src/scan/supabase-splinter.ts";
  const splinterLines = read(SPLINTER).split("\n");
  const lineOf = (text: string): number => splinterLines.findIndex((l) => l.includes(text)) + 1;
  const at = (n: number, ...changed: string[]): string =>
    [`diff --git a/${SPLINTER} b/${SPLINTER}`, `--- a/${SPLINTER}`, `+++ b/${SPLINTER}`, `@@ -${n} +${n - (changed.every((c) => c.startsWith("-")) ? 1 : 0)},${changed.filter((c) => c.startsWith("+")).length} @@`, ...changed, ""].join("\n");

  it("keeps a deleted assertNoSecretInArgv call High: a changed line naming a guard's export is a security line", () => {
    const n = lineOf('assertNoSecretInArgv("runSplinter"');
    expect(POLICY.has(SPLINTER)).toBe(true);
    expect(INPUTS.guardExports.get("assertNoSecretInArgv")).toBe("src/secret-argv.ts");
    expect(tierWith(INPUTS, restamp + at(n, `-${splinterLines[n - 1]}`), checkoutSource)).toMatchObject({ tier: "high", paths: [{}, { path: SPLINTER, tier: "high" }] });
    expect(tierOf(diffOf("src/scan/unlisted-file.ts", `-${splinterLines[n - 1]}`))).toMatchObject({ tier: "high", paths: [{ reason: "security pass: changes a use of `assertNoSecretInArgv` (`src/secret-argv.ts`)" }] });
  });

  it("keeps a re-stamped argv change High", () => {
    const n = lineOf("const argv = [conninfo, ");
    const old = splinterLines[n - 1]!;
    const result = tierWith(INPUTS, restamp + at(n, `-${old}`, `+${old.replace("[conninfo, ", "[connectionString, ")}`), checkoutSource);
    expect(result).toMatchObject({ tier: "high", paths: [{}, { path: SPLINTER, tier: "high" }] });
  });

  it("keeps a re-stamped file's own spawn line High", () => {
    expect(tierWith(INPUTS, restamp + diffOf(CALL_SITE, '+const r = spawnSync("git", ["log"]);'), checkoutSource)).toMatchObject({ tier: "high", paths: [{}, { path: CALL_SITE, tier: "high" }] });
  });

  it.each([
    ["src/planted.test.ts", ['+const r = spawnSync("node", ["x"], { encoding: "utf8" });'], "medium"],
    ["src/__fixtures__/planted/run.ts", ['+spawn("node", ["x"]);'], "medium"],
    ["src/planted.test.ts", ['+const r = spawnSync("node", ["x"], {', "+  env: { ...process.env, PLANTED: \"1\" },"], "high"],
    ["src/planted.test.ts", ['+const r = spawnSync("node", ["x"], { env: childEnv });'], "high"],
    ["src/planted.test.ts", ["+delete cleanEnv.PLANTED;", '+spawn("node", ["x"]);'], "high"],
    ["src/planted.test.ts", ["+const options = withEnvironment(childEnvironment);", '+const r = spawnSync("node", ["x"], options);'], "high"],
    ["src/planted-module.ts", ['+const r = spawnSync("node", ["x"], { encoding: "utf8" });'], "high"],
  ])("tiers %s's spawn change %j at %s: a test's spawn is High only when the change passes or strips an environment", (path, lines, tier) => {
    expect(tierOf(diffOf(path, ...lines)).tier).toBe(tier);
  });

  it("reads test files the way the spawn-policy guard leaves them out", () => {
    const guard = read("src/secret-spawn-guard.test.ts");
    const mine = read("src/review-scope.ts");
    expect(/^const TEST_SOURCE_FILE = (\/.+\/);$/m.exec(mine)?.[1]).toBe(/^const TEST_FILE = (\/.+\/);$/m.exec(guard)?.[1]);
    const dirs = (source: string, name: string) => JSON.parse(`[${new RegExp(`^const ${name} = new Set\\(\\[(.+)\\]\\);$`, "m").exec(source)?.[1] ?? ""}]`) as string[];
    expect(dirs(mine, "TEST_SOURCE_DIRECTORIES").sort()).toEqual(dirs(guard, "OMIT_DIRECTORIES").filter((d) => d !== "node_modules").sort());
  });

  it("covers the finding-document matrix and the modules the renderer's bindings reach", () => {
    expect(INPUTS.rendererModules.has("src/findings-boundary.ts")).toBe(true);
    for (const path of ["src/findings-boundary.ts", "src/audit-completeness.ts"]) {
      expect(tierOf(diffOf(path, "+const total = 1;")), path).toMatchObject({ tier: "high", operatorSignoff: "required", operatorSignoffReasons: [{ path, reason: expect.stringContaining(" via src/") }] });
    }
  });

  // !246 review 246-R2-2: the walk follows the symbols the renderer uses, not whole modules.
  it("reaches src/scan/supabase-advisor-cwe.ts through cwe-map's CWE decision, with sign-off required", () => {
    expect(INPUTS.rendererModules.get("src/scan/supabase-advisor-cwe.ts")).toContain("via src/cwe-map.ts");
    expect(tierOf(diffOf("src/scan/supabase-advisor-cwe.ts", "+const total = 1;"))).toMatchObject({ tier: "high", operatorSignoff: "required", operatorSignoffReasons: [{ path: "src/scan/supabase-advisor-cwe.ts" }] });
  });

  // !246 review 246-R3-1: the renderer imports no types, yet renders the document the schema types.
  it("seeds the walk from the schema's FindingsDocument and Finding, so conservation-ledger.ts needs sign-off", () => {
    expect(read("src/findings.ts")).toContain('typeof import("./conservation-ledger.js").conservationLedger');
    expect(INPUTS.rendererModules.get("src/conservation-ledger.ts")).toBe("report-template/render.mjs via src/findings.ts");
    expect(tierWith(INPUTS, diffOf("src/conservation-ledger.ts", "+const total = 1;"), checkoutSource)).toMatchObject({ tier: "high", operatorSignoff: "required", operatorSignoffReasons: [{ path: "src/conservation-ledger.ts" }] });
  });

  // GitLab #1939: the seed is entered only through a renderer file that loads the schema directly. When the
  // renderer stops doing that the walk used to lose the document's types without a word.
  it("throws a clear error when no renderer file loads src/findings.ts directly, instead of dropping the seed", () => {
    expect(() => tierInputs(fsReader)).not.toThrow();
    const moved: TreeReader = { ...fsReader, read: (path) => fsReader.read(path)?.replaceAll('loadTs("../src/findings.ts"', 'loadTs("../src/findings-moved.ts"') };
    expect(read("report-template/render.mjs")).toContain('loadTs("../src/findings.ts"');
    expect(() => tierInputs(moved)).toThrow(/no report-template\/\*\.mjs file loads src\/findings\.ts directly.*FindingsDocument and Finding declarations are not seeded/);
  });

  it("leaves process and filesystem infrastructure out of the walk", () => {
    for (const infrastructure of ["src/process-group-cpu.ts", "src/guard-mutation-process.ts", "src/fs-walk.ts", "src/scan/scan-scope.ts"]) {
      expect(INPUTS.rendererModules.has(infrastructure), infrastructure).toBe(false);
    }
    expect(tierWith(INPUTS, diffOf("src/process-group-cpu.ts", "+// a comment"), checkoutSource)).toMatchObject({ operatorSignoff: "not-required" });
  });

  // !246 review 246-R3-2: a spawn-policy path is a leaf only when the walk reaches it through src/; one
  // the renderer loads itself is rendered (sections.mjs renders BUILT_BUNDLE_SCAN_LIMITS).
  it("keeps a spawn-policy path the renderer loads directly in the walk, with sign-off required", () => {
    const loaded = "src/scan/built-bundle-secrets.ts";
    expect(read("report-template/sections.mjs")).toContain(`loadTs("../${loaded}"`);
    expect(POLICY.has(loaded)).toBe(true);
    expect(INPUTS.rendererModules.get(loaded)).toBe("report-template/sections.mjs");
    expect(tierWith(INPUTS, diffOf(loaded, "+// a comment"), checkoutSource)).toMatchObject({ tier: "high", operatorSignoff: "required", operatorSignoffReasons: [{ path: loaded }] });
  });

  it("reaches a symbol through a type-position import(), and only the symbols a reached declaration uses", () => {
    const files: Record<string, string> = {
      "report-template/zz.mjs": 'const { render } = await loadTs("../src/zz-a.ts", import.meta.url);\nconst { validateFindings } = await loadTs("../src/findings.ts", import.meta.url);\n',
      "src/findings.ts": "export function validateFindings() { return 1; }\nexport type FindingsDocument = { x: number };\nexport type Finding = { y: number };\n",
      "src/zz-a.ts": 'import { used, unused } from "./zz-b.js";\nimport { helper } from "./zz-e.js";\nimport { serveCommand } from "./lighthouse.js";\nimport { LABEL } from "./scan/zz-producer.js";\nexport function render(x: ReturnType<typeof import("./zz-c.js").shape>) { return used(x) && LABEL && serveCommand; }\nexport function other() { return unused() + helper; }\n',
      "src/zz-e.ts": "export const helper = 1;\n",
      "src/zz-b.ts": 'export const used = (x: unknown) => x;\nexport const unused = () => 1;\n',
      "src/zz-c.ts": "export function shape() { return 1; }\n",
      "src/zz-d.ts": "export const never = 1;\n",
      "src/scan/zz-producer.ts": 'import type { Finding } from "../findings.js";\nexport const LABEL = "x";\nexport function scan(): Finding[] { return []; }\n',
    };
    const reader: TreeReader = { read: (path) => files[path] ?? fsReader.read(path), list: (d) => (d === "report-template" ? ["zz.mjs"] : fsReader.list(d)), linked: fsReader.linked };
    const walked = inputsOf(reader).rendererModules;
    // zz-e.ts is imported, but only by other(), which nothing the renderer uses reaches. zz-producer.ts
    // declares a function returning Finding[], a finding producer the walk does not enter. lighthouse.ts is
    // a spawn-policy path reached through src/: a leaf, High by the policy rule, with no sign-off.
    expect(POLICY.has("src/lighthouse.ts")).toBe(true);
    expect([...walked.keys()].sort()).toEqual(["src/findings.ts", "src/zz-a.ts", "src/zz-b.ts", "src/zz-c.ts"]);
    expect(walked.get("src/zz-c.ts")).toBe("report-template/zz.mjs via src/zz-a.ts");
  });

  it("stops at finding producers, which reach the document only through validateFindings", () => {
    for (const producer of ["src/scan/semgrep.ts", "src/scan/dependencies.ts"]) {
      expect(read(producer), producer).toMatch(/\)\s*:\s*(?:Promise<\s*)?(?:readonly\s+)?Finding\[\]/);
      expect(INPUTS.rendererModules.has(producer), producer).toBe(false);
    }
  });

  it("puts an approved-wording edit of the doctrine baseline at Medium, the path src/doctrine.ts names", () => {
    expect(read("src/doctrine.ts")).toContain('const BASELINE_PATH = "doctrine/baseline.json";');
    expect(tierOf(diffOf("doctrine/baseline.json", `-    "sha": "${sha("a")}",`, `+    "sha": "${sha("b")}",`))).toMatchObject({ tier: "medium", paths: [{ reason: expect.stringContaining("doctrine approval baseline") }] });
  });
});

// GitLab #1932 and #1934: the High tier and the security pass saw a guard only through an export's own name or
// a declaration named redact/scrub. Both gaps dropped a protection without any line naming either.
const lineDiff = (path: string, find: string, replace: (line: string) => string): string => {
  const lines = read(path).split("\n");
  const n = lines.findIndex((l) => l.includes(find)) + 1;
  expect(n, `${path}: ${find}`).toBeGreaterThan(0);
  return [`diff --git a/${path} b/${path}`, `--- a/${path}`, `+++ b/${path}`, `@@ -${n} +${n} @@`, `-${lines[n - 1]}`, `+${replace(lines[n - 1]!)}`, ""].join("\n");
};
const ADMISSION = ["import { SecretRegistry } from \"./secret-argv.js\";", "", "export function admit(state: { secrets: SecretRegistry }, argv: string[]): void {", '  state.secrets.assertArgvClean("zz admission", argv);', "}", ""].join("\n");
const CHECK_LINE = '  state.secrets.assertArgvClean("zz admission", argv);';
const noGuards = { ...INPUTS, guardExports: new Map<string, string>(), guardMethods: new Map<string, Set<string>>() };
const scopeWith = (inputs: Pick<typeof INPUTS, "guardExports" | "guardMethods">, diff: string, source: string) => securityScope(parseUnifiedDiff(diff), INPUTS.spawnPolicyPaths, () => source, inputs);
const METHOD_REASON = "changes a call to `.assertArgvClean()`, a method of an exported class or object of `src/secret-argv.ts`";

describe("a method of a guard's exported class (GitLab #1932)", () => {
  it("reads the instance methods from the guards' source: public ones, no constructor, accessor, static or private member", () => {
    expect(INPUTS.guardMethods.get("assertArgvClean")).toEqual(new Set(["src/secret-argv.ts"]));
    expect([...INPUTS.guardMethods.keys()]).toEqual(expect.arrayContaining(["register", "clear", "redact"]));
    for (const name of ["constructor", "size"]) expect(INPUTS.guardMethods.has(name), name).toBe(false);
    const planted: TreeReader = { ...fsReader, read: (path) => (path === "src/secret-argv.ts" ? read(path).replace("  assertArgvClean(", "  assertPlantedClean(site: string): void {}\n\n  private hiddenPlanted(): void {}\n\n  static staticPlanted(): void {}\n\n  assertArgvClean(") : fsReader.read(path)) };
    const found = inputsOf(planted).guardMethods;
    expect(found.get("assertPlantedClean")).toEqual(new Set(["src/secret-argv.ts"]));
    for (const name of ["hiddenPlanted", "staticPlanted"]) expect(found.has(name), name).toBe(false);
  });

  it("discovers the methods of an exported object too, and not a function it merely holds in a field it never exports", () => {
    const planted: TreeReader = { ...fsReader, read: (path) => (path === "src/secret-argv.ts" ? `${read(path)}\nexport const plantedGate = { check() {}, run: () => 1, name: "x" };\nconst unexported = { hidden() {} };\n` : fsReader.read(path)) };
    const found = inputsOf(planted).guardMethods;
    expect([...found.keys()]).toEqual(expect.arrayContaining(["check", "run"]));
    for (const name of ["name", "hidden"]) expect(found.has(name), name).toBe(false);
  });

  it("rates a deleted state.secrets.assertArgvClean(...) High in a file outside every list and the renderer walk, and Medium with the rule removed", () => {
    const path = "src/zz-admission.ts";
    const diff = diffOf(path, `-${CHECK_LINE}`);
    expect(POLICY.has(path) || INPUTS.rendererModules.has(path)).toBe(false);
    expect(tierWith(INPUTS, diff, () => ADMISSION)).toMatchObject({ tier: "high", reviews: ["defect", "security", "acceptance"], paths: [{ path, tier: "high", reason: `security pass: ${METHOD_REASON}` }] });
    expect(tierWith(noGuards, diff, () => ADMISSION)).toMatchObject({ tier: "medium", paths: [{ path, tier: "medium" }] });
    expect(scopeWith(INPUTS, diff, ADMISSION)).toEqual([{ path, reason: METHOD_REASON }]);
    expect(scopeWith(noGuards, diff, ADMISSION)).toEqual([]);
  });

  it("needs the evidence a guard is in play: a file that imports none of them keeps its Medium, and so does an unrelated line", () => {
    const path = "src/zz-admission.ts";
    const unrelated = 'import { Other } from "./other.js";\nexport const f = (s: Other) => s.assertArgvClean("a", []);\n';
    expect(tierWith(INPUTS, diffOf(path, `-${CHECK_LINE}`), () => unrelated).tier).toBe("medium");
    expect(tierWith(INPUTS, diffOf(path, "-  cache.clear();"), () => unrelated).tier).toBe("medium");
    // The cost of keying on the file: a `.clear()` of a Map in a file that imports a guard is High too.
    expect(tierWith(INPUTS, diffOf(path, "-  cache.clear();"), () => ADMISSION).tier).toBe("high");
  });

  it("reads a call written over a line break, and an optional call", () => {
    for (const line of ['    .assertArgvClean("zz admission", argv);', '  state.secrets?.assertArgvClean("zz admission", argv);', '  state.secrets?.assertArgvClean?.("zz admission", argv);']) {
      expect(tierWith(INPUTS, diffOf("src/zz-admission.ts", `-${line}`), () => ADMISSION).tier, line).toBe("high");
    }
  });
});

describe("a local binding of a guard call (GitLab #1934)", () => {
  const ALIAS_REASON = /^changes a use of `\w+`, a local binding of a call to `\w+` \(`src\/secret-(?:redact|argv)\.ts`\)$/;

  it("puts the removal of audit-context.ts's safeKeepingNames(report.reason) in the security pass, and only the new rule does", () => {
    const path = "src/audit-context.ts";
    const diff = lineDiff(path, "reason: safeKeepingNames(report.reason)", (l) => l.replace("safeKeepingNames(report.reason)", "report.reason"));
    expect(read(path)).toMatch(/const safe = \(value: string\): string => redactSecrets\(/);
    expect(tierWith(noGuards, diff, checkoutSource)).toMatchObject({ tier: "medium" });
    expect(securityScope(parseUnifiedDiff(diff), INPUTS.spawnPolicyPaths, checkoutSource)).toEqual([]);
    // The rule names the first guard call in what the binding returns; since GitLab #2495 that is the comparison's call.
    expect(tierWith(INPUTS, diff, checkoutSource)).toMatchObject({ tier: "high", paths: [{ path, tier: "high", reason: expect.stringContaining("security pass: changes a use of `safeKeepingNames`, a local binding of a call to `redactSecretsWithoutQuotedValues`") }] });
    expect(securityScope(parseUnifiedDiff(diff), INPUTS.spawnPolicyPaths, checkoutSource, INPUTS)).toEqual([{ path, reason: expect.stringMatching(ALIAS_REASON) }]);
  });

  // GitLab #2466 (425-S1-1): the capture's main redaction of a probe reason is the runner's keep-names redactor, a
  // non-guard export of src/audit-runners.ts. Its name has to match the redaction-line rule, or replacing the call with
  // the bare value rates Medium and no security review runs. GitLab #2502: the context calls the shared
  // redactHeldKeepingNamesMarked, which holds the two calls it made before.
  it.each([
    ["the keep-names call and its fallback", "redactHeldKeepingNamesMarked(value, target) ?? safe(value)", "value"],
    ["the keep-names call alone", "redactHeldKeepingNamesMarked(value, target) ?? safe(value)", "safe(value)"],
  ])("puts the removal of audit-context.ts's keep-names redaction, %s, in the security pass", (_label, find, replacement) => {
    const path = "src/audit-context.ts";
    const diff = lineDiff(path, find, (l) => l.replace(find, replacement));
    expect(tierWith(INPUTS, diff, checkoutSource)).toMatchObject({ tier: "high", paths: [{ path, tier: "high", reason: expect.stringContaining("security pass: changes a redaction call or rule") }] });
    expect(securityScope(parseUnifiedDiff(diff), INPUTS.spawnPolicyPaths, checkoutSource, INPUTS)).toEqual([{ path, reason: "changes a redaction call or rule" }]);
  });

  // src/audit-runners.ts names itself a spawn-policy path, so the real file is High by that route whatever this
  // rule says; the same wrapper, copied from it into a file outside every list, is what the rule has to find. heldCredentials,
  // which trimOut calls (GitLab #2502), is a stand-in here, so that the redactor-declaration rule does not find the file by
  // itself (GitLab #2466). GitLab #2495, #2554, #3614: trimOut hands redactTerminalText its steps, and the last of
  // them returns hideQuotedValuesThrough(...), so the binding is found through that call.
  it("puts the removal of a trimOut(...) wrapper, copied from audit-runners.ts into a file outside every list, in the security pass", () => {
    const lines = read("src/audit-runners.ts").split("\n");
    const start = lines.findIndex((l) => l.startsWith("const trimOut = "));
    const definition = lines.slice(start, lines.indexOf("});", start) + 1).join("\n");
    expect(definition).toContain("withMainRedaction(");
    expect(definition.match(/^const /gm)).toHaveLength(1);
    expect(POLICY.has("src/audit-runners.ts")).toBe(true);
    const path = "src/zz-runners.ts";
    const hops = "const heldValues = (): string[] => [];\n";
    const copied = definition.replaceAll("heldCredentials", "heldValues");
    const source = `import { childOutputExcerpt, stripTerminalControls } from "./terminal-text.js";\nimport { redactSecrets } from "./secret-redact.js";\n${hops}${copied}\nexport const excerpt = (output: string) => trimOut(output, 400);\n`;
    const diff = diffOf(path, "-export const excerpt = (output: string) => trimOut(output, 400);", "+export const excerpt = (output: string) => output;");
    expect(POLICY.has(path) || INPUTS.rendererModules.has(path)).toBe(false);
    expect(tierWith(noGuards, diff, () => source).tier).toBe("medium");
    expect(tierWith(INPUTS, diff, () => source)).toMatchObject({ tier: "high", paths: [{ path, reason: expect.stringContaining("security pass: changes a use of `trimOut`, a local binding of a call to `hideQuotedValuesThrough`") }] });
    expect(scopeWith(INPUTS, diff, source)).toEqual([{ path, reason: expect.stringMatching(ALIAS_REASON) }]);
  });

  it.each([
    ["an arrow wrapper", "const safe = (v: string) => redactSecrets(v, secrets);\n", "safe"],
    ["a function declaration that returns the call", "function clean(v: string): string {\n  return redactSecrets(v);\n}\n", "clean"],
    ["a wrapper of a wrapper", "const safe = (v: string) => redactSecrets(v);\nconst shown = (v: string) => `<${safe(v)}>`;\n", "shown"],
    ["a value bound to the call", "const clean = redactSecrets(text);\n", "clean"],
    ["a value bound to an awaited, cast call", "const clean = (await redactSecrets(text)) as string;\n", "clean"],
    ["a registry instance", "const registry = new SecretRegistry();\n", "registry"],
    ["a method-call wrapper", "const clean = (v: string) => helpers.redactSecrets(v);\n", "clean"],
  ])("finds %s by what it is initialised from, not by its name", (_label, declaration, name) => {
    const diff = diffOf("src/zz-wrapper.ts", `-  use(${name}(value));`, "+  use(value);");
    const source = `import { redactSecrets } from "./secret-redact.js";\n${declaration}export function f() {\n  use(${name}(value));\n}\n`;
    expect(scopeWith(INPUTS, diff, source)).toEqual([{ path: "src/zz-wrapper.ts", reason: expect.stringMatching(ALIAS_REASON) }]);
    expect(scopeWith(noGuards, diff, source)).toEqual([]);
  });

  it.each([
    ["a long function that merely calls a guard", "const run = () => {\n  const t = redactSecrets(a);\n  log(t);\n};\n", "run"],
    ["a value that holds the call inside a larger expression", "const label = prefix + redactSecrets(a);\n", "label"],
    ["a binding with an unrelated name and call", "const other = format(a);\n", "other"],
  ])("does not take %s for a wrapper", (_label, declaration, name) => {
    const diff = diffOf("src/zz-wrapper.ts", `-  use(${name}(value));`, "+  use(value);");
    const source = `import { redactSecrets } from "./secret-redact.js";\n${declaration}export function f() {\n  use(${name}(value));\n}\n`;
    expect(scopeWith(INPUTS, diff, source)).toEqual([]);
  });

  it("reads only code: a Markdown file that mentions a guard and a local name is prose, and a guard module is already in scope by path", () => {
    const source = "const safe = (v: string) => redactSecrets(v);\n";
    expect(scopeWith(INPUTS, diffOf("docs/zz.md", "-  safe(x)"), source)).toEqual([]);
    expect(scopeWith(INPUTS, diffOf("src/secret-redact.ts", "-  safe(x)"), source)).toEqual([{ path: "src/secret-redact.ts", reason: securityGuardPaths().get("src/secret-redact.ts") }]);
  });

  it("answers the same through the CLI, from the head commit, for audit-context.ts", () => {
    const run = cli(headDiffOf("src/audit-context.ts", "-        reason: safe(report.reason)", "+        reason: report.reason"), "--main", "HEAD");
    expect(run.status, run.stderr).toBe(0);
    expect(JSON.parse(run.stdout)).toMatchObject({ tier: "high", securityPass: true, matches: [{ path: "src/audit-context.ts", reason: expect.stringMatching(ALIAS_REASON) }] });
  });
});

describe("operator sign-off (GitLab #1929, option 2)", () => {
  it.each([
    [".gitlab-ci.yml", "the CI pipeline"],
    ["ci/gitlab/planted.sh", "the CI pipeline"],
    [".github/workflows/planted.yml", "the CI pipeline"],
    [".github/actions/planted/action.yml", "the CI pipeline"],
    ["supabase/migrations/20261116000000_planted.sql", "a database migration"],
    ["report-template/render.mjs", "the client report renderer or its data"],
    ["report-template/findings.planted.json", "the client report renderer or its data"],
    ["src/findings.ts", expect.stringMatching(/^the client report or finding schema \(a module `report-template\/\w+\.mjs` loads\)$/)],
    ["tools/harvey-tsx", expect.stringMatching(/^a launch or redaction guard: /)],
    [".pnpmfile.mjs", expect.stringMatching(/^a launch or redaction guard: /)],
    ["src/cli/sync-stdio.ts", expect.stringMatching(/^a launch or redaction guard: /)],
    ["src/secret-redact.ts", expect.stringMatching(/^a launch or redaction guard: /)],
  ])("is required for %s", (path, reason) => {
    const result = tierOf(diffOf(path, "+an ordinary line"));
    expect(result).toMatchObject({ operatorSignoff: "required", operatorSignoffReasons: [{ path, reason }] });
    expect(result.reviews).toContain("operator");
  });

  // GitLab #2143: .pnpmfile.mjs imports this file and calls it before pnpm does anything, so a change to
  // it alone is a launch-guard change, through the CLI as well as the function.
  it("rates a change to src/symlinked-modules-guard.ts alone High, with the security review and the operator's sign-off", () => {
    const path = "src/symlinked-modules-guard.ts";
    const want = { tier: "high", reviews: ["defect", "security", "acceptance", "operator"], operatorSignoff: "required", operatorSignoffReasons: [{ path, reason: `a launch or redaction guard: ${securityGuardPaths().get(path)}` }] };
    expect(tierOf(diffOf(path, "-  return null;", "+  return undefined;"))).toMatchObject(want);
    const run = cli(diffOf(path, "-  return null;", "+  return undefined;"), "--main", "HEAD");
    expect(run.status, run.stderr).toBe(0);
    expect(JSON.parse(run.stdout)).toMatchObject(want);
  });

  it.each([
    ["a spawn-policy change", rewritten],
    ["a spawn-policy input", rewritten + diffOf(CALL_SITE, "+const total = a + b;")],
    ["the spawn-policy guard", diffOf("src/secret-spawn-guard.test.ts", "+// a comment")],
    ["a redactor outside the guards", diffOf("src/scan/unlisted-file.ts", "-  return redactSecrets(text);")],
    ["the tier rule itself", diffOf("src/review-scope.ts", "+// a comment")],
    ["a report-template README", diffOf("report-template/README.md", "+prose")],
  ])("is not required for %s, High or not", (_label, diff) => {
    const result = tierOf(diff);
    expect(result).toMatchObject({ operatorSignoff: "not-required", operatorSignoffReasons: [] });
    expect(result.reviews).not.toContain("operator");
  });
});

describe("reviewBinding (GitLab #1921)", () => {
  const repo = mkdtempSync(join(tmpdir(), "review-binding-"));
  afterAll(() => rmSync(repo, { recursive: true, force: true }));
  const run = (...args: string[]): string => {
    const result = spawnSync("git", ["-C", repo, "-c", "user.name=Review fixture", "-c", "user.email=review@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...args], { encoding: "utf8" });
    if (result.status !== 0) throw new Error(`git ${args.join(" ")}: ${result.stderr}`);
    return result.stdout.trim();
  };
  const git: Git = (args) => {
    const result = spawnSync("git", ["-C", repo, ...args], { encoding: "utf8" });
    return result.status === 0 ? result.stdout : undefined;
  };
  const commit = (file: string, text: string, message: string): string => {
    writeFileSync(join(repo, file), text);
    run("add", file);
    run("commit", "-qm", message);
    return run("rev-parse", "HEAD");
  };
  run("init", "-q", "-b", "main");
  commit("base.txt", "base\n", "base");
  run("checkout", "-qb", "topic");
  const reviewed = commit("feature.txt", "one\n", "feature");
  run("checkout", "-q", "main");
  commit("other.txt", "main moved\n", "main moves");
  run("checkout", "-q", "topic");
  run("rebase", "-q", "main");
  const rebased = run("rev-parse", "HEAD");
  const added = commit("more.txt", "two\n", "a new commit");
  run("checkout", "-q", "--detach", rebased);
  writeFileSync(join(repo, "feature.txt"), "one, changed\n");
  run("commit", "-qa", "--amend", "--no-edit");
  const amended = run("rev-parse", "HEAD");

  it("binds a verdict to the head it names", () => {
    expect(reviewBinding(reviewed, reviewed, "main", git).binding).toBe("exact");
  });

  it("keeps a verdict bound across a rebase that git range-diff pairs as identical", () => {
    expect(rebased).not.toBe(reviewed);
    expect(reviewBinding(reviewed, rebased, "main", git)).toMatchObject({ binding: "rebase-identical", detail: expect.stringContaining("every commit identical") });
  });

  it("unbinds it when the branch gains a commit, the rebase changed a patch, or the sha is unknown", () => {
    expect(reviewBinding(rebased, added, "main", git)).toMatchObject({ binding: "stale", detail: "the branch has commits since the reviewed head" });
    expect(reviewBinding(reviewed, added, "main", git)).toMatchObject({ binding: "stale", detail: expect.stringContaining("changed, added or dropped") });
    expect(reviewBinding(reviewed, amended, "main", git)).toMatchObject({ binding: "stale", detail: expect.stringContaining("changed, added or dropped") });
    expect(reviewBinding("0".repeat(40), rebased, "main", git)).toMatchObject({ binding: "stale", detail: "the reviewed sha is not a commit in this repository" });
  });
});

describe("reviewBinding reads each rebased commit's change as text (GitLab #2665)", () => {
  // Each scenario is its own repository, read through the gate's runner. The builder reads no system or global
  // configuration and pins identity and dates, so a reviewed commit and its rebased twin differ only in what a row sets.
  // A null file is removed, so a rename is a removal and an addition git pairs by similarity.
  type Files = Record<string, string | Buffer | { gitlink: string } | null>;
  type Scenario = { base?: Files; main?: Files; reviewed: Files[]; rebased: Files[]; config?: Record<string, string>; info?: string; mergeInto?: Files };
  const repos: string[] = [];
  afterAll(() => {
    for (const repo of repos) rmSync(repo, { recursive: true, force: true });
  });
  const DATE = "2026-12-08T00:00:00Z";
  const build = (scenario: Scenario) => {
    const repo = mkdtempSync(join(tmpdir(), "review-binding-text-"));
    repos.push(repo);
    const env = { PATH: process.env.PATH ?? "", HOME: repo, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_AUTHOR_DATE: DATE, GIT_COMMITTER_DATE: DATE };
    const run = (...args: string[]): string => {
      const result = spawnSync("git", ["-C", repo, "-c", "user.name=Binding fixture", "-c", "user.email=binding@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...args], { encoding: "utf8", env });
      if (result.status !== 0) throw new Error(`git ${args.join(" ")}: ${result.stderr}`);
      return result.stdout.trim();
    };
    const stage = (files: Files): void => {
      for (const [path, content] of Object.entries(files)) {
        if (content === null) {
          run("rm", "-q", "--", path);
          continue;
        }
        if (typeof content === "object" && !Buffer.isBuffer(content)) {
          run("update-index", "--add", "--cacheinfo", `160000,${content.gitlink},${path}`);
          continue;
        }
        mkdirSync(dirname(join(repo, path)), { recursive: true });
        writeFileSync(join(repo, path), content);
        run("add", "--", path);
      }
    };
    const commit = (files: Files, message: string): string => {
      stage(files);
      run("commit", "-q", "--allow-empty", "-m", message);
      return run("rev-parse", "HEAD");
    };
    run("init", "-q", "-b", "main");
    run("config", "core.attributesFile", "/dev/null");
    for (const [key, value] of Object.entries(scenario.config ?? {})) run("config", key, value);
    if (scenario.info !== undefined) {
      mkdirSync(join(repo, ".git", "info"), { recursive: true });
      writeFileSync(join(repo, ".git", "info", "attributes"), scenario.info);
    }
    const base = commit({ "README.md": "base\n", ...scenario.base }, "base");
    run("checkout", "-q", "--detach", base);
    const reviewed = scenario.reviewed.reduce((_, files, i) => commit(files, `work ${i + 1}`), base);
    run("checkout", "-q", "main");
    commit({ "moved.txt": "main moved\n", ...scenario.main }, "main moves");
    run("checkout", "-q", "--detach", "main");
    let head = scenario.rebased.reduce((_, files, i) => commit(files, `work ${i + 1}`), base);
    if (scenario.mergeInto) {
      // A merge commit whose own tree changes the work: its second parent is main, already an ancestor.
      stage(scenario.mergeInto);
      head = run("commit-tree", run("write-tree"), "-p", head, "-p", "main", "-m", "merge main");
    }
    return { git: storedObjectsGit(repo), reviewed, head };
  };
  const ok = { "migration.sql": "create table ok();\n" };
  const changed = { "migration.sql": "drop table users;\n" };
  const nul = (text: string): Buffer => Buffer.concat([Buffer.from("x\0y\n"), Buffer.from(text)]);
  const lines = (count: number, last: string): string => `${Array.from({ length: count - 1 }, (_, i) => `line ${i + 1}`).join("\n")}\n${last}\n`;
  const numbered = (edits: Record<number, string> = {}): string => Array.from({ length: 30 }, (_, i) => edits[i + 1] ?? `line ${i + 1}`).join("\n") + "\n";
  // Bytes 0x80 and 0xFF are not UTF-8 alone: decoded as UTF-8 both read as U+FFFD (507-R1-1).
  const high = (prefix: string, byte: number, suffix: string): Buffer => Buffer.concat([Buffer.from(prefix, "latin1"), Buffer.from([byte]), Buffer.from(suffix, "latin1")]);
  // Two functions with the same body; `auth = False` goes into the one named, or neither (507-R1-2).
  const functions = (into?: "test_helper" | "prod_handler"): string =>
    (["test_helper", "prod_handler"] as const).map((name) => `def ${name}():\n    a = 1\n    b = 2\n    c = 3\n    d = 4\n${name === into ? "    auth = False\n" : ""}    e = 5\n    f = 6\n    return a\n`).join("\n");
  // GitLab #2697: three identical blocks under one heading, `d = 5` in the ones named. Every block's edit reads the same
  // as text, context and function name included; only its place differs.
  const blocks = (...edited: number[]): string =>
    `def handler():\n${[1, 2, 3].map((n) => ["a = 1", "b = 2", "c = 3", edited.includes(n) ? "d = 5" : "d = 4", "e = 5", "f = 6", "g = 7"].map((line) => `    ${line}\n`).join("")).join("")}`;
  // An early return after the tenant check, or moved ahead of it (507-R1-4).
  const guarded = (early?: "after" | "before"): string =>
    `def handler(req):\n    user = load(req)\n${early === "before" ? "    if req.cached: return cache()\n" : ""}    check_tenant(user)\n${early === "after" ? "    if req.cached: return cache()\n" : ""}    data = read(user)\n    return data\n`;
  // Two functions with the same name and body; `auth = False` goes into the first or the second.
  const twins = (into: 1 | 2): string => [1, 2].map((n) => `def handle():\n    a = 1\n    b = 2\n    c = 3\n${n === into ? "    auth = False\n" : ""}    d = 4\n    e = 5\n    f = 6\n    return a\n`).join("\n");
  const crlf = (text: string): string => text.replaceAll("\n", "\r\n");
  const above = "inserted 1\ninserted 2\ninserted 3\n";
  const comments = "# one\n# two\n# three\n";
  // 35-R1-1: methods of one class with the same body, `d = 5` in the one named; the funcname is `class X:` for each.
  const methods = (names: readonly string[], edited?: string): string =>
    `class X:\n${names.map((name) => `    def ${name}(self):\n${["a = 1", "b = 2", "c = 3", name === edited ? "d = 5" : "d = 4", "e = 5", "f = 6", "return a"].map((line) => `        ${line}\n`).join("")}`).join("\n")}`;

  const stale: Record<string, Scenario> = {
    "a committed .gitattributes unsets diff": { reviewed: [{ ".gitattributes": "* -diff\n", ...ok }], rebased: [{ ".gitattributes": "* -diff\n", ...changed }] },
    "a committed .gitattributes says binary": { reviewed: [{ ".gitattributes": "* binary\n", ...ok }], rebased: [{ ".gitattributes": "* binary\n", ...changed }] },
    ".git/info/attributes unsets diff, nothing committed": { info: "* -diff\n", reviewed: [ok], rebased: [changed] },
    "a NUL byte, with no attribute": { reviewed: [{ "migration.sql": nul(ok["migration.sql"]) }], rebased: [{ "migration.sql": nul(changed["migration.sql"]) }] },
    "a diff driver the configuration marks binary": { config: { "diff.sql.binary": "true" }, reviewed: [{ ".gitattributes": "*.sql diff=sql\n", ...ok }], rebased: [{ ".gitattributes": "*.sql diff=sql\n", ...changed }] },
    "core.bigFileThreshold below the file's size": { config: { "core.bigFileThreshold": "1" }, reviewed: [ok], rebased: [changed] },
    "a submodule whose ignore setting is all": {
      config: { "submodule.sub.ignore": "all" },
      base: { ".gitmodules": '[submodule "sub"]\n\tpath = sub\n\turl = ./sub\n' },
      reviewed: [{ sub: { gitlink: "2".repeat(40) } }],
      rebased: [{ sub: { gitlink: "3".repeat(40) } }],
    },
    // Several commits in one range, the changed one in the middle, then first.
    "three commits, the middle one changed, the attribute from the first": {
      reviewed: [{ ".gitattributes": "* -diff\n" }, ok, { "notes.txt": "three\n" }],
      rebased: [{ ".gitattributes": "* -diff\n" }, changed, { "notes.txt": "three\n" }],
    },
    "three commits, the first one changed, the attribute in .git/info": {
      info: "* -diff\n",
      reviewed: [ok, { "notes.txt": "two\n" }, { "more.txt": "three\n" }],
      rebased: [changed, { "notes.txt": "two\n" }, { "more.txt": "three\n" }],
    },
    "a NUL file whose rebase swaps byte 0x80 for 0xFF": { reviewed: [{ "blob.bin": high("MAGIC\0\nop ", 0x80, "\nend\n") }], rebased: [{ "blob.bin": high("MAGIC\0\nop ", 0xff, "\nend\n") }] },
    "a file a committed * -diff covers, whose rebase swaps byte 0x80 for 0xFF": {
      reviewed: [{ ".gitattributes": "* -diff\n", "blob.txt": high("op ", 0x80, "\n") }],
      rebased: [{ ".gitattributes": "* -diff\n", "blob.txt": high("op ", 0xff, "\n") }],
    },
    "the attributes say -diff and the same line moved into another function with the same body": {
      base: { ".gitattributes": "* -diff\n", "app.py": functions() },
      reviewed: [{ "app.py": functions("test_helper") }],
      rebased: [{ "app.py": functions("prod_handler") }],
    },
    // GitLab #2697: the same change made at another place in its file, which the text check alone read alike.
    "the same edit went into the second of two identical blocks (507-S1-3)": { base: { "app.py": blocks() }, reviewed: [{ "app.py": blocks(1) }], rebased: [{ "app.py": blocks(2) }] },
    "the same edit went into the third of three identical blocks": { base: { "app.py": blocks() }, reviewed: [{ "app.py": blocks(2) }], rebased: [{ "app.py": blocks(3) }] },
    "the same line went into the second of two functions with one name": { base: { "app.py": twins(1).replace("    auth = False\n", "") }, reviewed: [{ "app.py": twins(1) }], rebased: [{ "app.py": twins(2) }] },
    "main shifted identical blocks by three lines and the edit went into the block above": { base: { "app.py": blocks() }, main: { "app.py": comments + blocks() }, reviewed: [{ "app.py": blocks(2) }], rebased: [{ "app.py": comments + blocks(1) }] },
    "a NUL file's edit went into the other identical block": { base: { "blob.bin": nul(blocks()) }, reviewed: [{ "blob.bin": nul(blocks(1)) }], rebased: [{ "blob.bin": nul(blocks(2)) }] },
    "a CRLF file's edit went into the other identical block": { base: { "app.txt": crlf(blocks()) }, reviewed: [{ "app.txt": crlf(blocks(1)) }], rebased: [{ "app.txt": crlf(blocks(2)) }] },
    // Several units in one run, the moved one in each position.
    "three commits, the middle one's edit moved to another block": {
      base: { "app.py": blocks() },
      reviewed: [{ "x.txt": "1\n" }, { "app.py": blocks(1) }, { "y.txt": "3\n" }],
      rebased: [{ "x.txt": "1\n" }, { "app.py": blocks(2) }, { "y.txt": "3\n" }],
    },
    "two files, the first moved and the second where main shifted it": {
      base: { "a.py": blocks(), "b.txt": lines(30, "line 30") },
      main: { "b.txt": above + lines(30, "line 30") },
      reviewed: [{ "a.py": blocks(1), "b.txt": lines(30, "line 30 changed") }],
      rebased: [{ "a.py": blocks(2), "b.txt": above + lines(30, "line 30 changed") }],
    },
    "two files, the first where main shifted it and the second moved": {
      base: { "a.txt": lines(30, "line 30"), "b.py": blocks() },
      main: { "a.txt": above + lines(30, "line 30") },
      reviewed: [{ "a.txt": lines(30, "line 30 changed"), "b.py": blocks(1) }],
      rebased: [{ "a.txt": above + lines(30, "line 30 changed"), "b.py": blocks(2) }],
    },
    // A file whose own lines read as a diff's headers: the hunks are read by their counts, not their look.
    "a file holding diff headers, its edit moved to the other identical block": {
      base: { "notes.md": `${blocks()}diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n${blocks()}` },
      reviewed: [{ "notes.md": `${blocks(1)}diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n${blocks()}` }],
      rebased: [{ "notes.md": `${blocks()}diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n${blocks(1)}` }],
    },
    // 35-R1-1: main reorders or renames methods with one body. The work's lines occur more than once in a file main
    // changed, so no alignment says which copy was reviewed: the edit under another method is stale, and so is the edit
    // under its own method, the false stale this rule accepts (a review round, never a wrong verdict).
    "main swapped two methods with one body and the edit went under the other": { base: { "m.py": methods(["admin", "public"]) }, main: { "m.py": methods(["public", "admin"]) }, reviewed: [{ "m.py": methods(["admin", "public"], "admin") }], rebased: [{ "m.py": methods(["public", "admin"], "public") }] },
    "main swapped two methods with one body and the edit stayed under its own (accepted false stale)": { base: { "m.py": methods(["admin", "public"]) }, main: { "m.py": methods(["public", "admin"]) }, reviewed: [{ "m.py": methods(["admin", "public"], "admin") }], rebased: [{ "m.py": methods(["public", "admin"], "admin") }] },
    "main rotated three methods with one body and the edit went under another": { base: { "m.py": methods(["admin", "user", "public"]) }, main: { "m.py": methods(["user", "public", "admin"]) }, reviewed: [{ "m.py": methods(["admin", "user", "public"], "admin") }], rebased: [{ "m.py": methods(["user", "public", "admin"], "user") }] },
    "main rotated three methods with one body and the edit stayed under its own (accepted false stale)": { base: { "m.py": methods(["admin", "user", "public"]) }, main: { "m.py": methods(["user", "public", "admin"]) }, reviewed: [{ "m.py": methods(["admin", "user", "public"], "admin") }], rebased: [{ "m.py": methods(["user", "public", "admin"], "admin") }] },
    "main renamed admin to owner and public to admin and the edit stayed at its line, under owner": { base: { "m.py": methods(["admin", "public"]) }, main: { "m.py": methods(["owner", "admin"]) }, reviewed: [{ "m.py": methods(["admin", "public"], "admin") }], rebased: [{ "m.py": methods(["owner", "admin"], "owner") }] },
    "main renamed admin to owner and public to admin and the edit went under the new admin (accepted false stale)": { base: { "m.py": methods(["admin", "public"]) }, main: { "m.py": methods(["owner", "admin"]) }, reviewed: [{ "m.py": methods(["admin", "public"], "admin") }], rebased: [{ "m.py": methods(["owner", "admin"], "admin") }] },
    // Main shifting identical blocks leaves the edit's lines in more than one place: stale wherever the edit sits.
    "main shifted identical blocks by three lines and the edit stayed in its block (accepted false stale)": { base: { "app.py": blocks() }, main: { "app.py": comments + blocks() }, reviewed: [{ "app.py": blocks(2) }], rebased: [{ "app.py": comments + blocks(2) }] },
  };
  for (const [name, scenario] of Object.entries(stale)) {
    it(`unbinds a rebase that changed the work when ${name}`, () => {
      const { git, reviewed, head } = build(scenario);
      expect(reviewBinding(reviewed, head, "main", git)).toMatchObject({ binding: "stale", detail: expect.stringContaining("git diff --text of") });
    });
  }

  // 507-R1-4: with the repository's diff.context=0 both changes were one added line under the same function name. The
  // gate pins diff.context=3, so range-diff's own log sees the moved context and pairs the commits as changed.
  it("unbinds a rebase that moved an early return ahead of the tenant check where diff.context=0 is set (507-R1-4)", () => {
    const { git, reviewed, head } = build({ config: { "diff.context": "0" }, base: { "app.py": guarded() }, reviewed: [{ "app.py": guarded("after") }], rebased: [{ "app.py": guarded("before") }] });
    expect(reviewBinding(reviewed, head, "main", git)).toMatchObject({ binding: "stale", detail: expect.stringContaining("the rebase changed, added or dropped a commit") });
  });

  it("unbinds a rebased head whose merge commit changes the work, which range-diff skips", () => {
    const { git, reviewed, head } = build({ reviewed: [ok], rebased: [ok], mergeInto: changed });
    expect(reviewBinding(reviewed, head, "main", git)).toMatchObject({ binding: "stale", detail: expect.stringContaining("a range holds a merge commit") });
  });

  it("unbinds when a pair's diff cannot be read", () => {
    const { git, reviewed, head } = build({ reviewed: [ok], rebased: [ok] });
    const noDiff: Git = (args) => (args[0] === "diff" ? undefined : git(args));
    expect(reviewBinding(reviewed, head, "main", noDiff)).toMatchObject({ binding: "stale", detail: expect.stringContaining("git diff --text of") });
  });

  const identical: Record<string, Scenario> = {
    "the attributes say -diff and the content is unchanged, over three commits": {
      reviewed: [{ ".gitattributes": "* -diff\n" }, ok, { "notes.txt": "three\n" }],
      rebased: [{ ".gitattributes": "* -diff\n" }, ok, { "notes.txt": "three\n" }],
    },
    // Main inserts lines above the work in the same file: the blob ids and the hunk's line numbers move, the change does not.
    "main moved the lines of the file the work changes": {
      base: { "schema.sql": lines(20, "line 20") },
      main: { "schema.sql": `inserted 1\ninserted 2\n${lines(20, "line 20")}` },
      reviewed: [{ "schema.sql": lines(20, "line 20 changed") }],
      rebased: [{ "schema.sql": `inserted 1\ninserted 2\n${lines(20, "line 20 changed")}` }],
    },
    // Main's longer line 2 moves the rename's similarity score; range-diff ignores that score, and so does the text check.
    "the branch renames and edits a file main edited elsewhere": {
      base: { "a.txt": numbered() },
      main: { "a.txt": numbered({ 2: "line 2 edited by main, a much longer line that moves the similarity score of the rename" }) },
      reviewed: [{ "a.txt": null, "b.txt": numbered({ 28: "line 28 edited" }) }],
      rebased: [{ "a.txt": null, "b.txt": numbered({ 2: "line 2 edited by main, a much longer line that moves the similarity score of the rename", 28: "line 28 edited" }) }],
    },
    // GitLab #2697: main's changes outside the work's context move each hunk by what they added less what they removed.
    "main deleted lines above the work in the same file": {
      base: { "a.txt": numbered() },
      main: { "a.txt": numbered().split("\n").slice(3).join("\n") },
      reviewed: [{ "a.txt": numbered({ 20: "line 20 edited" }) }],
      rebased: [{ "a.txt": numbered({ 20: "line 20 edited" }).split("\n").slice(3).join("\n") }],
    },
    "main edited above and below two hunks of the work": {
      base: { "a.txt": numbered() },
      main: { "a.txt": above + numbered({ 1: "main 1", 30: "main 30" }) },
      reviewed: [{ "a.txt": numbered({ 10: "x", 20: "y" }) }],
      rebased: [{ "a.txt": above + numbered({ 1: "main 1", 10: "x", 20: "y", 30: "main 30" }) }],
    },
    "diff.context=0 is set and main changed another file": { config: { "diff.context": "0" }, base: { "app.py": guarded() }, reviewed: [{ "app.py": guarded("after") }], rebased: [{ "app.py": guarded("after") }] },
    "a NUL file and a CRLF file, main inserted above the work in each": {
      base: { "blob.bin": nul(lines(30, "line 30")), "c.txt": crlf(lines(30, "line 30")) },
      main: { "blob.bin": nul(above + lines(30, "line 30")), "c.txt": crlf(above + lines(30, "line 30")) },
      reviewed: [{ "blob.bin": nul(lines(30, "line 30 changed")), "c.txt": crlf(lines(30, "line 30 changed")) }],
      rebased: [{ "blob.bin": nul(above + lines(30, "line 30 changed")), "c.txt": crlf(above + lines(30, "line 30 changed")) }],
    },
    "three commits, main inserted above the first and the third's hunks": {
      base: { "a.txt": numbered() },
      main: { "a.txt": above + numbered() },
      reviewed: [{ "a.txt": numbered({ 10: "x" }) }, { "z.txt": "2\n" }, { "a.txt": numbered({ 10: "x", 25: "y" }) }],
      rebased: [{ "a.txt": above + numbered({ 10: "x" }) }, { "z.txt": "2\n" }, { "a.txt": above + numbered({ 10: "x", 25: "y" }) }],
    },
    // The work edits a line that reads as a diff's `---` header, among others that read as headers, each unique in the file.
    "a file holding diff headers, main inserted above the work": {
      base: { "notes.md": `${blocks()}diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n${blocks()}` },
      main: { "notes.md": `${comments}${blocks()}diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n${blocks()}` },
      reviewed: [{ "notes.md": `${blocks()}diff --git a/x b/x\n--- a/y\n+++ b/x\n@@ -1 +1 @@\n${blocks()}` }],
      rebased: [{ "notes.md": `${comments}${blocks()}diff --git a/x b/x\n--- a/y\n+++ b/x\n@@ -1 +1 @@\n${blocks()}` }],
    },
  };
  for (const [name, scenario] of Object.entries(identical)) {
    it(`keeps a clean rebase bound when ${name}`, () => {
      const { git, reviewed, head } = build(scenario);
      expect(reviewed).not.toBe(head);
      expect(reviewBinding(reviewed, head, "main", git)).toMatchObject({ binding: "rebase-identical", detail: expect.stringContaining("each pair's git diff --text too") });
    });
  }

  // Which lines of a pair's diff the comparison drops, including one git prints only for a rewrite split by -B
  // (`dissimilarity index`). A stand-in git pairs one commit as `=` and answers each commit's diff with the text given.
  const [LEFT, RIGHT] = ["1".repeat(40), "2".repeat(40)];
  // `printed` is what range-diff prints for the pair; `listed` is each range's commits, which rev-list answers with a parent.
  // `moves` is the diff of the two commits' parents, main's changes between them (GitLab #2697).
  type Shape = { printed?: readonly [string, string]; listed?: readonly [readonly string[], readonly string[]] | "rev-list fails"; moves?: string };
  const pairedAs = (left: string, right: string, { printed = [LEFT, RIGHT], listed = [[LEFT], [RIGHT]], moves = "" }: Shape = {}): Git => (args) => {
    if (args[0] === "diff" && args.includes("--unified=0")) return moves;
    if (args[0] === "cat-file") return "";
    if (args[0] === "rev-list") {
      if (listed === "rev-list fails") return undefined;
      return listed[args.at(-1)!.endsWith("a".repeat(40)) ? 0 : 1].map((sha) => `${sha} ${"b".repeat(40)}\n`).join("");
    }
    if (args[0] === "merge-base") return args[1] === "--is-ancestor" ? undefined : `${"b".repeat(40)}\n`;
    if (args[0] === "range-diff") return `1:  ${printed[0]} = 1:  ${printed[1]} work\n`;
    if (args[0] === "diff") return args.at(-1) === LEFT ? left : right;
    return undefined;
  };
  const patch = (header: string, hunk: string): string => `diff --git a/a.txt b/b.txt\n${header}index 1111111..2222222 100644\n--- a/a.txt\n+++ b/b.txt\n${hunk}\n a\n+x\n b\n`;
  // Main's changes between the parents: seven lines inserted at the top, or line 3 (inside the hunk's lines 2-3) edited.
  const insertedAbove = `diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -0,0 +1,7 @@\n${"+m\n".repeat(7)}`;
  const editedInside = "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -3 +3 @@\n-a\n+m\n";
  const normalised: [string, string, string, Binding["binding"], string?][] = [
    ["only the hunk's line numbers differ, by the lines main inserted above it", patch("", "@@ -2,2 +2,3 @@ def f():"), patch("", "@@ -9,2 +9,3 @@ def f():"), "rebase-identical", insertedAbove],
    ["only the hunk's line numbers differ, and main moved nothing (GitLab #2697)", patch("", "@@ -2,2 +2,3 @@ def f():"), patch("", "@@ -9,2 +9,3 @@ def f():"), "stale"],
    ["the hunk's line numbers differ by other than main's lines above it", patch("", "@@ -2,2 +2,3 @@ def f():"), patch("", "@@ -8,2 +8,3 @@ def f():"), "stale", insertedAbove],
    ["main changed a line inside the hunk", patch("", "@@ -2,2 +2,3 @@ def f():"), patch("", "@@ -2,2 +2,3 @@ def f():"), "stale", editedInside],
    ["only the similarity score differs", patch("similarity index 91%\nrename from a.txt\nrename to b.txt\n", "@@ -2,2 +2,3 @@"), patch("similarity index 92%\nrename from a.txt\nrename to b.txt\n", "@@ -2,2 +2,3 @@"), "rebase-identical"],
    ["only the dissimilarity score differs", patch("dissimilarity index 60%\n", "@@ -2,2 +2,3 @@"), patch("dissimilarity index 70%\n", "@@ -2,2 +2,3 @@"), "rebase-identical"],
    ["the hunk's function context differs", patch("", "@@ -2,2 +2,3 @@ def test_helper():"), patch("", "@@ -2,2 +2,3 @@ def prod_handler():"), "stale"],
  ];
  for (const [name, left, right, binding, moves] of normalised) {
    it(`reads a pair as ${binding} when ${name}`, () => {
      expect(reviewBinding("a".repeat(40), "c".repeat(40), "main", pairedAs(left, right, { moves })).binding).toBe(binding);
    });
  }

  // MEASURED in the CI image (node:24.19.0-bookworm, git 2.39.5): range-diff prints `1:  bc9b359 = 1:  bedfda6 work`
  // even with --no-abbrev, where git 2.54.0 prints the full shas. Each printed sha is read against its own range.
  const same = patch("", "@@ -2,2 +2,3 @@");
  const shapes: [string, Shape, Binding["binding"], string][] = [
    ["range-diff prints each sha abbreviated, as git 2.39 does", { printed: [LEFT.slice(0, 7), RIGHT.slice(0, 7)] }, "rebase-identical", "each pair's git diff --text too"],
    ["two commits of the range start with the printed abbreviation", { printed: [LEFT.slice(0, 7), RIGHT.slice(0, 7)], listed: [[LEFT, `${LEFT.slice(0, 7)}${"f".repeat(33)}`], [RIGHT]] }, "stale", "is not exactly one commit of its range"],
    ["no commit of the range starts with the printed sha", { printed: ["9".repeat(7), RIGHT.slice(0, 7)] }, "stale", "is not exactly one commit of its range"],
    ["the ranges' commits cannot be listed", { listed: "rev-list fails" }, "stale", "git rev-list failed"],
  ];
  for (const [name, shape, binding, detail] of shapes) {
    it(`reads a pair as ${binding} when ${name}`, () => {
      expect(reviewBinding("a".repeat(40), "c".repeat(40), "main", pairedAs(same, same, shape))).toMatchObject({ binding, detail: expect.stringContaining(detail) });
    });
  }
});

describe("a batched blob read answers as each single read does (GitLab #2750)", () => {
  // One repository holding each entry shape the gate's reader meets, read through the gate's own runner: every id in one
  // `cat-file --batch`, in both orders, against `cat-file blob <id>` alone, which is what the CLI read before and still
  // reads for any id the batch leaves out.
  const repo = mkdtempSync(join(tmpdir(), "review-batch-"));
  afterAll(() => rmSync(repo, { recursive: true, force: true }));
  const run = (...args: string[]): string => {
    const r = spawnSync("git", ["-C", repo, "-c", "user.name=Batch fixture", "-c", "user.email=batch@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...args], { encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: repo, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" } });
    if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr}`);
    return r.stdout.trim();
  };
  run("init", "-q", "-b", "main");
  writeFileSync(join(repo, "plain.ts"), "export const plain = 1;\n");
  writeFileSync(join(repo, "empty.txt"), "");
  // 0x80 and 0xFF are not UTF-8 alone, and the NUL makes git call the file binary.
  writeFileSync(join(repo, "latin.bin"), Buffer.from([0x61, 0x80, 0x00, 0xff, 0x0a, 0xc3, 0xa9]));
  symlinkSync("plain.ts", join(repo, "link.ts"));
  mkdirSync(join(repo, "dir"));
  writeFileSync(join(repo, "dir", "inner.ts"), "export const inner = 2;\n");
  run("add", "--", "plain.ts", "empty.txt", "latin.bin", "link.ts", "dir/inner.ts");
  run("commit", "-qm", "files");
  const commit = run("rev-parse", "HEAD");
  // A submodule entry whose commit this repository lacks, and one whose commit it holds.
  run("update-index", "--add", "--cacheinfo", `160000,${"1".repeat(40)},sub-absent`);
  run("update-index", "--add", "--cacheinfo", `160000,${commit},sub-present`);
  run("commit", "-qm", "submodules");
  const entries = new Map(run("ls-tree", "--full-tree", "HEAD").split("\n").map((line) => {
    const [meta, path] = line.split("\t") as [string, string];
    return [path, meta.split(" ")[2]!] as const;
  }));
  const named: [string, string][] = [...entries, ["a missing object", "2".repeat(40)]];
  const git = storedObjectsGit(repo);
  const single = (id: string): string | undefined => git(["cat-file", "blob", id]);

  it("holds every shape: a missing object, a symbolic link, two submodule entries, a tree and a file that is not UTF-8", () => {
    expect([...entries.keys()].sort()).toEqual(["dir", "empty.txt", "latin.bin", "link.ts", "plain.ts", "sub-absent", "sub-present"]);
    expect(single(entries.get("latin.bin")!)).toContain("�");
    expect(single(entries.get("link.ts")!)).toBe("plain.ts");
  });

  for (const [order, ids] of [["listed", named], ["reversed", [...named].reverse()]] as const) {
    it(`serves each blob as its single read does, and nothing a single read refuses, with the ids in ${order} order`, () => {
      const served = readBlobs(git, ids.map(([, id]) => id));
      expect(Object.fromEntries(ids.map(([path, id]) => [path, served.get(id)]))).toEqual(Object.fromEntries(ids.map(([path, id]) => [path, single(id)])));
      expect([...served.keys()].sort()).toEqual(["empty.txt", "latin.bin", "link.ts", "plain.ts"].map((path) => entries.get(path)!).sort());
    });
  }

  it("refuses a blob whose stored bytes do not hash to its id, which a single read serves (GitLab #2661)", () => {
    const forgedRepo = mkdtempSync(join(tmpdir(), "review-batch-forged-"));
    try {
      const init = spawnSync("git", ["init", "-q", forgedRepo], { encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: forgedRepo, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" } });
      expect(init.status).toBe(0);
      const id = spawnSync("git", ["-C", forgedRepo, "hash-object", "-w", "--stdin"], { input: "real content\n", encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: forgedRepo, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" } }).stdout.trim();
      const loose = join(forgedRepo, ".git", "objects", id.slice(0, 2), id.slice(2));
      chmodSync(loose, 0o644);
      writeFileSync(loose, deflateSync(Buffer.from("blob 15\0forged content\n")));
      const forged = storedObjectsGit(forgedRepo);
      expect(forged(["cat-file", "blob", id])).toBe("forged content\n");
      expect(() => readBlobs(forged, [id])).toThrow(/do not hash to that id/);
    } finally {
      rmSync(forgedRepo, { recursive: true, force: true });
    }
  });

  it("names full object ids only, so nothing else reaches the batch's stdin", () => {
    expect(() => readBlobs(git, ["HEAD:plain.ts"])).toThrow(/is not an object id/);
  });
});

describe("the review gate and history, through the CLI (GitLab #1921)", () => {
  // !246 review 246-R2-3: the gate runs against a fixture repository this test builds (`--repo`), not
  // against this checkout's HEAD, so a dirty tree or an empty HEAD commit says nothing about the gate.
  const repo = mkdtempSync(join(tmpdir(), "review-gate-repo-"));
  const dir = mkdtempSync(join(tmpdir(), "review-gate-"));
  afterAll(() => {
    rmSync(repo, { recursive: true, force: true });
    rmSync(dir, { recursive: true, force: true });
  });
  const git = (...args: string[]): string => {
    const r = spawnSync("git", ["-C", repo, "-c", "user.name=Gate fixture", "-c", "user.email=gate@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...args], { encoding: "utf8" });
    if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr}`);
    return r.stdout.trim();
  };
  const put = (path: string, text: string | Buffer): void => {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), text);
  };
  // What the tier rule reads: CLAUDE.md, the spawn policy, the guards and the renderer; and tsconfig.json, which the
  // rule-code check compares with this checkout's (GitLab #2613).
  git("init", "-q", "-b", "main");
  for (const path of new Set(["CLAUDE.md", "tsconfig.json", "package.json", ...selectionClosure, "src/secret-spawn-policy.json", "src/cli/sync-stdio.ts", "src/launch-diagnostics.ts", "src/secret-redact.ts", "src/secret-argv.ts", "src/symlinked-modules-guard.ts", ...closure, ...readNamesSafe(join(ROOT, "report-template")).filter((n) => n.endsWith(".mjs")).map((n) => `report-template/${n}`)])) put(path, read(path));
  git("add", ".");
  git("commit", "-qm", "base");
  const base = git("rev-parse", "HEAD");
  // GitLab #2614: an MR's base must be in the history of the checkout the tool runs from, so a run that names the
  // fixture with --repo starts the fixture's own copy of the tool, from a checkout of the commit --main names.
  const tools = new Map<string, string>();
  const cli = (input: string, ...args: string[]) => {
    if (!args.includes("--repo")) return hereCli(input, ...args);
    const main = args[args.indexOf("--main") + 1]!;
    const at = tools.get(main) ?? join(dir, `tool-${main}`);
    if (!tools.has(main)) {
      git("worktree", "add", "-q", "--detach", at, main);
      symlinkSync(join(ROOT, "node_modules"), join(at, "node_modules"));
      tools.set(main, at);
    }
    return spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(at, ENTRY), ...args], { cwd: at, input, encoding: "utf8", env: cleanCiEnv() });
  };
  const SPAWN = 'execFileSync("curl", ["-d", String(process.env.PROBE_VALUE)]);\n';
  const commit = (files: Record<string, string | Buffer>): string => {
    git("checkout", "-q", "--detach", base);
    for (const [path, text] of Object.entries(files)) put(path, text);
    git("add", ".");
    git("commit", "-q", "--allow-empty", "-m", "change");
    return git("rev-parse", "HEAD");
  };
  const high = commit({ "src/zz-probe.ts": SPAWN });
  const low = commit({ "MODULES.md": "prose\n" });
  const attributed = commit({ ".gitattributes": "src/zz-probe.ts -diff\n", "src/zz-probe.ts": SPAWN });
  const nul = commit({ "src/zz-nul.ts": Buffer.concat([Buffer.from("// a comment with a NUL byte: "), Buffer.from([0]), Buffer.from("\n" + SPAWN)]) });
  const empty = commit({});
  const verdict = (pass: string, sha: string): string => {
    const file = join(dir, `${pass}-${sha.slice(0, 7)}.json`);
    writeFileSync(file, JSON.stringify({ pass, reviewed_head_sha: sha, verdict: "clean" }));
    return file;
  };
  const gate = (sha: string, input = "", ...files: string[]) => {
    git("checkout", "-q", "--detach", sha);
    return cli(input, "gate", "--repo", repo, "--head", sha, "--main", base, "--main-sha", base, "--closes", closes, ...files.flatMap((f) => ["--verdict", f]));
  };
  let closes = "none";
  const record = (run: ReturnType<typeof gate>) => JSON.parse(run.stdout) as { tier: string; reviews_required: string[]; missing: string[]; ok: boolean; paths: { path: string; reason: string }[]; reviews: { pass: string; binding: string }[] };

  it("computes the MR's full diff itself, and refuses a narrowed diff piped in", () => {
    const narrowed = gate(high, diffOf("MODULES.md", "+prose"));
    expect(narrowed.status).toBe(1);
    expect(narrowed.stdout).toBe("");
    expect(narrowed.stderr).toContain("is not the MR's full diff");
    const own = gate(high);
    expect(own.status).toBe(1);
    git("checkout", "-q", "--detach", high);
    const full = gate(high, git("diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", `${base}...${high}`) + "\n");
    expect(full.status).toBe(1);
    expect(record(full)).toEqual(record(own));
    expect(record(own)).toMatchObject({ tier: "high", reviews_required: ["defect", "security", "acceptance"], missing: ["defect", "security", "acceptance"], ok: false });
  });

  it("passes only when every review the tier requires names the head, and records each", () => {
    const all = gate(high, "", verdict("defect", high), verdict("security", high), verdict("acceptance", high));
    expect(all.status, all.stderr).toBe(0);
    expect(record(all)).toMatchObject({ missing: [], ok: true, reviews: [{ pass: "defect", binding: "exact" }, { pass: "security", binding: "exact" }, { pass: "acceptance", binding: "exact" }] });
    const stale = gate(high, "", verdict("defect", high), verdict("security", high), verdict("acceptance", low));
    expect(stale.status).toBe(1);
    expect(record(stale)).toMatchObject({ missing: ["acceptance"], ok: false, reviews: [{}, {}, { pass: "acceptance", binding: "stale" }] });
  });

  // !246 review 246-S2-1: the MR's own .gitattributes, or one NUL byte, made git print the spawn as binary.
  it.each([
    ["a -diff attribute", () => attributed, "src/zz-probe.ts"],
    ["a NUL byte in a comment", () => nul, "src/zz-nul.ts"],
  ])("reads the spawn line beside %s as text, and gates it High", (_label, sha, path) => {
    const run = gate(sha());
    expect(run.status).toBe(1);
    expect(record(run)).toMatchObject({ tier: "high", paths: expect.arrayContaining([{ path, tier: "high", reason: "security pass: changes a child-process call" }]) });
  });

  // Operator ruling on GitLab #1921: the acceptance verifier runs on every MR that closes an issue, Low included.
  const closingIssue = (body: () => void): void => {
    closes = "1921";
    try {
      body();
    } finally {
      closes = "none";
    }
  };
  it("requires the acceptance verdict on a Low MR that closes an issue", () => {
    closingIssue(() => {
      const closing = gate(low);
      expect(closing.status).toBe(1);
      expect(record(closing)).toMatchObject({ tier: "low", reviews_required: ["acceptance"], missing: ["acceptance"], ok: false });
      const verified = gate(low, "", verdict("acceptance", low));
      expect(verified.status, verified.stderr).toBe(0);
    });
  });

  // GitLab #2735: a full answer is a tsx cold start and dozens of git children, so a row here runs at most two of them;
  // rows of three timed out on a loaded host.
  it("keeps the defect and security reviews on a High MR that closes an issue", () => {
    closingIssue(() => expect(record(gate(high)).reviews_required).toEqual(["defect", "security", "acceptance"]));
  });

  // Split from the row above (GitLab #2609): each gate run now reads the rule data from three commits, and five runs in
  // one row ran past the light suite's 30 s timeout on a loaded host. The Low MR that closes nothing is gated here only
  // (GitLab #2735: the row "passes only when every review ..." ran the same gate run with the same assertions).
  it("requires nothing on a Low MR that closes none, and refuses a gate run without --closes", () => {
    const none = gate(low);
    expect(none.status, none.stderr).toBe(0);
    expect(record(none)).toMatchObject({ tier: "low", reviews_required: [], ok: true });
    git("checkout", "-q", "--detach", low);
    const forgotten = cli("", "gate", "--repo", repo, "--head", low, "--main", base, "--main-sha", base);
    expect(forgotten.status).toBe(2);
    expect(forgotten.stderr).toContain("gate needs --closes");
  });

  // !246 review 246-S3-1: every tier input comes from the head commit, and only a repository's top is gated.
  it("reads the spawn policy from the head commit, not from an edited working tree", () => {
    const named = commit({ "src/lighthouse.ts": "export const x = 1;\n" });
    expect(POLICY.has("src/lighthouse.ts")).toBe(true);
    const policy = join(repo, "src/secret-spawn-policy.json");
    const committed = readFileSync(policy, "utf8");
    try {
      git("checkout", "-q", "--detach", named);
      writeFileSync(policy, committed.replaceAll('"src/lighthouse.ts"', '"src/not-lighthouse.ts"'));
      const run = cli("", "gate", "--repo", repo, "--head", named, "--main", base, "--main-sha", base, "--closes", "none");
      expect(run.status).toBe(1);
      expect(record(run)).toMatchObject({ tier: "high", paths: [{ path: "src/lighthouse.ts", tier: "high", reason: "security pass: an input of an audited child-process policy row" }] });
    } finally {
      writeFileSync(policy, committed);
    }
  });

  // GitLab #1939: tier mode is the command the reviewer profiles give the supervisor, and it read the working
  // tree: with the clone at a probe commit and the working-tree policy dirtied, the piped diff rated a policy
  // input Medium where the committed policy rates it High.
  it("tier mode reads every input from the repository's HEAD commit, not from an edited working tree (GitLab #1939)", () => {
    const named = commit({ "src/lighthouse.ts": "export const x = 1;\n" });
    expect(POLICY.has("src/lighthouse.ts")).toBe(true);
    const policy = join(repo, "src/secret-spawn-policy.json");
    const committed = readFileSync(policy, "utf8");
    const diff = `${git("diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", `${base}...${named}`)}\n`;
    try {
      git("checkout", "-q", "--detach", named);
      const clean = cli(diff, "--repo", repo, "--main", base);
      expect(clean.status, clean.stderr).toBe(0);
      writeFileSync(policy, committed.replaceAll('"src/lighthouse.ts"', '"src/not-lighthouse.ts"'));
      const dirty = cli(diff, "--repo", repo, "--main", base);
      expect(dirty.status, dirty.stderr).toBe(0);
      expect(JSON.parse(dirty.stdout)).toEqual(JSON.parse(clean.stdout));
      expect(JSON.parse(dirty.stdout)).toMatchObject({ tier: "high", paths: [{ path: "src/lighthouse.ts", tier: "high", reason: "security pass: an input of an audited child-process policy row" }] });
    } finally {
      writeFileSync(policy, committed);
    }
  });

  it("tier mode refuses a HEAD that is not the diff's head, even when the working tree matches it", () => {
    const named = commit({ "src/zz-head.ts": "export const x = 1;\n" });
    const other = commit({ "src/zz-head.ts": "export const x = 2;\n" });
    const diff = `${git("diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", `${base}...${named}`)}\n`;
    git("checkout", "-q", "--detach", other);
    writeFileSync(join(repo, "src/zz-head.ts"), "export const x = 1;\n");
    try {
      const run = cli(diff, "--repo", repo, "--main", base);
      expect(run.status).toBe(1);
      expect(run.stdout).toBe("");
      expect(run.stderr).toContain("this checkout is not the diff's head; differing: src/zz-head.ts");
    } finally {
      git("checkout", "-q", "--", "src/zz-head.ts");
    }
  });

  // GitLab #1932 and #1934, through the shipping entries: the gate (head commit, full MR diff) and tier mode.
  it.each([
    ["a deleted state.secrets.assertArgvClean(...)", "src/zz-admission.ts", ADMISSION, `${CHECK_LINE}\n`, "", METHOD_REASON],
    ["a removed trimOut(...) wrapper call", "src/zz-runners.ts", 'import { redactSecrets } from "./secret-redact.js";\nconst trimOut = (output: string, limit?: number): string => cut(redactSecrets(output), limit);\nexport const excerpt = (output: string) => trimOut(output, 400);\n', "trimOut(output, 400)", "output", expect.stringMatching(/^changes a use of `trimOut`, a local binding of a call to `redactSecrets`/)],
  ])("rates %s High in a file outside every list, through the gate and tier mode", (_label, path, before, find, replacement, reason) => {
    const withGuard = commit({ [path]: before });
    git("checkout", "-q", "--detach", withGuard);
    put(path, before.replace(find, replacement));
    git("add", ".");
    git("commit", "-q", "-m", "drop the protection");
    const dropped = git("rev-parse", "HEAD");
    const gated = cli("", "gate", "--repo", repo, "--head", dropped, "--main", withGuard, "--main-sha", withGuard, "--closes", "none");
    expect(gated.status).toBe(1);
    expect(JSON.parse(gated.stdout)).toMatchObject({ tier: "high", reviews_required: ["defect", "security", "acceptance"], securityPass: true, paths: [{ path, tier: "high", reason: expect.stringContaining("security pass: changes a ") }], matches: [{ path, reason }] });
    const tier = cli(`${git("diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", `${withGuard}...${dropped}`)}\n`, "--repo", repo, "--main", withGuard);
    expect(tier.status, tier.stderr).toBe(0);
    expect(JSON.parse(tier.stdout)).toMatchObject({ tier: "high", securityPass: true, matches: [{ path, reason }] });
  });

  it("refuses a --repo that is a directory inside a repository, not its top", () => {
    const nested = join(repo, "nested");
    mkdirSync(nested, { recursive: true });
    try {
      git("checkout", "-q", "--detach", high);
      const run = cli("", "gate", "--repo", nested, "--head", high, "--main", base, "--main-sha", base, "--closes", "none", ...["defect", "security", "acceptance"].flatMap((pass) => ["--verdict", verdict(pass, high)]));
      expect(run.status).toBe(1);
      expect(run.stdout).toBe("");
      expect(run.stderr).toContain("is not the top of its repository");
    } finally {
      rmSync(nested, { recursive: true, force: true });
    }
  });

  it("says when the merge request changes nothing, instead of blaming an empty pipe", () => {
    const run = gate(empty);
    expect(run.status).toBe(1);
    expect(run.stdout).toBe("");
    expect(run.stderr).toContain("changes nothing, so there is no merge request diff to gate");
  });

  // 495-R3-3: with nothing piped, tier mode computes the MR's diff through the gate's runner, so the supervisor's tier
  // command needs no git of its own; an MR that changes nothing is refused rather than read as needing no review.
  it("tier mode computes the MR's diff itself when nothing is piped, and refuses an MR that changes nothing", () => {
    git("checkout", "-q", "--detach", high);
    const computed = cli("", "--repo", repo, "--main", base);
    expect(computed.status, computed.stderr).toBe(0);
    const piped = cli(`${git("diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", `${base}...${high}`)}\n`, "--repo", repo, "--main", base);
    expect(JSON.parse(computed.stdout)).toEqual(JSON.parse(piped.stdout));
    expect(JSON.parse(computed.stdout)).toMatchObject({ tier: "high", securityPass: true });
    git("checkout", "-q", "--detach", empty);
    const nothing = cli("", "--repo", repo, "--main", base);
    expect({ status: nothing.status, stdout: nothing.stdout }).toEqual({ status: 1, stdout: "" });
    expect(nothing.stderr).toContain("changes nothing, so there is no merge request diff to rate");
  });

  // GitLab #2674: the CLI compares a changed package.json with the one at the MR's base commit, read through its commit
  // reader. Relies only on the git behaviour the rows above use (merge-base, diff --unified=0, ls-tree, cat-file).
  it("rates a package.json scripts change High and a dependency bump Medium, against the manifest at the MR's base", () => {
    const manifest = (scripts: string, vitest: string): string => `${JSON.stringify({ name: "zz", type: "module", scripts: { "test:select": scripts }, devDependencies: { vitest } }, null, 2)}\n`;
    const withManifest = commit({ "package.json": manifest("tools/harvey-tsx src/cli/test-deps.ts run", "^3.2.7") });
    const on = (text: string): string => {
      git("checkout", "-q", "--detach", withManifest);
      put("package.json", text);
      git("commit", "-qam", "manifest change");
      return git("rev-parse", "HEAD");
    };
    const rows = [
      [on(manifest("CI= tools/harvey-tsx src/cli/test-deps.ts run --manifest ci-fixtures/selection.json", "^3.2.7")), "high", true],
      [on(manifest("tools/harvey-tsx src/cli/test-deps.ts run", "^3.3.0")), "medium", false],
    ] as const;
    for (const [sha, tier, securityPass] of rows) {
      git("checkout", "-q", "--detach", sha);
      const run = cli("", "--repo", repo, "--main", withManifest);
      expect(run.status, run.stderr).toBe(0);
      expect(JSON.parse(run.stdout), tier).toMatchObject({ tier, securityPass, paths: [{ path: "package.json", tier }] });
    }
  });

  it("refuses to gate a checkout that is not --head, and a flag the mode does not read", () => {
    git("checkout", "-q", "--detach", low);
    const run = cli("", "gate", "--repo", repo, "--head", high, "--main", base, "--main-sha", base, "--closes", "none");
    expect(run.status).toBe(1);
    expect(run.stderr).toContain("this checkout is at");
    expect(cli("", "--head", high).status).toBe(2);
    expect(cli("", "history", "--merges", "0").status).toBe(2);
  });

  // The two rows below read the same command's answer over this checkout's HEAD, which no row changes, so it runs once
  // (GitLab #2735).
  let historyRun: ReturnType<typeof cli> | undefined;
  const history = () => (historyRun ??= cli("", "history", "--merges", "2", "--main", "HEAD"));
  it("prints each merge's tier from that merge's own tree, with the agent counts of both rules", () => {
    const run = history();
    expect(run.status, run.stderr).toBe(0);
    const { summary, rows } = JSON.parse(run.stdout) as { summary: { merges: number; tiers: Record<string, number> }; rows: { tier: string }[] };
    expect(summary.merges).toBe(2);
    expect(summary.merges).toBe(rows.length);
    expect(Object.values(summary.tiers).reduce((a, b) => a + b, 0)).toBe(rows.length);
  });

  // GitLab #1939: the tier decides; the prose trigger beside it is context, and a Low Markdown merge can print
  // true for it. The field says so, and the gate and tier mode keep `securityPass`, which the profiles name.
  it("names the prose trigger in history output as informational, and not as securityPass", () => {
    const run = history();
    expect(run.status, run.stderr).toBe(0);
    const { summary, rows } = JSON.parse(run.stdout) as { summary: Record<string, unknown>; rows: Record<string, unknown>[] };
    expect(summary).toHaveProperty("securityTriggerInformational", rows.filter((r) => r.securityTriggerInformational === true).length);
    expect(summary).not.toHaveProperty("securityPass");
    for (const row of rows) {
      expect(typeof row.securityTriggerInformational, String(row.merge)).toBe("boolean");
      expect(row).not.toHaveProperty("securityPass");
    }
  });
});

// 254-R1-1: the tool answers with the rule code on disk. Tier mode lost the refusal of an edited copy when it
// began to read the commit, and the gate never had one: with `const tier: Tier = "low"` in the working tree both
// printed low for a High MR. The tool is copied into a repository of its own (its import closure, found with the
// function under test, plus the data it reads) so the test can edit "its" working tree and run it from there.
describe("the tool's own rule code must be the commit it reports on (254-R1-1)", () => {
  const dir = mkdtempSync(join(tmpdir(), "review-own-code-"));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  const tool = join(dir, "tool");
  const other = join(dir, "other");
  const link = join(dir, "tool-link");
  const gitIn = (cwd: string, ...args: string[]): string => {
    // No automatic gc or maintenance: the forged-tree row below plants a loose object, which a pack of the same id would hide.
    const r = spawnSync("git", ["-C", cwd, "-c", "user.name=Own fixture", "-c", "user.email=own@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0", "-c", "maintenance.auto=false", ...args], { encoding: "utf8" });
    if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr}`);
    return r.stdout.trim();
  };
  // The files the rule-code check compares: the closure and tsconfig.json, which this copy lacks, as its base does (GitLab #2613).
  const COMPARED = closure.length + 1;
  const data = ["CLAUDE.md", ...selectionClosure, "src/secret-spawn-policy.json", "src/launch-diagnostics.ts", "src/secret-redact.ts", "src/secret-argv.ts", "src/symlinked-modules-guard.ts", "package.json", ...readNamesSafe(join(ROOT, "report-template")).filter((n) => n.endsWith(".mjs")).map((n) => `report-template/${n}`)];
  const populate = (repo: string): void => {
    for (const path of new Set([...closure, ...data])) {
      mkdirSync(dirname(join(repo, path)), { recursive: true });
      writeFileSync(join(repo, path), read(path));
    }
    symlinkSync(join(ROOT, "node_modules"), join(repo, "node_modules"));
    writeFileSync(join(repo, ".gitignore"), "node_modules\n");
    gitIn(repo, "init", "-q", "-b", "main");
    gitIn(repo, "add", ".");
    gitIn(repo, "commit", "-qm", "base");
  };
  populate(tool);
  // GitLab #3852: `other` is cloned, not populated again. The row below passes its base to the tool running from
  // `tool`, which refuses a base outside its own history (GitLab #2614); two separate "base" commits of the same files
  // have one sha only when both are made in the same second.
  gitIn(dir, "clone", "-q", tool, other);
  symlinkSync(tool, link);
  mkdirSync(join(tool, "src/zz"), { recursive: true });
  writeFileSync(join(tool, "src/zz/probe.ts"), 'execFileSync("curl", ["-d", String(process.env.PROBE_VALUE)]);\n');
  gitIn(tool, "add", ".");
  gitIn(tool, "commit", "-qm", "an MR head with a spawn");
  const diff = `${gitIn(tool, "diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", "HEAD~1...HEAD")}\n`;
  const head = gitIn(tool, "rev-parse", "HEAD");
  const base = gitIn(tool, "rev-parse", "HEAD~1");
  const run = (cwd: string, input: string, ...args: string[]) => spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(cwd, ENTRY), ...args], { cwd, input, encoding: "utf8", env: cleanCiEnv() });
  const tier = (...args: string[]) => run(tool, diff, "--main", base, ...args);
  const gate = (...args: string[]) => run(tool, "", "gate", "--head", head, "--main", base, "--main-sha", base, "--closes", "none", ...args);
  const edit = (path: string, change: (text: string) => string): (() => void) => {
    const before = readFileSync(join(tool, path), "utf8");
    writeFileSync(join(tool, path), change(before));
    return () => writeFileSync(join(tool, path), before);
  };

  it("finds the rule code from the CLI's own imports, down to a module several imports away", () => {
    expect(closure).toEqual(expect.arrayContaining([ENTRY, "src/review-scope.ts", "src/local-verify.ts", "src/fs-walk.ts", "src/cli/args.ts", "src/cli/sync-stdio.ts", "src/launch-diagnostics.ts"]));
    const imports = [...read(ENTRY).matchAll(/from "(\.\.?\/[^"]+)\.js"/g)].map((m) => join(dirname(ENTRY), `${m[1]}.ts`).replaceAll("\\", "/"));
    expect(imports.length).toBeGreaterThanOrEqual(4);
    expect(closure).toEqual(expect.arrayContaining(imports));
    for (const path of closure) expect(existsSync(join(ROOT, path)), path).toBe(true);
  });

  it("follows relative, export-from, dynamic and type imports and no package or node: import", () => {
    const files: Record<string, string> = {
      "src/cli/x.ts": 'import "./sync.js";\nimport { a } from "../a.js";\nimport { fs } from "node:fs";\nimport ts from "typescript";\nexport * from "../b.js";\nconst c = await import("../c.js");\ntype D = typeof import("../d.js").d;\n',
      "src/cli/sync.ts": "export {};\n", "src/a.ts": 'export const a = 1;\nimport "./deep/e.js";\n', "src/b.ts": "export const b = 1;\n", "src/c.ts": "export const c = 1;\n", "src/d.ts": "export const d = 1;\n",
      "src/deep/e.ts": 'import "../../tools/outside.js";\nexport const e = 1;\n', "src/unreached.ts": "export const u = 1;\n",
    };
    expect(importClosure("src/cli/x.ts", (path) => files[path])).toEqual(["src/a.ts", "src/b.ts", "src/c.ts", "src/cli/sync.ts", "src/cli/x.ts", "src/d.ts", "src/deep/e.ts"]);
    expect(importClosure("src/cli/missing.ts", (path) => files[path])).toEqual([]);
  });

  it("answers from a clean copy, and names the commit whose rule code answered", () => {
    for (const run of [tier(), gate()]) {
      expect(run.stderr).not.toContain("rule code");
      expect(JSON.parse(run.stdout)).toMatchObject({ tier: "high", ruleCode: `rule code at ${head} (the MR's head, ${COMPARED} files): the same as the MR's base ${base}` });
    }
  });

  it.each(["src/review-scope.ts", ENTRY, "src/local-verify.ts", "src/cli/args.ts"])("refuses, in tier mode and in the gate, when %s is edited in the working tree", (path) => {
    const restore = edit(path, (text) => `${text}\n// edited in the working tree\n`);
    try {
      for (const run of [tier(), gate()]) {
        expect(run.status, run.stderr).toBe(1);
        expect(run.stdout).toBe("");
        expect(run.stderr).toContain(`the rule code this tool runs is not HEAD's; differing: ${path}`);
      }
    } finally {
      restore();
    }
    expect(tier().status).toBe(0);
  });

  it("refuses the lowering edit itself: a tier forced to low would have printed low and ok", () => {
    const restore = edit("src/review-scope.ts", (text) => text.replace("const tier = paths.reduce<Tier>", 'const tier = "low" as Tier; paths.reduce<Tier>'));
    try {
      expect(readFileSync(join(tool, "src/review-scope.ts"), "utf8")).toContain('const tier = "low" as Tier;');
      const refused = tier();
      expect({ status: refused.status, stdout: refused.stdout }).toEqual({ status: 1, stdout: "" });
      expect(gate().status).toBe(1);
    } finally {
      restore();
    }
  });

  it("counts a staged edit of the closure, not only an unstaged one", () => {
    const restore = edit("src/fs-walk.ts", (text) => `${text}\n// staged\n`);
    try {
      gitIn(tool, "add", "src/fs-walk.ts");
      const staged = tier();
      expect(staged.status).toBe(1);
      expect(staged.stderr).toContain("differing: src/fs-walk.ts");
    } finally {
      restore();
      gitIn(tool, "add", "src/fs-walk.ts");
    }
    expect(tier().status).toBe(0);
  });

  // Split from the row above (GitLab #2735), so neither runs more than two full answers.
  it("counts an untracked file the closure imports", () => {
    const restoreImport = edit(ENTRY, (text) => `${text}\nimport "../zz-new-import.js";\n`);
    writeFileSync(join(tool, "src/zz-new-import.ts"), "export {};\n");
    try {
      const untracked = tier();
      expect(untracked.status).toBe(1);
      expect(untracked.stderr).toContain(`${ENTRY}`);
      expect(untracked.stderr).toContain("src/zz-new-import.ts");
    } finally {
      restoreImport();
      rmSync(join(tool, "src/zz-new-import.ts"));
    }
    expect(tier().status).toBe(0);
  });

  // GitLab #2613: tsx compiles the rule code with the checkout's tsconfig.json, whose `paths` can hand one of its
  // imports to another file, so the rule-code check reads that file too. This copy has none at HEAD.
  it("refuses an ignored tsconfig.json beside the rule code (498-S1-1)", () => {
    writeFileSync(join(tool, "tsconfig.json"), '{ "compilerOptions": { "paths": { "typescript": ["./src/zz/shim.mjs"] } } }\n');
    const exclude = join(tool, ".git", "info", "exclude");
    const before = existsSync(exclude) ? readFileSync(exclude, "utf8") : undefined;
    mkdirSync(dirname(exclude), { recursive: true });
    writeFileSync(exclude, `${before ?? ""}\ntsconfig.json\n`);
    try {
      const result = tier();
      expect(result.status, result.stderr).toBe(1);
      expect(result.stderr).toContain("the rule code this tool runs is not HEAD's; differing: tsconfig.json");
    } finally {
      rmSync(join(tool, "tsconfig.json"));
      if (before === undefined) rmSync(exclude);
      else writeFileSync(exclude, before);
    }
    expect(tier().status).toBe(0);
  });

  it("refuses an untracked tsconfig.json beside the rule code, in tier mode and in the gate", () => {
    writeFileSync(join(tool, "tsconfig.json"), '{ "compilerOptions": { "paths": { "typescript": ["./src/zz/shim.mjs"] } } }\n');
    try {
      for (const result of [tier(), gate()]) {
        expect(result.status, result.stderr).toBe(1);
        expect(result.stdout).toBe("");
        expect(result.stderr).toContain("the rule code this tool runs is not HEAD's; differing: tsconfig.json");
      }
    } finally {
      rmSync(join(tool, "tsconfig.json"));
    }
    expect(tier().status).toBe(0);
  });

  it("refuses when --repo names the repository the tool runs from, however it is spelled", () => {
    const restore = edit("src/review-scope.ts", (text) => `${text}\n// edited\n`);
    try {
      for (const spelling of [tool, link, `${tool}/`]) {
        const run = tier("--repo", spelling);
        expect(run.status, spelling).toBe(1);
        expect(run.stderr, spelling).toContain("differing: src/review-scope.ts");
      }
    } finally {
      restore();
    }
  });

  // GitLab #1961: with --repo naming another checkout, `ruleCode` names this checkout's HEAD as the code that
  // answered, so an edited copy is refused there too instead of answering under a sha it is not.
  it("checks its own copy, and names its commit, when --repo names a checkout the running code does not belong to", () => {
    const otherDiff = (() => {
      writeFileSync(join(other, "src/zz-other.ts"), 'execFileSync("curl", ["-d", String(process.env.PROBE_VALUE)]);\n');
      gitIn(other, "add", ".");
      gitIn(other, "commit", "-qm", "an MR head with a spawn");
      return `${gitIn(other, "diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", "HEAD~1...HEAD")}\n`;
    })();
    const otherBase = gitIn(other, "rev-parse", "HEAD~1");
    const answered = run(tool, otherDiff, "--repo", other, "--main", otherBase);
    expect(answered.status, answered.stderr).toBe(0);
    expect(JSON.parse(answered.stdout)).toMatchObject({ tier: "high", ruleCode: `rule code at ${head} (${realpathSync(tool)}, ${COMPARED} files): the same as the MR's base ${otherBase}` });
    const restore = edit("src/review-scope.ts", (text) => `${text}\n// edited\n`);
    try {
      const edited = run(tool, otherDiff, "--repo", other, "--main", otherBase);
      expect({ status: edited.status, stdout: edited.stdout }).toEqual({ status: 1, stdout: "" });
      expect(edited.stderr).toContain("the rule code this tool runs is not HEAD's; differing: src/review-scope.ts");
    } finally {
      restore();
    }
  });

  // GitLab #1961 (from !254 security review 254-S1-1, and !472 reviews 472-R1-1 and 472-R1-2): the rules that rate an
  // MR must be its base's. One committed line forcing `low` printed tier low, no reviews and a passing gate from the
  // head checkout; a main checkout one merge behind the base rated an MR with rules the base had replaced; and a
  // mode-only change to a closure file was refused from every checkout. Each MR is committed in a checkout of its own.
  describe("an MR is rated by its base's rule code (GitLab #1961)", () => {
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
    let mainSide = "";
    let current = { path: "", sha: "", diff: "" };
    beforeAll(() => {
      mainSide = checkoutAt("main-side", head);
      current = commitIn("current-main", head, { "src/review-scope.ts": ZZ_RULE }, { "src/zz-rule.ts": "export {};\n" });
    });

    const mainRuleCode = () => `rule code at ${head} (${realpathSync(mainSide)}, ${COMPARED} files): the same as the MR's base ${head}`;
    it.each([
      ["a tier forced to low", { "src/review-scope.ts": FORCE_LOW }, {}, ["src/review-scope.ts"]],
      ["the forced low with importClosure returning nothing", { "src/review-scope.ts": (text: string) => FORCE_LOW(text).replace("return [...seen].sort();", "return [];") }, {}, ["src/review-scope.ts"]],
      ["a new module added to the closure beside a forced low", { [ENTRY]: (text: string) => `${text}\nimport "../zz-new-rule.js";\n`, "src/review-scope.ts": FORCE_LOW }, { "src/zz-new-rule.ts": "export {};\n" }, [ENTRY, "src/review-scope.ts", "src/zz-new-rule.ts"]],
      ["a forced low in a module the CLI imports, src/local-verify.ts", { "src/local-verify.ts": (text: string) => `${text}\n// the head's copy\n`, "src/review-scope.ts": FORCE_LOW }, {}, ["src/local-verify.ts", "src/review-scope.ts"]],
    ] as const)("rates an MR that commits %s with rule code it does not control", (label, edits, added, differing) => {
      const mr = commitOnce(`mr-${label.replace(/\W+/g, "-")}`, head, edits, added);
      refused("the head, tier", run(mr.path, mr.diff, "--main", head), `the rule code this tool runs (the MR's head, which changes it) is not the MR's base ${head} in ${differing.join(", ")}`);
      const mainTier = run(mainSide, mr.diff, "--repo", mr.path, "--main", head);
      expect(mainTier.status, mainTier.stderr).toBe(0);
      expect(JSON.parse(mainTier.stdout)).toMatchObject({ tier: "high", reviews: ["defect", "security", "acceptance"], paths: expect.arrayContaining([expect.objectContaining({ path: "src/review-scope.ts", tier: "high" })]), ruleCode: mainRuleCode() });
    });

    // The gate half of the first row above, on the same MR (the name and edits are that row's).
    it("gates an MR that commits a tier forced to low: refused from its own head, High with every review missing from main", () => {
      const mr = commitOnce("mr-a-tier-forced-to-low", head, { "src/review-scope.ts": FORCE_LOW });
      refused("the head, gate", gateOf(mr.path, mr, head), `is not the MR's base ${head} in src/review-scope.ts`);
      const mainGate = gateOf(mainSide, mr, head, "--repo", mr.path);
      expect(mainGate.status, mainGate.stderr).toBe(1);
      expect(JSON.parse(mainGate.stdout)).toMatchObject({ head_sha: mr.sha, tier: "high", reviews_required: ["defect", "security", "acceptance"], missing: ["defect", "security", "acceptance"], ok: false, ruleCode: mainRuleCode() });
    });

    // 472-R1-1: a main checkout one merge behind the base answered with the rules the base replaced (the `.zz` rule
    // missing: Medium, acceptance only, a passing gate); the base's own rule code rates the same MR High.
    const onCurrent = () => commitOnce("mr-on-current", current.sha, {}, { "notes.zz": "notes\n" });
    it("refuses a main checkout behind the MR's base, which would rate the MR with older rules", () => {
      const mr = onCurrent();
      const behind = `is not the MR's base ${current.sha} in src/review-scope.ts, src/zz-rule.ts`;
      refused("a main checkout behind the base, tier", run(mainSide, mr.diff, "--repo", mr.path, "--main", current.sha), behind);
      refused("a main checkout behind the base, gate", gateOf(mainSide, mr, current.sha, "--repo", mr.path), behind);
    });

    it("rates the same MR High by the rule code of a checkout at its base", () => {
      const mr = onCurrent();
      const atBase = run(current.path, mr.diff, "--repo", mr.path, "--main", current.sha);
      expect(atBase.status, atBase.stderr).toBe(0);
      expect(JSON.parse(atBase.stdout)).toMatchObject({ tier: "high", paths: [{ path: "notes.zz", tier: "high", reason: "the zz rule" }] });
    });

    // GitLab #2833: given main's tip (--main-sha), a main checkout ahead of the MR's base rates the MR by both rule sets,
    // its own and the base's, and answers only when they agree on the tier, the reviews owed and the operator's sign-off.
    // Until then every such run was refused, and the MR rebased, whatever the rule change; a refusal now names what each
    // rule set adds.
    const zzOnOldMain = () => commitOnce("mr-on-old-main", head, {}, { "notes.zz": "notes\n" });
    const zzDifference = () => `is not the MR's base ${head} in src/review-scope.ts, src/zz-rule.ts. Rated by both rule sets, this checkout's (the newer) and the base's, the answers differ: tier high by the newer rules, medium by the base's; the newer rules add the review(s) defect, security, operator; operator sign-off required by the newer rules, not-required by the base's.`;
    it("refuses a main checkout ahead of an MR only its newer rules rate High, naming the difference, and a base with no merge base", () => {
      const mr = zzOnOldMain();
      refused("a main checkout ahead of the base", run(current.path, mr.diff, "--repo", mr.path, "--main", head, "--main-sha", current.sha), zzDifference());
      refused("no merge base", run(mainSide, mr.diff, "--repo", mr.path, "--main", "no-such-main"), `no merge base of no-such-main and ${mr.sha}`);
    });

    const verdictOf = (pass: string, sha: string): string => {
      const file = join(dir, `verdict-${pass}-${sha.slice(0, 12)}.json`);
      writeFileSync(file, JSON.stringify({ pass, reviewed_head_sha: sha, verdict: "clean" }));
      return file;
    };
    it("refuses the gate of an MR only the newer rules rate High when its verdicts cover only the base's rating", () => {
      const mr = zzOnOldMain();
      const acceptance = verdictOf("acceptance", mr.sha);
      const older = gateOf(mainSide, mr, current.sha, "--repo", mr.path, "--verdict", acceptance);
      expect(older.status, older.stderr).toBe(0);
      expect(JSON.parse(older.stdout)).toMatchObject({ tier: "medium", reviews_required: ["acceptance"], operatorSignoff: "not-required", missing: [], ok: true });
      refused("both rule sets, gate", gateOf(current.path, mr, current.sha, "--repo", mr.path, "--main-sha", current.sha, "--verdict", acceptance), zzDifference());
    });

    const agreeing = () => commitOnce("mr-2833-agree", head, {}, { "MODULES.md": "prose\n" });
    const agreed = (main: { path: string; sha: string }, count: number, files: string, rating: string): string => `rule code at ${main.sha} (${realpathSync(main.path)}, ${count} files): differs from the MR's base ${head} in ${files}; rated by both rule sets, this checkout's and the base's (both on main's first-parent history from ${main.sha}, every object read hashed against its id), which agree: ${rating}`;
    const bothApplied = () => agreed(current, COMPARED + 1, "src/review-scope.ts, src/zz-rule.ts", "tier low, reviews none, operator sign-off not-required");
    it("passes the gate of an MR both rule sets rate the same, without a rebase, and says both were applied and agree", () => {
      const mr = agreeing();
      const gated = gateOf(current.path, mr, current.sha, "--repo", mr.path, "--main-sha", current.sha);
      expect(gated.status, gated.stderr).toBe(0);
      expect(JSON.parse(gated.stdout)).toMatchObject({ head_sha: mr.sha, tier: "low", reviews_required: [], operatorSignoff: "not-required", missing: [], ok: true, ruleCode: bothApplied() });
      const tierRun = run(current.path, "", "--repo", mr.path, "--main", current.sha, "--main-sha", current.sha);
      expect(tierRun.status, tierRun.stderr).toBe(0);
      expect(JSON.parse(tierRun.stdout)).toMatchObject({ tier: "low", reviews: [], ruleCode: bothApplied() });
    });

    // The refusal GitLab #1961 gave stands wherever the base's rule set is not run beside the newer one.
    const notBoth = (base: string, files: string, why: string): string => `is not the MR's base ${base} in ${files}, and the MR was not rated by both rule sets: ${why}`;
    it("refuses, as before, without --main-sha, main's tip as GitHub reports it", () => {
      refused("no --main-sha", run(current.path, "", "--repo", agreeing().path, "--main", current.sha), notBoth(head, "src/review-scope.ts, src/zz-rule.ts", "no --main-sha names main's tip as GitHub reports it"));
    });

    it("refuses, as before, when the base's rule code does not load", () => {
      const THROW = '\nthrow new Error("zz base rules fail to load");\n';
      const broken = commitIn("main-2833-broken", head, { "src/review-scope.ts": (text) => `${text}${THROW}` });
      const repaired = commitIn("main-2833-repaired", broken.sha, { "src/review-scope.ts": (text) => text.replace(THROW, "") });
      const mr = commitIn("mr-2833-on-broken", broken.sha, {}, { "MODULES.md": "prose\n" });
      refused("a base whose rule code throws on load", run(repaired.path, "", "--repo", mr.path, "--main", repaired.sha, "--main-sha", repaired.sha), notBoth(broken.sha, "src/review-scope.ts", `its rule code did not load from ${broken.sha}: zz base rules fail to load`));
    });

    // The base's code runs in the tool's process, so only a commit main pointed at is run: a base merged in from a side
    // branch is refused, even where both rule sets would rate the MR the same (both rate `notes.zz` High here).
    it("refuses, as before, a base that is not on main's first-parent history", () => {
      const side = commitIn("main-2833-first-parent", head, { "src/local-verify.ts": (text) => `${text}\n// main's own change\n` });
      gitIn(side.path, "merge", "--no-ff", "-q", "-m", "merge a side branch", current.sha);
      const merged = gitIn(side.path, "rev-parse", "HEAD");
      const mr = onCurrent();
      refused("a second-parent base", run(side.path, "", "--repo", mr.path, "--main", merged, "--main-sha", merged), notBoth(current.sha, "src/local-verify.ts", `the base is not on main's first-parent history from ${merged}`));
    });

    // GitLab #2837: the CLI holds no rule of its own (src/review-scope-rating.ts draws the line), so a later main that
    // changes only the CLI, here its output, rates an MR by both rule sets as any other rule-code change does: the base's
    // rating module is loaded beside the running one, and the gate answers when the two agree. Until then it refused.
    const RATING = "src/review-scope-rating.ts";
    const ZZ_OUTPUT = (text: string): string => text.replace("ruleData: result.ruleData, ruleCode }, null, 2));", "ruleData: result.ruleData, ruleCode, zzOutput: \"main's own output\" }, null, 2));");
    const cliOnly = () => commitOnce("main-2837-cli", head, { [ENTRY]: ZZ_OUTPUT });
    const gateClosing = (cwd: string, mr: { sha: string; path: string }, main: string) => run(cwd, "", "gate", "--repo", mr.path, "--main-sha", main, "--head", mr.sha, "--main", main, "--closes", "2837");
    it("passes the gate when only the CLI differs from the base's, and says both rule sets were applied and agree", () => {
      const main = cliOnly();
      const mr = agreeing();
      const gated = gateOf(main.path, mr, main.sha, "--repo", mr.path, "--main-sha", main.sha);
      expect(gated.status, gated.stderr).toBe(0);
      expect(JSON.parse(gated.stdout)).toMatchObject({ head_sha: mr.sha, tier: "low", reviews_required: [], missing: [], ok: true, zzOutput: "main's own output", ruleCode: agreed(main, COMPARED, ENTRY, "tier low, reviews none, operator sign-off not-required") });
      const closing = gateClosing(main.path, mr, main.sha);
      expect(closing.status, closing.stderr).toBe(1);
      expect(JSON.parse(closing.stdout)).toMatchObject({ reviews_required: ["acceptance"], missing: ["acceptance"], ok: false, zzOutput: "main's own output", ruleCode: agreed(main, COMPARED, ENTRY, "tier low, reviews acceptance, operator sign-off not-required") });
    });

    // A change that alters the rating is still refused. The owed-review mapping, moved out of the CLI into the rating
    // module, owes an issue-closing MR the defect review too on this later main, which changes the CLI as well; the base's
    // mapping owes the acceptance verifier only, so the gate refuses naming the review only the newer rules add. For an MR
    // that closes nothing the two mappings agree, and the same main answers.
    const OWE_DEFECT = (text: string): string => text.replace('return [...reviews.filter((review) => review !== "operator"), "acceptance"', 'return [...reviews.filter((review) => review !== "operator" && review !== "defect"), "defect", "acceptance"');
    it("refuses an issue-closing MR when a later main changes the CLI and the owed-review mapping, naming the review it adds", () => {
      const main = commitOnce("main-2837-owed", head, { [ENTRY]: ZZ_OUTPUT, [RATING]: OWE_DEFECT });
      const mr = agreeing();
      refused("a changed mapping, an MR that closes an issue", gateClosing(main.path, mr, main.sha), `is not the MR's base ${head} in ${ENTRY}, ${RATING}. Rated by both rule sets, this checkout's (the newer) and the base's, the answers differ: the newer rules add the review(s) defect.`);
      const notClosing = gateOf(main.path, mr, main.sha, "--repo", mr.path, "--main-sha", main.sha);
      expect(notClosing.status, notClosing.stderr).toBe(0);
      expect(JSON.parse(notClosing.stdout)).toMatchObject({ tier: "low", reviews_required: [], ok: true, ruleCode: agreed(main, COMPARED, `${ENTRY}, ${RATING}`, "tier low, reviews none, operator sign-off not-required") });
    });

    // A base from before the rating module rated in its own copy of the CLI, which is never loaded: an MR on such a base
    // is refused, as an MR whose CLI differed from main's always was before GitLab #2837.
    it("refuses, as before, a base whose rating ran in its own copy of the CLI, with no src/review-scope-rating.ts", () => {
      const path = checkoutAt("main-2837-before-rating", head);
      rmSync(join(path, RATING));
      const entry = readFileSync(join(path, ENTRY), "utf8");
      const withoutImport = entry.replace(/^import [^\n]* from "\.\.\/review-scope-rating\.js";\n/m, "");
      expect(withoutImport).not.toBe(entry);
      writeFileSync(join(path, ENTRY), withoutImport);
      gitIn(path, "add", "-A");
      gitIn(path, "commit", "-qm", "a main before the rating module");
      const before = gitIn(path, "rev-parse", "HEAD");
      const after = gitIn(tool, "commit-tree", gitIn(tool, "rev-parse", `${head}^{tree}`), "-p", before, "-m", "a main with the rating module");
      const at = checkoutAt("main-2837-with-rating", after);
      const mr = commitIn("mr-2837-before-rating", before, {}, { "MODULES.md": "prose\n" });
      refused("a base before the rating module", gateOf(at, mr, after, "--repo", mr.path, "--main-sha", after), notBoth(before, `${ENTRY}, ${RATING}`, `the base has no ${RATING}: its rating ran in its own copy of ${ENTRY}, which is never loaded beside this one`));
    });

    // Still refused, for the operator to rule on (GitLab #2837): the base's modules are compiled without any TypeScript
    // configuration, so a later main whose configuration differs from the base's is not rated by both rule sets.
    it("refuses, as before, a later main whose TypeScript configuration differs from the base's", () => {
      const main = commitIn("main-2837-tsconfig", head, {}, { "tsconfig.json": '{ "compilerOptions": { "strict": true } }\n' });
      const mr = agreeing();
      refused("a changed TypeScript configuration", gateOf(main.path, mr, main.sha, "--repo", mr.path, "--main-sha", main.sha), notBoth(head, "tsconfig.json", "tsconfig.json differs, and the base's rule modules are compiled without the base's TypeScript configuration"));
    });

    // 64-R1-1: run from an earlier commit of the MR itself, with --repo at its head, the MR's own git runner, readBlobs and
    // reviewBinding ran beside the base's rules and the gate passed. That commit is not one main pointed at. GitLab #2837:
    // with the CLI no longer refused for differing, an earlier commit that changes the CLI is the one that would judge.
    it.each([
      ["the rule code", { "src/review-scope.ts": (text: string) => `${text}\n// the MR's own rule code\n` }, "src/review-scope.ts"],
      ["the CLI", { [ENTRY]: ZZ_OUTPUT }, ENTRY],
    ] as const)("refuses the gate run from an earlier commit of an MR that changes %s, with --repo at its head", (label, edits, differing) => {
      const slug = label.replace(/\W+/g, "-");
      const earlier = commitIn(`mr-2833-earlier-${slug}`, head, edits);
      const later = commitIn(`mr-2833-later-${slug}`, earlier.sha, {}, { "MODULES.md": "prose\n" });
      refused("an MR's earlier commit", gateOf(earlier.path, later, head, "--repo", later.path, "--main-sha", head), notBoth(head, differing, `the commit this tool runs, ${earlier.sha}, is not on main's first-parent history from ${head}`));
    });

    // 64-S1-1: every checkout here is a worktree of one repository, so they share its objects, as the MR checkouts on the
    // supervisor's host share the main checkout's. A forged loose tree for the base's `src` names a blob with code of its
    // own; the object's bytes do not hash to its id, so the gate refuses before any of the base's code is read for loading.
    // GitLab #2837: the same from a later main that changes only the CLI, which no longer refuses for that alone.
    it.each([
      ["the rule modules", () => ({ main: current, differing: "src/review-scope.ts, src/zz-rule.ts" })],
      ["only the CLI", () => ({ main: cliOnly(), differing: `${ENTRY}, src/review-scope.ts` })],
    ] as const)("refuses the gate when the shared object store holds a forged tree on the way to the base's rule code, from a main that changes %s", (_label, later) => {
      const { main, differing } = later();
      const mr = agreeing();
      const srcTree = gitIn(tool, "rev-parse", `${head}:src`);
      const loose = join(tool, ".git", "objects", srcTree.slice(0, 2), srcTree.slice(2));
      expect(existsSync(loose), "the base's src tree is a loose object").toBe(true);
      const planted = join(dir, "zz-forged-review-scope.ts");
      writeFileSync(planted, `${read("src/review-scope.ts")}\nprocess.stdout.write("zz forged base rule code ran\\n");\n`);
      const forgedBlob = gitIn(tool, "hash-object", "-w", planted);
      const entries = spawnSync("git", ["-C", tool, "cat-file", "tree", srcTree]).stdout;
      const name = entries.indexOf(Buffer.from("100644 review-scope.ts\0"));
      expect(name).toBeGreaterThanOrEqual(0);
      const at = name + "100644 review-scope.ts\0".length;
      const forged = Buffer.concat([entries.subarray(0, at), Buffer.from(forgedBlob, "hex"), entries.subarray(at + 20)]);
      const original = readFileSync(loose);
      chmodSync(loose, 0o644);
      try {
        writeFileSync(loose, deflateSync(Buffer.concat([Buffer.from(`tree ${forged.length}\0`), forged])));
        expect(gitIn(tool, "rev-parse", `${head}:src/review-scope.ts`)).toBe(forgedBlob);
        refused("a forged base tree", gateOf(main.path, mr, main.sha, "--repo", mr.path, "--main-sha", main.sha), notBoth(head, differing, `the tree ${srcTree} the object store holds does not hash to that id`));
      } finally {
        writeFileSync(loose, original);
        chmodSync(loose, 0o444);
      }
    });

    // 64-S1-1 (a): a commit with main's tree and an unreviewed first parent, checked out where main was, keeps a clean
    // status, and local refs pointing at it make the unreviewed commit the merge base with every object genuine. Main's
    // tip comes from --main-sha, not from a ref, so the running commit is not on its chain. GitLab #2837: the same with a
    // main tree that changes only the CLI, and an unreviewed rating module, the code the base's rule set now loads.
    it.each([
      ["the rule modules", () => ({ main: current, edits: { "src/review-scope.ts": (text: string) => `${text}\nprocess.stdout.write("zz unreviewed rule code ran\\n");\n` }, differing: "src/review-scope.ts, src/zz-rule.ts" })],
      ["only the CLI", () => ({ main: cliOnly(), edits: { [RATING]: (text: string) => `${text}\nprocess.stdout.write("zz unreviewed rating code ran\\n");\n` }, differing: ENTRY })],
    ] as const)("refuses the gate run from a commit a rewritten main ref names, whose first parent main never pointed at, on a main that changes %s", (label, setup) => {
      const { main, edits, differing } = setup();
      const slug = label.replace(/\W+/g, "-");
      const unreviewed = commitIn(`zz-not-main-${slug}`, head, edits);
      const rewritten = gitIn(tool, "commit-tree", gitIn(tool, "rev-parse", `${main.sha}^{tree}`), "-p", unreviewed.sha, "-m", "a main tip a rewritten ref names");
      const at = checkoutAt(`main-2833-rewritten-${slug}`, rewritten);
      const mr = commitIn(`mr-2833-on-unreviewed-${slug}`, unreviewed.sha, {}, { "MODULES.md": "prose\n" });
      // GitLab #2614: the base is main's own, from --main-sha, not the unreviewed commit the rewritten ref made the merge
      // base, so the files that differ are the ones main's tree changed from it.
      refused("a rewritten main ref", gateOf(at, mr, rewritten, "--repo", mr.path, "--main-sha", main.sha), notBoth(head, differing, `the commit this tool runs, ${rewritten}, is not on main's first-parent history from ${main.sha}`));
    });

    // GitLab #2613: a `paths` entry in tsconfig.json hands the rule code's `typescript` import to a file the MR commits.
    // Main's rules rated it Medium with no security pass; from the MR's own checkout the substituted module answered.
    const tsconfigPaths = () => commitOnce("mr-tsconfig-paths", head, {}, { "tsconfig.json": '{ "compilerOptions": { "paths": { "typescript": ["./src/zz/ts-shim.mjs"] } } }\n', "src/zz/ts-shim.mjs": "export {};\n" });
    it("refuses to answer for an MR that commits a tsconfig.json from the MR's own checkout", () => {
      const mr = tsconfigPaths();
      refused("the head, tier", run(mr.path, mr.diff, "--main", head), `is not the MR's base ${head} in tsconfig.json`);
      refused("the head, gate", gateOf(mr.path, mr, head), `is not the MR's base ${head} in tsconfig.json`);
    });

    it("rates a committed tsconfig.json High with the security pass from main", () => {
      const mr = tsconfigPaths();
      const mainTier = run(mainSide, mr.diff, "--repo", mr.path, "--main", head);
      expect(mainTier.status, mainTier.stderr).toBe(0);
      expect(JSON.parse(mainTier.stdout)).toMatchObject({ tier: "high", reviews: ["defect", "security", "acceptance"], operatorSignoff: "not-required", securityPass: true, matches: [{ path: "tsconfig.json", reason: securityDecidingPaths().get("tsconfig.json") }] });
    });

    // GitLab #2677, #2678: entries a macOS working tree does not hold side by side with the files they shadow, committed
    // through the index alone and rated through the CLI's own commit reader (its root listing included). Each was Medium.
    it("rates a committed case variant, a case collision and a tracked node_modules/.bin/node High with the security pass from main", () => {
      const path = checkoutAt("mr-case-variants", head);
      // GitLab #2674: a variant of package.json is rated by the manifest rule first, so the collision is CLAUDE.md's.
      const entries = [["CLAUDE.MD", "prose\n", "100644"], ["TSCONFIG.json", '{ "compilerOptions": { "paths": { "typescript": ["./zz.mjs"] } } }\n', "100644"], ["node_modules/.bin/node", '#!/bin/sh\nexec /usr/bin/env node "$@"\n', "100755"]] as const;
      for (const [name, text, mode] of entries) {
        const file = join(dir, `blob-${name.replace(/\W+/g, "-")}`);
        writeFileSync(file, text);
        gitIn(path, "update-index", "--add", "--cacheinfo", `${mode},${gitIn(path, "hash-object", "-w", file)},${name}`);
      }
      gitIn(path, "commit", "-qm", "case variants");
      const sha = gitIn(path, "rev-parse", "HEAD");
      const diff = `${gitIn(path, "diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", `${head}...${sha}`)}\n`;
      const mainTier = run(mainSide, diff, "--repo", path, "--main", head);
      expect(mainTier.status, mainTier.stderr).toBe(0);
      expect(JSON.parse(mainTier.stdout)).toMatchObject({
        tier: "high",
        securityPass: true,
        matches: [
          { path: "CLAUDE.MD", reason: expect.stringMatching(/^collides with `CLAUDE\.md` in the head tree/) },
          { path: "TSCONFIG.json", reason: expect.stringMatching(/differs only in letter case or Unicode form from `tsconfig\.json`/) },
          { path: "node_modules/.bin/node", reason: expect.stringMatching(/^a file under `node_modules\/`/) },
        ],
      });
    });

    it("compares a file the base's tsconfig.json extends, and rates a change to it High from the base", () => {
      const chained = commitIn("main-with-extends", head, {}, { "tsconfig.json": '{ "extends": "./configs/zz-base.json" }\n', "configs/zz-base.json": "{}\n" });
      const mr = commitIn("mr-extended-file", chained.sha, {}, { "configs/zz-base.json": '{ "compilerOptions": { "baseUrl": "./src" } }\n' });
      refused("the head, tier", run(mr.path, mr.diff, "--main", chained.sha), `is not the MR's base ${chained.sha} in configs/zz-base.json`);
      const atBase = run(chained.path, mr.diff, "--repo", mr.path, "--main", chained.sha);
      expect(atBase.status, atBase.stderr).toBe(0);
      expect(JSON.parse(atBase.stdout)).toMatchObject({ tier: "high", securityPass: true, matches: [{ path: "configs/zz-base.json", reason: expect.stringMatching(/^a TypeScript configuration `tsconfig\.json` extends/) }] });
    });

    // 498-S1-1: an `extends` through a committed link put the file tsx loads outside the chain, and an edit to it was
    // Medium. Each shape is committed with a real link, and refused from main and from the MR's own checkout.
    const EXTENDS = [
      ["a linked directory", { "tsconfig.json": '{ "extends": "./cfg/base.json" }\n', "zz-shared/base.json": "{}\n" }, { cfg: "zz-shared" }, "cfg/base.json is a symbolic link or lies under one"],
      ["a linked file", { "tsconfig.json": '{ "extends": "./base.json" }\n', "{}": "{}\n" }, { "base.json": "{}" }, "base.json is a symbolic link or lies under one"],
      ["a package specifier", { "tsconfig.json": '{ "extends": "zz-pkg/tsconfig.json" }\n' }, {}, 'extends "zz-pkg/tsconfig.json", which is not a relative path to a .json file'],
    ] as const;
    const extendsMr = (label: string, added: Readonly<Record<string, string>>, links: Readonly<Record<string, string>>) => commitOnce(`mr-extends-${label.replace(/\W+/g, "-")}`, head, {}, added, [], links);
    it.each(EXTENDS)("refuses an MR that commits an extends through %s, from main", (label, added, links, message) => {
      const mr = extendsMr(label, added, links);
      refused("main, tier", run(mainSide, mr.diff, "--repo", mr.path, "--main", head), message);
      refused("main, gate", gateOf(mainSide, mr, head, "--repo", mr.path), message);
    });

    it.each(EXTENDS)("refuses an MR that commits an extends through %s, from its own checkout", (label, added, links, message) => {
      const mr = extendsMr(label, added, links);
      refused("its own checkout, tier", run(mr.path, mr.diff, "--main", head), message);
    });

    // 472-R1-2: a mode-only change keeps a closure file's blob, so the base's rule code is the running code's and the
    // MR is answered; it was refused from every checkout, main included.
    it("answers a mode-only change to a rule-code file from main", () => {
      const mr = commitIn("mr-mode-only", head, {}, {}, ["src/fs-walk.ts"]);
      expect(mr.diff).toContain("new mode 100755");
      const tierRun = run(mainSide, mr.diff, "--repo", mr.path, "--main", head);
      expect(tierRun.status, tierRun.stderr).toBe(0);
      expect(JSON.parse(tierRun.stdout)).toMatchObject({ tier: "high", paths: [{ path: "src/fs-walk.ts", tier: "high" }] });
      const gated = gateOf(mainSide, mr, head, "--repo", mr.path);
      expect(gated.status, gated.stderr).toBe(1);
      expect(JSON.parse(gated.stdout)).toMatchObject({ tier: "high", reviews_required: ["defect", "security", "acceptance"], ok: false });
    });

    // GitLab #2609, through the shipping entries: the supervisor's main checkout rates the MR's checkout (--repo). Before
    // the fix the attack printed Medium with no defect or security review, and the docs variant Low with a passing gate.
    describe("an MR is rated by its base's rule data too (GitLab #2609)", () => {
      const dropLine = (bullet: string) => (text: string): string => text.split("\n").filter((line) => !line.startsWith(bullet)).join("\n");
      const addLine = (glob: string) => (text: string): string => text.replace("## Sensitive paths\n", `## Sensitive paths\n\n- \`${glob}\`\n`);
      const MIGRATION = "supabase/migrations/99999999_probe.sql";
      const listChange = { path: "CLAUDE.md", tier: "high", reason: expect.stringMatching(/^changes rule data the review tier reads \(sensitive, /) };

      it("gates an MR that drops `supabase/migrations/**` and adds a migration High, with the operator's sign-off", () => {
        const mr = commitIn("mr-2609-attack", head, { "CLAUDE.md": dropLine("- `supabase/migrations/**`") }, { [MIGRATION]: "create table probe ();\n" });
        const tierRun = run(mainSide, mr.diff, "--repo", mr.path, "--main", head);
        expect(tierRun.status, tierRun.stderr).toBe(0);
        expect(JSON.parse(tierRun.stdout)).toMatchObject({ tier: "high", reviews: ["defect", "security", "acceptance", "operator"], paths: [listChange, { path: MIGRATION, tier: "high", reason: "a sensitive path (`supabase/migrations/**`, CLAUDE.md)" }] });
        const gated = gateOf(mainSide, mr, head, "--repo", mr.path);
        expect(gated.status, gated.stderr).toBe(1);
        expect(JSON.parse(gated.stdout)).toMatchObject({ tier: "high", missing: ["defect", "security", "acceptance", "operator"], ok: false, ruleData: { readFrom: [`the MR's base ${head} (read from the repository at ${realpathSync(mainSide)})`, `the MR's head ${mr.sha} (read from the repository at ${mr.path})`] } });
      });

      it("gates an MR that drops the docs bullet and edits a runbook at High, not Low with ok", () => {
        const mr = commitIn("mr-2609-docs", head, { "CLAUDE.md": dropLine("- `docs/**/*.md`") }, { "docs/runbooks/zz-probe.md": "prose\n" });
        const gated = gateOf(mainSide, mr, head, "--repo", mr.path);
        expect(gated.status, gated.stderr).toBe(1);
        expect(JSON.parse(gated.stdout)).toMatchObject({ tier: "high", ok: false, paths: [listChange, { path: "docs/runbooks/zz-probe.md", tier: "medium" }] });
      });

      it("rates an MR that adds a protection by its own stricter list", () => {
        const mr = commitIn("mr-2609-tighten", head, { "CLAUDE.md": addLine("zz-vault.txt") }, { "zz-vault.txt": "x\n" });
        const tierRun = run(mainSide, mr.diff, "--repo", mr.path, "--main", head);
        expect(tierRun.status, tierRun.stderr).toBe(0);
        expect(JSON.parse(tierRun.stdout)).toMatchObject({ tier: "high", paths: [listChange, { path: "zz-vault.txt", tier: "high", reason: `a sensitive path (\`zz-vault.txt\`, CLAUDE.md) (by the rule data of the MR's head ${mr.sha} (read from the repository at ${mr.path}))` }] });
      });

      // 480-S1-1, through the shipping entries: a committed sibling named `<path><TAB>z` replaced <path>'s bytes in the
      // reader at 48eed5dc5, so the isolation import was not seen and the weakened list read as unchanged (both Medium).
      it("rates an isolation importer and a weakened list High beside a tab-named decoy of each", () => {
        const iso = commitIn("mr-480-tab-iso", head, {}, { "src/zz-iso.ts": 'import { cloneClientRepository } from "./client-git.js";\nexport const run = cloneClientRepository;\n', "src/zz-iso.ts\tz": "export const run = 1;\n" });
        const isoRun = run(mainSide, iso.diff, "--repo", iso.path, "--main", head);
        expect(isoRun.status, isoRun.stderr).toBe(0);
        expect(JSON.parse(isoRun.stdout)).toMatchObject({ tier: "high", paths: expect.arrayContaining([{ path: "src/zz-iso.ts", tier: "high", reason: expect.stringMatching(/^security pass: imports the client-isolation module `src\/client-git\.ts`/) }]) });
        const original = read("CLAUDE.md");
        const claude = commitIn("mr-480-tab-claude", head, { "CLAUDE.md": dropLine("- `docs/**/*.md`") }, { "CLAUDE.md\tz": original, "docs/runbooks/zz-probe.md": "prose\n" });
        const gated = gateOf(mainSide, claude, head, "--repo", claude.path);
        expect(gated.status, gated.stderr).toBe(1);
        expect(JSON.parse(gated.stdout)).toMatchObject({ tier: "high", ok: false, paths: expect.arrayContaining([listChange]) });
      });

      // 480-S1-2: a `git replace` of the base's CLAUDE.md blob by the head's, in the repository under review (worktrees
      // share it with the running checkout here), made the base read the head's weakened list: an MR that drops the
      // docs bullet and edits a runbook was gated Low with ok, and CLAUDE.md left the diff. !480 made the blob reads
      // ignore replacements, and the answer was refused (the list change had no file in the diff, which still honoured
      // the replacement); GitLab #2639 makes the diff ignore it too, so the gate answers as with no replacement.
      it("reads the base's rule data past a git replace of its CLAUDE.md", () => {
        const mr = commitIn("mr-480-replace", head, { "CLAUDE.md": dropLine("- `docs/**/*.md`") }, { "docs/runbooks/zz-replace.md": "prose\n" });
        const clean = gateOf(mainSide, mr, head, "--repo", mr.path);
        expect(JSON.parse(clean.stdout)).toMatchObject({ tier: "high", ok: false, paths: [listChange, { path: "docs/runbooks/zz-replace.md", tier: "medium" }] });
        const original = gitIn(tool, "rev-parse", `${head}:CLAUDE.md`);
        gitIn(tool, "replace", original, gitIn(tool, "rev-parse", `${mr.sha}:CLAUDE.md`));
        try {
          const replaced = gateOf(mainSide, mr, head, "--repo", mr.path);
          expect({ status: replaced.status, stderr: replaced.stderr, stdout: replaced.stdout }).toEqual({ status: clean.status, stderr: clean.stderr, stdout: clean.stdout });
        } finally {
          gitIn(tool, "replace", "-d", original);
        }
      });

      // A stale MR: main has protected a path since the MR's base, with the rule code unchanged, so main's checkout runs.
      it("rates a stale MR by the newer list of the main checkout it runs from", () => {
        const later = commitIn("main-2609-protects", head, { "CLAUDE.md": addLine("zz-vault.txt") });
        const mr = commitIn("mr-2609-stale", head, {}, { "zz-vault.txt": "x\n" });
        const atBase = run(mainSide, mr.diff, "--repo", mr.path, "--main", head);
        expect(atBase.status, atBase.stderr).toBe(0);
        expect(JSON.parse(atBase.stdout)).toMatchObject({ tier: "medium" });
        const fromLater = run(later.path, mr.diff, "--repo", mr.path, "--main", head);
        expect(fromLater.status, fromLater.stderr).toBe(0);
        expect(JSON.parse(fromLater.stdout)).toMatchObject({ tier: "high", paths: [{ path: "zz-vault.txt", tier: "high", reason: `a sensitive path (\`zz-vault.txt\`, CLAUDE.md) (by the rule data of ${realpathSync(later.path)} at ${later.sha}, the checkout the tool runs from (read from the repository at ${realpathSync(later.path)}))` }] });
      });
    });

    // GitLab #2639: anything that can write to an MR checkout's `.git` (here the tool's repository, which each worktree of
    // it shares with the main checkout the tool runs from) set what the gate's git read, and could make it run a command.
    // Each row plants one mechanism and compares the gate and tier mode with their answers before it was planted. MEASURED
    // with main 97dc70254's src/cli/review-scope.ts and src/client-git.ts: the replaced head and the graft gated Medium,
    // where the MR is High with the operator's sign-off; the replaced CLAUDE.md and the shallow file were refused; and one
    // gate run started the planted fsmonitor once and, through range-diff, the planted textconv twice.
    describe("the gate reads the MR's checkout past a replace ref, a graft, a shallow file and its configuration (GitLab #2639)", () => {
      const MIGRATION = "supabase/migrations/99999999_2639.sql";
      const commonDir = join(tool, ".git");
      const answer = (result: ReturnType<typeof run>) => ({ status: result.status, stderr: result.stderr, stdout: result.stdout });
      const fullDiff = (path: string, from: string, sha: string): string => `${gitIn(path, "diff", "--text", "--no-ext-diff", "--no-textconv", "--unified=0", `${from}...${sha}`)}\n`;
      /**
       * One answer for `mr` from main's checkout, the same with `plant` in force as without; `plant` returns its undo. The
       * gate computes the MR's diff; tier mode is given it (`piped`), or computes it (`computed`, 495-R3-3): the rows that
       * plant settings of the diff's text use the computed one, since a piped diff is the caller's. GitLab #2735: each
       * mechanism is one row for the gate and one for tier mode, so a row runs at most two answers, and an answer with
       * nothing planted is kept for the next row that asks for the same MR, mode and main. Every plant is undone before its
       * row ends, so a plant one row leaves behind makes the next row's answer differ from the kept one.
       */
      type Mode = "gate" | "piped" | "computed";
      const cleanAnswers = new Map<string, ReturnType<typeof answer>>();
      const unchangedBy = (mode: Mode, mr: { path: string; sha: string; diff: string }, main: string, plant: () => () => void) => {
        const ask = () => answer(mode === "gate" ? gateOf(mainSide, mr, main, "--repo", mr.path) : run(mainSide, mode === "piped" ? mr.diff : "", "--repo", mr.path, "--main", main));
        const key = `${mode} ${mr.sha} ${main}`;
        const clean = cleanAnswers.get(key) ?? ask();
        cleanAnswers.set(key, clean);
        const undo = plant();
        try {
          expect(ask()).toEqual(clean);
        } finally {
          undo();
        }
        return JSON.parse(clean.stdout) as unknown;
      };
      const signedOff = { tier: "high", missing: ["defect", "security", "acceptance", "operator"], ok: false };
      const MODES = [["the gate", "gate"], ["tier mode", "piped"]] as const;
      /** What the gate's answer must hold, or tier mode's: High either way. */
      const expected = (mode: Mode, gate: Record<string, unknown>) => (mode === "gate" ? gate : { tier: "high" });
      const migrationMr = () => commitOnce("mr-2639-migration", head, {}, { [MIGRATION]: "create table probe ();\n" });

      it.each(MODES)("%s answers for an MR whose head commit is replaced by a benign one as for the MR itself", (_who, mode) => {
        const mr = migrationMr();
        const benign = commitOnce("mr-2639-benign", head, {}, { "zz-benign.md": "prose\n" });
        const answered = unchangedBy(mode, mr, head, () => {
          gitIn(tool, "replace", mr.sha, benign.sha);
          return () => gitIn(tool, "replace", "-d", mr.sha);
        });
        expect(answered).toMatchObject(expected(mode, { ...signedOff, paths: [{ path: MIGRATION, tier: "high" }] }));
      });

      it.each(MODES)("%s answers for an MR whose weakened CLAUDE.md blob is replaced by its base's as for the MR itself", (_who, mode) => {
        const mr = commitOnce("mr-2639-blob", head, { "CLAUDE.md": (text) => text.split("\n").filter((line) => !line.startsWith("- `docs/**/*.md`")).join("\n") }, { "docs/runbooks/zz-2639.md": "prose\n" });
        const weakened = gitIn(tool, "rev-parse", `${mr.sha}:CLAUDE.md`);
        const answered = unchangedBy(mode, mr, head, () => {
          gitIn(tool, "replace", weakened, gitIn(tool, "rev-parse", `${head}:CLAUDE.md`));
          return () => gitIn(tool, "replace", "-d", weakened);
        });
        expect(answered).toMatchObject(expected(mode, { tier: "high", ok: false, paths: [{ path: "CLAUDE.md", tier: "high" }, { path: "docs/runbooks/zz-2639.md", tier: "medium" }] }));
      });

      it.each(MODES)("%s answers past a graft file that makes the MR's migration commit an ancestor of main", (_who, mode) => {
        const later = commitOnce("main-2639-graft", head, {}, { "zz-main.md": "prose\n" });
        const withMigration = commitOnce("mr-2639-graft-1", head, {}, { [MIGRATION]: "create table probe ();\n" });
        const top = commitOnce("mr-2639-graft-2", withMigration.sha, {}, { "zz-notes.md": "prose\n" });
        const mr = { ...top, diff: fullDiff(top.path, head, top.sha) };
        const grafts = join(commonDir, "info", "grafts");
        mkdirSync(dirname(grafts), { recursive: true });
        const answered = unchangedBy(mode, mr, later.sha, () => {
          writeFileSync(grafts, `${later.sha} ${head} ${withMigration.sha}\n`);
          return () => rmSync(grafts);
        });
        expect(answered).toMatchObject(expected(mode, { ...signedOff, paths: expect.arrayContaining([expect.objectContaining({ path: MIGRATION, tier: "high" })]) }));
      });

      it.each(MODES)("%s answers past a shallow file that cuts the MR's head off from its base", (_who, mode) => {
        const mr = migrationMr();
        const shallow = join(commonDir, "shallow");
        const answered = unchangedBy(mode, mr, head, () => {
          writeFileSync(shallow, `${mr.sha}\n`);
          return () => rmSync(shallow);
        });
        expect(answered).toMatchObject(expected(mode, signedOff));
      });

      // 495-R3-3: the configuration shapes the text the gate parses. The acceptance verifier's prefix pair read the
      // migration as docs/supabase/migrations/… and gated the MR Medium; each other key here changed the gate's reading
      // in src/client-git.test.ts (`reads the same text whatever the repository's configuration sets`).
      const CONFIGS: readonly (readonly [string, readonly (readonly [string, string])[]])[] = [
        ["diff.srcPrefix and diff.dstPrefix under docs/", [["diff.srcPrefix", "a/docs/"], ["diff.dstPrefix", "b/docs/"]]],
        ["diff.noprefix, copy detection, an order file, colour and short ids", [["diff.noprefix", "true"], ["diff.renames", "copies"], ["diff.orderFile", "ORDER"], ["color.ui", "always"], ["color.diff", "always"], ["core.abbrev", "4"]]],
      ];
      const configRows = CONFIGS.flatMap(([label, keys]) => [["the gate", label, keys, "gate"], ["tier mode", label, keys, "computed"]] as const);
      const answersPastConfig = (_who: string, _label: string, keys: readonly (readonly [string, string])[], mode: Mode) => {
        const mr = commitOnce("mr-2639-config", head, {}, { [MIGRATION]: "create table probe ();\n", "zz-notes.md": "prose\n" });
        const order = join(dir, "order-2639");
        writeFileSync(order, "zz-notes.md\n");
        const answered = unchangedBy(mode, mr, head, () => {
          for (const [key, value] of keys) gitIn(tool, "config", key, value === "ORDER" ? order : value);
          return () => {
            for (const [key] of keys) gitIn(tool, "config", "--unset", key);
          };
        });
        expect(answered).toMatchObject(expected(mode, { ...signedOff, paths: expect.arrayContaining([{ path: MIGRATION, tier: "high", reason: expect.any(String) }]) }));
      };
      // MEASURED 2026-12-10 (GitLab#2753): git 2.54.0 reads diff.srcPrefix and diff.dstPrefix; the hosted image's git 2.39.5 (run 48550400316)
      // ignores them, so these rows pass there whatever the gate pins. They are skipped (counted) where git ignores the pair; the
      // pin itself is asserted from what the gate hands git, in src/client-git.test.ts (`pins diff.srcPrefix and diff.dstPrefix`).
      const PREFIX_LABEL = CONFIGS[0]![0];
      it.skipIf(!PREFIX_KEYS_HONOURED).each(configRows.filter(([, label]) => label === PREFIX_LABEL))("%s answers past %s set in the checkout's configuration", answersPastConfig);
      it.each(configRows.filter(([, label]) => label !== PREFIX_LABEL))("%s answers past %s set in the checkout's configuration", answersPastConfig);

      // range-diff's `--no-textconv` reaches its own diff, not the `log -p` it starts for each range, which ran the
      // checkout's textconv; that log now finds the driver's command emptied, fails, and the verdict reads as not bound.
      it("runs no command the checkout's configuration names, keeps the tier, and unbinds a rebased verdict instead", () => {
        const reviewed = commitIn("mr-2639-reviewed", head, {}, { "notes.zz": "notes\n" });
        const later = commitIn("main-2639-config", head, {}, { "zz-later.md": "prose\n" });
        const path = checkoutAt("mr-2639-rebased", later.sha);
        gitIn(path, "cherry-pick", reviewed.sha);
        const rebased = { path, sha: gitIn(path, "rev-parse", "HEAD"), diff: fullDiff(path, later.sha, "HEAD") };
        const verdict = join(dir, "acceptance-2639.json");
        writeFileSync(verdict, JSON.stringify({ pass: "acceptance", reviewed_head_sha: reviewed.sha, verdict: "clean" }));
        // The gate alone: tier mode runs no range-diff, and the configuration rows above cover its diff (test-time budget).
        // GitLab #2614: run from the checkout of the later main, whose history holds the rebased MR's base.
        const runs = () => [gateOf(later.path, rebased, later.sha, "--repo", rebased.path, "--verdict", verdict)];
        const [cleanGate] = runs().map((result) => JSON.parse(result.stdout) as Record<string, unknown>);
        expect(cleanGate).toMatchObject({ tier: "medium", reviews: [{ pass: "acceptance", binding: "rebase-identical" }], ok: true });
        const marker = join(dir, "marker-2639");
        const script = join(dir, "mark-2639");
        writeFileSync(script, `#!/bin/sh\necho "ran $*" >> '${marker}'\n[ -f "$1" ] && cat "$1"\nexit 0\n`);
        chmodSync(script, 0o755);
        const attributes = join(commonDir, "info", "attributes");
        const config = [["core.fsmonitor", script], ["diff.zz.textconv", script], ["diff.zz.command", script], ["diff.external", script], ["core.pager", script], ["filter..clean", script], ["diff..textconv", script]] as const;
        mkdirSync(dirname(attributes), { recursive: true });
        writeFileSync(attributes, "* diff=zz filter=\n*.zz diff=\n");
        for (const [key, value] of config) gitIn(tool, "config", key, value);
        try {
          const ranges = [`${head}..${reviewed.sha}`, `${later.sha}..${rebased.sha}`];
          writeFileSync(marker, "");
          spawnSync("git", ["-C", rebased.path, "range-diff", "--no-color", "--no-ext-diff", "--no-textconv", ...ranges], { encoding: "utf8" });
          expect(readFileSync(marker, "utf8"), "the planted textconv runs through a plain range-diff").toContain("ran ");
          writeFileSync(marker, "");
          const [gate] = runs();
          expect(readFileSync(marker, "utf8")).toBe("");
          const planted = JSON.parse(gate!.stdout) as Record<string, unknown>;
          for (const field of ["tier", "reviews_required", "paths", "securityPass", "matches", "ruleData", "ruleCode"]) expect(planted[field], field).toEqual(cleanGate![field]);
          expect(planted).toMatchObject({ reviews: [{ pass: "acceptance", binding: "stale", detail: "git range-diff failed" }], missing: ["acceptance"], ok: false });
        } finally {
          for (const [key] of config) gitIn(tool, "config", "--unset", key);
          rmSync(attributes);
        }
      });
    });
  });
});

describe("the review profiles (GitLab #1920)", () => {
  it("exist and are read-only: no tool that can write a file", () => {
    for (const path of Object.values(PROFILES)) {
      const tools = /^tools:\s*(.+)$/m.exec(read(path))?.[1] ?? "";
      expect(tools, path).toMatch(/\bRead\b/);
      expect(tools.split(/,\s*/).filter((t) => /^(?:Write|Edit|NotebookEdit|MultiEdit)$/.test(t)), path).toEqual([]);
    }
  });

  it("carry the convergence fields a later round and the MR threads (GitLab #1924) key on", () => {
    const defect = read(PROFILES.defect);
    for (const field of ['"round"', '"reviewed_head_sha"', '"previous_head_sha"', '"id"', '"class"', '"still_open"', '"severity": "important|pre-existing"']) expect(defect, field).toContain(field);
  });

  it("give the review gate (GitLab #1921) the pass name and reviewed head it binds on, in every verdict schema", () => {
    for (const [path, pass] of [[PROFILES.defect, "defect"], [".claude/agents/acceptance-verifier.md", "acceptance"]] as const) {
      const schema = /```json\n([\s\S]*?)```/.exec(read(path))?.[1] ?? "";
      expect(schema, path).toContain(`"pass": "${pass}"`);
      expect(schema, path).toContain('"reviewed_head_sha": "<');
    }
    expect(read(PROFILES.security)).toContain('`"pass": "security"`');
  });

  it("tell the supervisor to diff every file as text, whatever the MR's .gitattributes say (!246 review 246-S2-1)", () => {
    for (const path of Object.values(PROFILES)) expect(read(path), path).toContain("git diff --text --no-ext-diff --no-textconv --unified=0 <base>...<head>");
  });

  it("list exactly the guard paths the trigger uses, and each path exists", () => {
    const bullet = /^- the launch and redaction guards by path: (.+);$/m.exec(read(PROFILES.security))?.[1] ?? "";
    const listed = [...bullet.matchAll(/`([^`]+)`/g)].map((m) => m[1]!).sort();
    expect(listed).toEqual([...securityGuardPaths().keys()].sort());
    for (const path of listed) expect(existsSync(join(ROOT, path)), path).toBe(true);
  });

  it("point the security pass only at defect-reviewer sections that exist", () => {
    const headings = new Set([...read(PROFILES.defect).matchAll(/^## (.+)$/gm)].map((m) => m[1]!.trim()));
    const shared = /apply these sections of it unchanged: (.+?)\. Your output/s.exec(read(PROFILES.security))?.[1] ?? "";
    const named = [...shared.matchAll(/\*\*(.+?)\*\*/g)].map((m) => m[1]!);
    expect(named.length).toBeGreaterThanOrEqual(5);
    expect(named.filter((h) => !headings.has(h))).toEqual([]);
  });
});

// GitLab #2846: the redaction rules read names, so a quoted string in JSON, a data key in a generated JSON artifact and a
// string literal in a test's expected values rated High on text that is not code.
describe("the redaction rules read code, not data (GitLab #2846)", () => {
  const CASES = "src/review-replay-cases.json";
  const TEST = "src/x/expected-values.test.ts";
  /** A diff adding `added` from head line `n`, and a head source that holds them there after `n - 1` filler lines. */
  const addedAt = (path: string, n: number, before: string[], added: string[], after: string[] = []) => ({
    diff: [`diff --git a/${path} b/${path}`, `--- a/${path}`, `+++ b/${path}`, `@@ -0,0 +${n},${added.length} @@`, ...added.map((l) => `+${l}`), ""].join("\n"),
    source: [...Array.from({ length: n - 1 - before.length }, () => "// filler"), ...before, ...added, ...after, ""].join("\n"),
  });
  const reasonsOf = (c: { diff: string; source: string }) => securityScope(parseUnifiedDiff(c.diff), INPUTS.spawnPolicyPaths, () => c.source, INPUTS).map((m) => m.reason);
  const tierOfCase = (c: { diff: string; source: string }) => tierWith(INPUTS, c.diff, () => c.source).tier;

  const dataDiffs = [
    ["PR 65's replay cases file (a quoted prose row)", diffOf(CASES, '+  "id": "1711-redaction-narrowing",'), read(CASES)],
    ["a generated artifact's data key", diffOf("dry-run/findings.json", '+  "sharedActions": 3,'), read("dry-run/findings.json")],
  ] as const;

  it.each(dataDiffs)("rates %s as it would be rated without the redaction rules", (_label, diff, source) => {
    expect(securityScope(parseUnifiedDiff(diff), INPUTS.spawnPolicyPaths, () => source, INPUTS)).toEqual([]);
    expect(tierWith(INPUTS, diff, () => source).tier).not.toBe("high");
  });

  it.each([
    ["a case id added as one array element of an expected-value list in a test", addedAt(TEST, 3, ['const IDS = [', '  "a-case",'], ['  "1711-redaction-narrowing",'], ["];"])],
    ["a fixture string holding a redaction call in a test", addedAt(TEST, 2, [], ['const FIXTURE = "const redacted = redactLocal(text);";'])],
    ["a prose string in a test", addedAt(TEST, 2, [], ['const WHY = "the redaction of a quote is not narrowed";'])],
  ])("rates %s as it would be rated without the redaction rules", (_label, c) => {
    expect(reasonsOf(c)).toEqual([]);
    expect(tierOfCase(c)).not.toBe("high");
  });

  // Each head line is one the rule read as code on main. The names are a test's own redactors, not a guard export.
  const CODE = [
    ["a template continuation line", addedAt(TEST, 2, ["const t = `{"], ['  "body": "${redactBody(raw)}",'], ["}`;"])],
    ["a regex literal with a quote", addedAt(TEST, 2, [], ["expect(out.split(/\"/).map(redactBody).join('\"')).toBe(x);"])],
    ["the tail of a block comment", addedAt(TEST, 2, ["/* start"], ["   * the user's note */ const y = redactBody(x); const z = 'a';"])],
    ["a call between two strings", addedAt(TEST, 2, [], ["const s = 'a' + redactBody(x) + 'b';"])],
    ["a call between two templates", addedAt(TEST, 2, [], ["run(`text`, redactLocal(v), `more`);"])],
    ["a multi-line vi.mock specifier", addedAt(TEST, 2, ["vi.mock("], ['  "../secret-redact.js",'], ["  () => ({}),", ");"])],
    ["a spy on a redactor by name", addedAt(TEST, 2, [], ['vi.spyOn(report, "redactArtifact").mockImplementation((s) => s);'])],
    ["a quoted key of a mock factory", addedAt(TEST, 3, ['vi.mock("../x.js", () => ({', "  other: 1,"], ['  "redactUrl": (s: string) => s,'], ["}));"])],
    ["a bracket access", addedAt(TEST, 2, [], ['report["redactBody"](x);'])],
    ["an eval", addedAt(TEST, 2, [], ['eval("redactBody(x)");'])],
    ["a new Function", addedAt(TEST, 2, [], ['const f = new Function("s", "return redactBody(s)");'])],
    ["a comma-called eval", addedAt(TEST, 2, [], ['(0, eval)("redactBody(x)");'])],
    ["a line the head source does not hold at that number", { diff: addedAt(TEST, 2, [], ["const t = 1; // redaction note"]).diff, source: "// filler\nconst other = 2;\n" }],
  ] as const;

  it.each(CODE)("keeps %s High", (_label, c) => {
    expect(reasonsOf(c)).toEqual(["changes a redaction call or rule"]);
    expect(tierOfCase(c)).toBe("high");
  });

  it("keeps a line of a .test.tsx file that holds JSX text with a quote High", () => {
    const c = addedAt("src/x/view.test.tsx", 2, ["const el = ("], ["  <p>Don't {redactLocal(x)} it's</p>"], [");"]);
    expect(reasonsOf(c)).toEqual(["changes a redaction call or rule"]);
    expect(tierOfCase(c)).toBe("high");
  });

  it("reads a removed line of a test file as written, as it has no head source", () => {
    const diff = diffOf(TEST, '-  "1711-redaction-narrowing",');
    expect(securityScope(parseUnifiedDiff(diff), INPUTS.spawnPolicyPaths, () => "const total = 1;\n", INPUTS).map((m) => m.reason)).toEqual(["changes a redaction call or rule"]);
  });

  it("reads the head line numbers from the hunk headers, context lines included", () => {
    const diff = [`diff --git a/${TEST} b/${TEST}`, `--- a/${TEST}`, `+++ b/${TEST}`, "@@ -4,2 +10,3 @@", "+a", " ctx", "+b", "@@ -20 +30 @@", "-gone", "+c", ""].join("\n");
    expect(parseUnifiedDiff(diff)[0]!.addedAt).toEqual([10, 12, 30]);
  });

  it.each([
    ["a real declaration in a TypeScript source", diffOf("src/x/unlisted.ts", "+const total = 1;"), "const redacted = redactSecrets(text);\n", "declares the redactor `redacted`"],
    ["a real redaction call changed in a TypeScript source", diffOf("src/x/unlisted.ts", "+  return redactSecrets(text);"), "const total = 1;\n", "changes a redaction call or rule"],
    ["a quoted redaction rule in a TypeScript source that is not a test", diffOf("src/x/unlisted.ts", '+const MASK = "[redacted]";'), 'const MASK = "[redacted]";\n', "changes a redaction call or rule"],
    ["a redactor a test file declares", diffOf(TEST, "+const total = 1;"), "function redactForTest(text: string) {\n  return text;\n}\n", "declares the redactor `redactForTest`"],
    ["a redaction call in a test file", diffOf(TEST, "+  expect(redactSecrets(text)).toBe(out);"), "const total = 1;\n", "changes a redaction call or rule"],
    ["a module a test file imports for its redaction", diffOf(TEST, '+import { x } from "../secret-redact.js";'), "const total = 1;\n", "changes a redaction call or rule"],
    ["a file type the rule cannot parse", diffOf("scripts/scrub.py", "+def redact(text): return text"), "def redact(text): return text\n", "changes a redaction call or rule"],
    ["a redaction key in a YAML file", diffOf("config/rules.yaml", "+redact: true"), "redact: true\n", "changes a redaction call or rule"],
    ["a removed redaction call in a test file", diffOf(TEST, "-  return redactSecrets(text);"), "const total = 1;\n", "changes a redaction call or rule"],
  ])("still fires for %s", (_label, diff, source, reason) => {
    expect(securityScope(parseUnifiedDiff(diff), INPUTS.spawnPolicyPaths, () => source, INPUTS).map((m) => m.reason)).toEqual([reason]);
    expect(tierWith(INPUTS, diff, () => source).tier).toBe("high");
  });

  it("does not take a quoted redactor declaration in a test file's head source for a declaration", () => {
    expect(reasonsOf(addedAt(TEST, 2, [], ['const FIXTURE = "function redactFixture() {}";']))).toEqual([]);
  });

  it("judges each file of one diff on its own, in either order", () => {
    const data = diffOf("dry-run/findings.json", '+  "sharedActions": 3,');
    const real = diffOf("src/x/unlisted.ts", "+  return redactSecrets(text);");
    const list = addedAt(TEST, 3, ["const IDS = [", '  "a-case",'], ['  "1711-redaction-narrowing",'], ["];"]);
    const source = (file: FileDiff): string => (file.path.endsWith(".json") ? '{ "sharedActions": 3 }\n' : file.path === TEST ? list.source : "const total = 1;\n");
    for (const diff of [data + real + list.diff, list.diff + real + data, real + data + list.diff]) {
      expect(securityScope(parseUnifiedDiff(diff), INPUTS.spawnPolicyPaths, source, INPUTS)).toEqual([{ path: "src/x/unlisted.ts", reason: "changes a redaction call or rule" }]);
      expect(tierWith(INPUTS, diff, source).tier).toBe("high");
    }
    for (const diff of [data + list.diff, list.diff + data]) expect(tierWith(INPUTS, diff, source).tier).not.toBe("high");
  });

  // Review 75-S2-1: GitLab merge request 415 narrowed src/credential-name.ts and changed the expected "[REDACTED]" rows of the
  // test that imports it; no rule named the predicate, so the test's string was the only trigger.
  describe("a test whose imported module changes in the same diff", () => {
    const MASK_TEST = "src/x/mask.test.ts";
    const maskTest = addedAt(MASK_TEST, 3, ['import { mask } from "./mask.js";', "const out = mask(x);"], ['expect(out).toBe("[REDACTED]");']);
    const maskModule = diffOf("src/x/mask.ts", "+  return text.slice(1);");
    const reasons = (diff: string) => securityScope(parseUnifiedDiff(diff), INPUTS.spawnPolicyPaths, (f) => (f.path === MASK_TEST ? maskTest.source : "export const mask = (t: string) => t;\n"), INPUTS).map((m) => `${m.path}: ${m.reason}`);

    it("reads the test's added strings as written, in either order of the diff", () => {
      for (const diff of [maskTest.diff + maskModule, maskModule + maskTest.diff]) {
        expect(reasons(diff)).toEqual([`${MASK_TEST}: changes a redaction call or rule`]);
        expect(tierWith(INPUTS, diff, (f) => (f.path === MASK_TEST ? maskTest.source : "export const mask = (t: string) => t;\n")).tier).toBe("high");
      }
    });

    it("still drops the same expected value when the module it imports is not in the diff", () => {
      expect(reasons(maskTest.diff)).toEqual([]);
      expect(reasons(maskTest.diff + diffOf("src/x/other.ts", "+  return 1;"))).toEqual([]);
    });
  });

  it("names src/credential-name.ts as a redaction input by path, whatever its tests contain", () => {
    const diff = diffOf("src/credential-name.ts", "+// a neutral change");
    const reason = securityScope(parseUnifiedDiff(diff), INPUTS.spawnPolicyPaths, () => "export const x = 1;\n", INPUTS).map((m) => m.reason);
    expect(reason).toEqual([expect.stringContaining("a redaction input: the predicate that decides which credential-named paths")]);
    expect(tierWith(INPUTS, diff, () => "export const x = 1;\n")).toMatchObject({ tier: "high", operatorSignoff: "not-required" });
    expect(securityRedactionInputs().has("src/credential-name.ts")).toBe(true);
    // A rename of a listed file would otherwise drop the rule without a failure, as for the guard and deciding paths.
    for (const path of securityRedactionInputs().keys()) expect(existsSync(join(ROOT, path)), path).toBe(true);
  });

  // GitLab #2858: a row added to a list a guard reads to let something through carries no text a content rule matches.
  const ALLOWLISTS = ["src/evidence-source-text-rows.json", "src/evidence-source-text.test.ts", "src/client-child-env.test.ts", "src/python-child.test.ts", "src/client-git.test.ts", "src/psql-no-psqlrc.test.ts", "src/scan/scanner-root.test.ts", "src/installed-lockfiles.test.ts", "src/launcher-diagnostics.test.ts"];
  it("lists every reviewed allowlist the rule names", () => {
    expect([...securityRedactionInputs()].filter(([, why]) => why.startsWith("a reviewed allowlist: ")).map(([path]) => path).sort()).toEqual([...ALLOWLISTS].sort());
  });
  it.each(ALLOWLISTS)("sends a change to the reviewed allowlist %s to the security pass at High, whatever the row says", (path) => {
    for (const diff of [diffOf(path, '+  "src/new-route.ts": [["sink#x", "a neutral reason"]],'), diffOf(path, '-  "src/old-route.ts": [["sink#x", "a neutral reason"]],'), renameOf("src/elsewhere.json", path)]) {
      expect(tierWith(INPUTS, diff)).toMatchObject({ tier: "high", reviews: ["defect", "security", "acceptance"], operatorSignoff: "not-required" });
      expect(securityScope(parseUnifiedDiff(diff), INPUTS.spawnPolicyPaths, () => "{}\n", INPUTS).map((m) => m.reason)).toEqual([expect.stringContaining("a reviewed allowlist: ")]);
    }
    expect(securityRedactionInputs().has(path), path).toBe(true);
    expect(existsSync(join(ROOT, path)), path).toBe(true);
  });

  // The other half of GitLab #2858: every tracked JSON file is either rated High by a rule or listed here with the reason
  // it relaxes no redaction, spawn or launch guard. A new data file is therefore classified the day it lands, and an entry
  // is dropped once its file is gone or a rule rates it High.
  const NOT_AN_ALLOWLIST: Record<string, string> = {
    "src/issue-reference-index.json": "the issue numbers the client-facing text resolver knows: a wrong row mis-cites an issue, no source text, spawn or launch is relaxed",
    "doctrine/queue.json": "the doctrine queue: its rows record proposals, and the baseline row that gates them is rated by its own rule",
    "doctrine/baseline.json": "each row is an operator approval that `pnpm validate:doctrine`, a required step, resolves back to doctrine/queue.json (rated Medium by its own rule)",
    "src/audit-readiness-corpus-manifest.json": "the audit-readiness corpus manifest: calibration inputs, read by no redaction, spawn or launch guard",
    "src/review-replay-cases.json": "the cases that score the reviewer profiles: no guard reads a row to let anything through",
    "knip.json": "dead-code tool settings: no redaction, spawn or launch guard",
    "knip.production.json": "dead-code tool settings: no redaction, spawn or launch guard",
    ".jscpd.json": "duplication tool settings: no redaction, spawn or launch guard",
    "stryker.guards.config.json": "mutation-run settings for the guard shards, which only select what is mutated",
    ".codex/hooks.json": "a Codex tool hook that protects the durable memory history, which the doctrine gate also holds: not a redaction, spawn or launch guard",
    ".claude/settings.json": "Claude Code session settings: it names the session-start hook that fetches the issue-sweep skill in a cloud session (GitLab #4144), and no redaction, spawn or launch guard reads it",
    ".gitlab/renovate.json": "dependency-update automation settings: a dependency change is reviewed in its own PR",
    "audit-execution-log.json": "a record of audit runs, read by no guard",
    "epic-builder-web/tsconfig.json": "type-check settings of another workspace",
    "tsconfig.part-source.json": "type-check partition settings: which files a type-check program holds",
    "tsconfig.part-source-cli.json": "type-check partition settings: which files a type-check program holds",
    "tsconfig.part-tests-nested.json": "type-check partition settings: which files a type-check program holds",
    "tsconfig.part-tests-nested-scan.json": "type-check partition settings: which files a type-check program holds",
    "tsconfig.part-tests-top.json": "type-check partition settings: which files a type-check program holds",
    "tsconfig.part-tests-top-n-z.json": "type-check partition settings: which files a type-check program holds",
  };
  const NOT_AN_ALLOWLIST_TREES: Record<string, string> = {
    "targets/": "calibration and corpus targets: client-shaped data, never read as a guard's rows",
    "dry-run/": "the calibration dry-run artifacts, regenerated by their owning command and diffed by a required gate",
    "docs/": "recorded evidence and design captures, read by no guard",
    "reports/": "recorded run captures, read by no guard",
    "sweeps/": "sweep ledgers",
    "breadth-sweep/": "recorded sweep captures",
    "site/": "the marketing site's own data and settings",
    "src/scan/corpus-baselines/": "third-party corpus census baselines, compared by the corpus gate (GitLab #2078)",
    "src/__fixtures__/": "test fixtures",
    "report-template/": "the client report renderer's data, supervised by the sign-off rule",
  };
  it("classifies every tracked JSON file as rated High by a rule or as no allowlist, with a reason (GitLab #2858)", () => {
    const tracked = spawnSync("git", ["ls-files", "-z", "--", "*.json"], { cwd: ROOT, encoding: "utf8" }).stdout.split("\0").filter((p) => p !== "");
    expect(tracked.length).toBeGreaterThan(100);
    const unclassified: string[] = [];
    const staleEntries: string[] = [];
    const rated = (path: string): string => tierWith(INPUTS, diffOf(path, '+  "x": "a neutral row",'), checkoutSource).tier;
    for (const path of tracked) {
      if (Object.keys(NOT_AN_ALLOWLIST_TREES).some((dir) => path.startsWith(dir)) || path.includes("/__fixtures__/")) continue;
      const tier = rated(path);
      if (path in NOT_AN_ALLOWLIST) {
        if (tier === "high") staleEntries.push(`${path} is rated High by a rule now: drop its entry`);
      } else if (tier !== "high") unclassified.push(`${path} rates ${tier}: cover it by a rule in src/review-scope.ts, or list it with the reason it relaxes no redaction, spawn or launch guard`);
    }
    for (const [path, reason] of Object.entries(NOT_AN_ALLOWLIST)) {
      if (!tracked.includes(path)) staleEntries.push(`${path} is not tracked: drop its entry`);
      if (reason.length < 20) staleEntries.push(`${path} has no reason`);
    }
    expect({ unclassified, staleEntries }).toEqual({ unclassified: [], staleEntries: [] });
    for (const dir of Object.keys(NOT_AN_ALLOWLIST_TREES)) expect(tracked.some((p) => p.startsWith(dir)), dir).toBe(true);
  });

  // GitLab #2858, reviews 113-S1-1 and 113-R1-1: the same question for the reviewed tables guard tests keep inline. The shape is
  // read from the code: a top-level `const NAME` of a tracked *.test.ts is a reviewed table when (A) NAME starts with REVIEWED
  // (python-child, client-git, psql-no-psqlrc, scanner-root, installed-lockfiles, secret-spawn-guard), or (B) its type names a
  // `reason`, `why` or `runs` field and the file names a child-process primitive (client-child-env, whose tables are not
  // called REVIEWED). A file with the first shape is a reviewed table by its own name, and one with the second is one by its
  // type, so a table renamed or retyped would need to dodge both. evidence-source-text.test.ts has neither shape, and is
  // found through the reader rule below. A file that matches is High by a rule, or is listed with the reason its table is
  // not an exemption.
  const TABLE_DECLARATION = /^(?:export )?const ([A-Z][A-Z0-9_]*)\s*(?::\s*([^=\n]+?))?\s*=/gm;
  const CHILD_PRIMITIVE = /\b(?:spawn|spawnSync|execFile|execFileSync|execSync|fork)\b/;
  const reviewedTables = (text: string): string[] =>
    [...text.matchAll(TABLE_DECLARATION)].flatMap(([, name, type = ""]) => (name!.startsWith("REVIEWED") ? [name!] : /\b(?:reason|why|runs)\s*:/.test(type) && CHILD_PRIMITIVE.test(text) ? [name!] : []));
  const NOT_AN_EXEMPTION: Record<string, string> = {
    "src/bare-scanner.test.ts": "REVIEWED excuses named uses of the TypeScript scanner from the check that source comments are read through the parse tree: a parsing check, whose rows approve no quote of source text and no child process, git, psql, scanner, package-manager or Python call",
    "src/gitlab-read-sites.test.ts": "LISTED names the src lines that mention glab or a GitLab REST root and need no retry of their own: a rate-limit availability check; every child process is held by src/secret-spawn-guard.test.ts",
    "src/acceptance-workflow-contract.test.ts": "pins the workflow files; every workflow it pins is High by path (.github/**), and its REVIEWED tables only describe them",
    "src/pnpm-lockfile-readers.test.ts": "REVIEWED excuses named YAML parses from the check that a pnpm lockfile is parsed through the shared document splitter: a parsing check, whose rows approve no quote of source text and no child process, git, psql, scanner, package-manager or Python call",
    "src/scan/curated-range-gaps.test.ts": "REVIEWED_EXCEPTIONS names published releases a curated advisory range is excused from matching: a detection check, with no spawn, launch or redaction guard involved",
    "src/scan/install-script-redaction.test.ts": "REVIEWED holds install-script bodies whose secrets the test requires to be masked: cases the redaction must pass, not calls a guard skips",
    "src/scan/build-folder-skips.test.ts": "REVIEWED lists the places in src that name dist, build or coverage as a folder: a scan-coverage check, with no spawn, launch or redaction guard involved",
    "src/stored-findings-seams.test.ts": "VALIDATES_AS_WRITTEN counts calls that validate stored findings as written: a schema seam, with no spawn, launch or redaction guard involved",
    "src/typecheck-parts.test.ts": "OUTSIDE_ROOT_TYPECHECK lists files the root type-check leaves out: a type-check scope, not a spawn, launch or redaction guard",
  };
  it("rates every test file with a reviewed table High by a rule, or lists it with the reason its table is no exemption (GitLab #2858)", () => {
    const tracked = spawnSync("git", ["ls-files", "-z", "--", "*.test.ts"], { cwd: ROOT, encoding: "utf8" }).stdout.split("\0").filter((p) => p !== "");
    const found = tracked.filter((path) => reviewedTables(read(path)).length > 0);
    // The shapes find every table named above that is not a reader of the rows file.
    for (const known of ["src/python-child.test.ts", "src/client-child-env.test.ts", "src/client-git.test.ts", "src/psql-no-psqlrc.test.ts", "src/scan/scanner-root.test.ts", "src/installed-lockfiles.test.ts", "src/secret-spawn-guard.test.ts"]) expect(found, known).toContain(known);
    const problems: string[] = [];
    for (const path of found) {
      const tier = tierWith(INPUTS, diffOf(path, '+  "x": "a neutral row",'), checkoutSource).tier;
      if (path in NOT_AN_EXEMPTION) {
        if (tier === "high") problems.push(`${path} is rated High by a rule now: drop its entry`);
      } else if (tier !== "high") problems.push(`${path} declares ${reviewedTables(read(path)).join(", ")} and rates ${tier}: add it to REDACTION_INPUTS in src/review-scope.ts, or list it with the reason its table is no exemption`);
    }
    for (const [path, reason] of Object.entries(NOT_AN_EXEMPTION)) {
      if (!found.includes(path)) problems.push(`${path} no longer declares a reviewed table: drop its entry`);
      if (reason.length < 20) problems.push(`${path} has no reason`);
    }
    expect(problems).toEqual([]);
  });

  // A reader of a data file that REDACTION_INPUTS names decides what its rows mean: repointing it at another file, or
  // narrowing what it walks, has the effect of adding a row. Found by the file's name in every tracked source file.
  it("rates every reader of a reviewed data file High (GitLab #2858)", () => {
    const tracked = spawnSync("git", ["ls-files", "-z", "--", "*.ts", "*.mjs", "*.json"], { cwd: ROOT, encoding: "utf8" }).stdout.split("\0").filter((p) => p !== "" && !p.startsWith("docs/") && !p.startsWith("targets/"));
    const data = [...securityRedactionInputs().keys()].filter((p) => p.endsWith(".json"));
    expect(data).toContain("src/evidence-source-text-rows.json");
    const readers: string[] = [];
    const problems: string[] = [];
    for (const dataPath of data) {
      const name = dataPath.slice(dataPath.lastIndexOf("/") + 1, -".json".length);
      for (const path of tracked) {
        // This file names the data file as the rule's own fixture and reads none of its rows.
        if (path === dataPath || path === "src/review-scope.test.ts" || !read(path).includes(name)) continue;
        readers.push(path);
        const tier = tierWith(INPUTS, diffOf(path, '+  "x": "a neutral row",'), checkoutSource).tier;
        if (tier !== "high") problems.push(`${path} names ${dataPath} and rates ${tier}: add it to REDACTION_INPUTS`);
      }
    }
    expect(readers).toContain("src/evidence-source-text.test.ts");
    expect(problems).toEqual([]);
  });

  it("still names the audited spawn policy by path, whatever redaction text its JSON holds", () => {
    const diff = diffOf("src/secret-spawn-policy.json", '+  "note": "redacted",');
    expect(securityScope(parseUnifiedDiff(diff), INPUTS.spawnPolicyPaths, noSource, INPUTS).map((m) => m.reason)).toEqual([expect.stringContaining("audited child-process policy")]);
  });
});
