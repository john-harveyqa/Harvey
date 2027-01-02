import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { deflateSync } from "node:zlib";
import { afterAll, describe, expect, it } from "vitest";
import { cleanCiEnv } from "./cli/ci-context-test-support.js";
import { ROOT, read, POLICY, diffOf, noSource, ENTRY, closure, reviewToolCopy, linkedIn, treeFixture, renameOf, ADMISSION, CHECK_LINE, METHOD_REASON } from "./cli/review-scope-test-support.js";
import { storedObjectsGit } from "./client-git.js";
import { isFocusedLocalVerificationPath } from "./local-verify.js";
import { foldPath } from "./path-fold.js";
import { importClosure, launchConfigChain, parseTreeListing, parseUnifiedDiff, readBlobs, reviewAnswer, reviewBinding, securityDecidingPaths, securityRedactionInputs, securityGuardPaths, securityScope, tierInputs, type Binding, type FileDiff, type Git, type TierSource, type TreeReader } from "./review-scope.js";

// GitLab #1920: the security pass's trigger, and the review profiles that depend on it.
// GitLab #3781: this file is the fast part, run on every PR that changes something it reads. The exhaustive rows sit in
// review-scope-{manifests,supply-chain,gate,rule-code,rule-code-newer-main,rule-code-data}.test.ts, which run on main
// after every merge and on a PR that changes an input of theirs (src/test-selection-policy.ts).
const toolCopy = reviewToolCopy((dir, ...args) => {
  const r = spawnSync("git", ["-C", dir, "-c", "user.name=Tool fixture", "-c", "user.email=tool@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...args], { encoding: "utf8" });
  if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr}`);
  return r.stdout.trim();
});
afterAll(() => toolCopy.remove());
const cli = (input: string, ...args: string[]) => spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(toolCopy.dir(), ENTRY), ...args], { cwd: toolCopy.dir(), input, encoding: "utf8", env: cleanCiEnv() });

/** The same diff with the `index` line git writes, naming this checkout's HEAD blob id for the file as the head (tier mode reads HEAD, GitLab #1939). */
const headBlob = (path: string): string => {
  const run = spawnSync("git", ["rev-parse", "--verify", `HEAD:${path}`], { cwd: toolCopy.dir(), encoding: "utf8" });
  if (run.status !== 0) throw new Error(`no HEAD blob for ${path}: ${run.stderr}`);
  return run.stdout.trim();
};
const headDiffOf = (path: string, ...changed: string[]): string =>
  [`diff --git a/${path} b/${path}`, `index 1111111..${headBlob(path).slice(0, 12)} 100644`, `--- a/${path}`, `+++ b/${path}`, "@@ -1 +1 @@", ...changed, ""].join("\n");

const PROFILES = { defect: ".claude/agents/defect-reviewer.md", security: ".claude/agents/security-reviewer.md" } as const;

const scope = (diff: string, policy: ReadonlySet<string> = new Set(), source: (file: FileDiff) => string | undefined = noSource) =>
  securityScope(parseUnifiedDiff(diff), policy, source);

const { fsReader, inputsOf, INPUTS, tierWith, checkoutSource, tierOf } = treeFixture(spawnSync("git", ["ls-files", "-s", "-z"], { cwd: ROOT, encoding: "utf8" }).stdout);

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

// GitLab #3781: kept beside the rule it names (PNPM_BARE_SCRIPTS in src/review-scope.ts), which says this file fails on a new pin.
describe("the files behind the `pnpm verify` script chain (GitLab #2819): the measured pnpm pin", () => {
  const withFiles = (files: Readonly<Record<string, string | undefined>>, links: readonly string[] = [], rootNames: readonly string[] = []): TreeReader => ({
    read: (path) => (path in files ? files[path] : fsReader.read(path)),
    list: (dir) => (dir === "" ? [...fsReader.list(""), ...rootNames] : rootNames.includes(dir) ? [] : fsReader.list(dir)),
    linked: (path) => linkedIn(new Set(links))(path) || fsReader.linked(path),
  });
  const answerOf = (diff: string, head: TreeReader, base: TreeReader = fsReader) => reviewAnswer(parseUnifiedDiff(diff), [{ label: "the base", reader: base }], { label: "the head", reader: head }, isFocusedLocalVerificationPath);
  const tiers = (result: ReturnType<typeof answerOf>) => Object.fromEntries(result.paths.map((p) => [p.path, p.tier]));
  const PKG = JSON.parse(read("package.json")) as Record<string, unknown> & { scripts: Record<string, string>; devDependencies: Record<string, string> };
  const manifestWith = (edit: (pkg: typeof PKG) => void): string => {
    const copy = structuredClone(PKG);
    edit(copy);
    return `${JSON.stringify(copy, null, 2)}\n`;
  };
  // The bare `pnpm <name>` calls the model reads as scripts (PNPM_BARE_SCRIPTS) were measured under this pin: a pnpm
  // upgrade fails here until each is measured to run its script under the new pnpm, and this row and the comment move.
  it("reads bare `pnpm lint`, `pnpm knip` and `pnpm test-only-exports` as scripts only under the pnpm they were measured with", () => {
    expect(PKG.packageManager, "measure the bare pnpm names in src/review-scope.ts PNPM_BARE_SCRIPTS under the new pnpm").toBe("pnpm@11.1.3");
    const head = withFiles({ "package.json": manifestWith((pkg) => void (pkg.scripts["verify:steps"] += " && pnpm lint && pnpm knip && pnpm test-only-exports")) });
    expect(tiers(answerOf(diffOf("src/zz-ordinary.ts", "+x"), head, head))).toEqual({ "src/zz-ordinary.ts": "medium" });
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
const noGuards = { ...INPUTS, guardExports: new Map<string, string>(), guardMethods: new Map<string, Set<string>>() };
const scopeWith = (inputs: Pick<typeof INPUTS, "guardExports" | "guardMethods">, diff: string, source: string) => securityScope(parseUnifiedDiff(diff), INPUTS.spawnPolicyPaths, () => source, inputs);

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
    "src/macos-test-gates.json": "what the macOS job's reader is told about test skip conditions (GitLab #4252): it relaxes no redaction, spawn or launch guard; src/macos-ci-selection.test.ts judges its effect",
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
