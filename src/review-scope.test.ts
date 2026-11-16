import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { readNamesSafe } from "./fs-walk.js";
import { isFocusedLocalVerificationPath } from "./local-verify.js";
import { blobId, parseUnifiedDiff, policyPaths, reviewBinding, riskTier, securityGuardPaths, securityScope, tierInputs, type FileDiff, type Git, type TreeReader } from "./review-scope.js";

// GitLab #1920: the security pass's trigger, and the review profiles that depend on it.
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel: string): string => readFileSync(join(ROOT, rel), "utf8");
const POLICY = policyPaths(JSON.parse(read("src/secret-spawn-policy.json")));
const PROFILES = { defect: ".claude/agents/defect-reviewer.md", security: ".claude/agents/security-reviewer.md" } as const;

const diffOf = (path: string, ...changed: string[]): string =>
  [`diff --git a/${path} b/${path}`, `--- a/${path}`, `+++ b/${path}`, "@@ -1 +1 @@", ...changed, ""].join("\n");
/** The same diff with the `index` line git writes, naming this checkout's blob id for the file as the head. */
const headDiffOf = (path: string, ...changed: string[]): string =>
  [`diff --git a/${path} b/${path}`, `index 1111111..${blobId(readFileSync(join(ROOT, path))).slice(0, 12)} 100644`, `--- a/${path}`, `+++ b/${path}`, "@@ -1 +1 @@", ...changed, ""].join("\n");
const noSource = (): undefined => undefined;
const cli = (input: string, ...args: string[]) => spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(ROOT, "src", "cli", "review-scope.ts"), ...args], { cwd: ROOT, input, encoding: "utf8" });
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
    const run = cli(headDiffOf(TARGETS, `-${MAPPING}`, `+${UNMAPPED}`));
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
  it("reads quoted, spaced, renamed and deleted paths, and the head blob id", () => {
    const diff = [
      'diff --git "a/src/x\\tb.ts" "b/src/caf\\303\\251.ts"', "similarity index 90%", 'rename from "src/x\\tb.ts"', 'rename to "src/caf\\303\\251.ts"', "index abc1234..def5678 100644", "@@ -1 +1 @@", "-a", "+b",
      "diff --git a/src/with space.ts b/src/with space.ts", "index 1111111..2222222 100644", "--- a/src/with space.ts", "+++ b/src/with space.ts", "@@ -1 +1 @@", "+c",
      "diff --git a/gone.ts b/gone.ts", "deleted file mode 100644", "index 3333333..0000000", "--- a/gone.ts", "+++ /dev/null",
      "diff --git a/link b/link", "new file mode 120000", "index 0000000..4444444", "--- /dev/null", "+++ b/link", "",
    ].join("\n");
    expect(parseUnifiedDiff(diff)).toEqual([
      { path: "src/café.ts", oldPath: "src/x\tb.ts", lines: ["a", "b"], added: ["b"], removed: ["a"], postImage: "def5678", symlink: false },
      { path: "src/with space.ts", lines: ["c"], added: ["c"], removed: [], postImage: "2222222", symlink: false },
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
    const run = cli(diffOf("src/secret-redact.ts", "-  return out;", "+  return out.trim();"));
    expect(run.status, run.stderr).toBe(0);
    expect(JSON.parse(run.stdout)).toMatchObject({ tier: "high", reviews: ["defect", "security", "acceptance", "operator"], securityPass: true, matches: [{ path: "src/secret-redact.ts", reason: securityGuardPaths().get("src/secret-redact.ts") }] });
  });

  // The !243 verifier's second case, through the shipping seam: findings.ts declares redactDependencyRange.
  it("discovers a redactor in a changed file it reads from the head checkout", () => {
    const run = cli(headDiffOf("src/findings.ts", '-        url.password = "";'));
    expect(run.status, run.stderr).toBe(0);
    expect(JSON.parse(run.stdout)).toMatchObject({ securityPass: true, matches: [{ path: "src/findings.ts", reason: expect.stringMatching(/^declares the redactor `\w*redact\w*`$/i) }] });
  });

  it("refuses to answer from a checkout that is not the diff's head", () => {
    const run = cli(diffOf("src/findings.ts", "+x").replace("--- a/", "index 1111111..2222222 100644\n--- a/"));
    expect(run.status).toBe(1);
    expect(run.stdout).toBe("");
    expect(run.stderr).toContain("this checkout is not the diff's head; differing: src/findings.ts");
  });

  it("refuses an empty diff instead of answering that no security pass is needed", () => {
    const run = cli("");
    expect(run.status).toBe(1);
    expect(run.stdout).toBe("");
    expect(run.stderr).toContain("empty diff on stdin");
  });
});

// GitLab #1921: the risk tier, read from the same tree the CLI reads.
const fsReader: TreeReader = {
  read: (path) => (existsSync(join(ROOT, path)) ? read(path) : undefined),
  list: (dir) => readNamesSafe(join(ROOT, dir)),
};
const INPUTS = tierInputs(fsReader);
const tierWith = (inputs: ReturnType<typeof tierInputs>, diff: string) => {
  const files = parseUnifiedDiff(diff);
  return riskTier(files, securityScope(files, inputs.spawnPolicyPaths, noSource), inputs, isFocusedLocalVerificationPath);
};
const tierOf = (diff: string) => tierWith(INPUTS, diff);
const renameOf = (from: string, to: string): string => [`diff --git a/${from} b/${to}`, "similarity index 100%", `rename from ${from}`, `rename to ${to}`, ""].join("\n");

describe("riskTier (GitLab #1921)", () => {
  it.each(["zz-planted/thing.xyz", "briefs/planted-brief.md", ".claude/agents/planted.md", "MEMORY.md", "Makefile", "src/planted-module.ts", "tools/planted-tool", "package.json"])(
    "puts a path no rule names, %s, at Medium and never Low",
    (path) => {
      expect(tierOf(diffOf(path, "+an ordinary line")).tier).toBe("medium");
    },
  );

  it("is Low only when every changed path is: one unknown path beside Markdown makes it Medium", () => {
    expect(tierOf(diffOf("README.md", "+prose") + diffOf("docs/design/x.md", "+prose") + diffOf("CLAUDE.md", "+prose"))).toMatchObject({ tier: "low", reviews: [] });
    expect(tierOf(diffOf("docs/design/x.md", "+prose") + diffOf("zz-planted/x.cfg", "+a")).tier).toBe("medium");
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
    [".github/workflows/planted.yml", "a sensitive path (`.github/workflows/**`, CLAUDE.md)"],
    ["supabase/migrations/20261116000000_planted.sql", "a sensitive path (`supabase/migrations/**`, CLAUDE.md)"],
    ["report-template/findings.planted.json", "a sensitive path (`report-template/findings.*.json`, CLAUDE.md)"],
    ["report-template/planted-section.mjs", "the client report renderer or its data"],
    ["src/review-scope.ts", "the review-tier and security-trigger rule itself"],
  ])("puts %s at High by its own rule, with no help from the spawn policy", (path, reason) => {
    expect(tierWith({ ...INPUTS, spawnPolicyPaths: new Set() }, diffOf(path, "+an ordinary line"))).toMatchObject({ tier: "high", reviews: ["defect", "security", "acceptance", "operator"], paths: [{ path, reason }] });
  });

  it("anchors a sensitive glob at the root: a calibration target's migrations are not the product's", () => {
    expect(tierOf(diffOf("targets/calibration/supabase/migrations/0001_schema.sql", "+create table t ();")).tier).toBe("medium");
  });

  it("reads the High paths from CLAUDE.md's Sensitive paths section, not from a list in the code", () => {
    expect(INPUTS.sensitive).toEqual(expect.arrayContaining([".gitlab-ci.yml", "supabase/migrations/**", "report-template/findings.*.json"]));
    const planted: TreeReader = { ...fsReader, read: (path) => (path === "CLAUDE.md" ? read(path).replace("## Sensitive paths\n", "## Sensitive paths\n\n- `planted-vault/**`\n") : fsReader.read(path)) };
    expect(tierWith(tierInputs(planted), diffOf("planted-vault/a.txt", "+x")).tier).toBe("high");
    expect(tierOf(diffOf("planted-vault/a.txt", "+x")).tier).toBe("medium");
    const gone: TreeReader = { ...fsReader, read: (path) => (path === "CLAUDE.md" ? "# CLAUDE.md\n" : fsReader.read(path)) };
    expect(() => tierInputs(gone)).toThrow(/no "## Sensitive paths" bullets/);
  });

  it("finds the finding schema and the renderer's other src/ modules from what report-template loads", () => {
    expect(read("src/findings.ts")).toContain("export function validateFindings(");
    expect(tierOf(diffOf("src/findings.ts", "+const total = 1;"))).toMatchObject({ tier: "high", paths: [{ reason: expect.stringMatching(/^a module the client report renderer loads \(`report-template\/\w+\.mjs`\)$/) }] });
    const planted: TreeReader = {
      read: (path) => (path === "report-template/zz-planted.mjs" ? 'const { x } = await loadTs("../src/planted-module.ts", import.meta.url);\n' : fsReader.read(path)),
      list: (dir) => [...fsReader.list(dir), ...(dir === "report-template" ? ["zz-planted.mjs"] : [])],
    };
    expect(tierWith(tierInputs(planted), diffOf("src/planted-module.ts", "+x")).tier).toBe("high");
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
    expect(parseUnifiedDiff(diff)).toEqual([{ path, lines: ["-- a removed SQL comment", "++ an added line"], added: ["++ an added line"], removed: ["-- a removed SQL comment"], postImage: "2222222", symlink: false }]);
    expect(tierOf(diff).tier).toBe("high");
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

describe("the review gate and history, through the CLI (GitLab #1921)", () => {
  const head = spawnSync("git", ["rev-parse", "HEAD"], { cwd: ROOT, encoding: "utf8" }).stdout.trim();
  const dir = mkdtempSync(join(tmpdir(), "review-gate-"));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  const verdict = (pass: string, sha = head): string => {
    const file = join(dir, `${pass}-${sha.slice(0, 7)}.json`);
    writeFileSync(file, JSON.stringify({ pass, reviewed_head_sha: sha, verdict: "clean" }));
    return file;
  };
  const gate = (diff: string, ...files: string[]) => cli(diff, "gate", "--head", head, ...files.flatMap((f) => ["--verdict", f]));
  const highDiff = headDiffOf("src/secret-redact.ts", "+x");

  it("passes a High MR only when all four reviews name its head, and records each", () => {
    const run = gate(highDiff, verdict("defect"), verdict("security"), verdict("acceptance"), verdict("operator"));
    expect(run.status, run.stderr).toBe(0);
    expect(JSON.parse(run.stdout)).toMatchObject({ head_sha: head, tier: "high", reviews_required: ["defect", "security", "acceptance", "operator"], missing: [], ok: true, reviews: [{ pass: "defect", binding: "exact", verdict: "clean" }, {}, {}, {}] });
  });

  it("refuses, and still prints the record, when a review is missing or names another head", () => {
    const run = gate(highDiff, verdict("defect"), verdict("security"), verdict("acceptance", "0".repeat(40)));
    expect(run.status).toBe(1);
    expect(JSON.parse(run.stdout)).toMatchObject({ ok: false, missing: ["acceptance", "operator"], reviews: [{}, {}, { pass: "acceptance", binding: "stale" }] });
  });

  it("requires no review for a Low MR", () => {
    const run = gate(headDiffOf("MODULES.md", "+prose"));
    expect(run.status, run.stderr).toBe(0);
    expect(JSON.parse(run.stdout)).toMatchObject({ tier: "low", reviews_required: [], ok: true });
  });

  it("refuses to gate a checkout that is not --head, and a flag the mode does not read", () => {
    const run = cli(highDiff, "gate", "--head", "f".repeat(40));
    expect(run.status).toBe(1);
    expect(run.stderr).toContain("this checkout is at");
    expect(cli(highDiff, "--head", head).status).toBe(2);
    expect(cli("", "history", "--merges", "0").status).toBe(2);
  });

  it("prints each merge's tier from that merge's own tree, with the agent counts of both rules", () => {
    const run = cli("", "history", "--merges", "2", "--main", "HEAD");
    expect(run.status, run.stderr).toBe(0);
    const { summary, rows } = JSON.parse(run.stdout) as { summary: { merges: number; tiers: Record<string, number> }; rows: { tier: string }[] };
    expect(summary.merges).toBe(rows.length);
    expect(Object.values(summary.tiers).reduce((a, b) => a + b, 0)).toBe(rows.length);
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
