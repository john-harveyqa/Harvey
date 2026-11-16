import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { blobId, parseUnifiedDiff, policyPaths, securityGuardPaths, securityScope, type FileDiff } from "./review-scope.js";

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

describe("parseUnifiedDiff (GitLab #1920)", () => {
  it("reads quoted, spaced, renamed and deleted paths, and the head blob id", () => {
    const diff = [
      'diff --git "a/src/x\\tb.ts" "b/src/caf\\303\\251.ts"', "similarity index 90%", 'rename from "src/x\\tb.ts"', 'rename to "src/caf\\303\\251.ts"', "index abc1234..def5678 100644", "@@ -1 +1 @@", "-a", "+b",
      "diff --git a/src/with space.ts b/src/with space.ts", "index 1111111..2222222 100644", "--- a/src/with space.ts", "+++ b/src/with space.ts", "@@ -1 +1 @@", "+c",
      "diff --git a/gone.ts b/gone.ts", "deleted file mode 100644", "index 3333333..0000000", "--- a/gone.ts", "+++ /dev/null",
      "diff --git a/link b/link", "new file mode 120000", "index 0000000..4444444", "--- /dev/null", "+++ b/link", "",
    ].join("\n");
    expect(parseUnifiedDiff(diff)).toEqual([
      { path: "src/café.ts", oldPath: "src/x\tb.ts", lines: ["a", "b"], postImage: "def5678", symlink: false },
      { path: "src/with space.ts", lines: ["c"], postImage: "2222222", symlink: false },
      { path: "gone.ts", lines: [], symlink: false },
      { path: "link", lines: [], postImage: "4444444", symlink: true },
    ]);
  });
});

describe("the review CLI is the trigger the profiles name (GitLab #1920)", () => {
  const cli = (input: string, ...args: string[]) => spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(ROOT, "src", "cli", "review-scope.ts"), ...args], { cwd: ROOT, input, encoding: "utf8" });

  it("refuses an argument it does not read instead of ignoring it", () => {
    const run = cli(diffOf("src/secret-redact.ts", "+x"), "--base", "HEAD~1");
    expect(run.status).toBe(2);
    expect(run.stdout).toBe("");
    expect(run.stderr).toContain("Unrecognized flag: --base");
  });

  it("reads a diff on stdin and answers with JSON", () => {
    const run = cli(diffOf("src/secret-redact.ts", "-  return out;", "+  return out.trim();"));
    expect(run.status, run.stderr).toBe(0);
    expect(JSON.parse(run.stdout)).toEqual({ securityPass: true, matches: [{ path: "src/secret-redact.ts", reason: securityGuardPaths().get("src/secret-redact.ts") }] });
  });

  // The !243 verifier's second case, through the shipping seam: findings.ts declares redactDependencyRange.
  it("discovers a redactor in a changed file it reads from the head checkout", () => {
    const run = cli(headDiffOf("src/findings.ts", '-        url.password = "";'));
    expect(run.status, run.stderr).toBe(0);
    expect(JSON.parse(run.stdout)).toEqual({ securityPass: true, matches: [{ path: "src/findings.ts", reason: expect.stringMatching(/^declares the redactor `\w*redact\w*`$/i) }] });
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
