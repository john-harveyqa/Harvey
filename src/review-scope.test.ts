import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { policyPaths, securityGuardPaths, securityScope } from "./review-scope.js";

// GitLab #1920: the security pass's trigger, and the review profiles that depend on it.
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel: string): string => readFileSync(join(ROOT, rel), "utf8");
const POLICY = policyPaths(JSON.parse(read("src/secret-spawn-policy.json")));
const PROFILES = { defect: ".claude/agents/defect-reviewer.md", security: ".claude/agents/security-reviewer.md" } as const;

const diffOf = (path: string, ...changed: string[]): string =>
  [`diff --git a/${path} b/${path}`, `--- a/${path}`, `+++ b/${path}`, "@@ -1 +1 @@", ...changed, ""].join("\n");

describe("securityScope (GitLab #1920)", () => {
  it("puts every launch, spawn-policy and redaction guard in scope by path, whatever the changed line says", () => {
    for (const path of securityGuardPaths().keys()) {
      expect(securityScope(diffOf(path, "+// a comment"), new Set()).map((m) => m.path), path).toEqual([path]);
    }
  });

  it("puts a file the spawn policy names in scope even when its changed line looks harmless", () => {
    const named = [...POLICY].find((p) => p.startsWith("src/cli/") && !p.endsWith(".test.ts"));
    expect(named).toBeDefined();
    expect(securityScope(diffOf(named!, "+const x = 1;"), POLICY)).toEqual([{ path: named, reason: "an input of an audited child-process policy row" }]);
  });

  it.each([
    ["a new spawn", '+const r = spawnSync("git", ["log"]);', "changes a child-process call"],
    ["a removed redaction call", "-  return redactSecrets(text);", "changes a redaction call or rule"],
    ["a NODE_OPTIONS read", "+const o = process.env.NODE_OPTIONS;", "changes Node launch options"],
    ["a credential-named variable", "+const t = process.env.HARVEY_GITLAB_TOKEN;", "changes a credential value"],
  ])("puts a file outside every list in scope for %s", (_label, line, reason) => {
    expect(securityScope(diffOf("src/scan/unlisted-file.ts", line), new Set())).toEqual([{ path: "src/scan/unlisted-file.ts", reason }]);
  });

  it("leaves an ordinary change out of scope", () => {
    expect(securityScope(diffOf("docs/design/x.md", "+A paragraph about modules.") + diffOf("src/scan/unlisted-file.ts", "+const total = a + b;"), POLICY)).toEqual([]);
  });

  it("matches a renamed or deleted guard by its old path", () => {
    const rename = ["diff --git a/src/cli/sync-stdio.ts b/src/cli/moved.ts", "similarity index 100%", "rename from src/cli/sync-stdio.ts", "rename to src/cli/moved.ts", ""].join("\n");
    expect(securityScope(rename, new Set()).map((m) => m.path)).toEqual(["src/cli/sync-stdio.ts"]);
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
