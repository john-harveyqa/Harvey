import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { describe, expect, it } from "vitest";
import type { BlastRadius } from "./plan.js";
import {
  checkBlastRadius,
  checkDiffCap,
  checkPath,
  checkPushRef,
  isAllowed,
  isDenied,
  isProtectedBranch,
  parseDiffFacts,
} from "./rails.js";
import { isGitBranchName } from "../client-git.js";
import { fixBranch } from "./result.js";

function blast(overrides: Partial<BlastRadius> = {}): BlastRadius {
  return {
    files: ["apps/main/src/a.ts"],
    createdFiles: [],
    symbols: [],
    callers: [],
    behaviorPreserving: true,
    estimatedChangedLines: 20,
    ...overrides,
  };
}

describe("isDenied", () => {
  it("denies secrets, env, keys, CI, and git internals", () => {
    for (const p of [
      ".env",
      ".env.local",
      "config/.env.production",
      "app/secrets/keys.ts",
      "certs/server.pem",
      "auth/private.key",
      "src/credentials.json",
      ".github/workflows/ci.yml",
      ".git/config",
    ]) {
      expect(isDenied(p), p).toBe(true);
    }
  });

  it("allows ordinary source files", () => {
    for (const p of ["apps/main/src/actions/save.ts", "src/lib/env-config.ts"]) {
      expect(isDenied(p), p).toBe(false);
    }
  });
});

describe("isAllowed", () => {
  it("matches ** across directories but * only within a segment", () => {
    expect(isAllowed("apps/main/src/deep/nested/x.ts", ["apps/main/src/**"])).toBe(true);
    expect(isAllowed("src/a.ts", ["src/*.ts"])).toBe(true);
    expect(isAllowed("src/a/b.ts", ["src/*.ts"])).toBe(false);
    expect(isAllowed("packages/other/x.ts", ["apps/main/src/**"])).toBe(false);
  });
});

describe("checkPath", () => {
  it("lets the denylist win even when the path is inside the allowlist", () => {
    const r = checkPath(".env", ["**"]);
    expect(r.ok).toBe(false);
    expect(r.violation).toContain("denylisted");
  });

  it("rejects a write outside the allowlist", () => {
    expect(checkPath("packages/other/x.ts", ["apps/main/src/**"]).ok).toBe(false);
  });

  it("permits an allowlisted, non-denied write", () => {
    expect(checkPath("apps/main/src/a.ts", ["apps/main/src/**"]).ok).toBe(true);
  });
});

describe("branch rails", () => {
  it("only permits harvey/fix/* push refs", () => {
    expect(checkPushRef("harvey/fix/F-1").ok).toBe(true);
    expect(checkPushRef("main").ok).toBe(false);
    expect(checkPushRef("feature/x").ok).toBe(false);
  });

  it("refuses a branch name git would not accept or that names a second ref, and keeps an ordinary one", () => {
    const refused = ["F-1:other-branch", "F-1..2", "F 1", "F~1", "F^1", "F?1", "F*1", "F[1", "F\\1", "F-1.lock", "F-1.", "F-1/", "F//1", ".F-1", "F@{1}", "F\x7f1"];
    for (const id of refused) {
      const check = checkPushRef(`harvey/fix/${id}`);
      expect(check.ok, id).toBe(false);
      expect(check.violation, id).toContain("names a second ref");
    }
    expect(checkPushRef("-harvey/fix/F-1").ok).toBe(false);
    for (const id of ["F-1", "-F", "M1-SEM-01", "SEC-GL-source-1", "a/b", "F@1"]) expect(checkPushRef(`harvey/fix/${id}`), id).toEqual({ ok: true });
    expect(checkPushRef("harvey/fix/F\x1b[2K:x").violation).not.toContain("\x1b");
  });

  // The rule is written in code, so git is asked the same question for every ASCII character and the shapes around them.
  it("agrees with `git check-ref-format --branch`", () => {
    const names = [
      ...Array.from({ length: 127 }, (_, i) => `harvey/fix/a${String.fromCharCode(i + 1)}b`),
      ...["a..b", "a.lock", "a.lock/b", "a.locked", "a.", "a/", "a//b", ".a", "a/.b", "a@{b", "@", "a.b", "é", "a\x9bb"].map((tail) => `harvey/fix/${tail}`),
      "-a", "@",
    ];
    for (const name of names) {
      let accepted = true;
      try {
        execFileSync("git", ["check-ref-format", "--branch", name], { cwd: tmpdir(), stdio: "ignore" });
      } catch {
        accepted = false;
      }
      expect(isGitBranchName(name), JSON.stringify(name)).toBe(accepted);
    }
  });

  // GitLab #3923: the branch is named after a finding id, which can hold anything a client's file or object name does.
  it("names a pushable branch after any finding id, one branch per id, also on a file system that ignores case", () => {
    for (const id of ["CAL-UNUSED-PARAM", "M1-SEM-01", "M4_DUP.2"]) expect(fixBranch(id)).toBe(`harvey/fix/${id}`);
    const ids = [
      ...Array.from({ length: 128 }, (_, i) => `a${String.fromCharCode(i)}b`),
      ...["a..b", "a...b", "..", ".", "", "-a", ".a", "a.", "a/", "a//b", "a/.b", "a/../../escaped", "a.lock", "a.lock/b", "a@{b", "@", "a+b", "x\x9b", "x\ud800", "x\udc00", "x\ufffd", "\u00e9"],
      ...["a", "A", "a/b", "a_b", "F-1", "f-1", "SEC-GL-source-1", "SEC-GL-SOURCE-1", `${"A".repeat(300)}1`, `${"A".repeat(300)}2`],
      // An id written as another id's branch tail does not take that branch.
      fixBranch("a b").slice("harvey/fix/".length),
    ];
    const names = ids.map(fixBranch);
    expect(new Set(names.map((name) => name.toLowerCase())).size).toBe(new Set(ids).size);
    for (const name of names) {
      expect(checkPushRef(name), name).toEqual({ ok: true });
      // No name holds a further `/`, so no branch is a folder another one needs.
      expect(name.slice("harvey/fix/".length), name).not.toContain("/");
      expect(name.length, name).toBeLessThanOrEqual(124);
      expect(() => execFileSync("git", ["check-ref-format", "--branch", name], { cwd: tmpdir(), stdio: "ignore" }), name).not.toThrow();
    }
  });

  it("treats main/master (plus extras) as protected", () => {
    expect(isProtectedBranch("main")).toBe(true);
    expect(isProtectedBranch("master")).toBe(true);
    expect(isProtectedBranch("release", ["release"])).toBe(true);
    expect(isProtectedBranch("harvey/fix/F-1")).toBe(false);
  });
});

describe("diff cap", () => {
  it("fails when file or line counts exceed the cap", () => {
    expect(checkDiffCap(blast({ files: Array.from({ length: 11 }, (_, i) => `src/f${i}.ts`) })).ok).toBe(false);
    expect(checkDiffCap(blast({ estimatedChangedLines: 400 })).ok).toBe(false);
  });

  it("passes a small mechanical diff", () => {
    expect(checkDiffCap(blast()).ok).toBe(true);
  });
});

describe("checkBlastRadius", () => {
  it("aggregates every violation across the touched file set", () => {
    const r = checkBlastRadius(blast({ files: ["apps/main/src/a.ts", ".env"], createdFiles: ["packages/x.ts"] }), [
      "apps/main/src/**",
    ]);
    expect(r.ok).toBe(false);
    expect(r.violation).toContain("denylisted");
    expect(r.violation).toContain("allowlist");
  });

  it("passes when all files are allowlisted and the diff fits", () => {
    expect(checkBlastRadius(blast(), ["apps/main/src/**"]).ok).toBe(true);
  });
});

describe("parseDiffFacts", () => {
  it.each(["rename", "copy"])("refuses headerless contradictory %s endpoints and retains the actual protected path", (kind) => {
    const facts = parseDiffFacts([`${kind} from src/safe.txt`, `${kind} to src/destination.txt`,
      "--- a/.env", "+++ b/.env", "@@ -1 +1 @@", "-DUMMY=before", "+DUMMY=after", ""].join("\n"));
    expect(facts.files).toContain(".env");
    expect(facts.unsupportedMetadata).toContain("ambiguous or contradictory Git diff path metadata is unsupported");
  });

  it.each(["", "rename", "copy"])("refuses dual-null unified endpoints with %s metadata", (kind) => {
    const prefix = kind ? [`${kind} from src/safe.txt`, `${kind} to src/destination.txt`] : [];
    const facts = parseDiffFacts([...prefix, "--- /dev/null", "+++ /dev/null", "@@ -0,0 +1 @@", "+created", ""].join("\n"));
    expect(facts.unsupportedMetadata).toContain("dual-null Git unified path metadata is unsupported");
  });

  it("separates completed plain unified files while preserving multiple hunks", () => {
    const facts = parseDiffFacts(["--- a/src/a.txt", "+++ b/src/a.txt", "@@ -1 +1 @@", "-a", "+A",
      "@@ -3 +3 @@", "-c", "+C", "--- /dev/null", "+++ b/src/b.txt", "@@ -0,0 +1 @@", "+B", ""].join("\n"));
    expect(facts).toEqual({ files: ["src/a.txt"], createdFiles: ["src/b.txt"], changedLines: 5, unsupportedMetadata: [] });
  });

  it("still refuses conflicting plain unified headers before a hunk", () => {
    const facts = parseDiffFacts(["--- a/src/a.txt", "+++ b/src/a.txt", "--- a/src/b.txt", "+++ b/src/b.txt",
      "@@ -1 +1 @@", "-a", "+A", ""].join("\n"));
    expect(facts.unsupportedMetadata.join(" ")).toContain("contradictory");
  });

  it("separates modified from created files and counts changed body lines", () => {
    const diff = [
      "diff --git a/src/a.ts b/src/a.ts",
      "--- a/src/a.ts",
      "+++ b/src/a.ts",
      "@@ -1,2 +1,3 @@",
      " keep",
      "-old",
      "+new",
      "+extra",
      "diff --git a/src/new.ts b/src/new.ts",
      "--- /dev/null",
      "+++ b/src/new.ts",
      "@@ -0,0 +1,1 @@",
      "+hello",
      "",
    ].join("\n");
    expect(parseDiffFacts(diff)).toEqual({ files: ["src/a.ts"], createdFiles: ["src/new.ts"], changedLines: 4, unsupportedMetadata: [] });
  });

  it("does not mistake a removed `--- ` content line for a file header", () => {
    const diff = [
      "--- a/db/seed.sql",
      "+++ b/db/seed.sql",
      "@@ -1,2 +1,1 @@",
      "--- a legacy SQL comment",
      " select 1;",
      "",
    ].join("\n");
    expect(parseDiffFacts(diff).files).toEqual(["db/seed.sql"]);
  });

  it("unions Git header and rename metadata endpoints so contradictory metadata cannot hide a protected path", () => {
    const diff = [
      "diff --git a/.env b/renamed-secret.txt",
      "similarity index 100%",
      "rename from harmless.txt",
      "rename to renamed-secret.txt",
      "",
    ].join("\n");
    const facts = parseDiffFacts(diff);
    expect(facts.files).toEqual([".env", "harmless.txt"]);
    expect(facts.createdFiles).toEqual(["renamed-secret.txt"]);
    expect(facts.unsupportedMetadata).toContain("ambiguous or contradictory Git diff path metadata is unsupported");
  });

  it("rejects unresolved ambiguous headers without reporting speculative endpoints as actual", () => {
    const diff = [
      "diff --git a/.env b/harmless b/renamed.txt",
      "similarity index 100%",
      "rename from harmless b/source.txt",
      "rename to renamed.txt",
      "",
    ].join("\n");
    const facts = parseDiffFacts(diff);
    expect(facts.files).toEqual(["harmless b/source.txt"]);
    expect(facts.createdFiles).toEqual(["renamed.txt"]);
    expect(facts.unsupportedMetadata).toContain("ambiguous or contradictory Git diff path metadata is unsupported");
  });

  it("fails closed on incomplete extended metadata without promoting header candidates", () => {
    const facts = parseDiffFacts([
      "diff --git a/src/old b/file.ts b/src/new b/file.ts",
      "similarity index 100%",
      "rename from src/old b/file.ts",
      "",
    ].join("\n"));
    expect(facts.files).toEqual(["src/old b/file.ts"]);
    expect(facts.createdFiles).toEqual([]);
    expect(facts.unsupportedMetadata).toContain("incomplete Git rename metadata is unsupported");
    expect(facts.unsupportedMetadata).toContain("ambiguous or contradictory Git diff path metadata is unsupported");
  });
});
