import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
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
  // By operator ruling a slash is no reason to rename: an id git takes as written keeps its name.
  const hex = "0123456789abcdef".repeat(2);
  const keptIds = [
    "CAL-UNUSED-PARAM", "M1-SEM-01", "M4_DUP.2", "SEC-GL-source-1", "SEC-GL-SOURCE-1", "a", "A", "F-1", "f-1", "F-pay-01",
    "F@1", "-a", "a+b", `a+${hex.slice(1)}`, "x\x9b", "x\ufffd", "\u00e9", "A".repeat(250), "\u00e9".repeat(125),
    "a/b", "M4-src/a.ts", "BAD/GREEN", `a+${hex}/b`,
  ];
  const renamedIds = [
    "", "..", ".", ".a", "a.", "a..b", "a...b", "a.lock", "a@{b", "a b", "F-1:other-branch", "a\tb", "a\nb", "a\x00b", "a\x7fb",
    `a/b+${hex}`, "a/", "a//b", "a/.b", "a/../../escaped", "a.lock/b", "x\ud800", "x\udc00",
    "A".repeat(251), "\u00e9".repeat(126), `${"A".repeat(300)}1`, `${"A".repeat(300)}2`,
  ];

  it("keeps harvey/fix/<id> for an id git accepts, slash or not, and renames every other id", () => {
    for (const id of keptIds) expect(fixBranch(id), JSON.stringify(id)).toBe(`harvey/fix/${id}`);
    for (const id of renamedIds) {
      expect(fixBranch(id), JSON.stringify(id)).toMatch(/^harvey\/fix\/[^/]*\+[0-9a-f]{32}$/);
    }
  });

  it("gives every id a pushable branch of its own, also when an id is written as another id's branch tail", () => {
    const tail = (id: string) => fixBranch(id).slice("harvey/fix/".length);
    const ids = [
      ...keptIds,
      ...renamedIds,
      ...Array.from({ length: 128 }, (_, i) => `q${String.fromCharCode(i)}q`),
      // Each of these reads as the branch another id in this list is given.
      tail("a b"), tail("a b").toUpperCase(), tail("a/../../escaped"), tail(tail("a b")),
    ];
    for (const order of [ids, [...ids].reverse()]) {
      const names = order.map(fixBranch);
      // Compared as the bytes git receives, in which two different strings can be one.
      expect(new Set(names.map((name) => Buffer.from(name).toString("hex"))).size).toBe(new Set(order).size);
    }
    // A renamed id's branch is no other id's branch under any letter case either.
    const folded = ids.map((id) => fixBranch(id).toLowerCase());
    for (const id of renamedIds) expect(folded.filter((name) => name === fixBranch(id).toLowerCase()), JSON.stringify(id)).toHaveLength(1);
    for (const name of ids.map(fixBranch)) {
      expect(checkPushRef(name), name).toEqual({ ok: true });
      expect(Buffer.byteLength(name.slice("harvey/fix/".length)), name).toBeLessThanOrEqual(250);
      expect(() => execFileSync("git", ["check-ref-format", "--branch", name], { cwd: tmpdir(), stdio: "ignore" }), name).not.toThrow();
    }
  });

  // The price of keeping a slash, which git itself collects: a ref name is one branch or a folder of branches.
  it("has git refuse the second of two ids in a prefix relation, leaving the first branch as it was", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-prefix-"));
    try {
      const git = (...args: string[]) => execFileSync("git", ["-C", dir, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
      const commit = (message: string) => git("-c", "user.name=Operator", "-c", "user.email=operator@example.invalid", "commit", "--quiet", "--allow-empty", "-m", message);
      git("init", "--quiet");
      git("init", "--quiet", "--bare", "remote.git");
      commit("first");
      for (const [first, second] of [["a", "a/b"], ["c/d", "c"]] as const) {
        const push = (id: string) => git("push", "--quiet", "./remote.git", `HEAD:refs/heads/${fixBranch(id)}`);
        push(first);
        const before = git("ls-remote", "./remote.git");
        commit(second);
        expect(checkPushRef(fixBranch(second))).toEqual({ ok: true });
        expect(() => push(second), second).toThrow(/cannot lock ref|directory file conflict/);
        expect(git("ls-remote", "./remote.git"), second).toBe(before);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // check-ref-format accepts a name of any length; creating the ref does not.
  it("renames an id git can name but not create as a ref", () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-ref-"));
    try {
      const git = (...args: string[]) => execFileSync("git", ["-C", repo, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
      git("init", "--quiet");
      git("-c", "user.name=Operator", "-c", "user.email=operator@example.invalid", "commit", "--quiet", "--allow-empty", "-m", "base");
      const create = (branch: string) => git("update-ref", `refs/heads/${branch}`, "HEAD");
      expect(() => create(`harvey/fix/${"A".repeat(251)}`)).toThrow();
      for (const id of ["A".repeat(250), "A".repeat(251), "\u00e9".repeat(125), "\u00e9".repeat(126)]) expect(() => create(fixBranch(id)), id).not.toThrow();
    } finally {
      rmSync(repo, { recursive: true, force: true });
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
