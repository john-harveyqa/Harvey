import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, parse } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Finding } from "../findings.js";
import type { FixPlan } from "./plan.js";
import { fixBranch, renderPrBody } from "./result.js";
import type { VerificationEvidence } from "./verify.js";
import { pushClientCommit } from "../client-git.js";
import { createClient, deliverFix, openDraftPr, pushFixBranch, violatesRollback, type CommandRunner } from "./transport.js";

// A recording runner: captures every git/gh invocation so a refusal can be proven to happen BEFORE any
// command is issued, and the happy path can be inspected without a real remote or network.
function recorder(responses: Record<string, string> = {}) {
  const calls: { file: string; args: string[] }[] = [];
  const run: CommandRunner = (file, args) => {
    calls.push({ file, args });
    const key = `${file} ${args.join(" ")}`;
    for (const [prefix, out] of Object.entries(responses)) if (key.startsWith(prefix)) return out;
    return "";
  };
  return { calls, run };
}

const finding: Finding = {
  id: "F-1", title: "Unused param", severity: "Low", confidence: "Confirmed", category: "Maintainability",
  taxonomy: "M5 — Unused parameter", location: "src/a.ts:8", status: "Open", evidence: "e", impact: "i",
  fix: "drop it", value: 3, ease: 5, safety: 5,
};

const plan: FixPlan = {
  findingId: "F-1", severity: "Low", category: "Maintainability", mode: "auto", detectorId: "M5 — Unused parameter",
  approach: "Drop the unused param.", blastRadius: { files: ["src/a.ts"], createdFiles: [], symbols: [], callers: [], behaviorPreserving: true, estimatedChangedLines: 2 },
  verifyCommands: [], testPlan: "", tier: "cheap", risks: [],
};

const DIFF = "diff --git a/src/a.ts b/src/a.ts\n--- a/src/a.ts\n+++ b/src/a.ts\n@@ -1 +1 @@\n-a\n+b\n";

function evidence(green: boolean): VerificationEvidence {
  return {
    findingId: "F-1", worktreeCommit: "w", baselineCommit: "base", fixCommitDate: "0 +0000",
    detectorBefore: { detectorId: "M5 — Unused parameter", fired: true, output: "" },
    detectorAfter: { detectorId: "M5 — Unused parameter", fired: green ? false : true, output: "" },
    clientChecks: [], green, attempts: 1,
  };
}

const prUrl = "https://github.com/acme/app/pull/7";
const draftArgs = ["api", "--method", "POST", "repos/{owner}/{repo}/pulls", "--input", "-", "--jq", "{url: .html_url, draft: .draft}"];
const canary = "SYNTHETIC_PR_1778_";
const tempDirs: string[] = [];

afterEach(() => {
  vi.unstubAllEnvs();
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

interface ProcessCall {
  file: string;
  args: string[];
  cwd: string;
  stdin: string;
  canaryInEnvironment: boolean;
  ghRepo?: string;
}

// Exercise the shipping execFileSync binding. These local executables only record argv/stdin;
// neither contains a real git/gh invocation, a remote, or any network operation.
function recordingExecutables(opts: { selfTarget?: boolean; fail?: boolean; response?: string; deaf?: boolean } = {}) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-pr-transport-")));
  tempDirs.push(root);
  const bin = join(root, "bin");
  const targetDir = join(root, "client");
  const selfCommon = join(root, "harvey-common");
  const targetCommon = join(root, "client-common");
  for (const dir of [bin, targetDir, selfCommon, targetCommon]) mkdirSync(dir);
  const log = join(root, "calls.jsonl");
  writeFileSync(log, "");
  const script = `#!${process.execPath}
const { appendFileSync, mkdirSync, readFileSync } = require("node:fs");
const { basename } = require("node:path");
const file = basename(process.argv[1]);
const args = process.argv.slice(2);
const stdin = readFileSync(0, "utf8");
appendFileSync(${JSON.stringify(log)}, JSON.stringify({
  file, args, cwd: process.cwd(), stdin,
  canaryInEnvironment: Object.values(process.env).some(value => value?.includes(${JSON.stringify(canary)})),
  ghRepo: process.env.GH_REPO,
}) + "\\n");
if (file === "git" && args[0] === "version") {
  // src/client-git.ts reads the operator's git version, then the override channel back, before any command.
  process.stdout.write("git version 2.54.0\\n");
} else if (file === "git" && args.includes("core.hooksPath")) {
  process.stdout.write("/dev/null\\n");
} else if (file === "git" && args.includes("var")) {
  // GitLab #2442: the push rebuilds the fix commit with the operator's identity, and pushes it only if it is the verified one.
  process.stdout.write("Operator <operator@example.invalid> 0 +0000\\n");
} else if (file === "git" && args.includes("clone")) {
  // Commands after the clone run in it as their working directory, so it has to exist.
  mkdirSync(args.at(-1), { recursive: true });
} else if (file === "git" && args.includes("commit-tree")) {
  process.stdout.write("w\\n");
} else if (file === "git" && args.includes("--git-path")) {
  // GitLab #3114: the launcher first asks where the repository is kept; this stand-in keeps it in the folder itself.
  const at = process.cwd();
  mkdirSync(at + "/.git/objects", { recursive: true });
  process.stdout.write([at + "/.git", at + "/.git", "false", "false", at + "/.git/objects"].join("\\n") + "\\n");
} else if (file === "git" && args.includes("--show-toplevel")) {
  process.stdout.write(process.cwd() + "\\n");
} else if (file === "git" && args.includes("--absolute-git-dir")) {
  // 408-S1-1: the clone resolves the client checkout's git directory first, and clones only a top level.
  process.stdout.write(${JSON.stringify(targetCommon)} + "\\nfalse\\n");
} else if (file === "git" && args.includes("--show-cdup")) {
  process.stdout.write("\\n");
} else if (file === "git" && args.includes("rev-parse")) {
  // GitLab #3660: src/client-git.ts runs git with the repository as its working directory.
  process.stdout.write(process.cwd() === ${JSON.stringify(targetDir)} ? ${JSON.stringify(opts.selfTarget ? selfCommon : targetCommon)} : ${JSON.stringify(selfCommon)});
} else if (file === "git" && args.includes("--get-regexp")) {
  process.exitCode = 1;
} else if (file === "git" && args.includes("remote.origin.url")) {
  // GitLab #2413: gh is pointed at the repository the client checkout's remote names.
  process.stdout.write("git@github.com:acme/app.git\\0");
} else if (file === "gh") {
  if (${opts.deaf ?? false}) {
    // GitLab #3912: never answers and ignores SIGTERM; the file appears only if it outlived its deadline.
    process.on("SIGTERM", () => {});
    setTimeout(() => require("node:fs").writeFileSync(${JSON.stringify(join(root, "survived"))}, "."), 6000);
  } else if (${opts.fail ?? false}) {
    process.stdout.write(stdin);
    process.stderr.write(stdin);
    process.exitCode = 17;
  } else {
    process.stdout.write(${JSON.stringify(opts.response ?? JSON.stringify({ url: prUrl, draft: true }))});
  }
}
`;
  for (const file of ["git", "gh"]) writeFileSync(join(bin, file), script, { mode: 0o700 });
  vi.stubEnv("PATH", `${bin}${delimiter}${process.env.PATH ?? ""}`);
  return {
    targetDir,
    survived: (): boolean => existsSync(join(root, "survived")),
    calls: (): ProcessCall[] => readFileSync(log, "utf8").trim().split("\n").filter(Boolean).map((line) => JSON.parse(line) as ProcessCall),
  };
}

describe("default PR process transport", () => {
  it("delivers the full rendered finding, plan, and verification through stdin, never argv or environment", () => {
    const fixture = recordingExecutables();
    const payloadFinding = { ...finding, title: `${canary}FINDING`, evidence: `${canary}EVIDENCE: "quoted"\n\t$() literal`, impact: `${canary}IMPACT` };
    const payloadPlan = { ...plan, approach: `${canary}PLAN: keep \\paths\\ and résumé\r\n  whitespace  ` };
    const payloadEvidence = { ...evidence(true), newTestAdded: `${canary}VERIFICATION` };
    const summary = `${canary}TITLE: preserve "quotes", $(), and résumé`;
    const operator = `${canary}OPERATOR`;
    const result = deliverFix(createClient({ targetDir: fixture.targetDir, dryRun: false }), {
      finding: payloadFinding, plan: payloadPlan, evidence: payloadEvidence,
      operator, baseBranch: "main", summary, tiersUsed: ["cheap"], diff: DIFF,
    });
    const calls = fixture.calls();
    for (const call of calls) {
      expect(call.args.join("\n")).not.toContain(canary);
      expect(call.canaryInEnvironment).toBe(false);
      // git's stdin carries only the fix commit's diff and its fixed message (GitLab #2442), never the finding's text.
      if (call.file === "git") expect([DIFF, "Fix Harvey finding F-1\n", ""]).toContain(call.stdin);
    }
    const ghCalls = calls.filter((call) => call.file === "gh");
    expect(ghCalls).toHaveLength(1);
    expect(ghCalls[0]!.args).toEqual(draftArgs);
    // GitLab #2413: gh starts outside the checkout and names the repository with GH_REPO.
    expect(ghCalls[0]!.cwd).toBe(parse(process.execPath).root);
    expect(ghCalls[0]!.ghRepo).toBe("github.com/acme/app");
    const request = JSON.parse(ghCalls[0]!.stdin);
    expect(request).toEqual({
      base: "main", head: "harvey/fix/F-1", title: `[F-1] ${summary}`,
      body: renderPrBody(result, payloadFinding, operator), draft: true, maintainer_can_modify: true,
    });
    for (const field of ["FINDING", "EVIDENCE", "IMPACT", "PLAN", "VERIFICATION", "OPERATOR"]) {
      expect(request.body).toContain(`${canary}${field}`);
    }
    expect(result.outcome).toBe("pr-opened");
    expect(result.prUrl).toBe(prUrl);
  });

  it("preserves an explicit title and body exactly and does not accept a caller's draft override", () => {
    const fixture = recordingExecutables();
    const input = {
      base: "main", head: "harvey/fix/F-1", draft: false,
      title: `  ${canary}TITLE "quotes" 'single' \\backslash\\ \t résumé  `,
      body: `\r\n${canary}BODY\n\t"quotes" 'single' $() \\paths\\ résumé\r\n  `,
    };
    expect(openDraftPr(createClient({ targetDir: fixture.targetDir, dryRun: false }), input)).toEqual({ opened: true, url: prUrl });
    const gh = fixture.calls().find((call) => call.file === "gh")!;
    expect(JSON.parse(gh.stdin)).toEqual({
      base: input.base, head: input.head, title: input.title, body: input.body, draft: true, maintainer_can_modify: true,
    });
    expect(gh.args).toEqual(draftArgs);
  });

  it("kills a draft creation that never answers and says the pull request may exist (GitLab #3912)", () => {
    const fixture = recordingExecutables({ deaf: true });
    const client = createClient({ targetDir: fixture.targetDir, dryRun: false, ghTimeoutSeconds: 2 });
    expect(() => openDraftPr(client, { base: "main", head: "harvey/fix/F-1", title: `${canary}TITLE`, body: `${canary}BODY` })).toThrow(
      /^outcome UNKNOWN: no answer to gh api --method POST repos\/\{owner\}\/\{repo\}\/pulls within 2 s, so the child was killed; the write may have landed\. Nothing was retried\. A draft pull request may exist for the pushed branch: verify the remote before retrying\. Output withheld\.$/,
    );
    expect(fixture.survived()).toBe(false);
  });

  it("withholds both push and draft creation by default before spawning any process", () => {
    const fixture = recordingExecutables();
    const client = createClient({ targetDir: fixture.targetDir });
    expect(pushFixBranch(client, "harvey/fix/F-1").pushed).toBe(false);
    expect(openDraftPr(client, { base: "main", head: "harvey/fix/F-1", title: "t", body: "b" }).opened).toBe(false);
    expect(fixture.calls()).toEqual([]);
  });

  it("refuses invalid and protected PR heads before spawning any process", () => {
    const fixture = recordingExecutables();
    const client = createClient({ targetDir: fixture.targetDir, dryRun: false, protectedBranches: ["harvey/fix/protected"] });
    for (const head of ["main", "feature/x", "harvey/fix/protected"]) {
      expect(() => openDraftPr(client, { base: "main", head, title: "t", body: "b" })).toThrow(/refusing/);
    }
    expect(fixture.calls()).toEqual([]);
  });

  it("refuses pushes and draft creation against Harvey's own shared git directory", () => {
    const fixture = recordingExecutables({ selfTarget: true });
    const client = createClient({ targetDir: fixture.targetDir, dryRun: false });
    expect(() => pushFixBranch(client, "harvey/fix/F-1")).toThrow(/Harvey's own repository/);
    expect(() => openDraftPr(client, { base: "main", head: "harvey/fix/F-1", title: "t", body: "b" })).toThrow(/Harvey's own repository/);
    // Each rev-parse goes through src/client-git.ts, which first reads configuration and runs nothing else (GitLab #2348).
    const calls = fixture.calls();
    expect(calls.every((call) => call.file === "git")).toBe(true);
    expect(calls.filter((call) => call.args.includes("rev-parse"))).toHaveLength(4);
    expect(calls.filter((call) => !call.args.includes("rev-parse")).every((call) => call.args.includes("config") || call.args[0] === "version")).toBe(true);
  });

  it("withholds echoed stdin, stdout, and stderr from process-failure diagnostics", () => {
    const fixture = recordingExecutables({ fail: true });
    let failure: unknown;
    try {
      openDraftPr(createClient({ targetDir: fixture.targetDir, dryRun: false }), {
        base: "main", head: "harvey/fix/F-1", title: `${canary}TITLE`, body: `${canary}BODY`,
      });
    } catch (error) { failure = error; }
    expect(failure).toBeInstanceOf(Error);
    expect(String(failure)).toMatch(/gh transport failed.*exit 17.*output withheld/);
    expect(String(failure)).not.toContain(canary);
    expect(JSON.stringify(failure)).not.toContain(canary);
    for (const key of ["cause", "stdout", "stderr", "output", "spawnargs"]) expect(failure).not.toHaveProperty(key);
  });

  it.each([
    "", `${canary}NOT_JSON`,
    JSON.stringify({ url: prUrl, draft: false }),
    JSON.stringify({ url: `${canary}NOT_A_URL`, draft: true }),
    JSON.stringify({ url: "https://github.com/acme/app/settings", draft: true }),
  ])("refuses malformed or non-draft replies without exposing their payload (%#)", (response) => {
    const fixture = recordingExecutables({ response });
    expect(() => openDraftPr(createClient({ targetDir: fixture.targetDir, dryRun: false }), {
      base: "main", head: "harvey/fix/F-1", title: "t", body: "b",
    })).toThrow("gh draft PR creation returned an invalid draft response; output withheld (verify the remote before retrying)");
  });
});

describe("wrapper-enforced push rails", () => {
  it("refuses a non-harvey/fix ref at the wrapper, before any command runs", () => {
    const { calls, run } = recorder();
    const client = createClient({ targetDir: "/x", dryRun: false, run });
    expect(() => pushFixBranch(client, "feature/x")).toThrow(/non-fix ref/);
    expect(calls).toHaveLength(0); // refused before git was touched
  });

  it("refuses a protected-branch target (main) at the wrapper, before any command runs", () => {
    const { calls, run } = recorder();
    const client = createClient({ targetDir: "/x", dryRun: false, run });
    expect(() => pushFixBranch(client, "main")).toThrow();
    expect(calls).toHaveLength(0);
  });

  it("withholds the push under the default dry-run and never calls git push", () => {
    const { calls, run } = recorder();
    const client = createClient({ targetDir: "/x", run }); // dryRun defaults true
    const r = pushFixBranch(client, "harvey/fix/F-1");
    expect(r.pushed).toBe(false);
    expect(r.reason).toContain("dry-run");
    expect(calls.some((c) => c.file === "git" && c.args[0] === "push")).toBe(false);
  });

  it("opens a draft PR with --draft and only when not dry-run", () => {
    const { calls, run } = recorder({ "gh pr create": "https://github.com/acme/app/pull/7" });
    const dry = openDraftPr(createClient({ targetDir: "/x", run }), { base: "main", head: "harvey/fix/F-1", title: "t", body: "b" });
    expect(dry.opened).toBe(false);

    // A live client needs the self-check to pass; that path is covered by deliverFix's guard test.
    expect(calls.some((c) => c.file === "gh")).toBe(false);
  });
});

describe("deliverFix", () => {
  it("recommend-only for a non-green fix, with the evidence attached and no transport", () => {
    const { calls, run } = recorder();
    const client = createClient({ targetDir: "/x", dryRun: false, run });
    const r = deliverFix(client, { finding, plan, evidence: evidence(false), operator: "jane", baseBranch: "main", summary: "Drop unused param", tiersUsed: ["cheap"], diff: DIFF });
    expect(r.outcome).toBe("recommend-only");
    expect(r.evidence?.green).toBe(false);
    expect(calls).toHaveLength(0);
  });

  it("aborts a green fix whose diff would falsify the rollback paragraph (touches a migration)", () => {
    const { run } = recorder();
    const client = createClient({ targetDir: "/x", dryRun: false, run });
    const migPlan = { ...plan, blastRadius: { ...plan.blastRadius, files: ["supabase/migrations/001.sql"] } };
    const r = deliverFix(client, { finding, plan: migPlan, evidence: evidence(true), operator: "jane", baseBranch: "main", summary: "x", tiersUsed: ["cheap"], diff: DIFF });
    expect(r.outcome).toBe("aborted");
    expect(r.downgradeOrAbortReason).toContain("rollback-unsafe");
  });

  // GitLab #2348 (398-R1-2, 398-S1-4): the dry run used to `checkout -b` in the client's own working copy, writing into
  // it and firing its hooks. It now names the branch and runs nothing there; the branch is made only by a live push.
  it("under dry-run, a green fix names the branch, runs no command in the client checkout and withholds the PR", () => {
    const { calls, run } = recorder();
    const client = createClient({ targetDir: "/x", run }); // dry-run default
    const r = deliverFix(client, { finding, plan, evidence: evidence(true), operator: "jane", baseBranch: "main", summary: "Drop unused param", tiersUsed: ["cheap"], diff: DIFF });
    expect(r.outcome).toBe("recommend-only");
    expect(r.branch).toBe("harvey/fix/F-1");
    expect(r.downgradeOrAbortReason).toContain("withheld");
    expect(calls).toEqual([]);
  });

  // GitLab #2413: one refspec push; no `git branch` or `-u`, which wrote into the client's repository. GitLab #2442: of the
  // fix commit the evidence names, with the recipe it is rebuilt from, never of the baseline.
  it("live, pushes the fix commit to the fix branch with one refspec, writing nothing into the client's repository", () => {
    const calls: { file: string; args: string[]; input?: string }[] = [];
    // The self-check reads each repository's common directory: Harvey's own resolves to its checkout, the target's elsewhere.
    const run: CommandRunner = (file, args, cwd, input) => {
      calls.push({ file, args, input });
      if (file === "gh") return JSON.stringify({ url: prUrl, draft: true });
      return args[0] === "rev-parse" ? (cwd === "/x" ? tmpdir() : cwd) : "";
    };
    const client = createClient({ targetDir: "/x", dryRun: false, run });
    const r = deliverFix(client, { finding, plan, evidence: evidence(true), operator: "jane", baseBranch: "main", summary: "s", tiersUsed: ["cheap"], diff: DIFF });
    expect(r.branch).toBe("harvey/fix/F-1");
    const writes = calls.filter((c) => c.file === "git" && c.args[0] !== "rev-parse");
    expect(writes.map((c) => c.args)).toEqual([["push", "origin", "w:refs/heads/harvey/fix/F-1"]]);
    expect(JSON.parse(writes[0]!.input!)).toEqual({ baseline: "base", diff: DIFF, message: "Fix Harvey finding F-1\n", date: "0 +0000" });
  });

  it("withholds the branch and the PR when the evidence names no fix commit, and refuses a live push without one", () => {
    const { calls, run } = recorder();
    const client = createClient({ targetDir: "/x", dryRun: false, run });
    const noCommit: VerificationEvidence = { ...evidence(true), worktreeCommit: "base", fixCommitNotMade: "the operator's git identity is not set" };
    delete noCommit.fixCommitDate;
    const r = deliverFix(client, { finding, plan, evidence: noCommit,operator: "jane", baseBranch: "main", summary: "s", tiersUsed: ["cheap"], diff: DIFF });
    expect(r.outcome).toBe("recommend-only");
    expect(r.branch).toBeUndefined();
    expect(r.downgradeOrAbortReason).toBe("no fix commit was made (the operator's git identity is not set), so there is nothing to push — draft PR withheld");
    expect(calls).toEqual([]);
    const selfCheck: CommandRunner = (_file, args, cwd) => (args[0] === "rev-parse" ? (cwd === "/x" ? tmpdir() : cwd) : "");
    expect(() => pushFixBranch(createClient({ targetDir: "/x", dryRun: false, run: selfCheck }), "harvey/fix/F-1")).toThrow(/no fix commit/);
  });
});

// 408-S1-2: when the launcher refuses to start gh (the push URL is not on the host gh talks to), the branch has been
// pushed and the draft PR is withheld with the reason, never reported as opened.
describe("deliverFix when gh is refused", () => {
  it("reports the pushed branch and the withheld PR with the launcher's reason", () => {
    const calls: { file: string; args: string[] }[] = [];
    const run: CommandRunner = (file, args, cwd) => {
      calls.push({ file, args });
      if (file === "gh") throw new Error("client-git: the push URL is not on the host gh sends its requests to");
      return args[0] === "rev-parse" ? (cwd === "/x" ? tmpdir() : cwd) : "";
    };
    const r = deliverFix(createClient({ targetDir: "/x", dryRun: false, run }), { finding, plan, evidence: evidence(true), operator: "jane", baseBranch: "main", summary: "s", tiersUsed: ["cheap"], diff: DIFF });
    expect(r.outcome).toBe("recommend-only");
    expect(r.branch).toBe("harvey/fix/F-1");
    expect(r.prUrl).toBeUndefined();
    expect(r.downgradeOrAbortReason).toBe("the branch was pushed; draft PR withheld: the push URL is not on the host gh sends its requests to");
    expect(calls.some((c) => c.file === "git" && c.args[0] === "push")).toBe(true);
  });
});

describe("violatesRollback", () => {
  it("flags migrations, dependency manifests, lockfiles, and config", () => {
    expect(violatesRollback(["supabase/migrations/001.sql"])).toBeTruthy();
    expect(violatesRollback(["package.json"])).toBe("package.json");
    expect(violatesRollback(["pnpm-lock.yaml"])).toBe("pnpm-lock.yaml");
    expect(violatesRollback(["next.config.js"])).toBeTruthy();
  });
  it("passes an ordinary source-only fix", () => {
    expect(violatesRollback(["apps/main/src/a.ts", "apps/main/src/b.ts"])).toBeUndefined();
  });
});

// §6: the fixed draft-create endpoint is the only PR-affecting command — merge/ready/settings are ABSENT, not
// merely unused. This guards the source itself so a future edit can't quietly add one.
describe("no privileged PR mutations exist in the transport source", () => {
  it("contains no merge, ready-for-review, or repo-settings gh call", () => {
    const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "transport.ts"), "utf8");
    // Strip line comments — the guard is about the CODE, and the header comment documents these very
    // absences by name.
    const code = src.replace(/\/\/.*$/gm, "");
    const withoutDraftEndpoint = code.replace('"repos/{owner}/{repo}/pulls"', '"fixed-draft-endpoint"');
    for (const forbidden of [/"merge"/, /"ready"/, /--merge\b/, /ready-for-review/, /"repos\//, /"repo", "edit"/]) {
      expect(withoutDraftEndpoint, `forbidden token ${forbidden} present in transport code`).not.toMatch(forbidden);
    }
    expect(code).toContain('"api", "--method", "POST", "repos/{owner}/{repo}/pulls", "--input", "-"');
    expect(code).toContain('draft: true, maintainer_can_modify: true');
  });
});

describe("a finding id git would refuse inside a branch name", () => {
  const ids = ["F-1:other-branch", "F-1..2", "F\x1b[2K:x"];

  it("is delivered under the branch named for it (GitLab #3923)", () => {
    for (const id of ids) {
      const client = createClient({ targetDir: "/nowhere", run: recorder().run });
      const result = deliverFix(client, { finding: { ...finding, id }, plan, evidence: evidence(true), operator: "op", baseBranch: "main", summary: "s", tiersUsed: ["cheap"], diff: DIFF });
      expect(result.branch, id).toBe(fixBranch(id));
      expect(result.downgradeOrAbortReason, id).toContain("draft PR withheld pending a live run");
    }
  });

  it("is still refused as a raw branch name, on one line without its controls, before any command runs", () => {
    for (const id of ids) {
      const rec = recorder();
      const client = createClient({ targetDir: "/nowhere", dryRun: false, run: rec.run });
      let message = "";
      try {
        pushFixBranch(client, `harvey/fix/${id}`, { commit: "w", baseline: "base", diff: DIFF, message: "m", date: "0 +0000" });
      } catch (error) {
        message = (error as Error).message;
      }
      expect(message, id).toContain("names a second ref: harvey/fix/F");
      expect(message).not.toContain("\x1b");
      expect(message).not.toContain("\n");
      expect(rec.calls).toEqual([]);
    }
  });

  it("is refused by pushClientCommit itself, before it reads the checkout or starts git", () => {
    expect(() => pushClientCommit("/nowhere", "0".repeat(40), { baseline: "HEAD", diff: "", message: "m\n", date: "0 +0000" }, "harvey/fix/F-1:other-branch")).toThrow("client-git: refusing to push a branch name git would not accept or that names a second ref: harvey/fix/F-1:other-branch");
  });
});
