import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { toFactFindings, type VitalsReport } from "./hotspot-scan.js";
import { vitalsAvailability } from "./vitals-history.js";
import { buildCoverageMatrix } from "./scan/calibration.js";
import { m3Entries } from "./scan/calibration/m3.entries.js";
import { AUDIT_MODULES, type ModuleCoverage } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { AI_SHARE_THRESHOLD, AI_WINDOW_DAYS, aiAuthorshipFinding, reconcileAiProvenance, readAiAuthorshipHistory, type AiAuthorshipHistory } from "./ai-authorship-history.js";
import { validateFindings, type Finding, type ReportMeta } from "./findings.js";

// GitLab#3094: the history reader over real repositories built here from synthetic identities, and the three outcomes through
// assembleEngagementDocument. Every identity is made up (an example.test address); nothing is read from this repository's history.

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});
const scratch = (prefix = "harvey-ai-history-"): string => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  roots.push(root);
  return root;
};

const HUMAN = { name: "Sam Example", email: "sam@example.test" };
const CLAUDE_TRAILER = "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>";
const home = scratch("harvey-ai-history-home-");
const gitEnv = (identity = HUMAN, date?: string): NodeJS.ProcessEnv => ({
  ...(date ? { GIT_AUTHOR_DATE: date, GIT_COMMITTER_DATE: date } : {}),
  PATH: process.env.PATH, HOME: home, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null",
  GIT_AUTHOR_NAME: identity.name, GIT_AUTHOR_EMAIL: identity.email, GIT_COMMITTER_NAME: identity.name, GIT_COMMITTER_EMAIL: identity.email,
});
const git = (cwd: string, args: string[], identity = HUMAN, input?: string, date?: string): string =>
  execFileSync("git", ["-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "init.defaultBranch=main", ...args], { cwd, env: gitEnv(identity, date), encoding: "utf8", ...(input === undefined ? {} : { input }), stdio: ["pipe", "pipe", "pipe"] });

interface Step { files?: Record<string, string>; message: string; identity?: { name: string; email: string }; allowEmpty?: boolean; date?: string }
const init = (steps: Step[], root = scratch()): string => {
  git(root, ["init", "-q"]);
  for (const [index, step] of steps.entries()) {
    for (const [path, text] of Object.entries(step.files ?? { [`f${index}.ts`]: `export const f${index} = ${index};\n` })) {
      mkdirSync(join(root, path, ".."), { recursive: true });
      writeFileSync(join(root, path), text);
    }
    git(root, ["add", "-A"]);
    git(root, ["commit", "-q", ...(step.allowEmpty ? ["--allow-empty"] : []), "-m", step.message], step.identity ?? HUMAN, undefined, step.date);
  }
  return root;
};
const read = (root: string, options?: Parameters<typeof readAiAuthorshipHistory>[1]): AiAuthorshipHistory => readAiAuthorshipHistory(root, options);
/** GitLab #3114: reads `target` with the run naming `repository` (the one above the folder, or a linked worktree's main one) as reviewed; un-named, that history is not read. */
const readNamed = (repository: string, target: string): AiAuthorshipHistory => {
  expect(read(target)).toMatchObject({ outcome: "not-read", cause: "refused", commitsExamined: 0 });
  process.env.HARVEY_REVIEWED_REPOSITORY = repository;
  try {
    return read(target);
  } finally {
    delete process.env.HARVEY_REVIEWED_REPOSITORY;
  }
};
afterEach(() => { delete process.env.HARVEY_REVIEWED_REPOSITORY; });
const readOf = (history: AiAuthorshipHistory) => {
  if (history.outcome !== "read") throw new Error(`expected a read history, got ${JSON.stringify(history)}`);
  return history;
};

describe("outcome (a): the history was read and commits carry AI attribution", () => {
  it("counts the commits, names the tools, lists their files and leaves a bot and a similarly named human out", () => {
    const root = init([
      { files: { "src/human.ts": "h\n" }, message: "A human commit" },
      { files: { "src/ai.ts": "a\n" }, message: `Add ai\n\n${CLAUDE_TRAILER}\nClaude-Session: https://claude.ai/code/session_X` },
      { files: { "src/human.ts": "h2\n", "src/cursor.ts": "c\n" }, message: "Add cursor\n\nMade-with: Cursor" },
      { files: { "package.json": "{}\n" }, message: "Bump a dependency", identity: { name: "dependabot[bot]", email: "1+dependabot[bot]@users.noreply.github.com" } },
      { files: { "src/other.ts": "o\n" }, message: "A person called Claude", identity: { name: "Claude Martin", email: "claude.martin@example.test" } },
      { message: "Empty commit by the tool\n\nCo-Authored-By: Claude <noreply@anthropic.com>", allowEmpty: true, files: {} },
    ]);
    const history = readOf(read(root));
    expect(history).toMatchObject({ commitsExamined: 6, commitsTotal: 6, complete: true, shallow: false, limitedToTarget: false, attributedCommits: 3, automationCommits: 1, byTool: { Claude: 2, Cursor: 1 } });
    expect(history.files!.map((file) => file.file)).toEqual(["src/ai.ts", "src/cursor.ts", "src/human.ts"]);
    expect(history.files!.find((file) => file.file === "src/human.ts")).toEqual({ file: "src/human.ts", attributed: 1, changes: 2 });
    expect(history.filesNote).toBeUndefined();
  });

  it("states the result in a row that agrees with its class: a count, the tools, the files, the limit and the reconciliation", () => {
    const history = readOf(read(init([{ files: { "src/ai.ts": "a\n" }, message: `Add ai\n\n${CLAUDE_TRAILER}` }, { message: "Human" }])));
    const row = aiAuthorshipFinding(history, reconcileAiProvenance([], history));
    expect(row).toMatchObject({ id: "M3-AIAUTHOR-00", coverageClass: "method-limit", confidence: "Confirmed" });
    expect(row.title).toBe("M3 AI authorship: 1 of 2 examined commit(s) carry AI attribution");
    expect(row.evidence).toContain("read in full; 2 commit(s) examined");
    expect(row.evidence).toContain("1 commit(s) carry AI attribution (Claude 1");
    expect(row.evidence).toContain("1 file(s) have at least 50% of their changes in the last 90 days attributed (1 of 2 commit(s) in the last 90 days are attributed)");
    expect(row.evidence).toContain("a count is a lower bound and none found does not show that no AI tool was used");
    // The row holds counts and tool names, never an identity or an address.
    expect(row.evidence).not.toMatch(/example\.test|anthropic\.com|Sam/);
  });
});

describe("outcome (b): the history was read in full and none carries AI attribution", () => {
  const root = () => init([{ message: "A human commit" }, { message: "Bump", identity: { name: "dependabot[bot]", email: "1+dependabot[bot]@users.noreply.github.com" } }, { message: "A person called Claude", identity: { name: "Claude Martin", email: "claude.martin@example.test" } }]);

  it("reads every commit, counts the bot apart and attributes nothing", () => {
    expect(read(root())).toMatchObject({ outcome: "read", commitsExamined: 3, complete: true, attributedCommits: 0, automationCommits: 1, byTool: {} });
  });

  it("is a method limit, not not-applicable, and says it does not show that no AI tool was used", () => {
    const history = read(root());
    const row = aiAuthorshipFinding(history, reconcileAiProvenance([], history));
    expect(row.coverageClass).toBe("method-limit");
    expect(row.confidence).toBe("Confirmed");
    expect(row.title).toBe("M3 AI authorship: no commit carries AI attribution (3 commit(s) examined)");
    expect(row.evidence).toContain("read in full; 3 commit(s) examined");
    expect(row.evidence).toContain("No commit carries AI attribution.");
    expect(row.evidence).toContain("does not show that no AI tool was used");
    expect(row.evidence).toContain("1 commit(s); they are not counted");
    expect(row.coverageClass).not.toBe("not-applicable");
  });
});

describe("outcome (c): no history, a shallow or capped one with nothing in it, or an unreadable one", () => {
  const cases: Array<[string, () => string, string, string]> = [
    ["a directory that is no repository", () => scratch(), "no-git", "not inside a git repository"],
    ["a repository with no commits", () => { const root = scratch(); git(root, ["init", "-q"]); return root; }, "no-commits", "has no commits"],
    ["a checkout whose configuration moves the working tree away", () => { const root = init([{ message: "x" }]); git(root, ["config", "core.worktree", scratch("harvey-ai-history-elsewhere-")]); return root; }, "refused", "core.worktree"],
  ];
  it.each(cases)("%s: not read, naming which (%s)", (_name, make, cause, words) => {
    const history = read(make());
    expect(history).toMatchObject({ outcome: "not-read", cause, commitsExamined: 0 });
    expect((history as { reason: string }).reason).toContain(words);
    const row = aiAuthorshipFinding(history, reconcileAiProvenance([], history));
    expect(row).toMatchObject({ coverageClass: "core-not-run", confidence: "N/A" });
    expect(row.evidence).toContain("not read");
    expect(row.evidence).toContain(words);
    expect(row.evidence).not.toMatch(/harvey-ai-history/);
  });

  it("a shallow clone with no attribution in it is not read, and says it is shallow; with attribution it is read in part", () => {
    const source = init([{ message: "one" }, { message: `two\n\n${CLAUDE_TRAILER}` }, { message: "three" }]);
    const shallow = scratch();
    git(shallow, ["clone", "-q", "--depth", "1", `file://${source}`, join(shallow, "c")]);
    expect(read(join(shallow, "c"))).toMatchObject({ outcome: "not-read", cause: "shallow", commitsExamined: 1 });
    const row = aiAuthorshipFinding(read(join(shallow, "c")), reconcileAiProvenance([], read(join(shallow, "c"))));
    // A shallow clone is listed as not assessed in this run (operator ruling 2026-12-18), not as a step that did not run.
    expect(row.coverageClass).toBe("optional-scope");
    expect(row.evidence).toContain("not assessed in this run");
    expect(row.evidence).toContain("shallow clone");
    expect(row.fix).toContain("Deliver the full git history");

    const attributed = scratch();
    git(attributed, ["clone", "-q", "--depth", "2", `file://${source}`, join(attributed, "c")]);
    const partial = readOf(read(join(attributed, "c")));
    expect(partial).toMatchObject({ shallow: true, complete: false, commitsExamined: 2, attributedCommits: 1 });
    // Found, over a shallow history: what was found from the commits delivered, stated as a lower bound, listed as not assessed in this run.
    const partialRow = aiAuthorshipFinding(partial, reconcileAiProvenance([], partial));
    expect(partialRow.coverageClass).toBe("optional-scope");
    expect(partialRow.evidence).toContain("read in part (a shallow clone: what was found is a lower bound over the commits delivered)");
    expect(partialRow.evidence).toContain("2 of 2 commit(s) examined (a shallow clone");
  });

  it("a history longer than the read limit is not read when nothing is found in the newest commits, and read in part when something is", () => {
    const old = init([{ message: `old\n\n${CLAUDE_TRAILER}` }, { message: "new one" }, { message: "new two" }]);
    expect(read(old, { maxCommits: 2 })).toMatchObject({ outcome: "not-read", cause: "capped", commitsExamined: 2 });
    expect((read(old, { maxCommits: 2 }) as { reason: string }).reason).toBe("the history holds 3 commits and the audit reads the newest 2");
    const recent = init([{ message: "old" }, { message: "new one" }, { message: `new two\n\n${CLAUDE_TRAILER}` }]);
    const cappedFound = readOf(read(recent, { maxCommits: 2 }));
    expect(cappedFound).toMatchObject({ complete: false, commitsExamined: 2, commitsTotal: 3, attributedCommits: 1 });
    // A read that passes a bound is a step that did not run, unlike a shallow delivery.
    expect(aiAuthorshipFinding(cappedFound, reconcileAiProvenance([], cappedFound)).coverageClass).toBe("core-not-run");
  });

  it("names a missing git, not a missing repository", () => {
    const root = init([{ message: "x" }]);
    const path = process.env.PATH;
    process.env.PATH = scratch("harvey-ai-history-nogit-");
    try {
      expect(read(root)).toMatchObject({ outcome: "not-read", cause: "git-missing" });
    } finally {
      process.env.PATH = path;
    }
  });
});

describe("the history a target has", () => {
  it("reads a detached HEAD and a linked worktree as the full history", () => {
    const root = init([{ message: `one\n\n${CLAUDE_TRAILER}` }, { message: "two" }]);
    git(root, ["checkout", "-q", "--detach", "HEAD~1"]);
    expect(readOf(read(root))).toMatchObject({ commitsExamined: 1, attributedCommits: 1, complete: true });
    git(root, ["checkout", "-q", "main"]);
    const linked = join(scratch(), "linked");
    git(root, ["worktree", "add", "-q", "--detach", linked, "HEAD"]);
    expect(existsSync(join(linked, ".git"))).toBe(true);
    expect(readOf(readNamed(root, linked))).toMatchObject({ commitsExamined: 2, attributedCommits: 1, complete: true });
  });

  it("limits a folder inside a larger repository to the commits that touch it, with its files relative to the folder", () => {
    const root = init([
      { files: { "apps/web/page.ts": "w\n", "apps/api/route.ts": "r\n" }, message: "Both apps" },
      { files: { "apps/api/route.ts": "r2\n" }, message: `API only\n\n${CLAUDE_TRAILER}` },
      { files: { "apps/web/page.ts": "w2\n" }, message: "Web only" },
    ]);
    expect(readOf(readNamed(root, join(root, "apps/web")))).toMatchObject({ limitedToTarget: true, commitsExamined: 2, commitsTotal: 2, attributedCommits: 0 });
    const api = readOf(readNamed(root, join(root, "apps/api")));
    expect(api).toMatchObject({ limitedToTarget: true, commitsExamined: 2, attributedCommits: 1 });
    expect(api.files!.map((file) => file.file)).toEqual(["apps/api/route.ts"]);
    expect(readOf(read(root))).toMatchObject({ limitedToTarget: false, commitsExamined: 3 });
    expect(aiAuthorshipFinding(api, reconcileAiProvenance([], api)).evidence).toContain("the commits that touch this target folder");
  });

  it("states what the commit count is on a shallow clone of a folder target: those touching the folder among the delivered", () => {
    const source = init([
      { files: { "apps/web/a.ts": "1\n" }, message: "web one" }, { files: { "apps/api/a.ts": "1\n" }, message: "api one" },
      { files: { "apps/web/a.ts": "2\n" }, message: "web two" }, { files: { "apps/web/a.ts": "3\n" }, message: "web three" },
      { files: { "apps/api/a.ts": "2\n" }, message: `api two\n\n${CLAUDE_TRAILER}` }, { files: { "apps/web/a.ts": "4\n" }, message: "web four" },
    ]);
    const parent = scratch();
    git(parent, ["clone", "-q", "--depth", "6", `file://${source}`, join(parent, "c")]);
    const found = readOf(readNamed(join(parent, "c"), join(parent, "c/apps/api")));
    process.env.HARVEY_REVIEWED_REPOSITORY = join(parent, "c");
    expect(found).toMatchObject({ shallow: true, limitedToTarget: true, commitsTotal: 2 });
    const row = aiAuthorshipFinding(found, reconcileAiProvenance([], found));
    // Six commits were delivered; two touch the audited folder, and the text says so rather than "2 commit(s) delivered".
    expect(row.title).toContain("the repository is a shallow clone, only 2 of the delivered commit(s) touch the audited folder");
    expect(row.title).not.toContain("only 2 commit(s) delivered");
    const webFound = readOf(read(join(parent, "c/apps/api"), { maxCommits: 1 }));
    expect(aiAuthorshipFinding(webFound, reconcileAiProvenance([], webFound)).evidence).toContain("1 of 2 commit(s) examined (a shallow clone: older history was not delivered; the newest 1)");
    const web = read(join(parent, "c/apps/web"), { maxCommits: 2 });
    expect(web).toMatchObject({ outcome: "not-read", cause: "capped" });
    // The whole sentence: the number is called what it is, and the shallow clause does not contradict it.
    expect((web as { reason: string }).reason).toBe("the delivered history holds 4 commits touching the audited folder and the audit reads the newest 2; the repository is also a shallow clone (only 4 of the delivered commit(s) touch the audited folder)");
    // A non-shallow folder target, and a non-folder target (unchanged above), on the commit cap.
    const mono = init([{ files: { "apps/web/a.ts": "1\n" }, message: "web one" }, { files: { "apps/api/a.ts": "1\n" }, message: "api one" }, { files: { "apps/web/a.ts": "2\n" }, message: "web two" }]);
    process.env.HARVEY_REVIEWED_REPOSITORY = mono;
    expect((read(join(mono, "apps/web"), { maxCommits: 1 }) as { reason: string }).reason).toBe("the history holds 2 commits touching the audited folder and the audit reads the newest 1");
    process.env.HARVEY_REVIEWED_REPOSITORY = join(parent, "c");
    const noFound = read(join(parent, "c/apps/web"));
    expect(noFound).toMatchObject({ outcome: "not-read", cause: "shallow" });
    expect((noFound as { reason: string }).reason).toBe("the repository is a shallow clone: only 4 of the delivered commit(s) touch the audited folder, so older history was not available to read");
  });

  it("reads a folder with no commit of its own as no history", () => {
    const root = init([{ files: { "a/x.ts": "x\n" }, message: "a" }]);
    mkdirSync(join(root, "b"));
    writeFileSync(join(root, "b", "y.ts"), "y\n");
    expect(readNamed(root, join(root, "b"))).toMatchObject({ outcome: "not-read", cause: "no-commits", reason: "no commit in the history touches the target folder" });
  });
});

describe("commit text is data", () => {
  it("reads a very large message, a non-UTF-8 message, control bytes and a shell lookalike without losing the count", () => {
    const root = init([{ message: "first" }]);
    const commit = (message: Buffer, encoding?: string) => {
      writeFileSync(join(root, "msg.bin"), message);
      if (encoding) git(root, ["config", "i18n.commitEncoding", encoding]);
      git(root, ["commit", "-q", "--allow-empty", "-F", "msg.bin", "--cleanup=verbatim"]);
      if (encoding) git(root, ["config", "--unset", "i18n.commitEncoding"]);
    };
    // 3 MB of body with the trailer at the very end.
    commit(Buffer.from(`${"filler line of text\n".repeat(150_000)}\n${CLAUDE_TRAILER}\n`));
    // ISO-8859-1 bytes in the subject and the identity of the trailer, the commit declaring its own encoding.
    commit(Buffer.concat([Buffer.from("caf"), Buffer.from([0xe9]), Buffer.from(` au lait\n\nCo-Authored-By: Claude Opus 5 <noreply@anthropic.com>\n`)]), "ISO-8859-1");
    // Control bytes and the field separators a naive parser would split on.
    commit(Buffer.from("odd \u001f\u001e\u0007 subject\n\nbody\n\n$(touch /tmp/never)\n`id`\n"));
    const history = readOf(read(root));
    // The 3 MB message is cut to its first and last half-megabytes, and says so; the trailer at its end is still read.
    expect(history).toMatchObject({ commitsExamined: 4, complete: false, messagesCut: 1, attributedCommits: 2 });
  });

  it("runs nothing a commit names and reads a folder whose path holds spaces and quotes", () => {
    const root = scratch("harvey-ai-history-odd ");
    const odd = join(root, `it's "odd" dir`);
    mkdirSync(odd);
    const marker = join(root, "ran.marker");
    init([{ message: `$(touch '${marker}')\n\n${CLAUDE_TRAILER}`, files: { "a.ts": "a\n" } }], odd);
    expect(readOf(read(odd))).toMatchObject({ commitsExamined: 1, attributedCommits: 1 });
    expect(existsSync(marker)).toBe(false);
  });

  it("runs no program the client's own configuration names", () => {
    const root = init([{ message: `one\n\n${CLAUDE_TRAILER}`, files: { "a.ts": "a\n" } }]);
    const marker = join(scratch(), "ran.marker");
    const script = join(scratch(), "hook.sh");
    writeFileSync(script, `#!/bin/sh\ntouch '${marker}'\n`, { mode: 0o755 });
    for (const [key, value] of [["core.fsmonitor", script], ["diff.external", script], ["core.pager", script], ["gpg.program", script], ["log.showSignature", "true"], ["core.hooksPath", scratch()]] as const) git(root, ["config", key, value]);
    expect(readOf(read(root))).toMatchObject({ attributedCommits: 1 });
    expect(existsSync(marker)).toBe(false);
  });
});

describe("reconciliation with the Vitals hook log", () => {
  it("counts a file either source names once, and neither source overrides the other", () => {
    const history = readOf(read(init([{ files: { "src/a.ts": "a\n", "src/b.ts": "b\n" }, message: `ai\n\n${CLAUDE_TRAILER}` }])));
    const both = reconcileAiProvenance(["src/b.ts", "src/c.ts", "src/c.ts"], history);
    expect(both).toEqual({ files: ["src/a.ts", "src/b.ts", "src/c.ts"], vitalsFiles: 2, historyFiles: 2, both: 1 });
    // Hook log silent, history positive: the history stands. History silent, hook log positive: the hook log stands.
    expect(reconcileAiProvenance([], history).files).toEqual(["src/a.ts", "src/b.ts"]);
    const none = readOf(read(init([{ message: "human" }])));
    expect(reconcileAiProvenance(["src/c.ts"], none)).toEqual({ files: ["src/c.ts"], vitalsFiles: 1, historyFiles: 0, both: 0 });
    // A history that was not read adds nothing and subtracts nothing.
    const unread = read(scratch());
    expect(reconcileAiProvenance(["src/c.ts"], unread)).toEqual({ files: ["src/c.ts"], vitalsFiles: 1, historyFiles: 0, both: 0 });
  });

  it("states both sources in every outcome's row", () => {
    const history = readOf(read(init([{ files: { "src/a.ts": "a\n" }, message: `ai\n\n${CLAUDE_TRAILER}` }])));
    for (const result of [history, read(scratch())]) {
      const row = aiAuthorshipFinding(result, reconcileAiProvenance(["src/a.ts", "src/z.ts"], result));
      expect(row.evidence).toContain("Reconciled with the Vitals hook log: 2 file(s) from the hook log");
      expect(row.evidence).toContain("neither source overrides the other");
    }
  });
});

describe("a file is AI-authored by its attributed share of the churn window (166-R1-2)", () => {
  const OLD = "2023-03-01T00:00:00Z";
  const recent = (daysAgo: number): string => new Date(Date.now() - daysAgo * 86_400_000).toISOString();
  const edit = (path: string, n: number, message: string, daysAgo: number): Step => ({ files: { [path]: `export const x = ${n};\n` }, message, date: recent(daysAgo) });

  it("does not flag a file one attributed commit created long ago and twelve human commits changed since (the calibration negative's shape)", () => {
    const steps: Step[] = [{ files: { "src/hot.ts": "export const x = 0;\n" }, message: `Generate\n\n${CLAUDE_TRAILER}`, date: OLD }];
    for (let i = 1; i <= 12; i++) steps.push(edit("src/hot.ts", i, `Human change ${i}`, 12 - i));
    const history = readOf(read(init(steps)));
    expect(history).toMatchObject({ attributedCommits: 1, windowCommits: 12, attributedWindowCommits: 0, files: [] });
    // The all-history count still states the attributed commit, and the row says no file reaches the threshold.
    const row = aiAuthorshipFinding(history, reconcileAiProvenance([], history));
    expect(row.title).toBe("M3 AI authorship: 1 of 13 examined commit(s) carry AI attribution");
    expect(row.evidence).toContain("0 file(s) have at least 50% of their changes in the last 90 days attributed (0 of 12 commit(s) in the last 90 days are attributed)");
  });

  it("flags a file at the threshold and not below it, with the counts", () => {
    const history = readOf(read(init([
      edit("src/half.ts", 1, `AI\n\n${CLAUDE_TRAILER}`, 5), edit("src/half.ts", 2, "Human", 4),
      edit("src/third.ts", 1, `AI\n\n${CLAUDE_TRAILER}`, 3), edit("src/third.ts", 2, "Human", 2), edit("src/third.ts", 3, "Human", 1),
      edit("src/mostly.ts", 1, `AI\n\n${CLAUDE_TRAILER}`, 6), edit("src/mostly.ts", 2, `AI\n\n${CLAUDE_TRAILER}`, 5), edit("src/mostly.ts", 3, "Human", 4),
    ])));
    expect(history.files).toEqual([{ file: "src/half.ts", attributed: 1, changes: 2 }, { file: "src/mostly.ts", attributed: 2, changes: 3 }]);
    expect(AI_SHARE_THRESHOLD).toBe(0.5);
    expect(AI_WINDOW_DAYS).toBe(90);
  });

  it("counts only the window: attributed commits older than it do not make a file AI-authored, human or not", () => {
    const history = readOf(read(init([{ files: { "src/old.ts": "x\n" }, message: `AI\n\n${CLAUDE_TRAILER}`, date: OLD }, edit("src/old.ts", 1, "Human", 1)])));
    expect(history).toMatchObject({ attributedCommits: 1, attributedWindowCommits: 0, windowCommits: 1, files: [] });
  });

  it("reads the window from the reference time it is given, so a result does not move with the clock", () => {
    const root = init([{ files: { "src/a.ts": "a\n" }, message: `AI\n\n${CLAUDE_TRAILER}`, date: "2026-01-10T00:00:00Z" }]);
    expect(readOf(read(root, { now: Date.parse("2026-02-01T00:00:00Z") })).files!.map((file) => file.file)).toEqual(["src/a.ts"]);
    expect(readOf(read(root, { now: Date.parse("2026-06-01T00:00:00Z") })).files).toEqual([]);
  });

  it("joins with the hook log by repository-root path on a folder inside a larger repository (166-R1-1)", () => {
    const root = init([
      { files: { "apps/web/src/hot.ts": "a\n", "apps/api/x.ts": "x\n" }, message: `AI\n\n${CLAUDE_TRAILER}` },
      { files: { "apps/web/src/hot.ts": "b\n" }, message: `AI again\n\n${CLAUDE_TRAILER}` },
      { files: { "apps/web/src/only-history.ts": "h\n" }, message: `AI three\n\n${CLAUDE_TRAILER}` },
    ]);
    const web = readOf(readNamed(root, join(root, "apps/web")));
    expect(web.files!.map((file) => file.file)).toEqual(["apps/web/src/hot.ts", "apps/web/src/only-history.ts"]);
    // The hook log and the report name the same file by the same path: one file, in both; the history-only file stays its own.
    expect(reconcileAiProvenance(["apps/web/src/hot.ts"], web)).toEqual({ files: ["apps/web/src/hot.ts", "apps/web/src/only-history.ts"], vitalsFiles: 1, historyFiles: 2, both: 1 });
  });
});

// The M3 calibration entries, exercised through the history source: the captured report has no hook log for these files, and the
// reader runs over fixture repositories built here (166-R1-2). M3-N-AIPROV-HUMAN: generated/schema.gen.ts is HIGH churn and one
// attributed commit long ago must not make it AI-authored; M3-P-AIPROV: core/checkout.ts is mostly attributed in the window.
describe("the calibration entries through the git-history source", () => {
  const vitals = JSON.parse(readFileSync(new URL("./__fixtures__/vitals-report.json", import.meta.url), "utf8")) as VitalsReport;
  const withoutHookLog = { ...vitals, provenance: { has_data: false } } as VitalsReport;
  const days = (n: number): string => new Date(Date.now() - n * 86_400_000).toISOString();
  const version = (path: string, n: number, message: string, daysAgo: number): Step => ({ files: { [path]: `export const v = ${n};\n` }, message, date: days(daysAgo) });

  it("clears M3-N-AIPROV-HUMAN and catches M3-P-AIPROV with the history alone, and fails both when the window and share are dropped", () => {
    const steps: Step[] = [{ files: { "generated/schema.gen.ts": "v0\n", "core/checkout.ts": "v0\n" }, message: `Generate\n\n${CLAUDE_TRAILER}`, date: "2023-03-01T00:00:00Z" }];
    for (let i = 1; i <= 12; i++) steps.push(version("generated/schema.gen.ts", i, `Human regenerate ${i}`, 20 - i));
    for (let i = 1; i <= 3; i++) steps.push(version("core/checkout.ts", i, `AI edit ${i}\n\n${CLAUDE_TRAILER}`, 10 - i));
    steps.push(version("core/checkout.ts", 4, "Human edit", 2));
    const history = readOf(read(init(steps)));
    expect(history.files).toEqual([{ file: "core/checkout.ts", attributed: 3, changes: 4 }]);
    const findings = toFactFindings(withoutHookLog, history.files);
    expect(findings.map((finding) => finding.id).filter((id) => id.startsWith("M3-AIPROV-"))).toEqual(["M3-AIPROV-core/checkout.ts"]);
    const matrix = buildCoverageMatrix(findings, m3Entries);
    expect(matrix.negativesCleared).toBe(matrix.negativesTotal);
    expect(matrix.positivesCaught).toBe(matrix.positivesTotal);
    // The first rule the round replaced: any attributed commit ever makes a file AI-authored. It flags the human-churned file.
    const everTouched = [{ file: "generated/schema.gen.ts", attributed: 1, changes: 13 }, ...history.files!];
    expect(toFactFindings(withoutHookLog, everTouched).map((finding) => finding.id)).toContain("M3-AIPROV-generated/schema.gen.ts");
  });
});

describe("the parser's own bounds are disclosed (166-S1-1)", () => {
  const mid = (size: number): string => `${"filler\n".repeat(size / 7)}\n${CLAUDE_TRAILER}\n${"filler\n".repeat(size / 7)}`;

  it("cuts a message past the per-message bound, counts it, and does not call the history read in full", () => {
    const root = init([{ message: "human" }, { message: mid(4000) }]);
    const history = read(root, { messageScanLimit: 1000 });
    // The trailer sits in the middle of the cut message: not seen, and nothing else is attributed, so nothing is claimed.
    expect(history).toMatchObject({ outcome: "not-read", cause: "scan-limit", commitsExamined: 2 });
    expect((history as { reason: string }).reason).toBe("1 commit message(s) passed the audit's scan bound (1 cut to 1000 characters, 0 not scanned past 8,000 characters in all)".replace("8,000", String(64 * 1024 * 1024)));
    expect(aiAuthorshipFinding(history, reconcileAiProvenance([], history)).coverageClass).toBe("core-not-run");
  });

  it("reads in part, and says so, when something is found but a message was cut or left unscanned", () => {
    const root = init([{ message: `ai\n\n${CLAUDE_TRAILER}` }, { message: mid(4000) }, { message: "human" }]);
    const cut = readOf(read(root, { messageScanLimit: 1000 }));
    expect(cut).toMatchObject({ complete: false, messagesCut: 1, attributedCommits: 1 });
    const row = aiAuthorshipFinding(cut, reconcileAiProvenance([], cut));
    expect(row).toMatchObject({ coverageClass: "core-not-run" });
    expect(row.evidence).toContain("read in part");
    expect(row.evidence).toContain("1 message(s) cut to 1000 characters");
    const total = readOf(read(root, { totalScanLimit: 20 }));
    expect(total.messagesUnscanned).toBeGreaterThan(0);
    expect(total.complete).toBe(false);
  });
});

// ---- Through assembleEngagementDocument ----------------------------------------------------------------------------

const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-17", commit: "x", auditor: "a", confidential: true, overallHealth: 7,
  tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};
const env = { connected: false, dynamic: false, llm: false };
const everyModuleRan = (): ModuleCoverage[] => AUDIT_MODULES.map((module) => ({ module, status: "ran" as const, detail: `ran ${module}` }));
const m3Row = (findings: Finding[], recorded: ModuleCoverage[] = everyModuleRan()) => {
  const doc = assembleEngagementDocument(recorded, env, findings, meta);
  expect(validateFindings(doc).ok).toBe(true);
  return doc.coverage!.find((row) => row.module === "M3")!;
};

describe("the three outcomes through assembleEngagementDocument", () => {
  const attributed = readOf(read(init([{ message: `ai\n\n${CLAUDE_TRAILER}` }])));
  const none = read(init([{ message: "human" }]));
  const unread = read(scratch());
  const rowOf = (history: AiAuthorshipHistory) => aiAuthorshipFinding(history, reconcileAiProvenance([], history));

  it("a read history, with or without attribution, leaves M3 ran and carries a method note; an unread one makes M3 partial and says why", () => {
    expect(m3Row([rowOf(attributed)])).toMatchObject({ status: "ran" });
    expect(m3Row([rowOf(none)])).toMatchObject({ status: "ran" });
    const partial = m3Row([rowOf(unread)]);
    expect(partial.status).toBe("partial");
    expect(partial.reason).toContain("M3-AIAUTHOR-00");
    expect(partial.notices).toEqual([expect.objectContaining({ id: "M3-AIAUTHOR-00", class: "core-not-run" })]);
  });

  it("a shallow clone leaves M3 ran with the item listed as not assessed in this run; an unreadable history makes it partial (operator ruling 2026-12-18)", () => {
    const source = init([{ message: "one" }, { message: "two" }]);
    const parent = scratch();
    git(parent, ["clone", "-q", "--depth", "1", `file://${source}`, join(parent, "c")]);
    const shallow = read(join(parent, "c"));
    const listed = m3Row([rowOf(shallow)]);
    expect(listed.status).toBe("ran");
    expect(listed.notices).toEqual([expect.objectContaining({ id: "M3-AIAUTHOR-00", class: "optional-scope" })]);
    const broken = init([{ message: "x" }]);
    git(broken, ["config", "core.worktree", scratch("harvey-ai-history-elsewhere-")]);
    expect(m3Row([rowOf(read(broken))]).status).toBe("partial");
    expect(m3Row([rowOf(unread)]).status).toBe("partial");
  });

  // Every branch, driven from the reader: found or none, over a history read full, shallow, past the commit cap, past the scan
  // bound, or not read at all. The M3 row and the availability line agree with each other and with the class, and a row for an
  // incomplete history names the shortfall and its cause beside the count.
  it("agrees in title, evidence, class and availability in every branch of both rows", () => {
    const ai = `ai\n\n${CLAUDE_TRAILER}`;
    const big = `${"filler\n".repeat(600)}\n${CLAUDE_TRAILER}\n${"filler\n".repeat(600)}`;
    const shallowOf = (source: string, depth: string): string => {
      const parent = scratch();
      git(parent, ["clone", "-q", "--depth", depth, `file://${source}`, join(parent, "c")]);
      return join(parent, "c");
    };
    const found = init([{ message: "one" }, { message: ai }, { message: "three" }]);
    const none = init([{ message: "one" }, { message: "two" }, { message: "three" }]);
    const foundBig = init([{ message: ai }, { message: big }, { message: "three" }]);
    const noneBig = init([{ message: "one" }, { message: big }, { message: "three" }]);
    const cases: Array<[string, AiAuthorshipHistory, "method-limit" | "optional-scope" | "core-not-run", "examined" | "not-assessed" | "failed"]> = [
      ["found, full", read(found), "method-limit", "examined"],
      ["none, full", read(none), "method-limit", "examined"],
      ["found, shallow", read(shallowOf(found, "2")), "optional-scope", "not-assessed"],
      ["none, shallow", read(shallowOf(none, "1")), "optional-scope", "not-assessed"],
      ["found, commit cap", read(init([{ message: "old" }, { message: "two" }, { message: ai }]), { maxCommits: 2 }), "core-not-run", "failed"],
      ["none, commit cap", read(none, { maxCommits: 2 }), "core-not-run", "failed"],
      ["found, scan bound", read(foundBig, { messageScanLimit: 500 }), "core-not-run", "failed"],
      ["none, scan bound", read(noneBig, { messageScanLimit: 500 }), "core-not-run", "failed"],
      ["not read", read(scratch()), "core-not-run", "failed"],
      // A passed bound wins over a shallow delivery (operator ruling 2026-12-18): core step not run, both named.
      ["found, shallow and commit cap", read(shallowOf(init([{ message: "old" }, { message: "two" }, { message: ai }, { message: "four" }]), "3"), { maxCommits: 2 }), "core-not-run", "failed"],
      ["none, shallow and commit cap", read(shallowOf(none, "3"), { maxCommits: 2 }), "core-not-run", "failed"],
      ["found, shallow and message bound", read(shallowOf(foundBig, "3"), { messageScanLimit: 500 }), "core-not-run", "failed"],
      ["none, shallow and message bound", read(shallowOf(noneBig, "3"), { messageScanLimit: 500 }), "core-not-run", "failed"],
      ["found, shallow and total bound", read(shallowOf(init([{ message: "one" }, { message: "two" }, { message: ai }]), "3"), { totalScanLimit: 5 }), "core-not-run", "failed"],
      ["none, shallow and total bound", read(shallowOf(none, "3"), { totalScanLimit: 5 }), "core-not-run", "failed"],
    ];
    const report = JSON.parse(readFileSync(new URL("./__fixtures__/vitals-report.json", import.meta.url), "utf8")) as VitalsReport;
    for (const [name, history, klass, status] of cases) {
      const row = aiAuthorshipFinding(history, reconcileAiProvenance([], history));
      const line = vitalsAvailability(report, undefined, false, { historyComparableFiles: 1, knowledgeCandidateFiles: 1, knowledgeFilesWithAuthorship: 1, aiFilesInWindow: 0 }, history).aiProvenance;
      expect(row.coverageClass, name).toBe(klass);
      expect(line.status, `${name}: availability line`).toBe(status);
      const text = `${row.title}\n${row.evidence}`;
      if (klass === "method-limit") expect(text, name).toMatch(/read in full/);
      if (klass === "optional-scope") expect(text, name).toMatch(/shallow clone/);
      if (klass === "core-not-run" && history.outcome === "read") expect(row.title, name).toMatch(/lower bound: /);
      if (history.outcome === "read" && history.attributedCommits > 0 && klass !== "method-limit") {
        expect(row.title, name).toMatch(/carry AI attribution \(a lower bound: .+\)$/);
        expect(line.reason, name).toMatch(/read in part \(.+\).*lower bound/);
      }
      if (history.outcome === "not-read") expect(row.evidence, name).toMatch(/not (read|assessed in this run)/);
      if (name.includes("shallow and")) {
        // Both the limit and the shallow delivery are named, and delivering the full history alone is not promised to resolve it.
        expect(`${row.title} ${row.evidence}`, name).toMatch(/shallow clone/);
        expect(`${row.title} ${row.evidence}`, name).toMatch(/stopped at|scan bound|reads the newest|passed the audit's scan bound/);
        expect(row.fix, name).not.toMatch(/^Deliver the full git history/);
      }
      expect(m3Row([row]).status, name).toBe(klass === "core-not-run" ? "partial" : "ran");
    }
    // The causes are named.
    const titleOf = (history: AiAuthorshipHistory) => aiAuthorshipFinding(history, reconcileAiProvenance([], history)).title;
    expect(titleOf(cases[2]![1])).toContain("a lower bound: the repository is a shallow clone, only 2 commit(s) delivered");
    expect(titleOf(cases[4]![1])).toContain("a lower bound: the read stopped at the newest 2 of 3 commits");
    expect(titleOf(cases[6]![1])).toContain("a lower bound: the message scan stopped at its bound");
  });

  it("the row text agrees with its class in every branch", () => {
    for (const history of [attributed, none, unread]) {
      const row = aiAuthorshipFinding(history, reconcileAiProvenance([], history));
      if (row.coverageClass === "core-not-run") expect(row.evidence).toMatch(/not read/);
      else expect(row.evidence).toMatch(/read in full|read in part|not assessed in this run/);
      expect(row.coverageClass).toMatch(/^(method-limit|core-not-run|optional-scope)$/);
      expect(row.title).not.toMatch(/not applicable/i);
    }
  });

  it("assembles beside other M3 rows, with the same id twice with different text, in either order and per app", () => {
    const rows = [rowOf(attributed), { ...rowOf(none), evidence: "a second row, same id, different text" }, rowOf(unread)];
    for (const order of [rows, [...rows].reverse()]) {
      expect(m3Row(order).status).toBe("partial");
      const perApp: ModuleCoverage[] = AUDIT_MODULES.flatMap((module): ModuleCoverage[] => (module === "M3" ? ["apps/web", "apps/api"].map((instance) => ({ module, status: "ran" as const, detail: "ran M3", instance })) : [{ module, status: "ran" as const, detail: `ran ${module}` }]));
      const doc = assembleEngagementDocument(perApp, env, order.map((row, index) => ({ ...row, id: `${row.id}@apps/${index === 0 ? "web" : "api"}` })), meta);
      expect(validateFindings(doc).ok).toBe(true);
    }
    expect(m3Row([rowOf(attributed), { ...rowOf(none), evidence: "different text" }]).status).toBe("ran");
  });
});
