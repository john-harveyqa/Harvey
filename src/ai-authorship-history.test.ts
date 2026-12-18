import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { AUDIT_MODULES, type ModuleCoverage } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { aiAuthorshipFinding, reconcileAiProvenance, readAiAuthorshipHistory, type AiAuthorshipHistory } from "./ai-authorship-history.js";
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
const gitEnv = (identity = HUMAN): NodeJS.ProcessEnv => ({
  PATH: process.env.PATH, HOME: home, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null",
  GIT_AUTHOR_NAME: identity.name, GIT_AUTHOR_EMAIL: identity.email, GIT_COMMITTER_NAME: identity.name, GIT_COMMITTER_EMAIL: identity.email,
});
const git = (cwd: string, args: string[], identity = HUMAN, input?: string): string =>
  execFileSync("git", ["-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "init.defaultBranch=main", ...args], { cwd, env: gitEnv(identity), encoding: "utf8", ...(input === undefined ? {} : { input }), stdio: ["pipe", "pipe", "pipe"] });

interface Step { files?: Record<string, string>; message: string; identity?: { name: string; email: string }; allowEmpty?: boolean }
const init = (steps: Step[], root = scratch()): string => {
  git(root, ["init", "-q"]);
  for (const [index, step] of steps.entries()) {
    for (const [path, text] of Object.entries(step.files ?? { [`f${index}.ts`]: `export const f${index} = ${index};\n` })) {
      mkdirSync(join(root, path, ".."), { recursive: true });
      writeFileSync(join(root, path), text);
    }
    git(root, ["add", "-A"]);
    git(root, ["commit", "-q", ...(step.allowEmpty ? ["--allow-empty"] : []), "-m", step.message], step.identity ?? HUMAN);
  }
  return root;
};
const read = (root: string, max?: number): AiAuthorshipHistory => readAiAuthorshipHistory(root, max);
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
    expect(history.files).toEqual(["src/ai.ts", "src/cursor.ts", "src/human.ts"]);
    expect(history.filesNote).toBeUndefined();
  });

  it("states the result in a row that agrees with its class: a count, the tools, the files, the limit and the reconciliation", () => {
    const history = readOf(read(init([{ files: { "src/ai.ts": "a\n" }, message: `Add ai\n\n${CLAUDE_TRAILER}` }, { message: "Human" }])));
    const row = aiAuthorshipFinding(history, reconcileAiProvenance([], history));
    expect(row).toMatchObject({ id: "M3-AIAUTHOR-00", coverageClass: "method-limit", confidence: "Confirmed" });
    expect(row.title).toBe("M3 AI authorship: 1 of 2 examined commit(s) carry AI attribution");
    expect(row.evidence).toContain("read in full; 2 commit(s) examined");
    expect(row.evidence).toContain("1 commit(s) carry AI attribution (Claude 1");
    expect(row.evidence).toContain("1 distinct file(s)");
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
    expect(row.coverageClass).toBe("core-not-run");
    expect(row.evidence).toContain("shallow clone");

    const attributed = scratch();
    git(attributed, ["clone", "-q", "--depth", "2", `file://${source}`, join(attributed, "c")]);
    const partial = readOf(read(join(attributed, "c")));
    expect(partial).toMatchObject({ shallow: true, complete: false, commitsExamined: 2, attributedCommits: 1 });
    // Found, but over a history that was not delivered whole: a lower bound over part of it, so the step is not a clean read.
    const partialRow = aiAuthorshipFinding(partial, reconcileAiProvenance([], partial));
    expect(partialRow.coverageClass).toBe("core-not-run");
    expect(partialRow.evidence).toContain("read in part");
    expect(partialRow.evidence).toContain("2 of 2 commit(s) examined (a shallow clone");
  });

  it("a history longer than the read limit is not read when nothing is found in the newest commits, and read in part when something is", () => {
    const old = init([{ message: `old\n\n${CLAUDE_TRAILER}` }, { message: "new one" }, { message: "new two" }]);
    expect(read(old, 2)).toMatchObject({ outcome: "not-read", cause: "capped", commitsExamined: 2 });
    expect((read(old, 2) as { reason: string }).reason).toBe("the history holds 3 commits and the audit reads the newest 2");
    const recent = init([{ message: "old" }, { message: "new one" }, { message: `new two\n\n${CLAUDE_TRAILER}` }]);
    expect(readOf(read(recent, 2))).toMatchObject({ complete: false, commitsExamined: 2, commitsTotal: 3, attributedCommits: 1 });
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
    expect(readOf(read(linked))).toMatchObject({ commitsExamined: 2, attributedCommits: 1, complete: true });
  });

  it("limits a folder inside a larger repository to the commits that touch it, with its files relative to the folder", () => {
    const root = init([
      { files: { "apps/web/page.ts": "w\n", "apps/api/route.ts": "r\n" }, message: "Both apps" },
      { files: { "apps/api/route.ts": "r2\n" }, message: `API only\n\n${CLAUDE_TRAILER}` },
      { files: { "apps/web/page.ts": "w2\n" }, message: "Web only" },
    ]);
    expect(readOf(read(join(root, "apps/web")))).toMatchObject({ limitedToTarget: true, commitsExamined: 2, commitsTotal: 2, attributedCommits: 0 });
    const api = readOf(read(join(root, "apps/api")));
    expect(api).toMatchObject({ limitedToTarget: true, commitsExamined: 2, attributedCommits: 1 });
    expect(api.files).toEqual(["route.ts"]);
    expect(readOf(read(root))).toMatchObject({ limitedToTarget: false, commitsExamined: 3 });
    expect(aiAuthorshipFinding(api, reconcileAiProvenance([], api)).evidence).toContain("the commits that touch this target folder");
  });

  it("reads a folder with no commit of its own as no history", () => {
    const root = init([{ files: { "a/x.ts": "x\n" }, message: "a" }]);
    mkdirSync(join(root, "b"));
    writeFileSync(join(root, "b", "y.ts"), "y\n");
    expect(read(join(root, "b"))).toMatchObject({ outcome: "not-read", cause: "no-commits", reason: "no commit in the history touches the target folder" });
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
    expect(history).toMatchObject({ commitsExamined: 4, complete: true, attributedCommits: 2 });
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
    expect(reconcileAiProvenance(["src/c.ts"], undefined).files).toEqual(["src/c.ts"]);
  });

  it("states both sources in every outcome's row", () => {
    const history = readOf(read(init([{ files: { "src/a.ts": "a\n" }, message: `ai\n\n${CLAUDE_TRAILER}` }])));
    for (const result of [history, read(scratch()), undefined]) {
      const row = aiAuthorshipFinding(result, reconcileAiProvenance(["src/a.ts", "src/z.ts"], result));
      expect(row.evidence).toContain("Reconciled with the Vitals hook log: 2 file(s) from the hook log");
      expect(row.evidence).toContain("neither source overrides the other");
    }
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

  it("the row text agrees with its class in every branch", () => {
    for (const history of [attributed, none, unread, undefined]) {
      const row = aiAuthorshipFinding(history as AiAuthorshipHistory | undefined, reconcileAiProvenance([], history));
      if (row.coverageClass === "core-not-run") expect(row.evidence).toMatch(/not read/);
      else expect(row.evidence).toMatch(/read in full|read in part/);
      expect(row.coverageClass).toMatch(/^(method-limit|core-not-run)$/);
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
