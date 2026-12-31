import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { EventEmitter } from "node:events";
import { statSafe } from "../fs-walk.js";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { Readable } from "node:stream";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";

// GitLab#2882: src/cli/review-replay.test.ts runs the CLI as a child process, which no coverage worker sees, so the weekly coverage ratchet read the
// whole entry point as never executed. The same flows run here in-process, with process.exit turned into a throw (the pattern of
// src/cli/sample-report.test.ts), and a fake `claude` first on PATH so the real --execute path runs end to end: case lookup, git worktree, spawn,
// transcript, score. The spawned rows stay: they hold what only a separate process shows (the environment a child is handed).
class Exit extends Error {
  constructor(readonly code: number) { super(`process.exit(${code})`); }
}

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const caseIds = (JSON.parse(readFileSync(join(REPO_ROOT, "src", "review-replay-cases.json"), "utf8")) as { cases: { id: string }[] }).cases.map((c) => c.id);
const scratch = mkdtempSync(join(tmpdir(), "review-replay-inprocess-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

const verdict = JSON.stringify({ verdict: "clean", findings: [], summary: "nothing blocking" });
const answer = join(scratch, "answer.jsonl");
writeFileSync(answer, `${JSON.stringify({ type: "result", subtype: "success", is_error: false, result: `\`\`\`json\n${verdict}\n\`\`\``, total_cost_usd: 0, num_turns: 1, duration_ms: 1, usage: {} })}\n`);
const KEY = "sk-ant-inprocess-0123456789abcdefghijkl";
// Each --execute row makes a git worktree of the case's head. The two negatives the rows run are pointed at the repository's first commit (one small
// file), so a run costs a fraction of a second of git work instead of a checkout of the whole tree; the rows about the commits themselves use the committed cases.
const FIRST = spawnSync("git", ["rev-list", "--max-parents=0", "HEAD"], { cwd: REPO_ROOT, encoding: "utf8" }).stdout.trim().split("\n")[0]!;
const lightCases = join(scratch, "light-cases.json");
const committed = JSON.parse(readFileSync(join(REPO_ROOT, "src", "review-replay-cases.json"), "utf8")) as { cases: { id: string }[] };
writeFileSync(lightCases, JSON.stringify({ ...committed, cases: committed.cases.map((c) => (c.id === "neg-1560-eperm-cleanup" || c.id === "neg-1507-barrier-budget" ? { ...c, base: FIRST, head: FIRST } : c)) }));
const LIGHT = ["--cases", lightCases];

/** A directory holding a fake `claude` (the shell text given) and a stand-in lsof that finds no holder, so a run's stderr does not depend on the host having lsof. */
function fakeBin(name: string, claude: string): string {
  const bin = join(scratch, `bin-${name}`);
  mkdirSync(bin, { recursive: true });
  writeFileSync(join(bin, "claude"), `#!/bin/sh\n${claude}\n`);
  writeFileSync(join(bin, "lsof"), "#!/bin/sh\nexit 1\n");
  chmodSync(join(bin, "claude"), 0o755);
  chmodSync(join(bin, "lsof"), 0o755);
  return bin;
}
/** The fake reviewer that answers one clean verdict, and echoes the model credential it was handed on stdout and stderr the way an `env` would. */
const answering = `echo "{\\"type\\":\\"user\\",\\"tool_result\\":\\"key=$ANTHROPIC_API_KEY\\"}"\necho "child env: $ANTHROPIC_API_KEY" >&2\ncat "${answer}"`;

const argv = process.argv;
const env = { ...process.env };
afterEach(() => {
  process.argv = argv;
  for (const name of Object.keys(process.env)) if (!(name in env)) delete process.env[name];
  Object.assign(process.env, env);
  vi.restoreAllMocks();
  vi.doUnmock("../escape-rate.js");
  vi.doUnmock("../rate-limit-retry.js");
  vi.doUnmock("../path-holders.js");
  vi.doUnmock("../process-group-signal.js");
  vi.doUnmock("node:child_process");
});

/** Runs the CLI once with `args`; `bin` goes first on PATH, `setup` registers module mocks before the CLI is loaded. */
async function run(args: string[], options: { bin?: string; env?: Record<string, string>; setup?: () => void } = {}): Promise<{ code: number; out: string; err: string }> {
  vi.resetModules();
  options.setup?.();
  const out: string[] = [];
  const err: string[] = [];
  vi.spyOn(console, "log").mockImplementation((...parts: unknown[]) => { out.push(parts.join(" ")); });
  vi.spyOn(console, "error").mockImplementation((...parts: unknown[]) => { err.push(parts.join(" ")); });
  vi.spyOn(process, "exit").mockImplementation(((code?: number) => { throw new Exit(code ?? 0); }) as never);
  if (options.bin) process.env.PATH = `${options.bin}:${env.PATH ?? ""}`;
  Object.assign(process.env, options.env ?? {});
  process.argv = [process.execPath, "src/cli/review-replay.ts", ...args];
  let code = 0;
  try {
    await import("./review-replay.js");
  } catch (error) {
    if (!(error instanceof Exit)) throw error;
    code = error.code;
  }
  return { code, out: out.join("\n"), err: err.join("\n") };
}

describe("review-replay: listing and reading the case set in-process (GitLab#2882)", () => {
  it("lists every case with its baseline, and exits 0 by running off the end", async () => {
    const r = await run([]);
    expect(r.code).toBe(0);
    const lines = r.out.split("\n");
    expect(lines).toHaveLength(caseIds.length);
    expect(lines[0]).toMatch(new RegExp(`^${caseIds[0]}  (positive|negative) (defect|security|acceptance)  #\\d+`));
    expect(lines.find((l) => l.startsWith("1711-redaction-narrowing  "))).toContain("baseline: caught (2026-11-16; NOT COMPARABLE with a run under the current brief:");
  });

  it("prints the selected cases as JSON with --json, and only the cases recorded for --reviewer without --case", async () => {
    const json = await run(["--json", "--case", "1938-tracer-node-options"]);
    expect((JSON.parse(json.out) as { id: string }[]).map((c) => c.id)).toEqual(["1938-tracer-node-options"]);
    const acceptance = await run(["--reviewer", "acceptance"]);
    expect(acceptance.out.split("\n").length).toBeGreaterThan(0);
    for (const line of acceptance.out.split("\n")) expect(line).toMatch(/ acceptance {2}#\d+/);
  });

  it("prints each brief with --dry-run, naming the profiles that cite the case, and reads the profiles from a git ref with --profiles-ref", async () => {
    const r = await run(["--dry-run", "--case", "1711-redaction-narrowing"]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("=== 1711-redaction-narrowing (positive, security): claude -p <brief> --agent replay-security-reviewer --model ");
    expect(r.out).toContain("<checkout>");
    expect(r.out).toContain("(cited by the profiles under test:");
    const replayed = await run(["--dry-run", "--case", "807-library-only-round-trip"]);
    expect(replayed.out).toContain("=== 807-library-only-round-trip (positive, acceptance)");
    expect(replayed.out).toContain("<replay commit>");
    const fromRef = await run(["--dry-run", "--case", "neg-1560-eperm-cleanup", "--profiles-ref", "HEAD"]);
    expect(fromRef.code).toBe(0);
    expect(fromRef.out).toContain("=== neg-1560-eperm-cleanup (negative, defect): claude -p <brief> --agent replay-defect-reviewer");
  });
});

describe("review-replay: what it refuses, in-process (GitLab#2882)", () => {
  it.each([
    ["an unknown flag", ["--bogus"], 2, ""],
    ["an unknown case", ["--case", "no-such-case"], 2, "no such case: no-such-case; known: "],
    ["--reviewer naming a reviewer that does not exist", ["--case", "neg-1560-eperm-cleanup", "--reviewer", "nobody"], 2, "no such reviewer: nobody"],
    ["both --profiles and --profiles-ref", ["--dry-run", "--profiles", ".", "--profiles-ref", "HEAD"], 2, "pass --profiles or --profiles-ref, not both"],
    ["a --profiles-ref that is an option", ["--dry-run", "--profiles-ref", "-x"], 2, "--profiles-ref: not a git ref: -x"],
    ["a --profiles directory with no profiles", ["--dry-run", "--profiles", tmpdir()], 2, "could not read the reviewer profiles under test from "],
    ["a --group-wait-ms that is not positive", ["--group-wait-ms", "0"], 2, "--group-wait-ms: not a positive number: 0"],
    ["--case with no value after it", ["--case"], 2, "Value flag given no value: --case"],
    ["a --profiles-ref that git cannot show", ["--dry-run", "--profiles-ref", "no-such-ref-for-review-replay"], 2, "git show failed (128)"],
    ["--execute with no --case", ["--execute"], 2, "--execute needs at least one --case"],
    ["--escapes with a --since that is not a date", ["--escapes", "--since", "someday"], 2, "--since: not a date: someday"],
    ["--rescore of a directory with no transcript", ["--rescore", tmpdir(), "--case", "neg-1560-eperm-cleanup"], 1, "no <case id>.stream.jsonl for the selected cases in "],
  ])("exits %s", async (_label, args, code, message) => {
    const r = await run(args);
    expect({ code: r.code, said: r.err.includes(message) }).toEqual({ code, said: true });
  });

  it("exits 2 naming a case file that does not pass its own checks", async () => {
    const bad = join(scratch, "bad-cases.json");
    writeFileSync(bad, JSON.stringify({ schemaVersion: 2, escapesSince: "2026-01-01T00:00:00Z", cases: [] }));
    const r = await run(["--cases", bad]);
    expect(r.code).toBe(2);
    expect(r.err).toContain(`invalid case set ${bad}: schemaVersion: expected 1`);
    expect(r.err).toContain(`invalid case set ${bad}: cases: expected a non-empty array`);
  });
});

describe("review-replay --rescore in-process (GitLab#2882)", () => {
  it("scores a saved transcript and writes a rescored file beside it, and exits 1 when the transcript holds no verdict", async () => {
    const dir = mkdtempSync(join(scratch, "rescore-"));
    writeFileSync(join(dir, "neg-1560-eperm-cleanup.stream.jsonl"), readFileSync(answer, "utf8"));
    const ok = await run(["--rescore", dir, "--case", "neg-1560-eperm-cleanup"]);
    expect(ok.code).toBe(0);
    expect(ok.out).toContain("neg-1560-eperm-cleanup defect negative: CLEAN");
    expect(JSON.parse(readFileSync(join(dir, "neg-1560-eperm-cleanup.rescored.json"), "utf8")).score).toMatchObject({ outcome: "clean" });
    // A saved line that opens like JSON and is not one is skipped, and a case run under another reviewer is saved under that reviewer's name.
    writeFileSync(join(dir, "neg-1560-eperm-cleanup.stream.jsonl"), `{broken\n${readFileSync(answer, "utf8")}`);
    expect((await run(["--rescore", dir, "--case", "neg-1560-eperm-cleanup"])).out).toContain("neg-1560-eperm-cleanup defect negative: CLEAN");
    const acceptanceVerdict = JSON.stringify({ issues: [{ number: 1, criteria: [{ index: 1, verdict: "met" }] }] });
    writeFileSync(join(dir, "neg-1560-eperm-cleanup.acceptance.stream.jsonl"), `${JSON.stringify({ type: "result", subtype: "success", is_error: false, result: `\`\`\`json\n${acceptanceVerdict}\n\`\`\`` })}\n`);
    const other = await run(["--rescore", dir, "--case", "neg-1560-eperm-cleanup", "--reviewer", "acceptance"]);
    expect(other.out).toContain("neg-1560-eperm-cleanup acceptance negative: CLEAN");
    expect(existsSync(join(dir, "neg-1560-eperm-cleanup.acceptance.rescored.json"))).toBe(true);
    writeFileSync(join(dir, "neg-1560-eperm-cleanup.stream.jsonl"), `${JSON.stringify({ type: "result", subtype: "error_max_turns", is_error: true, result: "ran out of turns" })}\n`);
    const bad = await run(["--rescore", dir, "--case", "neg-1560-eperm-cleanup"]);
    expect(bad.code).toBe(1);
    expect(bad.out).toContain("neg-1560-eperm-cleanup defect negative: ERROR");
    expect(bad.out).toContain("error_max_turns");
  });
});

describe("review-replay --escapes in-process (GitLab#2882)", () => {
  /**
   * The escape reader answers what the test gives it, and asks the CLI's own glab wrapper once. `glab` itself is answered here:
   * each recording issue asked for by iid is closed, and every other listing is empty.
   */
  const escapes = (traced: unknown[] | Error | string, rateLimited = false, pacing?: { reads: number; slept: number[]; calls: number }) => (): void => {
    let glabCalls = 0;
    vi.doMock("../rate-limit-retry.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../rate-limit-retry.js")>()), blockingSleep: (seconds: number) => { pacing?.slept.push(seconds); } }));
    vi.doMock("node:child_process", async (importOriginal) => {
      const actual = await importOriginal<typeof import("node:child_process")>();
      const execFileSync = ((command: string, ...rest: unknown[]) => {
        if (command !== "glab") return (actual.execFileSync as (...a: unknown[]) => unknown)(command, ...rest);
        if (rateLimited && glabCalls++ === 0) throw new Error("glab: HTTP 429");
        if (pacing) pacing.calls++;
        const path = (rest[0] as string[])[1]!;
        return JSON.stringify([...path.matchAll(/iids\[\]=(\d+)/g)].map((m) => ({ iid: Number(m[1]), state: "closed", confidential: false, labels: [], description: "" })));
      }) as typeof actual.execFileSync;
      return { ...actual, execFileSync };
    });
    vi.doMock("../escape-rate.js", async (importOriginal) => ({
      ...(await importOriginal<typeof import("../escape-rate.js")>()),
      readBugIssues: (deps: { api: (path: string) => unknown }) => {
        for (let i = 0; i < (pacing?.reads ?? 1); i++) expect(deps.api("projects/1/issues")).toEqual([]);
        if (traced instanceof Error || typeof traced === "string") throw traced;
        return { bugs: [], mrMerged: new Map(), prMerged: new Map(), mergedAt: new Map() };
      },
      summarizeBugs: () => ({ tracedIssues: traced }),
    }));
  };

  it("lists the traced escapes and the ones with no case, naming a merge request or a pull request, and exits 1 for a missing case", async () => {
    const r = await run(["--escapes", "--since", "2026-01-01T00:00:00Z"], { setup: escapes([{ iid: 999999, mr: 5, pr: null }, { iid: 999998, mr: null, pr: 7 }, { iid: 1938, mr: null, pr: 77 }]) });
    expect(r.code).toBe(1);
    expect(r.out).toContain("traced escapes since 2026-01-01T00:00:00.000Z: 3 (#999999 !5, #999998 PR #7, #1938 PR #77); without a replay case: 2");
    expect(r.out).toContain("#999999 introduced by !5 (no positive case): add a positive case to ");
    expect(r.out).toContain("#999998 introduced by PR #7 (no positive case)");
  });

  it("prints JSON with --json, and exits 0 when every traced escape has a case", async () => {
    const covered = await run(["--escapes", "--json"], { setup: escapes([{ iid: 1938, mr: null, pr: 77 }]) });
    expect(covered.code).toBe(0);
    expect(JSON.parse(covered.out)).toMatchObject({ traced: [{ iid: 1938 }], missing: [] });
    const missing = await run(["--escapes", "--json"], { setup: escapes([{ iid: 999999, mr: 5, pr: null }]) });
    expect(missing.code).toBe(1);
    expect((JSON.parse(missing.out) as { missing: { iid: number }[] }).missing.map((m) => m.iid)).toEqual([999999]);
  });

  it("reports nothing and exits 1 when GitLab or GitHub cannot be read", async () => {
    const r = await run(["--escapes"], { setup: escapes(new Error("glab: HTTP 500")) });
    expect(r.code).toBe(1);
    expect(r.err).toContain("review-replay --escapes: could not read GitLab or GitHub, so nothing is reported: glab: HTTP 500");
    expect(r.out).toBe("");
    const plain = await run(["--escapes"], { setup: escapes("plain refusal") });
    expect(plain.err).toContain("so nothing is reported: plain refusal");
  });

  it("spaces its GitLab reads under the account's request limit (GitLab#3507)", async () => {
    const pacing = { reads: 3, slept: [] as number[], calls: 0 };
    expect((await run(["--escapes"], { setup: escapes([], false, pacing) })).code).toBe(0);
    // The withheld check reads through the same reader, after the escape reader, so every read but the first is spaced.
    expect(pacing.calls).toBeGreaterThan(pacing.reads);
    expect(pacing.slept).toHaveLength(pacing.calls - 1);
    for (const seconds of pacing.slept) expect(seconds).toBeGreaterThan(0.5);
  });

  it("backs off and reads again when GitLab answers HTTP 429, and says so", async () => {
    const r = await run(["--escapes"], { setup: escapes([], true) });
    expect(r.code).toBe(0);
    expect(r.err).toContain("review-replay --escapes: GitLab answered 429 (rate limit); retrying in 1 s");
    expect(r.out).toContain("traced escapes since ");
    expect(r.out).toContain("without a replay case: 0");
  });
});

describe("review-replay: the withheld check in-process (GitLab#3526)", () => {
  /** `HEAD` holds case 1938 word for word; under a ref that does not exist every entry reads as new. */
  const UNPUBLISHED = ["--published-ref", "no-such-ref-for-review-replay"];
  const glabAnswering = (open: Record<number, { labels?: string[]; description?: string; note?: string } | Error | "absent">) => (): void => {
    // The reader spaces its requests; no test here waits for that.
    vi.doMock("../rate-limit-retry.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../rate-limit-retry.js")>()), blockingSleep: () => undefined }));
    vi.doMock("node:child_process", async (importOriginal) => {
      const actual = await importOriginal<typeof import("node:child_process")>();
      const execFileSync = ((command: string, args: string[]) => {
        expect(command).toBe("glab");
        const path = args[1]!;
        const notesOf = /issues\/(\d+)\/notes/.exec(path);
        if (notesOf) {
          const row = open[Number(notesOf[1])] as { note?: string } | undefined;
          return JSON.stringify(row?.note ? [{ body: row.note, system: false }] : []);
        }
        return JSON.stringify([...path.matchAll(/iids\[\]=(\d+)/g)].flatMap((m) => {
          const row = open[Number(m[1])];
          if (row instanceof Error) throw row;
          if (row === "absent") return [];
          return [{ iid: Number(m[1]), state: row ? "opened" : "closed", confidential: false, labels: row?.labels ?? [], description: row?.description ?? "" }];
        }));
      }) as typeof actual.execFileSync;
      return { ...actual, execFileSync };
    });
  };
  const noTracedEscapes = (open: Record<number, { labels?: string[] }>) => (): void => {
    glabAnswering(open)();
    vi.doMock("../escape-rate.js", async (importOriginal) => ({
      ...(await importOriginal<typeof import("../escape-rate.js")>()),
      readBugIssues: () => ({ bugs: [], mrMerged: new Map(), prMerged: new Map(), mergedAt: new Map() }),
      summarizeBugs: () => ({ tracedIssues: [] }),
    }));
  };

  it("fails --escapes on a new case for an open security issue even when every traced escape has a case", async () => {
    const r = await run(["--escapes", ...UNPUBLISHED], { setup: noTracedEscapes({ 1938: { labels: ["security"] } }) });
    expect(r.out).toContain("without a replay case: 0");
    expect(r.err).toContain("withheld check, refused: case 1938-tracer-node-options: #1938 is open and labelled security");
    expect(r.code).toBe(1);
  });

  it("lists an entry the published ref already holds, and does not fail on it", async () => {
    const r = await run(["--withheld", "all", "--published-ref", "HEAD"], { setup: glabAnswering({ 1938: { labels: ["security"] } }) });
    expect(r.err).toContain("withheld check, already on HEAD and left as it is: case 1938-tracer-node-options: #1938 is open and labelled security");
    expect(r.err).not.toContain("refused: case");
    expect(r.code).toBe(0);
  });

  it("refuses an open issue whose note asks for its detail to be withheld", async () => {
    const r = await run(["--withheld", "all", ...UNPUBLISHED], { setup: glabAnswering({ 1938: { note: "Keep this detail off\nGitHub until the fix is merged." } }) });
    expect(r.err).toContain("case 1938-tracer-node-options: #1938 is open and asks for its detail to be withheld");
    expect(r.code).toBe(1);
  });

  it("fails, and says which, when GitLab does not return an issue or cannot be read", async () => {
    const absent = await run(["--withheld", "all", ...UNPUBLISHED], { setup: glabAnswering({ 1938: "absent" }) });
    expect(absent.err).toContain("GitLab did not return #1938, so their entries are not known to be publishable");
    expect(absent.code).toBe(1);
    const down = await run(["--withheld", "all", ...UNPUBLISHED], { setup: glabAnswering({ 1938: new Error("glab: HTTP 500") }) });
    expect(down.err).toContain("withheld check: could not read GitLab, so no case is known to be publishable: Command failed: glab api projects/:id/issues?");
    expect(down.err).toContain("glab: HTTP 500");
    expect(down.code).toBe(1);
  });

  it("refuses a new case whose text names a withheld issue other than its own", async () => {
    const cases = JSON.parse(readFileSync(join(REPO_ROOT, "src", "review-replay-cases.json"), "utf8")) as { cases: { issue: number; provenance: string }[] };
    cases.cases.find((c) => c.issue === 1938)!.provenance += " Left, and filed apart: GitLab#900001.";
    const file = join(scratch, "names-another.json");
    writeFileSync(file, JSON.stringify(cases));
    const r = await run(["--withheld", "all", "--cases", file, "--published-ref", "HEAD"], { setup: glabAnswering({ 900001: { labels: ["security"] } }) });
    expect(r.err).toContain("case 1938-tracer-node-options: its text names #900001, which is open and labelled security");
    expect(r.code).toBe(1);
  });

  it("answers for named issues before a case is authored", async () => {
    const r = await run(["--withheld", "11", "--withheld", "12", "--withheld", "13"], { setup: glabAnswering({ 11: { labels: ["security"] }, 13: "absent" }) });
    expect(r.out.split("\n")).toEqual([
      "#11: open and labelled security; author no case, add an escapeExclusions entry that names no introducing change and no defect detail",
      "#12: a case may be authored",
      "#13: GitLab did not return it, so author no case",
    ]);
    expect(r.code).toBe(1);
    expect((await run(["--withheld", "12"], { setup: glabAnswering({}) })).code).toBe(0);
    const down = await run(["--withheld", "11"], { setup: glabAnswering({ 11: new Error("glab: HTTP 500") }) });
    expect({ code: down.code, said: down.err.includes("so author no case") }).toEqual({ code: 1, said: true });
  });

  // GitLab#4064: the number form used to answer about the numbers alone, leaving new case text unread.
  it("also reads new case text when asked about issue numbers, and fails on a planted reference", async () => {
    const cases = JSON.parse(readFileSync(join(REPO_ROOT, "src", "review-replay-cases.json"), "utf8")) as { cases: { issue: number; intent: string }[] };
    cases.cases.find((c) => c.issue === 1938)!.intent += " Leaves GitLab #900001.";
    const file = join(scratch, "planted-intent.json");
    writeFileSync(file, JSON.stringify(cases));
    const r = await run(["--withheld", "12", "--cases", file, "--published-ref", "HEAD"], { setup: glabAnswering({ 900001: { labels: ["security"] } }) });
    expect(r.out).toContain("#12: a case may be authored");
    expect(r.err).toContain("case 1938-tracer-node-options: its text names #900001, which is open and labelled security");
    expect(r.code).toBe(1);
  });

  // GitLab#4064: a checkout behind main holds entries main has since edited, and they are public already.
  it("does not fail the number form for an entry only the checkout's fork point still holds", async () => {
    const held = readFileSync(join(REPO_ROOT, "src", "review-replay-cases.json"), "utf8");
    const moved = JSON.parse(held) as { cases: { issue: number; intent: string }[] };
    moved.cases.find((c) => c.issue === 1938)!.intent += " Edited on main since.";
    const file = join(scratch, "behind-main.json");
    writeFileSync(file, held);
    const fork = "f".repeat(40);
    const r = await run(["--withheld", "12", "--cases", file, "--published-ref", "moved-main"], {
      setup: () => {
        glabAnswering({ 1938: { labels: ["security"] } })();
        vi.doMock("node:child_process", async (importOriginal) => {
          const actual = await importOriginal<typeof import("node:child_process")>();
          const answers: Record<string, string> = { "merge-base": fork, "ls-tree": "100644 blob x", [`show ${fork}:src/review-replay-cases.json`]: held, "show moved-main:src/review-replay-cases.json": JSON.stringify(moved) };
          const spawnSync = ((command: string, args: string[]) => ({ status: 0, stdout: answers[`${args[0]} ${args[1]}`] ?? answers[args[0]!] ?? "", stderr: "", command })) as unknown as typeof actual.spawnSync;
          const execFileSync = ((_c: string, args: string[]) => JSON.stringify([...args[1]!.matchAll(/iids\[\]=(\d+)/g)].map((m) => ({ iid: Number(m[1]), state: "opened", confidential: false, labels: m[1] === "1938" ? ["security"] : [], description: "" })))) as typeof actual.execFileSync;
          return { ...actual, spawnSync, execFileSync };
        });
      },
    });
    expect(r.err).toContain("new or edited case text: 0 refused");
    expect(r.code).toBe(0);
  });

  it.each([
    ["a --withheld value that is no issue", ["--withheld", "abc"], "--withheld: `all`, or GitLab issue numbers"],
    ["a --published-ref that is an option", ["--withheld", "all", "--published-ref", "-x"], "--published-ref: not a git ref: -x"],
  ])("exits 2 on %s", async (_label, args, message) => {
    const r = await run(args);
    expect({ code: r.code, said: r.err.includes(message) }).toEqual({ code: 2, said: true });
  });
});

describe("review-replay --execute in-process, through a fake reviewer (GitLab#2882)", () => {
  const ID = "neg-1560-eperm-cleanup";
  const OTHER = "neg-1507-barrier-budget";

  it("runs a case end to end: scores it, saves the evidence owner-only, and keeps the child's model credential out of what it saves", async () => {
    const out = join(scratch, "out-happy");
    const r = await run([...LIGHT, "--execute", "--case", ID, "--out", out, "--timeout-min", "1"], { bin: fakeBin("happy", answering), env: { ANTHROPIC_API_KEY: KEY } });
    expect({ code: r.code, err: r.err }).toEqual({ code: 0, err: "" });
    expect(r.out).toContain(`running ${ID} (defect) ...`);
    expect(r.out).toContain(`${ID} defect negative: CLEAN`);
    expect(r.out).toContain(`transcripts and scores: ${out}`);
    const stream = readFileSync(join(out, `${ID}.stream.jsonl`), "utf8");
    expect(stream).toContain("[REDACTED]");
    expect(stream).not.toContain(KEY);
    expect(readFileSync(join(out, `${ID}.stderr.txt`), "utf8")).not.toContain(KEY);
    expect(readFileSync(join(out, `${ID}.score.json`), "utf8")).toContain('"outcome": "clean"');
    expect(JSON.parse(readFileSync(join(out, "summary.json"), "utf8"))).toHaveLength(1);
    expect(((statSafe(join(out, "summary.json"))?.mode ?? 0) & 0o777).toString(8)).toBe("600");
    expect(((statSafe(out)?.mode ?? 0) & 0o777).toString(8)).toBe("700");
  });

  it("scores a case as an error and exits 1 when the reviewer cannot be started", async () => {
    // The stand-in child has no pid and fails to start, as a missing or unrunnable `claude` does; the other children (git, lsof) are real.
    const failsToStart = (failure: unknown) => (): void => {
      vi.doMock("node:child_process", async (importOriginal) => {
        const actual = await importOriginal<typeof import("node:child_process")>();
        const spawn = ((command: string, ...rest: unknown[]) => {
          if (command !== "claude") return (actual.spawn as (...a: unknown[]) => unknown)(command, ...rest);
          const child = Object.assign(new EventEmitter(), { stdout: new Readable({ read() { /* no output */ } }), stderr: new Readable({ read() { /* no output */ } }), pid: undefined });
          setImmediate(() => child.emit("error", failure));
          return child;
        }) as typeof actual.spawn;
        return { ...actual, spawn };
      });
    };
    const out = join(scratch, "out-spawn-error");
    const r = await run([...LIGHT, "--execute", "--case", ID, "--out", out], { bin: fakeBin("spawn-error", answering), setup: failsToStart(Object.assign(new Error("spawn claude ENOENT"), { code: "ENOENT" })) });
    expect(r.code).toBe(1);
    expect(r.out).toContain(`${ID} defect negative: ERROR (spawn claude ENOENT)`);
    expect(JSON.parse(readFileSync(join(out, `${ID}.score.json`), "utf8")).score).toMatchObject({ outcome: "error", note: "spawn claude ENOENT" });
    const plain = await run([...LIGHT, "--execute", "--case", ID, "--out", join(scratch, "out-spawn-plain")], { bin: fakeBin("spawn-plain", answering), setup: failsToStart("not an Error object") });
    expect(plain.out).toContain(`${ID} defect negative: ERROR (not an Error object)`);
  });

  it("ends a reviewer that outlives --timeout-min, scores it as an error that says it timed out, and exits 1", async () => {
    const r = await run([...LIGHT, "--execute", "--case", ID, "--out", join(scratch, "out-timeout"), "--timeout-min", "0.002"], { bin: fakeBin("timeout", "exec sleep 30") });
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/ERROR \(no parseable JSON verdict; exit (null|\d+), timed out\)/);
  });

  it("stops after the current case on a forwarded SIGTERM, ends that reviewer's group, and exits 1 without starting the next case", async () => {
    const marker = join(scratch, "signal-started");
    const handlers: (() => void)[] = [];
    const realOn = process.on.bind(process);
    vi.spyOn(process, "on").mockImplementation(((event: string, handler: () => void) => {
      if (event === "SIGTERM") handlers.push(handler);
      return realOn(event as NodeJS.Signals, handler);
    }) as never);
    const running = run([...LIGHT, "--execute", "--case", ID, "--case", OTHER, "--out", join(scratch, "out-signal"), "--timeout-min", "1"], { bin: fakeBin("signal", `: > "${marker}"\nexec sleep 30`) });
    for (let waited = 0; !existsSync(marker) && waited < 400; waited++) await new Promise((done) => setTimeout(done, 50));
    expect(existsSync(marker)).toBe(true);
    // The case's own stop handler (held through the survivor wait, GitLab#2893) and the reviewer's forwarding handler.
    expect(handlers).toHaveLength(2);
    for (const handler of handlers) handler();
    const r = await running;
    const [first, second] = caseIds.filter((id) => id === ID || id === OTHER);
    expect(r.code).toBe(1);
    expect(r.err).toContain(`stopped by a signal before ${second}; no further case runs`);
    expect(r.out).toContain(`running ${first} (defect) ...`);
    expect(r.out).not.toContain(`running ${second}`);
  });

  it("names a reviewer group that still has members at the wait bound, and a group that could not be probed, and exits 1", async () => {
    const bin = fakeBin("group", answering);
    const gone = (result: () => Promise<unknown>) => (): void => {
      vi.doMock("../process-group-signal.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../process-group-signal.js")>()), waitForGroupGone: result }));
    };
    const stuck = await run([...LIGHT, "--execute", "--case", ID, "--out", join(scratch, "out-stuck"), "--group-wait-ms", "300"], { bin, setup: gone(() => Promise.resolve("timeout")) });
    expect(stuck.code).toBe(1);
    expect(stuck.err).toMatch(/reviewer process group \d+ still had members 0\.3 s after SIGKILL, sent again on every poll \(timeout\); the case goes on/);
    expect(stuck.err).toContain("reviewer process groups that still had members after the wait (named above): 1");
    const unprobed = await run([...LIGHT, "--execute", "--case", ID, "--out", join(scratch, "out-unprobed"), "--group-wait-ms", "300"], { bin, setup: gone(() => Promise.reject(new Error("probe refused"))) });
    expect(unprobed.code).toBe(1);
    expect(unprobed.err).toMatch(/\(could not be probed \(probe refused\)\)/);
    const plain = await run([...LIGHT, "--execute", "--case", ID, "--out", join(scratch, "out-plain"), "--group-wait-ms", "300"], { bin, setup: gone(() => Promise.reject("plain refusal")) });
    expect(plain.err).toMatch(/\(could not be probed \(plain refusal\)\)/);
  });

  it("goes on, and still waits for the group, when the signal to it is refused", async () => {
    const r = await run([...LIGHT, "--execute", "--case", ID, "--out", join(scratch, "out-refused")], {
      bin: fakeBin("refused", answering),
      setup: () => {
        vi.doMock("../process-group-signal.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../process-group-signal.js")>()), signalOwnedGroup: () => Promise.reject(Object.assign(new Error("kill EPERM"), { code: "EPERM" })) }));
      },
    });
    expect({ code: r.code, err: r.err }).toEqual({ code: 0, err: "" });
    expect(r.out).toContain(`${ID} defect negative: CLEAN`);
  });

  it("names the processes still holding a case directory, apart by whether they are in the reviewer's group, and does not signal them", async () => {
    const pidFile = join(scratch, "reviewer.pid");
    const bin = fakeBin("survivors", `echo $$ > "${pidFile}"\ncat "${answer}"`);
    const inside = (): { pid: number; command: string; cwd: boolean; pgid: number } => ({ pid: 11, command: "inside", cwd: true, pgid: Number(readFileSync(pidFile, "utf8")) });
    const outside = { pid: 12, command: "outside", cwd: false, pgid: 1 };
    const named = {
      inside: /pid 11 \(inside, working directory\) still hold \S+ and are in the reviewer's own process group, which the bounded kill-and-wait did not end/,
      outside: /pid 12 \(outside, open file\) still hold \S+ after its case ended \(not signalled: not in the reviewer's process group\)/,
    };
    for (const [name, holders, lines] of [["both", () => [inside(), outside], 2], ["inside", () => [inside()], 1], ["outside", () => [outside], 1]] as const) {
      const r = await run([...LIGHT, "--execute", "--case", ID, "--out", join(scratch, `out-survivors-${name}`), "--survivor-wait-ms", "300"], {
        bin,
        setup: () => {
          vi.doMock("../path-holders.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../path-holders.js")>()), holdersOf: () => ({ status: "found", holders: holders() }) }));
        },
      });
      const ids = holders().map((h) => h.pid);
      expect(r.code).toBe(1);
      expect({ inside: named.inside.test(r.err), outside: named.outside.test(r.err) }).toEqual({ inside: ids.includes(11), outside: ids.includes(12) });
      expect(r.err).toContain(`processes still running under a case directory (named above): ${lines} line(s)`);
    }
  });

  it("does not name a holder that exits by itself shortly after the case, and still names one that never exits (GitLab#2893)", async () => {
    const bin = fakeBin("survivor-wait", answering);
    const holder = { pid: 21, command: "helper", cwd: true, pgid: 1 };
    // The stand-in answers by call count, not by clock: the first reads still find the helper, a later one finds the directory free.
    const exitsAfter = (reads: number) => (): void => {
      let calls = 0;
      vi.doMock("../path-holders.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../path-holders.js")>()), holdersOf: () => (++calls > reads ? { status: "none" } : { status: "found", holders: [holder] }) }));
    };
    const exits = await run([...LIGHT, "--execute", "--case", ID, "--out", join(scratch, "out-exits"), "--survivor-wait-ms", "20000"], { bin, setup: exitsAfter(3) });
    expect({ code: exits.code, err: exits.err }).toEqual({ code: 0, err: "" });
    const stays = await run([...LIGHT, "--execute", "--case", ID, "--out", join(scratch, "out-stays"), "--survivor-wait-ms", "600"], { bin, setup: exitsAfter(Number.MAX_SAFE_INTEGER) });
    expect(stays.code).toBe(1);
    expect(stays.err).toContain("pid 21 (helper, working directory) still hold");
    expect(stays.err).toContain("processes still running under a case directory (named above): 1 line(s)");
  });

  it("keeps what an earlier read named when a later read gives no answer, and still names it at the end (GitLab#2893)", async () => {
    const bin = fakeBin("survivor-unavailable", answering);
    const holder = { pid: 31, command: "helper", cwd: true, pgid: 1 };
    // Answers by call count: `script` is the list of answers in order, and the last one repeats.
    const answers = (script: ("found" | "unavailable" | "none")[]) => (): void => {
      let calls = 0;
      vi.doMock("../path-holders.js", async (importOriginal) => ({
        ...(await importOriginal<typeof import("../path-holders.js")>()),
        holdersOf: () => {
          const a = script[Math.min(calls++, script.length - 1)]!;
          return a === "found" ? { status: "found", holders: [holder] } : a === "none" ? { status: "none" } : { status: "unavailable", reason: "lsof did not run: ETIMEDOUT" };
        },
      }));
    };
    // The loop always makes one re-read after a first 'found' (the deadline is checked before the sleep, not before the read), so 'unavailable' from the second read on needs no later read to land inside the bound.
    const lost = await run([...LIGHT, "--execute", "--case", ID, "--out", join(scratch, "out-lost"), "--survivor-wait-ms", "600"], { bin, setup: answers(["found", "unavailable"]) });
    expect(lost.code).toBe(1);
    expect(lost.err).toContain("pid 31 (helper, working directory) still hold");
    expect(lost.err).toContain("gave no answer (lsof did not run: ETIMEDOUT)");
    expect(lost.err).not.toContain("survivor check not run");
    const recovered = await run([...LIGHT, "--execute", "--case", ID, "--out", join(scratch, "out-recovered"), "--survivor-wait-ms", "20000"], { bin, setup: answers(["found", "unavailable", "none"]) });
    expect({ code: recovered.code, err: recovered.err }).toEqual({ code: 0, err: "" });
  });

  it("ends the survivor wait on a forwarded signal, removes the worktree and directory, and exits 1 (GitLab#2893)", async () => {
    const marker = join(scratch, "wait-started");
    const handlers: (() => void)[] = [];
    const realOn = process.on.bind(process);
    vi.spyOn(process, "on").mockImplementation(((event: string, handler: () => void) => {
      if (event === "SIGTERM") handlers.push(handler);
      return realOn(event as NodeJS.Signals, handler);
    }) as never);
    // The wait is 60 s and the row's own timeout is shorter, so a wait that ignored the signal fails the row by timing out.
    const running = run([...LIGHT, "--execute", "--case", ID, "--out", join(scratch, "out-wait-signal"), "--survivor-wait-ms", "60000"], {
      bin: fakeBin("wait-signal", answering),
      setup: () => {
        let calls = 0;
        vi.doMock("../path-holders.js", async (importOriginal) => ({
          ...(await importOriginal<typeof import("../path-holders.js")>()),
          holdersOf: () => {
            if (++calls === 2) writeFileSync(marker, "");
            return { status: "found", holders: [{ pid: 41, command: "helper", cwd: true, pgid: 1 }] };
          },
        }));
      },
    });
    for (let waited = 0; !existsSync(marker) && waited < 400; waited++) await new Promise((done) => setTimeout(done, 50));
    expect(existsSync(marker)).toBe(true);
    // Only a handler still installed answers a signal: the reviewer's forwarding handler was removed when the reviewer ended.
    const live = handlers.filter((handler) => process.listeners("SIGTERM").includes(handler));
    expect(live).toHaveLength(1);
    live[0]!();
    const r = await running;
    expect(r.code).toBe(1);
    const dir = /still hold (\S+) after its case ended/.exec(r.err)?.[1];
    expect(dir).toBeDefined();
    expect(existsSync(dir!)).toBe(false);
  });

  it("says a case's survivor check did not run when lsof gave no answer, once at the end, and does not fail the run for it", async () => {
    // No --out: the evidence goes under the home directory's cache, so HOME is the scratch folder and nothing lands in a real one.
    const home = join(scratch, "home");
    mkdirSync(home);
    const r = await run([...LIGHT, "--execute", "--case", ID], {
      bin: fakeBin("no-lsof", answering),
      env: { HOME: home },
      setup: () => {
        vi.doMock("../path-holders.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../path-holders.js")>()), holdersOf: () => ({ status: "unavailable", reason: "lsof is not installed" }) }));
      },
    });
    expect(r.code).toBe(0);
    expect(r.err).toContain("survivor check not run: lsof is not installed");
    expect(r.err).toContain("survivor check not run for 1 case(s) (lsof is not installed): a process left running under a case directory would not have been named");
    expect(r.out).toContain(`transcripts and scores: ${join(home, ".cache", "claude-raw-logs", "Harvey", "review-replay")}`);
  });

  it("runs a case whose head carries a replay message on a commit built over its base, under the verifier's schema", async () => {
    const acceptance = join(scratch, "answer-acceptance.jsonl");
    const text = JSON.stringify({ issues: [{ number: 807, criteria: [{ index: 4, verdict: "met" }] }] });
    writeFileSync(acceptance, `${JSON.stringify({ type: "result", subtype: "success", is_error: false, result: `\`\`\`json\n${text}\n\`\`\``, total_cost_usd: 0, num_turns: 1, duration_ms: 1, usage: {} })}\n`);
    const out = join(scratch, "out-replay-commit");
    const r = await run(["--execute", "--case", "807-library-only-round-trip", "--out", out], { bin: fakeBin("replay-commit", `cat "${acceptance}"`) });
    expect(r.code).toBe(0);
    expect(r.out).toContain("807-library-only-round-trip acceptance positive: MISSED");
    expect(JSON.parse(readFileSync(join(out, "807-library-only-round-trip.score.json"), "utf8")).score).toMatchObject({ outcome: "missed" });
  });

  it("scores a case whose commits are not in the checkout as an error naming git's refusal, and has no worktree to remove", async () => {
    const cases = JSON.parse(readFileSync(join(REPO_ROOT, "src", "review-replay-cases.json"), "utf8")) as { cases: Record<string, unknown>[] };
    const broken = join(scratch, "unknown-commits.json");
    writeFileSync(broken, JSON.stringify({ ...cases, cases: cases.cases.map((c) => (c.id === ID ? { ...c, base: "0".repeat(40), head: "1".repeat(40) } : c)) }));
    const r = await run(["--cases", broken, "--execute", "--case", ID, "--out", join(scratch, "out-unknown")], { bin: fakeBin("unknown", answering) });
    expect(r.code).toBe(1);
    expect(r.out).toContain(`${ID} defect negative: ERROR (git cat-file failed (128)`);
    expect(r.err).not.toContain("could not remove worktree");
  });

  it("prints the error that stopped the case loop, and exits 1, when the score file cannot be written", async () => {
    const out = join(scratch, "out-eisdir");
    mkdirSync(join(out, `${ID}.score.json`), { recursive: true });
    const r = await run([...LIGHT, "--execute", "--case", ID, "--out", out], { bin: fakeBin("eisdir", answering) });
    expect(r.code).toBe(1);
    expect(r.err).toContain("review-replay --execute stopped by an error inside the case loop: EISDIR");
  });

  it.skipIf(process.getuid?.() === 0)("names a work directory it could not remove, with what holds it, scores the case anyway, and exits 1", async () => {
    const dir = join(scratch, "left");
    mkdirSync(dir, { recursive: true });
    const lockedFile = join(dir, "locked.txt");
    const workFile = join(dir, "work.txt");
    try {
      const bin = fakeBin("left", `case_dir=$(cd .. && pwd -P)\nmkdir "$case_dir/locked"\necho x > "$case_dir/locked/f"\nchmod 555 "$case_dir/locked"\necho "$case_dir/locked" > "${lockedFile}"\n(cd ../.. && pwd -P) > "${workFile}"\ncat "${answer}"`);
      const r = await run([...LIGHT, "--execute", "--case", ID, "--out", join(dir, "out")], { bin });
      expect(r.out).toContain(`${ID} defect negative: CLEAN`);
      expect(r.err).toMatch(/could not remove \S+harvey-review-replay-\S+: [^\n]*; no process of this user holds it/);
      expect(r.err).toMatch(/directories left behind \(not removed\): \S*harvey-review-replay-/);
      expect(r.code).toBe(1);
    } finally {
      try { chmodSync(readFileSync(lockedFile, "utf8").trim(), 0o755); } catch { /* not recorded */ }
      try { rmSync(readFileSync(workFile, "utf8").trim(), { recursive: true, force: true }); } catch { /* not recorded */ }
    }
  });

  // The end-of-run check reads a path it fails to look at as still there: the reviewer removes search permission from the temporary folder holding the work directory.
  it.skipIf(process.getuid?.() === 0)("still names the directory left behind when the temporary folder cannot be searched, and exits 1", async () => {
    const tmpRoot = join(scratch, "unsearchable-tmp");
    mkdirSync(tmpRoot);
    const checkoutFile = join(scratch, "unsearchable-checkout.txt");
    try {
      const r = await run([...LIGHT, "--execute", "--case", ID, "--out", join(scratch, "out-unsearchable")], { bin: fakeBin("unsearchable", `pwd -P > "${checkoutFile}"\nchmod 000 "$(cd ../../.. && pwd -P)"\ncat "${answer}"`), env: { TMPDIR: tmpRoot } });
      expect(r.out).toContain(`${ID} defect negative: CLEAN`);
      expect(r.err).toMatch(/directories left behind \(not removed\): /);
      expect(r.code).toBe(1);
    } finally {
      chmodSync(tmpRoot, 0o755);
      // The CLI's own removal failed (that is the row), so the repository still lists the checkout: remove that entry, and only that one.
      let checkout = "";
      try { checkout = readFileSync(checkoutFile, "utf8").trim(); } catch { /* the reviewer did not run */ }
      if (checkout !== "") spawnSync("git", ["worktree", "remove", "--force", checkout], { cwd: REPO_ROOT });
      rmSync(tmpRoot, { recursive: true, force: true });
    }
    const listed = spawnSync("git", ["worktree", "list", "--porcelain"], { cwd: REPO_ROOT, encoding: "utf8" }).stdout;
    expect(listed.split("\n").filter((line) => line.startsWith("worktree ") && line.includes(basename(scratch))), "worktree entries left under the test's folder").toEqual([]);
  });
});
