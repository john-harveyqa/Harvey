import "./sync-stdio.js";
// Review replay (GitLab #1923): run the current reviewer profiles over the case set in
// src/review-replay-cases.json and score caught / missed / false reports per case.
//
//   tools/harvey-tsx src/cli/review-replay.ts                      list the cases and their baseline
//   tools/harvey-tsx src/cli/review-replay.ts --dry-run [--case id]   print each brief; runs nothing
//   tools/harvey-tsx src/cli/review-replay.ts --execute --case id [--case id ...] [--out dir]
//        [--timeout-min 30] [--max-budget-usd 15] [--group-wait-ms 10000] [--survivor-wait-ms 60000] [--profiles .claude/agents | --profiles-ref origin/main]
//   tools/harvey-tsx src/cli/review-replay.ts --rescore <out dir> [--case id]   re-score saved transcripts
//   tools/harvey-tsx src/cli/review-replay.ts --escapes [--since ISO]  traced escapes with no case
//   tools/harvey-tsx src/cli/review-replay.ts --withheld all       cases that may not be published
//   tools/harvey-tsx src/cli/review-replay.ts --withheld N [--withheld M ...]  run before authoring a case for issue N
//   tools/harvey-tsx src/cli/review-replay.ts --withheld-pushed <commit> [--withheld-pushed ...]  what the push would publish
//
// --withheld (GitLab#3526, and part of --escapes) refuses replay text for an issue that is open and labelled `security`,
// confidential, or asking for its detail to be withheld (src/review-replay-withheld.ts). An entry that --published-ref (default
// origin/main) already holds word for word is listed and does not fail; an issue GitLab does not return fails.
// The issue-number form also reads each entry of --cases that main does not hold, and fails on a refused one.
// --withheld-pushed (GitLab#4064, run by tools/git-hooks/pre-push and `pnpm prepush`) reads the cases file as written by each
// commit that neither main nor a branch of origin holds, so text a later commit removes is still refused; GitLab is read only
// for an entry that neither main nor the commit's fork point from it holds, and a read that fails, or a fork point git
// does not name, refuses. The other --withheld forms count the fork point of HEAD the same way.
//
// --execute runs one headless `claude -p` reviewer per case, in a detached git worktree of the case's
// head under a temporary directory, with the profile from --profiles as the session's agent. It costs
// money and memory (a reviewer that runs a test file peaks near 1.2 GB, MR !243): run it on demand or
// from a schedule, never in a merge-request pipeline, and count it against the host's two
// test-running agents. The full stream-json transcript, the score and the run's cost are written to
// --out (default ~/.cache/claude-raw-logs/Harvey/review-replay/<timestamp>), owner-only (0600 files in a 0700 directory) with the
// child's own ANTHROPIC_* values redacted; the transcript gets no other redaction (see writeCapture), and the
// printed score lines and a score's GitLab reads are also shape-redacted.
//
// The child gets an allowlisted environment (replayEnv): no HARVEY_*, GitLab token or NODE_OPTIONS, and
// CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1 so its own ANTHROPIC_* credentials do not reach its tool subprocesses.
// Its glab finds an empty config directory unless it unsets the variable, and a score lists the GitLab
// commands the run tried (GitLab #2004; see replayEnv for what stays open).
//
// Descendants (GitLab#2850): the reviewer's own process group is killed, and then killed again on every poll of a wait of up to
// GROUP_WAIT_MS until the kernel says no member is left (one group kill races a fork: a member forked while it is delivered survives it).
// A group that still has members when the bound is reached is a failure: it is named and the run exits 1. A process the reviewer started in
// another group (anything detached) is not signalled (decision, GitLab#2893: left to exit): the run has no proof it started it, and a
// session- or tree-wide kill could reach a re-used pid. A reviewer's shell, plugin server or scanner is often still exiting right after the
// group kill, so it is detected, not killed: after each case, `lsof +D` is re-read every SURVIVOR_POLL_MS for up to SURVIVOR_WAIT_MS, and only
// what still holds the directory at the end of that wait is named (a helper that exits by itself in time is not a survivor). `lsof +D` names the calling user's processes whose working directory or open files
// are under the case directory (pid, command NAME and process group only: never a command line, which can carry a token), and the run exits
// 1 naming them. Where lsof gives no answer (not installed, a timeout, an error) the case prints "survivor check not run: <reason>" and the
// run ends with a line saying so; that does not change the exit status, because it is a disclosure that a check did not run, not a finding.
// A directory that is not removable gets the same holder list, or the reason none can be given (another user's processes are never listed).
// The helper children (git, lsof) get helperEnv, which has none of the reviewer's ANTHROPIC_* model credentials.
//
// Exit: 0 every selected case ran and was scored (the score itself is a measurement, not a gate);
// 1 a case could not run or produced no verdict, a work directory is still on disk when the run ends (the scores are still
// written and printed, and the directories left behind are named), a reviewer process group still had members after the wait, a process
// was found running under a case directory after the case, --escapes found an escape with no case, or --withheld or --escapes found an
// entry to refuse or an issue it could not read; 2 bad flags or an invalid case set.
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { arg, assertKnownFlags } from "./args.js";
import { readBugIssues, summarizeBugs } from "../escape-rate.js";
import { GITHUB_REPO, githubApi } from "../github-read.js";
import { blockingSleep, glabJsonReader, PACE_SECONDS } from "../rate-limit-retry.js";
import { describeHolders, holdersOf } from "../path-holders.js";
import { signalOwnedGroup, waitForGroupGone } from "../process-group-signal.js";
import { redactConfiguredSecrets, redactJsonStrings, redactSecrets } from "../secret-redact.js";
import { agentDefinition, asReviewer, briefFor, citations, escapesWithoutCase, extractVerdict, formatScores, gitlabReads, keptCredentialForms, parseCaseSet, REVIEWERS, replayEnv, runCost, scoreCase, type CaseScore, type ReplayCase } from "../review-replay.js";
import { checkNewText, readIssueStatuses, recordingIssues, withheldEntries } from "../review-replay-withheld.js";

const FLAGS = ["--cases", "--profiles", "--profiles-ref", "--reviewer", "--case", "--dry-run", "--execute", "--escapes", "--rescore", "--since", "--out", "--timeout-min", "--max-budget-usd", "--group-wait-ms", "--survivor-wait-ms", "--json", "--withheld", "--withheld-pushed", "--published-ref"] as const;
assertKnownFlags(FLAGS, process.argv.slice(2), { repeatable: ["--case", "--withheld", "--withheld-pushed"] });

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const casesPath = resolve(arg("--cases") ?? join(ROOT, "src", "review-replay-cases.json"));
const { set, errors } = parseCaseSet(readFileSync(casesPath, "utf8"));
if (errors.length) { for (const e of errors) console.error(`invalid case set ${casesPath}: ${e}`); process.exit(2); }

const wanted = process.argv.flatMap((a, i) => (a === "--case" ? [process.argv[i + 1] ?? ""] : []));
const unknownCase = wanted.filter((id) => !set.cases.some((c) => c.id === id));
if (unknownCase.length) { console.error(`no such case: ${unknownCase.join(", ")}; known: ${set.cases.map((c) => c.id).join(", ")}`); process.exit(2); }
const reviewerFlag = arg("--reviewer");
/** With --reviewer, each case runs under that reviewer: a named case must be recorded as clean for it, and with no --case only such cases are selected. */
let selected: ReplayCase[] = [];
try {
  selected = (wanted.length ? set.cases.filter((c) => wanted.includes(c.id)) : set.cases)
    .filter((c) => wanted.length || reviewerFlag === undefined || c.reviewer === reviewerFlag || (c.alsoNegativeFor ?? []).some((r) => r === reviewerFlag))
    .map((c) => asReviewer(c, reviewerFlag));
} catch (e) { console.error(e instanceof Error ? e.message : String(e)); process.exit(2); }
/** File stem for a case's transcript and score: the id, plus the reviewer when it is not the case's own. */
const stem = (c: ReplayCase): string => (set.cases.find((x) => x.id === c.id)?.reviewer === c.reviewer ? c.id : `${c.id}.${c.reviewer}`);

const number = (flag: string, fallback: number): number => {
  const value = Number(arg(flag) ?? fallback);
  if (!Number.isFinite(value) || value <= 0) { console.error(`${flag}: not a positive number: ${arg(flag)}`); process.exit(2); }
  return value;
};

/** The environment of a helper child (git, lsof): replayEnv's allowlist without ANTHROPIC_* and CLAUDE_*, because only the reviewer needs its model credentials. */
const helperEnv = (): NodeJS.ProcessEnv => Object.fromEntries(Object.entries(replayEnv(process.env)).filter(([name]) => !/^(ANTHROPIC_|CLAUDE_)/.test(name)));
/** lsof needs a PATH to be found and a locale, nothing else. */
const lsofEnv = (): NodeJS.ProcessEnv => Object.fromEntries(Object.entries(helperEnv()).filter(([name]) => /^(PATH|LANG|LC_ALL|LC_CTYPE)$/.test(name)));

function git(args: string[], cwd: string, extraEnv: NodeJS.ProcessEnv = {}): string {
  // `show` of the cases file is past the 1 MiB default.
  const r = spawnSync("git", args, { cwd, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, env: { ...helperEnv(), ...extraEnv } });
  if (r.status !== 0) throw new Error(`git ${args[0]} failed (${r.status}): ${(r.stderr || r.error?.message || "").trim().slice(0, 400)}`);
  return r.stdout.trim();
}


/** --escapes reads one notes page per bug issue from an account other sessions share, so it paces itself and waits out HTTP 429 (GitLab #2004, #3507). */
const glab = glabJsonReader("review-replay --escapes", { paceSeconds: PACE_SECONDS, sleep: blockingSleep });

/**
 * Evidence files are written owner-only, and the child's own kept ANTHROPIC_* values are redacted
 * from them wherever they appear (review 247-S1-1): the transcript holds every tool result verbatim,
 * and the directory sits under a world-readable ~/.cache. Only those exact configured values are
 * redacted, never redactSecrets' shape rules (review 247-R2-1). The stream is JSON lines whose
 * `result` string holds the verdict as nested JSON, and the shape rules (`password=...`, a URL's
 * `?`/`#` tail) cross string boundaries there: on the real 1711 transcripts they broke 6 to 8 lines,
 * and --rescore then read a verdict ending in `#note_N` as an ERROR. writeFileSync's mode applies only
 * on create, so an existing file is chmodded too.
 */
const keptCredentials = keptCredentialForms(process.env);
/**
 * The score lines the terminal gets: `falseReports` and `gitlabReads` quote text the reviewer wrote, which can carry a
 * GitLab token it brought, and stdout is not owner-only (GitLab #1937, review 276-S1-1). A printed line is never
 * parsed again, so the shape rules apply here, unlike in the saved stream.
 */
const printScores = (rows: Parameters<typeof formatScores>[0]): void => { for (const line of formatScores(rows)) console.log(redactSecrets(line, keptCredentials)); };
function writeOwnerOnly(path: string, text: string): void {
  writeFileSync(path, text, { mode: 0o600 });
  chmodSync(path, 0o600);
}
/** A transcript or stderr, as captured: only the kept credential values are replaced. */
const writeCapture = (path: string, text: string): void => writeOwnerOnly(path, redactConfiguredSecrets(text, keptCredentials));
/** A score file this CLI builds: its parsed string values are redacted before serializing. */
const writeScore = (path: string, value: unknown): void => writeOwnerOnly(path, JSON.stringify(redactJsonStrings(value, keptCredentials), null, 2));

/** How long a case waits for its reviewer's process group to be gone after the SIGKILL, before it says so and goes on. */
const GROUP_WAIT_MS = number("--group-wait-ms", 10_000);
/** How long after a case, in total, a holder of its directory outside the group may take to exit by itself before it is named as a survivor (GitLab#2893). */
const SURVIVOR_WAIT_MS = number("--survivor-wait-ms", 60_000);
const SURVIVOR_POLL_MS = 250;

/** Set by a forwarded SIGINT/SIGTERM/SIGHUP: the current case ends and no further case starts. */
let stopRequested = false;
const STOP_SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"] as const;

/** Run the reviewer as the leader of its own process group; the group is ended on timeout, on a forwarded signal, and after the leader exits. */
function runReviewer(args: string[], cwd: string, timeoutMs: number, glabConfigDir: string, ghConfigDir: string): Promise<{ stdout: string; stderr: string; status: number | null; timedOut: boolean; pgid: number | undefined }> {
  return new Promise((done, fail) => {
    const child = spawn("claude", args, { cwd, env: replayEnv(process.env, glabConfigDir, ghConfigDir), detached: true, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "", stderr = "", timedOut = false;
    child.stdout.on("data", (chunk: Buffer) => { stdout += chunk; });
    child.stderr.on("data", (chunk: Buffer) => { stderr += chunk; });
    const end = (signal: NodeJS.Signals): Promise<unknown> => (child.pid ? signalOwnedGroup(child.pid, signal).catch(() => undefined) : Promise.resolve());
    const timer = setTimeout(() => { timedOut = true; end("SIGTERM"); setTimeout(() => end("SIGKILL"), 10_000).unref(); }, timeoutMs);
    const forward = (signal: NodeJS.Signals) => (): void => { stopRequested = true; end(signal); setTimeout(() => end("SIGKILL"), 10_000).unref(); };
    const handlers = STOP_SIGNALS.map((s) => [s, forward(s)] as const);
    for (const [s, h] of handlers) process.on(s, h);
    const waitForGroup = async (): Promise<void> => {
      if (!child.pid) return;
      const answer = await waitForGroupGone(child.pid, GROUP_WAIT_MS, "SIGKILL").catch((e: unknown) => `could not be probed (${e instanceof Error ? e.message : String(e)})`);
      if (answer === "gone") return;
      const line = `reviewer process group ${child.pid} still had members ${GROUP_WAIT_MS / 1000} s after SIGKILL, sent again on every poll (${answer}); the case goes on and its directory may not be removable`;
      groupFailures.push(line);
      console.error(line);
    };
    const settle = async (): Promise<void> => { clearTimeout(timer); for (const [s, h] of handlers) process.off(s, h); await end("SIGKILL"); await waitForGroup(); };
    child.once("error", (e) => { void settle(); fail(e); });
    // The result is returned once signalOwnedGroup's bounded EPERM settle has finished and the group's members have exited, or the bound is reached.
    child.once("close", (status) => { void settle().then(() => done({ stdout, stderr, status, timedOut, pgid: child.pid })); });
  });
}

const profilesRef = arg("--profiles-ref");
if (profilesRef && arg("--profiles")) { console.error("pass --profiles or --profiles-ref, not both"); process.exit(2); }
if (profilesRef?.startsWith("-")) { console.error(`--profiles-ref: not a git ref: ${profilesRef}`); process.exit(2); }
const profilesDir = resolve(arg("--profiles") ?? join(ROOT, ".claude", "agents"));
/** The reviewer profiles under test, by file name: from --profiles-ref's commit (the "before" score), else from a directory. */
let profiles: Record<string, string> = {};
try {
  profiles = Object.fromEntries(Object.values(REVIEWERS).map((p) => [`${p}.md`, profilesRef ? git(["show", `${profilesRef}:.claude/agents/${p}.md`], ROOT) : readFileSync(join(profilesDir, `${p}.md`), "utf8")]));
} catch (e) {
  console.error(`could not read the reviewer profiles under test from ${profilesRef ?? profilesDir}: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(2);
}

function profileFor(c: ReplayCase): { name: string; definition: ReturnType<typeof agentDefinition> } {
  return { name: `replay-${REVIEWERS[c.reviewer]}`, definition: agentDefinition(profiles[`${REVIEWERS[c.reviewer]}.md`]!) };
}

/** Score one saved stream-json transcript; `wallMs` defaults to the duration claude itself reported. */
function scoreTranscript(c: ReplayCase, stream: string, wallMs?: number): { score: CaseScore; cost: ReturnType<typeof runCost> } {
  const result = stream.split("\n").filter((l) => l.startsWith("{")).map((l) => { try { return JSON.parse(l) as Record<string, unknown>; } catch { return undefined; } }).filter((r) => r?.type === "result").pop();
  const text = typeof result?.result === "string" ? result.result : "";
  const score = scoreCase(c, extractVerdict(text, c.reviewer).verdict, text, citations(c, profiles), gitlabReads(stream));
  if (score.outcome === "error" && result?.is_error) score.note = `${score.note}; ${String(result.subtype)}`;
  return { score, cost: runCost(result, wallMs ?? (typeof result?.duration_ms === "number" ? result.duration_ms : 0)) };
}

async function execute(c: ReplayCase, work: string, out: string, timeoutMs: number, budget: number): Promise<{ score: CaseScore; cost: ReturnType<typeof runCost> | null }> {
  // The directory name says nothing of the case: the reviewer is shown these paths, and the id describes the defect (GitLab #2004).
  const dir = mkdtempSync(join(work, "r-")), checkout = join(dir, "checkout"), scratch = join(dir, "scratch"), underTest = join(dir, "profiles"), glabConfigDir = join(dir, "glab"), ghConfigDir = join(dir, "gh-config");
  mkdirSync(scratch, { recursive: true });
  mkdirSync(glabConfigDir);
  mkdirSync(ghConfigDir);
  mkdirSync(underTest);
  for (const [file, text] of Object.entries(profiles)) writeFileSync(join(underTest, file), text);
  let added = false, reviewerPgid: number | undefined;
  // Held for the whole case, the survivor wait and the cleanup included (GitLab#2893): runReviewer's own handlers end with the reviewer, and a signal after that
  // would otherwise end the process before the worktree and the directory are removed. It only records the request; the wait ends early and the run stops after this case.
  const stop = (): void => { stopRequested = true; };
  for (const s of STOP_SIGNALS) process.on(s, stop);
  try {
    for (const sha of [c.base, c.head]) git(["cat-file", "-e", `${sha}^{commit}`], ROOT);
    const fixed = { GIT_AUTHOR_NAME: "review-replay", GIT_AUTHOR_EMAIL: "review-replay@example.invalid", GIT_AUTHOR_DATE: "2026-01-01T00:00:00Z", GIT_COMMITTER_NAME: "review-replay", GIT_COMMITTER_EMAIL: "review-replay@example.invalid", GIT_COMMITTER_DATE: "2026-01-01T00:00:00Z" };
    const head = c.headMessage ? git(["commit-tree", `${c.head}^{tree}`, "-p", c.base, "-m", c.headMessage], ROOT, fixed) : c.head;
    git(["worktree", "add", "--detach", checkout, head], ROOT);
    added = true;
    const { name, definition } = profileFor(c);
    const agents = join(dir, "agents.json");
    writeFileSync(agents, JSON.stringify({ [name]: definition }));
    const args = ["-p", briefFor(c, checkout, scratch, head, underTest), "--output-format", "stream-json", "--verbose", "--no-session-persistence", "--agents", agents, "--agent", name,
      "--permission-mode", "dontAsk", "--allowedTools", definition.tools.join(","), "--add-dir", scratch, underTest, "--max-budget-usd", String(budget)];
    const started = Date.now();
    const run = await runReviewer(args, checkout, timeoutMs, glabConfigDir, ghConfigDir);
    reviewerPgid = run.pgid;
    const wallMs = Date.now() - started;
    writeCapture(join(out, `${stem(c)}.stream.jsonl`), run.stdout);
    if (run.stderr) writeCapture(join(out, `${stem(c)}.stderr.txt`), run.stderr);
    const row = scoreTranscript(c, run.stdout, wallMs);
    if (row.score.outcome === "error") row.score.note = `${row.score.note}; exit ${run.status}${run.timedOut ? ", timed out" : ""}`;
    return row;
  } catch (e) {
    return { score: { id: c.id, reviewer: c.reviewer, kind: c.kind, outcome: "error", matched: [], knownOther: [], falseReports: [], cited: citations(c, profiles), gitlabReads: [], note: e instanceof Error ? e.message : String(e) }, cost: null };
  } finally {
    await noteSurvivors(dir, reviewerPgid);
    if (added) { try { git(["worktree", "remove", "--force", checkout], ROOT); } catch (e) { console.error(`could not remove worktree ${checkout}: ${String(e)}`); } }
    removeTree(dir);
    for (const s of STOP_SIGNALS) process.off(s, stop);
  }
}

/** Remove a directory the reviewer worked in (GitLab#2842): a non-empty one is retried, and a failure is printed and not thrown, so the error that ended the run stays the one reported. */
function removeTree(path: string): void {
  try { rmSync(path, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }); } catch (e) {
    leftBehind.push(path);
    console.error(`could not remove ${path}: ${e instanceof Error ? e.message : String(e)}; ${describeHolders(holdersOf(path, lsofEnv()))}`);
  }
}
/** Processes found running under a case directory after the case ended: they are named and not signalled (GitLab#2850). */
const survivors: string[] = [];
/** Reviewer process groups that still had members after the bounded wait; each makes the run exit 1. */
const groupFailures: string[] = [];
/** Cases whose survivor check could not run (no lsof, a timeout, an error), with the reason: disclosed at the end of the run, not an exit status. */
const survivorChecksNotRun: string[] = [];
/** Holder lines carry a pid and a command NAME only, never a command line (`ps` output can carry a token on an unrelated process). */
async function noteSurvivors(dir: string, reviewerPgid: number | undefined): Promise<void> {
  let found = holdersOf(dir, lsofEnv());
  // The last answer that named holders: a later "unavailable" read (a timeout under load) must not erase what an earlier read saw, so the check is never weaker than one read.
  let seen = found.status === "found" ? found : undefined;
  for (const deadline = Date.now() + SURVIVOR_WAIT_MS; (found.status === "found" || (found.status === "unavailable" && seen)) && !stopRequested && Date.now() < deadline;) {
    await new Promise((done) => setTimeout(done, SURVIVOR_POLL_MS));
    found = holdersOf(dir, lsofEnv());
    if (found.status === "found") seen = found;
  }
  if (found.status === "unavailable" && seen) {
    console.error(`survivor check: the last re-read of ${dir} gave no answer (${found.reason}); the holders an earlier read named are reported`);
    found = seen;
  }
  if (found.status === "unavailable") {
    survivorChecksNotRun.push(found.reason);
    console.error(`survivor check not run: ${found.reason}`);
    return;
  }
  if (found.status !== "found") return;
  const inGroup = found.holders.filter((h) => reviewerPgid !== undefined && h.pgid === reviewerPgid);
  const outside = found.holders.filter((h) => !inGroup.includes(h));
  if (inGroup.length) {
    const line = `${describeHolders({ status: "found", holders: inGroup })} still hold ${dir} and are in the reviewer's own process group, which the bounded kill-and-wait did not end`;
    survivors.push(line);
    console.error(line);
  }
  if (outside.length) {
    const line = `${describeHolders({ status: "found", holders: outside })} still hold ${dir} after its case ended (not signalled: not in the reviewer's process group)`;
    survivors.push(line);
    console.error(line);
  }
}
/** True unless the path is known to be absent: only ENOENT reads as gone, so a path that fails to be looked at still counts as left behind. */
const stillThere = (path: string): boolean => {
  try { lstatSync(path); return true; } catch (e) { return (e as NodeJS.ErrnoException).code !== "ENOENT"; }
};
/** Directories removeTree failed to remove: the run ends with exit 1 and names them. */
const leftBehind: string[] = [];

const originOf = (t: { mr: number | null; pr: number | null }): string => (t.mr === null ? `PR #${t.pr}` : `!${t.mr}`);

const publishedRef = arg("--published-ref") ?? "origin/main";
if (publishedRef.startsWith("-")) { console.error(`--published-ref: not a git ref: ${publishedRef}`); process.exit(2); }

/** The cases file main holds. A failed `git show` prints its reason and returns null, and every entry then reads as new. */
function publishedCaseSet(repo: string = ROOT): ReturnType<typeof parseCaseSet>["set"] | null {
  try { return parseCaseSet(git(["show", `${publishedRef}:src/review-replay-cases.json`], repo)).set; } catch (e) {
    console.error(`could not read the cases file at ${publishedRef}, so no entry counts as already published: ${e instanceof Error ? e.message : String(e)}`);
    return null;
  }
}

const CASES_FILE = "src/review-replay-cases.json";

/**
 * The cases files where `commits` forked from --published-ref (GitLab#4064): main may have edited an entry since, and the
 * version a branch started from is public all the same. Throws where git names no fork point or fails to read its file.
 */
function forkedCaseSets(commits: readonly string[], repo: string): NonNullable<ReturnType<typeof publishedCaseSet>>[] {
  const forks = new Set(commits.flatMap((commit) => git(["merge-base", "--all", publishedRef, commit], repo).split("\n")));
  if (forks.size > MAX_PUSHED_VERSIONS) throw new Error(`${forks.size} fork points, over the ${MAX_PUSHED_VERSIONS} this check reads`);
  return [...forks].flatMap((fork) => (git(["ls-tree", fork, "--", CASES_FILE], repo) === "" ? [] : [JSON.parse(git(["show", `${fork}:${CASES_FILE}`], repo))]));
}

/** What a checkout may count as published: main's file, and the one HEAD forked from. Without a fork point, more is judged. */
function publishedHere(): NonNullable<ReturnType<typeof publishedCaseSet>>[] {
  const main = publishedCaseSet();
  let forked: ReturnType<typeof forkedCaseSets> = [];
  try { forked = forkedCaseSets(["HEAD"], ROOT); } catch (e) {
    console.error(`withheld check: the fork point of HEAD from ${publishedRef} cannot be determined, so every entry ${publishedRef} does not hold is judged as new: ${e instanceof Error ? e.message : String(e)}`);
  }
  return [...(main ? [main] : []), ...forked];
}

/** Prints what may not be published; true when something is refused or an issue could not be read. */
function reportWithheld(): boolean {
  let found: ReturnType<typeof withheldEntries>;
  try {
    const published = publishedHere();
    found = withheldEntries(set, readIssueStatuses(glab, recordingIssues(set, published)), published);
  } catch (e) {
    console.error(`withheld check: could not read GitLab, so no case is known to be publishable: ${e instanceof Error ? e.message : String(e)}`);
    return true;
  }
  // stderr, so that --escapes --json stays one JSON document on stdout.
  for (const line of found.published) console.error(`withheld check, already on ${publishedRef} and left as it is: ${line}`);
  for (const line of found.refused) console.error(`withheld check, refused: ${line}`);
  if (found.unread.length) console.error(`withheld check: GitLab did not return ${found.unread.map((n) => `#${n}`).join(", ")}, so their entries are not known to be publishable`);
  console.error(`withheld check: ${found.refused.length} refused, ${found.published.length} already published, ${found.unread.length} issue(s) not read`);
  return found.refused.length + found.unread.length > 0;
}

/** Prints what among the entries main does not hold may not be published; true when anything is refused or unread. */
function reportNewText(versions: Parameters<typeof checkNewText>[0], published: Parameters<typeof checkNewText>[1]): boolean {
  let found: ReturnType<typeof checkNewText>;
  try {
    found = checkNewText(versions, published, glab);
  } catch (e) {
    console.error(`withheld check: could not read GitLab, so the new case text is not known to be publishable: ${e instanceof Error ? e.message : String(e)}`);
    return true;
  }
  for (const line of found.refused) console.error(`withheld check, refused: ${line}`);
  if (found.unread.length) console.error(`withheld check: GitLab did not return ${found.unread.map((n) => `#${n}`).join(", ")}, so the entries naming them are not known to be publishable`);
  console.error(`withheld check, new or edited case text: ${found.refused.length} refused, ${found.unread.length} issue(s) not read, ${found.issuesRead} issue(s) asked about`);
  return found.refused.length + found.unread.length > 0;
}

/** More rewrites of the cases file than this in one push are refused rather than read in part. */
const MAX_PUSHED_VERSIONS = 100;

if (arg("--withheld-pushed") !== undefined) {
  const commits = process.argv.flatMap((a, i) => (a === "--withheld-pushed" ? [process.argv[i + 1] ?? ""] : []));
  if (commits.some((c) => c === "" || c.startsWith("-"))) { console.error("--withheld-pushed: not a commit"); process.exit(2); }
  const versions: Parameters<typeof checkNewText>[0][number][] = [];
  let top: string;
  const writers = new Set<string>();
  try {
    top = git(["rev-parse", "--show-toplevel"], process.cwd());
    // Without main's ref every commit origin lacks is read, which is the safe direction.
    let main = [publishedRef];
    try { git(["rev-parse", "--verify", "--quiet", publishedRef], top); } catch { main = []; }
    // -m shows a merge against each parent, so text a conflict resolution writes is read too.
    const raw = git(["log", "--format=commit %H", "--raw", "--no-abbrev", "--no-renames", "--diff-merges=separate", "--full-history", ...commits, "--not", ...main, "--remotes=origin", "--", CASES_FILE], top);
    const written = new Set<string>();
    let commit = "";
    for (const line of raw.split("\n")) {
      if (line.startsWith("commit ")) commit = line.slice("commit ".length);
      if (!line.startsWith(":")) continue;
      const oid = line.split(/\s+/)[3]!;
      if (/^0+$/.test(oid)) continue;
      written.add(oid);
      writers.add(commit);
    }
    const blobs = [...written];
    if (blobs.length > MAX_PUSHED_VERSIONS) {
      console.error(`withheld check: the pushed commits write ${blobs.length} versions of ${CASES_FILE}, over the ${MAX_PUSHED_VERSIONS} this check reads; squash them before pushing`);
      process.exit(1);
    }
    for (const oid of blobs) versions.push(JSON.parse(git(["cat-file", "blob", oid], top)));
  } catch (e) {
    console.error(`withheld check: could not read what the push holds, so it is not known to be publishable: ${e instanceof Error ? e.message : String(e)}`);
    process.exit(1);
  }
  if (versions.length === 0) { console.error(`withheld check: the pushed commits write no new ${CASES_FILE}`); process.exit(0); }
  let forked: ReturnType<typeof forkedCaseSets>;
  try {
    forked = forkedCaseSets([...writers], top);
  } catch (e) {
    console.error(`withheld check: the fork point of the pushed commits from ${publishedRef} cannot be determined, so the text is not known to be publishable: ${e instanceof Error ? e.message : String(e)}`);
    process.exit(1);
  }
  try {
    const onMain = publishedCaseSet(top);
    process.exit(reportNewText(versions, [...(onMain ? [onMain] : []), ...forked]) ? 1 : 0);
  } catch (e) {
    console.error(`withheld check: a pushed ${CASES_FILE} does not read as a case set, so it is not known to be publishable: ${e instanceof Error ? e.message : String(e)}`);
    process.exit(1);
  }
}

if (arg("--withheld") !== undefined) {
  const values = process.argv.flatMap((a, i) => (a === "--withheld" ? [process.argv[i + 1]] : []));
  if (values.length === 1 && values[0] === "all") process.exit(reportWithheld() ? 1 : 0);
  const asked = values.map(Number);
  if (asked.some((n) => !Number.isInteger(n) || n <= 0)) { console.error("--withheld: `all`, or GitLab issue numbers"); process.exit(2); }
  let refused = false;
  try {
    for (const [iid, status] of readIssueStatuses(glab, asked)) {
      refused ||= status.state !== "clear";
      console.log(status.state === "clear" ? `#${iid}: a case may be authored` : status.state === "unread" ? `#${iid}: GitLab did not return it, so author no case` : `#${iid}: ${status.why}; author no case, add an escapeExclusions entry that names no introducing change and no defect detail`);
    }
  } catch (e) {
    console.error(`withheld check: could not read GitLab, so author no case: ${e instanceof Error ? e.message : String(e)}`);
    process.exit(1);
  }
  // GitLab#4064: an answer about the numbers alone would read as a pass over text this run never opened.
  const text = reportNewText([set], publishedHere());
  process.exit(refused || text ? 1 : 0);
}

if (process.argv.includes("--escapes")) {
  const since = new Date(arg("--since") ?? set.escapesSince);
  if (Number.isNaN(since.getTime())) { console.error(`--since: not a date: ${arg("--since")}`); process.exit(2); }
  let traced: { iid: number; mr: number | null; pr: number | null }[];
  try {
    const { bugs, mrMerged, prMerged, mergedAt } = readBugIssues({ api: glab, github: { repo: GITHUB_REPO, api: githubApi } }, since, new Date());
    traced = summarizeBugs(bugs, mrMerged, prMerged, mergedAt).tracedIssues;
  } catch (e) {
    console.error(`review-replay --escapes: could not read GitLab or GitHub, so nothing is reported: ${e instanceof Error ? e.message : String(e)}`);
    process.exit(1);
  }
  const missing = escapesWithoutCase(set, traced);
  if (process.argv.includes("--json")) console.log(JSON.stringify({ since: since.toISOString(), traced, missing }, null, 2));
  else {
    console.log(`traced escapes since ${since.toISOString()}: ${traced.length} (${traced.map((t) => `#${t.iid} ${originOf(t)}`).join(", ")}); without a replay case: ${missing.length}`);
    for (const m of missing) console.log(`  #${m.iid} introduced by ${originOf(m)} (${m.reason}): add a positive case to ${casesPath} (or an escapeExclusions entry with its reason)`);
  }
  const withheld = reportWithheld();
  process.exit(missing.length || withheld ? 1 : 0);
}

const rescore = arg("--rescore");
if (rescore) {
  const dir = resolve(rescore);
  const rows = selected.flatMap((c) => {
    let stream: string;
    try { stream = readFileSync(join(dir, `${stem(c)}.stream.jsonl`), "utf8"); } catch { return []; }
    const row = scoreTranscript(c, stream);
    // Beside the run's own <stem>.score.json, which keeps what the scorer said at run time.
    writeScore(join(dir, `${stem(c)}.rescored.json`), row);
    return [row];
  });
  if (rows.length === 0) { console.error(`no <case id>.stream.jsonl for the selected cases in ${dir}`); process.exit(1); }
  printScores(rows);
  process.exit(rows.some((r) => r.score.outcome === "error") ? 1 : 0);
}

if (process.argv.includes("--dry-run")) {
  for (const c of selected) {
    const { name, definition } = profileFor(c);
    console.log(`=== ${c.id} (${c.kind}, ${c.reviewer}): claude -p <brief> --agent ${name} --model ${definition.model} --allowedTools ${definition.tools.join(",")}`);
    console.log(briefFor(c, "<checkout>", "<scratch>", c.headMessage ? "<replay commit>" : c.head, "<profiles under test>"));
    const cited = citations(c, profiles);
    if (cited.length) console.log(`(cited by the profiles under test: ${cited.join(", ")})`);
  }
  process.exit(0);
}

if (process.argv.includes("--execute")) {
  if (!wanted.length) { console.error("--execute needs at least one --case: a full run is scheduled deliberately, not by default"); process.exit(2); }
  const timeoutMs = number("--timeout-min", 30) * 60_000, budget = number("--max-budget-usd", 15);
  const out = resolve(arg("--out") ?? join(homedir(), ".cache", "claude-raw-logs", "Harvey", "review-replay", new Date().toISOString().replace(/[:.]/g, "-")));
  mkdirSync(out, { recursive: true, mode: 0o700 });
  chmodSync(out, 0o700);
  const work = mkdtempSync(join(tmpdir(), "harvey-review-replay-"));
  const rows: { score: CaseScore; cost: ReturnType<typeof runCost> | null }[] = [];
  let failure: unknown;
  try {
    for (const c of selected) {
      if (stopRequested) { console.error(`stopped by a signal before ${c.id}; no further case runs`); break; }
      console.log(`running ${c.id} (${c.reviewer}) ...`);
      const row = await execute(c, work, out, timeoutMs, budget);
      writeScore(join(out, `${stem(c)}.score.json`), row);
      rows.push(row);
    }
  } catch (e) { failure = e; } finally { removeTree(work); }
  if (failure !== undefined) { console.error(`review-replay --execute stopped by an error inside the case loop: ${failure instanceof Error ? failure.message : String(failure)}`); process.exit(1); }
  writeScore(join(out, "summary.json"), rows);
  printScores(rows);
  console.log(`transcripts and scores: ${out}`);
  const remaining = leftBehind.filter(stillThere);
  if (remaining.length) console.error(`directories left behind (not removed): ${remaining.join(", ")}`);
  if (survivors.length) console.error(`processes still running under a case directory (named above): ${survivors.length} line(s)`);
  if (groupFailures.length) console.error(`reviewer process groups that still had members after the wait (named above): ${groupFailures.length}`);
  if (survivorChecksNotRun.length) console.error(`survivor check not run for ${survivorChecksNotRun.length} case(s) (${[...new Set(survivorChecksNotRun)].join("; ")}): a process left running under a case directory would not have been named`);
  process.exit(stopRequested || remaining.length || survivors.length || groupFailures.length || rows.some((r) => r.score.outcome === "error") ? 1 : 0);
}

if (process.argv.includes("--json")) console.log(JSON.stringify(selected, null, 2));
else for (const c of selected) console.log(`${c.id}  ${c.kind} ${c.reviewer}  #${c.issue}${c.mr ? ` !${c.mr}` : ""}  ${c.base.slice(0, 9)}..${c.head.slice(0, 9)}  baseline: ${c.baseline ? `${c.baseline.outcome} (${c.baseline.date}${c.baseline.comparable === false ? `; NOT COMPARABLE with a run under the current brief: ${c.baseline.comparableReason}` : ""})` : "none yet"}`);
