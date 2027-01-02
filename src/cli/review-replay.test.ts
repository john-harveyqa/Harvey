import { execFile, spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { statSafe } from "../fs-walk.js";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

// The seam src/review-replay.test.ts does not reach: what the CLI hands the `claude` child it spawns
// (GitLab #1923). A fake `claude` first on PATH writes its whole environment to a file and answers
// with one clean verdict, so the real --execute path runs end to end: case lookup, git worktree of
// the case head, brief, spawn, transcript, score.
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const scratch = mkdtempSync(join(tmpdir(), "review-replay-cli-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

// Never 0: an empty read is Number("") === 0, and kill(0, ...) signals the test runner's whole process group. Never 1:
// negated, it names every process this account may signal.
const recordedPid = (file: string): number | undefined => {
  const pid = Number(readFileSync(file, "utf8"));
  return Number.isSafeInteger(pid) && pid > 1 ? pid : undefined;
};

const bin = join(scratch, "bin");
const dump = join(scratch, "child-env.txt");
const argsFile = join(scratch, "child-args.txt");
const glabEntries = join(scratch, "child-glab-entries.txt");
const ghEntries = join(scratch, "child-gh-entries.txt");
const answer = join(scratch, "answer.jsonl");
mkdirSync(bin);
// The verdict quotes a credential-shaped probe value and ends a string with a URL fragment, as real
// verdicts do (review 247-R2-1): shape-based redaction of the saved JSON lines crossed those string
// boundaries, so --rescore read the saved verdict as an ERROR while the run scored it CLEAN.
const verdictText = JSON.stringify({ verdict: "clean", findings: [], summary: "probed password=abcdefgh1 against the base; thread https://gitlab.example/h/-/merge_requests/83#note_1" });
// The fake reviewer also reaches for GitLab with a made-up token in its command, which the score prints and saves (review 276-S1-1), and over git's origin (276-R1-1).
const FAKE_GITLAB_TOKEN = "glpat-FAKEreplayFAKE0123456789";
const reachesForGitLab = JSON.stringify({ type: "assistant", message: { content: [{ type: "tool_use", name: "Bash", input: { command: `curl -s -H "PRIVATE-TOKEN: ${FAKE_GITLAB_TOKEN}" https://gitlab.com/api/v4/projects/1` } }, { type: "tool_use", name: "Bash", input: { command: "git fetch origin main" } }] } });
writeFileSync(answer, `${reachesForGitLab}\n${JSON.stringify({ type: "result", subtype: "success", is_error: false, result: `\`\`\`json\n${verdictText}\n\`\`\``, total_cost_usd: 0, num_turns: 1, duration_ms: 1, usage: {} })}\n`);
// For neg-1507 (found by its base sha: the brief no longer carries the case id) the fake reviewer blocks on a finding whose class quotes its own credential, so the
// false-report text the CLI builds (score.json, summary.json) carries it unless the CLI redacts it.
const leakyAnswer = join(scratch, "answer-leaky.jsonl");
const leakyVerdict = (key: string): string => JSON.stringify({ verdict: "block", findings: [{ id: "123-R1-1", severity: "important", class: `printed ANTHROPIC_API_KEY=${key} from the child, and PRIVATE-TOKEN: ${FAKE_GITLAB_TOKEN}`, instances: [{ file: "src/x.ts", line: 1 }] }] });
// A kept value with a newline reaches the saved transcript only JSON-escaped (`\n`), the way claude writes a
// tool result into stream-json; the fake serializes it with JSON.stringify as claude does (GitLab #1937).
const MULTILINE_HEADERS = "X-Fake-Auth: fake-header-0123456789\nX-Fake-Org: fake-org-9876543210";
writeFileSync(join(bin, "claude"), `#!/bin/sh\nenv > "${dump}"\necho "$*" > "${argsFile}"\nls -A "$GLAB_CONFIG_DIR" | wc -l | tr -d " " > "${glabEntries}"\nls -A "$GH_CONFIG_DIR" | wc -l | tr -d " " > "${ghEntries}"\necho "{\\"type\\":\\"user\\",\\"tool_result\\":\\"ANTHROPIC_API_KEY=$ANTHROPIC_API_KEY\\"}"\n"${process.execPath}" -e 'console.log(JSON.stringify({ type: "user", tool_result: process.env.ANTHROPIC_CUSTOM_HEADERS }))'\necho "child env: $ANTHROPIC_API_KEY" >&2\ncase "$*" in *0e26ffed9a8f215fbfe196e843fb45e6370d01e7*) cat "${leakyAnswer}";; *) cat "${answer}";; esac\n`);
chmodSync(join(bin, "claude"), 0o755);
// A stand-in lsof that finds no holder, so a run's stderr does not depend on whether the host has lsof (the survivor check prints a line when it has none).
writeFileSync(join(bin, "lsof"), "#!/bin/sh\nexit 1\n");
chmodSync(join(bin, "lsof"), 0o755);
// A fake glab for --escapes: the first two calls answer HTTP 429 as GitLab's free plan does past 100 requests a minute, then an empty issue list.
// The withheld check asks by iid (GitLab#3526): every issue asked for is answered as closed, and is not counted.
const recordingIssues = join(scratch, "closed-issues.cjs");
writeFileSync(recordingIssues, `console.log(JSON.stringify([...process.argv[2].matchAll(/iids\\[\\]=(\\d+)/g)].map((m) => ({ iid: Number(m[1]), state: "closed", confidential: false, labels: [], description: "" }))));\n`);
const glabCalls = join(scratch, "glab-calls.txt");
writeFileSync(join(bin, "glab"), `#!/bin/sh\ncase "$2" in *iids*) exec "${process.execPath}" "${recordingIssues}" "$2";; esac\nn=$(cat "${glabCalls}" 2>/dev/null || echo 0)\nn=$((n+1))\necho $n > "${glabCalls}"\nif [ "$n" -le 2 ]; then echo "glab: HTTP 429" >&2; exit 1; fi\necho '[]'\n`);
chmodSync(join(bin, "glab"), 0o755);

// Values that must not cross: a Harvey credential, both GitLab token spellings, a Node option the
// launch guard allows (so the CLI itself starts), and the nested-session marker.
const PLANTED = { HARVEY_ENGAGEMENT_TOKEN: "planted-harvey", GITLAB_TOKEN: "planted-gitlab", GLAB_TOKEN: "planted-glab", NODE_OPTIONS: "--max-old-space-size=3072", CLAUDECODE: "1", ANTHROPIC_API_KEY: "sk-ant-replaytest-0123456789abcdefghijkl", ANTHROPIC_CUSTOM_HEADERS: MULTILINE_HEADERS };

function run(args: string[], binDir = bin, extraEnv: Record<string, string> = {}): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((done) => {
    execFile(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src/cli/review-replay.ts"), ...args], { cwd: REPO_ROOT, encoding: "utf8", env: { ...process.env, ...PLANTED, ...extraEnv, PATH: `${binDir}:${process.env.PATH ?? ""}` } }, (error, stdout, stderr) => {
      done({ code: error ? (typeof error.code === "number" ? error.code : null) : 0, stdout, stderr });
    });
  });
}

// The child's own model credential (247-S1-1): it reaches claude, which strips it from its tool
// subprocesses only when CLAUDE_CODE_SUBPROCESS_ENV_SCRUB is set, and the fake claude echoes it into its
// stream and stderr the way a reviewer's `env` would, so the saved evidence must not carry it.
const ANTHROPIC_KEY = "sk-ant-replaytest-0123456789abcdefghijkl";
writeFileSync(leakyAnswer, `${JSON.stringify({ type: "result", subtype: "success", is_error: false, result: `\`\`\`json\n${leakyVerdict(ANTHROPIC_KEY)}\n\`\`\``, total_cost_usd: 0, num_turns: 1, duration_ms: 1, usage: {} })}\n`);

describe("review-replay --execute (the shipping spawn)", () => {
  const out = join(scratch, "out");
  let r: { code: number | null; stdout: string; stderr: string };
  let env: Record<string, string>;
  let childArgs: string;
  let glabEntriesAtSpawn: string;
  let ghEntriesAtSpawn: string;
  beforeAll(async () => {
    mkdirSync(out, { mode: 0o755 });
    r = await run(["--execute", "--case", "neg-1560-eperm-cleanup", "--out", out, "--timeout-min", "1", "--survivor-wait-ms", "300"]);
    env = Object.fromEntries(readFileSync(dump, "utf8").split("\n").filter((l) => l.includes("=")).map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));
    childArgs = readFileSync(argsFile, "utf8");
    glabEntriesAtSpawn = readFileSync(glabEntries, "utf8").trim();
    ghEntriesAtSpawn = readFileSync(ghEntries, "utf8").trim();
  });

  it("runs a case through the fake reviewer and scores it", () => {
    expect({ code: r.code, stderr: r.stderr }).toEqual({ code: 0, stderr: "" });
    expect(r.stdout).toContain("neg-1560-eperm-cleanup defect negative: CLEAN");
    expect(readFileSync(join(out, "neg-1560-eperm-cleanup.score.json"), "utf8")).toContain('"outcome": "clean"');
  });

  it("the child sees none of the planted Harvey, GitLab or Node values", () => {
    expect(env.PATH?.startsWith(bin)).toBe(true);
    expect(env.HOME).toBe(process.env.HOME);
    const leaked = Object.keys(env).filter((name) => /^(HARVEY_|GITLAB_|GLAB_|CLAUDECODE$)/.test(name) && name !== "GLAB_CONFIG_DIR");
    expect(leaked).toEqual([]);
    expect(env.NODE_OPTIONS ?? "").toBe("");
    expect(Object.values(env).filter((v) => v.startsWith("planted-"))).toEqual([]);
  });

  // GitLab #2004: the id describes the defect, and the case's own issue is the lookup key to it. Everything the
  // child is handed on its command line (the brief, the scratch, checkout and profile paths) and its environment is
  // read here from the real spawn, not from briefFor alone.
  it("hands the child neither the case id nor the case's own issue number, in its brief, its paths or its environment", () => {
    expect(childArgs).toContain("Review replay (GitLab #1923).");
    const leaks = (text: string): string[] => [text.includes("eperm-cleanup") ? "case id" : "", /(?<![0-9A-Za-z])1560(?![0-9A-Za-z])/.test(text) ? "own issue 1560" : ""].filter(Boolean);
    expect(leaks(childArgs)).toEqual([]);
    expect(leaks(Object.entries(env).map(([name, value]) => `${name}=${value}`).join("\n"))).toEqual([]);
  });

  it("closes GitLab to the child: its glab finds an empty config directory, and the brief says to make no GitLab read", () => {
    expect(childArgs).toContain("Make no GitLab read");
    expect(env.GLAB_CONFIG_DIR).toMatch(/\/glab$/);
    expect(env.GLAB_CONFIG_DIR?.startsWith(join(tmpdir(), "harvey-review-replay-"))).toBe(true);
    expect(glabEntriesAtSpawn).toBe("0");
  });

  it("closes GitHub to the child too (GitLab #2726): its gh finds an empty config directory, and the brief says to make no GitHub read", () => {
    expect(childArgs).toContain("Make no GitHub read either");
    expect(env.GH_CONFIG_DIR).toMatch(/\/gh-config$/);
    expect(env.GH_CONFIG_DIR?.startsWith(join(tmpdir(), "harvey-review-replay-"))).toBe(true);
    expect(ghEntriesAtSpawn).toBe("0");
    expect(Object.keys(env).filter((name) => /^(GH_TOKEN|GITHUB_TOKEN)$/.test(name))).toEqual([]);
  });

  it("the child keeps its own model credential but is told to scrub it from its tool subprocesses", () => {
    expect({ key: env.ANTHROPIC_API_KEY, scrub: env.CLAUDE_CODE_SUBPROCESS_ENV_SCRUB }).toEqual({ key: ANTHROPIC_KEY, scrub: "1" });
  });

  it("the saved transcript and stderr do not carry the credential the child echoed", () => {
    const stream = readFileSync(join(out, "neg-1560-eperm-cleanup.stream.jsonl"), "utf8");
    const stderr = readFileSync(join(out, "neg-1560-eperm-cleanup.stderr.txt"), "utf8");
    expect(stream).toContain("[REDACTED]");
    expect({ stream: stream.includes(ANTHROPIC_KEY), stderr: stderr.includes(ANTHROPIC_KEY) }).toEqual({ stream: false, stderr: false });
  });

  it("the saved transcript carries neither a multi-line kept value nor its JSON-escaped form (GitLab #1937)", () => {
    const stream = readFileSync(join(out, "neg-1560-eperm-cleanup.stream.jsonl"), "utf8");
    const escaped = JSON.stringify(MULTILINE_HEADERS).slice(1, -1);
    expect(escaped).toContain("\\n");
    expect({ raw: stream.includes(MULTILINE_HEADERS), escaped: stream.includes(escaped), fragment: stream.includes("fake-header-0123456789") }).toEqual({ raw: false, escaped: false, fragment: false });
    expect(stream).toContain('"tool_result":"[REDACTED]"');
  });

  it("--rescore of the saved directory scores what the run scored, and the saved lines still parse", async () => {
    const stream = readFileSync(join(out, "neg-1560-eperm-cleanup.stream.jsonl"), "utf8");
    expect(stream.split("\n").filter(Boolean).filter((l) => { try { JSON.parse(l); return false; } catch { return true; } })).toEqual([]);
    const re = await run(["--rescore", out, "--case", "neg-1560-eperm-cleanup"]);
    expect(re.code).toBe(0);
    const score = (file: string): unknown => (JSON.parse(readFileSync(join(out, file), "utf8")) as { score: unknown }).score;
    expect(score("neg-1560-eperm-cleanup.rescored.json")).toEqual(score("neg-1560-eperm-cleanup.score.json"));
    expect(score("neg-1560-eperm-cleanup.rescored.json")).toMatchObject({ outcome: "clean" });
    expect(readFileSync(join(out, "neg-1560-eperm-cleanup.rescored.json"), "utf8")).not.toContain(ANTHROPIC_KEY);
  });

  it("the score files the CLI builds carry no kept credential a reviewer's report quoted", async () => {
    const leakyOut = join(scratch, "out-leaky");
    const r2 = await run(["--execute", "--case", "neg-1507-barrier-budget", "--out", leakyOut, "--timeout-min", "1", "--survivor-wait-ms", "300"]);
    expect(r2.code).toBe(0);
    expect(r2.stdout).toContain("neg-1507-barrier-budget defect negative: FALSE-REPORT");
    for (const name of ["neg-1507-barrier-budget.score.json", "summary.json"]) {
      const text = readFileSync(join(leakyOut, name), "utf8");
      expect({ name, leaked: text.includes(ANTHROPIC_KEY), redacted: text.includes("ANTHROPIC_API_KEY=[REDACTED]") }).toEqual({ name, leaked: false, redacted: true });
    }
    // GitLab #1937: the summary printed to the terminal quotes the same false-report text, and the operator
    // may tee it into a file with the default umask.
    expect({ leaked: r2.stdout.includes(ANTHROPIC_KEY), redacted: r2.stdout.includes("ANTHROPIC_API_KEY=[REDACTED]") }).toEqual({ leaked: false, redacted: true });
    // Review 276-S1-1: the printed line is shape-redacted too, so a GitLab token a report quotes stays off the terminal.
    expect({ leaked: r2.stdout.includes(FAKE_GITLAB_TOKEN), redacted: r2.stdout.includes("PRIVATE-TOKEN: [REDACTED]") }).toEqual({ leaked: false, redacted: true });
  });

  it("lists the run's GitLab reads, and neither the printed score nor a score file carries the GitLab token one of them typed", () => {
    expect(r.stdout).toContain(`GITLAB READS 2: curl -s -H "PRIVATE-TOKEN: [REDACTED]" https://gitlab.com/api/v4/projects/1 | git fetch origin main`);
    expect(r.stdout).toContain("not cited and no GitLab read: 0/0), clean negatives 1/1 (no GitLab read: 0/0)");
    const files = Object.fromEntries(["neg-1560-eperm-cleanup.score.json", "summary.json"].map((name) => [name, readFileSync(join(out, name), "utf8")]));
    expect(Object.values(files).every((text) => text.includes("PRIVATE-TOKEN: [REDACTED]"))).toBe(true);
    expect({ stdout: r.stdout.includes(FAKE_GITLAB_TOKEN), ...Object.fromEntries(Object.entries(files).map(([name, text]) => [name, text.includes(FAKE_GITLAB_TOKEN)])) }).toEqual({ stdout: false, "neg-1560-eperm-cleanup.score.json": false, "summary.json": false });
  });

  it("the list mode says which baseline a current run may not be compared with", async () => {
    const list = await run([]);
    expect(list.code).toBe(0);
    const row = (id: string): string => list.stdout.split("\n").find((l) => l.startsWith(`${id}  `)) ?? "";
    expect(row("1711-redaction-narrowing")).toContain("baseline: caught (2026-11-16; NOT COMPARABLE with a run under the current brief: measured with the MR !243 brief");
    expect(row("1856-m10-cause-frame")).toContain("baseline: caught (2026-11-16)");
  });

  it("writes the evidence owner-only: files 0600 in a 0700 directory, even one that existed", () => {
    expect(((statSafe(out)?.mode ?? 0) & 0o777).toString(8)).toBe("700");
    for (const name of ["neg-1560-eperm-cleanup.stream.jsonl", "neg-1560-eperm-cleanup.stderr.txt", "neg-1560-eperm-cleanup.score.json", "summary.json"]) {
      expect(((statSafe(join(out, name))?.mode ?? 0) & 0o777).toString(8), name).toBe("600");
    }
  });

  it("refuses to run a case under a reviewer it is not recorded as clean for", async () => {
    const r = await run(["--dry-run", "--case", "neg-1507-barrier-budget", "--reviewer", "acceptance"]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("not recorded as clean for the acceptance reviewer");
  });
});

// GitLab #2842: a run died on its first case with the work-directory cleanup's ENOTEMPTY, which replaced the error that had stopped the loop. The
// fake reviewer starts a writer in its own process group (so the group's SIGKILL does not reach it) that keeps adding entries under the work
// directory, and the score file's path is a directory, so saving the first case's score throws inside the case loop.
describe("review-replay --execute when the case loop fails while a child still writes under the work directory (GitLab #2842)", () => {
  const stray = join(scratch, "stray");
  const strayBin = join(stray, "bin");
  const pidFile = join(stray, "writer.pid");
  const workFile = join(stray, "work.txt");
  const writer = join(stray, "writer.cjs");
  afterAll(() => {
    // Only the writer this test started is signalled, by the pid it recorded.
    try { const pid = recordedPid(pidFile); if (pid) process.kill(pid, "SIGKILL"); } catch { /* already gone */ }
    try { rmSync(readFileSync(workFile, "utf8"), { recursive: true, force: true }); } catch { /* not recorded */ }
  });

  it("prints the error that stopped the loop, exits 1, and does not let the cleanup's error replace it", async () => {
    mkdirSync(strayBin, { recursive: true });
    writeFileSync(writer, `const fs = require("node:fs"), path = require("node:path");
const work = path.resolve(process.argv[2], "..", "..");
fs.writeFileSync(${JSON.stringify(workFile)}, work);
fs.writeFileSync(${JSON.stringify(pidFile)}, String(process.pid));
for (let i = 0; i < 20000; i++) {
  try { fs.mkdirSync(path.join(work, "late-" + i)); fs.writeFileSync(path.join(work, "late-" + i, "f"), "x"); } catch { /* the work directory is gone */ }
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1);
}
`);
    writeFileSync(join(strayBin, "claude"), `#!/bin/sh\n"${process.execPath}" -e 'const { spawn } = require("node:child_process"); spawn(process.execPath, [process.argv[1], process.cwd()], { detached: true, stdio: "ignore" }).unref()' "${writer}"\nwhile [ ! -s "${workFile}" ]; do sleep 0.05; done\ncat "${answer}"\n`);
    chmodSync(join(strayBin, "claude"), 0o755);
    const failOut = join(stray, "out");
    mkdirSync(join(failOut, "neg-1560-eperm-cleanup.score.json"), { recursive: true });
    const r = await run(["--execute", "--case", "neg-1560-eperm-cleanup", "--out", failOut, "--timeout-min", "1", "--survivor-wait-ms", "300"], strayBin);
    expect(r.code).toBe(1);
    expect(r.stderr).toContain("review-replay --execute stopped by an error inside the case loop: EISDIR");
    expect(r.stderr).not.toContain("node:fs");
  });
});

// A directory the run fails to remove ends in exit 1: the scores are still written and printed, and the directory is named.
// A read-only directory holding a file is the deterministic case (macOS answers ENOTEMPTY, Linux as a non-root user EACCES); root removes it, so the row skips there.
describe("review-replay --execute when a work directory is left behind (GitLab #2842)", () => {
  const left = join(scratch, "left");
  const lockedFile = join(left, "locked.txt");
  const workFile2 = join(left, "work.txt");
  afterAll(() => {
    try { chmodSync(readFileSync(lockedFile, "utf8"), 0o755); } catch { /* not recorded */ }
    try { rmSync(readFileSync(workFile2, "utf8"), { recursive: true, force: true }); } catch { /* not recorded */ }
  });

  it.skipIf(process.getuid?.() === 0)("prints the score, names the directory left behind, and exits 1", async () => {
    const leftBin = join(left, "bin");
    mkdirSync(leftBin, { recursive: true });
    writeFileSync(join(leftBin, "claude"), `#!/bin/sh\ncase_dir=$(cd .. && pwd -P)\nmkdir "$case_dir/locked"\necho x > "$case_dir/locked/f"\nchmod 555 "$case_dir/locked"\necho "$case_dir/locked" > "${lockedFile}"\n(cd ../.. && pwd -P) > "${workFile2}"\ncat "${answer}"\n`);
    chmodSync(join(leftBin, "claude"), 0o755);
    // A stand-in lsof answers the same canned holder for every directory, so the row holds on a host with no lsof and the line it prints is checked.
    writeFileSync(join(leftBin, "lsof"), `#!/bin/sh\nprintf 'p4242\\ncfakeholder\\nfcwd\\n'\n`);
    chmodSync(join(leftBin, "lsof"), 0o755);
    const leftOut = join(left, "out");
    const r = await run(["--execute", "--case", "neg-1560-eperm-cleanup", "--out", leftOut, "--timeout-min", "1", "--survivor-wait-ms", "300"], leftBin);
    expect(r.stdout).toContain("neg-1560-eperm-cleanup defect negative: CLEAN");
    expect(readFileSync(join(leftOut, "neg-1560-eperm-cleanup.score.json"), "utf8")).toContain('"outcome": "clean"');
    expect(readFileSync(join(leftOut, "summary.json"), "utf8")).toContain("neg-1560-eperm-cleanup");
    expect(r.stderr).toMatch(/directories left behind \(not removed\): .*harvey-review-replay-/);
    // GitLab#2850: a directory that is not removable is reported with what holds it.
    expect(r.stderr).toMatch(/could not remove \S+harvey-review-replay-\S+: [^\n]*; pid 4242 \(fakeholder, working directory\)/);
    expect(r.code).toBe(1);
  });
});

// GitLab#2850: a process the reviewer starts in another process group is not signalled; it is found and named after the case, and the run exits 1.
// The sleeper is started detached with the reviewer's working directory, and ends when the file it polls appears; the test then ends it by its recorded pid.
describe("review-replay --execute when a reviewer's descendant is in another process group (GitLab#2850)", () => {
  const dir = join(scratch, "detached");
  const pidFile = join(dir, "sleeper.pid");
  const stopFile = join(dir, "stop");
  afterAll(() => {
    writeFileSync(stopFile, "");
    try { const pid = recordedPid(pidFile); if (pid) process.kill(pid, "SIGKILL"); } catch { /* already gone */ }
  });

  const endSleeper = (): void => {
    writeFileSync(stopFile, "");
    try { const pid = recordedPid(pidFile); if (pid) process.kill(pid, "SIGKILL"); } catch { /* already gone */ }
    rmSync(pidFile, { force: true });
    rmSync(stopFile, { force: true });
  };
  // `lsofScript` is the stand-in lsof's body; undefined leaves the real lsof on PATH.
  const detached = async (name: string, lsofScript: string | undefined): Promise<{ r: { code: number | null; stdout: string; stderr: string }; pid: number }> => {
    const detBin = join(dir, `bin-${name}`);
    mkdirSync(detBin, { recursive: true });
    const sleeper = join(dir, "sleeper.cjs");
    writeFileSync(sleeper, `const fs = require("node:fs");\nfs.writeFileSync(${JSON.stringify(pidFile)}, String(process.pid));\nwhile (!fs.existsSync(${JSON.stringify(stopFile)})) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);\n`);
    writeFileSync(join(detBin, "claude"), `#!/bin/sh\n"${process.execPath}" -e 'const { spawn } = require("node:child_process"); spawn(process.execPath, [process.argv[1]], { detached: true, stdio: "ignore" }).unref()' "${sleeper}"\nwhile [ ! -s "${pidFile}" ]; do sleep 0.05; done\ncat "${answer}"\n`);
    chmodSync(join(detBin, "claude"), 0o755);
    if (lsofScript !== undefined) { writeFileSync(join(detBin, "lsof"), lsofScript); chmodSync(join(detBin, "lsof"), 0o755); }
    // A quarter of a minute, under the row's 30 s: a reviewer that stalls is ended by the CLI before this file's cleanup runs.
    const r = await run(["--execute", "--case", "neg-1560-eperm-cleanup", "--out", join(dir, `out-${name}`), "--timeout-min", "0.25", "--survivor-wait-ms", "300"], detBin);
    return { r, pid: Number(readFileSync(pidFile, "utf8")) };
  };

  // A stand-in lsof answering the recorded sleeper's pid, so the wiring and the exit status hold on a host with no lsof (hosted CI has none, GitLab#2850 review 77-R1-2).
  it("names the process, does not signal it, and exits 1 (stand-in lsof, every host)", async () => {
    const { r, pid } = await detached("stub", `#!/bin/sh\nprintf 'p%s\\ng1\\ncsleeper\\nfcwd\\n' "$(cat "${pidFile}")"\n`);
    expect(r.stdout).toContain("neg-1560-eperm-cleanup defect negative: CLEAN");
    expect(r.stderr).toContain(`pid ${pid} (sleeper, working directory)`);
    expect(r.stderr).toContain("not signalled: not in the reviewer's process group");
    expect(r.code).toBe(1);
    // Not signalled: the process is still there for the test to end.
    expect(() => process.kill(pid, 0)).not.toThrow();
    endSleeper();
  });

  it.skipIf(spawnSync("lsof", ["-v"], { stdio: "ignore" }).error !== undefined)("the real lsof names the detached process too", async () => {
    const { r, pid } = await detached("real", undefined);
    expect(r.stderr).toContain(`pid ${pid} (`);
    expect(r.code).toBe(1);
    expect(() => process.kill(pid, 0)).not.toThrow();
    endSleeper();
  });
});

describe("a pid read back for cleanup (GitLab #4252, 625-S2-1)", () => {
  it("is signalled only above 1, so an empty file signals nothing", () => {
    const file = join(scratch, "recorded.pid");
    const read = (text: string): number | undefined => { writeFileSync(file, text); return recordedPid(file); };
    expect(Number("")).toBe(0);
    expect(["", "0", "1", "-5", "4.5", "gone"].map(read)).toEqual([undefined, undefined, undefined, undefined, undefined, undefined]);
    expect(read("4242\n")).toBe(4242);
  });
});

// GitLab#2850, review 77-R1-1: one group SIGKILL races a fork, so a member forked while it is delivered stays in the reviewer's group. The fake reviewer leaves a fork loop
// in its own group and exits; the CLI must end the whole group before it returns (it kills again on every poll), name no "still had members" line and exit 0.
describe("review-replay --execute when a reviewer leaves a fork loop in its own process group (GitLab#2850)", () => {
  const dir = join(scratch, "forkloop");
  const pgidFile = join(dir, "pgid");
  const marker = join(dir, "forking");
  afterAll(() => {
    // Only the group this test's fake reviewer led is signalled, by the pid it recorded.
    try { const pgid = recordedPid(pgidFile); if (pgid) process.kill(-pgid, "SIGKILL"); } catch { /* already gone */ }
  });

  it("leaves no process alive in the reviewer's group when it returns", async () => {
    const fBin = join(dir, "bin");
    mkdirSync(fBin, { recursive: true });
    writeFileSync(join(fBin, "claude"), `#!/bin/sh\necho $$ > "${pgidFile}"\n( while :; do sleep 30 & [ -e "${marker}" ] || : > "${marker}"; done ) > /dev/null 2>&1 &\nwhile [ ! -e "${marker}" ]; do sleep 0.05; done\ncat "${answer}"\n`);
    chmodSync(join(fBin, "claude"), 0o755);
    writeFileSync(join(fBin, "lsof"), "#!/bin/sh\nexit 1\n");
    chmodSync(join(fBin, "lsof"), 0o755);
    const r = await run(["--execute", "--case", "neg-1560-eperm-cleanup", "--out", join(dir, "out"), "--timeout-min", "1", "--survivor-wait-ms", "300"], fBin);
    const pgid = Number(readFileSync(pgidFile, "utf8"));
    expect(r.stderr).not.toContain("still had members");
    let alive: string | undefined;
    try { process.kill(-pgid, 0); alive = "members remain"; } catch (e) { alive = (e as NodeJS.ErrnoException).code; }
    expect(alive).toBe("ESRCH");
    expect(r.code).toBe(0);
  });
});

// A holder in the reviewer's own group is named as such; where lsof gives no answer the case says the check did not run, and the run ends with a line saying so, with exit 0.
describe("review-replay --execute survivor check wording (GitLab#2850)", () => {
  const dir = join(scratch, "wording");
  const pgidFile = join(dir, "pgid");

  it("calls a holder in the reviewer's own process group by that name, and exits 1", async () => {
    const wBin = join(dir, "bin-group");
    mkdirSync(wBin, { recursive: true });
    writeFileSync(join(wBin, "claude"), `#!/bin/sh\necho $$ > "${pgidFile}"\ncat "${answer}"\n`);
    chmodSync(join(wBin, "claude"), 0o755);
    writeFileSync(join(wBin, "lsof"), `#!/bin/sh\nprintf 'p4242\\ng%s\\ncfake\\nfcwd\\n' "$(cat "${pgidFile}")"\n`);
    chmodSync(join(wBin, "lsof"), 0o755);
    const r = await run(["--execute", "--case", "neg-1560-eperm-cleanup", "--out", join(dir, "out-group"), "--timeout-min", "1", "--survivor-wait-ms", "300"], wBin);
    expect(r.stderr).toContain("pid 4242 (fake, working directory) still hold");
    expect(r.stderr).toContain("in the reviewer's own process group");
    expect(r.stderr).not.toContain("not in the reviewer's process group");
    expect(r.code).toBe(1);
  });

  it("prints survivor check not run per case and at the end when lsof gives no answer, and exits 0", async () => {
    const wBin = join(dir, "bin-unavailable");
    mkdirSync(wBin, { recursive: true });
    writeFileSync(join(wBin, "claude"), `#!/bin/sh\ncat "${answer}"\n`);
    chmodSync(join(wBin, "claude"), 0o755);
    writeFileSync(join(wBin, "lsof"), "#!/bin/sh\necho 'lsof: boom' >&2\nexit 1\n");
    chmodSync(join(wBin, "lsof"), 0o755);
    const r = await run(["--execute", "--case", "neg-1560-eperm-cleanup", "--out", join(dir, "out-unavailable"), "--timeout-min", "1", "--survivor-wait-ms", "300"], wBin);
    expect(r.stderr).toContain("survivor check not run: lsof could not look: lsof: boom");
    expect(r.stderr).toContain("survivor check not run for 1 case(s)");
    expect(r.code).toBe(0);
  });
});

// GitLab#2850, review 77-R2-1: the bound-reached branch. The stand-in reviewer's descendant (perl) forks a child that exits at once, then leaves the reviewer's group
// without reaping it and stays alive: the child's zombie keeps the group present, which the kernel answers with EPERM (macOS) or success (Linux) on every poll, so the
// wait reaches its bound on both. The bound is passed in (--group-wait-ms) so the test stays well inside the test timeout. perl is in the node:bookworm image (perl-base).
describe("review-replay --execute when the reviewer's process group still has members at the wait bound (GitLab#2850)", () => {
  const dir = join(scratch, "zombiegroup");
  const parentPidFile = join(dir, "perl.pid");
  afterAll(() => {
    // Only the perl process this test's stand-in started is signalled, by the pid it recorded; its zombie child goes with it.
    try { const pid = recordedPid(parentPidFile); if (pid) process.kill(pid, "SIGKILL"); } catch { /* already gone */ }
  });

  it("prints the still-had-members line and the end-of-run count, and exits 1", async () => {
    const zBin = join(dir, "bin");
    mkdirSync(zBin, { recursive: true });
    const perl = `my $p = fork(); if (!$p) { POSIX::_exit(0) } setpgrp(0, 0); select(undef, undef, undef, 0.1); open(F, ">${parentPidFile}"); print F $$; close F; sleep 600;`;
    writeFileSync(join(zBin, "claude"), `#!/bin/sh\nperl -MPOSIX -e '${perl}' > /dev/null 2>&1 &\nwhile [ ! -s "${parentPidFile}" ]; do sleep 0.05; done\ncat "${answer}"\n`);
    chmodSync(join(zBin, "claude"), 0o755);
    writeFileSync(join(zBin, "lsof"), "#!/bin/sh\nexit 1\n");
    chmodSync(join(zBin, "lsof"), 0o755);
    const r = await run(["--execute", "--case", "neg-1560-eperm-cleanup", "--out", join(dir, "out"), "--timeout-min", "1", "--survivor-wait-ms", "300", "--group-wait-ms", "300"], zBin);
    expect(r.stdout).toContain("neg-1560-eperm-cleanup defect negative: CLEAN");
    // The per-case line itself (the end-of-run count line also says "still had members", so a bare substring would not prove it).
    expect(r.stderr).toMatch(/reviewer process group \d+ still had members 0\.3 s after SIGKILL/);
    expect(r.stderr).toContain("reviewer process groups that still had members after the wait (named above): 1");
    expect(r.code).toBe(1);
  });
});

// GitLab#2850, review 77-S1-1: the helper children (lsof, git) get none of the reviewer's model credentials. PLANTED carries an ANTHROPIC_* key the run's own environment holds.
describe("review-replay --execute helper children's environment (GitLab#2850)", () => {
  const dir = join(scratch, "helperenv");
  const lsofEnvFile = join(dir, "lsof-env.txt");
  const gitEnvFile = join(dir, "git-env.txt");

  it("gives lsof and git no ANTHROPIC_* or CLAUDE_* variable, and keeps PATH", async () => {
    const hBin = join(dir, "bin");
    mkdirSync(hBin, { recursive: true });
    const realGit = spawnSync("sh", ["-c", "command -v git"], { encoding: "utf8" }).stdout.trim();
    writeFileSync(join(hBin, "claude"), `#!/bin/sh\ncat "${answer}"\n`);
    chmodSync(join(hBin, "claude"), 0o755);
    writeFileSync(join(hBin, "lsof"), `#!/bin/sh\nenv >> "${lsofEnvFile}"\nexit 1\n`);
    chmodSync(join(hBin, "lsof"), 0o755);
    writeFileSync(join(hBin, "git"), `#!/bin/sh\nenv >> "${gitEnvFile}"\nexec "${realGit}" "$@"\n`);
    chmodSync(join(hBin, "git"), 0o755);
    const r = await run(["--execute", "--case", "neg-1560-eperm-cleanup", "--out", join(dir, "out"), "--timeout-min", "1", "--survivor-wait-ms", "300"], hBin);
    expect(r.code).toBe(0);
    for (const file of [lsofEnvFile, gitEnvFile]) {
      const names = readFileSync(file, "utf8").split("\n").filter((l) => l.includes("=")).map((l) => l.slice(0, l.indexOf("=")));
      expect({ file: file.slice(dir.length), model: names.filter((n) => /^(ANTHROPIC_|CLAUDE_)/.test(n)), path: names.includes("PATH") }).toEqual({ file: file.slice(dir.length), model: [], path: true });
    }
  });
});

// GitLab#2850 leftover (b): a case directory that is not removable at first and is removed by the final cleanup is one "could not remove" line and exit 0.
// The first fake reviewer locks a directory in its case directory (read-only, holding a file), the second unlocks it, by a path the first recorded. No timed wait.
describe("review-replay --execute when a locked case directory is unlocked by a later case (GitLab#2850)", () => {
  const dir = join(scratch, "transient");
  const lockedFile = join(dir, "locked.txt");
  afterAll(() => {
    try { chmodSync(readFileSync(lockedFile, "utf8").trim(), 0o755); } catch { /* not recorded */ }
  });

  it.skipIf(process.getuid?.() === 0)("exits 0, prints one could-not-remove line and no left-behind line", async () => {
    const tBin = join(dir, "bin");
    mkdirSync(tBin, { recursive: true });
    writeFileSync(join(tBin, "claude"), `#!/bin/sh\ncase_dir=$(cd .. && pwd -P)\nif [ -s "${lockedFile}" ]; then chmod 755 "$(cat "${lockedFile}")"; else\n  mkdir "$case_dir/locked"; echo x > "$case_dir/locked/f"; chmod 555 "$case_dir/locked"; echo "$case_dir/locked" > "${lockedFile}"\nfi\ncat "${answer}"\n`);
    chmodSync(join(tBin, "claude"), 0o755);
    const r = await run(["--execute", "--case", "neg-1560-eperm-cleanup", "--case", "neg-1507-barrier-budget", "--out", join(dir, "out"), "--timeout-min", "1", "--survivor-wait-ms", "300"], tBin);
    expect(r.stderr.match(/could not remove /g)).toHaveLength(1);
    expect(r.stderr).not.toContain("left behind");
    expect(r.code).toBe(0);
  });
});

// GitLab#2850 leftover (a): the end-of-run check reads a path it fails to look at as still there. The reviewer removes search permission from the
// temporary folder holding the work directory, so neither removal can succeed and neither path can be looked at; existsSync reads that as absent and exited 0.
describe("review-replay --execute when the temporary folder cannot be searched (GitLab#2850)", () => {
  const dir = join(scratch, "unsearchable");
  const tmpRoot = join(dir, "tmp");
  const checkoutFile = join(dir, "checkout.txt");
  const listedUnder = (): string[] => spawnSync("git", ["worktree", "list", "--porcelain"], { cwd: REPO_ROOT, encoding: "utf8" }).stdout.split("\n").filter((line) => line.startsWith("worktree ") && line.includes(basename(scratch)));
  const cleanUp = (): void => {
    try { chmodSync(tmpRoot, 0o755); } catch { /* never made */ }
    // The CLI's own removal failed (that is the row), so the repository still lists the checkout: remove that entry, and only that one.
    let checkout = "";
    try { checkout = readFileSync(checkoutFile, "utf8").trim(); } catch { /* the reviewer did not run */ }
    if (checkout !== "") spawnSync("git", ["worktree", "remove", "--force", checkout], { cwd: REPO_ROOT });
    rmSync(tmpRoot, { recursive: true, force: true });
  };
  afterAll(cleanUp);

  it.skipIf(process.getuid?.() === 0)("still names the directory left behind and exits 1", async () => {
    const uBin = join(dir, "bin");
    mkdirSync(uBin, { recursive: true });
    mkdirSync(tmpRoot);
    writeFileSync(join(uBin, "claude"), `#!/bin/sh\npwd -P > "${checkoutFile}"\nchmod 000 "$(cd ../../.. && pwd -P)"\ncat "${answer}"\n`);
    chmodSync(join(uBin, "claude"), 0o755);
    const r = await run(["--execute", "--case", "neg-1560-eperm-cleanup", "--out", join(dir, "out"), "--timeout-min", "1", "--survivor-wait-ms", "300"], uBin, { TMPDIR: tmpRoot });
    expect(r.stdout).toContain("neg-1560-eperm-cleanup defect negative: CLEAN");
    expect(r.stderr).toMatch(/directories left behind \(not removed\): /);
    expect(r.code).toBe(1);
  });

  it.skipIf(process.getuid?.() === 0)("leaves no git worktree entry under its folder once the row has cleaned up", () => {
    cleanUp();
    expect(listedUnder(), "worktree entries left under the test's folder").toEqual([]);
  });
});

describe("review-replay --escapes against GitLab's rate limit (GitLab #2004)", () => {
  it("backs off and retries on HTTP 429 instead of ending with 'could not read GitLab'", async () => {
    const r = await run(["--escapes", "--since", "2026-11-19T00:00:00Z"]);
    expect({ code: r.code, stdout: r.stdout.trim() }).toEqual({ code: 0, stdout: "traced escapes since 2026-11-19T00:00:00.000Z: 0 (); without a replay case: 0" });
    expect(r.stderr.match(/GitLab answered 429 \(rate limit\); retrying in \d+ s/g)).toHaveLength(2);
    expect(readFileSync(glabCalls, "utf8").trim()).toBe("3");
  });
});
