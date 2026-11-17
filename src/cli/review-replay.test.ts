import { execFile } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { statSafe } from "../fs-walk.js";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

// The seam src/review-replay.test.ts does not reach: what the CLI hands the `claude` child it spawns
// (GitLab #1923). A fake `claude` first on PATH writes its whole environment to a file and answers
// with one clean verdict, so the real --execute path runs end to end: case lookup, git worktree of
// the case head, brief, spawn, transcript, score.
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const scratch = mkdtempSync(join(tmpdir(), "review-replay-cli-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

const bin = join(scratch, "bin");
const dump = join(scratch, "child-env.txt");
const answer = join(scratch, "answer.jsonl");
mkdirSync(bin);
writeFileSync(answer, `${JSON.stringify({ type: "result", subtype: "success", is_error: false, result: '```json\n{"verdict":"clean","findings":[]}\n```', total_cost_usd: 0, num_turns: 1, duration_ms: 1, usage: {} })}\n`);
writeFileSync(join(bin, "claude"), `#!/bin/sh\nenv > "${dump}"\necho "{\\"type\\":\\"user\\",\\"tool_result\\":\\"ANTHROPIC_API_KEY=$ANTHROPIC_API_KEY\\"}"\necho "child env: $ANTHROPIC_API_KEY" >&2\ncat "${answer}"\n`);
chmodSync(join(bin, "claude"), 0o755);

// Values that must not cross: a Harvey credential, both GitLab token spellings, a Node option the
// launch guard allows (so the CLI itself starts), and the nested-session marker.
const PLANTED = { HARVEY_ENGAGEMENT_TOKEN: "planted-harvey", GITLAB_TOKEN: "planted-gitlab", GLAB_TOKEN: "planted-glab", NODE_OPTIONS: "--max-old-space-size=3072", CLAUDECODE: "1", ANTHROPIC_API_KEY: "sk-ant-replaytest-0123456789abcdefghijkl" };

function run(args: string[]): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((done) => {
    execFile(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src/cli/review-replay.ts"), ...args], { cwd: REPO_ROOT, encoding: "utf8", env: { ...process.env, ...PLANTED, PATH: `${bin}:${process.env.PATH ?? ""}` } }, (error, stdout, stderr) => {
      done({ code: error ? (typeof error.code === "number" ? error.code : null) : 0, stdout, stderr });
    });
  });
}

// The child's own model credential (247-S1-1): it reaches claude, which strips it from its tool
// subprocesses only when CLAUDE_CODE_SUBPROCESS_ENV_SCRUB is set, and the fake claude echoes it into its
// stream and stderr the way a reviewer's `env` would, so the saved evidence must not carry it.
const ANTHROPIC_KEY = "sk-ant-replaytest-0123456789abcdefghijkl";

describe("review-replay --execute (the shipping spawn)", () => {
  const out = join(scratch, "out");
  let r: { code: number | null; stdout: string; stderr: string };
  let env: Record<string, string>;
  beforeAll(async () => {
    mkdirSync(out, { mode: 0o755 });
    r = await run(["--execute", "--case", "neg-1560-eperm-cleanup", "--out", out, "--timeout-min", "1"]);
    env = Object.fromEntries(readFileSync(dump, "utf8").split("\n").filter((l) => l.includes("=")).map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));
  });

  it("runs a case through the fake reviewer and scores it", () => {
    expect({ code: r.code, stderr: r.stderr }).toEqual({ code: 0, stderr: "" });
    expect(r.stdout).toContain("neg-1560-eperm-cleanup defect negative: CLEAN");
    expect(readFileSync(join(out, "neg-1560-eperm-cleanup.score.json"), "utf8")).toContain('"outcome": "clean"');
  });

  it("the child sees none of the planted Harvey, GitLab or Node values", () => {
    expect(env.PATH?.startsWith(bin)).toBe(true);
    expect(env.HOME).toBe(process.env.HOME);
    const leaked = Object.keys(env).filter((name) => /^(HARVEY_|GITLAB_|GLAB_|NODE_OPTIONS$|CLAUDECODE$)/.test(name));
    expect(leaked).toEqual([]);
    expect(Object.values(env).filter((v) => v.startsWith("planted-"))).toEqual([]);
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
