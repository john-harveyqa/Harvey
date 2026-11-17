import { execFile } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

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
writeFileSync(join(bin, "claude"), `#!/bin/sh\nenv > "${dump}"\ncat "${answer}"\n`);
chmodSync(join(bin, "claude"), 0o755);

// Values that must not cross: a Harvey credential, both GitLab token spellings, a Node option the
// launch guard allows (so the CLI itself starts), and the nested-session marker.
const PLANTED = { HARVEY_ENGAGEMENT_TOKEN: "planted-harvey", GITLAB_TOKEN: "planted-gitlab", GLAB_TOKEN: "planted-glab", NODE_OPTIONS: "--max-old-space-size=3072", CLAUDECODE: "1" };

function run(args: string[]): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((done) => {
    execFile(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src/cli/review-replay.ts"), ...args], { cwd: REPO_ROOT, encoding: "utf8", env: { ...process.env, ...PLANTED, PATH: `${bin}:${process.env.PATH ?? ""}` } }, (error, stdout, stderr) => {
      done({ code: error ? (typeof error.code === "number" ? error.code : null) : 0, stdout, stderr });
    });
  });
}

describe("review-replay --execute (the shipping spawn)", () => {
  it("runs a case through the fake reviewer, scores it, and the child sees none of the planted values", async () => {
    const out = join(scratch, "out");
    const r = await run(["--execute", "--case", "neg-1560-eperm-cleanup", "--out", out, "--timeout-min", "1"]);
    expect({ code: r.code, stderr: r.stderr }).toEqual({ code: 0, stderr: "" });
    expect(r.stdout).toContain("neg-1560-eperm-cleanup defect negative: CLEAN");
    const env = Object.fromEntries(readFileSync(dump, "utf8").split("\n").filter((l) => l.includes("=")).map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));
    expect(env.PATH?.startsWith(bin)).toBe(true);
    expect(env.HOME).toBe(process.env.HOME);
    const leaked = Object.keys(env).filter((name) => /^(HARVEY_|GITLAB_|GLAB_|NODE_OPTIONS$|CLAUDECODE$)/.test(name));
    expect(leaked).toEqual([]);
    expect(Object.values(env).filter((v) => v.startsWith("planted-"))).toEqual([]);
    expect(readFileSync(join(out, "neg-1560-eperm-cleanup.score.json"), "utf8")).toContain('"outcome": "clean"');
  });

  it("refuses to run a case under a reviewer it is not recorded as clean for", async () => {
    const r = await run(["--dry-run", "--case", "neg-1507-barrier-budget", "--reviewer", "acceptance"]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("not recorded as clean for the acceptance reviewer");
  });
});
