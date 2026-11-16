import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

// The seam the library tests do not reach: the CLI's own command dispatch (GitLab #1924). A fake
// `glab` first on PATH records every call; GETs answer `[]`, writes answer `{}`.
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const scratch = mkdtempSync(join(tmpdir(), "review-threads-cli-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

const verdict = join(scratch, "verdict.json");
writeFileSync(verdict, JSON.stringify({ mr: 77, pass: "security", findings: [{ id: "77-S1-1", class: "c", severity: "important", why: "w" }] }));
const calls = join(scratch, "calls.log");
const bin = join(scratch, "bin");
const glab = join(bin, "glab");
mkdirSync(bin);
writeFileSync(glab, `#!/bin/sh\necho "$*" >> "${calls}"\ncase "$*" in *--method*) echo '{}';; *) echo '[]';; esac\n`);
chmodSync(glab, 0o755);

function cli(args: string[]): { code: number | null; stdout: string; stderr: string; writes: string[] } {
  writeFileSync(calls, "");
  const r = spawnSync(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src/cli/review-threads.ts"), ...args], { cwd: REPO_ROOT, encoding: "utf8", timeout: 25_000, env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}` } });
  const writes = readFileSync(calls, "utf8").split("\n").filter((l) => l.includes("--method"));
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, writes };
}

describe("review-threads CLI", () => {
  it("plan reads the MR but sends no write, and post sends the POST", () => {
    const plan = cli(["plan", "--mr", "77", "--verdict", verdict]);
    expect({ code: plan.code, writes: plan.writes.length }).toEqual({ code: 0, writes: 0 });
    expect(plan.stdout).toContain("would post 1: 77-S1-1");
    const post = cli(["post", "--mr", "77", "--verdict", verdict]);
    expect(post.code).toBe(0);
    expect(post.writes).toHaveLength(1);
    expect(post.writes[0]).toContain("POST");
    expect(post.writes[0]).toContain("projects/:id/merge_requests/77/discussions");
    expect(post.stdout).toContain("posted 1: 77-S1-1");
  });

  it("accepts the security reviewer's real id form and refuses an unkeyed finding with exit 2", () => {
    const bad = join(scratch, "bad.json");
    writeFileSync(bad, JSON.stringify({ mr: 77, findings: [{ id: "77-X", class: "c", severity: "important", why: "w" }] }));
    const r = cli(["post", "--mr", "77", "--verdict", bad]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("stable id");
    expect(r.writes).toHaveLength(0);
  });

  it("names a local failure as such rather than blaming GitLab", () => {
    const r = cli(["resolve", "--mr", "77", "--id", "77-S1-9", "--reason", "fixed"]);
    expect(r.code).toBe(1);
    expect(r.stderr).toContain("no thread for finding 77-S1-9");
    expect(r.stderr).not.toContain("GitLab call failed");
  });
});
