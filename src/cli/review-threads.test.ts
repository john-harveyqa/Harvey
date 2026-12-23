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
// A fake `gh` (GitLab #2723): it logs `gh <operation name>` for each GraphQL document it is sent and
// answers each the way GitHub does for a pull request with no threads and one changed file.
const ghAnswers = {
  reviewThreads: { repository: { pullRequest: { reviewThreads: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [] } } } },
  files: { repository: { pullRequest: { id: "PR_x", reviews: { totalCount: 0 }, files: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [{ path: "a.ts" }] } } } },
  pullRequests: { repository: { pullRequests: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [] } } },
  addPullRequestReview: { addPullRequestReview: { pullRequestReview: { id: "PRR_x" } } },
};
const ghFake = join(scratch, "gh-fake.cjs");
writeFileSync(ghFake, `const fs = require("fs");
const argv = process.argv.slice(2);
const [method, endpoint] = argv.slice(argv.indexOf("--method") + 1);
if (endpoint !== "graphql") {
  fs.appendFileSync(${JSON.stringify(calls)}, "gh rest " + method + " " + endpoint.split("?")[0] + "\\n");
  const path = endpoint.split("?")[0];
  process.stdout.write(JSON.stringify(path === "user" ? { login: "x" } : /\\/pulls\\/\\d+$/.test(path) ? { head: { sha: "e49634d667cfe3637a0d84a5b5a868f769b24efe" } } : path.endsWith("/files") ? [{ filename: "a.ts" }] : []));
  process.exit(0);
}
const input = fs.readFileSync(argv[argv.indexOf("--input") + 1], "utf8");
fs.appendFileSync(${JSON.stringify(join(scratch, "gh-inputs.log"))}, input + "\\n");
const q = JSON.parse(input).query;
const op = ["reviewThreads", "files(", "pullRequests(", "addPullRequestReviewThread(", "addPullRequestReview(", "submitPullRequestReview", "deletePullRequestReview", "addPullRequestReviewThreadReply", "resolveReviewThread"].find((k) => q.includes(k)).replace("(", "");
fs.appendFileSync(${JSON.stringify(calls)}, "gh " + argv.slice(0, 6).join(" ") + " " + op + "\\n");
const answers = ${JSON.stringify(ghAnswers)};
process.stdout.write(JSON.stringify({ data: answers[op] ?? {} }));
`);
writeFileSync(join(bin, "gh"), `#!/bin/sh\nexec "${process.execPath}" "${ghFake}" "$@"\n`);
chmodSync(join(bin, "gh"), 0o755);

function cli(args: string[]): { code: number | null; stdout: string; stderr: string; writes: string[]; gh: string[] } {
  writeFileSync(calls, "");
  const r = spawnSync(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src/cli/review-threads.ts"), ...args], { cwd: REPO_ROOT, encoding: "utf8", timeout: 25_000, env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}` } });
  const logged = readFileSync(calls, "utf8").split("\n").filter(Boolean);
  const writes = logged.filter((l) => !l.startsWith("gh ") && l.includes("--method"));
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, writes, gh: logged.filter((l) => l.startsWith("gh ")).map((l) => l.split(" ").at(-1)!) };
}

describe("review-threads CLI", () => {
  it("plan reads the MR but sends no write, and post sends the POST", () => {
    const plan = cli(["plan", "--forge", "gitlab", "--mr", "77", "--verdict", verdict]);
    expect({ code: plan.code, writes: plan.writes.length }).toEqual({ code: 0, writes: 0 });
    expect(plan.stdout).toContain("would post 1: 77-S1-1");
    const post = cli(["post", "--forge", "gitlab", "--mr", "77", "--verdict", verdict]);
    expect(post.code).toBe(0);
    expect(post.writes).toHaveLength(1);
    expect(post.writes[0]).toContain("POST");
    expect(post.writes[0]).toContain("projects/:id/merge_requests/77/discussions");
    expect(post.stdout).toContain("posted 1: 77-S1-1");
  });

  it("accepts the security reviewer's real id form and refuses an unkeyed finding with exit 2", () => {
    const bad = join(scratch, "bad.json");
    writeFileSync(bad, JSON.stringify({ mr: 77, findings: [{ id: "77-X", class: "c", severity: "important", why: "w" }] }));
    const r = cli(["post", "--forge", "gitlab", "--mr", "77", "--verdict", bad]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("stable id");
    expect(r.writes).toHaveLength(0);
  });

  it("with --forge github, plan only reads the pull request, and post opens one review, adds the thread and submits it, never calling glab (GitLab #2723)", () => {
    const plan = cli(["plan", "--forge", "github", "--pr", "77", "--verdict", verdict]);
    expect({ code: plan.code, gh: plan.gh, writes: plan.writes }).toEqual({ code: 0, gh: ["reviewThreads"], writes: [] });
    expect(plan.stdout).toContain("would post 1: 77-S1-1");
    const post = cli(["post", "--forge", "github", "--pr", "77", "--verdict", verdict]);
    expect({ code: post.code, gh: post.gh }).toEqual({ code: 0, gh: ["reviewThreads", "files", "addPullRequestReview", "addPullRequestReviewThread", "submitPullRequestReview"] });
    expect(readFileSync(calls, "utf8")).not.toMatch(/^api projects/m);
    expect(post.stdout).toContain("posted 1: 77-S1-1");
  });

  // GitLab #3297: nothing ran the command with --api, so dropping the route selection left every test green.
  it("with --api rest, plan reads the pull request over the REST routes and sends no GraphQL document", () => {
    const rest = cli(["plan", "--pr", "77", "--api", "rest", "--verdict", verdict]);
    expect(rest.stderr).toBe("");
    expect(rest.stdout).toContain("would post 1: 77-S1-1");
    expect(rest.gh).toContain("repos/john-harveyqa/Harvey/pulls/77/ccr/review_threads");
    expect(rest.gh.filter((c) => c !== "user" && !c.startsWith("repos/"))).toEqual([]);
    const graphql = cli(["plan", "--pr", "77", "--verdict", verdict]);
    expect(graphql.gh).toEqual(["reviewThreads"]);
  });

  it("keeps --mr for GitLab and --pr for GitHub: a crossed or unknown forge flag exits 2 before any call", () => {
    const cases: [string[], string][] = [
      [["--forge", "github", "--mr", "77", "--pr", "77"], "--mr names a GitLab merge request"],
      [["--mr", "77"], "add --forge gitlab"],
      [["--forge", "gitlab", "--pr", "77"], "drop --forge gitlab"],
      [["--forge", "gitlab", "--repo", "a/b", "--mr", "77"], "drop --forge gitlab"],
      [["--forge", "gitea", "--mr", "77"], "--forge must be gitlab or github"],
      [["--forge", "github", "--repo", "nope", "--pr", "77"], "--repo must be owner/name"],
    ];
    for (const [args, message] of cases) {
      const r = cli(["plan", ...args, "--verdict", verdict]);
      expect({ args, code: r.code, calls: r.gh.length + r.writes.length, refused: r.stderr.includes(message) }).toEqual({ args, code: 2, calls: 0, refused: true });
    }
  });

  it("with --forge github, a verdict or reply carrying a token exits 1, stderr names the rule and a hidden excerpt, and nothing sent or printed holds it (519-S1-1, 519-R2-1)", () => {
    const inputs = join(scratch, "gh-inputs.log");
    const leaks = ["glpat-abcdefghij1234567890", "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", "Bearer abcdef1234567890abcdef", "API_KEY=supersecretvalue123"];
    const leaky = join(scratch, "leaky.json");
    writeFileSync(leaky, JSON.stringify({ mr: 77, findings: leaks.map((why, i) => ({ id: `77-R1-${i + 1}`, class: "c", severity: "important", why })) }));
    for (const args of [["plan", "--forge", "github", "--pr", "77", "--verdict", leaky], ["post", "--forge", "github", "--pr", "77", "--verdict", leaky], ["resolve", "--forge", "github", "--pr", "77", "--id", "77-R1-1", "--reason", "fixed", "--text", leaks[1]!]]) {
      writeFileSync(inputs, "");
      const r = cli(args);
      expect({ args, code: r.code, writes: r.gh.filter((op) => !["reviewThreads", "files", "pullRequests"].includes(op)) }).toEqual({ args, code: 1, writes: [] });
      expect(r.stderr).toContain("refusing to publish to GitHub");
      expect(r.stderr).toMatch(/77-R1-\d: [a-z0-9 +,-]+: ".*\[hidden: /);
      const sent = readFileSync(inputs, "utf8");
      for (const leak of leaks) {
        const value = leak.replace(/^(Bearer |API_KEY=)/, "");
        expect(sent).not.toContain(value);
        expect(r.stderr + r.stdout).not.toContain(value);
      }
    }
  });

  it("with --forge github, plan and post carry a security finding in full, and one carrying a token exits 1 naming it before any write (GitLab#2742)", () => {
    const inputs = join(scratch, "gh-inputs.log");
    const secure = (why: string): string => { const f = join(scratch, "secure.json"); writeFileSync(f, JSON.stringify({ mr: 77, pass: "security", findings: [{ id: "77-S1-1", class: "guard bypass", severity: "important", why }] })); return f; };
    const ok = secure("reaches the sandbox root");
    const plan = cli(["plan", "--forge", "github", "--pr", "77", "--verdict", ok]);
    expect({ code: plan.code, out: plan.stdout.includes("would post 1: 77-S1-1") }).toEqual({ code: 0, out: true });
    writeFileSync(inputs, "");
    const post = cli(["post", "--forge", "github", "--pr", "77", "--verdict", ok]);
    expect({ code: post.code, out: post.stdout.includes("posted 1: 77-S1-1") }).toEqual({ code: 0, out: true });
    const sentFull = readFileSync(inputs, "utf8");
    expect(sentFull).toContain("reaches the sandbox root");
    expect(sentFull).not.toContain("held privately");
    const leak = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    for (const cmd of ["plan", "post"]) {
      writeFileSync(inputs, "");
      const r = cli([cmd, "--forge", "github", "--pr", "77", "--verdict", secure(`printed ${leak}`)]);
      expect({ cmd, code: r.code, writes: r.gh.filter((op) => !["reviewThreads", "files", "pullRequests"].includes(op)) }).toEqual({ cmd, code: 1, writes: [] });
      expect(r.stderr).toMatch(/77-S1-1: vendor key prefix/);
      expect(readFileSync(inputs, "utf8") + r.stderr + r.stdout).not.toContain(leak);
    }
  });

  it("with --forge github, a home or scratch path is sent as a placeholder and counted on a rewritten: line (519-R2-1)", () => {
    const inputs = join(scratch, "gh-inputs.log");
    const pathy = join(scratch, "pathy.json");
    writeFileSync(pathy, JSON.stringify({ mr: 77, findings: [{ id: "77-R1-1", class: "c", severity: "important", why: "probe /Users/someone/proj/x.ts and /private/tmp/claude-501/s/probe.ts" }] }));
    for (const args of [["post", "--forge", "github", "--pr", "77", "--verdict", pathy], ["resolve", "--forge", "github", "--pr", "77", "--id", "77-R1-1", "--reason", "wrong", "--text", "see /home/runner/work/x"]]) {
      writeFileSync(inputs, "");
      const r = cli(args);
      const sent = readFileSync(inputs, "utf8");
      expect(sent).not.toMatch(/\/Users\/someone|\/private\/tmp|\/home\/runner/);
      if (args[0] === "post") {
        expect({ code: r.code, rewritten: r.stdout.split("\n").filter((l) => l.startsWith("rewritten:")) }).toEqual({ code: 0, rewritten: ["rewritten: 77-R1-1: 2 local paths replaced with [local path]"] });
        expect(sent).toContain("probe [local path] and [local path]");
      } else {
        // No thread of ours exists on the fake, so resolve stops after reading; the reply was already made safe.
        expect(r.stderr).toContain("no thread of yours for finding 77-R1-1");
      }
    }
  });

  it("with no --forge, plan, post, resolve and count go to GitHub pull requests and never call glab (GitLab #2730)", () => {
    const plan = cli(["plan", "--pr", "77", "--verdict", verdict]);
    expect({ code: plan.code, gh: plan.gh, writes: plan.writes }).toEqual({ code: 0, gh: ["reviewThreads"], writes: [] });
    const post = cli(["post", "--pr", "77", "--verdict", verdict]);
    expect({ code: post.code, gh: post.gh }).toEqual({ code: 0, gh: ["reviewThreads", "files", "addPullRequestReview", "addPullRequestReviewThread", "submitPullRequestReview"] });
    expect(readFileSync(calls, "utf8")).not.toMatch(/^api projects/m);
    const resolve = cli(["resolve", "--pr", "77", "--id", "77-S1-1", "--reason", "fixed"]);
    expect({ code: resolve.code, gh: resolve.gh, glab: resolve.writes.length }).toEqual({ code: 1, gh: ["reviewThreads"], glab: 0 });
    const count = cli(["count", "--days", "30", "--json"]);
    expect({ code: count.code, gh: count.gh }).toEqual({ code: 0, gh: ["pullRequests"] });
    expect(JSON.parse(count.stdout)).toMatchObject({ forge: "github" });
  });

  it("count says which forge's threads it counted and names the command for the other", () => {
    const gl = cli(["count", "--forge", "gitlab", "--days", "30"]);
    expect(gl.code).toBe(0);
    expect(gl.stdout).toContain("scope: GitLab merge requests only; GitHub pull-request threads are not included (run count, the default, for those)");
    expect(gl.gh).toEqual([]);
    const gh = cli(["count", "--days", "30"]);
    expect(gh.code).toBe(0);
    expect(gh.stdout).toContain("GitLab merge-request threads are not included (run count --forge gitlab for those)");
    const json = cli(["count", "--forge", "github", "--days", "30", "--json"]);
    expect(JSON.parse(json.stdout)).toMatchObject({ forge: "github", total: 0, scope: expect.stringContaining("run count --forge gitlab for those") });
    expect(json.gh).toEqual(["pullRequests"]);
  });

  it("names a local failure as such rather than blaming GitLab", () => {
    const r = cli(["resolve", "--forge", "gitlab", "--mr", "77", "--id", "77-S1-9", "--reason", "fixed"]);
    expect(r.code).toBe(1);
    expect(r.stderr).toContain("no thread for finding 77-S1-9");
    expect(r.stderr).not.toContain("GitLab call failed");
  });
});
