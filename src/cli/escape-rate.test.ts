import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

// The line that ships (GitLab #1928): src/cli/escape-rate.ts builds the git argv and picks the
// default ref, which the library tests in src/escape-rate.test.ts never reach. A fake `git` and
// `glab` first on PATH record their argv; glab answers `[]` for every endpoint and git answers 7.
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const scratch = mkdtempSync(join(tmpdir(), "escape-rate-cli-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

const gitCalls = join(scratch, "git.log");
const bin = join(scratch, "bin");
mkdirSync(bin);
writeFileSync(join(bin, "git"), `#!/bin/sh\necho "$*" >> "${gitCalls}"\necho 7\n`);
writeFileSync(join(bin, "glab"), "#!/bin/sh\necho '[]'\n");
// GitLab #2726: red hours also read GitHub through `gh`; a fake that records its argv and lists no run keeps the test off the real API.
const ghCalls = join(scratch, "gh.log");
writeFileSync(join(bin, "gh"), `#!/bin/sh\necho "$*" >> "${ghCalls}"\necho '{"total_count":0,"workflow_runs":[]}'\n`);
chmodSync(join(bin, "gh"), 0o755);
chmodSync(join(bin, "git"), 0o755);
chmodSync(join(bin, "glab"), 0o755);

function cli(args: string[]): { code: number | null; stdout: string; stderr: string; git: string[] } {
  writeFileSync(gitCalls, "");
  writeFileSync(ghCalls, "");
  const r = spawnSync(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src/cli/escape-rate.ts"), ...args], { cwd: REPO_ROOT, encoding: "utf8", timeout: 25_000, env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}` } });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, git: readFileSync(gitCalls, "utf8").split("\n").filter(Boolean) };
}

// A glab that answers HTTP 429 for its first two calls ("twice"), or for every call with a Retry-After beyond what the run waits ("never-clears").
function rateLimitedCli(kind: "twice" | "never-clears"): { code: number | null; stdout: string; stderr: string; calls: number; starts: number[] } {
  const dir = mkdtempSync(join(scratch, "limited-"));
  const times = join(dir, "times");
  const count = join(dir, "n");
  writeFileSync(join(dir, "glab"), kind === "twice"
    ? `#!/bin/sh\n"${process.execPath}" -e 'console.log(Date.now())' >> "${times}"\nn=$(cat "${count}" 2>/dev/null || echo 0)\nn=$((n+1))\necho $n > "${count}"\nif [ "$n" -le 2 ]; then echo "glab: HTTP 429" >&2; exit 1; fi\necho '[]'\n`
    : `#!/bin/sh\nn=$(cat "${count}" 2>/dev/null || echo 0)\necho $((n+1)) > "${count}"\necho "glab: HTTP 429 Retry-After: 999" >&2\nexit 1\n`);
  chmodSync(join(dir, "glab"), 0o755);
  const r = spawnSync(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src/cli/escape-rate.ts"), "--days", "7", "--json"], { cwd: REPO_ROOT, encoding: "utf8", timeout: 25_000, env: { ...process.env, PATH: `${dir}:${bin}:${process.env.PATH ?? ""}` } });
  const starts = kind === "twice" ? readFileSync(times, "utf8").split("\n").filter(Boolean).map(Number) : [];
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, calls: Number(readFileSync(count, "utf8").trim()), starts };
}

describe("escape-rate CLI against GitLab's rate limit (GitLab #2249)", () => {
  it("backs off on HTTP 429 and then reports, instead of ending on the first one", () => {
    const r = rateLimitedCli("twice");
    expect({ code: r.code, retries: r.stderr.match(/GitLab answered 429 \(rate limit\); retrying in \d+ s/g)?.length }).toEqual({ code: 0, retries: 2 });
    expect((JSON.parse(r.stdout) as { mergeCount: number }).mergeCount).toBe(7);
    expect(r.calls).toBeGreaterThan(3);
    // GitLab #3507: paced a second apart; the slack is the stand-in's own start-up.
    expect(r.starts).toHaveLength(r.calls);
    expect(Math.min(...r.starts.slice(1).map((t, i) => t - r.starts[i]!))).toBeGreaterThan(700);
  });

  it("exits 1 with nothing reported, naming the request not fetched, when the limit does not clear", () => {
    const r = rateLimitedCli("never-clears");
    expect({ code: r.code, stdout: r.stdout, calls: r.calls }).toEqual({ code: 1, stdout: "", calls: 1 });
    expect(r.stderr).toContain("so nothing is reported");
    expect(r.stderr).toContain("Retry-After 999 s");
    expect(r.stderr).toMatch(/projects\/:id\/pipelines\?ref=main.* and everything after it was not fetched/);
  });
});

describe("escape-rate CLI (the shipping line)", () => {
  it("counts merges on the first-parent line of origin/main by default", () => {
    const r = cli(["--days", "7", "--json"]);
    expect(r.code, r.stderr).toBe(0);
    expect(r.git).toHaveLength(1);
    expect(r.git[0]).toMatch(/^rev-list --merges --first-parent --count --since=\S+ --until=\S+ origin\/main$/);
    expect((JSON.parse(r.stdout) as { mergeCount: number; ref: string }).mergeCount).toBe(7);
  });

  it("passes --ref through as the counted ref", () => {
    const r = cli(["--days", "7", "--json", "--ref", "release/x"]);
    expect(r.code, r.stderr).toBe(0);
    expect(r.git[0]).toMatch(/ release\/x$/);
  });
});

describe("escape-rate CLI reads GitHub through gh (GitLab #2726)", () => {
  const ghLog = (): string[] => readFileSync(ghCalls, "utf8").split("\n").filter(Boolean);

  it("asks GitHub for main's push runs of the ci workflow by default, and reports GitLab alone when it lists none", () => {
    const r = cli(["--days", "7", "--json"]);
    expect(r.code, r.stderr).toBe(0);
    // The window and its lookback, then one query for runs from before the lookback (523-R1-1); never an unbounded listing.
    expect(ghLog()).toHaveLength(2);
    expect(ghLog()[0]).toMatch(/^api repos\/john-harveyqa\/Harvey\/actions\/workflows\/ci\.yml\/runs\?branch=main&event=push&created=\S+&per_page=100&page=1$/);
    expect(ghLog()[1]).toMatch(/&created=%3C\S+&per_page=1$/);
    expect((JSON.parse(r.stdout) as { red: { sources: { mode: string; github: number; cutover: null } } }).red.sources).toMatchObject({ mode: "auto", github: 0, cutover: null });
  });

  it("makes no GitHub call under --ci gitlab, and names another repository with --github-repo", () => {
    expect(cli(["--days", "7", "--json", "--ci", "gitlab"]).code).toBe(0);
    expect(ghLog()).toEqual([]);
    cli(["--days", "7", "--json", "--github-repo", "o/r"]);
    expect(ghLog()[0]).toMatch(/^api repos\/o\/r\/actions\/workflows\/ci\.yml\/runs/);
  });

  it("refuses a bad --ci or --github-repo with exit 2 before any read", () => {
    for (const args of [["--ci", "both"], ["--github-repo", "no-slash"], ["--github-repo", "a/b;c"], ["--github-since", "nope"]]) {
      const r = cli(["--days", "7", ...args]);
      expect(r.code, args.join(" ")).toBe(2);
    }
    expect(ghLog()).toEqual([]);
  });

  it("fails with nothing reported when gh cannot be read", () => {
    const dir = mkdtempSync(join(scratch, "nogh-"));
    writeFileSync(join(dir, "gh"), "#!/bin/sh\necho 'gh: not logged in' >&2\nexit 1\n");
    chmodSync(join(dir, "gh"), 0o755);
    const r = spawnSync(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src/cli/escape-rate.ts"), "--days", "7", "--json"], { cwd: REPO_ROOT, encoding: "utf8", timeout: 25_000, env: { ...process.env, PATH: `${dir}:${bin}:${process.env.PATH ?? ""}` } });
    expect({ code: r.status, stdout: r.stdout }).toEqual({ code: 1, stdout: "" });
    expect(r.stderr).toContain("so nothing is reported");
  });
});
