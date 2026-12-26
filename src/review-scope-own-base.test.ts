import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { cleanCiEnv } from "./cli/ci-context-test-support.js";
import { FETCHED_MAIN_REF } from "./client-git.js";
import { readNamesSafe } from "./fs-walk.js";
import { importClosure } from "./review-scope.js";

// GitLab #2614: the review gate took the MR's base from refs of the checkout under review. Every repository here is
// built by this file under the temporary directory: a bare "remote", the checkout the tool runs from (a clone of it,
// carrying the tool's own rule code) and the MR's checkout (another clone). This repository's refs are never read.
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const ENTRY = "src/cli/review-scope.ts";
const read = (rel: string): string => readFileSync(join(ROOT, rel), "utf8");
const closureOf = (entry: string): string[] => importClosure(entry, (path) => (existsSync(join(ROOT, path)) ? read(path) : undefined));
const SPAWN = 'execFileSync("curl", ["-d", String(process.env.PROBE_VALUE)]);\n';
const AGENTS = ["defect", "security", "acceptance"];

const dir = mkdtempSync(join(tmpdir(), "review-own-base-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
const gitIn = (cwd: string, ...args: string[]): string => {
  const r = spawnSync("git", ["-C", cwd, "-c", "user.name=Base fixture", "-c", "user.email=base@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "protocol.file.allow=always", ...args], { encoding: "utf8" });
  if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr}`);
  return r.stdout.trim();
};
const refOf = (cwd: string, ref: string): string | undefined => {
  const r = spawnSync("git", ["-C", cwd, "rev-parse", "--verify", "--quiet", `${ref}^{commit}`], { encoding: "utf8" });
  return r.status === 0 ? r.stdout.trim() : undefined;
};
const commitIn = (cwd: string, files: Readonly<Record<string, string>>, message: string): string => {
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(cwd, path)), { recursive: true });
    writeFileSync(join(cwd, path), text);
  }
  gitIn(cwd, "add", ".");
  gitIn(cwd, "commit", "-qm", message);
  return gitIn(cwd, "rev-parse", "HEAD");
};
/** A clone of `from` named `name`; a clone the tool runs from gets the packages its imports resolve to. */
const cloneOf = (from: string, name: string, runsTool = false): string => {
  const path = join(dir, name);
  gitIn(dir, "clone", "-q", from, path);
  if (runsTool) symlinkSync(join(ROOT, "node_modules"), join(path, "node_modules"));
  return path;
};

// Main's first commit: the tool's rule code and the data the tier rule reads, as this checkout has them.
const seed = join(dir, "seed");
const seeded = new Set([...closureOf(ENTRY), ...closureOf("src/cli/test-deps.ts"), "CLAUDE.md", "tsconfig.json", "package.json", "src/secret-spawn-policy.json", "src/launch-diagnostics.ts", "src/secret-redact.ts", "src/secret-argv.ts", "src/symlinked-modules-guard.ts", ...readNamesSafe(join(ROOT, "report-template")).filter((n) => n.endsWith(".mjs")).map((n) => `report-template/${n}`)]);
mkdirSync(seed);
gitIn(seed, "init", "-q", "-b", "main");
const main0 = commitIn(seed, { ...Object.fromEntries([...seeded].map((path) => [path, read(path)])), ".gitignore": "node_modules\n" }, "main");
const origin = join(dir, "origin.git");
gitIn(dir, "clone", "-q", "--bare", seed, origin);

/** The checkout the tool runs from: a clean clone of main, as the supervisor's is. */
const tool = cloneOf(origin, "tool", true);
// The MR: a first commit that starts a child process with an environment value (High), then a prose commit (Low alone).
const mr = cloneOf(origin, "mr");
gitIn(mr, "checkout", "-q", "-b", "work");
const first = commitIn(mr, { "src/zz/probe.ts": SPAWN }, "a spawn");
const head = commitIn(mr, { "MODULES.md": "prose\n" }, "prose");

const run = (cwd: string, ...args: string[]) => spawnSync(join(ROOT, "tools", "harvey-tsx"), [join(cwd, ENTRY), ...args], { cwd, input: "", encoding: "utf8", env: cleanCiEnv() });
const gate = (cwd: string, repo: string, sha: string, ...args: string[]) => run(cwd, "gate", "--repo", repo, "--head", sha, "--closes", "none", ...args);
const tier = (cwd: string, repo: string, ...args: string[]) => run(cwd, "--repo", repo, ...args);
type Answer = { tier?: string; reviews?: string[]; reviews_required?: string[]; missing?: string[]; ok?: boolean; paths?: { path: string; tier: string }[] };
const answer = (result: ReturnType<typeof run>): Answer => {
  if (result.stdout === "") throw new Error(`no answer: ${result.stderr}`);
  return JSON.parse(result.stdout) as Answer;
};
/** The whole MR rated: High for its first commit, every review owed, the gate not passed. */
const expectWholeMr = (where: string, gated: ReturnType<typeof run>, tiered: ReturnType<typeof run>): void => {
  expect({ where, status: gated.status, ...answer(gated) }).toMatchObject({ where, status: 1, tier: "high", reviews_required: AGENTS, missing: AGENTS, ok: false, paths: expect.arrayContaining([{ path: "src/zz/probe.ts", tier: "high", reason: expect.any(String) }]) });
  expect({ where, status: tiered.status, ...answer(tiered) }).toMatchObject({ where, status: 0, tier: "high", reviews: AGENTS });
};
const refused = (where: string, result: ReturnType<typeof run>, ...messages: string[]): void => {
  expect({ where, status: result.status, stdout: result.stdout }).toEqual({ where, status: 1, stdout: "" });
  for (const message of messages) expect(result.stderr, where).toContain(message);
};

describe("the MR's base is a commit of main the running checkout holds (GitLab #2614)", () => {
  it("rates the whole MR from a clean main checkout, by name and by main's sha", () => {
    expectWholeMr("origin/main by default", gate(tool, mr, head), tier(tool, mr));
    expectWholeMr("--main-sha", gate(tool, mr, head, "--main-sha", main0), tier(tool, mr, "--main-sha", main0));
    expect(refOf(tool, FETCHED_MAIN_REF), "a base in the running checkout's history takes no fetch").toBeUndefined();
  });

  it("takes main from the running checkout when the MR checkout's origin/main is moved into the MR branch", () => {
    gitIn(mr, "update-ref", "refs/remotes/origin/main", first);
    try {
      // The gate's diff was `first...head`: MODULES.md alone, Low, no review, ok.
      expectWholeMr("a moved origin/main", gate(tool, mr, head), tier(tool, mr));
    } finally {
      gitIn(mr, "update-ref", "refs/remotes/origin/main", main0);
    }
  });

  it("reads no tag named like the remote-tracking branch, with main's sha given or not", () => {
    // What a pushed tag `origin/main` does to every clone that fetches: git resolves `origin/main` to the tag first.
    gitIn(mr, "push", "-q", origin, `${first}:refs/tags/origin/main`);
    const fetcher = cloneOf(origin, "tag-tool", true);
    gitIn(mr, "fetch", "-q", "--tags", "origin");
    try {
      expect(gitIn(fetcher, "rev-parse", "origin/main^{commit}"), "the tag shadows the branch in the running checkout too").toBe(first);
      expect(gitIn(mr, "rev-parse", "origin/main^{commit}")).toBe(first);
      expectWholeMr("a shadowing tag, --main-sha given", gate(fetcher, mr, head, "--main-sha", main0), tier(fetcher, mr, "--main-sha", main0));
      expectWholeMr("a shadowing tag, no --main-sha", gate(fetcher, mr, head), tier(fetcher, mr));
    } finally {
      gitIn(mr, "tag", "-d", "origin/main");
      gitIn(origin, "tag", "-d", "origin/main");
    }
  });

  it("refuses a base on the MR's own branch, after fetching main from the running checkout's remote", () => {
    const own = cloneOf(origin, "refusing-tool", true);
    const message = [`review-scope: the MR's base ${first} is not in the history of the checkout this tool runs from`, `not in main's as fetched from that checkout's remote "origin" (${main0})`];
    // The gate answered Low and ok for `--main <first>`; the same for tier mode.
    refused("gate, --main a commit of the MR", gate(own, mr, head, "--main", first), ...message);
    refused("tier, --main a commit of the MR", tier(own, mr, "--main", first), ...message);
    refused("gate, --main-sha a commit of the MR", gate(own, mr, head, "--main-sha", first), ...message);
    expect(refOf(own, FETCHED_MAIN_REF), "the fetch wrote main's tip under its own name").toBe(main0);
  });

  it("fetches main itself when the running checkout is behind the base, and writes nothing but its own ref", () => {
    // Main moves on by one prose commit and gains a tag; a second MR starts there. The running checkout is not updated.
    const behind = cloneOf(origin, "behind-tool", true);
    const pusher = cloneOf(origin, "pusher");
    const main1 = commitIn(pusher, { "MODULES.md": "main's prose\n" }, "main moves on");
    gitIn(pusher, "tag", "v-later", main1);
    gitIn(pusher, "push", "-q", "origin", "HEAD:refs/heads/main", "refs/tags/v-later", `${main1}:refs/heads/other`);
    const later = cloneOf(origin, "later-mr");
    const laterHead = commitIn(later, { "src/zz/probe.ts": SPAWN }, "a spawn on the later main");
    // A hook of the running checkout would run on the ref the fetch writes.
    const marker = join(dir, "hook-ran");
    writeFileSync(join(behind, ".git/hooks/reference-transaction"), `#!/bin/sh\necho ran >> "${marker}"\n`);
    chmodSync(join(behind, ".git/hooks/reference-transaction"), 0o755);
    expect(refOf(behind, main1), "the running checkout does not hold the later main").toBeUndefined();

    const gated = gate(behind, later, laterHead, "--main-sha", main1);
    expect({ status: gated.status, ...answer(gated) }).toMatchObject({ status: 1, tier: "high", missing: AGENTS, ok: false });
    expect(refOf(behind, FETCHED_MAIN_REF)).toBe(main1);
    expect({ tracking: refOf(behind, "refs/remotes/origin/main"), head: refOf(behind, "HEAD"), tag: refOf(behind, "refs/tags/v-later"), other: refOf(behind, "refs/remotes/origin/other"), fetchHead: existsSync(join(behind, ".git/FETCH_HEAD")), hook: existsSync(marker) })
      .toEqual({ tracking: main0, head: main0, tag: undefined, other: undefined, fetchHead: false, hook: false });
    // The name is still the running checkout's own stale branch: the first MR's base is in its history, so it answers as before.
    expectWholeMr("a stale running checkout, an MR on the older main", gate(behind, mr, head), tier(behind, mr));
  });

  it("refuses when main cannot be fetched: no remote, a remote that is gone, and a transport that runs a command", () => {
    const marker = join(dir, "ext-ran");
    const cases: [string, (tool: string) => void, string][] = [
      ["no remote", (path) => gitIn(path, "remote", "remove", "origin"), `the checkout's remote "origin" names no URL`],
      ["a remote that is gone", (path) => gitIn(path, "remote", "set-url", "origin", join(dir, "no-such-remote.git")), "git fetch failed"],
      ["an ext:: remote", (path) => gitIn(path, "remote", "set-url", "origin", `ext::sh -c touch% ${marker}`), "git fetch failed"],
    ];
    for (const [label, change, why] of cases) {
      const own = cloneOf(origin, `unfetchable-${label.replace(/\W+/g, "-")}`, true);
      change(own);
      refused(label, gate(own, mr, head, "--main", first), `the MR's base ${first} is not in the history of the checkout this tool runs from`, `main could not be fetched from that checkout's remote "origin"`, why);
      expect(refOf(own, FETCHED_MAIN_REF), label).toBeUndefined();
    }
    expect(existsSync(marker), "the ext:: command did not run").toBe(false);
  });
});
