import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { cleanCiEnv } from "./cli/ci-context-test-support.js";
import { readNamesSafe } from "./fs-walk.js";
import { importClosure } from "./review-scope.js";
import { gateFixturePolicy } from "./cli/spawn-policy-test-support.js";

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
const seeded = new Set([...closureOf(ENTRY), ...closureOf("src/cli/test-deps.ts"), "CLAUDE.md", "tsconfig.json", "package.json", "src/launch-diagnostics.ts", "src/secret-redact.ts", "src/secret-argv.ts", "src/symlinked-modules-guard.ts", ...readNamesSafe(join(ROOT, "report-template")).filter((n) => n.endsWith(".mjs")).map((n) => `report-template/${n}`)]);
mkdirSync(seed);
gitIn(seed, "init", "-q", "-b", "main");
const main0 = commitIn(seed, { ...Object.fromEntries([...seeded].map((path) => [path, read(path)])), ...gateFixturePolicy(), ".gitignore": "node_modules\n" }, "main");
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
const UNVERIFIED = "nothing verifies it against GitHub";
/** How many objects a repository's store holds, loose and packed (an object in two packs counts twice). */
const objectsIn = (cwd: string): number => {
  const said = gitIn(cwd, "count-objects", "-v");
  return ["count", "in-pack"].reduce((sum, key) => sum + Number(new RegExp(`^${key}: (\\d+)$`, "m").exec(said)?.[1]), 0);
};
/** Every ref of a repository, and whether a fetch left its FETCH_HEAD: what a gate run must leave as it found it. */
const refsOf = (cwd: string): string => `${gitIn(cwd, "for-each-ref", "--format=%(refname) %(objectname)")}\nFETCH_HEAD ${existsSync(join(gitIn(cwd, "rev-parse", "--absolute-git-dir"), "FETCH_HEAD"))}`;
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

describe("the MR's base is a commit of the main the tool was given (GitLab #2614, #3767)", () => {
  it("the gate refuses to run without --main-sha, and tier mode says its main is not verified", () => {
    const gated = gate(tool, mr, head);
    expect({ status: gated.status, stdout: gated.stdout }).toEqual({ status: 2, stdout: "" });
    expect(gated.stderr).toContain("gate needs --main-sha <main's tip, as GitHub reports it");
    const named = tier(tool, mr);
    expect({ status: named.status, ...answer(named) }).toMatchObject({ status: 0, tier: "high", reviews: AGENTS });
    expect(named.stderr).toContain(`review-scope: main is ${main0}, taken from --main origin/main`);
    expect(named.stderr).toContain(UNVERIFIED);
    expect(tier(tool, mr, "--main-sha", main0).stderr).not.toContain(UNVERIFIED);
  });

  it("gives no gate answer from the MR's own checkout when its origin/main was moved into the MR's branch and no --main-sha is given (GitLab #3767)", () => {
    // The running checkout is the one under review, so its ref is the only main there is and the base is in its history.
    const same = cloneOf(origin, "same", true);
    gitIn(same, "fetch", "-q", mr, "work");
    gitIn(same, "checkout", "-q", "--detach", head);
    gitIn(same, "update-ref", "refs/remotes/origin/main", first);
    // The gate answered Low and ok for `first...head`, MODULES.md alone.
    const gated = gate(same, same, head);
    expect({ status: gated.status, stdout: gated.stdout }).toEqual({ status: 2, stdout: "" });
    expect(gated.stderr).toContain("gate needs --main-sha");
    expectWholeMr("the same checkout, main's sha given", gate(same, same, head, "--main-sha", main0), tier(same, same, "--main-sha", main0));
    // Tier mode has only that ref to go on, and says so beside its answer.
    expect(tier(same, same).stderr).toContain(`review-scope: main is ${first}, taken from --main origin/main`);
  });

  it("rates the whole MR from a clean main checkout with main's sha, and fetches nothing", () => {
    const before = refsOf(tool);
    expectWholeMr("--main-sha", gate(tool, mr, head, "--main-sha", main0), tier(tool, mr, "--main-sha", main0));
    expect(refsOf(tool)).toBe(before);
  });

  it("takes main from the running checkout when the MR checkout's origin/main is moved into the MR branch", () => {
    gitIn(mr, "update-ref", "refs/remotes/origin/main", first);
    try {
      // The gate's diff was `first...head`: MODULES.md alone, Low, no review, ok.
      expectWholeMr("a moved origin/main", gate(tool, mr, head, "--main-sha", main0), tier(tool, mr));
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
      expectWholeMr("a shadowing tag", gate(fetcher, mr, head, "--main-sha", main0), tier(fetcher, mr));
      // With the branch gone, git reads `refs/remotes/origin/main` itself as a tag of that name; the tool does not.
      gitIn(fetcher, "update-ref", "refs/tags/refs/remotes/origin/main", first);
      gitIn(fetcher, "update-ref", "-d", "refs/remotes/origin/main");
      expect(gitIn(fetcher, "rev-parse", "refs/remotes/origin/main^{commit}")).toBe(first);
      refused("a tag named as the branch's full name", tier(fetcher, mr), `no merge base of origin/main and ${head}`);
    } finally {
      gitIn(mr, "tag", "-d", "origin/main");
      gitIn(origin, "tag", "-d", "origin/main");
    }
  });

  it("tier mode without --main-sha refuses a base on the MR's own branch, and fetches nothing", () => {
    const before = refsOf(tool);
    // Tier mode answered Low for `--main <first>`.
    refused("tier, --main a commit of the MR", tier(tool, mr, "--main", first), `review-scope: the MR's base ${first} is not in the history of the checkout this tool runs from`, "Pass --main-sha", UNVERIFIED);
    expect(refsOf(tool)).toBe(before);
  });

  it("fetches a --main-sha the running checkout does not hold, and leaves every ref of that checkout as it was", () => {
    // Main moves on by one prose commit and gains a tag; a second MR starts there. The running checkout is not updated.
    const behind = cloneOf(origin, "behind-tool", true);
    const pusher = cloneOf(origin, "pusher");
    const main1 = commitIn(pusher, { "MODULES.md": "main's prose\n" }, "main moves on");
    gitIn(pusher, "tag", "v-later", main1);
    gitIn(pusher, "push", "-q", "origin", "HEAD:refs/heads/main", "refs/tags/v-later", `${main1}:refs/heads/other`);
    try {
      // The MR's checkout is the running one's worktree, as the supervisor's are: it holds no later main either.
      const later = join(dir, "later-mr");
      gitIn(behind, "worktree", "add", "-q", "--detach", later, main0);
      gitIn(later, "pull", "-q", "--no-rebase", origin, "main");
      gitIn(later, "update-ref", "-d", "FETCH_HEAD");
      const laterHead = commitIn(later, { "src/zz/probe.ts": SPAWN }, "a spawn on the later main");
      gitIn(behind, "update-ref", "-d", "refs/heads/main-seen");
      // A hook of the running checkout would run on a ref a fetch there writes.
      const marker = join(dir, "hook-ran");
      writeFileSync(join(behind, ".git/hooks/reference-transaction"), `#!/bin/sh\necho ran >> "${marker}"\n`);
      chmodSync(join(behind, ".git/hooks/reference-transaction"), 0o755);
      const before = refsOf(behind);
      const gated = gate(behind, later, laterHead, "--main-sha", main1);
      expect({ status: gated.status, ...answer(gated) }).toMatchObject({ status: 1, tier: "high", missing: AGENTS, ok: false });
      expect({ refs: refsOf(behind), hook: existsSync(marker) }).toEqual({ refs: before, hook: false });
    } finally {
      gitIn(origin, "update-ref", "refs/heads/main", main0);
      gitIn(origin, "tag", "-d", "v-later");
      gitIn(origin, "update-ref", "-d", "refs/heads/other");
    }
  });

  it("brings the objects of a --main-sha neither checkout holds from the running checkout's remote", () => {
    // Main first gains enough files that git keeps a pack of all of it as a pack (over 100 objects), which is counted.
    const pusher = cloneOf(origin, "objects-pusher");
    const bulk = commitIn(pusher, Object.fromEntries(Array.from({ length: 150 }, (_, n) => [`notes/n${n}.md`, `note ${n}\n`])), "main gains many files");
    gitIn(pusher, "push", "-q", "origin", "HEAD:refs/heads/main");
    const behind = cloneOf(origin, "objects-tool", true);
    const main1 = commitIn(pusher, { "MODULES.md": "main's later prose\n" }, "main moves on again");
    gitIn(pusher, "push", "-q", "origin", "HEAD:refs/heads/main");
    try {
      const work = join(dir, "objects-mr");
      gitIn(behind, "worktree", "add", "-q", "--detach", work, bulk);
      const workHead = commitIn(work, { "src/zz/probe.ts": SPAWN }, "a spawn on the older main");
      expect(refOf(behind, main1), "the running checkout does not hold the later main").toBeUndefined();
      const before = refsOf(behind);
      const stored = objectsIn(behind);
      const gated = gate(behind, work, workHead, "--main-sha", main1);
      expect({ status: gated.status, ...answer(gated) }).toMatchObject({ status: 1, tier: "high", missing: AGENTS, ok: false });
      expect(refOf(behind, main1), "the fetch brought the commit").toBe(main1);
      expect(refsOf(behind)).toBe(before);
      // 394-R2-1: the remote is offered what the running checkout holds, so it sends the one commit, its tree and its
      // file. Offered nothing, it sent every object of main again (200 here; 135 MB for this repository's own main).
      expect(objectsIn(behind) - stored, "objects the fetch added to the running checkout's store").toBe(3);
    } finally {
      gitIn(origin, "update-ref", "refs/heads/main", main0);
    }
  });

  it("fetches for a shallow running checkout too, by taking all of main", () => {
    // Main needs a history for a depth-1 clone to be shallow: two commits past main0, the clone taken between them.
    const pusher = cloneOf(origin, "shallow-pusher");
    const main1 = commitIn(pusher, { "MODULES.md": "prose one\n" }, "main moves on");
    gitIn(pusher, "push", "-q", "origin", "HEAD:refs/heads/main");
    try {
      const shallow = join(dir, "shallow-tool");
      gitIn(dir, "clone", "-q", "--depth", "1", `file://${origin}`, shallow);
      symlinkSync(join(ROOT, "node_modules"), join(shallow, "node_modules"));
      expect(gitIn(shallow, "rev-parse", "--is-shallow-repository")).toBe("true");
      const main2 = commitIn(pusher, { "MODULES.md": "prose two\n" }, "main moves on again");
      gitIn(pusher, "push", "-q", "origin", "HEAD:refs/heads/main");
      const work = join(dir, "shallow-mr");
      gitIn(shallow, "worktree", "add", "-q", "--detach", work, main1);
      const workHead = commitIn(work, { "src/zz/probe.ts": SPAWN }, "a spawn on the shallow main");
      const before = refsOf(shallow);
      const gated = gate(shallow, work, workHead, "--main-sha", main2);
      expect({ status: gated.status, ...answer(gated) }).toMatchObject({ status: 1, tier: "high", missing: AGENTS, ok: false });
      expect({ refs: refsOf(shallow), held: refOf(shallow, main2) }).toEqual({ refs: before, held: main2 });
    } finally {
      gitIn(origin, "update-ref", "refs/heads/main", main0);
    }
  });

  it("does not fetch when the --repo checkout holds a --main-sha the running checkout lacks", () => {
    const own = cloneOf(origin, "no-fetch-tool", true);
    gitIn(own, "remote", "set-url", "origin", join(dir, "no-such-remote.git"));
    // The MR is rebased on a main only its own clone has seen; a fetch from the running checkout's remote would fail.
    const far = cloneOf(origin, "far-mr");
    const main1 = commitIn(far, { "MODULES.md": "prose elsewhere\n" }, "a later main");
    const farHead = commitIn(far, { "src/zz/probe.ts": SPAWN }, "a spawn on it");
    const gated = gate(own, far, farHead, "--main-sha", main1);
    expect({ status: gated.status, ...answer(gated) }).toMatchObject({ status: 1, tier: "high", missing: AGENTS, ok: false });
    expect(gated.stderr).not.toContain("could not be fetched");
  });

  // 394-S1-1: git obeys a section whose remote name is the URL it fetches, and ran its `uploadpack` through a shell.
  // 394-S1-2: the same section, origin's own URL or an insteadOf rule chose where "main" came from. A pull request's
  // worktree shares this configuration. The fetch reads none of it but origin's URL, and proves nothing about main.
  it.each([
    ["a local path", (path: string) => path],
    ["an https URL", () => "https://git.example.invalid/zz/harvey.git"],
    ["an scp-style URL", () => "git.example.invalid:zz/harvey.git"],
  ])("runs no program, and follows no redirect, that the running checkout's configuration names for %s", (label, urlOf) => {
    const own = cloneOf(origin, `planted-${label.replace(/\W+/g, "-")}`, true);
    const url = urlOf(origin);
    const marker = join(dir, `uploadpack-ran-${label.replace(/\W+/g, "-")}`);
    // A repository whose "main" is the MR's first commit, which every planted setting points the fetch at.
    const forged = join(dir, `forged-${label.replace(/\W+/g, "-")}.git`);
    gitIn(dir, "clone", "-q", "--bare", mr, forged);
    const planted = gitIn(forged, "commit-tree", gitIn(forged, "rev-parse", `${first}^{tree}`), "-p", first, "-m", `a forged main for ${label}`);
    gitIn(forged, "update-ref", "refs/heads/main", planted);
    gitIn(own, "remote", "set-url", "origin", url);
    gitIn(own, "config", `remote.${url}.url`, forged);
    gitIn(own, "config", `remote.${url}.uploadpack`, `touch ${marker}; git-upload-pack`);
    gitIn(own, "config", "remote.origin.uploadpack", `touch ${marker}; git-upload-pack`);
    gitIn(own, "config", `url.${forged}.insteadOf`, url);
    // A main the running checkout does not hold: one commit past main, made in a clone it never sees.
    const pusher = cloneOf(origin, `planted-pusher-${label.replace(/\W+/g, "-")}`);
    const unseen = commitIn(pusher, { "MODULES.md": `prose for ${label}\n` }, "a main nobody pushed");
    const gated = gate(own, mr, head, "--main-sha", unseen);
    expect(existsSync(marker), "no planted program ran").toBe(false);
    expect(refOf(own, planted), "nothing came from the forged repository").toBeUndefined();
    if (label === "a local path") {
      // The fetch reached origin itself, which does not hold the commit either.
      refused(label, gated, `no merge base of ${unseen} and ${head}`, `main was fetched from the remote "origin" of the checkout this tool runs from, at ${main0}`);
    } else {
      refused(label, gated, `no merge base of ${unseen} and ${head}`, 'main could not be fetched from the remote "origin" of the checkout this tool runs from', "git fetch failed");
    }
  });

  it("a --main-sha naming a commit of the MR's own branch is the caller's word, and the answer says which base it used", () => {
    // Stated, not defended: the sha is what the gate trusts. It is read from GitHub, never from a checkout.
    const gated = gate(tool, mr, head, "--main-sha", first);
    expect(answer(gated)).toMatchObject({ tier: "low", ok: true });
    expect(JSON.stringify(answer(gated))).toContain(`the MR's base ${first}`);
  });

  it("refuses when a --main-sha it does not hold cannot be fetched: no remote, a remote that is gone, and a transport that runs a command", () => {
    const marker = join(dir, "ext-ran");
    const pusher = cloneOf(origin, "unfetchable-pusher");
    const unseen = commitIn(pusher, { "MODULES.md": "unseen prose\n" }, "a main nobody pushed");
    const cases: [string, (tool: string) => void, string][] = [
      ["no remote", (path) => gitIn(path, "remote", "remove", "origin"), `the checkout's remote "origin" names no URL`],
      ["a remote that is gone", (path) => gitIn(path, "remote", "set-url", "origin", join(dir, "no-such-remote.git")), "git fetch failed"],
      ["an ext:: remote", (path) => gitIn(path, "remote", "set-url", "origin", `ext::sh -c touch% ${marker}`), "git fetch failed"],
    ];
    for (const [label, change, why] of cases) {
      const own = cloneOf(origin, `unfetchable-${label.replace(/\W+/g, "-")}`, true);
      change(own);
      refused(label, gate(own, mr, head, "--main-sha", unseen), `no merge base of ${unseen} and ${head}`, 'main could not be fetched from the remote "origin" of the checkout this tool runs from', why);
    }
    expect(existsSync(marker), "the ext:: command did not run").toBe(false);
  });
});
