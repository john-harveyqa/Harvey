// Offline coverage for the corpus-clone-cache safety logic (#1571). No network: `isFreshClone`
// operates on a LOCAL git repo built with plain `git` commands, and `cloneAtPinCached`'s cache-HIT
// path is proven to skip the network entirely by pointing its "repo" at one that does not exist —
// a real fetch attempt would throw, so a clean copy proves the network was never touched.
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, renameSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { readNamesSafe, readRecursiveSafe } from "../fs-walk.js";
import { SecretInArgvError } from "../secret-argv.js";
import { CorpusCloneError, cloneAtPin, cloneAtPinCached, ensureCorpusCloneCache, isFreshClone } from "./corpus-clone.js";

// Passthrough spy so one test can make the final slot swap fail (GitLab #1739).
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return { ...actual, renameSync: vi.fn(actual.renameSync) };
});

const dirs: string[] = [];
function tmp(prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(d);
  return d;
}
afterEach(() => {
  vi.unstubAllEnvs();
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function git(dir: string, ...args: string[]): void {
  execFileSync("git", ["-C", dir, ...args], { stdio: "ignore" });
}

function commitOneFile(dir: string): string {
  git(dir, "init", "-q");
  git(dir, "config", "user.email", "test@example.com");
  git(dir, "config", "user.name", "test");
  writeFileSync(join(dir, "marker.txt"), "pinned content\n");
  git(dir, "add", "marker.txt");
  git(dir, "commit", "-q", "-m", "pin");
  return execFileSync("git", ["-C", dir, "rev-parse", "HEAD"]).toString().trim();
}

function gitOutput(dir: string, ...args: string[]): string {
  return execFileSync("git", ["-C", dir, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}

function offlineOrigin(): { repo: string; source: string; pin: string; tree: string } {
  vi.stubEnv("GIT_CONFIG_GLOBAL", "/dev/null");
  vi.stubEnv("GIT_CONFIG_NOSYSTEM", "1");
  vi.stubEnv("GIT_ALLOW_PROTOCOL", "file");
  const source = tmp("clone-origin-");
  const repo = "harvey-offline-fixture/corpus-clone";
  const config = [
    [`url.${pathToFileURL(source).href}.insteadOf`, `https://github.com/${repo}`],
    ["fetch.unpackLimit", "1"],
    ["gc.autoDetach", "false"],
    ["maintenance.autoDetach", "false"],
  ];
  vi.stubEnv("GIT_CONFIG_COUNT", String(config.length));
  for (const [index, [key, value]] of config.entries()) {
    vi.stubEnv(`GIT_CONFIG_KEY_${index}`, key);
    vi.stubEnv(`GIT_CONFIG_VALUE_${index}`, value);
  }
  commitOneFile(source);
  symlinkSync("marker.txt", join(source, "link.txt"));
  git(source, "add", "link.txt");
  git(source, "commit", "-q", "-m", "pinned relative link");
  const pin = gitOutput(source, "rev-parse", "HEAD");
  const tree = gitOutput(source, "rev-parse", "HEAD^{tree}");
  writeFileSync(join(source, "marker.txt"), "newer upstream content\n");
  git(source, "commit", "-q", "-am", "advance upstream beyond pin");
  return { repo, source, pin, tree };
}

function gitSnapshot(dir: string): Array<[string, string]> {
  const gitDir = join(dir, ".git");
  return readRecursiveSafe(gitDir).sort()
    .filter((path) => lstatSync(join(gitDir, path)).isFile())
    .map((path) => [path, readFileSync(join(gitDir, path)).toString("base64")]);
}

interface GitTraceEvent {
  event: string;
  argv?: string[];
}

function readGitTrace(path: string): GitTraceEvent[] {
  return readFileSync(path, "utf8").trim().split("\n").map((line) => JSON.parse(line) as GitTraceEvent);
}

function expectNoMaintenance(trace: GitTraceEvent[]): void {
  const maintenance = trace.filter((event) => event.event === "child_start"
    && event.argv?.some((arg) => /(?:^|[\\/])(?:git-)?(?:maintenance|gc|repack)(?:\.exe)?$/.test(arg)));
  expect(maintenance.map((event) => event.argv)).toEqual([]);
}

describe("whole-pin seed cache slot (#2153)", () => {
  it("seeds a pristine exact pin without an unused copy and reuses it without another fetch", () => {
    const { repo, pin } = offlineOrigin();
    const cache = tmp("whole-pin-seed-");
    const trace = join(tmp("whole-pin-trace-"), "git.jsonl");
    vi.stubEnv("GIT_TRACE2_EVENT", trace);
    const slot = ensureCorpusCloneCache(repo, pin, cache);
    expect(slot).toBe(join(cache, repo.replaceAll("/", "__")));
    expect(isFreshClone(slot, pin)).toBe(true);
    expect(readNamesSafe(cache)).toEqual([repo.replaceAll("/", "__")]);
    const fetches = () => readGitTrace(trace).filter((entry) => entry.event === "start" && entry.argv?.includes("fetch")).length;
    expect(fetches()).toBe(1);
    expect(ensureCorpusCloneCache(repo, pin, cache)).toBe(slot);
    expect(fetches()).toBe(1);
    expectNoMaintenance(readGitTrace(trace));
  });
});

// GitLab #1739: the slot may be the only local copy of a pin whose upstream is gone, so a failed
// refresh must leave it exactly as it was.
describe("cache slot replacement is atomic (#1739)", () => {
  function seedDirtySlot(): { repo: string; source: string; pin: string; cache: string; slot: string } {
    const { repo, source, pin } = offlineOrigin();
    const cache = tmp("slot-atomic-");
    const slot = ensureCorpusCloneCache(repo, pin, cache);
    writeFileSync(join(slot, "only-local-copy.txt"), "irreplaceable\n");
    expect(isFreshClone(slot, pin)).toBe(false);
    return { repo, source, pin, cache, slot };
  }
  const slotName = (repo: string) => repo.replaceAll("/", "__");

  it("keeps an existing slot and fails loudly when the upstream is unreachable", () => {
    const { repo, source, pin, cache, slot } = seedDirtySlot();
    const before = gitSnapshot(slot);
    rmSync(source, { recursive: true, force: true });
    expect(() => ensureCorpusCloneCache(repo, pin, cache)).toThrow();
    expect(readFileSync(join(slot, "only-local-copy.txt"), "utf8")).toBe("irreplaceable\n");
    expect(readFileSync(join(slot, "marker.txt"), "utf8")).toBe("pinned content\n");
    expect(gitSnapshot(slot)).toEqual(before);
    expect(readNamesSafe(cache)).toEqual([slotName(repo)]);
  });

  it("replaces a dirty slot with a clean pin and leaves no sibling directory behind", () => {
    const { repo, pin, cache, slot } = seedDirtySlot();
    expect(ensureCorpusCloneCache(repo, pin, cache)).toBe(slot);
    expect(isFreshClone(slot, pin)).toBe(true);
    expect(existsSync(join(slot, "only-local-copy.txt"))).toBe(false);
    expect(readNamesSafe(cache)).toEqual([slotName(repo)]);
  });

  it("puts the old slot back when the swap itself fails", () => {
    const { repo, pin, cache, slot } = seedDirtySlot();
    const rename = vi.mocked(renameSync);
    const real = rename.getMockImplementation()!;
    rename.mockImplementation((from, to) => {
      if (to === slot && String(from).endsWith(`${sep}new`)) throw new Error("injected swap failure");
      real(from, to);
    });
    try {
      expect(() => ensureCorpusCloneCache(repo, pin, cache)).toThrow("injected swap failure");
    } finally {
      rename.mockImplementation(real);
    }
    expect(readFileSync(join(slot, "only-local-copy.txt"), "utf8")).toBe("irreplaceable\n");
    expect(readNamesSafe(cache)).toEqual([slotName(repo)]);
  });

  it("restores the aside copy a crashed swap left when no slot exists", () => {
    const { repo, source, pin, cache, slot } = seedDirtySlot();
    const swap = `${slot}.swap-crashed`;
    mkdirSync(swap);
    renameSync(slot, join(swap, "old"));
    rmSync(source, { recursive: true, force: true });
    expect(() => ensureCorpusCloneCache(repo, pin, cache)).toThrow();
    expect(readFileSync(join(slot, "only-local-copy.txt"), "utf8")).toBe("irreplaceable\n");
    expect(readNamesSafe(cache)).toEqual([slotName(repo)]);
  });

  // GitLab #1745: leftovers of a crash during the clone (partial `new`, no `old`) and after the
  // rename-in (stale `old` beside a live slot) used to sit beside a present slot forever.
  it("sweeps and names leftover swap directories of both crash shapes once the slot is at the pin", () => {
    const { repo, pin } = offlineOrigin();
    const cache = tmp("slot-sweep-");
    const slot = ensureCorpusCloneCache(repo, pin, cache);
    const partial = `${slot}.swap-partial`;
    mkdirSync(join(partial, "new"), { recursive: true });
    writeFileSync(join(partial, "new", "half.txt"), "half a clone\n");
    const stale = `${slot}.swap-stale`;
    mkdirSync(join(stale, "old"), { recursive: true });
    writeFileSync(join(stale, "old", "marker.txt"), "superseded\n");
    const unrelated = join(cache, `${slotName(repo)}-other`);
    mkdirSync(unrelated);
    const stderr = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      expect(ensureCorpusCloneCache(repo, pin, cache)).toBe(slot);
      const lines = stderr.mock.calls.map((call) => String(call[0]));
      expect(lines.some((line) => line.includes(`removed leftover swap directory ${partial} (a partial clone`))).toBe(true);
      expect(lines.some((line) => line.includes(`removed leftover swap directory ${stale} (a superseded aside copy`))).toBe(true);
    } finally {
      stderr.mockRestore();
    }
    expect(readNamesSafe(cache).sort()).toEqual([slotName(repo), `${slotName(repo)}-other`]);
    expect(isFreshClone(slot, pin)).toBe(true);
  });

  it("restores the aside copy with the newest mtime out of three, whatever the name or readdir order, and names the others", () => {
    const { repo, source, pin, cache, slot } = seedDirtySlot();
    // The newest by mtime sorts in the MIDDLE by name, so ascending name, descending name and
    // readdir order each pick a different wrong copy.
    const copies = [
      { swap: `${slot}.swap-aaaa`, content: "oldest copy\n", at: "2026-11-01T00:00:00Z" },
      { swap: `${slot}.swap-mmmm`, content: "newest copy\n", at: "2026-11-03T00:00:00Z" },
      { swap: `${slot}.swap-zzzz`, content: "middle copy\n", at: "2026-11-02T00:00:00Z" },
    ];
    for (const { swap, content } of copies) {
      mkdirSync(join(swap, "old"), { recursive: true });
      writeFileSync(join(swap, "old", "which.txt"), content);
    }
    renameSync(slot, join(tmp("slot-moved-"), "gone"));
    for (const { swap, at } of copies) utimesSync(swap, new Date(at), new Date(at));
    rmSync(source, { recursive: true, force: true });
    const stderr = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      expect(() => ensureCorpusCloneCache(repo, pin, cache)).toThrow();
      const lines = stderr.mock.calls.map((call) => String(call[0]));
      expect(lines).toContain(`  corpus-clone-cache: restored ${slot} from interrupted swap ${copies[1]!.swap}`);
      for (const other of [copies[0]!, copies[2]!]) {
        expect(lines.some((line) => line.includes(`older aside copy ${join(other.swap, "old")} was not restored`))).toBe(true);
        expect(existsSync(join(other.swap, "old", "which.txt"))).toBe(true);
      }
    } finally {
      stderr.mockRestore();
    }
    expect(readFileSync(join(slot, "which.txt"), "utf8")).toBe("newest copy\n");
  });

  it("never sweeps a sibling target's own slot whose name merely starts with <slot>.swap-", () => {
    const { repo, pin } = offlineOrigin();
    const cache = tmp("slot-sibling-");
    const slot = ensureCorpusCloneCache(repo, pin, cache);
    const siblingSlot = `${slot}.swap-lookalike`;
    mkdirSync(join(siblingSlot, ".git"), { recursive: true });
    writeFileSync(join(siblingSlot, "marker.txt"), "another target's checkout\n");
    const stderr = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      ensureCorpusCloneCache(repo, pin, cache);
      expect(stderr.mock.calls.map((call) => String(call[0])).some((line) => line.includes(siblingSlot))).toBe(false);
    } finally {
      stderr.mockRestore();
    }
    expect(readFileSync(join(siblingSlot, "marker.txt"), "utf8")).toBe("another target's checkout\n");
  });

  it("keeps the only copy and names it when the swap and the restore both fail", () => {
    const { repo, pin, cache, slot } = seedDirtySlot();
    const rename = vi.mocked(renameSync);
    const real = rename.getMockImplementation()!;
    rename.mockImplementation((from, to) => {
      if (to === slot) throw new Error("injected rename failure");
      real(from, to);
    });
    let message = "";
    try {
      ensureCorpusCloneCache(repo, pin, cache);
    } catch (error) {
      message = (error as Error).message;
    } finally {
      rename.mockImplementation(real);
    }
    const swapName = readNamesSafe(cache).find((n) => n.includes(".swap-"));
    expect(swapName).toBeDefined();
    const old = join(cache, swapName!, "old");
    expect(readFileSync(join(old, "only-local-copy.txt"), "utf8")).toBe("irreplaceable\n");
    expect(message).toContain(old);
  });

  it("populates a missing slot in a cache directory that does not exist yet", () => {
    const { repo, pin } = offlineOrigin();
    const cache = join(tmp("slot-fresh-"), "not-yet");
    const slot = ensureCorpusCloneCache(repo, pin, cache);
    expect(isFreshClone(slot, pin)).toBe(true);
    expect(readNamesSafe(cache)).toEqual([slotName(repo)]);
  });
});

function recordingCloneGit(pin: string): { calls: () => string[][]; root: string } {
  const root = tmp("clone-argv-boundary-");
  const log = join(root, "argv.jsonl");
  writeFileSync(log, "");
  writeFileSync(join(root, "git"), `#!${process.execPath}
const { appendFileSync } = require("node:fs");
const args = process.argv.slice(2);
appendFileSync(${JSON.stringify(log)}, JSON.stringify(args) + "\\n");
if (args.includes("rev-parse")) process.stdout.write(${JSON.stringify(pin)});
if (args.includes("remote") || args.includes("fetch")) process.exitCode = 23;
`, { mode: 0o700 });
  vi.stubEnv("PATH", `${root}${delimiter}${process.env.PATH ?? ""}`);
  return { root, calls: () => readFileSync(log, "utf8").trim().split("\n").filter(Boolean).map((line) => JSON.parse(line) as string[]) };
}

describe("clone repository input boundary (#1778)", () => {
  const pin = "a".repeat(40);
  const canary = "CLONE_ARGV_1778_CANARY";
  const invalid = [
    `owner/repo?access_token=${canary}`, `owner/repo#${canary}`,
    `https://user:${canary}@github.com/owner/repo`, `user:${canary}@owner/repo`,
    `owner/repo%3Ftoken%3D${canary}`, `owner/repo\\${canary}`,
    `owner/repo\n${canary}`, "owner/repo ", "owner/.", "owner/..", "owner/repo/extra",
    "owner/repo\n", "owner/repo\r", "owner/repo\r\n", "owner/repo\u2028", "owner/repo\u2029",
  ];
  const modes = ["direct", "uncached", "cold-cache", "warm-cache+verify"] as const;

  it.each(modes.flatMap((mode) => invalid.map((repo, index) => ({ mode, repo, index }))))(
    "refuses unsafe repository $index on $mode before any Git or cache mutation",
    ({ mode, repo }) => {
      const fixture = recordingCloneGit(mode === "cold-cache" ? "0".repeat(40) : pin);
      const cacheDir = tmp("clone-unsafe-cache-");
      const cached = join(cacheDir, repo.replace(/\//g, "__"));
      mkdirSync(join(cached, ".git"), { recursive: true });
      writeFileSync(join(cached, "marker"), "retain cached bytes");
      const into = tmp("clone-unsafe-output-");
      const run = () => mode === "direct" ? cloneAtPin(repo, pin, into)
        : cloneAtPinCached(repo, pin, into, mode === "uncached" ? undefined : cacheDir, mode === "warm-cache+verify");
      let failure: unknown;
      try { run(); } catch (error) { failure = error; }
      expect(failure).toBeInstanceOf(SecretInArgvError);
      expect(String(failure)).toContain("expected a bare GitHub owner/repository slug");
      expect(String(failure)).not.toContain(canary);
      expect(fixture.calls()).toEqual([]);
      expect(readFileSync(join(cached, "marker"), "utf8")).toBe("retain cached bytes");
      expect(existsSync(join(into, "marker"))).toBe(false);
    },
  );

  it.each([
    `https://user:${canary}@github.com/owner/repo`,
    `https://github.com/owner/repo?token=${canary}`,
    `git@github.com:owner/repo#${canary}`,
  ])("the actual dynamic-validation CLI refuses credential-bearing repo URLs before Git (%#)", (url) => {
    const fixture = recordingCloneGit(pin);
    const cli = fileURLToPath(new URL("../cli/dynamic-validate.ts", import.meta.url));
    const result = spawnSync(process.execPath, ["--import", "tsx", cli, url, "--pin", pin], {
      encoding: "utf8", timeout: 15_000,
      env: { ...process.env, TMPDIR: fixture.root },
    });
    expect(result.error).toBeUndefined();
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("SecretInArgvError");
    expect(result.stderr).toContain("expected a bare GitHub owner/repository slug");
    expect(result.stdout + result.stderr).not.toContain(canary);
    expect(fixture.calls()).toEqual([]);
  });
});

describe("isFreshClone", () => {
  it("is true for a clean checkout at the pinned commit", () => {
    const dir = tmp("clone-valid-");
    const sha = commitOneFile(dir);
    expect(isFreshClone(dir, sha)).toBe(true);
  });

  it("is false when HEAD does not match the pinned commit", () => {
    const dir = tmp("clone-stale-");
    commitOneFile(dir);
    expect(isFreshClone(dir, "0".repeat(40))).toBe(false);
  });

  it("is false for a dirty working tree — a partial or corrupted checkout", () => {
    const dir = tmp("clone-dirty-");
    const sha = commitOneFile(dir);
    writeFileSync(join(dir, "marker.txt"), "mutated after checkout\n");
    expect(isFreshClone(dir, sha)).toBe(false);
  });

  it("is false when the directory is not a git repo at all", () => {
    const dir = tmp("clone-missing-");
    expect(isFreshClone(dir, "0".repeat(40))).toBe(false);
  });

  it("is false for a directory that does not exist", () => {
    expect(isFreshClone(join(tmpdir(), "harvey-does-not-exist-xyz"), "0".repeat(40))).toBe(false);
  });
});

describe("cloneAtPinCached", () => {
  it("copies a valid cache entry rather than cloning — no network reached", () => {
    const cacheDir = tmp("cache-root-");
    const repo = "definitely-not-a-real-org/definitely-not-a-real-repo-xyz";
    const cached = join(cacheDir, repo.replace(/\//g, "__"));
    mkdirSync(cached, { recursive: true });
    const sha = commitOneFile(cached);
    const into = tmp("work-");

    // This repo name is invented and resolves to nothing on GitHub, so a network fetch attempt
    // here would throw — a passing test means the valid cache entry was trusted and copied
    // instead.
    expect(() => cloneAtPinCached(repo, sha, into, cacheDir)).not.toThrow();
    expect(readFileSync(join(into, "marker.txt"), "utf8")).toBe("pinned content\n");
  });

  it("preserves relative symlink targets in the copied checkout", () => {
    const cacheDir = tmp("cache-root-");
    const repo = "definitely-not-a-real-org/definitely-not-a-real-repo-xyz";
    const cached = join(cacheDir, repo.replace(/\//g, "__"));
    mkdirSync(cached, { recursive: true });
    commitOneFile(cached);
    symlinkSync("marker.txt", join(cached, "link.txt"));
    git(cached, "add", "link.txt");
    git(cached, "commit", "-q", "-m", "add relative link");
    const linkedSha = execFileSync("git", ["-C", cached, "rev-parse", "HEAD"]).toString().trim();
    const into = tmp("work-");

    cloneAtPinCached(repo, linkedSha, into, cacheDir);

    expect(readlinkSync(join(into, "link.txt"))).toBe("marker.txt");
    expect(execFileSync("git", ["-C", into, "status", "--porcelain"]).toString()).toBe("");
    expect(isFreshClone(into, linkedSha)).toBe(true);
  });

  it("fails rather than trusting a cached clone when its declared GitHub origin no longer serves the pin", () => {
    const { repo, source, pin } = offlineOrigin();
    const cacheDir = tmp("cache-root-");
    const cached = join(cacheDir, repo.replace(/\//g, "__"));
    cloneAtPinCached(repo, pin, tmp("cache-seed-"), cacheDir);
    // The cached origin still serves the pin; the declared URL now points at an empty repo.
    git(cached, "remote", "set-url", "origin", pathToFileURL(source).href);
    const emptyOrigin = tmp("empty-origin-");
    git(emptyOrigin, "init", "-q");
    vi.stubEnv("GIT_CONFIG_KEY_0", `url.${pathToFileURL(emptyOrigin).href}.insteadOf`);
    const into = tmp("work-");
    const before = gitSnapshot(cached);

    expect(() => cloneAtPinCached(repo, pin, into, cacheDir, true)).toThrow();
    expect(gitSnapshot(cached)).toEqual(before);
  });
});

describe("helper-owned fetch maintenance policy (#1870)", () => {
  it.each(["no-cache", "cold-cache", "warm-cache+verify"] as const)("suppresses maintenance on the %s path", (mode) => {
    const { repo, pin, tree } = offlineOrigin();
    const cacheDir = mode === "no-cache" ? undefined : tmp("fetch-cache-");
    const cached = cacheDir ? join(cacheDir, repo.replace(/\//g, "__")) : undefined;
    if (mode === "warm-cache+verify") {
      cloneAtPinCached(repo, pin, tmp("cache-seed-"), cacheDir);
      // Verification must use the declared URL, not this deliberately unavailable cached origin.
      git(cached!, "remote", "set-url", "origin", pathToFileURL(join(tmp("missing-origin-"), "absent.git")).href);
    }
    const before = mode === "warm-cache+verify" ? gitSnapshot(cached!) : undefined;
    const into = tmp("fetch-work-");
    const traceFile = join(tmp("fetch-trace-"), "git.jsonl");
    vi.stubEnv("GIT_TRACE2_EVENT", traceFile);

    cloneAtPinCached(repo, pin, into, cacheDir, mode !== "no-cache");

    const trace = readGitTrace(traceFile);
    expectNoMaintenance(trace);
    const fetches = trace.filter((event) => event.event === "start" && event.argv?.includes("fetch"))
      .map((event) => event.argv);
    const gitExecutable = expect.stringMatching(/(?:^|[\\/])git(?:\.exe)?$/);
    // A cold slot is cloned into a sibling swap directory and renamed in (GitLab #1739).
    const slotClone = cached && mode === "cold-cache" ? expect.stringContaining(`${cached}.swap-`) : undefined;
    const initial = [gitExecutable, "-C", slotClone ?? cached ?? into, "fetch", "--no-auto-maintenance", "-q", "--depth", "1", "origin", pin];
    const verify = [gitExecutable, "-C", into, "fetch", "--no-auto-maintenance", "-q", "--depth", "1", `https://github.com/${repo}`, pin];
    expect(fetches).toEqual(mode === "no-cache" ? [initial] : mode === "cold-cache" ? [initial, verify] : [verify]);
    expect(gitOutput(into, "rev-parse", "HEAD")).toBe(pin);
    expect(gitOutput(into, "rev-parse", "HEAD^{tree}")).toBe(tree);
    expect(gitOutput(into, "rev-parse", "--is-shallow-repository")).toBe("true");
    expect(gitOutput(into, "rev-list", "HEAD")).toBe(pin);
    expect(gitOutput(into, "status", "--porcelain")).toBe("");
    expect(readFileSync(join(into, "marker.txt"), "utf8")).toBe("pinned content\n");
    expect(readlinkSync(join(into, "link.txt"))).toBe("marker.txt");
    git(into, "fsck", "--full");
    // fetch.unpackLimit=1 exercises normal fetch-created packs independently of maintenance.
    expect(readNamesSafe(join(into, ".git", "objects", "pack")).filter((path) => path.endsWith(".pack")).length).toBeGreaterThan(0);
    if (cached) {
      expect(isFreshClone(cached, pin)).toBe(true);
      expect(gitOutput(cached, "rev-list", "HEAD")).toBe(gitOutput(into, "rev-list", "HEAD"));
      const copiedObjects = gitSnapshot(into).filter(([path]) => path.startsWith("objects/"));
      expect(copiedObjects).toEqual(expect.arrayContaining(gitSnapshot(cached).filter(([path]) => path.startsWith("objects/"))));
      if (before) expect(gitSnapshot(cached)).toEqual(before);
    }
  });

  it.each([false, true])("fails loud for an unavailable pin with cache=%s", (cache) => {
    const { repo, pin } = offlineOrigin();
    const into = tmp("missing-pin-");
    expect(() => cloneAtPinCached(repo, "0".repeat(40), into, cache ? tmp("missing-pin-cache-") : undefined)).toThrow();
    expect(isFreshClone(into, pin)).toBe(false);
  });
});

// GitLab #1399: an unreachable pin used to reach the operator as a byte dump of git's stderr. The
// message now names the host-side cause and says it is a setup failure, not drift in the target.
describe("an unfetchable pin names its cause (#1399)", () => {
  /** Puts a `git` ahead of the real one that answers every fetch with `stderr` and exit 128. */
  function refusingGit(stderr: string): void {
    const bin = tmp("refusing-git-");
    const script = join(bin, "git");
    writeFileSync(script, `#!/bin/sh\nfor a in "$@"; do if [ "$a" = fetch ]; then printf '%s\\n' ${JSON.stringify(stderr)} >&2; exit 128; fi; done\nexec /usr/bin/git "$@"\n`);
    chmodSync(script, 0o755);
    vi.stubEnv("PATH", `${bin}${delimiter}${process.env.PATH ?? ""}`);
  }
  const SUSPENDED = "remote: Your account is suspended. Please visit https://support.github.com for more information.\nfatal: unable to access 'https://github.com/o/r/': The requested URL returned error: 403";
  const failureOf = (run: () => void): Error => {
    try {
      run();
    } catch (error) {
      return error as Error;
    }
    throw new Error("expected the clone to fail");
  };

  it("says the owning account is suspended, and that it is a setup failure", () => {
    refusingGit(SUSPENDED);
    const failure = failureOf(() => cloneAtPin("o/r", "a".repeat(40), tmp("refused-")));
    expect(failure).toBeInstanceOf(CorpusCloneError);
    expect(failure.message).toContain("o/r@aaaaaaaa is not fetchable from https://github.com/o/r");
    expect(failure.message).toContain("the account that owns this repository is suspended");
    expect(failure.message).toContain("setup failure of the pin, not drift");
    expect(failure.message).not.toMatch(/\d+, \d+, \d+/);
  });

  it("tells a bare 403, a missing repository and a missing commit apart", () => {
    const cause = (stderr: string): string => {
      refusingGit(stderr);
      return failureOf(() => cloneAtPin("o/r", "b".repeat(40), tmp("refused-"))).message;
    };
    expect(cause("fatal: unable to access 'x': The requested URL returned error: 403")).toContain("refused access (HTTP 403)");
    expect(cause("remote: Repository not found.\nfatal: repository 'x' not found")).toContain("no such repository, or it is private");
    expect(cause("fatal: remote error: upload-pack: not our ref bbbb")).toContain("no longer serves this commit");
    expect(cause("fatal: something unforeseen")).toContain("git fetch failed (git said: fatal: something unforeseen)");
  });

  it("names the same cause when the cache is warm and only the remote verification is refused", () => {
    const { repo, pin } = offlineOrigin();
    const cache = tmp("verify-cache-");
    ensureCorpusCloneCache(repo, pin, cache);
    refusingGit(SUSPENDED);
    expect(() => cloneAtPinCached(repo, pin, tmp("verify-into-"), cache, true)).toThrow(/suspended.*setup failure of the pin/);
  });
});
