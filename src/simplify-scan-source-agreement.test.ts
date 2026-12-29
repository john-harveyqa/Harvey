import { execFile, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildPassArtifact, writePassArtifact } from "./audit-pass-artifact.js";
import { runAudit, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { readPacketOmissions } from "./simplify-scan.js";

// GitLab #3876: the review packet holds every source file the free M6 indicator layer examines. Both CLIs are the real ones.
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const roots: string[] = [];
afterEach(() => {
  vi.unstubAllEnvs();
  for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true });
});
const temporary = (): string => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m6-agreement-")));
  roots.push(dir);
  return dir;
};
function tree(files: Record<string, string>): string {
  const repo = temporary();
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), text);
  }
  return repo;
}
const source = (name: string): string => `export const ${name} = 1;\n`;
const headings = (packet: string): string[] => [...packet.matchAll(/^### (?:\[hotspot #\d+\] )?(.+\.(?:[cm]?[jt]s|[jt]sx))$/gm)].map((match) => match[1]!).sort();
// Asynchronous, so the worker's event loop is not held while a CLI runs.
const tsx = (argv: string[]) => new Promise<{ status: number; stdout: string; stderr: string }>((done) => {
  execFile("node_modules/.bin/tsx", argv, { cwd: REPO_ROOT, maxBuffer: 1 << 26 }, (error, stdout, stderr) => done({ status: error ? 1 : 0, stdout, stderr }));
});

async function packetOf(repo: string, ...flags: string[]): Promise<{ files: string[]; sidecar: string; text: string }> {
  const out = join(temporary(), "packet.md");
  const run = await tsx(["src/cli/simplify-scan.ts", repo, "--out", out, ...flags]);
  expect(run.status, run.stderr).toBe(0);
  const text = readFileSync(out, "utf8");
  return { files: headings(text), sidecar: `${out}.omissions.json`, text };
}
const git = (cwd: string, ...commands: string[][]): void => {
  for (const argv of commands) {
    const run = spawnSync("git", ["-c", "user.email=a@b", "-c", "user.name=a", "-c", "commit.gpgsign=false", ...argv], { cwd, encoding: "utf8" });
    expect(run.status, run.stderr).toBe(0);
  }
};

describe("the M6 packet holds the source the indicator layer examines (GitLab #3876)", () => {
  const PACKAGE = `${JSON.stringify({ name: "fixture", version: "1.0.0" })}\n`;
  const EXAMINED = ["build/z.ts", "coverage/v.ts", "dist/w.mjs", "src/a.ts", "src/b.ts", "src/c.cjs", "src/d.mts", "src/e.cts", "src/user.spec.helpers.ts"];

  it("a recorded verdict at run-audit covers every product file the indicator layer counted", async () => {
    const repo = tree({ "package.json": PACKAGE, ...Object.fromEntries(EXAMINED.map((path, i) => [path, source(`v${i}`)])), "src/a.test.cts": source("t") });
    const { files, sidecar } = await packetOf(repo);

    const artifactsDir = temporary();
    writePassArtifact(artifactsDir, buildPassArtifact({ module: "M6", target: repo, pass: "verdict", generatedAt: new Date().toISOString(), findings: [], packetOmissions: readPacketOmissions(sidecar, repo) }));
    let indicatorOutput = "";
    const context: RunContext = {
      targetDir: repo, env: { connected: false, dynamic: false, llm: true }, captureDir: temporary(), artifactsDir,
      exists: existsSync, readFindings: () => [],
      readArtifact: (path) => (existsSync(path) ? (JSON.parse(readFileSync(path, "utf8")) as unknown) : undefined),
      exec: async (_command, argv) => {
        expect(argv[0]).toBe("detect-static");
        const run = await tsx(["src/cli/static-detect.ts", ...argv.slice(1)]);
        indicatorOutput = run.stdout;
        return { ok: run.status === 0, output: run.stdout };
      },
    };
    const only = AUDIT_RUNNERS.map((runner) => runner.module === "M6" ? runner : { module: runner.module, producers: [], run: () => ({ status: "ran" as const, detail: "stand-in" }) });
    const row = (await runAudit(only, context)).recorded.find((entry) => entry.module === "M6");
    expect(indicatorOutput).toContain(`(${EXAMINED.length} product source,`);
    expect(readPacketOmissions(sidecar, repo).scope).toEqual({ packaged: EXAMINED.length, total: EXAMINED.length });
    expect(row?.status).toBe("ran");
    expect(files).toEqual(EXAMINED);
  });

  it("leaves out of a build folder what the indicator layer does not read: configured output and generated files", async () => {
    const minified = `export const m="${"x".repeat(5000)}";\n`;
    const repo = tree({
      "package.json": `${JSON.stringify({ name: "fixture", version: "1.0.0", devDependencies: { vite: "5.0.0" } })}\n`,
      "src/a.ts": source("a"), "dist/bundled.js": source("bundled"), "build/z.ts": source("z"), "build/vendor.min.js": source("min"), "build/chunk.js": minified,
    });
    expect((await packetOf(repo)).files).toEqual(["build/z.ts", "src/a.ts"]);
  });

  it("in a git work tree takes only the tracked files of a build folder", async () => {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "src/new.cjs": source("untracked"), "build/z.ts": source("z"), "build/out.js": source("out"), ".next/server/page.js": source("page") });
    git(repo, ["init", "-q"], ["update-index", "--add", "package.json", "src/a.ts", "build/z.ts"]);
    expect((await packetOf(repo)).files).toEqual(["build/z.ts", "src/a.ts", "src/new.cjs"]);
  });

  // 472-R1-1: git lists a submodule as one entry with nothing beneath it, and the indicator layer's copy takes its folder whole.
  it("takes a submodule that stands at, or inside, a build-named folder", async () => {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "build/s.ts": source("s"), "dist/common/c.ts": source("c") });
    for (const nested of ["build", "dist/common"]) git(join(repo, nested), ["init", "-q"], ["add", "."], ["commit", "-qm", "n"]);
    git(repo, ["init", "-q"], ["add", "package.json", "src/a.ts", "build", "dist/common"]);
    const indicator = await tsx(["src/cli/static-detect.ts", repo]);
    expect(indicator.stdout).toContain("(3 product source,");
    expect((await packetOf(repo)).files).toEqual(["build/s.ts", "dist/common/c.ts", "src/a.ts"]);
  });

  // 472-R1-2: the generated-file rule saw only the hotspot-scoped files, so build output counted as unreviewed source.
  it("does not count generated build output as unreviewed source in a hotspot-scoped packet", async () => {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "build/v.min.js": source("min"), "dist/chunk.js": `export const m="${"x".repeat(5000)}";\n` });
    const hotspots = join(temporary(), "hotspots.txt");
    writeFileSync(hotspots, "src/a.ts\n");
    const packet = await packetOf(repo, "--hotspots", hotspots);
    expect(readPacketOmissions(packet.sidecar, repo).scope).toEqual({ packaged: 1, total: 1 });
    expect(packet.text).not.toContain("SCOPED REVIEW");
  });

  // 472-S1-2: the indicator layer's copy takes a link only with what it leads to.
  it("takes a link in a build folder only when git lists what it leads to", async () => {
    const repo = tree({ "package.json": PACKAGE, ".gitignore": ".env.local\nlocal.ts\n", ".env.local": source("MARKER"), "src/a.ts": source("a"), "tools/t.ts": source("t"), "tools/local.ts": source("local") });
    mkdirSync(join(repo, "dist"));
    for (const [link, to] of [["dist/env.js", "../.env.local"], ["dist/ok.ts", "../src/a.ts"], ["dist/shared", "../tools"]] as const) symlinkSync(to, join(repo, link));
    git(repo, ["init", "-q"], ["add", "."]);
    const packet = await packetOf(repo);
    expect(packet.files.filter((path) => path.startsWith("dist/"))).toEqual(["dist/ok.ts", "dist/shared/t.ts"]);
    expect(packet.text).not.toContain("MARKER");
  });

  const ignored = (path: string): void => {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, source("MARKER"));
  };
  const committed = (repo: string): string => {
    git(repo, ["init", "-q"], ["add", "."], ["commit", "-qm", "r"]);
    return repo;
  };
  const repository = (): string => committed(tree({ "package.json": PACKAGE, ".gitignore": "dist/\n", "src/a.ts": source("a") }));

  // The real M6 row for a packet run that stopped with `stderr`.
  async function m6Row(target: string, stderr: string) {
    const context: RunContext = {
      targetDir: target, env: { connected: false, dynamic: false, llm: true }, captureDir: temporary(), artifactsDir: temporary(),
      exists: existsSync, readFindings: () => [], readArtifact: () => undefined,
      exec: async (_command, argv) => {
        if (argv[0] === "detect-static") return { ok: true, output: "loaded 1 source files (1 product source, 0 config, 0 test/story)" };
        return { ok: false, output: stderr };
      },
    };
    const only = AUDIT_RUNNERS.map((runner) => runner.module === "M6" ? runner : { module: runner.module, producers: [], run: () => ({ status: "ran" as const, detail: "stand-in" }) });
    return (await runAudit(only, context)).recorded.find((entry) => entry.module === "M6");
  }
  async function refuses(target: string, cause: string): Promise<string> {
    const out = join(temporary(), "packet.md");
    const run = await tsx(["src/cli/simplify-scan.ts", target, "--out", out]);
    expect(run.status, run.stderr).toBe(1);
    expect(existsSync(out)).toBe(false);
    expect(run.stderr).toContain(`NOT ASSESSED: ${cause}, so no review packet was built`);
    expect(run.stdout + run.stderr).not.toContain("MARKER");
    const row = await m6Row(target, run.stderr);
    expect(row?.status).toBe("partial");
    expect(row?.reason).toContain(`${cause}, so no review packet was built`);
    return run.stderr;
  }
  const NOT_LISTED = "git would not list the tracked files under the target";
  const UNTRACKED_BELOW = "the indicator layer reads untracked build-folder source that is not handed to reviewers";

  // 472-S1-1, 472-S2-2: the whole tree is read only where nothing says a repository is there. git answers "not a git
  // repository" for each damaged or orphaned one below.
  const refusingTargets: Record<string, (repo: string) => string> = {
    "a linked worktree the run does not name": (repo) => {
      const worktree = join(temporary(), "wt");
      git(repo, ["worktree", "add", "-q", worktree]);
      ignored(join(worktree, "dist/server.js"));
      return worktree;
    },
    "a damaged index": (repo) => {
      writeFileSync(join(repo, ".git/index"), "junk");
      return repo;
    },
    "a worktree whose main repository is gone": (repo) => {
      const worktree = join(temporary(), "wt");
      git(repo, ["worktree", "add", "-q", worktree]);
      renameSync(join(repo, ".git"), join(temporary(), "gone"));
      ignored(join(worktree, "dist/server.js"));
      return worktree;
    },
    "a damaged HEAD": (repo) => {
      writeFileSync(join(repo, ".git/HEAD"), "junk\n");
      return repo;
    },
    "a dangling .git link": (repo) => {
      rmSync(join(repo, ".git"), { recursive: true });
      symlinkSync(join(repo, "nowhere"), join(repo, ".git"));
      return repo;
    },
    "an empty .git folder above the target": (repo) => {
      rmSync(join(repo, ".git"), { recursive: true });
      mkdirSync(join(repo, ".git"));
      ignored(join(repo, "pkg/dist/server.js"));
      writeFileSync(join(repo, "pkg/a.ts"), source("a"));
      return join(repo, "pkg");
    },
  };
  it.each(Object.keys(refusingTargets))("builds no packet, and M6 says why, when git will not list a build folder's files: %s", async (name) => {
    const repo = repository();
    ignored(join(repo, "dist/server.js"));
    await refuses(refusingTargets[name]!(repo), NOT_LISTED);
  });

  // 472-S2-1: a submodule is one entry of git's list, which says nothing of which files beneath it are tracked.
  const belowTargets: Record<string, () => string> = {
    "a submodule's ignored output": () => {
      const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "build/z/z.ts": source("z"), "packages/lib/src/l.ts": source("l"), "packages/lib/.gitignore": "dist/\n" });
      committed(join(repo, "build/z"));
      committed(join(repo, "packages/lib"));
      committed(repo);
      ignored(join(repo, "packages/lib/dist/server.js"));
      return repo;
    },
    "a submodule's submodule": () => {
      const repo = tree({ "package.json": PACKAGE, "lib/inner/.gitignore": "dist/\n", "lib/inner/i.ts": source("i"), "lib/l.ts": source("l") });
      for (const dir of ["lib/inner", "lib", "."]) committed(join(repo, dir));
      ignored(join(repo, "lib/inner/dist/server.js"));
      return repo;
    },
    "a link into a submodule's ignored file": () => {
      const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "packages/lib/.gitignore": ".env.local\n" });
      committed(join(repo, "packages/lib"));
      ignored(join(repo, "packages/lib/.env.local"));
      mkdirSync(join(repo, "dist"));
      symlinkSync("../packages/lib/.env.local", join(repo, "dist/e.js"));
      return committed(repo);
    },
    "a repository below a target that is none": () => {
      const repo = tree({ "package.json": PACKAGE, "app/.gitignore": "dist/\n", "app/a.ts": source("a") });
      committed(join(repo, "app"));
      ignored(join(repo, "app/dist/server.js"));
      return repo;
    },
  };
  it.each(Object.keys(belowTargets))("builds no packet, rather than hand over or drop what only the indicator copy reads: %s", async (name) => {
    const stderr = await refuses(belowTargets[name]!(), UNTRACKED_BELOW);
    expect(stderr).toContain("holds 1 build-folder source file(s) git does not list");
  });

  // A submodule added by git keeps its repository in the target's own, which the run names to have its files listed.
  it("takes only the tracked build files of a submodule whose repository the run names, and builds nothing unnamed", async () => {
    const lib = committed(tree({ ".gitignore": "dist/\n", "src/l.ts": source("l"), "build/t.ts": source("t") }));
    const repo = repository();
    git(repo, ["-c", "protocol.file.allow=always", "submodule", "add", "-q", lib, "packages/lib"], ["commit", "-qm", "s"]);
    await refuses(repo, NOT_LISTED);

    vi.stubEnv("HARVEY_REVIEWED_REPOSITORY", repo);
    expect((await packetOf(repo)).files).toEqual(["packages/lib/build/t.ts", "packages/lib/src/l.ts", "src/a.ts"]);
    ignored(join(repo, "packages/lib/dist/server.js"));
    await refuses(repo, UNTRACKED_BELOW);
  });

  // A folder that only looks like a submodule: git would answer for the repository above it.
  it("builds no packet when a listed submodule folder holds files and no repository", async () => {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "build/z.ts": source("z") });
    committed(join(repo, "build"));
    git(repo, ["init", "-q"], ["add", "package.json", "src/a.ts", "build"]);
    rmSync(join(repo, "build/.git"), { recursive: true });
    await refuses(repo, NOT_LISTED);
  });
});
