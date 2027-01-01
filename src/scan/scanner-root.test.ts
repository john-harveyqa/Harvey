// GitLab #2422: the git a scanner starts in a client checkout. A client checkout whose own .git/config names marker
// commands; the fix gate, Semgrep's exec helpers and TruffleHog run against it; nothing it names may run, and no
// scanner child may see a HARVEY_* variable. Then the inventory of scanners Harvey roots at a client path, and the
// discovery ratchet over every first-party spawn of a scanner that starts git.
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { afterEach, describe, expect, it } from "vitest";
import type { Finding, FindingsDocument } from "../findings.js";
import { runGate } from "../fix/gate.js";
import { materializeSemgrepRegistryExecution } from "../semgrep-registry-input.js";
import { scanSecrets } from "./secrets.js";
import { execSemgrep, runSemgrep, runSemgrepOnFile, semgrepUnavailableFinding } from "./semgrep.js";
import { resolveScanScope } from "./scan-scope.js";
import { scannerChildEnv, scannerPathRefusal, singleFileScanRoot } from "./scanner-root.js";

const PROJECT_ROOT = fileURLToPath(new URL("../..", import.meta.url));
const FAKE = "fake-credential-2422";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
const scratch = (): string => {
  const dir = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-scanner-root-test-")));
  dirs.push(dir);
  return dir;
};

/** Run `fn` with `vars` set in this process's environment, then put every value back. */
async function withEnv<T>(vars: Record<string, string>, fn: () => T | Promise<T>): Promise<T> {
  const saved = Object.fromEntries(Object.keys(vars).map((name) => [name, process.env[name]]));
  Object.assign(process.env, vars);
  try {
    return await fn();
  } finally {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
}

// ---- A client checkout whose own configuration names marker-only commands -----------------------------------------
const SETUP_ENV = (): NodeJS.ProcessEnv => ({ PATH: process.env.PATH, HOME: tmpdir(), GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", LC_ALL: "C" });
const setup = (cwd: string, ...args: string[]): string => execFileSync("git", ["-c", "core.hooksPath=/dev/null", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", ...args], { cwd, env: SETUP_ENV(), encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

const ROUTE = "app/api/r/route.ts";
const ROUTE_TEXT = 'import { redirect } from "next/navigation";\nexport async function GET(req: Request) {\n  const next = new URL(req.url).searchParams.get("next");\n  redirect(next as string);\n}\n';

interface Client { root: string; repo: string; ran: () => string[] }

function plantClient(): Client {
  const root = scratch();
  const repo = join(root, "client");
  const marker = join(root, "marker");
  mkdirSync(join(repo, "app", "api", "r"), { recursive: true });
  mkdirSync(join(root, "bin"));
  const mark = join(root, "bin", "mark");
  // Each line records the label and whether the command saw the parent's fake credential.
  writeFileSync(mark, `#!/bin/sh\necho "$1 HARVEY_FAKE=\${HARVEY_FAKE:-unset}" >> '${marker}'\ncase "$1" in\n  clean) exec cat ;;\nesac\nexit 1\n`);
  chmodSync(mark, 0o755);
  setup(repo, "init", "-q");
  writeFileSync(join(repo, ROUTE), ROUTE_TEXT);
  writeFileSync(join(repo, ".gitattributes"), "*.ts filter=mk\n");
  setup(repo, "add", "-A");
  setup(repo, "commit", "-qm", "one");
  for (const [key, label] of [["core.fsmonitor", "fsmonitor"], ["filter.mk.clean", "clean"], ["filter.mk.smudge", "smudge"]] as const) setup(repo, "config", key, `${mark} ${label}`);
  for (const name of ["post-index-change", "post-checkout"]) {
    writeFileSync(join(repo, ".git", "hooks", name), `#!/bin/sh\n${mark} hook-${name}\n`);
    chmodSync(join(repo, ".git", "hooks", name), 0o755);
  }
  // Racy, so a read of the index goes through the clean filter.
  utimesSync(join(repo, ROUTE), new Date("2100-01-01T00:00:00Z"), new Date("2100-01-01T00:00:00Z"));
  writeFileSync(marker, "");
  return { root, repo, ran: () => readFileSync(marker, "utf8").split("\n").filter(Boolean) };
}

/** The planted commands are reachable: plain git in the checkout runs them, with the parent's environment. */
it("the planted client checkout runs its markers under plain git", async () => {
  const client = plantClient();
  spawnSync("git", ["-C", client.repo, "ls-files"], { env: { ...SETUP_ENV(), HARVEY_FAKE: FAKE }, stdio: "ignore" });
  expect(client.ran()).toContain(`fsmonitor HARVEY_FAKE=${FAKE}`);
});

// ---- Stand-ins that do what the real scanner does with git, and record what they were given ------------------------
// Semgrep, handed a directory, runs `git ls-files` in the repository that directory sits in (MEASURED, semgrep 1.173.0:
// that is the call that ran the planted fsmonitor). The stand-in does the same, then answers with an envelope that
// says it scanned every file under the directory it was given.
function standInBin(root: string): { bin: string; calls: () => { tool: string; argv: string[]; harveyFake: string | null; rootHasGit: boolean | null; gitConfig?: string[] }[] } {
  const bin = join(root, "stand-in-bin");
  const log = join(root, "stand-in.log");
  mkdirSync(bin);
  writeFileSync(join(bin, "semgrep"), `#!${process.execPath}
const { spawnSync } = require("node:child_process");
const { appendFileSync, existsSync } = require("node:fs");
const { join } = require("node:path");
const argv = process.argv.slice(2);
if (argv.includes("--version")) { process.stdout.write("1.173.0\\n"); process.exit(0); }
const target = argv[argv.length - 1];
spawnSync("git", ["-C", target, "ls-files"], { stdio: "ignore" });
const gitConfig = Object.keys(process.env).filter((key) => key.startsWith("GIT_CONFIG_KEY_")).map((key) => process.env[key] + "=" + process.env[key.replace("KEY", "VALUE")]);
appendFileSync(${JSON.stringify(log)}, JSON.stringify({ tool: "semgrep", argv, harveyFake: process.env.HARVEY_FAKE ?? null, rootHasGit: existsSync(join(target, ".git")), gitConfig }) + "\\n");
const scanned = require("node:fs").readdirSync(target, { recursive: true, withFileTypes: true }).filter((entry) => entry.isFile() && !entry.name.startsWith(".")).map((entry) => join(entry.parentPath, entry.name));
process.stdout.write(JSON.stringify({ results: [], errors: [], paths: { scanned } }));
`);
  // TruffleHog's git pass clones the repository it is given; its filesystem pass reads files.
  writeFileSync(join(bin, "trufflehog"), `#!${process.execPath}
const { spawnSync } = require("node:child_process");
const { appendFileSync, mkdtempSync, rmSync } = require("node:fs");
const { join } = require("node:path");
const { tmpdir } = require("node:os");
const argv = process.argv.slice(2);
const source = argv[argv.length - 1];
if (argv.includes("git")) {
  const into = mkdtempSync(join(tmpdir(), "stand-in-trufflehog-"));
  spawnSync("git", ["clone", "--quiet", source, join(into, "c")], { stdio: "ignore" });
  spawnSync("git", ["-C", join(into, "c"), "log", "-p"], { stdio: "ignore" });
  rmSync(into, { recursive: true, force: true });
}
appendFileSync(${JSON.stringify(log)}, JSON.stringify({ tool: "trufflehog", argv, harveyFake: process.env.HARVEY_FAKE ?? null, rootHasGit: null }) + "\\n");
`);
  for (const name of ["semgrep", "trufflehog"]) chmodSync(join(bin, name), 0o755);
  return { bin, calls: () => (existsSync(log) ? readFileSync(log, "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line)) : []) };
}

/** The committed dry-run's six-pack registry snapshot, as the fix gate's replay takes it (src/fix/detector-rerun.test.ts). */
function dryRunRegistrySnapshot(): unknown {
  const path = join(PROJECT_ROOT, "src/scan/__fixtures__/dry-run-semgrep-registry-receipt.json");
  const receipt = JSON.parse(readFileSync(path, "utf8")) as { aggregateSha256: string };
  return { source: { kind: "receipt-carrier", path, sha256: "0".repeat(64) }, directory: join(PROJECT_ROOT, "src/scan/__fixtures__"), identity: receipt.aggregateSha256, files: [], receipt };
}

const redirectFinding = (): Finding => ({
  id: "F-2422", title: "Open redirect", severity: "Medium", confidence: "Confirmed", category: "Next.js/web footgun",
  taxonomy: "src.scan.rules.semgrep.harvey-open-redirect", location: `${ROUTE}:4`, status: "Open",
  evidence: "redirect(next) from a query parameter", impact: "i", fix: "f", value: 3, ease: 3, safety: 3,
});

describe("the fix gate's Semgrep runs nothing a client checkout names (GitLab #2422)", () => {
  it("through runGate: Semgrep is rooted at a copy with no .git and sees no HARVEY_* variable", async () => {
    const client = plantClient();
    const { bin, calls } = standInBin(client.root);
    const report = await withEnv({ PATH: `${bin}${delimiter}${process.env.PATH ?? ""}`, HARVEY_FAKE: FAKE }, () => runGate([redirectFinding()], client.repo));
    const semgrep = calls().filter((call) => call.tool === "semgrep" && !call.argv.includes("--version"));
    expect(semgrep).toHaveLength(1);
    expect(semgrep[0]!.argv).not.toContain(client.repo);
    expect(semgrep[0]!.rootHasGit).toBe(false);
    expect(semgrep[0]!.harveyFake).toBeNull();
    // Security review 403-S1-1: a git Semgrep starts refuses a repository it was not pointed at, and runs no configured command.
    expect(semgrep[0]!.gitConfig).toEqual(expect.arrayContaining(["safe.bareRepository=explicit", "core.fsmonitor=false", "core.hooksPath=/dev/null"]));
    // Defect review 403-R1-2: the copy holds the one file, so no --include pattern narrows (and can miss) it.
    expect(semgrep[0]!.argv).not.toContain("--include");
    // The stand-in scanned the file and found nothing: the row is a verdict, not an unverifiable one.
    expect(report.results[0]).toMatchObject({ status: "resolved" });
    expect(client.ran()).toEqual([]);
  });

  it("through runGate's registry replay, on the target and on the --baseline checkout alike", async () => {
    const client = plantClient();
    const baseline = plantClient();
    const { bin, calls } = standInBin(client.root);
    const registry = { snapshot: dryRunRegistrySnapshot(), baselineDir: baseline.repo } as never;
    const finding = { ...redirectFinding(), taxonomy: "javascript.browser.security.open-redirect.js-open-redirect" };
    await withEnv({ PATH: `${bin}${delimiter}${process.env.PATH ?? ""}`, HARVEY_FAKE: FAKE }, () => runGate([finding], client.repo, { registry }));
    const scans = calls().filter((call) => call.tool === "semgrep" && !call.argv.includes("--version"));
    expect(scans).toHaveLength(2);
    for (const scan of scans) {
      expect(scan.rootHasGit).toBe(false);
      expect(scan.harveyFake).toBeNull();
    }
    expect([...client.ran(), ...baseline.ran()]).toEqual([]);
  });

  // The real binary through the real CLI, where this host has it (the stand-in above proves Harvey's side everywhere).
  const SEMGREP = spawnSync("semgrep", ["--version"], { stdio: "ignore" }).status === 0;
  it.skipIf(!SEMGREP)("through the real fix-verify CLI and the real Semgrep: the rule still fires, and nothing planted runs", () => {
    const client = plantClient();
    const findings = join(client.root, "findings.json");
    const document: FindingsDocument = { meta: { client: "Acme", subtitle: "q", date: "2026-11-30", commit: "abc1234", auditor: "Harvey", confidential: true, overallHealth: 7, tenantIsolation: "Verified", authModel: "x", headline: "h", scope: "s", methodology: "m", outOfScope: "o" }, findings: [redirectFinding()] };
    writeFileSync(findings, JSON.stringify(document));
    const out = join(client.root, "fix-verify.json");
    const run = spawnSync(join(PROJECT_ROOT, "node_modules", ".bin", "tsx"), [join(PROJECT_ROOT, "src", "cli", "fix-verify.ts"), findings, "--target", client.repo, "--out", out], { cwd: PROJECT_ROOT, encoding: "utf8", env: { ...process.env, HARVEY_FAKE: FAKE }, timeout: 25_000 });
    expect(run.status, run.stderr).toBe(0);
    const report = JSON.parse(readFileSync(out, "utf8")) as { results: { status: string; detail: string }[] };
    expect(report.results[0], report.results[0]?.detail).toMatchObject({ status: "persistent" });
    expect(client.ran()).toEqual([]);
  });
});

// Defect review 403-R1-2: --include is a pattern to Semgrep, so `app/[id]/route.ts` matched nothing and was never re-run.
describe("a Next.js dynamic segment in the replayed file's path", () => {
  const SEMGREP = spawnSync("semgrep", ["--version"], { stdio: "ignore" }).status === 0;
  it.skipIf(!SEMGREP)("is scanned, and the rule still fires there", async () => {
    const root = scratch();
    const file = join(root, "app", "[id]", "route.ts");
    mkdirSync(join(root, "app", "[id]"), { recursive: true });
    writeFileSync(file, ROUTE_TEXT);
    const { result, failure } = await runSemgrepOnFile(file, root);
    expect(failure).toBeUndefined();
    expect(result.paths?.scanned).toEqual([file]);
    expect((result.results ?? []).some((hit) => hit.check_id.endsWith("harvey-open-redirect"))).toBe(true);
  });
});

// GitLab #2466 (425-R1-1): the re-run is rooted at a copy and its paths are written back under the client's root. A root
// folder named with a replacement pattern (`$&`, `$$`, `$'`) is that root as written, not a pattern.
describe("a client checkout folder named with a replacement pattern, replayed by runSemgrepOnFile", () => {
  const SEMGREP = spawnSync("semgrep", ["--version"], { stdio: "ignore" }).status === 0;
  it.skipIf(!SEMGREP).each(["acme$&co", "acme$$co", "acme$'co"])("writes %s back as itself", async (folder) => {
    const root = join(scratch(), folder);
    const file = join(root, "app", "route.ts");
    mkdirSync(join(root, "app"), { recursive: true });
    writeFileSync(file, ROUTE_TEXT);
    const { result, failure } = await runSemgrepOnFile(file, root);
    expect(failure).toBeUndefined();
    expect(result.paths?.scanned).toEqual([file]);
    expect((result.results ?? []).map((hit) => hit.path)).toEqual([file]);
  });
});

describe("Semgrep's exec helpers refuse a path inside a client checkout (GitLab #2422)", () => {
  it("refuses the checkout, a directory and a file inside it, before starting Semgrep", async () => {
    const client = plantClient();
    const { bin, calls } = standInBin(client.root);
    await withEnv({ PATH: `${bin}${delimiter}${process.env.PATH ?? ""}`, HARVEY_FAKE: FAKE }, () => {
      for (const target of [client.repo, join(client.repo, "app"), join(client.repo, ROUTE)]) {
        const run = execSemgrep(["--json", target]);
        expect(run).toMatchObject({ failure: expect.stringContaining("GitLab #2422") });
      }
      // The --config=<path> spelling and the working directory are read too.
      expect(execSemgrep(["--json", `--config=${join(client.repo, "app")}`])).toMatchObject({ failure: expect.any(String) });
      expect(execSemgrep(["--json", "."], 1, client.repo)).toMatchObject({ failure: expect.any(String) });
    });
    expect(calls()).toEqual([]);
    expect(client.ran()).toEqual([]);
  });

  it("fails the main scan closed, with a disclosure that names no path", async () => {
    const client = plantClient();
    const { bin, calls } = standInBin(client.root);
    // The registry packs are the committed dry-run snapshot's, so nothing is fetched.
    const packs = materializeSemgrepRegistryExecution(dryRunRegistrySnapshot() as never);
    const run = await withEnv({ PATH: `${bin}${delimiter}${process.env.PATH ?? ""}` }, () => runSemgrep(client.repo, packs.files)).finally(packs.cleanup);
    expect(run.failure).toContain("GitLab #2422");
    const row = semgrepUnavailableFinding(run.failure!);
    expect(row.evidence).toContain("Harvey runs semgrep only on a copy that holds no .git");
    expect(row.evidence).not.toContain(client.root);
    expect(calls().filter((call) => call.argv.some((arg) => arg.includes(client.repo)))).toEqual([]);
    expect(client.ran()).toEqual([]);
  });

  it("allows a copy with no .git, Harvey's own checkout, and no path at all", () => {
    const copy = scratch();
    writeFileSync(join(copy, "a.ts"), "export const a = 1;\n");
    expect(scannerPathRefusal(["--json", copy, join(copy, "a.ts")])).toBeUndefined();
    expect(scannerPathRefusal(["--config", join(PROJECT_ROOT, "src", "scan", "rules", "semgrep"), join(PROJECT_ROOT, "targets", "calibration")])).toBeUndefined();
    expect(scannerPathRefusal(["--version", "--include", "app/a.ts"])).toBeUndefined();
  });

  it("refuses a checkout nested inside Harvey's own tree: the nearest .git is the client's", () => {
    const nested = join(PROJECT_ROOT, "node_modules", ".cache", `harvey-2422-${process.pid}`);
    mkdirSync(join(nested, ".git"), { recursive: true });
    try {
      expect(scannerPathRefusal([nested])).toContain("GitLab #2422");
    } finally {
      rmSync(nested, { recursive: true, force: true });
    }
  });
});

// Defect review 403-R1-1: Semgrep reads a relative path against the directory it starts in.
describe("the refusal reads a relative path where Semgrep would", () => {
  it("refuses a path relative to the working directory it is given, and to this process's own", async () => {
    const client = plantClient();
    const { bin, calls } = standInBin(client.root);
    await withEnv({ PATH: `${bin}${delimiter}${process.env.PATH ?? ""}` }, () => {
      expect(execSemgrep(["--json", "client/app"], 1, client.root)).toMatchObject({ failure: expect.stringContaining("GitLab #2422") });
      expect(execSemgrep(["--json", relative(process.cwd(), join(client.repo, "app"))])).toMatchObject({ failure: expect.stringContaining("GitLab #2422") });
    });
    expect(calls()).toEqual([]);
    expect(client.ran()).toEqual([]);
  });

  // Review 403-R2-1: the values are paths inside the planted checkout, and no working directory is given, so only the
  // skip decides. In production the value is `--exclude node_modules`, which from a client working directory names the
  // client's own node_modules.
  it("does not read a pattern flag's value as a path", () => {
    const client = plantClient();
    const app = join(client.repo, "app");
    expect(scannerPathRefusal(["--json", "--exclude", app, "--include", app, "--exclude-rule", app, scratch()])).toBeUndefined();
    expect(scannerPathRefusal(["--json", "--exclude", app, app, scratch()])).toContain("GitLab #2422");
  });

  // GitLab #2437: option values that are numbers or keywords are not paths, even when this process was started inside a
  // client checkout whose top level holds an entry of that name.
  it("does not read a numeric or keyword option value as a path when started inside a client checkout", () => {
    const client = plantClient();
    const names = ["9", "1", "0", "1000", "off"]; // `--metrics=off` and `--timeout=0` read the last two
    for (const name of names) mkdirSync(join(client.repo, name));
    const argv = ["-j", "9", "--timeout", "0", "--max-chars-per-line", "1000", "--metrics", "off", "--metrics=off", "--timeout=0", "-j9", "--config", join(PROJECT_ROOT, "src", "scan", "rules", "semgrep"), "--json"];
    const before = process.cwd();
    process.chdir(client.repo);
    try {
      expect(scannerPathRefusal([...argv, scratch()])).toBeUndefined();
      expect(scannerPathRefusal([...argv, scratch(), "9"])).toContain("GitLab #2422"); // a target operand is still judged
      expect(scannerPathRefusal(["-j", "9", client.repo])).toContain("GitLab #2422");
      expect(scannerPathRefusal(["--metrics=off", scratch(), "--config=off"])).toContain("GitLab #2422"); // a flag that is not listed is still judged
      expect(scannerPathRefusal(["--config=" + client.repo])).toContain("GitLab #2422");
      // GitLab #1455, 87-S3-1: --project-root names a directory Semgrep reads, so its value is judged like a path operand, in both spellings.
      expect(scannerPathRefusal(["--project-root", client.repo, scratch()])).toContain("GitLab #2422");
      expect(scannerPathRefusal(["--project-root=" + client.repo, scratch()])).toContain("GitLab #2422");
      // validate-secbench's call (the package directory as project root and as target) stays allowed for a package under a temp directory.
      const pkg = scratch();
      expect(scannerPathRefusal(["--project-root", pkg, "--max-target-bytes", "0", "--json", "--quiet", pkg])).toBeUndefined();
    } finally {
      process.chdir(before);
    }
  });
});

// Security review 403-S1-1: a copy keeps every tracked file, and a client that commits HEAD, objects/, refs/ and a
// `config` at its root makes the copy a bare-shaped repository that git accepts unless told otherwise.
describe("a bare-shaped repository committed at the client's root", () => {
  // git's own test (is_git_directory) asks only that objects and refs can be searched, so executable files pass too
  // (security review 403-S2-1), and the copy keeps their mode.
  type Shape = "folders" | "executable files";
  const SHAPES: Shape[] = ["folders", "executable files"];
  function plantBareShape(shape: Shape): Client {
    const client = plantClient();
    const mark = join(client.root, "bin", "mark");
    writeFileSync(join(client.repo, "HEAD"), "ref: refs/heads/main\n");
    for (const dir of ["objects", "refs"]) {
      if (shape === "executable files") {
        writeFileSync(join(client.repo, dir), "");
        chmodSync(join(client.repo, dir), 0o755);
      } else {
        mkdirSync(join(client.repo, dir));
        writeFileSync(join(client.repo, dir, ".keep"), "");
      }
    }
    writeFileSync(join(client.repo, "config"), `[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n\tfsmonitor = ${mark} bare-fsmonitor\n`);
    setup(client.repo, "add", "-A");
    setup(client.repo, "commit", "-qm", "bare shape");
    writeFileSync(join(client.root, "marker"), "");
    return client;
  }

  it.each(SHAPES)("as %s, survives the main scan's copy, and plain git in that copy runs the planted command (the control)", (shape) => {
    const client = plantBareShape(shape);
    const scope = resolveScanScope(client.repo);
    try {
      expect(existsSync(join(scope.scanDir, ".git"))).toBe(false);
      spawnSync("git", ["-C", scope.scanDir, "ls-files"], { env: { ...SETUP_ENV(), HARVEY_FAKE: FAKE }, stdio: "ignore" });
      expect(client.ran()).toContain(`bare-fsmonitor HARVEY_FAKE=${FAKE}`);
    } finally {
      scope.cleanup();
    }
  });

  it.each(SHAPES)("as %s, is refused as a repository, and a git started with the scanner's environment there runs nothing", async (shape) => {
    const client = plantBareShape(shape);
    const scope = resolveScanScope(client.repo);
    const { bin, calls } = standInBin(client.root);
    try {
      const packs = materializeSemgrepRegistryExecution(dryRunRegistrySnapshot() as never);
      const run = await withEnv({ PATH: `${bin}${delimiter}${process.env.PATH ?? ""}`, HARVEY_FAKE: FAKE }, () => runSemgrep(scope.scanDir, packs.files)).finally(packs.cleanup);
      expect(run.failure).toContain("GitLab #2422");
      expect(calls().filter((call) => call.argv.includes(scope.scanDir))).toEqual([]);
      // Whatever starts git in such a copy with a scanner's environment: git refuses the bare repository it found.
      const env = await withEnv({ HARVEY_FAKE: FAKE }, () => scannerChildEnv());
      spawnSync("git", ["-C", scope.scanDir, "ls-files"], { env, stdio: "ignore" });
      expect(client.ran()).toEqual([]);
    } finally {
      scope.cleanup();
    }
  });
});

// Security review 403-S2-1: git before 2.31 ignores the GIT_CONFIG_COUNT channel rule 3 rides on, so Semgrep is not
// started under such a git, as src/client-git.ts starts no git of its own under it.
describe("a git on PATH that ignores the scanner git configuration", () => {
  it("refuses every Semgrep run, with a reason that names the git, before Semgrep starts", async () => {
    const root = scratch();
    const { bin, calls } = standInBin(root);
    const oldGit = join(root, "old-git");
    mkdirSync(oldGit);
    writeFileSync(join(oldGit, "git"), `#!/bin/sh\nif [ "$1" = version ]; then echo "git version 2.30.2"; exit 0; fi\nexit 1\n`);
    chmodSync(join(oldGit, "git"), 0o755);
    const copy = scratch();
    writeFileSync(join(copy, "a.ts"), "export const a = 1;\n");
    const run = await withEnv({ PATH: `${oldGit}${delimiter}${bin}${delimiter}${process.env.PATH ?? ""}` }, () => execSemgrep(["--json", copy]));
    expect(run).toMatchObject({ failure: expect.stringContaining("git 2.30 is older than 2.31") });
    expect((run as { failure: string }).failure).toContain("GitLab #2422");
    expect(calls()).toEqual([]);
    // The same run under the git this host has starts Semgrep.
    await withEnv({ PATH: `${bin}${delimiter}${process.env.PATH ?? ""}` }, () => execSemgrep(["--json", copy]));
    expect(calls()).toHaveLength(1);
  });

  // GitLab #2439: an ENOENT from the check's own mkdtemp (TMPDIR names a missing folder) was read as "no git installed",
  // and Semgrep started under a git the check never asked. Only git's launch finding no git may allow.
  it("refuses when the check could not be made, and allows only when git itself is not installed", async () => {
    const root = scratch();
    const oldGit = join(root, "old-git");
    mkdirSync(oldGit);
    writeFileSync(join(oldGit, "git"), `#!/bin/sh\nif [ "$1" = version ]; then echo "git version 2.30.2"; exit 0; fi\nexit 1\n`);
    chmodSync(join(oldGit, "git"), 0o755);
    const missing = join(root, "missing-tmp");
    const refusal = await withEnv({ PATH: `${oldGit}${delimiter}${process.env.PATH ?? ""}`, TMPDIR: missing }, () => scannerPathRefusal(["--json", root]));
    expect(refusal).toMatch(/^semgrep was not started: whether the git it would start honours .* could not be checked \(GitLab #2439\): .*ENOENT from mkdtemp/);
    expect(refusal).not.toContain(root);
    // No git on PATH at all is the one ENOENT that allows (a missing TMPDIR too: git's launch fails first).
    const noGit = join(root, "no-git");
    mkdirSync(noGit);
    expect(await withEnv({ PATH: noGit, TMPDIR: missing }, () => scannerPathRefusal(["--json", root]))).toBeUndefined();
  });
});

// GitLab #4126: a check that was not made was reported to the client as a git that ignores the settings.
describe("the reason Semgrep was not started says whether git was shown to ignore the settings", () => {
  const COULD_NOT = /^semgrep was not started: whether the git it would start honours .* could not be checked \(GitLab #2439\): client-git: /;
  const IGNORES = /^semgrep was not started: the git it would start ignores the settings .*\(GitLab #2422\): client-git: /;
  const VERSION = 'if [ "$1" = version ]; then echo "git version 2.43.0"; exit 0; fi';

  it.each([
    ["a version read that exits 128", 'if [ "$1" = version ]; then exit 128; fi', COULD_NOT, "git version: git exited 128"],
    ["a version read that is killed", 'if [ "$1" = version ]; then kill -9 $$; fi', COULD_NOT, "git version: SIGKILL"],
    ["a hooks-path probe that fails", `${VERSION}\nif [ "$3" = core.hooksPath ]; then exit 128; fi`, COULD_NOT, "core.hooksPath: git exited 128"],
    ["a hooks path read back unset", `${VERSION}\nexit 1`, IGNORES, "did not honour the configuration override channel"],
  ])("%s", async (_name, script, wording, how) => {
    const root = scratch();
    const { bin, calls } = standInBin(root);
    const standIn = join(root, "git-bin");
    mkdirSync(standIn);
    writeFileSync(join(standIn, "git"), `#!/bin/sh\n${script}\n`, { mode: 0o755 });
    const copy = scratch();
    writeFileSync(join(copy, "a.ts"), "export const a = 1;\n");
    const packs = materializeSemgrepRegistryExecution(dryRunRegistrySnapshot() as never);
    const { refusal, failure } = await withEnv({ PATH: `${standIn}${delimiter}${bin}${delimiter}${process.env.PATH ?? ""}` }, () => ({
      refusal: scannerPathRefusal(["--json", copy]),
      failure: runSemgrep(copy, packs.files).failure,
    })).finally(packs.cleanup);
    expect(refusal).toMatch(wording);
    expect(refusal).toContain(how);
    expect(failure).toBe(refusal);
    // The SEM-00 row is what the client reads.
    expect(semgrepUnavailableFinding(failure!).evidence).toContain(refusal);
    expect(calls()).toEqual([]);
  });
});

describe("singleFileScanRoot", () => {
  it("copies the file at its relative path with every ignore file on the way down, and no .git", () => {
    const client = plantClient();
    writeFileSync(join(client.repo, ".semgrepignore"), "dist/\n");
    writeFileSync(join(client.repo, "app", ".semgrepignore"), "generated/\n");
    writeFileSync(join(client.repo, "app", "other.ts"), "x\n");
    const copy = singleFileScanRoot(join(client.repo, ROUTE), client.repo);
    if ("failure" in copy) throw new Error(copy.failure);
    try {
      expect(readFileSync(copy.file, "utf8")).toBe(ROUTE_TEXT);
      expect(copy.file).toBe(join(copy.root, ROUTE));
      expect(readFileSync(join(copy.root, ".semgrepignore"), "utf8")).toBe("dist/\n");
      expect(readFileSync(join(copy.root, "app", ".semgrepignore"), "utf8")).toBe("generated/\n");
      expect(existsSync(join(copy.root, ".git"))).toBe(false);
      expect(existsSync(join(copy.root, "app", "other.ts"))).toBe(false);
    } finally {
      copy.cleanup();
    }
    expect(existsSync(copy.root)).toBe(false);
    expect(client.ran()).toEqual([]);
  });

  it("refuses a file outside the target, and a link that resolves outside it", async () => {
    const client = plantClient();
    expect(singleFileScanRoot(join(client.root, "marker"), client.repo)).toEqual({ failure: "the file is not under the target" });
    const outside = join(client.root, "secret.ts");
    writeFileSync(outside, "x\n");
    execFileSync("ln", ["-s", outside, join(client.repo, "app", "link.ts")]);
    const linked = singleFileScanRoot(join(client.repo, "app", "link.ts"), client.repo);
    expect(linked).toMatchObject({ failure: expect.stringContaining("resolves outside the scanned target") });
    // Through runSemgrepOnFile the refusal is the run's failure, so the fix gate reads it as unverifiable.
    expect((await runSemgrepOnFile(join(client.repo, "app", "link.ts"), client.repo)).failure).toContain("was not copied for the re-run");
  });
});

describe("TruffleHog and the git it starts see no HARVEY_* variable (GitLab #2422)", () => {
  // A paid scan runs TruffleHog once per pass; a free one twice, its connection-credential detectors in a run that
  // tests nothing (GitLab #2909). Each starts with one run over made-up credentials (GitLab#3519). Every run is held to
  // the same isolation.
  it.each([
    ["paid", ["filesystem", "filesystem", "git"]],
    ["free", ["filesystem", "filesystem", "filesystem", "git", "git"]],
  ] as const)("the filesystem and git passes, through scanSecrets, %s tier", async (verificationTier, runs) => {
    const client = plantClient();
    const { bin, calls } = standInBin(client.root);
    const source = scratch();
    writeFileSync(join(source, "a.ts"), "export const a = 1;\n");
    await withEnv({ PATH: `${bin}${delimiter}${process.env.PATH ?? ""}`, HARVEY_FAKE: FAKE, HTTPS_PROXY: "http://proxy.invalid:3128" }, () => scanSecrets(source, client.repo, undefined, { verificationTier }));
    const truffle = calls().filter((call) => call.tool === "trufflehog");
    expect(truffle.map((call) => call.argv.includes("git") ? "git" : "filesystem").sort()).toEqual(runs);
    for (const call of truffle) expect(call.harveyFake).toBeNull();
    expect(client.ran()).toEqual([]);
  });

  // 413-R1-1: TruffleHog's clone (`git: false`, as src/scan/secrets.ts builds it; the ratchet below holds that site to
  // scannerChildEnv) is the second wall against a git whose upload-pack does not switch lazy fetch off by itself.
  it("gives every scanner child GIT_NO_LAZY_FETCH=1, whatever the parent's value", async () => {
    for (const options of [{}, { network: true }, { network: true, git: false as const }]) {
      for (const parent of [{ GIT_NO_LAZY_FETCH: "0" }, {}] as Record<string, string>[]) {
        const env = await withEnv(parent, () => scannerChildEnv(options));
        expect(env.GIT_NO_LAZY_FETCH, JSON.stringify([options, parent])).toBe("1");
      }
    }
  });
});

// ---- Inventory (criterion 1): every scanner Harvey roots at a client path, whether it starts git, and its isolation --
// MEASURED 2026-11-30 (git 2.54.0, semgrep 1.173.0, trufflehog, gitleaks 8.30.1, osv-scanner, jscpd) against a client
// checkout planting core.fsmonitor, a clean and smudge filter and five hooks, each run with the client checkout as its
// root, working directory or source. Through the real CLIs: scan.ts --mechanical, quick-scan, quality-scan ran nothing
// planted; fix-verify ran core.fsmonitor 10 times, each seeing HARVEY_FAKE, before this change.
const INVENTORY: readonly { scanner: string; site: string; root: string; startsGit: string; isolation: string }[] = [
  { scanner: "Semgrep, the main scan", site: "src/scan/semgrep.ts#execSemgrep", root: "resolveScanScope's copy of the target (src/scan/mechanical.ts, mechanical-session.ts)", startsGit: "yes: git ls-files in the repository its root sits in, which the copy is when the client commits HEAD, objects/ and refs/ at its root (403-S1-1: 33 runs through quick-scan on git 2.54.0 before this change)", isolation: "the copy drops .git entries; execSemgrep refuses any path inside a repository other than Harvey's own, a bare-shaped directory included, so such a copy is disclosed as SEM-00; scannerChildEnv carries safe.bareRepository=explicit and src/client-git.ts's OVERRIDES" },
  { scanner: "Semgrep, the SecBench.js recall gate", site: "src/scan/semgrep.ts#execSemgrep", root: "a .git-less copy of the benchmark's class folders (src/cli/validate-secbench.ts); before this change the checkout itself, by a path relative to the working directory", startsGit: "yes", isolation: "the copy; the refusal, which reads a relative path against Semgrep's working directory; scannerChildEnv" },
  { scanner: "Semgrep, the fix gate's harvey-* rule replay", site: "src/scan/semgrep.ts#execSemgrepAsync", root: "singleFileScanRoot's copy of the finding's file (runSemgrepOnFile); before this change the client checkout", startsGit: "yes: the measured fsmonitor runs", isolation: "the copy holds no .git; the refusal; scannerChildEnv" },
  { scanner: "Semgrep, the fix gate's registry replay", site: "src/scan/semgrep.ts#execSemgrepAsync", root: "singleFileScanRoot's copy of the file in --target and in --baseline (runRegistrySnapshotOnFile); before this change both checkouts", startsGit: "yes", isolation: "as above" },
  { scanner: "TruffleHog, git pass", site: "src/scan/secrets.ts#runTruffleHogJson", root: "file://<the client checkout>, by design: history needs its .git", startsGit: "yes: a clone, whose upload-pack runs in the client repository; on git 2.54.0 it ran nothing planted", isolation: "scannerChildEnv({ network: true }); a client protocol.<name>.allow on a git older than 2.45.1 is GitLab #2421" },
  { scanner: "TruffleHog, filesystem pass", site: "src/scan/secrets.ts#runTruffleHogJson", root: "resolveScanScope's copy, and the built bundle directory (which may sit in the checkout)", startsGit: "no (measured)", isolation: "scannerChildEnv({ network: true })" },
  { scanner: "gitleaks", site: "src/scan/secrets.ts#runGitleaks", root: "the same two roots, with --no-git", startsGit: "no with --no-git (measured); without it `gitleaks detect` walks the history with git, and a client diff driver's textconv ran once (MEASURED 2026-12-01, gitleaks 8.30.1, git 2.54.0)", isolation: "--no-git, which the discovery ratchet below requires of every gitleaks spawn (GitLab #2440)" },
  { scanner: "osv-scanner", site: "src/scan/dependencies.ts#runOsvScanner", root: "--lockfile <a lockfile of the target>", startsGit: "no (measured, working directory the client checkout)", isolation: "none needed: no git child" },
  { scanner: "jscpd", site: "src/scan/duplication.ts#runJscpd", root: "working directory the target (quality-scan, quick-scan)", startsGit: "no (measured); its `blame` setting would run git blame over every clone's files", isolation: "JSCPD_HARVEY_VALUES writes blame: false over a client .jscpd.json, held by src/scan/duplication.test.ts's setting table; client configuration is GitLab #2316" },
  { scanner: "knip", site: "src/cli/quality-scan.ts#execKnip", root: "the target checkout", startsGit: "no planted command ran through the real quality-scan", isolation: "knipChildEnv and the knip sandbox (GitLab #2349)" },
  { scanner: "gofmt, rustfmt (fix-tier syntax check)", site: "src/fix/syntax-checkers.ts#runChecker", root: "one client file, working directory a scratch directory", startsGit: "not measured: neither is installed on the measuring host; a formatter reading one file", isolation: "PATH-only environment" },
];

it("the inventory names spawn sites the audited spawn policy still records", () => {
  const policy = JSON.parse(readFileSync(join(PROJECT_ROOT, "src", "secret-spawn-policy.json"), "utf8")) as { entries: { path: string; symbol: string; argvSource: string }[] };
  const keys = new Set(policy.entries.map((row) => `${row.path}#${row.symbol}`));
  // GitLab #4258: a site that starts its scanner through ownedRunSync is recorded in the runner's row, by name.
  const runner = policy.entries.find((row) => row.path === "src/client-run-sync-runner.ts")!.argvSource;
  if (runner.includes("runTruffleHogJson (src/scan/secrets.ts")) keys.add("src/scan/secrets.ts#runTruffleHogJson");
  const sites = INVENTORY.map((row) => row.site.replace("#execSemgrepAsync", "#execSemgrepAsync.<callback:Promise:0>"));
  expect(sites.filter((site) => !keys.has(site))).toEqual([]);
});

// ---- The discovery ratchet (criterion 4) ---------------------------------------------------------------------------
// Semgrep and TruffleHog are the scanners measured to start git (above), and gitleaks starts it unless told not to
// (GitLab #2440). Every first-party spawn of any of them is found by its command (a string `semgrep`, `trufflehog` or
// `gitleaks`, a path ending in one, a const holding one, or a join() whose last part is one) as the first argument of a
// child_process call, and reviewed by `<file>#<function>` with a count. A reviewed site that may be handed a client path
// must hold the isolation, checked in its source: `refuse` sites call scannerPathRefusal before the spawn, `client` and
// `refuse` sites build the child's environment with scannerChildEnv, and `no-git` sites (gitleaks) pass `--no-git` or
// name a subcommand that reads no repository, or else hold the `refuse` isolation. Bound, stated so it is explicit: a
// command assembled from pieces, a binary found through a variable the file does not bind to a literal, a spawn through
// a runner exported from another file other than ownedRunSync, and a scanner other than these three (the inventory above records those as
// starting no git) are not seen here.
type Kind = "refuse" | "client" | "no-git" | "harvey" | "version";
const REVIEWED: Record<string, { count: number; kind: Kind; reason: string }> = {
  "src/scan/semgrep.ts#execSemgrep": { count: 1, kind: "refuse", reason: "every main-scan, secbench and calibration Semgrep run" },
  "src/scan/semgrep.ts#execSemgrepAsync": { count: 1, kind: "refuse", reason: "the fix gate's replays, rooted at singleFileScanRoot's copy" },
  "src/scan/semgrep.ts#validateRegistryPackConfigs": { count: 2, kind: "harvey", reason: "--version, then --validate of Harvey's materialised registry packs against an empty scratch directory" },
  "src/scan/semgrep-pin.ts#semgrepEngineMismatch": { count: 1, kind: "version", reason: "--version" },
  "src/scan/semgrep-pin.ts#venvVersion": { count: 1, kind: "version", reason: "--version of a pinned venv's semgrep" },
  "src/scan/secrets.ts#runTruffleHogJson": { count: 1, kind: "client", reason: "the git pass clones the client checkout by design, over the file transport the scanner git configuration refuses, so it takes the built environment without it; its old-git exposure is GitLab #2421" },
  "src/scan/secrets.ts#runGitleaks": { count: 1, kind: "no-git", reason: "the filesystem and built-bundle passes, rooted at resolveScanScope's copy or a bundle directory that can sit in the client checkout; --no-git keeps gitleaks from walking that repository's history with git (GitLab #2440)" },
  "src/scan/git-history-secret-gate.ts#runTruffleHogGitJson": { count: 1, kind: "harvey", reason: "the throwaway history Harvey builds for the TruffleHog gate" },
  "src/cli/fixture-drift.ts#trufflehogDrift": { count: 1, kind: "version", reason: "--version" },
  "src/cli/fixture-drift.ts#semgrepDrift": { count: 1, kind: "version", reason: "--version" },
  "src/cli/fixture-drift.ts#gitleaksDrift": { count: 1, kind: "version", reason: "version" },
  "src/cli/recapture-trufflehog-fixtures.ts#<module>": { count: 1, kind: "version", reason: "--version" },
};

const SCANNER = /^(?:.*\/)?(?:semgrep|trufflehog|gitleaks)$/;
/** gitleaks subcommands that read no repository: a directory, or standard input. */
const GITLEAKS_NO_REPOSITORY = new Set(["dir", "directory", "stdin", "version"]);
// ownedRunSync is src/client-run-sync.ts's runner, which starts the program it is handed (GitLab #4258).
const PRIMITIVES = new Set(["exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork", "ownedRunSync"]);
const unwrap = (node: ts.Expression): ts.Expression => {
  while (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isNonNullExpression(node)) node = node.expression;
  return node;
};
function enclosingFunction(node: ts.Node): { name: string; node?: ts.Node } {
  for (let parent: ts.Node | undefined = node.parent; parent; parent = parent.parent) {
    if ((ts.isFunctionDeclaration(parent) || ts.isMethodDeclaration(parent)) && parent.name && ts.isIdentifier(parent.name)) return { name: parent.name.text, node: parent };
    if ((ts.isArrowFunction(parent) || ts.isFunctionExpression(parent)) && ts.isVariableDeclaration(parent.parent) && ts.isIdentifier(parent.parent.name)) return { name: parent.parent.name.text, node: parent };
  }
  return { name: "<module>" };
}

interface Spawn { key: string; call: ts.CallExpression; fn?: ts.Node }
function discoverScannerSpawns(path: string, text: string): Spawn[] {
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const bound = new Map<string, string>();
  const bind = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && ts.isStringLiteralLike(node.initializer)) bound.set(node.name.text, node.initializer.text);
    ts.forEachChild(node, bind);
  };
  bind(source);
  const commandOf = (node: ts.Expression | undefined): string | undefined => {
    if (!node) return undefined;
    const value = unwrap(node);
    if (ts.isStringLiteralLike(value)) return value.text;
    if (ts.isIdentifier(value)) return bound.get(value.text);
    if (ts.isCallExpression(value) && /(?:^|\.)(?:join|resolve)$/.test(value.expression.getText())) return commandOf(value.arguments[value.arguments.length - 1]);
    return undefined;
  };
  const found: Spawn[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined;
      if (name && PRIMITIVES.has(name) && SCANNER.test(commandOf(node.arguments[0]) ?? "")) {
        const fn = enclosingFunction(node);
        found.push({ key: `${path}#${fn.name}`, call: node, ...(fn.node ? { fn: fn.node } : {}) });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}

/** What a reviewed spawn of `kind` lacks of its isolation, read from its source. */
function isolationProblems(spawn: Spawn, kind: Kind): string[] {
  const problems: string[] = [];
  const options = spawn.call.arguments.slice(1).map(unwrap).find(ts.isObjectLiteralExpression);
  const env = options?.properties.find((member) => member.name !== undefined && ts.isIdentifier(member.name) && member.name.text === "env");
  if ((kind === "refuse" || kind === "client") && !(env && ts.isPropertyAssignment(env) && /^scannerChildEnv\(/.test(env.initializer.getText()))) problems.push(`${spawn.key}: the child's env is not built by scannerChildEnv`);
  if (kind === "refuse") {
    const body = spawn.fn?.getText() ?? "";
    const refusal = body.indexOf("scannerPathRefusal(");
    if (refusal < 0 || refusal > body.indexOf(spawn.call.getText())) problems.push(`${spawn.key}: no scannerPathRefusal before the spawn`);
    // 403-S1-1: a Semgrep child keeps the git configuration that refuses a bare-shaped copy.
    if (env && ts.isPropertyAssignment(env) && /git:\s*false/.test(env.initializer.getText())) problems.push(`${spawn.key}: the child's env leaves out the scanner git configuration`);
  }
  if (kind === "no-git") {
    const argv = spawn.call.arguments[1] === undefined ? undefined : unwrap(spawn.call.arguments[1]);
    const words = argv && ts.isArrayLiteralExpression(argv) ? argv.elements.filter(ts.isStringLiteralLike).map((word) => word.text) : [];
    const noGit = words.includes("--no-git") || GITLEAKS_NO_REPOSITORY.has(words[0] ?? "");
    if (!noGit && isolationProblems(spawn, "refuse").length > 0) problems.push(`${spawn.key}: gitleaks is given neither --no-git nor a subcommand that reads no repository, and is not isolated as a refuse site`);
  }
  return problems;
}

function productionFiles(): string[] {
  return execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard", "src", "tools", "ci"], { cwd: PROJECT_ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })
    .split("\0").filter((path) => /\.[cm]?[jt]sx?$/.test(path) && !/\.(?:test|spec)\.[cm]?[jt]sx?$/.test(path) && !/\.d\.[cm]?ts$/.test(path)
      && !path.split("/").some((part) => ["__tests__", "__fixtures__", "fixtures", "test-fixtures"].includes(part)) && existsSync(join(PROJECT_ROOT, path)));
}

function mismatch(spawns: readonly Spawn[]): { unreviewed: string[]; stale: string[] } {
  const counts = new Map<string, number>();
  for (const spawn of spawns) counts.set(spawn.key, (counts.get(spawn.key) ?? 0) + 1);
  return {
    unreviewed: [...counts].filter(([key, count]) => count > (REVIEWED[key]?.count ?? 0)).map(([key, count]) => `${key} x${count} (reviewed x${REVIEWED[key]?.count ?? 0})`),
    stale: Object.entries(REVIEWED).filter(([key, entry]) => (counts.get(key) ?? 0) < entry.count).map(([key, entry]) => `${key} x${entry.count} (found x${counts.get(key) ?? 0})`),
  };
}

describe("every spawn of a scanner that starts git is reviewed and isolated (GitLab #2422 discovery ratchet)", () => {
  const IMPORTS = 'import { execFile, execFileSync, spawn, spawnSync } from "node:child_process";\nimport { join } from "node:path";\n';
  const SAMPLES: Record<string, string> = {
    "a direct Semgrep spawn": 'execFileSync("semgrep", ["--json", target]);',
    "a TruffleHog spawn": 'spawnSync("trufflehog", ["git", `file://${dir}`]);',
    "a TruffleHog run through the runner": 'ownedRunSync("trufflehog", ["git", `file://${dir}`], { env: {} });',
    "a const command": 'const S = "semgrep"; execFile(S, ["--json", target], () => {});',
    "an absolute path": 'execFileSync("/opt/homebrew/bin/trufflehog", ["filesystem", dir]);',
    "a joined path": 'execFileSync(join(venvBin, "semgrep"), ["--json", target]);',
    "a gitleaks spawn": 'execFileSync("gitleaks", ["detect", "-s", dir]);',
  };
  it.each(Object.entries(SAMPLES))("fails on: %s", (_name, sample) => {
    expect(mismatch(discoverScannerSpawns("src/fixture.ts", IMPORTS + sample)).unreviewed).not.toEqual([]);
  });

  it("fails a reviewed site that loses its refusal or its built environment", () => {
    const [bare] = discoverScannerSpawns("src/scan/semgrep.ts", `${IMPORTS}export function execSemgrep(argv) { return execFileSync("semgrep", argv, { encoding: "utf8" }); }`);
    expect(isolationProblems(bare!, "refuse")).toHaveLength(2);
    const [late] = discoverScannerSpawns("src/scan/semgrep.ts", `${IMPORTS}export function execSemgrep(argv) { const out = execFileSync("semgrep", argv, { env: scannerChildEnv() }); scannerPathRefusal(argv); return out; }`);
    expect(isolationProblems(late!, "refuse")).toEqual(["src/scan/semgrep.ts#execSemgrep: no scannerPathRefusal before the spawn"]);
    const [optedOut] = discoverScannerSpawns("src/scan/semgrep.ts", `${IMPORTS}export function execSemgrep(argv) { scannerPathRefusal(argv); return execFileSync("semgrep", argv, { env: scannerChildEnv({ git: false }) }); }`);
    expect(isolationProblems(optedOut!, "refuse")).toEqual(["src/scan/semgrep.ts#execSemgrep: the child's env leaves out the scanner git configuration"]);
    const [client] = discoverScannerSpawns("src/scan/secrets.ts", `${IMPORTS}function runTruffleHogJson(args) { return spawnSync("trufflehog", args, { env: process.env }); }`);
    expect(isolationProblems(client!, "client")).toHaveLength(1);
  });

  // GitLab #2440: without --no-git, `gitleaks detect` walks the history of the repository its root sits in with git.
  it("fails a gitleaks site that loses --no-git, and passes one held out of git mode another way", () => {
    const site = (argv: string, options = "{ encoding: \"utf8\" }") => discoverScannerSpawns("src/scan/secrets.ts", `${IMPORTS}function runGitleaks(dir) { return execFileSync("gitleaks", ${argv}, ${options}); }`)[0]!;
    expect(isolationProblems(site('["detect", "-s", dir, "--report-format", "json"]'), "no-git")).toEqual(["src/scan/secrets.ts#runGitleaks: gitleaks is given neither --no-git nor a subcommand that reads no repository, and is not isolated as a refuse site"]);
    expect(isolationProblems(site('["detect", "--no-git", "-s", dir]'), "no-git")).toEqual([]);
    expect(isolationProblems(site('["dir", dir]'), "no-git")).toEqual([]);
    expect(isolationProblems(site('["stdin", "--config", rules]'), "no-git")).toEqual([]);
    const refused = discoverScannerSpawns("src/scan/secrets.ts", `${IMPORTS}function runGitleaks(dir) { scannerPathRefusal([dir]); return execFileSync("gitleaks", ["detect", "-s", dir], { env: scannerChildEnv() }); }`)[0]!;
    expect(isolationProblems(refused, "no-git")).toEqual([]);
  });

  it("passes what starts no scanner: a comparison, data and prose", () => {
    expect(discoverScannerSpawns("src/fixture.ts", `${IMPORTS}if (name === "semgrep") x();\nconst tools = ["semgrep", "trufflehog"];\nrecord("semgrep", 1);\nexecFileSync("git", ["status"]);`)).toEqual([]);
  });

  it("finds no unreviewed spawn in first-party code, every reviewed one is still there, and each holds its isolation", () => {
    const spawns = productionFiles().flatMap((path) => discoverScannerSpawns(path, readFileSync(join(PROJECT_ROOT, path), "utf8")));
    // A census that finds nothing has gone blind, not found the tree clean.
    expect(spawns.length).toBeGreaterThan(5);
    expect(mismatch(spawns), spawns.map((spawn) => spawn.key).join("\n")).toEqual({ unreviewed: [], stale: [] });
    expect(spawns.flatMap((spawn) => isolationProblems(spawn, REVIEWED[spawn.key]!.kind))).toEqual([]);
  });

  it("names a client checkout only where its isolation or its issue is stated", () => {
    for (const [key, entry] of Object.entries(REVIEWED).filter(([, row]) => row.kind === "client")) expect(entry.reason, key).toMatch(/GitLab #\d+/);
  });
});

// GitLab #2484: scannerPathRefusal skips the value of each option in its PATTERN_FLAGS list, and judges any other
// operand as a path. The list is kept beside the refusal, not beside the argv builders, so an option a builder adds
// later (a severity or language option) would have its value judged as a path and could refuse the pass inside a client
// checkout. This finds every option that takes a value in every Semgrep argv first-party code builds, from the argv
// arrays themselves, and asks the refusal itself (not a second list) whether it skips that value.
// Bound, stated so it is explicit: an argv assembled outside an array literal, and a value-taking option that is the
// array's last pair with a non-literal value, are not seen; a flag followed by an expression that is neither
// `--config`'s path nor the array's last element is reported, because it looks the same as a value.
const FLAG = /^-(?:-[A-Za-z][A-Za-z0-9-]*|[A-Za-z])$/;
const ARGV_MARKERS = new Set(["--config", "--json", "--x-parmap", "--metrics=off"]);
// --project-root names a directory Semgrep reads (GitLab #1455, 87-S3-1), so it is judged like --config.
const PATH_OPTIONS = new Set(["--config", "--project-root"]);

/** The value-taking options of every Semgrep argv array in `text`. */
function valueTakingOptions(path: string, text: string): string[] {
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const found = new Set<string>();
  const visit = (node: ts.Node): void => {
    if (ts.isArrayLiteralExpression(node)) {
      const elements = node.elements.map(unwrap);
      const words = elements.filter(ts.isStringLiteralLike).map((word) => word.text);
      if (words.some((word) => ARGV_MARKERS.has(word))) {
        elements.forEach((element, index) => {
          if (!ts.isStringLiteralLike(element)) return;
          const equals = element.text.startsWith("--") ? element.text.indexOf("=") : -1;
          if (equals > 0) { found.add(element.text.slice(0, equals)); return; }
          if (!FLAG.test(element.text)) return;
          const next = elements[index + 1];
          if (next === undefined || ts.isSpreadElement(next)) return;
          const last = index + 1 === elements.length - 1;
          if (ts.isStringLiteralLike(next)) {
            if (!next.text.startsWith("-") && !(last && /^<.*>$/.test(next.text))) found.add(element.text);
          } else if (ts.isNumericLiteral(next) || !last) {
            found.add(element.text);
          }
        });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return [...found].sort();
}

function semgrepArgvFiles(): string[] {
  return productionFiles().filter((path) => /\bexecSemgrep(?:Async)?\(|\bSEMGREP_[A-Z_]*PREFIX\b/.test(readFileSync(join(PROJECT_ROOT, path), "utf8")));
}

/** The options whose value scannerPathRefusal would judge as a path: refused when the value names an entry inside a checkout. */
function optionsJudgedAsPath(options: readonly string[]): string[] {
  const root = scratch();
  mkdirSync(join(root, ".git"));
  const inside = join(root, "value");
  writeFileSync(inside, "x\n");
  const refused = (argv: string[]): boolean => scannerPathRefusal(argv)?.includes("inside a git repository") === true;
  // A control: the refusal does judge a path option's value, so an empty answer below is not a refusal that stopped working.
  expect(refused(["--config", inside])).toBe(true);
  return options.filter((option) => !PATH_OPTIONS.has(option) && (refused([option, inside]) || refused([`${option}=${inside}`])));
}

describe("every value-taking Semgrep option is one scannerPathRefusal skips (GitLab #2484)", () => {
  it("finds the options in the argv arrays first-party code builds, none of them judged as a path", () => {
    const files = semgrepArgvFiles();
    expect(files).toEqual(expect.arrayContaining(["src/scan/semgrep.ts", "src/scan/semgrep-evidence.ts", "src/cli/validate-secbench.ts"]));
    const options = [...new Set(files.flatMap((path) => valueTakingOptions(path, readFileSync(join(PROJECT_ROOT, path), "utf8"))))].sort();
    // A census that finds nothing has gone blind, not found the tree clean.
    expect(options).toEqual(expect.arrayContaining(["--timeout", "-j", "--exclude", "--metrics", "--max-lines-per-finding", "--max-chars-per-line", "--config"]));
    expect(optionsJudgedAsPath(options)).toEqual([]);
  });

  it("reports an option an argv gains that the refusal does not skip, in either order and beside listed ones", () => {
    const argv = (...extra: string[]): string => `const a = ["--config", rules, ${extra.map((word) => JSON.stringify(word)).join(", ")}, "--json", "--quiet", target];`;
    const gained = (text: string): string[] => optionsJudgedAsPath(valueTakingOptions("src/fixture.ts", text));
    expect(gained(argv("--timeout", "0"))).toEqual([]);
    expect(gained(argv("--severity", "ERROR"))).toEqual(["--severity"]);
    expect(gained(argv("--severity", "ERROR", "--lang", "ts"))).toEqual(["--lang", "--severity"]);
    expect(gained(argv("--lang", "ts", "--timeout", "0", "--severity", "ERROR"))).toEqual(["--lang", "--severity"]);
    expect(gained('const a = ["--json", "--quiet", "--severity=ERROR", target];')).toEqual(["--severity"]);
    expect(gained('const a = ["--json", "--max-memory", String(limit), "--severity", level, "--quiet", target];')).toEqual(["--severity"]);
    // A boolean flag before the target, and an array that is not a Semgrep argv, add nothing.
    expect(gained('const a = ["--config", rules, "--json", "--quiet", target];')).toEqual([]);
    expect(gained('const curl = ["-sS", "--output", out, "--max-time", "9"];')).toEqual([]);
  });
});
