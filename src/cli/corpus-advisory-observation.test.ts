import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterEach, describe, expect, it } from "vitest";
import { compareCorpusAdvisoryState, type CorpusAdvisoryObservationArtifact } from "../corpus-advisory-snapshot.js";
import { semgrepPackReceipt } from "../corpus-mechanical-readiness.js";
import { partitionTargets } from "../scan/corpus-shards.js";
import { runOsvScanner } from "../scan/dependencies.js";
import { EXTERNAL_CORPUS } from "../scan/external-corpus.js";
import { REGISTRY_PACKS, registryPackIdentity } from "../scan/semgrep.js";

const root = process.cwd();
const tsxLoader = createRequire(import.meta.url).resolve("tsx");
const directories: string[] = [];
// The shipping aggregation invocation, verbatim from the GitHub corpus-drift workflow's "Merge and
// validate the complete live advisory population" step. That workflow went with the GitHub tree
// (#1480) and corpus drift has no GitLab job yet (ci/gitlab/migration-map.json: blocked), so the
// invocation is held here; the CLI it runs is what these tests guard.
const command = "pnpm exec tsx src/cli/corpus-advisory-observation.ts --parts ../advisory-parts --registry-dir .harvey-current-semgrep --out ../corpus-advisory-observation.json";
afterEach(() => directories.splice(0).forEach((dir) => rmSync(dir, { recursive: true, force: true })));

const MAX_BUFFER_BYTES = 1024 * 1024;
type CliRun = { status: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string; firstByteAtNs?: bigint; error?: NodeJS.ErrnoException };

function runCommand(command: string, args: string[], cwd: string, env: NodeJS.ProcessEnv): Promise<CliRun> {
  return new Promise((resolveRun) => {
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let bytes = 0;
    let overflow = false;
    let finished = false;
    let exited = false;
    let launchError: NodeJS.ErrnoException | undefined;
    let firstByteAtNs: bigint | undefined;
    let forceKill: ReturnType<typeof setTimeout> | undefined;
    const finish = (status: number | null, signal: NodeJS.Signals | null, error?: NodeJS.ErrnoException) => {
      if (finished) return;
      finished = true;
      if (forceKill) clearTimeout(forceKill);
      resolveRun({ status, signal, stdout: Buffer.concat(stdout).toString("utf8"), stderr: Buffer.concat(stderr).toString("utf8"), firstByteAtNs, error });
    };
    const child = spawn(command, args, { cwd, env, stdio: ["ignore", "pipe", "pipe"] });
    const collect = (output: Buffer[], chunk: Buffer) => {
      firstByteAtNs ??= process.hrtime.bigint();
      if (overflow) return;
      const remaining = MAX_BUFFER_BYTES - bytes;
      if (chunk.length <= remaining) {
        output.push(chunk);
        bytes += chunk.length;
        return;
      }
      if (remaining > 0) output.push(chunk.subarray(0, remaining));
      bytes = MAX_BUFFER_BYTES;
      overflow = true;
      child.kill("SIGTERM");
      if (exited) {
        child.stdout.destroy();
        child.stderr.destroy();
      } else forceKill = setTimeout(() => { if (!exited) child.kill("SIGKILL"); }, 500);
    };
    child.stdout.on("data", (chunk: Buffer) => collect(stdout, chunk));
    child.stderr.on("data", (chunk: Buffer) => collect(stderr, chunk));
    child.once("error", (error: NodeJS.ErrnoException) => {
      launchError = error;
      if (child.pid === undefined) finish(null, null, error);
    });
    child.once("exit", () => {
      exited = true;
      if (overflow) {
        child.stdout.destroy();
        child.stderr.destroy();
      }
    });
    child.once("close", (status, signal) => {
      if (!overflow) return finish(status, signal, launchError);
      const error = Object.assign(new Error(`stdout and stderr exceeded ${MAX_BUFFER_BYTES} bytes`), { code: "ENOBUFS", status, signal }) as NodeJS.ErrnoException;
      finish(status, signal, error);
    });
  });
}

async function expectProcessGone(pid: number): Promise<void> {
  for (let attempt = 0; attempt < 100; attempt++) {
    try { process.kill(pid, 0); } catch { return; }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(`cooperative pipe holder ${pid} did not exit after capture shutdown`);
}

async function run(mutation: string) {
  const dir = mkdtempSync(join(tmpdir(), "corpus-observation-cli-"));
  directories.push(dir);
  const source = join(dir, "source");
  const bin = join(dir, "bin");
  mkdirSync(bin);
  const validator = join(bin, "semgrep");
  writeFileSync(validator, `#!/usr/bin/env node
const fs = require("node:fs");
const args = process.argv.slice(2);
if (args.join(" ") === "--version --disable-version-check") { console.log("1.173.0"); process.exit(0); }
if (args[0] !== "scan" || !args.includes("--strict") || !args.includes("--json") || !args.includes("--disable-version-check") || args[args.indexOf("--metrics") + 1] !== "off") process.exit(91);
const target = args.at(-1);
if (fs.realpathSync(target) !== fs.realpathSync(process.cwd()) || fs.readdirSync(target).length !== 0) process.exit(93);
const files = args.flatMap((arg, index) => arg === "--config" ? [args[index + 1]] : []);
if (files.length !== 6 || files.some((file) => fs.readFileSync(file, "utf8") !== "rules: []\\n")) process.exit(2);
`);
  chmodSync(validator, 0o755);
  const snapshots = join(source, "src/scan/__fixtures__/corpus-advisories");
  const partsDir = join(dir, "advisory-parts");
  mkdirSync(snapshots, { recursive: true });
  mkdirSync(partsDir);
  const input = runOsvScanner(dir); // Empty input produces a real, offline not-applicable receipt.
  const snapshotBytes = gzipSync(JSON.stringify({ schema: 1, ...input }));
  const snapshotSha256 = createHash("sha256").update(snapshotBytes).digest("hex");
  const capturedAt = "2020-01-01T00:00:00Z";
  const expiresAt = "2999-01-01T00:00:00Z";
  const targets = EXTERNAL_CORPUS.map(({ slug, repo, commit }) => ({ slug, repo, pin: commit }));
  const manifest = { schema: 2, targets: Object.fromEntries(targets.map(({ slug, pin }) => {
    writeFileSync(join(snapshots, `${slug}.osv.json.gz`), snapshotBytes);
    return [slug, { file: `${slug}.osv.json.gz`, sha256: snapshotSha256, targetCommit: pin, capturedAt, expiresAt, osvScannerVersion: "fixture-2.3.8" }];
  })) };
  const manifestBytes = JSON.stringify(manifest);
  writeFileSync(join(snapshots, "manifest.json"), manifestBytes);
  const registry = join(source, ".harvey-current-semgrep");
  const bodies = REGISTRY_PACKS.map((pack) => ({ pack, body: "rules: []\n" }));
  const registrySha256 = registryPackIdentity(bodies);
  const packs = join(registry, "registry-packs", registrySha256);
  mkdirSync(packs, { recursive: true });
  const files = bodies.map(({ pack, body }, index) => {
    const path = join(packs, `${index}-${pack.replaceAll("/", "-")}.yml`);
    writeFileSync(path, body);
    return path;
  });
  writeFileSync(join(registry, "registry-packs/current.json"), JSON.stringify({ schema: 1, identity: registrySha256 }));
  writeFileSync(join(registry, "receipt.json"), JSON.stringify(semgrepPackReceipt(files, registrySha256)));
  const provenance = { headSha: "a".repeat(40), runId: "123", runAttempt: "1", registrySha256, snapshotManifestSha256: createHash("sha256").update(manifestBytes).digest("hex") };
  const comparison = compareCorpusAdvisoryState({ liveRaw: input.result, snapshotRaw: input.result, liveFindings: [], snapshotFindings: [], liveAssessment: input.assessment, snapshotAssessment: input.assessment });
  const parts: CorpusAdvisoryObservationArtifact[] = partitionTargets(targets.map(({ slug }) => slug), 4).map((slugs, index) => ({
    schema: 1, mode: "live-verify", provenance, shard: { index: index + 1, count: 4 },
    startedAt: capturedAt, completedAt: capturedAt, populationComplete: true, liveOsvScannerVersion: "fixture-2.3.8",
    expectedTargets: targets.filter(({ slug }) => slugs.includes(slug)),
    targets: Object.fromEntries(targets.filter(({ slug }) => slugs.includes(slug)).map((target) => [target.slug, {
      ...target, startedAt: capturedAt, observedAt: capturedAt, status: "equal",
      snapshot: { artifactSha256: snapshotSha256, capturedAt, expiresAt, osvScannerVersion: "fixture-2.3.8" },
      comparison: structuredClone(comparison),
    }])),
  }));
  if (mutation === "missing") parts.pop();
  if (mutation === "duplicate") parts[1] = structuredClone(parts[0]!);
  if (mutation === "wrong-run") parts[0]!.provenance = { ...provenance, runId: "another-run" };
  if (mutation === "interrupted") {
    parts[0]!.completedAt = null;
    parts[0]!.populationComplete = false;
    Object.values(parts[0]!.targets)[0]!.status = "started";
  }
  parts.forEach((part, index) => writeFileSync(join(partsDir, `corpus-advisory-observation-shard${index + 1}.json`), JSON.stringify(part)));
  let serviced = false;
  const heartbeat = new Promise<void>((resolveHeartbeat) => setImmediate(() => { serviced = true; resolveHeartbeat(); }));
  const result = await runCommand("bash", ["-c", 'pnpm() { [ "$1" = exec ] && [ "$2" = tsx ] || return 99; shift 2; "$TEST_NODE" --import "$TEST_TSX" "$TEST_SOURCE/$1" "${@:2}"; }\n' + command], source, {
    ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}`, TEST_NODE: process.execPath, TEST_TSX: tsxLoader, TEST_SOURCE: root, GITHUB_SHA: provenance.headSha, GITHUB_RUN_ID: provenance.runId, GITHUB_RUN_ATTEMPT: provenance.runAttempt,
  });
  if (result.error) throw result.error;
  expect(serviced, "aggregation child work must service the Vitest worker event loop").toBe(true);
  await heartbeat;
  const path = join(dir, "corpus-advisory-observation.json");
  return { result, parts, artifact: existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) as CorpusAdvisoryObservationArtifact : undefined };
}

describe("shipping live observation aggregation command (#2153)", () => {
  it("bounds combined command output and preserves a zero-exit overflow error", async () => {
    const script = 'process.on("SIGTERM", () => process.exit(0)); setTimeout(() => { process.stdout.write("o".repeat(600000)); process.stderr.write("e".repeat(600000)); }, 30); setTimeout(() => process.exit(2), 2000);';
    const result = await runCommand(process.execPath, ["--eval", script], process.cwd(), process.env);
    expect(result).toMatchObject({ status: 0, signal: null, error: { code: "ENOBUFS", status: 0, signal: null } });
    expect(Buffer.byteLength(result.stdout) + Buffer.byteLength(result.stderr)).toBeLessThanOrEqual(MAX_BUFFER_BYTES);
    expect(result.stdout).not.toHaveLength(0);
    expect(result.stderr).not.toHaveLength(0);
  });

  it("closes inherited pipes after the overflowed wrapper exits so a cooperative pipe holder exits", async () => {
    const descendant = 'process.stdout.on("error", () => process.exit(0)); process.stderr.on("error", () => process.exit(0)); setInterval(() => { process.stdout.write("d"); process.stderr.write("d"); }, 10); setTimeout(() => process.exit(0), 1000);';
    const wrapper = `const { spawn } = require("node:child_process"); const child = spawn(process.execPath, ["--eval", ${JSON.stringify(descendant)}], { stdio: ["ignore", "inherit", "inherit"] }); process.stdout.write("DESCENDANT=" + child.pid + "\\n"); process.on("SIGTERM", () => process.exit(0)); setTimeout(() => { process.stdout.write("o".repeat(600000)); process.stderr.write("e".repeat(600000)); }, 30); setTimeout(() => process.exit(2), 2000);`;
    const result = await runCommand(process.execPath, ["--eval", wrapper], process.cwd(), process.env);
    expect(Number(process.hrtime.bigint() - result.firstByteAtNs!) / 1e6).toBeLessThan(750);
    expect(result).toMatchObject({ status: 0, signal: null, error: { code: "ENOBUFS", status: 0, signal: null } });
    const pid = Number(/DESCENDANT=(\d+)/.exec(result.stdout)?.[1]);
    expect(pid).toBeGreaterThan(0);
    await expectProcessGone(pid);
  });

  it("assembles the complete pinned population through the shipping aggregation command", async () => {
    const { result, parts, artifact } = await run("complete");
    expect(result.status, result.stderr).toBe(0);
    expect(artifact?.populationComplete).toBe(true);
    expect(artifact?.targets).toEqual(Object.assign({}, ...parts.map(({ targets }) => targets)));
    expect(artifact?.expectedTargets).toHaveLength(EXTERNAL_CORPUS.length);
  });
  it.each(["missing", "duplicate", "wrong-run"])("refuses %s inputs before publishing a canonical observation", async (mutation) => {
    const { result, artifact } = await run(mutation);
    expect(result.status, result.stderr).toBe(1);
    expect(artifact).toBeUndefined();
  });
  it("delivers interrupted observations with a nonzero outcome and incomplete population", async () => {
    const { result, artifact } = await run("interrupted");
    expect(result.status, result.stderr).toBe(1);
    expect(result.stderr).toContain("incomplete live advisory population");
    expect(artifact?.populationComplete).toBe(false);
    expect(artifact?.completedAt).toBeNull();
  });
});
