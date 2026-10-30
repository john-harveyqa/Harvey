// GitLab #1036: the shipping red line of the daily observation job, tested where it lives. The
// scheduled job runs `dry-run.ts --observe-live-osv`; its only alert is a non-zero exit whose
// stderr names the advisory (acceptance verifier of MR !100: the vitest cases called generateDryRun,
// which never exits, so the exit decision in main() had no test). The real CLI is spawned with the
// four scanner binaries replaced by scripts on PATH, as src/cli/dry-run-registry-input-cli.test.ts
// does; the fake osv-scanner answers from FAKE_OSV_ADVISORY, so "the database moved" is one env change.
import { spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

const REPO = realpathSync(resolve(import.meta.dirname, "../.."));
const SNAPSHOT_CLI = join(REPO, "src/cli/dry-run-advisory-snapshot.ts");
const DRY_RUN_CLI = join(REPO, "src/cli/dry-run.ts");

function fakeBinaries(dir: string): string {
  const bin = join(dir, "bin");
  mkdirSync(bin);
  const write = (name: string, body: string): void => { writeFileSync(join(bin, name), body); chmodSync(join(bin, name), 0o755); };
  write("semgrep", `#!/usr/bin/env node
const args = process.argv.slice(2);
if (args[0] === "--version") { process.stdout.write("1.173.0\\n"); process.exit(0); }
process.stdout.write(JSON.stringify({ version: "1.173.0", results: [], errors: [], paths: { scanned: [], skipped: [] }, skipped_rules: [], time: { rules: [], fixpoint_timeouts: [] } }));
`);
  write("trufflehog", `#!/usr/bin/env node
if (process.argv[2] === "--version") process.stdout.write("trufflehog 3.97.0\\n");
`);
  write("gitleaks", `#!/usr/bin/env node
const fs = require("node:fs"); const args = process.argv.slice(2);
if (args[0] === "--version") process.stdout.write("8.30.1\\n"); else fs.writeFileSync(args[args.indexOf("--report-path") + 1], "[]");
`);
  // One resolved package per lockfile; the advisory on it comes from the environment.
  write("osv-scanner", `#!/usr/bin/env node
const args = process.argv.slice(2);
if (args[0] === "--version") { process.stdout.write("osv-scanner version: fake\\n"); process.exit(0); }
const lock = args[args.indexOf("--lockfile") + 1];
const id = process.env.FAKE_OSV_ADVISORY;
const advisory = id ? { groups: [{ ids: [id], max_severity: "7.5" }], vulnerabilities: [{ id, summary: "chosen " + id, details: "chosen " + id + ".", aliases: [], affected: [{ package: { name: "chosen", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.1" }] }] }], references: [], database_specific: { severity: "HIGH" } }] } : {};
process.stdout.write(JSON.stringify({ results: [{ source: { path: lock }, packages: [{ package: { name: "chosen", version: "1.0.0", ecosystem: "npm" }, ...advisory }] }] }));
process.exit(id ? 1 : 0);
`);
  return bin;
}

function fixtureTarget(dir: string): string {
  const target = join(dir, "target");
  mkdirSync(join(target, "supabase/migrations"), { recursive: true });
  writeFileSync(join(target, "index.ts"), "export const healthy = true;\n");
  writeFileSync(join(target, "supabase/migrations/001.sql"), "CREATE TABLE public.items (id uuid PRIMARY KEY, email text);\n");
  writeFileSync(join(target, "package.json"), JSON.stringify({ name: "observe-fixture", version: "1.0.0", dependencies: { chosen: "1.0.0" } }));
  writeFileSync(join(target, "package-lock.json"), JSON.stringify({ name: "observe-fixture", lockfileVersion: 3, packages: { "": { name: "observe-fixture" }, "node_modules/chosen": { version: "1.0.0" } } }));
  return target;
}

interface ChildResult { code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string }

function run(cli: string, args: string[], env: Record<string, string>, timeoutMs: number): Promise<ChildResult> {
  return new Promise((done) => {
    const child = spawn(process.execPath, ["--import", "tsx", cli, ...args], { cwd: REPO, env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "", stderr = "";
    child.stdout.on("data", (chunk: Buffer) => { stdout += chunk.toString("utf8"); });
    child.stderr.on("data", (chunk: Buffer) => { stderr += chunk.toString("utf8"); });
    const timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
    child.on("close", (code, signal) => { clearTimeout(timer); done({ code, signal, stdout, stderr }); });
  });
}

let root: string;
let target: string;
let bin: string;
let manifest: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "harvey-dry-run-observe-cli-"));
  target = fixtureTarget(root);
  bin = fakeBinaries(root);
  manifest = join(root, "snapshot", "calibration-snapshot.json");
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

const env = (advisory: string): Record<string, string> => ({ PATH: `${bin}:${process.env.PATH ?? ""}`, FAKE_OSV_ADVISORY: advisory });
// Two spawns per test (capture, then observe), each measured at 2-3 s on an idle host; a 12 s kill per
// child keeps one test inside the light suite's single 30 s budget (#1715) and makes a stall a named
// SIGKILL receipt rather than a vitest timeout.
const CHILD_MS = 12_000;

async function capture(advisory: string): Promise<void> {
  const captured = await run(SNAPSHOT_CLI, ["--target", target, "--out", manifest], env(advisory), CHILD_MS);
  expect(captured.code, captured.stderr).toBe(0);
  expect(existsSync(manifest)).toBe(true);
}

describe("dry-run --observe-live-osv exit code (GitLab #1036)", () => {
  it("exits 0 with an `equal` receipt when the live database matches the capture", async () => {
    await capture("GHSA-aaaa-bbbb-cccc");
    const receipt = join(root, "observe", "observation.json");
    const unchanged = await run(DRY_RUN_CLI, ["--target", target, "--out", join(root, "live-family"), "--osv-snapshot", manifest, "--observe-live-osv", receipt], env("GHSA-aaaa-bbbb-cccc"), CHILD_MS);
    expect(unchanged.signal).toBeNull();
    expect(unchanged.code, unchanged.stderr).toBe(0);
    expect((JSON.parse(readFileSync(receipt, "utf8")) as { comparison: { status: string } }).comparison.status).toBe("equal");
    expect(unchanged.stdout).toMatch(/Live OSV observation \(equal\)/);
  });

  it("exits 1 and names the advisory on stderr when the live database would change a delivered row", async () => {
    await capture("GHSA-aaaa-bbbb-cccc");
    const receipt = join(root, "observe", "observation.json");
    const moved = await run(DRY_RUN_CLI, ["--target", target, "--out", join(root, "live-family"), "--osv-snapshot", manifest, "--observe-live-osv", receipt], env("GHSA-dddd-eeee-ffff"), CHILD_MS);
    expect(moved.signal).toBeNull();
    expect(moved.code).toBe(1);
    expect(moved.stderr).toMatch(/Live OSV advisories moved against the committed snapshot/);
    expect(moved.stderr).toContain("DEP-OSV-GHSA-dddd-eeee-ffff-chosen@1.0.0");
    expect(moved.stderr).toContain("DEP-OSV-GHSA-aaaa-bbbb-cccc-chosen@1.0.0");
    // The receipt and the live-built family are still written: the alert carries its evidence.
    expect((JSON.parse(readFileSync(receipt, "utf8")) as { comparison: { status: string } }).comparison.status).toBe("finding-change");
    expect(existsSync(join(root, "live-family", "findings.json"))).toBe(true);
  });
});
