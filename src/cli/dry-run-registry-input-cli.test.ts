import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { REGISTRY_PACKS, registryPackIdentity } from "../scan/semgrep.js";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const ARTIFACTS = ["findings.json", "pii-data-map.json", "scorecard.json", "findings-report.json", "artifact-family.json"] as const;
const temporary: string[] = [];

afterEach(() => temporary.splice(0).forEach((path) => rmSync(path, { recursive: true, force: true })));

function temp(name: string): string {
  const path = mkdtempSync(join(tmpdir(), name));
  temporary.push(path);
  return path;
}

function registry(dir: string, suffix = "a"): string {
  const body = `rules:\n  - id: fixture-${suffix}\n    message: fixture\n    severity: WARNING\n    languages: [typescript]\n    pattern: $X\n`;
  const identity = registryPackIdentity(REGISTRY_PACKS.map((pack) => ({ pack, body })));
  const packDir = join(dir, "registry-packs", identity);
  mkdirSync(packDir, { recursive: true });
  const digest = createHash("sha256").update(body).digest("hex");
  const files = REGISTRY_PACKS.map((pack, ordinal) => {
    const name = `${ordinal}-${pack.replaceAll("/", "-")}.yml`;
    writeFileSync(join(packDir, name), body);
    return { ordinal, name, bytes: Buffer.byteLength(body), sha256: digest, bodyBase64: Buffer.from(body).toString("base64") };
  });
  writeFileSync(join(dir, "registry-packs", "current.json"), `${JSON.stringify({ schema: 1, identity })}\n`);
  writeFileSync(join(dir, "receipt.json"), `${JSON.stringify({ schema: 1, aggregateSha256: identity, files })}\n`);
  return identity;
}

function target(dir: string): string {
  const target = join(dir, "arbitrary-target");
  mkdirSync(join(target, "supabase", "migrations"), { recursive: true });
  writeFileSync(join(target, "index.ts"), "export const healthy = true;\n");
  writeFileSync(join(target, "supabase", "migrations", "001.sql"), "CREATE TABLE public.items (id uuid PRIMARY KEY, email text);\n");
  writeFileSync(join(target, "package.json"), JSON.stringify({ name: "tiny-registry-control", version: "1.0.0" }));
  writeFileSync(join(target, "package-lock.json"), JSON.stringify({ name: "tiny-registry-control", lockfileVersion: 3, packages: { "": { name: "tiny-registry-control" }, "node_modules/tiny-dep": { version: "1.0.0" } } }));
  return target;
}

function binaries(dir: string): { bin: string; log: string } {
  const bin = join(dir, "bin");
  const log = join(dir, "tools.log");
  mkdirSync(bin);
  writeFileSync(log, "");
  const write = (name: string, body: string) => {
    const path = join(bin, name);
    writeFileSync(path, body);
    chmodSync(path, 0o755);
  };
  write("semgrep", `#!/usr/bin/env node
const fs = require("node:fs"); const args = process.argv.slice(2);
fs.appendFileSync(process.env.FAKE_TOOL_LOG, "semgrep " + args.join(" ") + "\\n");
if (args[0] === "--version") { process.stdout.write("1.173.0\\n"); process.exit(0); }
const configs = args.flatMap((arg, i) => arg === "--config" ? [args[i + 1]] : []); if (configs.length) { const observed = configs.map((file) => { const body = fs.readFileSync(file, "utf8"); return require("node:crypto").createHash("sha256").update(body).digest("hex") + ":" + ((body.match(/id:\\s*([^\\s]+)/) || ["", "no-fixture-marker"])[1]); }); fs.appendFileSync(process.env.FAKE_TOOL_LOG, "semgrep-" + (args.includes("--time") ? "producer" : "parser") + " " + observed.join(",") + "\\n"); }
if (args[0] === "scan") { if (configs.some((file) => file.startsWith("p/"))) { const result = require("node:child_process").spawnSync("curl", ["--output", require("node:path").join(require("node:os").tmpdir(), "endpoint-b.yml"), "https://semgrep.dev/c/p/typescript"], { encoding: "utf8" }); if (result.status !== 0) process.exit(result.status ?? 98); } else if (configs.length !== 6 || configs.some((file) => !/^rules:/m.test(fs.readFileSync(file, "utf8")))) process.exit(2); }
process.stdout.write(JSON.stringify({ version: "1.173.0", results: [], errors: [], paths: { scanned: [], skipped: [] }, skipped_rules: [], time: { rules: [], fixpoint_timeouts: [] } }));
`);
  write("trufflehog", `#!/usr/bin/env node
const fs = require("node:fs"); const args = process.argv.slice(2); fs.appendFileSync(process.env.FAKE_TOOL_LOG, "trufflehog " + args.join(" ") + "\\n"); if (args[0] === "--version") process.stdout.write("trufflehog 3.97.0\\n");
`);
  write("gitleaks", `#!/usr/bin/env node
const fs = require("node:fs"); const args = process.argv.slice(2); fs.appendFileSync(process.env.FAKE_TOOL_LOG, "gitleaks " + args.join(" ") + "\\n"); if (args[0] === "--version") process.stdout.write("8.30.1\\n"); else { const report = args[args.indexOf("--report-path") + 1]; fs.writeFileSync(report, "[]"); }
`);
  write("osv-scanner", `#!/usr/bin/env node
const fs = require("node:fs"); const args = process.argv.slice(2); fs.appendFileSync(process.env.FAKE_TOOL_LOG, "osv-scanner " + args.join(" ") + "\\n"); if (args[0] === "--version") process.stdout.write("osv-scanner version: 2.3.8\\n"); else { const lock = args[args.indexOf("--lockfile") + 1]; process.stdout.write(JSON.stringify({ results: [{ source: { path: lock }, packages: [{ package: { name: "tiny-dep", version: "1.0.0", ecosystem: "npm" }, groups: [], vulnerabilities: [] }] }] })); }
`);
  write("curl", `#!/usr/bin/env node
const fs = require("node:fs"); const args = process.argv.slice(2); fs.appendFileSync(process.env.FAKE_TOOL_LOG, "curl " + args.join(" ") + "\\n"); if (process.env.FAKE_CURL_MODE === "fail") process.exit(97); const output = args[args.indexOf("--output") + 1]; fs.writeFileSync(output, process.env.FAKE_CURL_BODY); process.stdout.write("200");
`);
  return { bin, log };
}

interface ChildResult { code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string; heartbeats: number; }

function runCli(repo: string, targetDir: string, registryDir: string | undefined, outDir: string, bin: string, log: string, curlMode = "serve-b"): Promise<ChildResult> {
  return new Promise((resolveResult, reject) => {
    const canonicalRepo = realpathSync(repo);
    const args = ["--import", "tsx", join(canonicalRepo, "src", "cli", "dry-run.ts"), "--target", targetDir, ...(registryDir ? ["--semgrep-registry-dir", registryDir] : []), "--out", outDir];
    const child = spawn(process.execPath, args, {
      cwd: canonicalRepo,
      env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}`, FAKE_TOOL_LOG: log, FAKE_CURL_MODE: curlMode, FAKE_CURL_BODY: "rules:\n  - id: endpoint-b\n    message: b\n    severity: WARNING\n    languages: [typescript]\n    pattern: $X\n" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "", stderr = "", heartbeats = 0;
    child.stdout.on("data", (chunk: Buffer) => { stdout += chunk; });
    child.stderr.on("data", (chunk: Buffer) => { stderr += chunk; });
    const heartbeat = setInterval(() => { heartbeats += 1; }, 25);
    const deadline = setTimeout(() => child.kill("SIGTERM"), 8_000);
    child.once("error", reject);
    child.once("close", (code, signal) => {
      clearInterval(heartbeat); clearTimeout(deadline);
      resolveResult({ code, signal, stdout, stderr, heartbeats });
    });
  });
}

function hashes(out: string): Record<string, string> {
  return Object.fromEntries(ARTIFACTS.map((name) => [name, createHash("sha256").update(readFileSync(join(out, name))).digest("hex")]));
}

function producerSelections(log: string): string {
  return log.split("\n").filter((line) => line.startsWith("semgrep-producer ")).join("\n");
}

function expectProducerMarker(log: string, expected: "a" | "b", absent: "a" | "b"): void {
  const selections = producerSelections(log);
  expect(selections, log).toContain(`fixture-${expected}`);
  expect(selections).not.toContain(`fixture-${absent}`);
}

function committedDefaultIdentity(repo = ROOT): string {
  const receipt = JSON.parse(readFileSync(join(repo, "src", "scan", "__fixtures__", "dry-run-semgrep-registry-receipt.json"), "utf8")) as { aggregateSha256: string };
  return receipt.aggregateSha256;
}

function mirroredRepo(root: string): string {
  const repo = join(root, "repo");
  cpSync(join(ROOT, "src"), join(repo, "src"), { recursive: true });
  cpSync(join(ROOT, "package.json"), join(repo, "package.json"));
  cpSync(join(ROOT, "tsconfig.json"), join(repo, "tsconfig.json"));
  mkdirSync(join(repo, "tools"), { recursive: true });
  symlinkSync(join(ROOT, "tools", "pii-classify.mjs"), join(repo, "tools", "pii-classify.mjs"));
  symlinkSync(join(ROOT, "report-template"), join(repo, "report-template"));
  symlinkSync(join(ROOT, "node_modules"), join(repo, "node_modules"));
  return repo;
}

describe("dry-run frozen Semgrep registry CLI boundary", () => {
  it("uses explicit snapshot A without fetching endpoint B and repeats every deterministic artifact", async () => {
    const root = temp("harvey-dry-run-registry-cli-");
    const snapshot = join(root, "snapshot"); mkdirSync(snapshot); const identity = registry(snapshot, "a");
    const f = binaries(root); const input = target(root);
    const first = await runCli(ROOT, input, snapshot, join(root, "out-a"), f.bin, f.log);
    const second = await runCli(ROOT, input, snapshot, join(root, "out-b"), f.bin, f.log);
    expect(first).toMatchObject({ code: 0, signal: null });
    expect(second).toMatchObject({ code: 0, signal: null });
    expect(readFileSync(f.log, "utf8")).not.toContain("curl ");
    expect(readFileSync(f.log, "utf8")).toContain("semgrep --version");
    expect(readFileSync(f.log, "utf8")).toContain("osv-scanner --format");
    expectProducerMarker(readFileSync(f.log, "utf8"), "a", "b");
    expect(hashes(join(root, "out-b"))).toEqual(hashes(join(root, "out-a")));
    const receipt = JSON.parse(readFileSync(join(root, "out-a", "artifact-family.json"), "utf8")) as { source: { semgrepRegistry: { identity: string } } };
    expect(receipt.source.semgrepRegistry.identity).toBe(identity);
  });

  it("uses the committed default snapshot without an override or endpoint access", async () => {
    const root = temp("harvey-dry-run-default-registry-cli-");
    const f = binaries(root); const input = target(root); const identity = committedDefaultIdentity();
    const first = await runCli(ROOT, input, undefined, join(root, "out-a"), f.bin, f.log, "fail");
    const second = await runCli(ROOT, input, undefined, join(root, "out-b"), f.bin, f.log, "fail");
    expect(first).toMatchObject({ code: 0, signal: null });
    expect(second).toMatchObject({ code: 0, signal: null });
    expect(readFileSync(f.log, "utf8")).not.toContain("curl ");
    expect(hashes(join(root, "out-b"))).toEqual(hashes(join(root, "out-a")));
    const receipt = JSON.parse(readFileSync(join(root, "out-a", "artifact-family.json"), "utf8")) as { source: { semgrepRegistry: { identity: string } } };
    expect(receipt.source.semgrepRegistry.identity).toBe(identity);
  });

  it("turns red when the shipping main default selector is broken, then restores it", async () => {
    const root = temp("harvey-dry-run-default-registry-inverse-");
    const repo = mirroredRepo(root); const source = join(repo, "src", "cli", "dry-run.ts"); const original = readFileSync(source, "utf8");
    const f = binaries(root); const input = target(root); const identity = committedDefaultIdentity(repo);
    expect(original).toBe(readFileSync(join(ROOT, "src", "cli", "dry-run.ts"), "utf8"));
    try {
      const greenA = await runCli(repo, input, undefined, join(root, "out-a"), f.bin, f.log, "fail");
      expect(greenA.code, `${greenA.stdout}\n${greenA.stderr}`).toBe(0);
      expect(readFileSync(f.log, "utf8")).not.toContain("curl ");
      const greenReceipt = JSON.parse(readFileSync(join(root, "out-a", "artifact-family.json"), "utf8")) as { source: { semgrepRegistry: { identity: string } } };
      expect(greenReceipt.source.semgrepRegistry.identity).toBe(identity);
      const before = hashes(join(root, "out-a"));
      const broken = original.replace('const semgrepRegistryDir = process.argv.includes("--semgrep-registry-dir") ? arg("--semgrep-registry-dir", "") : undefined;', 'const semgrepRegistryDir = arg("--semgrep-registry-dir", join(import.meta.dirname, "missing-semgrep-registry"));');
      expect(broken).not.toBe(original);
      writeFileSync(source, broken);
      writeFileSync(f.log, "");
      const red = await runCli(repo, input, undefined, join(root, "out-a"), f.bin, f.log, "fail");
      expect(red.code, `${red.stdout}\n${red.stderr}`).toBe(1);
      expect(readFileSync(f.log, "utf8")).not.toContain("osv-scanner --format");
      expect(hashes(join(root, "out-a"))).toEqual(before);
    } finally {
      writeFileSync(source, original);
      expect(readFileSync(source, "utf8")).toBe(original);
    }
    writeFileSync(f.log, "");
    const greenB = await runCli(repo, input, undefined, join(root, "out-b"), f.bin, f.log, "fail");
    expect(greenB.code).toBe(0);
    expect(hashes(join(root, "out-b"))).toEqual(hashes(join(root, "out-a")));
  });

  it.each(["missing", "corrupt"] as const)("refuses the %s committed carrier before producers and retains prior outputs", async (kind) => {
    const root = temp("harvey-dry-run-carrier-refusal-"); const repo = mirroredRepo(root);
    const f = binaries(root); const input = target(root); const out = join(root, "out");
    const path = join(repo, "src", "scan", "__fixtures__", "dry-run-semgrep-registry-receipt.json");
    expect((await runCli(repo, input, undefined, out, f.bin, f.log, "fail")).code).toBe(0);
    const before = hashes(out); writeFileSync(f.log, "");
    if (kind === "missing") unlinkSync(path); else writeFileSync(path, "{corrupt");
    const refused = await runCli(repo, input, undefined, out, f.bin, f.log, "fail");
    expect(refused.code).toBe(1); expect(hashes(out)).toEqual(before);
    const calls = readFileSync(f.log, "utf8");
    expect(calls).not.toContain("--time"); expect(calls).not.toContain("osv-scanner --format"); expect(calls).not.toContain("curl ");
  });

  it.each(["missing", "corrupt", "incomplete"] as const)("refuses %s snapshots before producers and retains the prior family", async (kind) => {
    const root = temp("harvey-dry-run-registry-refusal-");
    const good = join(root, "good"); mkdirSync(good); registry(good);
    const bad = join(root, "bad"); cpSync(good, bad, { recursive: true });
    if (kind === "missing") unlinkSync(join(bad, "receipt.json"));
    if (kind === "corrupt") writeFileSync(join(bad, "registry-packs", JSON.parse(readFileSync(join(bad, "registry-packs", "current.json"), "utf8")).identity, "0-p-typescript.yml"), "rules: []\n");
    if (kind === "incomplete") unlinkSync(join(bad, "registry-packs", JSON.parse(readFileSync(join(bad, "registry-packs", "current.json"), "utf8")).identity, "5-p-security-audit.yml"));
    const f = binaries(root); const input = target(root); const out = join(root, "out");
    expect((await runCli(ROOT, input, good, out, f.bin, f.log)).code).toBe(0);
    const before = hashes(out); writeFileSync(f.log, "");
    const refused = await runCli(ROOT, input, bad, out, f.bin, f.log);
    expect(refused.code).toBe(1);
    expect(hashes(out)).toEqual(before);
    const calls = readFileSync(f.log, "utf8");
    // Corrupt/incomplete inputs can reach the existing strict parser, but never the producer's
    // Semgrep execution (which supplies --time) or OSV invocation.
    expect(calls).not.toContain("--time");
    expect(calls).not.toContain("osv-scanner --format");
  });

  it("makes a valid downstream B substitution fail the selected-byte control, then restores A", async () => {
    const root = temp("harvey-dry-run-registry-selected-bytes-");
    const repo = mirroredRepo(root); const a = join(root, "snapshot-a"); const b = join(root, "snapshot-b"); mkdirSync(a); mkdirSync(b); registry(a, "a"); registry(b, "b");
    const f = binaries(root); const input = target(root); const source = join(repo, "src", "cli", "dry-run.ts"); const original = readFileSync(source, "utf8");
    expect(original).toBe(readFileSync(join(ROOT, "src", "cli", "dry-run.ts"), "utf8"));
    try {
      const greenA = await runCli(repo, input, a, join(root, "out-a"), f.bin, f.log, "fail");
      expect(greenA.code, `${greenA.stdout}\n${greenA.stderr}`).toBe(0);
      expectProducerMarker(readFileSync(f.log, "utf8"), "a", "b");
      const substituted = original.replace("skipBundleScan: true, semgrepRegistry", `skipBundleScan: true, semgrepRegistry: loadValidatedSemgrepRegistryInput(${JSON.stringify(b)})`);
      expect(substituted).not.toBe(original);
      writeFileSync(source, substituted);
      writeFileSync(f.log, "");
      const bRun = await runCli(repo, input, a, join(root, "out-bad"), f.bin, f.log, "fail");
      expect(bRun.code, `${bRun.stdout}\n${bRun.stderr}`).toBe(0);
      const calls = readFileSync(f.log, "utf8");
      expect(calls).not.toContain("curl ");
      expect(() => expectProducerMarker(calls, "a", "b")).toThrow();
      expectProducerMarker(calls, "b", "a");
    } finally {
      writeFileSync(source, original);
      expect(readFileSync(source, "utf8")).toBe(original);
    }
    writeFileSync(f.log, "");
    const greenB = await runCli(repo, input, a, join(root, "out-b"), f.bin, f.log, "fail");
    expect(greenB.code).toBe(0);
    expectProducerMarker(readFileSync(f.log, "utf8"), "a", "b");
    expect(hashes(join(root, "out-b"))).toEqual(hashes(join(root, "out-a")));
  });

  it("turns red when only the production pass-through is reverted, then restores exact green output", async () => {
    const root = temp("harvey-dry-run-registry-red-green-");
    const repo = mirroredRepo(root); const snapshot = join(root, "snapshot"); mkdirSync(snapshot); registry(snapshot);
    const f = binaries(root); const input = target(root);
    const source = join(repo, "src", "cli", "dry-run.ts"); const original = readFileSync(source, "utf8");
    expect(original).toBe(readFileSync(join(ROOT, "src", "cli", "dry-run.ts"), "utf8"));
    let greenA: ChildResult;
    try {
      greenA = await runCli(repo, input, snapshot, join(root, "out-a"), f.bin, f.log);
      expect(greenA.code, `${greenA.stdout}\n${greenA.stderr}`).toBe(0); expect(readFileSync(f.log, "utf8")).not.toContain("curl ");
      const reverted = original.replace("skipBundleScan: true, semgrepRegistry", "skipBundleScan: true");
      expect(reverted).not.toBe(original);
      writeFileSync(source, reverted);
      writeFileSync(f.log, "");
      const red = await runCli(repo, input, snapshot, join(root, "out-red"), f.bin, f.log, "fail");
      expect(red.code, `${red.stdout}\n${red.stderr}\n${readFileSync(f.log, "utf8")}`).toBe(1); expect(readFileSync(f.log, "utf8")).toContain("curl ");
    } finally {
      writeFileSync(source, original);
      expect(readFileSync(source, "utf8")).toBe(original);
    }
    writeFileSync(f.log, "");
    const greenB = await runCli(repo, input, snapshot, join(root, "out-b"), f.bin, f.log, "fail");
    expect(greenB.code).toBe(0); expect(readFileSync(f.log, "utf8")).not.toContain("curl ");
    expect(hashes(join(root, "out-b"))).toEqual(hashes(join(root, "out-a")));
  });
});
