import { spawn } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { findFreshPass } from "../audit-pass-artifact.js";
import { capacityFixtureContract } from "./capacity-fixture-test-support.js";

// GitLab #1151 — the production seam: the real capacity-pass CLI as a child process. What an
// operator who runs the command gets as an exit status, on stdout and stderr, and in the artifacts
// directory the next run-audit reads. The exit status matters as much as the file: a refused
// evidence family must not look like a recorded measurement to a script that checks `$?`.
const CLI = fileURLToPath(new URL("./capacity-pass.ts", import.meta.url));
const REPO_ROOT = fileURLToPath(new URL("../..", import.meta.url));
const FIXTURES = fileURLToPath(new URL("../__fixtures__/capacity-evidence/", import.meta.url));

const scratch: string[] = [];
afterEach(() => {
  for (const dir of scratch.splice(0)) rmSync(dir, { recursive: true, force: true });
});

interface Run {
  code: number | null;
  stdout: string;
  stderr: string;
  artifactsDir: string;
  target: string;
}

function record(args: (dirs: { artifactsDir: string; target: string; dir: string }) => string[]): Promise<Run> {
  const dir = mkdtempSync(join(tmpdir(), "harvey-capacity-pass-"));
  scratch.push(dir);
  const artifactsDir = join(dir, "artifacts");
  const target = join(dir, "audited");
  return new Promise((resolve) => {
    const child = spawn(process.execPath, ["--import", "tsx", CLI, ...args({ artifactsDir, target, dir })], { cwd: REPO_ROOT, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => { stdout += chunk.toString(); });
    child.stderr.on("data", (chunk: Buffer) => { stderr += chunk.toString(); });
    child.on("close", (code) => resolve({ code, stdout, stderr, artifactsDir, target }));
  });
}

/** The pass as the M7 runner will find it: through the reader run-audit uses, held to target and freshness. */
const slot = (run: Run, now: number) => findFreshPass({
  targetDir: run.target,
  artifactsDir: run.artifactsDir,
  exists: existsSync,
  readArtifact: (path) => JSON.parse(readFileSync(path, "utf8")) as unknown,
  now,
}, "M7");

const DAY = 24 * 60 * 60 * 1000;

/** The committed accepted run, measured `ageMs` before now. evidence.json's own bytes are not digest-bound, its raw files are. */
function acceptedMeasured(dir: string, ageMs: number): string {
  const evidence = join(dir, "evidence");
  cpSync(join(FIXTURES, "accepted-v1"), evidence, { recursive: true });
  const document = JSON.parse(readFileSync(join(evidence, "evidence.json"), "utf8")) as Record<string, unknown>;
  writeFileSync(join(evidence, "evidence.json"), JSON.stringify({ ...document, generatedAt: new Date(Date.now() - ageMs).toISOString() }));
  return evidence;
}

describe("capacity-pass records what a capacity run established as the M7 pass", () => {
  it("records accepted evidence and exits 0, dated when it is recorded", async () => {
    const before = Date.now();
    const run = await record(({ artifactsDir, target, dir }) => ["--target", target, "--artifacts-dir", artifactsDir, "--evidence", acceptedMeasured(dir, 2 * DAY)]);
    expect(run.stderr).toBe("");
    expect(run.code).toBe(0);
    const printed = JSON.parse(run.stdout) as { measured: boolean; counts: Record<string, number>; findings: { id: string }[] };
    expect(printed.measured).toBe(true);
    expect(printed.counts).toMatchObject({ received: 22, overBudget: 1, withinBudget: 11, notAssessedRows: 8, notAssessedRecords: 2 });
    expect(printed.findings.map((finding) => finding.id)).toEqual(["M7CAP-01", "M7CAP-NA-01", "M7CAP-NA-02", "M7CAP-NA-03", "M7CAP-NA-04", "M7CAP-SCOPE-00"]);

    const fresh = slot(run, Date.now());
    expect(fresh).toMatchObject({ fresh: true, artifact: { pass: "capacity", findings: expect.any(Array), summary: expect.stringMatching(/ measured \d{4}-\d\d-\d\dT/) } });
    // 294-R1-1: the pass is as old as its recording, like every other pass in the slot, so it ages out 30 days after it.
    expect(fresh.fresh && Date.parse(fresh.artifact.generatedAt)).toBeGreaterThanOrEqual(before);
    expect(slot(run, Date.now() + 31 * DAY)).toMatchObject({ fresh: false, reason: expect.stringMatching(/stale/) });
  });

  it("records evidence measured past the freshness window as the M7CAP-00 disclosure and exits 1", async () => {
    const run = await record(({ artifactsDir, target, dir }) => ["--target", target, "--artifacts-dir", artifactsDir, "--evidence", acceptedMeasured(dir, 31 * DAY)]);
    expect(run.code).toBe(1);
    expect(run.stderr).toMatch(/capacity pass recorded WITHOUT a measurement: .*evidence\.json was measured .*, 31 days before it was recorded, past the 30-day freshness window/);
    const fresh = slot(run, Date.now());
    expect(fresh.fresh && fresh.artifact.findings?.map((finding) => finding.id)).toEqual(["M7CAP-00"]);
  });

  it("records refused evidence as the M7CAP-00 disclosure and exits 1", async () => {
    const run = await record(({ artifactsDir, target }) => ["--target", target, "--artifacts-dir", artifactsDir, "--evidence", join(FIXTURES, "rejected-next-version")]);
    expect(run.code).toBe(1);
    expect(run.stderr).toContain('capacity pass recorded WITHOUT a measurement: The capacity tier was requested and produced no accepted evidence: the capacity evidence was read and refused: evidence.json is schema version "harvey-capacity-evidence/2"');
    const fresh = slot(run, Date.now());
    expect(fresh.fresh && fresh.artifact.findings?.map((finding) => finding.id)).toEqual(["M7CAP-00"]);
  });

  it("records a contract capacity-scan refuses, and records nothing for one it admits", async () => {
    const refused = await record(({ artifactsDir, target, dir }) => {
      writeFileSync(join(dir, "contract.json"), JSON.stringify(capacityFixtureContract("https://staging.example.test")));
      return ["--target", target, "--artifacts-dir", artifactsDir, "--refused-contract", join(dir, "contract.json")];
    });
    expect(refused.code).toBe(1);
    expect(refused.stderr).toContain("does not authorize capacity traffic, so no request was sent: capacity admission refused");
    expect(slot(refused, Date.now()).fresh).toBe(true);

    const admitted = await record(({ artifactsDir, target, dir }) => {
      writeFileSync(join(dir, "contract.json"), JSON.stringify(capacityFixtureContract("http://127.0.0.1:9")));
      return ["--target", target, "--artifacts-dir", artifactsDir, "--refused-contract", join(dir, "contract.json")];
    });
    expect(admitted.code).toBe(2);
    expect(admitted.stderr).toContain("capacity pass not recorded: the contract is admitted");
    expect(existsSync(admitted.artifactsDir)).toBe(false);
  });

  // 294-S1-1: what the operator's terminal and the recorded pass file show, for a route carrying a credential.
  it("prints and records no credential a contract route carries, accepted or refused", async () => {
    const TOKEN = "madeUpAccessToken0123456789abcdef";
    const route = `/orders?access_token=${TOKEN}`;
    const passFile = (run: Run): string => readFileSync(join(run.artifactsDir, "M7.pass.json"), "utf8");

    const accepted = await record(({ artifactsDir, target, dir }) => {
      const evidence = acceptedMeasured(dir, DAY);
      const text = readFileSync(join(evidence, "evidence.json"), "utf8");
      writeFileSync(join(evidence, "evidence.json"), text.replaceAll("GET /orders (measure)", `GET ${route} (measure)`).replaceAll('"path":"/orders"', JSON.stringify({ path: route }).slice(1, -1)));
      return ["--target", target, "--artifacts-dir", artifactsDir, "--evidence", evidence];
    });
    expect(accepted.code).toBe(0);
    // GitLab #2127: the credential is hidden by value; the parameter's name stays readable.
    expect(passFile(accepted)).toContain("GET /orders?access_token=[REDACTED] (measure)");

    const refused = await record(({ artifactsDir, target, dir }) => {
      const contract = capacityFixtureContract("https://staging.example.test");
      writeFileSync(join(dir, "contract.json"), JSON.stringify({ ...contract, routes: [...contract.routes, { path: route, method: "GET" }, { path: route, method: "GET" }] }));
      return ["--target", target, "--artifacts-dir", artifactsDir, "--refused-contract", join(dir, "contract.json")];
    });
    expect(refused.code).toBe(1);
    expect(refused.stderr).toContain("duplicates route GET /orders?access_token=[REDACTED]");

    for (const run of [accepted, refused]) {
      expect([run.stdout, run.stderr, passFile(run)].filter((text) => text.includes(TOKEN))).toEqual([]);
    }
  });

  it("exits 2 and records nothing without exactly one of --evidence and --refused-contract", async () => {
    for (const extra of [[], ["--evidence", join(FIXTURES, "accepted-v1"), "--refused-contract", "contract.json"]]) {
      const run = await record(({ artifactsDir, target }) => ["--target", target, "--artifacts-dir", artifactsDir, ...extra]);
      expect(run.code).toBe(2);
      expect(run.stderr).toContain("usage: tools/harvey-tsx src/cli/capacity-pass.ts");
      expect(existsSync(run.artifactsDir)).toBe(false);
    }
  });
});
