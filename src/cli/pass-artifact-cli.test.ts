// #1407: the M3 / M6 / M1-live round trips, driven through the CLI ENTRY POINTS.
//
// #1364 shipped `hotspot-scan --artifacts-dir`, `m6-agreement --target/--artifacts-dir` and
// `detect-deeper --findings-out`, and covered each with a LIBRARY-level test that calls
// `buildM3PassArtifact` / `buildM6PassArtifact` / a hand-copied `writeFileSync` mirror. An
// independent verifier then checked out the pre-#1364 versions of all three `src/cli/*.ts` files on
// top of those library changes and reran the suite: everything still passed. The flag parsing and
// the write call are what those flags ARE, and nothing could fail if they were deleted outright.
//
// So every test here SPAWNS the CLI. The assertion is the same one the library tests make — the
// artifact the CLI wrote is read back by `findFreshPass` and derives `ran` — but the write now has
// to come out of the real argv parse. `src/dynamic-validate.test.ts` is the M2 leg of the same
// pattern and was the standard to match.
//
// Each block records BOTH directions in its own comment: the file reverted, and the exit code /
// failure observed. A guard nobody has watched fail is indistinguishable from an inert one. And no
// block may depend on what happens to be installed on the machine running it — the M3 block did,
// and passed on a developer laptop while failing on every CI runner (see its comment).
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { open } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it, vi } from "vitest";
import { findFreshNotAssessed, findFreshPass, ingestPassArtifactReceipts, ranFromPass, writeNotAssessedRecord } from "../audit-pass-artifact.js";
import { resolveAuditedFolder } from "../scan/common.js";
import { readNamesSafe } from "../fs-walk.js";
import type { RunContext } from "../audit-runner.js";
import type { AuditModule } from "../audit-coverage.js";
import { createProducerExecutionReceipt } from "../producer-execution-receipt.js";
import { SEMANTIC_CORPUS, scoreSemanticPass } from "../scan/semantic-corpus.js";
import { SEMANTIC_TARGET_COMMITS } from "../semantic-triage.js";
import { packetPopulation } from "../simplify-scan.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const dir = mkdtempSync(join(tmpdir(), "harvey-pass-cli-"));
const MAX_BUFFER_BYTES = 1024 * 1024;
type ChildRun = { status: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string; error?: NodeJS.ErrnoException };
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function runChild(command: string, args: string[], cwd: string, env: NodeJS.ProcessEnv): Promise<ChildRun> {
  return new Promise((resolveRun) => {
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let bytes = 0;
    let overflow = false;
    let finished = false;
    let launchError: NodeJS.ErrnoException | undefined;
    const finish = (status: number | null, signal: NodeJS.Signals | null, error?: NodeJS.ErrnoException) => {
      if (finished) return;
      finished = true;
      resolveRun({ status, signal, stdout: Buffer.concat(stdout).toString("utf8"), stderr: Buffer.concat(stderr).toString("utf8"), error });
    };
    const child = spawn(command, args, { cwd, env, stdio: ["ignore", "pipe", "pipe"] });
    const collect = (output: Buffer[], chunk: Buffer) => {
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
    };
    child.stdout.on("data", (chunk: Buffer) => collect(stdout, chunk));
    child.stderr.on("data", (chunk: Buffer) => collect(stderr, chunk));
    child.once("error", (error: NodeJS.ErrnoException) => {
      launchError = error;
      if (child.pid === undefined) finish(null, null, error);
    });
    child.once("close", (status, signal) => {
      const error = overflow
        ? Object.assign(new Error(`stdout and stderr exceeded ${MAX_BUFFER_BYTES} bytes`), { code: "ENOBUFS" }) as NodeJS.ErrnoException
        : launchError;
      finish(status, signal, error);
    });
  });
}

async function runCommand(command: string, args: string[], cwd: string, env: NodeJS.ProcessEnv): Promise<string> {
  const result = await runChild(command, args, cwd, env);
  if (result.error) throw Object.assign(result.error, result);
  if (result.status !== 0) throw Object.assign(new Error(`${result.stderr}\nchild exited ${result.status ?? result.signal ?? "before-spawn"}`), result);
  return result.stdout;
}

/** Spawn a repo CLI through tsx, exactly as `pnpm exec tsx <cli>` does. */
async function runCli(cli: string, args: string[], env: NodeJS.ProcessEnv = {}, extraNodeArgs: string[] = []): Promise<string> {
  let serviced = false;
  const heartbeat = new Promise<void>((resolveHeartbeat) => setImmediate(() => { serviced = true; resolveHeartbeat(); }));
  const stdout = await runCommand("node", [...extraNodeArgs, "--import", "tsx", join(REPO_ROOT, cli), ...args], REPO_ROOT, { ...process.env, ...env });
  expect(serviced, `${cli} child work must service the Vitest worker event loop`).toBe(true);
  await heartbeat;
  return stdout;
}

it("keeps the original combined 1 MiB output bound for an actual child", async () => {
  let error: NodeJS.ErrnoException & ChildRun;
  try {
    await runCommand(process.execPath, ["--eval", 'process.stdout.write("o".repeat(600000)); process.stderr.write("e".repeat(600000)); setTimeout(() => process.exit(0), 1000);'], REPO_ROOT, process.env);
    throw new Error("combined output control unexpectedly completed");
  } catch (failure) {
    error = failure as NodeJS.ErrnoException & ChildRun;
  }
  expect(error).toMatchObject({ code: "ENOBUFS" });
  expect(Buffer.byteLength(error.stdout) + Buffer.byteLength(error.stderr)).toBeLessThanOrEqual(MAX_BUFFER_BYTES);
  expect(error.stdout).not.toHaveLength(0);
  expect(error.stderr).not.toHaveLength(0);
});

it("enforces the combined output limit through the actual CLI consumer", async () => {
  const noisyCli = join(dir, "combined-output.cjs");
  writeFileSync(noisyCli, 'process.stdout.write("o".repeat(600000)); process.stderr.write("e".repeat(600000)); setTimeout(() => process.exit(0), 1000);');
  await expect(runCli(relative(REPO_ROOT, noisyCli), [])).rejects.toMatchObject({ code: "ENOBUFS" });
});

/** The #416 read side, pointed at an artifacts dir the CLI just wrote into. */
function derives(artifactsDir: string, module: AuditModule, targetDir: string) {
  const ctx: RunContext = {
    targetDir,
    env: { connected: true, dynamic: false, llm: true },
    exec: async () => ({ ok: true, output: "" }),
    exists: (p) => existsSync(p),
    artifactsDir,
    readArtifact: (p) => (existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : undefined),
    now: Date.now(),
  };
  return findFreshPass(ctx, module);
}

// REVERTED src/cli/m6-agreement.ts to its pre-#1364 state (the `--target`/`--artifacts-dir` parse
// and the buildM6PassArtifact/writePassArtifact block deleted): this block FAILED, exit 1, on
// `expect(existsSync(join(out, "M6.pass.json"))).toBe(true)` — the CLI printed the agreement report
// and wrote nothing. Restored: PASS. The pre-existing library test in src/m6-agreement.test.ts
// passed in BOTH states, which is #1407.
describe("m6-agreement --target/--artifacts-dir writes M6.pass.json (#1407, CLI venue)", () => {
  const out = join(dir, "m6-artifacts");
  const verdict = (reviewer: string, framework: "flag" | "spare") => {
    const p = join(dir, `${reviewer}.verdict.json`);
    writeFileSync(
      p,
      JSON.stringify({
        reviewer,
        target: "targets/calibration/simplify",
        verdicts: [
          { file: "debounce.ts", verdict: "flag", replacement: "lodash-es debounce" },
          { file: "framework-adapter.ts", verdict: framework, reason: "SupportedStorage contract" },
        ],
      }),
    );
    return p;
  };

  it("the artifact the CLI wrote is read back fresh and derives ran, with the unanimous flag intact", async () => {
    mkdirSync(out, { recursive: true });
    const stdout = await runCli("src/cli/m6-agreement.ts", [
      verdict("reviewer-a", "spare"),
      verdict("reviewer-b", "flag"),
      "--target",
      "/engagement/target",
      "--artifacts-dir",
      out,
    ]);

    expect(stdout).toContain("M6 pass artifact →");
    expect(existsSync(join(out, "M6.pass.json"))).toBe(true);

    const fresh = derives(out, "M6", "/engagement/target");
    expect(fresh.fresh).toBe(true);
    if (!fresh.fresh) return;
    expect(fresh.artifact.pass).toBe("verdict");
    const ran = ranFromPass(fresh.artifact, "mech");
    expect(ran.status).toBe("ran");
    // debounce.ts is the unanimous flag; framework-adapter.ts is a SPLIT and must never ship as a
    // finding — it still needs the human adjudicator the report sends it to.
    expect(ran.findings?.map((f) => f.location)).toEqual(["debounce.ts"]);
  });

  it("NEGATIVE CONTROL: --target without --artifacts-dir is refused, so a half-given pair cannot silently write nothing", async () => {
    await expect(runCli("src/cli/m6-agreement.ts", [verdict("reviewer-a", "spare"), verdict("reviewer-b", "flag"), "--target", "/engagement/target"])).rejects.toThrow(
      /must be given together/,
    );
  });
});

describe("the M6 verdict recorders store what the packet left out (GitLab#2942, CLI venue)", () => {
  const target = join(dir, "m6-omissions-target");
  const packet = join(dir, "m6-packet.md");
  const listed = `${packet}.omissions.json`;
  const verdicts = () => ["reviewer-c", "reviewer-d"].map((reviewer) => {
    const p = join(dir, `${reviewer}.verdict.json`);
    writeFileSync(p, JSON.stringify({ reviewer, verdicts: [{ file: "a.ts", verdict: "spare" }] }));
    return p;
  });
  const recorded = (out: string) => {
    const fresh = derives(out, "M6", target);
    return fresh.fresh ? fresh.artifact.packetOmissions : "not fresh";
  };

  it("simplify-scan writes the lists beside the packet, and record-pass and m6-agreement store them", async () => {
    mkdirSync(target, { recursive: true });
    writeFileSync(join(target, "a.ts"), "export const a = 1;\n");
    symlinkSync("nothing.ts", join(target, "gone.ts"));
    await runCli("src/cli/simplify-scan.ts", [target, "--out", packet]);
    const lists = { unreadable: [], notRegular: [], outsideTarget: [], unresolved: ["gone.ts"], scope: { packaged: 1, total: 1 }, population: packetPopulation(["a.ts"], [{ path: "a.ts", source: "export const a = 1;\n" }], []) };

    const byRecordPass = join(dir, "m6-omissions-record-pass");
    await runCli("src/cli/record-pass.ts", ["--module", "M6", "--target", target, "--pass", "verdict", "--out", byRecordPass, "--packet-omissions", listed]);
    expect(recorded(byRecordPass)).toEqual(lists);

    const byAgreement = join(dir, "m6-omissions-agreement");
    await runCli("src/cli/m6-agreement.ts", [...verdicts(), "--target", target, "--artifacts-dir", byAgreement, "--packet-omissions", listed]);
    expect(recorded(byAgreement)).toEqual(lists);
  });

  it("a --hotspots packet records how many of the source files it held, and both recorders store that (GitLab#3424)", async () => {
    const two = join(dir, "m6-scoped-target");
    mkdirSync(two, { recursive: true });
    writeFileSync(join(two, "a.ts"), "export const a = 1;\n");
    writeFileSync(join(two, "b.ts"), "export const b = 2;\n");
    const hot = join(dir, "m6-one-hotspot.txt");
    writeFileSync(hot, "a.ts\n");
    const scopedPacket = join(dir, "m6-scoped.md");
    await runCli("src/cli/simplify-scan.ts", [two, "--hotspots", hot, "--out", scopedPacket]);
    const omissions = ["--packet-omissions", `${scopedPacket}.omissions.json`];
    const stored = (out: string) => {
      const fresh = derives(out, "M6", two);
      return fresh.fresh ? fresh.artifact.packetOmissions?.scope : "not fresh";
    };
    const byRecordPass = join(dir, "m6-scope-record-pass");
    await runCli("src/cli/record-pass.ts", ["--module", "M6", "--target", two, "--pass", "verdict", "--out", byRecordPass, ...omissions]);
    expect(stored(byRecordPass)).toEqual({ packaged: 1, total: 2 });
    const byAgreement = join(dir, "m6-scope-agreement");
    await runCli("src/cli/m6-agreement.ts", [...verdicts(), "--target", two, "--artifacts-dir", byAgreement, ...omissions]);
    expect(stored(byAgreement)).toEqual({ packaged: 1, total: 2 });
  });

  // 278-R1-1: the failed rerun used to replace the earlier list with an empty one that the recorders accepted.
  it("a rerun that writes no packet leaves the earlier packet's list as it was", async () => {
    const kept = [readFileSync(packet, "utf8"), readFileSync(listed, "utf8")];
    const none = join(dir, "m6-no-hotspot.txt");
    writeFileSync(none, "no/such/file.ts\n");
    await expect(runCli("src/cli/simplify-scan.ts", [target, "--hotspots", none, "--out", packet])).rejects.toThrow(/refusing to fall back/);
    expect([readFileSync(packet, "utf8"), readFileSync(listed, "utf8")]).toEqual(kept);
  });

  it("refuses a list whose packet has changed, and one that names no packet", async () => {
    const out = join(dir, "m6-omissions-unchecked");
    const record = (file: string) => runCli("src/cli/record-pass.ts", ["--module", "M6", "--target", target, "--pass", "verdict", "--out", out, "--packet-omissions", file]);
    const changedPacket = join(dir, "m6-changed.md");
    await runCli("src/cli/simplify-scan.ts", [target, "--out", changedPacket]);
    writeFileSync(changedPacket, "another run's packet");
    await expect(record(`${changedPacket}.omissions.json`)).rejects.toThrow(/is not the one it was written with/);
    const untied = join(dir, "untied.omissions.json");
    writeFileSync(untied, JSON.stringify({ target, unreadable: [], notRegular: [], outsideTarget: [], unresolved: [] }));
    await expect(record(untied)).rejects.toThrow(/names no packet/);
    expect(existsSync(join(out, "M6.pass.json"))).toBe(false);
  });

  it("NEGATIVE CONTROL: a list written for another target is refused and nothing is recorded", async () => {
    const out = join(dir, "m6-omissions-wrong-target");
    const other = join(dir, "other.omissions.json");
    writeFileSync(other, JSON.stringify({ target: "/another/engagement", unreadable: [], notRegular: [], outsideTarget: [], unresolved: [] }));
    await expect(runCli("src/cli/record-pass.ts", ["--module", "M6", "--target", target, "--pass", "verdict", "--out", out, "--packet-omissions", other])).rejects.toThrow(/written for \/another\/engagement/);
    expect(existsSync(join(out, "M6.pass.json"))).toBe(false);
    await expect(runCli("src/cli/m6-agreement.ts", [...verdicts(), "--target", target, "--artifacts-dir", out, "--packet-omissions", other])).rejects.toThrow(/written for \/another\/engagement/);
    expect(existsSync(join(out, "M6.pass.json"))).toBe(false);
  });
});

// REVERTED src/cli/hotspot-scan.ts to its pre-#1364 state (the `--artifacts-dir` parse and the
// buildM3PassArtifact/writePassArtifact block deleted): both blocks FAILED, exit 1 — the round trip
// on `expect(stdout).toContain("M3 pass artifact →")`, the control on the flagged half of its pair.
// Restored: PASS. src/hotspot-scan.ts's own round-trip test passed in both states.
//
// The vitals report is SUPPLIED, not derived. The first version of this block ran the CLI against a
// bare non-git temp dir on the theory that "no git history and no vitals binary" lands it in the
// `unranked` tier with the artifact still written. That is not what happens: with neither, the CLI
// fails loud and exits 1 down buildReducedReport's `git log` branch (src/cli/hotspot-scan.ts), and
// the block only passed on a developer machine because the vitals plugin resolves out of
// ~/.claude/plugins there. MEASURED 2026-07-31: `HOME=$(mktemp -d)` makes the plugin unresolvable
// and reproduces the CI failure verbatim, `fatal: not a git repository`. What is under
// test is the --artifacts-dir parse and the write, so --report now feeds the CLI
// src/__fixtures__/vitals-report.json — a real `vitals 0.2.0 report --json` capture (#1146) —
// which loadReport consumes before it ever looks for the plugin. Both directions now run the same:
// plugin present and plugin absent, exit 0, identical stdout modulo the temp paths.
describe("hotspot-scan --artifacts-dir writes M3.pass.json (#1407, CLI venue)", () => {
  const out = join(dir, "m3-artifacts");
  const target = join(dir, "m3-target");
  const report = join(REPO_ROOT, "src/__fixtures__/vitals-report.json");
  mkdirSync(out, { recursive: true });
  mkdirSync(target, { recursive: true });

  it("the artifact the CLI wrote is read back fresh and derives ran, with the ranked table intact", async () => {
    const stdout = await runCli("src/cli/hotspot-scan.ts", [target, "--report", report, "--artifacts-dir", out]);
    expect(stdout).toContain(`M3 pass artifact → ${join(out, "M3.pass.json")} (run-audit --artifacts-dir ${out} can read M3 as ran from it when run-audit's own scan fails or prints no ranking table)`);
    expect(existsSync(join(out, "M3.pass.json"))).toBe(true);

    const fresh = derives(out, "M3", target);
    expect(fresh.fresh).toBe(true);
    if (!fresh.fresh) return;
    // The top-K list and the fact findings are what a downstream consumer reads off this artifact —
    // asserting only that a file exists would pass on an empty one.
    expect(fresh.artifact.hotspots?.[0]).toBe("core/checkout.ts");
    const ran = ranFromPass(fresh.artifact, "mech");
    expect(ran.status).toBe("ran");
    expect(ran.findings?.map((f) => f.id)).toContain("M3-TRUCKFACTOR-core/billing.ts");
  });

  // GitLab #3983: the line must not promise `ran` for a pass run-audit reads as partial. An empty HOME and a PATH with no
  // vitals_cli.py leave the CLI its reduced tier on any machine.
  it("says a reduced pass reads partial, not ran, on its own", async () => {
    const churned = join(dir, "m3-reduced-target");
    const into = join(dir, "m3-reduced-artifacts");
    const home = join(dir, "m3-reduced-home");
    mkdirSync(churned, { recursive: true });
    mkdirSync(home, { recursive: true });
    const git = (...args: string[]) => runCommand("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", ...args], churned, process.env);
    await git("init", "-q");
    for (const source of ["export const a = 1;\n", "export const a = 2;\n"]) {
      writeFileSync(join(churned, "a.ts"), source);
      await git("add", ".");
      await git("commit", "-qm", "change");
    }
    const path = (process.env.PATH ?? "").split(delimiter).filter((entry) => !existsSync(join(entry, "vitals_cli.py"))).join(delimiter);

    const stdout = await runCli("src/cli/hotspot-scan.ts", [churned, "--artifacts-dir", into], { HOME: home, PATH: path });
    expect(stdout).toContain(`M3 pass artifact → ${join(into, "M3.pass.json")} (this pass is reduced: when run-audit's own scan fails or prints no ranking table, on its own it reads M3 as partial, not ran)`);
  });

  it("NEGATIVE CONTROL: no artifact reaches the directory until --artifacts-dir names it", async () => {
    const control = join(dir, "m3-control");
    mkdirSync(control, { recursive: true });

    // The absence alone proves nothing — nothing tells this run about `control`, so it would hold
    // just as well if --artifacts-dir were ignored outright. The second half is the control: the
    // identical command, one flag added, pointed at the same directory.
    const unflagged = await runCli("src/cli/hotspot-scan.ts", [target, "--report", report]);
    expect(unflagged).not.toContain("M3 pass artifact →");
    expect(readNamesSafe(control)).toEqual([]);

    const flagged = await runCli("src/cli/hotspot-scan.ts", [target, "--report", report, "--artifacts-dir", control]);
    expect(flagged).toContain(`M3 pass artifact → ${join(control, "M3.pass.json")}`);
    expect(readNamesSafe(control)).toEqual(["M3.pass.json"]);
  });
});

// REVERTED src/cli/detect-deeper.ts to its pre-#1364 state (the `--findings-out` parse and its
// writeFileSync deleted): both blocks FAILED, exit 1 — the round trip on
// `expect(existsSync(findingsOut)).toBe(true)`, the control on the flagged half of its pair.
// Restored: PASS. src/cli/detect-deeper.test.ts — which hand-copies that writeFileSync into the
// test — passed in both states, which is exactly the defect #1407 records.
//
// The database is stubbed (src/cli/testing/stub-postgres*.mjs) rather than stood up: what is under
// test is the CLI's own argv parse and file write, and a live Postgres would put a 60s-class
// dependency in the light suite to prove nothing extra. The QUERIES are still the real ones and the
// classifiers are the real ones — only the transport is replaced.
describe("detect-deeper --findings-out → record-pass → M1 live (#1407, CLI venue)", () => {
  const out = join(dir, "m1-artifacts");
  const findingsOut = join(dir, "m1-live-findings.json");
  const stubHook = ["--import", join(REPO_ROOT, "src/cli/testing/stub-postgres-hook.mjs")];
  const stubEnv = (rows: Record<string, unknown[]>) => ({ SUPABASE_DB_URL: "postgres://stubbed", HARVEY_STUB_PG_ROWS: JSON.stringify(rows) });
  // Keyed on a distinctive fragment of each real query in src/cli/detect-deeper.ts.
  const oneGrantFinding = {
    "t.rowsecurity": [{ schema: "public", table: "invoices" }],
    "c.relforcerowsecurity": [{ role: "anon", superuser: false, bypass_rls: false, owner_access: false, forced: false, schema_usage: true, privileges: ["SELECT"] }],
  };

  it("both CLIs run for real and the M1 live pass derives ran with the findings intact", async () => {
    mkdirSync(out, { recursive: true });
    await runCli("src/cli/detect-deeper.ts", ["--findings-out", findingsOut], stubEnv(oneGrantFinding), stubHook);

    expect(existsSync(findingsOut)).toBe(true);
    const findings = JSON.parse(readFileSync(findingsOut, "utf8"));
    // A bare Finding[] is the shape `record-pass --findings` reads; the combined
    // { definer, grants, findings } blob on stdout is not, which is why this flag exists.
    expect(Array.isArray(findings)).toBe(true);
    // No --tenant-key here, so the file also says the policy review did not run (GitLab#3272).
    expect(findings.map((f: { id: string }) => f.id)).toEqual(["M1-GRANT-01", "M1-LIVE-POLICY-00"]);

    await runCli("src/cli/record-pass.ts", [
      "--module", "M1",
      "--target", "/engagement/target",
      "--pass", "live",
      "--findings", findingsOut,
      "--out", out,
    ]);

    const fresh = derives(out, "M1", "/engagement/target");
    expect(fresh.fresh).toBe(true);
    if (!fresh.fresh) return;
    expect(fresh.artifact.pass).toBe("live");
    const ran = ranFromPass(fresh.artifact, "mech");
    expect(ran.status).toBe("ran");
    expect(ran.findings).toEqual(findings);
  });

  it("NEGATIVE CONTROL: no findings file reaches the path until --findings-out names it", async () => {
    const control = join(dir, "m1-control-findings.json");

    // Same pairing as the M3 control: the absence half would hold if --findings-out were ignored
    // outright, so the flagged half runs the identical command with the flag pointed at that path.
    await runCli("src/cli/detect-deeper.ts", [], stubEnv(oneGrantFinding), stubHook);
    expect(existsSync(control)).toBe(false);

    await runCli("src/cli/detect-deeper.ts", ["--findings-out", control], stubEnv(oneGrantFinding), stubHook);
    expect(existsSync(control)).toBe(true);
    expect(JSON.parse(readFileSync(control, "utf8")).map((f: { id: string }) => f.id)).toEqual(["M1-GRANT-01", "M1-LIVE-POLICY-00"]);
  });
});

describe("record-pass accepts only completed triage true positives (#1947)", () => {
  const target = join(dir, "semantic-target");
  mkdirSync(target, { recursive: true });
  const triageFinding = (overrides: Record<string, unknown> = {}) => ({
    id: "f001",
    title: "Cross-tenant invoice read",
    file: "src/app/api/invoices/[id]/route.ts",
    line: 21,
    category: "idor",
    verdict: "true_positive",
    verify_verdict: "exploitable",
    confidence: 9,
    severity: "HIGH",
    rationale: "route.ts:21 returns an arbitrary invoice without checking company_id.",
    recommendation: "Filter by the authenticated company id.",
    vote_breakdown: { true_positive: 2, false_positive: 1, cannot_verify: 0 },
    duplicate_of: null,
    ...overrides,
  });

  // Exact-head failing direction before #1947: the current triage skill's top-level
  // { triage_completed, findings } object exited 1 with "--findings must be a JSON array", so no
  // semantic M1 pass could be recorded without hand-editing the triage artifact.
  it("drives the real CLI with mixed TP/FP/duplicate input and records only translated TPs", async () => {
    const out = join(dir, "semantic-completed-triage");
    const input = join(dir, "semantic-completed-triage.json");
    writeFileSync(input, JSON.stringify({
      triage_completed: true,
      triage_context: { votes_per_finding: 3 },
      findings: [
        triageFinding(),
        triageFinding({ id: "f002", verdict: "false_positive", severity: null, verify_verdict: null, vote_breakdown: { true_positive: 0, false_positive: 3, cannot_verify: 0 } }),
        triageFinding({
          id: "f003", title: "Export repeats the cross-tenant invoice read",
          file: "src/app/api/invoices/export/route.ts", line: 44,
          rationale: "The export reaches the same unscoped invoice query.",
          verdict: "duplicate", severity: null, verify_verdict: null, duplicate_of: "f001",
        }),
      ],
    }));

    await runCli("src/cli/record-pass.ts", [
      "--module", "M1", "--target", target, "--pass", "semantic", "--findings", input, "--out", out,
    ]);
    const stored = JSON.parse(readFileSync(join(out, "M1.pass.json"), "utf8"));
    expect(stored.findings).toEqual([
      expect.objectContaining({
        id: "f001",
        severity: "High",
        confidence: "Confirmed",
        taxonomy: "idor",
        location: "src/app/api/invoices/[id]/route.ts:21",
      }),
    ]);
    expect(stored.findings[0].evidence).toContain(
      "Triage duplicate f003: Export repeats the cross-tenant invoice read "
      + "(src/app/api/invoices/export/route.ts:44).",
    );
  });

  it("records the real Supatest completed triage and preserves the DELETE duplicate for scoring", async () => {
    const out = join(dir, "semantic-supatest-duplicate-provenance");
    const input = join(REPO_ROOT, "docs/design/semantic-corpus-passes/supatest.2026-09-03.triage.json");
    await runCli("src/cli/record-pass.ts", [
      "--module", "M1", "--target", target, "--pass", "semantic", "--findings", input, "--out", out,
    ]);
    const stored = JSON.parse(readFileSync(join(out, "M1.pass.json"), "utf8"));
    expect(stored.findings.map((finding: { id: string }) => finding.id)).toEqual([
      "f001", "f002", "f004", "f005", "f007",
    ]);
    expect(stored.findings.find((finding: { id: string }) => finding.id === "f005").evidence)
      .toContain("Triage duplicate f006: Tautological article DELETE policy permits arbitrary deletion");

    const supatest = SEMANTIC_CORPUS.find((candidate) => candidate.slug === "supatest");
    if (!supatest) throw new Error("supatest semantic target missing");
    const result = scoreSemanticPass(supatest, stored.findings);
    expect(result.rows.find((row) => row.id === "F1")?.pass).toBe(true);
    expect(result.rows.find((row) => row.id === "F2")?.pass).toBe(true);
    expect(result.positivesCaught).toBe(5);
  });

  it.each([
    ["incomplete", { triage_completed: false, findings: [] }, /triage_completed: true/],
    ["malformed", { triage_completed: true, triage_context: { votes_per_finding: 3 }, findings: [triageFinding({ rationale: "" })] }, /rationale must be a non-empty string/],
  ])("refuses %s triage without writing a pass", async (label, body, error) => {
    const out = join(dir, `semantic-${label}-triage`);
    const input = join(dir, `semantic-${label}-triage.json`);
    writeFileSync(input, JSON.stringify(body));
    await expect(runCli("src/cli/record-pass.ts", [
      "--module", "M1", "--target", target, "--pass", "semantic", "--findings", input, "--out", out,
    ])).rejects.toThrow(error as RegExp);
    expect(existsSync(join(out, "M1.pass.json"))).toBe(false);
  });
});

describe("semantic-corpus-triage-policy exact target boundary (#1947)", () => {
  const target = SEMANTIC_CORPUS.find((candidate) => candidate.slug === "nocode-rescue");
  if (!target) throw new Error("nocode-rescue semantic target missing");
  const commit = SEMANTIC_TARGET_COMMITS[target.slug];
  if (!commit) throw new Error("nocode-rescue semantic target commit missing");
  const cloneRoot = join(dir, "semantic-policy-nocode-rescue");
  const gitDir = join(cloneRoot, ".git");
  mkdirSync(join(cloneRoot, "before"), { recursive: true });
  mkdirSync(gitDir, { recursive: true });
  writeFileSync(join(gitDir, "HEAD"), `${commit}\n`);
  writeFileSync(join(gitDir, "config"), `[remote "origin"]\n\turl = https://github.com/${target.repo}.git\n`);

  it("drives the real CLI with clone-root identity and the scoped source directory", async () => {
    const out = join(dir, "semantic-policy-nocode-rescue.txt");
    await runCli("src/cli/semantic-corpus-triage-policy.ts", [
      "--measurement", "semantic-recall", "--slug", target.slug, "--repo", cloneRoot,
      "--scope", "before", "--out", out,
    ]);

    const rules = readFileSync(out, "utf8");
    expect(rules.startsWith(readFileSync(join(REPO_ROOT, "briefs/fp-rules.txt"), "utf8").trimEnd())).toBe(true);
    expect(rules).toContain(`${target.repo}@${commit}/before`);
    expect(rules).toContain("Do not apply generic exclusion rule 3");
    expect(rules).toContain("anon/publishable key is not a secret");
  });

  it.each([
    ["ordinary measurement", ["--measurement", "client-audit", "--scope", "before"]],
    ["missing source scope", ["--measurement", "semantic-recall"]],
  ])("refuses an %s without writing a policy", async (label, identityArgs) => {
    const out = join(dir, `semantic-policy-rejected-${label.replaceAll(" ", "-")}.txt`);
    await expect(runCli("src/cli/semantic-corpus-triage-policy.ts", [
      ...identityArgs, "--slug", target.slug, "--repo", cloneRoot, "--out", out,
    ])).rejects.toThrow();
    expect(existsSync(out)).toBe(false);
  });
});

describe("record-pass schema-v3 effectiveness receipt boundary", () => {
  it("fails closed when strict effectiveness evidence is missing or malformed", async () => {
    const out = join(dir, "strict-missing");
    await expect(runCli("src/cli/record-pass.ts", ["--module", "M1", "--target", "/target", "--pass", "semantic", "--out", out, "--require-effectiveness-receipts"])).rejects.toThrow();
    const malformed = join(dir, "malformed-receipts.json");
    writeFileSync(malformed, "[]\n");
    await expect(runCli("src/cli/record-pass.ts", ["--module", "M1", "--target", "/target", "--pass", "semantic", "--out", out, "--execution-receipts", malformed, "--require-effectiveness-receipts"])).rejects.toThrow();
  });

  it("writes and reads back producer-specific artifact evidence", async () => {
    const out = join(dir, "strict-valid");
    const receipts = join(dir, "valid-receipts.json");
    writeFileSync(receipts, JSON.stringify([createProducerExecutionReceipt({
      executionId: "semantic-1", producerId: "semantic:m1", implementationId: "vuln-scan#triage", module: "M1", tier: "paid",
      findingFamilyIds: ["M1-SEMANTIC-*"], findingIds: ["SEM-1"], edges: [{ kind: "callback", from: "vuln-scan", to: "triage" }],
    })]));
    await runCli("src/cli/record-pass.ts", ["--module", "M1", "--target", "/target", "--pass", "semantic", "--out", out, "--execution-receipts", receipts, "--require-effectiveness-receipts"]);
    const stored = JSON.parse(readFileSync(join(out, "M1.pass.json"), "utf8"));
    expect(ingestPassArtifactReceipts(stored, "audit-runner:M1")[0]?.edges.map((edge) => edge.kind)).toEqual(["callback", "artifact-produce", "artifact-ingest"]);
  });
});

// run-audit audits resolveAuditedFolder's real path (src/cli/run-audit.ts); the recorders are handed the folder as typed.
describe("a record for a target named through a link (GitLab#3423)", () => {
  const real = join(dir, "linked-real");
  const link = join(dir, "linked-name");
  const other = join(dir, "linked-other");
  const out = join(dir, "linked-artifacts");
  const audited = (folder: string) => {
    const resolved = resolveAuditedFolder(folder);
    if (!("real" in resolved)) throw new Error(`no audited folder for ${folder}`);
    return resolved.real;
  };
  const record = (target: string, pass: string, into = out) => runCli("src/cli/record-pass.ts", ["--module", "M2", "--target", target, "--pass", pass, "--out", into]);
  const context = (targetDir: string, artifactsDir: string) => ({
    targetDir,
    artifactsDir,
    exists: (p: string) => existsSync(p),
    readArtifact: (p: string) => (existsSync(p) ? (JSON.parse(readFileSync(p, "utf8")) as unknown) : undefined),
  });

  it("is accepted under either spelling, keeps the tier recorded under the other, and is refused for another folder", async () => {
    mkdirSync(join(real, "app"), { recursive: true });
    mkdirSync(join(other, "app"), { recursive: true });
    symlinkSync(real, link);
    await record(join(link, "app"), "dynamic");
    await record(join(real, "app"), "second");
    for (const spelling of [link, real]) {
      const found = derives(out, "M2", audited(join(spelling, "app")));
      expect(found.fresh, JSON.stringify(found)).toBe(true);
      expect(found.fresh && found.artifact.priorPasses?.map((p) => p.pass)).toEqual(["dynamic"]);
    }
    expect(derives(out, "M2", audited(join(other, "app")))).toMatchObject({ fresh: false, reason: expect.stringContaining("covers a different folder from the audited one") });
  });

  it("refuses a record that stored a link's spelling and tells the operator to record again, and accepts a not-assessed record written through a link", () => {
    const legacy = join(dir, "linked-legacy");
    mkdirSync(legacy, { recursive: true });
    const generatedAt = new Date().toISOString();
    writeFileSync(join(legacy, "M2.pass.json"), JSON.stringify({ module: "M2", target: join(link, "app"), pass: "dynamic", generatedAt }));
    writeFileSync(join(legacy, "M2.not-assessed.json"), JSON.stringify({ module: "M2", target: join(link, "app"), generatedAt, reason: "r", provenance: "MEASURED", falsifier: "f" }));
    // GitLab #3479: the instruction and the folders go to the operator's console, never into the reason a client reads.
    const console_ = vi.spyOn(console, "error").mockImplementation(() => {});
    const refused = { fresh: false, reason: expect.stringContaining("covers a different folder from the audited one") };
    for (const folder of [audited(join(real, "app")), audited(join(other, "app"))]) {
      expect(derives(legacy, "M2", folder)).toMatchObject(refused);
      expect(findFreshNotAssessed(context(folder, legacy), "M2")).toMatchObject(refused);
    }
    expect(console_.mock.calls).toHaveLength(4);
    for (const [line] of console_.mock.calls) expect(line).toContain("if this is that folder, record it again");
    console_.mockRestore();
    writeNotAssessedRecord(legacy, { module: "M2", target: join(link, "app"), generatedAt, reason: "r", provenance: "MEASURED", falsifier: "f" });
    expect(findFreshNotAssessed(context(audited(join(link, "app")), legacy), "M2").fresh).toBe(true);
    expect(findFreshNotAssessed(context(audited(join(other, "app")), legacy), "M2").fresh).toBe(false);
  });

  it("says which tiers it drops when a slot stored under a link's spelling is recorded over", async () => {
    const into = join(dir, "linked-dropped");
    mkdirSync(into, { recursive: true });
    writeFileSync(join(into, "M1.pass.json"), JSON.stringify({ module: "M1", target: join(link, "app"), pass: "semantic", generatedAt: new Date().toISOString() }));
    const run = await runChild("node", ["--import", "tsx", join(REPO_ROOT, "src/cli/record-pass.ts"), "--module", "M1", "--target", join(link, "app"), "--pass", "live", "--out", into], REPO_ROOT, process.env);
    expect(run.status, run.stderr).toBe(0);
    expect(run.stderr).toContain("Dropped from the M1 slot: semantic (");
  });

  it("is not carried to the folder a recorded real folder is later replaced with a link to", async () => {
    const web = join(dir, "replaced", "web");
    const api = join(dir, "replaced", "api");
    const into = join(dir, "replaced-artifacts");
    mkdirSync(web, { recursive: true });
    mkdirSync(api, { recursive: true });
    await record(web, "dynamic", into);
    writeNotAssessedRecord(into, { module: "M2", target: web, generatedAt: new Date().toISOString(), reason: "r", provenance: "MEASURED", falsifier: "f" });
    rmSync(web, { recursive: true });
    symlinkSync(api, web);
    expect(derives(into, "M2", audited(api)).fresh).toBe(false);
    expect(derives(into, "M2", audited(web)).fresh).toBe(false);
    expect(findFreshNotAssessed(context(audited(api), into), "M2").fresh).toBe(false);
    await record(api, "second", into);
    const found = derives(into, "M2", audited(api));
    expect(found.fresh && found.artifact.priorPasses).toBeUndefined();
  });

  it("refuses a packet built through a link that was re-pointed before the verdict was recorded", async () => {
    const first = join(dir, "packet-first");
    const second = join(dir, "packet-second");
    const current = join(dir, "packet-current");
    const into = join(dir, "packet-artifacts");
    for (const folder of [first, second]) {
      mkdirSync(folder, { recursive: true });
      writeFileSync(join(folder, "a.ts"), "export const a = 1;\n");
    }
    symlinkSync(first, current);
    const packet = join(dir, "packet-moved.md");
    await runCli("src/cli/simplify-scan.ts", [current, "--out", packet]);
    rmSync(current);
    symlinkSync(second, current);
    const verdict = (target: string) => runCli("src/cli/record-pass.ts", ["--module", "M6", "--target", target, "--pass", "verdict", "--out", into, "--packet-omissions", `${packet}.omissions.json`]);
    for (const target of [second, current]) await expect(verdict(target)).rejects.toThrow(/written for .*packet-first/);
    expect(existsSync(join(into, "M6.pass.json"))).toBe(false);
    await verdict(first);
    expect(derives(into, "M6", audited(first)).fresh).toBe(true);
  });

  // The --findings pipe holds hotspot-scan after it has resolved its target and before it writes the pass.
  it("names the folder a hotspot scan read when the link is re-pointed while it runs", async () => {
    const before = join(dir, "scan-before");
    const after = join(dir, "scan-after");
    const current = join(dir, "scan-current");
    const into = join(dir, "scan-artifacts");
    for (const folder of [before, after]) mkdirSync(folder, { recursive: true });
    symlinkSync(before, current);
    const vitals = join(REPO_ROOT, "src/__fixtures__/vitals-report.json");
    const pipe = join(dir, "scan-findings.pipe");
    await runCommand("mkfifo", [pipe], dir, process.env);
    const scan = runCli("src/cli/hotspot-scan.ts", [current, "--report", vitals, "--findings", pipe, "--artifacts-dir", into]);
    const writer = await open(pipe, "w");
    rmSync(current);
    symlinkSync(after, current);
    await writer.writeFile("[]");
    await writer.close();
    await scan;
    expect((JSON.parse(readFileSync(join(into, "M3.pass.json"), "utf8")) as { target: string }).target).toBe(audited(before));
  });

  it("stays with the folder it was recorded for when the link is pointed elsewhere afterwards", async () => {
    const moved = join(dir, "linked-moving");
    const into = join(dir, "linked-moving-artifacts");
    symlinkSync(real, moved);
    await record(join(moved, "app"), "dynamic", into);
    rmSync(moved);
    symlinkSync(other, moved);
    expect(derives(into, "M2", audited(join(moved, "app"))).fresh).toBe(false);
    expect(derives(into, "M2", audited(join(real, "app"))).fresh).toBe(true);
  });
});

describe("record-pass and run-audit refuse bad input out loud (GitLab#3562, GitLab#3563, GitLab#3564, GitLab#3565)", () => {
  const target = join(dir, "refusals-target");
  const out = join(dir, "refusals-artifacts");
  const SECRET = "zqsecretvalue";
  const record = (...extra: string[]) => runCli("src/cli/record-pass.ts", ["--module", "M9", "--target", target, "--pass", "semantic", "--out", out, ...extra]);
  const input = (name: string, text: string): string => {
    mkdirSync(target, { recursive: true });
    const path = join(dir, name);
    writeFileSync(path, text);
    return path;
  };

  it("a findings list holding a non-object leaves the existing record unchanged", async () => {
    input("refusals-seed", "");
    await record();
    const before = readFileSync(join(out, "M9.pass.json"), "utf8");
    await expect(record("--findings", input("null-findings.json", "[null]"))).rejects.toThrow(/refusing to record the M9 semantic pass: its findings or earlier passes are not a list of objects/);
    expect(readFileSync(join(out, "M9.pass.json"), "utf8")).toBe(before);
  });

  it.each(["--findings", "--hotspots", "--execution-receipts", "--mutation-artifact"])("%s with a syntax error beside a value prints the path and not the value", async (flag) => {
    const path = input(`broken${flag}.json`, `{"t": ${SECRET}}`);
    const said = await record(flag, path).then(() => "recorded", (error: Error) => error.message);
    expect(said).toContain(`${flag} could not be read or is not valid JSON: ${path}. The file is not valid JSON.`);
    expect(said).not.toContain(SECRET.slice(0, 6));
  });

  it("--packet-omissions with a syntax error beside a value does not print the value", async () => {
    const path = input("broken-omissions.json", `{"t": ${SECRET}}`);
    const said = await runCli("src/cli/record-pass.ts", ["--module", "M6", "--target", target, "--pass", "verdict", "--out", out, "--packet-omissions", path]).then(() => "recorded", (error: Error) => error.message);
    expect(said).toContain("the omissions file is not valid JSON");
    expect(said).not.toContain(SECRET.slice(0, 6));
  });

  it("a record's place held by a link that leads nowhere is not written through", async () => {
    const linked = join(dir, "refusals-linked");
    const destination = join(dir, "outside-the-artifacts.json");
    mkdirSync(linked);
    symlinkSync(destination, join(linked, "M9.pass.json"));
    input("refusals-link-seed", "");
    await expect(runCli("src/cli/record-pass.ts", ["--module", "M9", "--target", target, "--pass", "semantic", "--out", linked])).rejects.toThrow(/is a link that could not be followed to a file/);
    expect(existsSync(destination)).toBe(false);
  });

  it.each([
    ["that is not there", () => ["--artifacts-dir", join(dir, "never-made")]],
    ["that is a file", () => ["--artifacts-dir", input("not-a-folder", "")]],
    ["given no value", () => ["--artifacts-dir"]],
  ])("run-audit does not start with an --artifacts-dir %s", async (_name, flags) => {
    input("refusals-run-seed", "");
    await expect(runCli("src/cli/run-audit.ts", [target, ...flags()])).rejects.toThrow(/--artifacts-dir is not an existing folder/);
  });
});
