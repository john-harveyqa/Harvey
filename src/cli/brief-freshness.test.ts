// The fail-loud contract of the brief-freshness guard (#678): exit 1 when the vendored copy is
// behind a target that ships its own catalog, exit 0 when the target ships none.
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { briefFreshnessBanner, catalogProvenance, formatCatalogProvenance } from "../brief-freshness.js";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import { AUDIT_RUNNERS } from "../audit-runners.js";
import { signalOwnedGroup } from "../process-group-signal.js";
import { renderFidelityBreaches } from "../render-fidelity.js";
import type { Finding } from "../findings.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(REPO_ROOT, "src", "cli", "brief-freshness.ts");

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function targetWithCatalog(md: string): string {
  const target = mkdtempSync(join(tmpdir(), "harvey-brief-target-"));
  dirs.push(target);
  mkdirSync(join(target, "docs", "runbooks"), { recursive: true });
  writeFileSync(join(target, "docs", "runbooks", "anti-patterns.md"), md);
  return target;
}

function run(args: string[]): Promise<{ status: number; stdout: string; stderr: string }> {
  return new Promise((resolveRun, rejectRun) => {
    const child = spawn("node_modules/.bin/tsx", [CLI, ...args], { cwd: REPO_ROOT, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => (stdout += chunk));
    child.stderr.on("data", (chunk: string) => (stderr += chunk));
    child.once("error", rejectRun);
    child.once("close", (code) => resolveRun({ status: code ?? 1, stdout, stderr }));
  });
}

describe("brief-freshness CLI fail-loud contract (#678)", () => {
  it("exits 1 and names the missing class when the vendored copy is behind", async () => {
    const vendored = targetWithCatalog("## 1. Stub-shaped code\n");
    const target = targetWithCatalog("## 1. Stub-shaped code\n### 2. Brand-new class the vendored brief lacks\n");
    const r = await run([target, "--vendored", join(vendored, "docs", "runbooks", "anti-patterns.md")]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("brand-new class the vendored brief lacks");
  });

  it("exits 0 when the target ships no D-091 catalog", async () => {
    const target = mkdtempSync(join(tmpdir(), "harvey-brief-nocatalog-"));
    dirs.push(target);
    const r = await run([target]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain("nothing to diff");
  });
});


// #678 criteria 1 and 2, at the layer they were actually unmet. The CLI above has existed since
// #689 and was wired into NOTHING — MEASURED 2026-07-31, `git grep brief-freshness` reached only
// package.json, so the engagement-start check ran when someone remembered. These cover the banner
// the orchestrator now prints (src/cli/run-audit.ts) and the provenance it derives.
describe("engagement bootstrap: freshness banner and catalog provenance (#678)", () => {
  const VENDORED_HEAD =
    "# Anti-patterns (D-091)\n\n**Provenance**: Last synced from ATC @ `04a565d` (2026-07-19), which carries 28 classes.\n\n";

  it("reads the version off the vendored catalog rather than restating it", () => {
    const p = catalogProvenance(VENDORED_HEAD + "## 1. Stub-shaped code\n### 2. Fail-open\n");
    expect(p).toEqual({ commit: "04a565d", synced: "2026-07-19", classes: 2 });
  });

  // The reason it is parsed and not hardcoded: a re-sync edits the catalog, and a constant here
  // would keep printing the old commit while every status stayed green.
  it("follows the catalog when the provenance line moves, and says so when there is none", () => {
    const moved = catalogProvenance(VENDORED_HEAD.replace("04a565d", "deadbee") + "## 1. Stub\n");
    expect(moved?.commit).toBe("deadbee");
    expect(catalogProvenance("# Anti-patterns\n## 1. Stub\n")).toBeUndefined();
    expect(formatCatalogProvenance(undefined)).toContain("NO provenance line");
  });

  it("reports BEHIND, naming each class, when the target catalogues one the vendored copy lacks", () => {
    const { lines, behind } = briefFreshnessBanner(
      VENDORED_HEAD + "## 1. Stub-shaped code\n",
      "## 1. Stub-shaped code\n### 2. Brand-new class the vendored brief lacks\n",
    );
    expect(behind).toEqual(["brand-new class the vendored brief lacks"]);
    expect(lines.join(" ")).toContain("BEHIND the target by 1 class");
  });

  // The other direction, and it is the state Harvey is actually in: 29 vendored vs 28 in ATC. If
  // this reported `behind`, every real engagement would fail at bootstrap.
  it("is NOT behind when the vendored copy is ahead, and says how far", () => {
    const { lines, behind } = briefFreshnessBanner(
      VENDORED_HEAD + "## 1. Stub-shaped code\n### 2. Harvey-only class\n",
      "## 1. Stub-shaped code\n",
    );
    expect(behind).toEqual([]);
    expect(lines.join(" ")).toContain("1 vendored-only class");
  });

  it("still states the catalog version for a target that ships no catalog — the common client case", () => {
    const { lines, behind } = briefFreshnessBanner(VENDORED_HEAD + "## 1. Stub-shaped code\n", undefined);
    expect(behind).toEqual([]);
    expect(lines[0]).toContain("vendored from ATC @ 04a565d");
    expect(lines.join(" ")).toContain("nothing to diff");
  });

  // Not a hypothetical: Harvey's real catalog against ATC's real one, both read from disk. A
  // renumbering (Harvey's item 21 has no ATC counterpart, so everything after it is offset by one)
  // must not read as drift — the diff keys on the class TITLE.
  it("Harvey's shipped catalog is not behind ATC's canonical one", () => {
    const atc = join(homedir(), "ClaudeCodeProjects", "atc", "docs", "runbooks", "anti-patterns.md");
    if (!existsSync(atc)) return; // ATC is not checked out on CI runners; the unit cases above still gate the logic.
    const { behind } = briefFreshnessBanner(
      readFileSync(join(REPO_ROOT, "briefs", "anti-patterns.md"), "utf8"),
      readFileSync(atc, "utf8"),
    );
    expect(behind).toEqual([]);
  });
});


// #1407's lesson: a round-trip proven at the LIBRARY level leaves the CLI wiring unguarded, and the
// wiring is the whole point of #678 — the diff logic already existed and was reachable from no run.
// So this spawns the real orchestrator. The check runs BEFORE any module, so it is a sub-second
// child process, not a ten-module audit.
describe("run-audit refuses to start on a stale brief (#678 criterion 1, CLI wiring)", () => {
  const GROUP_GRACE_MS = 1_000;
  // The banner's first line, printed whatever the verdict, immediately before the check decides.
  const CHECK_RAN = "M1 semantic brief (D-091):";
  const CHECK_PASSED = "vendored brief covers every class the target catalogues";

  function targetShippingCatalog(extra: string): string {
    const target = mkdtempSync(join(tmpdir(), "harvey-runaudit-brief-"));
    dirs.push(target);
    mkdirSync(join(target, "docs", "runbooks"), { recursive: true });
    mkdirSync(join(target, "src"), { recursive: true });
    writeFileSync(join(target, "package.json"), '{"name":"t","version":"1.0.0"}\n');
    writeFileSync(join(target, "src", "index.ts"), "export const x = 1;\n");
    writeFileSync(
      join(target, "docs", "runbooks", "anti-patterns.md"),
      readFileSync(join(REPO_ROOT, "briefs", "anti-patterns.md"), "utf8") + extra,
    );
    return target;
  }

  // Through src/process-group-signal.ts, not a raw kill(-pgid): macOS answers EPERM while a group's
  // only members are zombies (#1389), which is exactly the state of a run-audit that has just exited.
  async function signalGroup(pid: number | undefined, signal: NodeJS.Signals): Promise<boolean> {
    return pid !== undefined && (await signalOwnedGroup(pid, signal)) === "signalled";
  }

  // This observer deliberately does not share the production signal helper. A root-only `kill(pid,
  // signal)` can make that helper say "settled" after the parent exits while scanner descendants in
  // its PGID survive; ps proves the actual group has disappeared.
  async function actualOwnedGroupMembers(pgid: number | undefined): Promise<number[]> {
    if (pgid === undefined) return [];
    const observer = spawn("ps", ["-Ao", "pid=,ppid=,pgid="], { stdio: ["ignore", "pipe", "pipe"] });
    let output = "";
    observer.stdout.setEncoding("utf8");
    observer.stdout.on("data", (chunk: string) => (output += chunk));
    observer.stderr.resume();
    const [status] = await once(observer, "close");
    if (status !== 0 || output.trim() === "") throw new Error(`cannot inspect owned process group ${pgid}`);
    return output.trim().split("\n").flatMap((line) => {
      const match = /^\s*(\d+)\s+(\d+)\s+(\d+)\s*$/.exec(line);
      if (match === null) throw new Error(`invalid process observation for owned group ${pgid}`);
      return Number(match[3]) === pgid ? [Number(match[1])] : [];
    });
  }

  async function forceReapObservedGroup(pgid: number | undefined): Promise<void> {
    if (pgid === undefined || (await actualOwnedGroupMembers(pgid)).length === 0) return;
    await signalGroup(pgid, "SIGKILL");
    const deadline = Date.now() + GROUP_GRACE_MS;
    while ((await actualOwnedGroupMembers(pgid)).length > 0) {
      if (Date.now() >= deadline) throw new Error(`failed to reap observed owned process group ${pgid}`);
      await new Promise((resolveWait) => setTimeout(resolveWait, 25));
    }
  }

  async function waitForOwnedGroupExit(pid: number | undefined, timeoutMs: number): Promise<boolean> {
    const deadline = Date.now() + timeoutMs;
    // Observe membership while the child-exit handler reaps the killed group leader.
    while ((await actualOwnedGroupMembers(pid)).length > 0) {
      if (Date.now() >= deadline) return false;
      await new Promise((resolveWait) => setTimeout(resolveWait, 25));
    }
    return true;
  }

  async function terminateAndReapOwnedGroup(pid: number | undefined): Promise<{ pgid: number | undefined; termSent: boolean; killSent: boolean; settled: boolean }> {
    const termSent = await signalGroup(pid, "SIGTERM");
    if (await waitForOwnedGroupExit(pid, GROUP_GRACE_MS)) return { pgid: pid, termSent, killSent: false, settled: true };
    const killSent = await signalGroup(pid, "SIGKILL");
    return { pgid: pid, termSent, killSent, settled: await waitForOwnedGroupExit(pid, GROUP_GRACE_MS) };
  }

  // Every run-audit group this block starts is reaped after each test, including one that vitest's
  // own timeout ended, so a hung child never outlives its fixture.
  const startedGroups = new Set<number>();
  afterEach(async () => {
    for (const pgid of [...startedGroups]) {
      startedGroups.delete(pgid);
      await forceReapObservedGroup(pgid);
    }
  });

  // Ended by evidence, never by a wall-clock cap (#1497). Two fixed caps used to decide the outcome
  // here, 15 s to the first byte and 4 s after it. On a contended host run-audit's module load alone
  // outlasted the first, and BOTH directions failed with empty output (`expected 143 to be 1`,
  // ~/.cache/claude-raw-logs/Harvey/2026-10-21-reasons-decisions-verify.log).
  //
  // A stale brief ends the run by itself: run-audit prints BRIEF STALE and exits 1 before any module.
  // A fresh one goes on into the ten-module audit, whose modules start scanner children in run-audit's
  // own process group. So "got past the check" is observed rather than timed: the banner arrived AND
  // a descendant joined the group after it. Only then is the group terminated. Watching starts on
  // the banner whatever its verdict, so a stale run that failed to stop is caught the same way
  // instead of running a whole audit. A run that does neither fails on vitest's test timeout, and
  // afterEach reaps it.
  function runAudit(target: string): Promise<{ status: number | null; out: string; ranOn: boolean; cleanup: { pgid: number | undefined; termSent: boolean; killSent: boolean; settled: boolean } | null }> {
    return new Promise((resolveRun, rejectRun) => {
      // node --import tsx, not node_modules/.bin/tsx: that CLI driver is a second Node process in
      // front of the real one, startup cost this test does not need.
      const child = spawn(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src", "cli", "run-audit.ts"), target], {
        cwd: REPO_ROOT,
        // run-audit starts real scanner descendants after the fresh-brief banner. It must own a
        // distinct group so they can be observed, and reaped before the fixture teardown runs.
        detached: true,
        stdio: ["ignore", "pipe", "pipe"],
      });
      if (child.pid !== undefined) startedGroups.add(child.pid);
      let stdout = "";
      let stderr = "";
      let closed = false;
      let watching = false;
      let ranOn = false;
      let cleanup: Promise<{ pgid: number | undefined; termSent: boolean; killSent: boolean; settled: boolean }> | null = null;
      const watchForDescendant = async (): Promise<void> => {
        // A member already present at the banner is not evidence: on a cold tsx cache the loader's
        // esbuild service joins the group during module load (seen while mutating run-audit.ts).
        const atBanner = new Set(await actualOwnedGroupMembers(child.pid));
        while (!closed) {
          if ((await actualOwnedGroupMembers(child.pid)).some((member) => !atBanner.has(member))) {
            ranOn = true;
            cleanup = terminateAndReapOwnedGroup(child.pid);
            return;
          }
          await new Promise((resolveWait) => setTimeout(resolveWait, 25));
        }
      };
      child.stdout.setEncoding("utf8");
      child.stderr.setEncoding("utf8");
      child.stdout.on("data", (chunk: string) => {
        stdout += chunk;
        if (watching || !stdout.includes(CHECK_RAN)) return;
        watching = true;
        watchForDescendant().catch(rejectRun);
      });
      child.stderr.on("data", (chunk: string) => (stderr += chunk));
      child.once("error", rejectRun);
      child.once("close", (code) => {
        closed = true;
        void (async () => {
          const completedCleanup = cleanup === null ? null : await cleanup;
          if (completedCleanup !== null && !completedCleanup.settled) {
            rejectRun(new Error("run-audit cleanup left its owned process group running"));
            return;
          }
          resolveRun({ status: code, out: `${stdout}${stderr}`, ranOn, cleanup: completedCleanup });
        })().catch(rejectRun);
      });
    });
  }

  it("exits 1 and names the class before a single module runs", async () => {
    const { status, out, ranOn, cleanup } = await runAudit(targetShippingCatalog("\n### 99. Brand-new class the vendored brief lacks\n"));
    expect(status).toBe(1);
    expect(out).toContain("BRIEF STALE");
    expect(out).toContain("brand-new class the vendored brief lacks");
    // The refusal has to precede the audit, or a stale brief costs a full ten-module run first.
    expect(out).not.toContain("COVERAGE PASS");
    expect(out).not.toContain("Hotspot analysis");
    expect(ranOn).toBe(false);
    expect(cleanup).toBeNull();
  });

  // Both directions on the SAME target shape: the identical tree with a catalog the vendored copy
  // does cover must get past the check. Without this the test above passes for a bad reason
  // (anything that makes run-audit exit 1) instead of for the stale brief.
  it("gets past the check on the same tree when the catalog holds no new class", async () => {
    const { status, out, ranOn, cleanup } = await runAudit(targetShippingCatalog(""));
    expect(out).toContain(CHECK_PASSED);
    expect(out).not.toContain("BRIEF STALE");
    // It ran ON past the check rather than refusing: the audit started a scanner child after the
    // verdict, and only then was the group terminated.
    expect(status).not.toBe(1);
    expect(ranOn).toBe(true);
    expect(cleanup).toMatchObject({ termSent: true, settled: true });
    if (cleanup === null) throw new Error("fresh audit did not retain its cleanup receipt");
    try {
      expect(await actualOwnedGroupMembers(cleanup.pgid)).toEqual([]);
    } finally {
      // Reap the observed group after a failing root-only-signal control.
      await forceReapObservedGroup(cleanup.pgid);
    }
  });

  it("escalates an owned TERM-resistant child before its pipe-holding close event", async () => {
    const child = spawn(process.execPath, ["-e", 'process.on("SIGTERM", () => {}); process.stdout.write("ready\\n"); setInterval(() => {}, 1000);'], {
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (child.pid === undefined) throw new Error("TERM-resistant child has no process-group leader");
    startedGroups.add(child.pid);
    child.stdout.setEncoding("utf8");
    child.stderr.resume();
    const closed = once(child, "close");
    let reaped = false;
    try {
      // No first-byte cap (#1497): a child that never starts fails on the test timeout, and afterEach reaps it.
      await once(child.stdout, "data");
      const cleanup = await terminateAndReapOwnedGroup(child.pid);
      expect(cleanup).toMatchObject({ pgid: child.pid, termSent: true, killSent: true, settled: true });
      await closed;
      reaped = cleanup.settled;
      expect(await actualOwnedGroupMembers(child.pid)).toEqual([]);
    } finally {
      if (!reaped) {
        await signalGroup(child.pid, "SIGKILL");
        await waitForOwnedGroupExit(child.pid, GROUP_GRACE_MS);
      }
    }
  });
});


// #678 criterion 2 delivered, not merely produced. The bootstrap banner is console output; the
// criterion asks the ENGAGEMENT DOC to record the version, so this follows the row from M1's own
// probe through the real assembler to the real renderer. Deleting the `briefProvenanceFinding(...)`
// spread in src/audit-runners.ts turns every assertion below red.
describe("M1-BRIEF-00 reaches the assembled deliverable and the rendered report (#678 criterion 2)", () => {
  async function m1Findings(targetDir: string): Promise<Finding[]> {
    const runner = AUDIT_RUNNERS.find((r) => r.module === "M1")!;
    const ctx = {
      targetDir,
      env: { connected: false, dynamic: false, llm: false },
      // The probe needs a codebase-size line to accept the scan as non-empty (#1065/#1109).
      exec: () => ({ ok: true, output: "1,200 lines of application code across 12 file(s)", stderr: "" }),
      exists: () => false,
    } as unknown as Parameters<typeof runner.run>[0];
    const result = await runner.run(ctx) as { findings?: Finding[] };
    return result.findings ?? [];
  }

  it("M1's probe emits the provenance row with the catalog version in its own words", async () => {
    const row = (await m1Findings(REPO_ROOT)).find((f) => f.id === "M1-BRIEF-00");
    expect(row).toBeDefined();
    expect(row?.confidence).toBe("N/A");
    expect(row?.evidence).toMatch(/vendored from ATC @ [0-9a-f]{7}/);
    expect(row?.evidence).toContain("29 classes");
  });

  it("survives the assembler and the renderer, reason included", async () => {
    const findings = await m1Findings(REPO_ROOT);
    const doc = assembleEngagementDocument(
      (["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "M9", "M10"] as const).map((module) => ({ module, status: "ran" as const })),
      { connected: false, dynamic: false, llm: false },
      findings,
      {
        client: "Acme", subtitle: "s", date: "2026-07-31", commit: "abc1234", auditor: "Harvey", confidential: true,
        overallHealth: 6, tenantIsolation: "Not verified", authModel: "Supabase", headline: "h", scope: "s",
        methodology: "M1–M10", outOfScope: "infrastructure",
      },
    );
    expect(doc.findings.some((f) => f.id === "M1-BRIEF-00")).toBe(true);

    const html = buildHtml(doc);
    const row = doc.findings.find((f) => f.id === "M1-BRIEF-00")!;
    expect(html).toContain(esc(row.evidence));
    expect(renderFidelityBreaches(doc, html)).toEqual([]);
  });
});
