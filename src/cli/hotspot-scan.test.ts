// #624: vitals resolves its git root and its `.vitals` provenance DB relative to CWD. hotspot-scan
// passed the target as a positional path but ran vitals in the Harvey worktree's CWD, so vitals
// analyzed the wrong tree — misreported as "plugin unavailable". This drives the real CLI with a
// fake `vitals_cli.py` on PATH that emits a report ONLY when a marker file is visible in its CWD; it
// succeeds only if the CLI runs vitals with cwd set to the target. (Real vitals does NOT require a
// pre-captured `.vitals` store — `report` computes churn×complexity from git — but the CWD-relative
// marker is a faithful stand-in for proving the CLI runs vitals from the target directory.)
// The fake also answers the `version` subcommand (#808) so the CLI's version assertion passes.

import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { M3_EXPORT_NOT_PRODUCED_EXIT } from "../hotspot-scan.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(REPO_ROOT, "src", "cli", "hotspot-scan.ts");
type M3Artifact = {
  historyBinding: { cacheKey: string; toolVersion: string; sourceDirty: boolean; windows: Record<string, number>; history: { status: string } };
  availability: { currentHealth: Record<string, unknown>; historyTrend: Record<string, unknown> };
  findings: Array<{ id: string; evidence: string }>;
};

// A stand-in for vitals_cli.py: it reports the expected version, then emits a valid (empty) report
// only when the target's marker file is present in the process CWD — proving the CLI runs vitals
// with cwd set to the target. GitLab #2321: the CLI runs a vitals_cli.py found on PATH with
// `python3 -I`, not by its `#!` line, so every stand-in here is Python.
const FAKE_VITALS = `#!/usr/bin/env python3
import os, sys
if sys.argv[1:2] == ["version"]:
    print("Vitals v0.2.0")
    sys.exit(0)
if os.path.isfile("target.marker"):
    print('{"hotspots":[],"coupling":[],"knowledge_risk":[]}')
    sys.exit(0)
print("No source files found. Check that the path contains code files.", file=sys.stderr)
sys.exit(1)
`;

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) {
    try { chmodSync(join(d, ".vitals"), 0o755); } catch { /* absent */ }
    try { chmodSync(join(d, ".vitals", "store.db"), 0o644); } catch { /* absent */ }
    rmSync(d, { recursive: true, force: true });
  }
});

describe("hotspot-scan CLI runs vitals from the target's CWD (#624)", () => {
  it("finds the target's .vitals/store.db when invoked from a different CWD", () => {
    const target = mkdtempSync(join(tmpdir(), "harvey-hotspot-target-"));
    dirs.push(target);
    writeFileSync(join(target, "target.marker"), "target cwd");

    const bin = mkdtempSync(join(tmpdir(), "harvey-hotspot-bin-"));
    dirs.push(bin);
    const fake = join(bin, "vitals_cli.py");
    writeFileSync(fake, FAKE_VITALS);
    chmodSync(fake, 0o755);

    // Run from the Harvey worktree (REPO_ROOT), NOT the target — the exact condition #624 hit. Only
    // the cwd:targetDir fix lets the fake vitals see the store; without it the CLI exits 1 and this
    // execFileSync throws.
    const out = execFileSync("node_modules/.bin/tsx", [CLI, target], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}` },
      stdio: ["ignore", "pipe", "pipe"],
    });
    expect(out).toContain("M3 hotspot table");
  });
});

// #1075: a real vitals report in "complexity-only" mode (no git history in the target) sets
// risk_score 0.0 for every hotspot — the CLI must disclose this as unranked rather than presenting
// the filesystem-walk-order table as a churn×complexity ranking.
const FAKE_VITALS_UNRANKED = `#!/usr/bin/env python3
import sys
if sys.argv[1:2] == ["version"]:
    print("Vitals v0.2.0")
    sys.exit(0)
print("""
{
  "mode": "complexity-only",
  "hotspots": [
    { "file_path": "z.ts", "health": 5, "role": "core", "centrality": 0, "churn_data": {"changes":0,"lines_added":0,"lines_removed":0,"author_count":0,"last_change":""}, "churn_label": "LOW", "complexity_score": 12, "coupling_strength": 0, "changes": 0, "risk_score": 0 },
    { "file_path": "a.ts", "health": 5, "role": "core", "centrality": 0, "churn_data": {"changes":0,"lines_added":0,"lines_removed":0,"author_count":0,"last_change":""}, "churn_label": "LOW", "complexity_score": 3, "coupling_strength": 0, "changes": 0, "risk_score": 0 }
  ],
  "coupling": [],
  "knowledge_risk": []
}
""")
`;

// The report a stand-in emits: one ranked file, so the capture is usable and the artifact is written.
const ONE_HOTSPOT_REPORT = `{"mode":"full","hotspots":[{"file_path":"src/a.ts","health":6,"role":"core","centrality":0,"churn_data":{"changes":3,"lines_added":1,"lines_removed":1,"author_count":1,"last_change":"2026-09-20"},"churn_label":"HIGH","complexity_score":5,"coupling_strength":0,"changes":3,"risk_score":12}],"coupling":[],"knowledge_risk":[],"provenance":{"has_data":false},"overall_health":6,"file_health":{"src/a.ts":6},"files_analyzed":1}`;

// It records that the report ran in a file beside itself (report-ran.marker), since the child's
// environment is the isolated launcher's and carries no variable a test could set.
const FAKE_VITALS_HISTORY = `#!/usr/bin/env python3
import json, os, sqlite3, sys
if sys.argv[1:2] == ["version"]:
    print("Vitals v0.2.0")
    sys.exit(0)
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "report-ran.marker"), "w").close()
def sql(*statements):
    try:
        c = sqlite3.connect(".vitals/store.db")
        for statement in statements:
            c.execute(statement)
        c.commit()
        c.close()
    except sqlite3.DatabaseError:
        pass
if os.path.isfile(".emit-empty"):
    sql("create table if not exists failed_capture(value text)")
    print('{"mode":"full","hotspots":[],"coupling":[],"knowledge_risk":[],"provenance":{"has_data":false},"trends":null,"file_health":{},"files_analyzed":0}')
    sys.exit(0)
trends = None
try:
    if os.path.isfile(".vitals/store.db") and sqlite3.connect(".vitals/store.db").execute("select count(*) from sqlite_master where name='old_history'").fetchone()[0]:
        trends = {"previous_overall":7,"previous_timestamp":1,"days_since":3,"overall_delta":-1,"degrading":[{"file_path":"src/a.ts","previous":8,"current":6,"delta":-2}],"improving":[]}
except sqlite3.DatabaseError:
    pass
sql("create table if not exists advanced(value text)", "insert into advanced values ('new-history')")
report = json.loads(${JSON.stringify(ONE_HOTSPOT_REPORT)})
report["trends"] = trends
print(json.dumps(report))
`;

describe("hotspot-scan CLI discloses an unranked (complexity-only) vitals report (#1075)", () => {
  it("prints the M3 UNRANKED disclosure and writes an empty --hotspots-out (no downstream enrichment)", () => {
    const target = mkdtempSync(join(tmpdir(), "harvey-hotspot-unranked-target-"));
    dirs.push(target);

    const bin = mkdtempSync(join(tmpdir(), "harvey-hotspot-unranked-bin-"));
    dirs.push(bin);
    const fake = join(bin, "vitals_cli.py");
    writeFileSync(fake, FAKE_VITALS_UNRANKED);
    chmodSync(fake, 0o755);

    const hotspotsOut = join(target, "hotspots.txt");
    const out = execFileSync("node_modules/.bin/tsx", [CLI, target, "--hotspots-out", hotspotsOut], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}` },
      stdio: ["ignore", "pipe", "pipe"],
    });
    expect(out).toContain("M3 UNRANKED");
    expect(out).toContain("complexity-only");
    expect(readFileSync(hotspotsOut, "utf8").trim()).toBe(""); // no files — nothing to enrich against
  });
});

describe("hotspot-scan isolates Vitals history from the client checkout (#2135)", () => {
  const setup = (history?: string) => {
    const target = mkdtempSync(join(tmpdir(), "harvey-vitals-history-target-"));
    const bin = mkdtempSync(join(tmpdir(), "harvey-vitals-history-bin-"));
    const cache = mkdtempSync(join(tmpdir(), "harvey-vitals-history-cache-"));
    dirs.push(target, bin, cache);
    mkdirSync(join(target, "src"));
    writeFileSync(join(target, "src", "a.ts"), "export const a = 1;\n");
    if (history !== undefined) {
      mkdirSync(join(target, ".vitals"));
      const db = join(target, ".vitals", "store.db");
      if (history === "old-history") {
        execFileSync("python3", ["-c", "import sqlite3,sys,time; c=sqlite3.connect(sys.argv[1]); c.execute('create table old_history(value text)'); c.execute(\"insert into old_history values ('preserved')\"); c.execute('create table health_snapshots (snapshot_id integer primary key, timestamp real, scope text)'); c.execute('create table file_snapshots (snapshot_id integer, file_path text)'); c.execute('insert into health_snapshots values (1, ?, null)', (time.time()-86400,)); c.execute(\"insert into file_snapshots values (1, 'src/a.ts')\"); c.commit(); c.close()", db]);
      } else {
        writeFileSync(db, history);
      }
    }
    const fake = join(bin, "vitals_cli.py");
    writeFileSync(fake, FAKE_VITALS_HISTORY);
    chmodSync(fake, 0o755);
    return { target, bin, cache };
  };

  it("preserves a permitted prior snapshot, writes only audit cache, and emits a bound trend once", () => {
    const { target, bin, cache } = setup("old-history");
    chmodSync(join(target, ".vitals", "store.db"), 0o444);
    chmodSync(join(target, ".vitals"), 0o555);
    const clientBefore = readFileSync(join(target, ".vitals", "store.db"));
    const outPath = join(cache, "M3.json");
    const stdout = execFileSync("node_modules/.bin/tsx", [CLI, target, "--out", outPath, "--history-cache", cache], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}` },
      stdio: ["ignore", "pipe", "pipe"],
    });
    const artifact = JSON.parse(readFileSync(outPath, "utf8")) as M3Artifact;
    expect(stdout).toContain("writable audit scratch ready; history usable (client-checkout)");
    expect(readFileSync(join(target, ".vitals", "store.db"))).toEqual(clientBefore);
    expect(readFileSync(join(cache, artifact.historyBinding.cacheKey, "store.db"), "utf8")).toContain("new-history");
    expect(artifact.historyBinding).toMatchObject({ toolVersion: "0.2.0", sourceDirty: false, windows: { churnDays: 90, couplingDays: 180, knowledgeDays: 730, provenanceDays: 30 } });
    expect(artifact.availability.historyTrend).toEqual({ status: "examined", unitsExamined: 1 });
    expect(artifact.findings.filter((finding) => finding.id === "M3-TREND-00")).toHaveLength(1);
  });

  // #2206: --raw-out binds vitals' untruncated file_health to the clean HEAD it was measured at, and
  // refuses the binding when the tree is dirty — the residual inventory then declines to certify it.
  it("exports the complete scored population bound to a clean HEAD, and unbinds it on a dirty tree", () => {
    const { target, bin, cache } = setup();
    const git = (...args: string[]) => execFileSync("git", args, { cwd: target, encoding: "utf8" }).trim();
    git("init", "-q"); git("config", "user.email", "fixture@example.test"); git("config", "user.name", "Fixture");
    git("add", "."); git("commit", "-qm", "fixture");
    const head = git("rev-parse", "HEAD");
    const rawOut = join(cache, "population.json");
    const run = () => execFileSync("node_modules/.bin/tsx", [CLI, target, "--raw-out", rawOut, "--history-cache", cache], {
      cwd: REPO_ROOT, encoding: "utf8", env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}` }, stdio: ["ignore", "pipe", "pipe"],
    });
    expect(run()).toContain(`1 scored file(s) bound to ${head}`);
    const bound = JSON.parse(readFileSync(rawOut, "utf8")) as { captureKind: string; sourceRevision?: string; filesScored: number; file_health: Record<string, number>; command: string[]; unboundReason?: string };
    expect(bound).toMatchObject({ captureKind: "fresh-rerun", sourceRevision: head, filesScored: 1, file_health: { "src/a.ts": 6 } });
    expect(bound.command.slice(-3, -1)).toEqual(["report", "--json"]);

    writeFileSync(join(target, "src", "b.ts"), "export const b = 2;\n");
    expect(run()).toContain("UNBOUND");
    const dirty = JSON.parse(readFileSync(rawOut, "utf8")) as typeof bound;
    expect(dirty.sourceRevision).toBeUndefined();
    expect(dirty.unboundReason).toContain("dirty");
  });

  it("classifies an actual history-subprocess failure, retries current health, and retains the client DB", () => {
    const { target, bin, cache } = setup("CORRUPT");
    const outPath = join(cache, "M3.json");
    const stdout = execFileSync("node_modules/.bin/tsx", [CLI, target, "--out", outPath, "--history-cache", cache], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}` },
      stdio: ["ignore", "pipe", "pipe"],
    });
    const artifact = JSON.parse(readFileSync(outPath, "utf8")) as M3Artifact;
    expect(stdout).toContain("history failed (client-checkout)");
    expect(artifact.availability.currentHealth).toEqual({ status: "examined", unitsExamined: 1 });
    expect(artifact.availability.historyTrend).toMatchObject({ status: "failed", unitsExamined: 0 });
    expect(readFileSync(join(target, ".vitals", "store.db"), "utf8")).toBe("CORRUPT");
  });

  it("labels missing history as not assessed instead of a clean trend", () => {
    const { target, bin, cache } = setup();
    const outPath = join(cache, "M3.json");
    execFileSync("node_modules/.bin/tsx", [CLI, target, "--out", outPath, "--history-cache", cache], {
      cwd: REPO_ROOT,
      env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}` },
      stdio: ["ignore", "ignore", "pipe"],
    });
    const artifact = JSON.parse(readFileSync(outPath, "utf8")) as M3Artifact;
    expect(artifact.historyBinding.history.status).toBe("missing");
    expect(artifact.availability.historyTrend).toMatchObject({ status: "not-assessed", unitsExamined: 0 });
    expect(artifact.findings.find((finding) => finding.id === "M3-AVAILABILITY-00")?.evidence).toContain("History trend: not-assessed; 0 unit(s) examined");
    // The marker the cache-preflight test below expects to be absent is written by a report that runs.
    expect(existsSync(join(bin, "report-ran.marker"))).toBe(true);
  });

  it("does not let an empty failed capture supersede a successful history cache", () => {
    const { target, bin, cache } = setup();
    const outPath = join(cache, "M3.json");
    const run = () => execFileSync("node_modules/.bin/tsx", [CLI, target, "--out", outPath, "--history-cache", cache, "--artifacts-dir", cache], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}` },
      stdio: ["ignore", "pipe", "pipe"],
    });
    run();
    const first = JSON.parse(readFileSync(outPath, "utf8")) as M3Artifact;
    const cachePath = join(cache, first.historyBinding.cacheKey, "store.db");
    const successfulHistory = readFileSync(cachePath);
    const successfulArtifact = readFileSync(outPath);
    const successfulPass = readFileSync(join(cache, "M3.pass.json"));
    writeFileSync(join(target, ".emit-empty"), "");
    // GitLab #2388 (operator ruling 2026-11-29): an empty capture that leaves a requested export unwritten fails the run.
    let stdout = "";
    let stderr = "";
    try {
      run();
      expect.unreachable("an empty capture with --out must exit non-zero");
    } catch (error) {
      const failed = error as { status: number; stdout: string; stderr: string };
      expect(failed.status).toBe(M3_EXPORT_NOT_PRODUCED_EXIT);
      stdout = failed.stdout;
      stderr = failed.stderr;
    }
    expect(stdout).toContain("Vitals history cache: retained");
    expect(stderr).toContain("M3 EMPTY CAPTURE");
    expect(stderr).toContain("currentHealth=failed/0");
    expect(readFileSync(cachePath)).toEqual(successfulHistory);
    expect(readFileSync(outPath)).toEqual(successfulArtifact);
    expect(readFileSync(join(cache, "M3.pass.json"))).toEqual(successfulPass);
  });

  // GitLab #2218: the real chain, real Vitals. A mode-000 tracked file or directory made the scratch copy throw, and M3
  // failed with "Vitals scratch preflight failed: EACCES". It skips where Vitals is not installed where the CLI looks
  // first, and where this process can read a mode-000 file (root), since the fixture would then prove nothing.
  const realVitals = existsSync(join(homedir(), ".claude", "plugins", "marketplaces", "vitals", "scripts", "vitals_cli.py"));
  const readsModeZero = (() => {
    const probe = mkdtempSync(join(tmpdir(), "harvey-mode-zero-"));
    try {
      writeFileSync(join(probe, "f"), "x");
      chmodSync(join(probe, "f"), 0);
      readFileSync(join(probe, "f"));
      return true;
    } catch {
      return false;
    } finally {
      rmSync(probe, { recursive: true, force: true });
    }
  })();
  // GitLab #2388, operator ruling 2026-11-29: nothing ranked and an export asked for fails the run (exit
  // M3_EXPORT_NOT_PRODUCED_EXIT) with the reasons on stderr, writes nothing and leaves an earlier file at the path alone.
  const vcs = (cwd: string, ...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", ...args], { cwd, stdio: "ignore" });
  const runCli = (args: string[], home: string) => spawnSync(join(REPO_ROOT, "node_modules", ".bin", "tsx"), [CLI, ...args], { cwd: REPO_ROOT, encoding: "utf8", env: { ...process.env, HOME: home }, stdio: ["ignore", "pipe", "pipe"] });
  // One churning source file, then replaced by `replace`; the reduced tier (an empty HOME has no Vitals) ranks nothing.
  const zeroRankedTarget = (replace: (target: string, outside: string) => void) => {
    const outside = mkdtempSync(join(tmpdir(), "harvey-hotspot-zero-outside-"));
    const target = mkdtempSync(join(tmpdir(), "harvey-hotspot-zero-link-"));
    const cache = mkdtempSync(join(tmpdir(), "harvey-hotspot-zero-cache-"));
    const home = mkdtempSync(join(tmpdir(), "harvey-hotspot-zero-home-"));
    dirs.push(outside, target, cache, home);
    writeFileSync(join(outside, "marker.ts"), "export const outside = 1;\n");
    mkdirSync(join(target, "src"));
    writeFileSync(join(target, "src", "app.ts"), "export const a = 1;\n");
    vcs(target, "init", "-q");
    vcs(target, "add", ".");
    vcs(target, "commit", "-qm", "one");
    writeFileSync(join(target, "src", "app.ts"), "export const a = 2;\n");
    vcs(target, "commit", "-qam", "two");
    replace(target, outside);
    return { target, outside, cache, home };
  };
  const linkOut = (target: string, outside: string) => {
    rmSync(join(target, "src", "app.ts"));
    symlinkSync(join(outside, "marker.ts"), join(target, "src", "app.ts"));
  };

  it("fails with the M3-ALIAS-00 reason, writes nothing and keeps an earlier export when the reduced tier ranks zero files and --out was asked", () => {
    const { target, outside, cache, home } = zeroRankedTarget(linkOut);
    const outPath = join(cache, "M3.json");
    writeFileSync(outPath, '{"earlier":"export"}\n');
    const earlier = readFileSync(outPath);
    const run = runCli([target, "--out", outPath, "--history-cache", cache], home);
    expect(run.status, run.stderr).toBe(M3_EXPORT_NOT_PRODUCED_EXIT);
    expect(run.stderr).toContain("M3 EMPTY CAPTURE: 0 current files ranked");
    expect(run.stderr).toContain("M3 export NOT produced");
    expect(run.stderr).toMatch(/^ {2}M3-ALIAS-00: .*src\/app\.ts \(symbolic link resolves outside the scanned tree\)/m);
    expect(run.stderr + run.stdout).not.toContain(outside);
    expect(readFileSync(outPath), "an earlier export is left byte-identical").toEqual(earlier);
    // The pass artifact is the same kind of requested export.
    const passRun = runCli([target, "--artifacts-dir", cache, "--history-cache", cache], home);
    expect(passRun.status, passRun.stderr).toBe(M3_EXPORT_NOT_PRODUCED_EXIT);
    expect(existsSync(join(cache, "M3.pass.json"))).toBe(false);
  });

  // 522-S4-1: a link too long to follow is named with its own reason, not dropped.
  it("names a tracked source file that is a link too long to follow in M3-ALIAS-00", () => {
    const { target, cache, home } = zeroRankedTarget((tree) => {
      writeFileSync(join(tree, "src", "real.ts"), "export const a = 2;\n");
      rmSync(join(tree, "src", "app.ts"));
      symlinkSync(`${"./".repeat(300)}real.ts`, join(tree, "src", "app.ts"));
    });
    const run = runCli([target, "--history-cache", cache], home);
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toMatch(/^ {2}M3-ALIAS-00: .*src\/app\.ts \(its link chain is longer than 256 path steps/m);
    expect(run.stdout).not.toContain("resolves outside");
  });

  it("exits 0 and states the rows on stdout when nothing is ranked and no export was asked", () => {
    const { target, cache, home } = zeroRankedTarget(linkOut);
    const run = runCli([target, "--history-cache", cache], home);
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toMatch(/^ {2}M3-ALIAS-00: .*src\/app\.ts \(symbolic link resolves outside the scanned tree\)/m);
  });

  // The other half of the row filter: a mode-000 file is named in M3-UNREAD-00. Skipped where this process can read a
  // mode-000 file (root), since the fixture would then rank it.
  it.skipIf(readsModeZero)("fails with the M3-UNREAD-00 reason when the only churning file is mode 000 and --out was asked", () => {
    const { target, cache, home } = zeroRankedTarget((dir) => chmodSync(join(dir, "src", "app.ts"), 0));
    const outPath = join(cache, "M3.json");
    const run = runCli([target, "--out", outPath, "--history-cache", cache], home);
    chmodSync(join(target, "src", "app.ts"), 0o644);
    expect(run.status, run.stderr).toBe(M3_EXPORT_NOT_PRODUCED_EXIT);
    expect(run.stderr).toMatch(/^ {2}M3-UNREAD-00: .*src\/app\.ts/m);
    expect(existsSync(outPath)).toBe(false);
  });

  it.skipIf(!realVitals || readsModeZero)("completes over a mode-000 tracked file, tsconfig.json and directory, with and without Git, and names each in M3-UNREAD-00", () => {
    const branchy = (name: string) => `export function ${name}(a: number, b: number) {\n  if (a > 1) {\n    for (let i = 0; i < b; i++) {\n      if (i % 2) { a += i; } else { a -= 1; }\n    }\n    return a * 2;\n  }\n  return a;\n}\n`;
    for (const withGit of [true, false]) {
      const target = mkdtempSync(join(tmpdir(), "harvey-hotspot-unreadable-"));
      const cache = mkdtempSync(join(tmpdir(), "harvey-hotspot-unreadable-cache-"));
      dirs.push(target, cache);
      mkdirSync(join(target, "src"));
      mkdirSync(join(target, "locked"));
      for (const name of ["one", "two", "three"]) writeFileSync(join(target, "src", `${name}.ts`), branchy(name));
      writeFileSync(join(target, "src", "secret.ts"), branchy("secret"));
      writeFileSync(join(target, "locked", "hidden.ts"), branchy("hidden"));
      writeFileSync(join(target, "tsconfig.json"), JSON.stringify({ compilerOptions: { outDir: "dist" } }));
      if (withGit) {
        const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", ...args], { cwd: target, stdio: "ignore" });
        git("init", "-q");
        git("add", ".");
        git("commit", "-qm", "one");
        for (const name of ["one", "two", "three", "secret"]) writeFileSync(join(target, "src", `${name}.ts`), `${branchy(name)}// edited\n`);
        git("add", ".");
        git("commit", "-qm", "two");
      }
      chmodSync(join(target, "src", "secret.ts"), 0);
      chmodSync(join(target, "tsconfig.json"), 0);
      chmodSync(join(target, "locked"), 0);
      try {
        const outPath = join(cache, "M3.json");
        // execFileSync throws on a non-zero exit, which is what the reverted code does here.
        execFileSync("node_modules/.bin/tsx", [CLI, target, "--out", outPath, "--history-cache", cache], { cwd: REPO_ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
        const artifact = JSON.parse(readFileSync(outPath, "utf8")) as M3Artifact & { hotspots: Array<{ file_path: string }> };
        const rows = artifact.findings.filter((finding) => finding.id === "M3-UNREAD-00");
        expect(rows, `git=${withGit}`).toHaveLength(1);
        expect(rows[0]!.evidence).toContain("locked/ (a directory the audit could not list or search");
        expect(rows[0]!.evidence).toContain("src/secret.ts");
        expect(rows[0]!.evidence).toContain("tsconfig.json (its compiler options");
        // Neither the unread file nor HEAD's copy of it is scored as if it were the current file.
        expect(artifact.hotspots.map((row) => row.file_path).sort()).toEqual(["src/one.ts", "src/three.ts", "src/two.ts"]);
      } finally {
        chmodSync(join(target, "src", "secret.ts"), 0o644);
        chmodSync(join(target, "tsconfig.json"), 0o644);
        chmodSync(join(target, "locked"), 0o755);
      }
    }
  });

  // GitLab #2259: measured with the real Vitals, a working-tree link in place of a tracked file was scored with the
  // complexity of the file outside the target (73 against the committed file's 51). The link is left out of the copy,
  // so nothing outside is scored, and the path is named in M3-ALIAS-00 in the artifact the report is built from.
  it.skipIf(!realVitals)("does not score a file a working-tree link points to outside the target, and names the link in M3-ALIAS-00", () => {
    const branchy = (name: string) => `export function ${name}(a: number, b: number) {\n  if (a > 1) {\n    for (let i = 0; i < b; i++) {\n      if (i % 2) { a += i; } else { a -= 1; }\n    }\n    return a * 2;\n  }\n  return a;\n}\n`;
    const deep = Array.from({ length: 30 }, (_, i) => `export function outsideMarkerQ7${i}(a: number[]) {\n  for (const x of a) {\n    if (x) {\n      for (const y of a) {\n        if (y) {\n          while (x > y) {\n            if (x) { return 1; }\n          }\n        }\n      }\n    }\n  }\n  return 0;\n}\n`).join("");
    const outside = mkdtempSync(join(tmpdir(), "harvey-hotspot-outside-"));
    const target = mkdtempSync(join(tmpdir(), "harvey-hotspot-link-"));
    const cache = mkdtempSync(join(tmpdir(), "harvey-hotspot-link-cache-"));
    dirs.push(outside, target, cache);
    writeFileSync(join(outside, "marker.ts"), deep);
    mkdirSync(join(target, "src"));
    for (const name of ["app", "one", "two"]) writeFileSync(join(target, "src", `${name}.ts`), branchy(name));
    const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", ...args], { cwd: target, stdio: "ignore" });
    git("init", "-q");
    git("add", ".");
    git("commit", "-qm", "one");
    for (const name of ["app", "one", "two"]) writeFileSync(join(target, "src", `${name}.ts`), `${branchy(name)}// edited\n`);
    git("add", ".");
    git("commit", "-qm", "two");
    rmSync(join(target, "src", "app.ts"));
    symlinkSync(join(outside, "marker.ts"), join(target, "src", "app.ts"));
    const outPath = join(cache, "M3.json");
    execFileSync("node_modules/.bin/tsx", [CLI, target, "--out", outPath, "--history-cache", cache], { cwd: REPO_ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    const artifactText = readFileSync(outPath, "utf8");
    const artifact = JSON.parse(artifactText) as M3Artifact & { hotspots: Array<{ file_path: string }> };
    expect(artifact.hotspots.map((row) => row.file_path).sort()).toEqual(["src/one.ts", "src/two.ts"]);
    const rows = artifact.findings.filter((finding) => finding.id === "M3-ALIAS-00");
    expect(rows).toHaveLength(1);
    expect(rows[0]!.evidence).toContain("src/app.ts (symbolic link resolves outside the scanned tree)");
    expect(artifactText).not.toContain(outside);
  });

  // GitLab #2259, 362-S1-1 and 362-S1-2: through the real Vitals, outside content must not be scored under an in-target name by
  // any of the shapes that reached it: a committed link under node_modules (which the copy skips), a path beneath an in-target
  // directory link whose target holds a link out, and an absolute link whose text goes through a directory link and `..`.
  it.skipIf(!realVitals)("scores no outside content through node_modules, an in-target directory link or a `..` link, and names each", () => {
    const branchy = (name: string) => `export function ${name}(a: number, b: number) {\n  if (a > 1) {\n    for (let i = 0; i < b; i++) {\n      if (i % 2) { a += i; } else { a -= 1; }\n    }\n    return a * 2;\n  }\n  return a;\n}\n`;
    const deep = Array.from({ length: 30 }, (_, i) => `export function outsideMarkerQ7${i}(a: number[]) {\n  for (const x of a) {\n    if (x) {\n      for (const y of a) {\n        if (y) {\n          while (x > y) {\n            if (x) { return 1; }\n          }\n        }\n      }\n    }\n  }\n  return 0;\n}\n`).join("");
    const outside = mkdtempSync(join(tmpdir(), "harvey-hotspot-outside-"));
    const target = mkdtempSync(join(tmpdir(), "harvey-hotspot-seal-"));
    const cache = mkdtempSync(join(tmpdir(), "harvey-hotspot-seal-cache-"));
    dirs.push(outside, target, cache);
    writeFileSync(join(outside, "marker.ts"), deep);
    writeFileSync(join(outside, "marker2.ts"), `${deep}// second\n`);
    mkdirSync(join(outside, "odir"));
    mkdirSync(join(target, "src", "indir"), { recursive: true });
    mkdirSync(join(target, "lib"));
    mkdirSync(join(target, "node_modules", "pkg"), { recursive: true });
    const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", ...args], { cwd: target, stdio: "ignore" });
    git("init", "-q");
    // Two commits per path, so each passes Vitals' churn gate; the links change target between them.
    for (const [round, marker] of [[1, "marker.ts"], [2, "marker2.ts"]] as const) {
      for (const name of ["one", "two", "abslex"]) writeFileSync(join(target, "src", `${name}.ts`), `${branchy(name)}// round ${round}\n`);
      writeFileSync(join(target, "src", "indir", "out.ts"), `${branchy("indir")}// round ${round}\n`);
      for (const link of [join(target, "lib", "out.ts"), join(target, "node_modules", "pkg", "evil.ts")]) {
        rmSync(link, { force: true });
        symlinkSync(join(outside, marker), link);
      }
      git("add", "-f", ".");
      git("commit", "-qm", `round ${round}`);
    }
    rmSync(join(target, "src", "indir"), { recursive: true });
    symlinkSync(join(target, "lib"), join(target, "src", "indir"));
    symlinkSync(join(outside, "odir"), join(target, "src", "olnk"));
    rmSync(join(target, "src", "abslex.ts"));
    symlinkSync(`${target}/src/olnk/../marker.ts`, join(target, "src", "abslex.ts"));
    const outPath = join(cache, "M3.json");
    execFileSync("node_modules/.bin/tsx", [CLI, target, "--out", outPath, "--history-cache", cache], { cwd: REPO_ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    const artifactText = readFileSync(outPath, "utf8");
    const artifact = JSON.parse(artifactText) as M3Artifact & { hotspots: Array<{ file_path: string; complexity?: number }> };
    expect(artifact.hotspots.map((row) => row.file_path).sort()).toEqual(["src/one.ts", "src/two.ts"]);
    const evidence = artifact.findings.filter((finding) => finding.id === "M3-ALIAS-00").map((finding) => finding.evidence).join("\n");
    for (const path of ["lib/out.ts", "node_modules/pkg/evil.ts", "src/abslex.ts"]) expect(evidence, path).toContain(`${path} (symbolic link resolves outside the scanned tree)`);
    expect(artifactText).not.toContain(outside);
  });

  // GitLab #2259: the reduced tier (no Vitals installed: an empty HOME here) already refused to read a tracked link out
  // of the target, but dropped it without a word. It is named in M3-ALIAS-00 like the Vitals tier names it.
  it("names a tracked link out of the target in M3-ALIAS-00 in the reduced tier", () => {
    const branchy = (name: string) => `export function ${name}(a: number, b: number) {\n  if (a > 1) {\n    for (let i = 0; i < b; i++) {\n      if (i % 2) { a += i; } else { a -= 1; }\n    }\n    return a * 2;\n  }\n  return a;\n}\n`;
    const outside = mkdtempSync(join(tmpdir(), "harvey-hotspot-reduced-outside-"));
    const target = mkdtempSync(join(tmpdir(), "harvey-hotspot-reduced-link-"));
    const cache = mkdtempSync(join(tmpdir(), "harvey-hotspot-reduced-cache-"));
    const home = mkdtempSync(join(tmpdir(), "harvey-hotspot-reduced-home-"));
    dirs.push(outside, target, cache, home);
    writeFileSync(join(outside, "marker.ts"), branchy("outsideMarkerQ7"));
    mkdirSync(join(target, "src"));
    for (const name of ["app", "one"]) writeFileSync(join(target, "src", `${name}.ts`), branchy(name));
    const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", ...args], { cwd: target, stdio: "ignore" });
    git("init", "-q");
    git("add", ".");
    git("commit", "-qm", "one");
    for (const name of ["app", "one"]) writeFileSync(join(target, "src", `${name}.ts`), `${branchy(name)}// edited\n`);
    git("add", ".");
    git("commit", "-qm", "two");
    rmSync(join(target, "src", "app.ts"));
    symlinkSync(join(outside, "marker.ts"), join(target, "src", "app.ts"));
    const outPath = join(cache, "M3.json");
    const stdout = execFileSync("node_modules/.bin/tsx", [CLI, target, "--out", outPath, "--history-cache", cache], { cwd: REPO_ROOT, encoding: "utf8", env: { ...process.env, HOME: home }, stdio: ["ignore", "pipe", "pipe"] });
    expect(stdout).toContain("M3 REDUCED TIER");
    expect(stdout).toContain("Coverage — symbolic link outside the scanned tree not assessed");
    expect(stdout).toMatch(/src\/one\.ts/);
    // GitLab #2320: the reduced tier marks current health not-assessed by design; that must not drop the requested export.
    expect(stdout).not.toContain("M3 EMPTY CAPTURE");
    expect(existsSync(outPath), "--out artifact written on the reduced tier").toBe(true);
    const artifact = JSON.parse(readFileSync(outPath, "utf8")) as M3Artifact & { reduced?: boolean; partialReason?: string; hotspots: Array<{ file_path: string }> };
    expect(artifact.reduced).toBe(true);
    expect(artifact.partialReason).toContain("reduced M3 tier");
    expect(artifact.hotspots.map((row) => row.file_path)).toContain("src/one.ts");
    expect(artifact.availability.currentHealth).toMatchObject({ status: "not-assessed", reason: "the reduced tier does not compute Vitals file health" });
    expect(artifact.findings.find((finding) => finding.id === "M3-AVAILABILITY-00")?.evidence).toContain("Current health: not-assessed");
    expect(artifact.findings.filter((finding) => finding.id === "M3-ALIAS-00").map((finding) => finding.evidence).join("\n")).toContain("src/app.ts (symbolic link resolves outside the scanned tree)");
  });

  it("fails cache writability preflight before invoking the Vitals report", () => {
    const { target, bin, cache } = setup();
    const marker = join(bin, "report-ran.marker");
    chmodSync(cache, 0o555);
    expect(() => execFileSync("node_modules/.bin/tsx", [CLI, target, "--out", join(target, "M3.json"), "--history-cache", cache], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}` },
      stdio: ["ignore", "pipe", "pipe"],
    })).toThrow(/cache preflight|permission denied|EACCES/i);
    expect(existsSync(marker)).toBe(false);
  });
});

// GitLab #2321: `python3 -c` puts the working directory first on the import path, and the coupling and history-schema
// helpers ran in the scratch copy of the client's checkout (the history helpers in whatever directory the CLI was
// started from), so a client `json.py` or `uuid.py` ran with the operator's environment. Measured on main 83c9416e1
// through this CLI: json.py and uuid.py ran and saw a fake credential, and the scan exited 0. Each planted file here only
// appends its own name to a marker file. The Vitals stand-in is a plugin install under a scratch HOME, and its modules
// record, for every Python child that imports them, whether it ran isolated, its working directory and its environment.
describe("hotspot-scan runs every Python child isolated from the client's checkout (GitLab #2321)", () => {
  const PLANTED = ["json", "uuid", "sqlite3", "sitecustomize"];
  const PROBE = `import os, sys
def record(module):
    line = repr({"module": module, "argv": sys.argv[1:], "isolated": sys.flags.isolated, "cwd": os.getcwd(), "env": sorted(os.environ)})
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "children.log"), "a") as log:
        log.write(line + "\\n")
`;
  const PLUGIN: Record<string, string> = {
    "probe.py": PROBE,
    "vitals_cli.py": `#!/usr/bin/env python3
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import json, uuid, probe
probe.record("vitals_cli")
if sys.argv[1:2] == ["version"]:
    print("Vitals v0.2.0")
    sys.exit(0)
print(json.dumps(json.loads(${JSON.stringify(ONE_HOTSPOT_REPORT)})))
`,
    "git_analysis.py": `import os, subprocess, json, probe
probe.record("git_analysis")
def get_repo_root(path):
    result = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=path, capture_output=True, text=True)
    return result.stdout.strip() if result.returncode == 0 else None
def get_co_change_coupling(root, days, min_support, scope_path):
    return []
def is_source_file(path):
    return path.endswith(".ts")
`,
    "db.py": `import sqlite3, uuid, probe
probe.record("db")
def init_db(path):
    c = sqlite3.connect(path)
    c.execute("create table if not exists health_snapshots (snapshot_id integer primary key, timestamp real, scope text)")
    c.execute("create table if not exists file_snapshots (snapshot_id integer, file_path text)")
    c.commit()
    c.close()
`,
  };
  const ALLOWED_ENV = new Set(["PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR"]);
  const TOKEN = "fake-engagement-credential-2321";

  const plant = (withGit: boolean) => {
    const root = mkdtempSync(join(tmpdir(), "harvey-2321-"));
    dirs.push(root);
    const [target, markers, cache, home, outside] = ["target", "markers", "cache", "home", "outside"].map((name) => join(root, name)) as [string, string, string, string, string];
    const scripts = join(home, ".claude", "plugins", "marketplaces", "vitals", "scripts");
    for (const dir of [join(target, "src"), markers, cache, scripts, outside]) mkdirSync(dir, { recursive: true });
    for (const [name, text] of Object.entries(PLUGIN)) writeFileSync(join(scripts, name), text);
    chmodSync(join(scripts, "vitals_cli.py"), 0o755);
    const ran = join(markers, "ran");
    for (const module of PLANTED) writeFileSync(join(target, `${module}.py`), `open(${JSON.stringify(ran)}, "a").write(${JSON.stringify(`${module}\n`)})\n`);
    writeFileSync(join(target, "src", "a.ts"), "export const a = 1;\n");
    if (withGit) {
      const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", ...args], { cwd: target, stdio: "ignore" });
      git("init", "-q");
      git("add", ".");
      git("commit", "-qm", "planted");
      // A prior client history, so the backup and prior-history helpers run too.
      mkdirSync(join(target, ".vitals"));
      execFileSync("python3", ["-I", "-c", "import sqlite3,sys,time; c=sqlite3.connect(sys.argv[1]); c.execute('create table health_snapshots (snapshot_id integer primary key, timestamp real, scope text)'); c.execute('create table file_snapshots (snapshot_id integer, file_path text)'); c.execute('insert into health_snapshots values (1, ?, null)', (time.time()-86400,)); c.execute(\"insert into file_snapshots values (1, 'src/a.ts')\"); c.commit(); c.close()", join(target, ".vitals", "store.db")]);
    } else {
      // A file link out of a non-Git target: Vitals' own is_source_file decides whether it is named (vitalsReadSet).
      writeFileSync(join(outside, "out.ts"), "export const out = 1;\n");
      symlinkSync(join(outside, "out.ts"), join(target, "src", "out.ts"));
    }
    // No vitals_cli.py on PATH, so the scratch HOME's plugin install is the one the CLI finds.
    const path = (process.env.PATH ?? "").split(delimiter).filter((dir) => dir && !existsSync(join(dir, "vitals_cli.py"))).join(delimiter);
    // Started from inside the client's checkout, with a relative PYTHONPATH and a fake credential in the environment.
    const run = spawnSync(join(REPO_ROOT, "node_modules", ".bin", "tsx"), [CLI, target, "--out", join(cache, "M3.json"), "--history-cache", cache], {
      cwd: target,
      encoding: "utf8",
      env: { ...process.env, HOME: home, PATH: path, PYTHONPATH: ".", HARVEY_FAKE_ENGAGEMENT_TOKEN: TOKEN },
    });
    const children = existsSync(join(scripts, "children.log"))
      ? readFileSync(join(scripts, "children.log"), "utf8").trim().split("\n").map((line) => JSON.parse(line.replaceAll("'", '"')) as { module: string; argv: string[]; isolated: number; cwd: string; env: string[] })
      : [];
    // Compared with each child's os.getcwd(), which is the resolved path (macOS: /var is /private/var).
    return { run, ran, target: realpathSync.native(target), cache, children };
  };

  const expectIsolated = (children: ReturnType<typeof plant>["children"], target: string) => {
    for (const child of children) {
      expect(child.isolated, JSON.stringify(child)).toBe(1);
      // macOS adds __CF_USER_TEXT_ENCODING to every process it starts; it carries no parent value.
      expect(child.env.filter((name) => !ALLOWED_ENV.has(name) && name !== "__CF_USER_TEXT_ENCODING"), JSON.stringify(child)).toEqual([]);
      expect(child.cwd.startsWith(target), JSON.stringify(child)).toBe(false);
      // Only the report reads its target from the working directory (#624); every other child runs in the root.
      if (!(child.module === "vitals_cli" && child.argv[0] === "report")) expect(child.cwd, JSON.stringify(child)).toBe("/");
    }
  };

  it("runs no planted json.py, uuid.py, sqlite3.py or sitecustomize.py in a Git checkout, and every child is isolated", () => {
    const { run, ran, target, cache, children } = plant(true);
    expect(existsSync(ran) ? readFileSync(ran, "utf8") : "", "planted modules that ran").toBe("");
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toContain("history usable (client-checkout)");
    const artifact = JSON.parse(readFileSync(join(cache, "M3.json"), "utf8")) as M3Artifact & { hotspots: Array<{ file_path: string }> };
    expect(artifact.hotspots.map((row) => row.file_path)).toEqual(["src/a.ts"]);
    // The coupling helper ran and answered: its pre-cap total is in the scope row, not an "unavailable" reason.
    expect(artifact.findings.find((finding) => finding.id === "M3-SCOPE-00")?.evidence).toContain("all 0 coupled file pairs");
    expect(children.map((child) => child.module).sort()).toEqual(["db", "git_analysis", "vitals_cli", "vitals_cli"]);
    expectIsolated(children, target);
    expect(children.find((child) => child.argv[0] === "report")?.cwd).toMatch(/harvey-vitals-[^/]+\/checkout$/);
  });

  it("runs no planted module when Vitals' own read set is asked about a link in a non-Git target", () => {
    const { run, ran, target, cache, children } = plant(false);
    expect(existsSync(ran) ? readFileSync(ran, "utf8") : "", "planted modules that ran").toBe("");
    expect(run.status, run.stderr).toBe(0);
    // vitalsReadSet answered: the link to a .ts file outside the target is named.
    const artifact = JSON.parse(readFileSync(join(cache, "M3.json"), "utf8")) as M3Artifact;
    expect(artifact.findings.find((finding) => finding.id === "M3-ALIAS-00")?.evidence).toContain("src/out.ts (symbolic link resolves outside the scanned tree)");
    expect(children.filter((child) => child.module === "git_analysis").length).toBeGreaterThanOrEqual(2);
    expectIsolated(children, target);
  });
});
