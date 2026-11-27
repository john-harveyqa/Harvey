// #624: vitals resolves its git root and its `.vitals` provenance DB relative to CWD. hotspot-scan
// passed the target as a positional path but ran vitals in the Harvey worktree's CWD, so vitals
// analyzed the wrong tree — misreported as "plugin unavailable". This drives the real CLI with a
// fake `vitals_cli.py` on PATH that emits a report ONLY when a marker file is visible in its CWD; it
// succeeds only if the CLI runs vitals with cwd set to the target. (Real vitals does NOT require a
// pre-captured `.vitals` store — `report` computes churn×complexity from git — but the CWD-relative
// marker is a faithful stand-in for proving the CLI runs vitals from the target directory.)
// The fake also answers the `version` subcommand (#808) so the CLI's version assertion passes.

import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(REPO_ROOT, "src", "cli", "hotspot-scan.ts");
type M3Artifact = {
  historyBinding: { cacheKey: string; toolVersion: string; sourceDirty: boolean; windows: Record<string, number>; history: { status: string } };
  availability: { currentHealth: Record<string, unknown>; historyTrend: Record<string, unknown> };
  findings: Array<{ id: string; evidence: string }>;
};

// A stand-in for vitals_cli.py: it reports the expected version, then emits a valid (empty) report
// only when the target's marker file is present in the process CWD — proving the CLI runs vitals
// with cwd set to the target.
const FAKE_VITALS = `#!/bin/bash
if [ "$1" = "version" ]; then echo "Vitals v0.2.0"; exit 0; fi
if [ -f "target.marker" ]; then
  echo '{"hotspots":[],"coupling":[],"knowledge_risk":[]}'
  exit 0
fi
echo "No source files found. Check that the path contains code files." >&2
exit 1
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
const FAKE_VITALS_UNRANKED = `#!/bin/bash
if [ "$1" = "version" ]; then echo "Vitals v0.2.0"; exit 0; fi
cat <<'JSON'
{
  "mode": "complexity-only",
  "hotspots": [
    { "file_path": "z.ts", "health": 5, "role": "core", "centrality": 0, "churn_data": {"changes":0,"lines_added":0,"lines_removed":0,"author_count":0,"last_change":""}, "churn_label": "LOW", "complexity_score": 12, "coupling_strength": 0, "changes": 0, "risk_score": 0 },
    { "file_path": "a.ts", "health": 5, "role": "core", "centrality": 0, "churn_data": {"changes":0,"lines_added":0,"lines_removed":0,"author_count":0,"last_change":""}, "churn_label": "LOW", "complexity_score": 3, "coupling_strength": 0, "changes": 0, "risk_score": 0 }
  ],
  "coupling": [],
  "knowledge_risk": []
}
JSON
`;

const FAKE_VITALS_HISTORY = `#!/bin/bash
if [ "$1" = "version" ]; then echo "Vitals v0.2.0"; exit 0; fi
if [ -n "$VITALS_REPORT_MARKER" ]; then touch "$VITALS_REPORT_MARKER"; fi
if [ -f ".emit-empty" ]; then
  python3 -c 'import sqlite3; c=sqlite3.connect(".vitals/store.db"); c.execute("create table if not exists failed_capture(value text)"); c.commit(); c.close()'
  echo '{"mode":"full","hotspots":[],"coupling":[],"knowledge_risk":[],"provenance":{"has_data":false},"trends":null,"file_health":{},"files_analyzed":0}'
  exit 0
fi
if [ -f ".vitals/store.db" ] && python3 -c 'import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); raise SystemExit(0 if c.execute("select count(*) from sqlite_master where name=\\"old_history\\"").fetchone()[0] else 1)' .vitals/store.db; then
  trends=',"trends":{"previous_overall":7,"previous_timestamp":1,"days_since":3,"overall_delta":-1,"degrading":[{"file_path":"src/a.ts","previous":8,"current":6,"delta":-2}],"improving":[]}'
else
  trends=',"trends":null'
fi
python3 -c 'import sqlite3; c=sqlite3.connect(".vitals/store.db"); c.execute("create table if not exists advanced(value text)"); c.execute("insert into advanced values (\\"new-history\\")"); c.commit(); c.close()'
echo '{"mode":"full","hotspots":[{"file_path":"src/a.ts","health":6,"role":"core","centrality":0,"churn_data":{"changes":3,"lines_added":1,"lines_removed":1,"author_count":1,"last_change":"2026-09-20"},"churn_label":"HIGH","complexity_score":5,"coupling_strength":0,"changes":3,"risk_score":12}],"coupling":[],"knowledge_risk":[],"provenance":{"has_data":false},"overall_health":6,"file_health":{"src/a.ts":6},"files_analyzed":1'$trends'}'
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
    const stdout = run();
    expect(stdout).toContain("Vitals history cache: retained");
    expect(stdout).toContain("M3 EMPTY CAPTURE");
    expect(stdout).toContain("currentHealth=failed/0");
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
        expect(rows[0]!.evidence).toContain("locked/ (a directory the audit was not permitted to list or search");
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
    // MEASURED 2026-11-27: the reduced tier marks current health not-assessed, so usableCapture is false and `--out` is not
    // written ("M3 EMPTY CAPTURE", for every row alike, as before this change); the row is read from the console.
    expect(stdout).toContain("Coverage — symbolic link outside the scanned tree not assessed");
    expect(stdout).toMatch(/src\/one\.ts/);
  });

  it("fails cache writability preflight before invoking the Vitals report", () => {
    const { target, bin, cache } = setup();
    const marker = join(target, "report-ran.marker");
    chmodSync(cache, 0o555);
    expect(() => execFileSync("node_modules/.bin/tsx", [CLI, target, "--out", join(target, "M3.json"), "--history-cache", cache], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}`, VITALS_REPORT_MARKER: marker },
      stdio: ["ignore", "pipe", "pipe"],
    })).toThrow(/cache preflight|permission denied|EACCES/i);
    expect(existsSync(marker)).toBe(false);
  });
});
