import { spawn, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { runAudit, type RunContext } from "./audit-runner.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { readNamesSafe } from "./fs-walk.js";
import type { ReportMeta } from "./findings.js";
import { renderReport } from "../report-template/render.mjs";
import { buildPacket, extractM6Brief, notRegularFileFinding, renderPacket, parseUnreadableList, parseUnreadableSidecar, scopePacketFiles } from "./simplify-scan.js";

const BRIEF = `# quality-extras

## SLOP / DEAD CODE (M5) — flag for deletion or inlining

- NARRATING COMMENTS — restate WHAT the next line does.

## SIMPLIFICATION / REUSE (M6) — flag for replacement

- HAND-ROLLED PRIMITIVES — a bespoke debounce/UUID → name the standard replacement.
- OVER-ABSTRACTION — an interface with a single implementation.

## SUPPORTABILITY / MAINTENANCE SIGNALS

- BUS-FACTOR RISK — a complex module with no tests.

## FALSE POSITIVES (don't flag)

- An abstraction mandated by a framework/library contract (not gratuitous).
- A re-implementation chosen deliberately to drop a heavy dependency.
`;

describe("extractM6Brief", () => {
  it("carries the M6 rubric and drops the other modules' sections", () => {
    const brief = extractM6Brief(BRIEF);
    expect(brief).toContain("HAND-ROLLED PRIMITIVES");
    expect(brief).toContain("OVER-ABSTRACTION");
    // M5/M8/supportability sections would dilute an M6-scoped pass.
    expect(brief).not.toContain("NARRATING COMMENTS");
    expect(brief).not.toContain("BUS-FACTOR RISK");
  });

  it("keeps the FALSE POSITIVES section — it is what makes the pass reason about WHY", () => {
    // The eval's two negatives (a deliberate dep-drop, a framework-mandated shape) are only
    // sparable if the reviewer has this section. A packet without it invites shape-matching.
    const brief = extractM6Brief(BRIEF);
    expect(brief).toContain("mandated by a framework/library contract");
    expect(brief).toContain("drop a heavy dependency");
  });

  it("refuses to build a brief with no M6 section rather than shipping an empty rubric", () => {
    expect(() => extractM6Brief("# quality-extras\n\n## SLOP\n\n- things\n")).toThrow(/SIMPLIFICATION/);
  });

  it("refuses when FALSE POSITIVES is missing — a rubric with no negative class is the failure mode", () => {
    const noFp = "## SIMPLIFICATION / REUSE (M6)\n\n- HAND-ROLLED PRIMITIVES\n";
    expect(() => extractM6Brief(noFp)).toThrow(/FALSE POSITIVES/);
  });
});

describe("renderPacket", () => {
  const packet = buildPacket(BRIEF, process.cwd(), [`${process.cwd()}/package.json`]);

  it("includes the target source under review", () => {
    const out = renderPacket(packet);
    expect(out).toContain("package.json");
    expect(out).toContain("simplify-scan"); // the file's actual content made it in
  });

  it("instructs the reviewer to reason about WHY, not to pattern-match on shape", () => {
    expect(renderPacket(packet)).toMatch(/reason about WHY/i);
  });

  it("tells the reviewer its verdict is an opinion needing human review, per §5", () => {
    const out = renderPacket(packet);
    expect(out).toMatch(/opinion, not a fact/i);
    expect(out).toMatch(/human review/i);
  });
});

describe("renderPacket two-reviewer protocol (#813)", () => {
  const packet = buildPacket(BRIEF, process.cwd(), [`${process.cwd()}/package.json`]);
  const out = renderPacket(packet);

  it("tells the reviewer it is one of two independent passes and forbids consulting the other", () => {
    expect(out).toMatch(/ONE OF TWO independent reviewers/);
    expect(out).toMatch(/do not consult/i);
  });

  it("routes splits to a human adjudicator, never straight into a report", () => {
    expect(out).toMatch(/human adjudicator/);
    expect(out).toMatch(/never goes\s+straight into a report/);
  });

  it("carries the machine-readable verdict template, pre-filled with this packet's target", () => {
    expect(out).toContain("## Verdict format — two-reviewer protocol (#813)");
    expect(out).toContain('"verdict": "flag | spare"');
    expect(out).toContain(`"target": "${process.cwd()}"`);
    // Comparison is mechanical — the packet names the tool that computes agreement.
    expect(out).toContain("src/cli/m6-agreement.ts");
  });

  it("requires every packet file to appear in the verdict block — no silent default to spare", () => {
    expect(out).toMatch(/exactly once/);
    expect(out).toMatch(/does not default to "spare"/);
  });
});

describe("buildPacket dependency manifest (#396)", () => {
  const cwd = process.cwd();
  const sourcePaths = [`${cwd}/package.json`]; // stands in for a source file under review

  it("includes the manifest's own section, ahead of the source files", () => {
    const packet = buildPacket(BRIEF, cwd, sourcePaths, [], [`${cwd}/package.json`]);
    expect(packet.manifests).toEqual([{ path: "package.json", text: expect.any(String) }]);
    const out = renderPacket(packet);
    expect(out).toContain("## Dependency manifest");
    expect(out).toContain('"devDependencies"'); // the target's actual manifest content made it in
    // The manifest section must precede the source-under-review section.
    expect(out.indexOf("## Dependency manifest")).toBeLessThan(out.indexOf("## The source under review"));
  });

  it("names a dependency that is actually installed, so the reviewer can apply the class", () => {
    const packet = buildPacket(BRIEF, cwd, sourcePaths, [], [`${cwd}/package.json`]);
    // vitest is a real devDependency of this repo — proves the manifest's real content is present,
    // not just a placeholder section heading.
    expect(renderPacket(packet)).toContain("vitest");
  });

  it("fails loud — not silently — when the target has no package.json", () => {
    const packet = buildPacket(BRIEF, cwd, sourcePaths, [], []);
    expect(packet.manifests).toEqual([]);
    const out = renderPacket(packet);
    expect(out).toContain("## Dependency manifest");
    expect(out).toMatch(/no package\.json was found/i);
    expect(out).toMatch(/unverifiable/i);
  });
});

describe("buildPacket hotspot ordering (#442)", () => {
  const cwd = process.cwd();
  const paths = [`${cwd}/package.json`, `${cwd}/tsconfig.json`];

  it("leads with the hottest file and annotates its rank when hotspots are supplied", () => {
    // tsconfig.json is listed second but ranked hottest — it must come first, tagged #1.
    const packet = buildPacket(BRIEF, cwd, paths, ["tsconfig.json", "package.json"]);
    expect(packet.hotspotRanked).toBe(true);
    expect(packet.files[0]?.path).toBe("tsconfig.json");
    expect(packet.files[0]?.hotspotRank).toBe(1);
    const out = renderPacket(packet);
    expect(out).toContain("### [hotspot #1] tsconfig.json");
    expect(out).toMatch(/ordered by M3 hotspot rank/i);
  });

  it("leaves order untouched and adds no hotspot note when none are supplied", () => {
    const packet = buildPacket(BRIEF, cwd, paths);
    expect(packet.hotspotRanked).toBe(false);
    expect(packet.files[0]?.path).toBe("package.json");
    expect(renderPacket(packet)).not.toMatch(/hotspot/i);
  });

  it("ranks known hotspots ahead of files absent from the list", () => {
    // Only package.json is a hotspot; tsconfig.json (not listed) sorts after it.
    const packet = buildPacket(BRIEF, cwd, paths, ["package.json"]);
    expect(packet.files[0]?.path).toBe("package.json");
    expect(packet.files[0]?.hotspotRank).toBe(1);
    expect(packet.files[1]?.hotspotRank).toBeUndefined();
  });
});

// #1083: --hotspots scoping was disclosed only on stderr (src/cli/simplify-scan.ts console.error),
// which does not travel with --out packet.md — a reviewer reading only the artifact never saw that
// most of the tree was excluded from this pass.
describe("renderPacket scope disclosure (#1083)", () => {
  const cwd = process.cwd();
  const paths = [`${cwd}/package.json`];

  it("discloses IN THE ARTIFACT when the packet is a subset of the target's source files", () => {
    const packet = buildPacket(BRIEF, cwd, paths, ["package.json"], [], 21386);
    const out = renderPacket(packet);
    expect(out).toMatch(/SCOPED REVIEW/);
    expect(out).toContain("1 of 21386 source file(s)");
    expect(out).toContain("21385 file(s) are NOT included here and are UNREVIEWED");
  });

  it("adds no scope disclosure when the packet covers every source file (no scoping happened)", () => {
    const packet = buildPacket(BRIEF, cwd, paths, [], [], paths.length);
    expect(renderPacket(packet)).not.toMatch(/SCOPED REVIEW/);
  });

  it("defaults totalSourceFiles to the packet's own file count when the caller doesn't pass it (back-compat)", () => {
    const packet = buildPacket(BRIEF, cwd, paths);
    expect(packet.totalSourceFiles).toBe(paths.length);
    expect(renderPacket(packet)).not.toMatch(/SCOPED REVIEW/);
  });
});

describe("scopePacketFiles (#621 — --hotspots bounds the packet on a monorepo)", () => {
  const dir = "/repo";
  const all = ["/repo/apps/main/a.ts", "/repo/apps/main/b.ts", "/repo/packages/x/c.ts"];

  it("keeps only files whose target-relative path is in the hotspot list", () => {
    const scoped = scopePacketFiles(all, dir, ["apps/main/a.ts", "packages/x/c.ts"]);
    expect(scoped).toEqual(["/repo/apps/main/a.ts", "/repo/packages/x/c.ts"]);
  });

  it("returns every file when no hotspots are supplied (single-target behaviour)", () => {
    expect(scopePacketFiles(all, dir, [])).toEqual(all);
  });

  it("drops files not in the hotspot list — the whole-tree packet cannot leak back in", () => {
    const scoped = scopePacketFiles(all, dir, ["apps/main/a.ts"]);
    expect(scoped).toEqual(["/repo/apps/main/a.ts"]);
    expect(scoped).not.toContain("/repo/apps/main/b.ts");
  });
});

describe("renderPacket names the folders the audit could not list (GitLab #2571)", () => {
  const empty = (unreadable: string[]) => renderPacket(buildPacket(BRIEF, "/nonexistent-target", [], [], [], 0, unreadable));

  it("says NOT REVIEWED in the artifact, naming every folder", () => {
    const packet = empty(["locked/", "a/b/"]);
    expect(packet).toContain("**NOT REVIEWED**");
    expect(packet).toContain("locked/, a/b/");
  });

  it("names a file the audit could not read as a file, not as a folder", () => {
    const packet = empty(["src/b.ts"]);
    expect(packet).toContain("**NOT REVIEWED**");
    expect(packet).toContain("read 1 file under the target (src/b.ts)");
    const note = packet.split("\n").find((line) => line.startsWith("**NOT REVIEWED**")) ?? "";
    expect(note).not.toContain("folder");
  });

  it("adds no note when every folder was listed", () => {
    expect(empty([])).not.toContain("NOT REVIEWED");
  });
});

describe("parseUnreadableSidecar (479-R2-1)", () => {
  it("reads the object form", () => {
    expect(parseUnreadableSidecar({ unreadable: ["locked/"], notRegular: ["src/p.ts"], outsideTarget: ["linked/", "src/leak.js"] })).toEqual({ unreadable: ["locked/"], notRegular: ["src/p.ts"], outsideTarget: ["linked/", "src/leak.js"], unresolved: [] });
    expect(parseUnreadableSidecar({ unreadable: [], notRegular: [], outsideTarget: [] })).toEqual({ unreadable: [], notRegular: [], outsideTarget: [], unresolved: [] });
  });

  // GitLab #2596: a sidecar written before the links out of the target were listed has no such field.
  // GitLab #2923: a sidecar written before the unresolved links were listed has no such field.
  it("reads a sidecar with no unresolved field as no unresolved link, and refuses one that is not a list of strings", () => {
    expect(parseUnreadableSidecar({ unreadable: [], notRegular: [], outsideTarget: [] })?.unresolved).toEqual([]);
    expect(parseUnreadableSidecar({ unreadable: [], notRegular: [], unresolved: ["src/c.ts"] })?.unresolved).toEqual(["src/c.ts"]);
    expect(parseUnreadableSidecar({ unreadable: [], notRegular: [], unresolved: "src/c.ts" })).toBeUndefined();
  });

  it("reads a sidecar with no outsideTarget field as no link out of the target", () => {
    expect(parseUnreadableSidecar({ unreadable: ["locked/"], notRegular: ["src/p.ts"] })).toEqual({ unreadable: ["locked/"], notRegular: ["src/p.ts"], outsideTarget: [], unresolved: [] });
  });

  it("reads a sidecar from an older run, a bare array, as unreadable paths with no non-regular files", () => {
    expect(parseUnreadableSidecar(["locked/", "src/b.ts"])).toEqual({ unreadable: ["locked/", "src/b.ts"], notRegular: [], outsideTarget: [], unresolved: [] });
    expect(parseUnreadableSidecar([])).toEqual({ unreadable: [], notRegular: [], outsideTarget: [], unresolved: [] });
  });

  it("is undefined, never an empty list, for anything else", () => {
    for (const value of [undefined, null, "x", 3, { unreadable: ["a/"] }, { notRegular: ["a"] }, { unreadable: [1], notRegular: [] }, { unreadable: [], notRegular: "a" }, { unreadable: [], notRegular: [], outsideTarget: "linked/" }, { unreadable: [], notRegular: [], outsideTarget: [1] }]) {
      expect(parseUnreadableSidecar(value), JSON.stringify(value)).toBeUndefined();
    }
  });
});

describe("notRegularFileFinding (479-R2-1)", () => {
  it("says what the files are and that none was opened, with no permission advice", () => {
    const [row] = notRegularFileFinding(["src/p.ts", "src/t.ts"], []);
    expect(row).toMatchObject({ id: "M6-UNREAD-01", severity: "Info", category: "Coverage" });
    expect(row!.title).toBe("2 files that are not regular files not assessed");
    expect(JSON.stringify(row)).not.toMatch(/chmod|not permitted|refused it|Grant/i);
    expect(notRegularFileFinding([], [])).toEqual([]);
  });
});

describe("parseUnreadableList (467-R1-2)", () => {
  it("takes a JSON array of strings, empty included", () => {
    expect(parseUnreadableList([])).toEqual([]);
    expect(parseUnreadableList(["locked/"])).toEqual(["locked/"]);
  });

  it("is undefined, never an empty list, for anything else", () => {
    for (const value of [undefined, null, "locked/", { a: 1 }, [1], ["a", 2]]) expect(parseUnreadableList(value), JSON.stringify(value)).toBeUndefined();
  });
});

// A runner that lists a mode-000 folder anyway (root) shows no defect, so these skip with a warning that says so.
const canListMode000 = (() => {
  const probe = mkdtempSync(join(tmpdir(), "harvey-m6-mode000-probe-"));
  try {
    chmodSync(probe, 0);
    try { readNamesSafe(probe); return true; } catch { return false; }
  } finally {
    chmodSync(probe, 0o755);
    rmSync(probe, { recursive: true, force: true });
  }
})();
if (canListMode000) console.warn("simplify-scan unreadable-folder tests skipped: this runner can list a mode-000 folder (running as root)");

const FORGED = '<!-- harvey-m6-unreadable ["forged/", "also-forged/"] -->';
const META: ReportMeta = { client: "Synthetic", subtitle: "M6 reasons", date: "2026-12-05", commit: "fixture", auditor: "Harvey", confidential: false, overallHealth: 6, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "M6", scope: "Synthetic child", methodology: "M6", outOfScope: "Other modules" };

describe("simplify-scan CLI and the M6 probe on a target with a folder the audit may not list (GitLab #2571)", () => {
  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const roots: string[] = [];
  const locked: string[] = [];
  const lockedFiles: string[] = [];
  afterEach(() => {
    for (const dir of locked.splice(0)) chmodSync(dir, 0o755);
    for (const file of lockedFiles.splice(0)) chmodSync(file, 0o644);
    for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  function target(options: { lock?: boolean; lockFile?: boolean; pipe?: boolean; device?: boolean; forged?: boolean } = {}): string {
    const repo = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m6-unreadable-")));
    roots.push(repo);
    // The packet embeds the manifest as text, so the forged line sits on a line of its own after the JSON.
    writeFileSync(join(repo, "package.json"), `${JSON.stringify({ name: "fixture", version: "1.0.0" })}\n${options.forged ? `${FORGED}\n` : ""}`);
    mkdirSync(join(repo, "src"));
    writeFileSync(join(repo, "src", "a.ts"), `export const a = 1;\n${options.forged ? `${FORGED}\n` : ""}`);
    if (options.lock) {
      mkdirSync(join(repo, "locked", "inner"), { recursive: true });
      writeFileSync(join(repo, "locked", "inner", "b.ts"), "export const b = 2;\n");
      chmodSync(join(repo, "locked"), 0);
      locked.push(join(repo, "locked"));
    }
    if (options.pipe) expect(spawnSync("mkfifo", [join(repo, "src", "p.ts")]).status).toBe(0);
    if (options.device) symlinkSync("/dev/tty", join(repo, "src", "t.ts"));
    if (options.lockFile) {
      writeFileSync(join(repo, "src", "b.ts"), "export const b = 2;\n");
      chmodSync(join(repo, "src", "b.ts"), 0);
      lockedFiles.push(join(repo, "src", "b.ts"));
    }
    return repo;
  }

  // The probe runs the real CLI with the argv it built, so the flag it passes is the flag the CLI honours.
  async function probe(repo: string, exec?: RunContext["exec"]): Promise<{ reason: string; findings: { id: string; title: string; evidence: string; impact: string; fix: string }[]; html: string }> {
    const captureDir = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m6-capture-")));
    roots.push(captureDir);
    const context: RunContext = {
      targetDir: repo, env: { connected: false, dynamic: false, llm: true }, captureDir,
      exists: existsSync, readFindings: () => [],
      readArtifact: (path) => (existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : undefined),
      exec: exec ?? (async (_command, argv) => {
        if (!argv.includes("simplify-scan")) return { ok: true, output: "loaded 2 source files (1 product source, 1 test)" };
        const run = spawnSync("node_modules/.bin/tsx", ["src/cli/simplify-scan.ts", ...argv.slice(1)], { cwd: REPO_ROOT, encoding: "utf8" });
        return { ok: run.status === 0, output: run.stdout };
      }),
    };
    const runners = AUDIT_RUNNERS.map((runner) => runner.module === "M6" ? runner : {
      ...runner, run: async () => ({ kind: "not-assessed" as const, reason: "Outside this M6 fixture", provenance: "TRIED" as const, falsifier: "pnpm run-audit" }),
    });
    const delivered = await runAudit(runners, context);
    const row = delivered.recorded.find((entry) => entry.module === "M6");
    const document = assembleEngagementDocument(delivered.recorded, context.env, delivered.findings, META);
    const htmlPath = join(captureDir, "m6-report.html");
    await renderReport(document, { htmlPath });
    return { reason: String(row?.reason ?? ""), findings: delivered.findings, html: readFileSync(htmlPath, "utf8") };
  }

  it.skipIf(canListMode000)("completes, writes the folder to the sidecar, and the packet names it as not reviewed", () => {
    const repo = target({ lock: true });
    const out = join(repo, "..", `${repo.split("/").at(-1)}-packet.md`);
    const sidecar = join(repo, "..", `${repo.split("/").at(-1)}-unreadable.json`);
    roots.push(out, sidecar);
    const run = spawnSync("node_modules/.bin/tsx", ["src/cli/simplify-scan.ts", repo, "--out", out, "--unreadable-out", sidecar], { cwd: REPO_ROOT, encoding: "utf8" });
    expect(run.status, run.stderr).toBe(0);
    expect(JSON.parse(readFileSync(sidecar, "utf8"))).toMatchObject({ target: repo, unreadable: ["locked/"], notRegular: [], outsideTarget: [], unresolved: [] });
    const packet = readFileSync(out, "utf8");
    expect(packet).toContain("**NOT REVIEWED**");
    expect(packet).toContain("src/a.ts");
    expect(packet).not.toContain("inner/b.ts");
    expect(run.stderr).toContain("locked/");
  });

  it.skipIf(canListMode000)("reaches the M6 row, a not-assessed finding and the rendered report, with no machine path", async () => {
    const repo = target({ lock: true });
    const { reason, findings, html } = await probe(repo);
    expect(reason).toContain("locked/");
    // 479-R1-2: a folder is listed and has source beneath it
    expect(reason).toContain("could not list 1 folder (locked/), so the source files beneath that folder were not in the packet");
    expect(findings.some((finding) => finding.id === "M6-UNREAD-00" && finding.evidence.includes("locked/"))).toBe(true);
    expect(html).toContain("locked/");
    expect(html).toContain("the audit could not read not assessed");
    expect(html).not.toContain(repo);
  });

  // GitLab #2597: one file at mode 000 beside a readable one ended the run with an uncaught EACCES and no packet.
  it.skipIf(canListMode000)("completes on one unreadable file, leaves it out, and names it in the sidecar, the packet and stderr", () => {
    const repo = target({ lockFile: true });
    const out = join(repo, "..", `${repo.split("/").at(-1)}-packet.md`);
    const sidecar = join(repo, "..", `${repo.split("/").at(-1)}-unreadable.json`);
    roots.push(out, sidecar);
    const run = spawnSync("node_modules/.bin/tsx", ["src/cli/simplify-scan.ts", repo, "--out", out, "--unreadable-out", sidecar], { cwd: REPO_ROOT, encoding: "utf8" });
    expect(run.status, run.stderr).toBe(0);
    expect(JSON.parse(readFileSync(sidecar, "utf8"))).toMatchObject({ target: repo, unreadable: ["src/b.ts"], notRegular: [], outsideTarget: [], unresolved: [] });
    const packet = readFileSync(out, "utf8");
    expect(packet).toContain("**NOT REVIEWED**");
    expect(packet).toContain("src/b.ts");
    expect(packet).not.toContain("export const b = 2");
    expect(packet).toContain("### src/a.ts");
    // the unreadable file is not counted as a source file left out by hotspot scoping
    expect(packet).not.toContain("SCOPED REVIEW");
    expect(run.stderr).toContain("src/b.ts");
  });

  it.skipIf(canListMode000)("names an unreadable file and an unreadable folder together, each as what it is", () => {
    const repo = target({ lock: true, lockFile: true });
    const sidecar = join(repo, "..", `${repo.split("/").at(-1)}-unreadable.json`);
    roots.push(sidecar);
    const run = spawnSync("node_modules/.bin/tsx", ["src/cli/simplify-scan.ts", repo, "--unreadable-out", sidecar], { cwd: REPO_ROOT, encoding: "utf8" });
    expect(run.status, run.stderr).toBe(0);
    expect(JSON.parse(readFileSync(sidecar, "utf8"))).toMatchObject({ target: repo, unreadable: ["locked/", "src/b.ts"], notRegular: [], outsideTarget: [], unresolved: [] });
    expect(run.stdout).toContain("list 1 folder or read 1 file");
  });

  it.skipIf(canListMode000)("reaches the M6 row, a not-assessed finding and the rendered report for an unreadable file, with no machine path", async () => {
    const repo = target({ lockFile: true });
    const { reason, findings, html } = await probe(repo);
    expect(reason).toContain("src/b.ts");
    // 479-R1-2: a file is read and has nothing beneath it, so the reason must not say it was listed
    expect(reason).toContain("could not read 1 file (src/b.ts), so that file was not in the packet");
    expect(reason).not.toContain("list src/b.ts");
    expect(reason).not.toContain("beneath it");
    const row = findings.find((finding) => finding.id === "M6-UNREAD-00");
    expect(row?.evidence).toContain("src/b.ts");
    expect(html).toContain("src/b.ts");
    expect(html).toContain("the audit could not read not assessed");
    expect(html).not.toContain(repo);
  });

  it.skipIf(canListMode000)("words a folder and a file together as each, in the M6 reason", async () => {
    const repo = target({ lock: true, lockFile: true });
    const { reason } = await probe(repo);
    expect(reason).toContain("could not list 1 folder and read 1 file (locked/, src/b.ts), so the source files beneath that folder and that file were not in the packet");
  });

  it.skipIf(canListMode000)("words two files as files", async () => {
    const repo = target({ lockFile: true });
    writeFileSync(join(repo, "src", "c.ts"), "export const c = 3;\n");
    chmodSync(join(repo, "src", "c.ts"), 0);
    lockedFiles.push(join(repo, "src", "c.ts"));
    const { reason } = await probe(repo);
    expect(reason).toContain("could not read 2 files (src/b.ts, src/c.ts), so those files were not in the packet");
  });

  // 479-S1-1: the probe opened every walked file before --hotspots narrowed the packet, and opened links and pipes.
  // A link to a device and a named pipe outside the scope made the scan fail or hang where main completes.
  describe("a file the packet does not read is never opened (479-S1-1)", () => {
    async function runCapped(argv: string[], capMs: number): Promise<{ status: number | null; stderr: string; timedOut: boolean }> {
      return await new Promise((done) => {
        const child = spawn("node_modules/.bin/tsx", argv, { cwd: REPO_ROOT, detached: true, stdio: ["ignore", "ignore", "pipe"] });
        let stderr = "";
        let timedOut = false;
        child.stderr.on("data", (chunk) => { stderr += String(chunk); });
        const timer = setTimeout(() => { timedOut = true; try { process.kill(-child.pid!, "SIGKILL"); } catch { /* already gone */ } }, capMs);
        child.on("close", (status) => { clearTimeout(timer); done({ status, stderr, timedOut }); });
      });
    }
    const scoped = (repo: string): { out: string; hotspots: string } => {
      const out = join(repo, "..", `${repo.split("/").at(-1)}-scoped-packet.md`);
      const hotspots = join(repo, "..", `${repo.split("/").at(-1)}-hotspots.txt`);
      writeFileSync(hotspots, "src/a.ts\n");
      roots.push(out, hotspots);
      return { out, hotspots };
    };

    it("completes with a link to a device outside the hotspot scope, and names nothing", async () => {
      const repo = target();
      symlinkSync("/dev/tty", join(repo, "src", "t.ts"));
      const { out, hotspots } = scoped(repo);
      const run = await runCapped(["src/cli/simplify-scan.ts", repo, "--hotspots", hotspots, "--out", out], 60_000);
      expect(run.timedOut).toBe(false);
      expect(run.status, run.stderr).toBe(0);
      expect(readFileSync(out, "utf8")).toContain("### [hotspot #1] src/a.ts");
    });

    it("completes with a named pipe outside the hotspot scope", async () => {
      const repo = target();
      expect(spawnSync("mkfifo", [join(repo, "src", "p.ts")]).status).toBe(0);
      const { out, hotspots } = scoped(repo);
      const run = await runCapped(["src/cli/simplify-scan.ts", repo, "--hotspots", hotspots, "--out", out], 60_000);
      expect(run.timedOut, "a named pipe outside the scope must not be opened").toBe(false);
      expect(run.status, run.stderr).toBe(0);
    });

    it("names a named pipe inside the read set as not assessed instead of opening it", async () => {
      const repo = target();
      expect(spawnSync("mkfifo", [join(repo, "src", "p.ts")]).status).toBe(0);
      const out = join(repo, "..", `${repo.split("/").at(-1)}-pipe-packet.md`);
      const sidecar = join(repo, "..", `${repo.split("/").at(-1)}-pipe-unreadable.json`);
      roots.push(out, sidecar);
      const run = await runCapped(["src/cli/simplify-scan.ts", repo, "--out", out, "--unreadable-out", sidecar], 60_000);
      expect(run.timedOut, "a named pipe in the read set must not be opened").toBe(false);
      expect(run.status, run.stderr).toBe(0);
      expect(JSON.parse(readFileSync(sidecar, "utf8"))).toMatchObject({ target: repo, unreadable: [], notRegular: ["src/p.ts"], outsideTarget: [], unresolved: [] });
      expect(readFileSync(out, "utf8")).toContain("### src/a.ts");
    });

    it("names a link to a device inside the read set as not assessed", async () => {
      const repo = target();
      symlinkSync("/dev/tty", join(repo, "src", "t.ts"));
      const out = join(repo, "..", `${repo.split("/").at(-1)}-tty-packet.md`);
      const sidecar = join(repo, "..", `${repo.split("/").at(-1)}-tty-unreadable.json`);
      roots.push(out, sidecar);
      const run = await runCapped(["src/cli/simplify-scan.ts", repo, "--out", out, "--unreadable-out", sidecar], 60_000);
      expect(run.status, run.stderr).toBe(0);
      expect(JSON.parse(readFileSync(sidecar, "utf8"))).toMatchObject({ target: repo, unreadable: [], notRegular: ["src/t.ts"], outsideTarget: [], unresolved: [] });
    });
  });

  // 479-R2-1: a pipe or a device is not a permission refusal. Its wording, in the packet, the row and the M6 reason that
  // reaches the rendered report, says what it is and that it was not opened, and never says permission or chmod.
  describe("a file that is not a regular file is worded as what it is (479-R2-1)", () => {
    const FALSE_WORDS = [/not permitted/i, /permission/i, /chmod/, /grant read access/i, /refused/i];
    // The one place permission is named is the sentence that says none was refused.
    const without = (text: string): string => text.replace(/No permission was refused[^.]*\./g, "");
    const rows: [string, { pipe?: boolean; device?: boolean }, string[]][] = [
      ["a named pipe only", { pipe: true }, ["src/p.ts"]],
      ["a link to a device only", { device: true }, ["src/t.ts"]],
      ["a pipe and a device link", { pipe: true, device: true }, ["src/p.ts", "src/t.ts"]],
    ];
    for (const [label, options, names] of rows) {
      it(`${label}: packet note, row and reason`, async () => {
        const repo = target(options);
        const out = join(repo, "..", `${repo.split("/").at(-1)}-nr-packet.md`);
        const sidecar = join(repo, "..", `${repo.split("/").at(-1)}-nr-unreadable.json`);
        roots.push(out, sidecar);
        const run = spawnSync("node_modules/.bin/tsx", ["src/cli/simplify-scan.ts", repo, "--out", out, "--unreadable-out", sidecar], { cwd: REPO_ROOT, encoding: "utf8", timeout: 60_000, killSignal: "SIGKILL" });
        expect(run.status, run.stderr).toBe(0);
        const packet = readFileSync(out, "utf8");
        const note = packet.split("\n").find((line) => line.startsWith("**NOT REVIEWED**")) ?? "";
        const many = names.length > 1;
        expect(note).toContain(`${names.length} file${many ? "s" : ""} under the target (${names.join(", ")}) ${many ? "are" : "is"} not regular (a named pipe, a device, or a link to one)`);
        expect(note).toContain("No permission was refused");
        for (const word of FALSE_WORDS) expect(without(note), String(word)).not.toMatch(word);

        const { reason, findings, html } = await probe(repo);
        const row = findings.find((finding) => finding.id === "M6-UNREAD-01");
        expect(row?.title).toBe(many ? `${names.length} files that are not regular files not assessed` : "1 file that is not a regular file not assessed");
        expect(row?.evidence).toContain(names.join("; "));
        expect(findings.some((finding) => finding.id === "M6-UNREAD-00")).toBe(false);
        expect(reason).toContain(`${names.length} file${many ? "s" : ""} (${names.join(", ")}) ${many ? "are" : "is"} not ${many ? "regular files" : "a regular file"} (a named pipe or a device), so the audit did not open ${many ? "them" : "it"}`);
        for (const text of [row?.evidence ?? "", row?.impact ?? "", row?.fix ?? "", reason.split("Not assessed:").slice(1).join("")]) {
          for (const word of FALSE_WORDS) expect(without(text), String(word)).not.toMatch(word);
        }
        for (const name of names) expect(html).toContain(name);
        expect(html).toContain("not regular");
        expect(html).not.toContain(repo);
      });
    }

    it.skipIf(canListMode000)("reads correctly with a locked file, a pipe and a locked folder together, with each count", async () => {
      const repo = target({ lock: true, lockFile: true, pipe: true });
      const { reason, findings } = await probe(repo);
      expect(reason).toContain("could not list 1 folder and read 1 file (locked/, src/b.ts), so the source files beneath that folder and that file were not in the packet (M6-UNREAD-00)");
      expect(reason).toContain("1 file (src/p.ts) is not a regular file (a named pipe or a device), so the audit did not open it and it was not in the packet (M6-UNREAD-01)");
      const refused = findings.find((finding) => finding.id === "M6-UNREAD-00");
      expect(refused?.title).toContain("2 files or directories the audit could not read");
      expect(refused?.evidence).not.toContain("src/p.ts");
      const special = findings.find((finding) => finding.id === "M6-UNREAD-01");
      expect(special?.evidence).toContain("src/p.ts");
      expect(special?.evidence).not.toContain("locked/");
      const out = join(repo, "..", `${repo.split("/").at(-1)}-mixed-packet.md`);
      roots.push(out);
      const run = spawnSync("node_modules/.bin/tsx", ["src/cli/simplify-scan.ts", repo, "--out", out], { cwd: REPO_ROOT, encoding: "utf8", timeout: 60_000, killSignal: "SIGKILL" });
      expect(run.status, run.stderr).toBe(0);
      const notes = readFileSync(out, "utf8").split("\n").filter((line) => line.startsWith("**NOT REVIEWED**"));
      expect(notes).toHaveLength(2);
      expect(notes[0]).toContain("list 1 folder or read 1 file");
      expect(notes[1]).toContain("1 file under the target (src/p.ts) is not regular");
    });
  });

  // GitLab #2596: a file link or a folder link whose real path left the target put the outside file's content in the
  // packet. Each row runs several links through one run, in both name orders, beside links that stay inside the target.
  describe("never reads through a link whose real path leaves the target (GitLab #2596)", () => {
    const FILE_CANARY = "outside-file-canary-2596";
    const FOLDER_CANARY = "outside-folder-canary-2596";
    const SOURCE_CANARY = "outside-folder-source-canary-2596";
    function outside(): string {
      const dir = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m6-outside-")));
      roots.push(dir);
      writeFileSync(join(dir, "leak.js"), `export const leaked = "${FILE_CANARY}";\n`);
      mkdirSync(join(dir, "pkg"));
      writeFileSync(join(dir, "pkg", "package.json"), `${JSON.stringify({ name: FOLDER_CANARY })}\n`);
      writeFileSync(join(dir, "pkg", "inner.ts"), `export const inner = "${SOURCE_CANARY}";\n`);
      return dir;
    }
    function run(repo: string): { status: number | null; stderr: string; packet: string; sidecar: unknown } {
      const out = join(repo, "..", `${repo.split("/").at(-1)}-links-packet.md`);
      const sidecar = join(repo, "..", `${repo.split("/").at(-1)}-links-unreadable.json`);
      roots.push(out, sidecar);
      const child = spawnSync("node_modules/.bin/tsx", ["src/cli/simplify-scan.ts", repo, "--out", out, "--unreadable-out", sidecar], { cwd: REPO_ROOT, encoding: "utf8", timeout: 60_000, killSignal: "SIGKILL" });
      return { status: child.status, stderr: child.stderr, packet: existsSync(out) ? readFileSync(out, "utf8") : "", sidecar: existsSync(sidecar) ? JSON.parse(readFileSync(sidecar, "utf8")) : undefined };
    }
    const rows: [string, (repo: string, away: string) => void, string[], string[]][] = [
      ["a file link", (repo, away) => symlinkSync(join(away, "leak.js"), join(repo, "src", "leak.js")), ["src/leak.js"], []],
      ["a folder link", (repo, away) => symlinkSync(join(away, "pkg"), join(repo, "linked")), ["linked/"], []],
      ["a folder link and a file link, in the other name order, beside links that stay inside", (repo, away) => {
        symlinkSync(join(away, "pkg"), join(repo, "z-linked"));
        symlinkSync(join(away, "leak.js"), join(repo, "src", "a-leak.ts"));
        symlinkSync("a.ts", join(repo, "src", "same.ts"));
        symlinkSync("src", join(repo, "alias"));
      }, ["alias/a-leak.ts", "src/a-leak.ts", "z-linked/"], ["### alias/a.ts", "### src/same.ts"]],
      ["a relative file link and a relative folder link that climb out", (repo, away) => {
        symlinkSync(join("..", "..", away.split("/").at(-1)!, "leak.js"), join(repo, "src", "up.js"));
        symlinkSync(join("..", away.split("/").at(-1)!, "pkg"), join(repo, "away"));
      }, ["away/", "src/up.js"], []],
    ];
    for (const [label, plant, refused, kept] of rows) {
      it(`${label}: nothing from outside reaches the packet, and each link is named`, () => {
        const repo = target();
        plant(repo, outside());
        const result = run(repo);
        for (const canary of [FILE_CANARY, FOLDER_CANARY, SOURCE_CANARY]) expect(result.packet, canary).not.toContain(canary);
        expect(result.status, result.stderr).toBe(0);
        expect(result.packet).toContain("### src/a.ts");
        for (const heading of kept) expect(result.packet).toContain(heading);
        expect(result.sidecar).toMatchObject({ target: repo, unreadable: [], notRegular: [], outsideTarget: refused, unresolved: [] });
        const note = result.packet.split("\n").find((line) => line.startsWith("**NOT REVIEWED**")) ?? "";
        expect(note).toContain(`${refused.length} link${refused.length === 1 ? "" : "s"} under the target (${refused.join(", ")}) ${refused.length === 1 ? "resolves" : "resolve"} outside the scanned target`);
        expect(note).toContain("not assessed, not clean");
        for (const name of refused) expect(result.stderr).toContain(name);
      });
    }

    it("names the link when it was the only source file, and reviews nothing", () => {
      const repo = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m6-only-link-")));
      roots.push(repo);
      symlinkSync(join(outside(), "leak.js"), join(repo, "leak.js"));
      const result = run(repo);
      expect(result.status).toBe(1);
      expect(result.stderr).not.toContain(FILE_CANARY);
      expect(result.stderr).toContain("links that resolve outside the target, not followed: leak.js");
      expect(result.sidecar).toMatchObject({ target: repo, unreadable: [], notRegular: [], outsideTarget: ["leak.js"], unresolved: [] });
    });

    it("refuses an outside path at the read itself, when one reaches buildPacket", () => {
      const repo = target();
      const away = outside();
      expect(() => buildPacket(BRIEF, repo, [join(away, "leak.js")])).toThrow(/resolves outside the scanned target/);
      expect(() => buildPacket(BRIEF, repo, [join(repo, "src", "a.ts")], [], [join(away, "pkg", "package.json")])).toThrow(/resolves outside the scanned target/);
    });

    // GitLab #2920: the refused links reach the M6 row and the rendered report, not only the sidecar, stderr and packet.
    const probeRows: [string, (repo: string, away: string) => void, string[]][] = [
      ["a file link", (repo, away) => symlinkSync(join(away, "leak.js"), join(repo, "src", "leak.js")), ["src/leak.js"]],
      ["a folder link", (repo, away) => symlinkSync(join(away, "pkg"), join(repo, "linked")), ["linked/"]],
      ["a folder link and a file link together, folder name sorting last", (repo, away) => {
        symlinkSync(join(away, "pkg"), join(repo, "z-linked"));
        symlinkSync(join(away, "leak.js"), join(repo, "src", "a-leak.ts"));
      }, ["src/a-leak.ts", "z-linked/"]],
      ["a folder link and a file link together, folder name sorting first", (repo, away) => {
        symlinkSync(join(away, "pkg"), join(repo, "a-linked"));
        symlinkSync(join(away, "leak.js"), join(repo, "src", "z-leak.ts"));
      }, ["a-linked/", "src/z-leak.ts"]],
    ];
    for (const [label, plant, refused] of probeRows) {
      it(`${label}: the M6 reason, the M6-ALIAS-00 row and the rendered report name each link`, async () => {
        const repo = target();
        plant(repo, outside());
        const { reason, findings, html } = await probe(repo);
        const many = refused.length !== 1;
        expect(reason).toContain(`${refused.length} symbolic link${many ? "s" : ""} (${refused.join(", ")}) ${many ? "resolve" : "resolves"} outside the scanned target, so simplify-scan did not follow ${many ? "them" : "it"} and ${many ? "they were" : "it was"} not in the packet (M6-ALIAS-00)`);
        const row = findings.find((finding) => finding.id === "M6-ALIAS-00");
        expect(row?.title).toBe(many ? `${refused.length} symbolic links that leave the scanned tree not assessed` : "1 symbolic link that leaves the scanned tree not assessed");
        expect(row?.evidence).toContain(refused.join("; "));
        expect(row?.evidence).toContain("reads the target in place");
        expect(row?.evidence).not.toContain("scratch copy");
        expect(findings.some((finding) => finding.id === "M6-UNREAD-00" || finding.id === "M6-UNREAD-01")).toBe(false);
        for (const name of refused) expect(html).toContain(name);
        expect(html).toContain("not assessed, not clean");
        for (const canary of [FILE_CANARY, FOLDER_CANARY, SOURCE_CANARY]) expect(html, canary).not.toContain(canary);
        expect(html).not.toContain(repo);
      });
    }

    it("adds no M6-ALIAS-00 row when a link stays inside the target", async () => {
      const repo = target();
      symlinkSync("a.ts", join(repo, "src", "same.ts"));
      const { reason, findings } = await probe(repo);
      expect(findings.some((finding) => finding.id === "M6-ALIAS-00")).toBe(false);
      expect(reason).not.toContain("M6-ALIAS-00");
    });

    // A folder link back to a folder the walk is inside listed each file again at every level of `self/self/...`.
    it("puts each file in the packet once when a folder links back to itself", () => {
      const repo = target();
      symlinkSync(".", join(repo, "src", "self"));
      const result = run(repo);
      expect(result.status, result.stderr).toBe(0);
      expect(result.packet.split("\n").filter((line) => line.startsWith("### ") && line.endsWith("/a.ts"))).toEqual(["### src/a.ts"]);
      expect(result.packet).toContain("1 folder link under the target (src/self/) leads back to a folder the audit was already inside");
      expect(result.sidecar).toMatchObject({ target: repo, unreadable: [], notRegular: [], outsideTarget: [], unresolved: [] });
    });
  });

  // GitLab #2923: a link the audit could not resolve at all (it points at nothing, or at a file behind a folder it may not
  // search) was left out of the packet without a word. Each row runs several such links through one run, in both name orders.
  describe("names a link it could not resolve, and never its target (GitLab #2923)", () => {
    const MISSING_TARGET = "missing-target-canary-2923.ts";
    const HIDDEN_CANARY = "hidden-file-canary-2923";
    function hidden(): string {
      const dir = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m6-hidden-")));
      roots.push(dir);
      mkdirSync(join(dir, "closed"));
      writeFileSync(join(dir, "closed", "x.ts"), `export const x = "${HIDDEN_CANARY}";\n`);
      chmodSync(join(dir, "closed"), 0);
      locked.push(join(dir, "closed"));
      return dir;
    }
    function run(repo: string): { status: number | null; stderr: string; packet: string; sidecar: unknown } {
      const out = join(repo, "..", `${repo.split("/").at(-1)}-unresolved-packet.md`);
      const sidecar = join(repo, "..", `${repo.split("/").at(-1)}-unresolved.json`);
      roots.push(out, sidecar);
      const child = spawnSync("node_modules/.bin/tsx", ["src/cli/simplify-scan.ts", repo, "--out", out, "--unreadable-out", sidecar], { cwd: REPO_ROOT, encoding: "utf8", timeout: 60_000, killSignal: "SIGKILL" });
      return { status: child.status, stderr: child.stderr, packet: existsSync(out) ? readFileSync(out, "utf8") : "", sidecar: existsSync(sidecar) ? JSON.parse(readFileSync(sidecar, "utf8")) : undefined };
    }
    const rows: [string, (repo: string) => void, string[]][] = [
      ["a link to nothing", (repo) => symlinkSync(MISSING_TARGET, join(repo, "src", "c.ts")), ["src/c.ts"]],
      ["a package.json link to nothing, beside a source link to nothing", (repo) => {
        mkdirSync(join(repo, "pkg"));
        symlinkSync("nowhere.json", join(repo, "pkg", "package.json"));
        symlinkSync(MISSING_TARGET, join(repo, "src", "a-gone.js"));
      }, ["pkg/package.json", "src/a-gone.js"]],
      ["a link whose name carries a newline, a comma and a semicolon", (repo) => symlinkSync(MISSING_TARGET, join(repo, "src", "x\ny,z;w.ts")), ["src/x\ny,z;w.ts"]],
    ];
    for (const [label, plant, named] of rows) {
      it(`${label}: the sidecar, the packet and stderr name it as not resolved and not read`, () => {
        const repo = target();
        plant(repo);
        symlinkSync(MISSING_TARGET, join(repo, "src", "ignored.test.ts"));
        symlinkSync(MISSING_TARGET, join(repo, "src", "notes.md"));
        const result = run(repo);
        expect(result.status, result.stderr).toBe(0);
        expect(result.sidecar).toMatchObject({ target: repo, unreadable: [], notRegular: [], outsideTarget: [], unresolved: named });
        const encoded = named.map((name) => name.split("/").map(encodeURIComponent).join("/"));
        const notes = result.packet.split("\n").filter((line) => line.startsWith("**NOT REVIEWED**"));
        expect(notes).toHaveLength(1);
        expect(notes[0]).toContain(`${named.length} link${named.length === 1 ? "" : "s"} under the target (${encoded.join(", ")}) could not be resolved`);
        expect(notes[0]).toContain("not assessed, not clean");
        expect(notes[0]).not.toContain("outside");
        const stderrLine = result.stderr.split("\n").find((line) => line.includes("could not be resolved")) ?? "";
        expect(stderrLine).toContain(encoded.join(", "));
        expect(stderrLine).toContain("not read");
        for (const text of [result.packet, result.stderr, JSON.stringify(result.sidecar)]) expect(text).not.toContain(MISSING_TARGET);
        expect(result.packet).not.toContain("ignored.test.ts");
        expect(result.packet).not.toContain("notes.md");
        expect(result.packet).toContain("### src/a.ts");
      });
    }

    it.skipIf(canListMode000)("names a link to a file behind a folder the audit may not search, without its target or content", () => {
      const repo = target();
      const away = hidden();
      symlinkSync(join(away, "closed", "x.ts"), join(repo, "src", "b.ts"));
      symlinkSync(MISSING_TARGET, join(repo, "src", "c.ts"));
      const result = run(repo);
      expect(result.status, result.stderr).toBe(0);
      expect(result.sidecar).toMatchObject({ target: repo, unreadable: [], notRegular: [], outsideTarget: [], unresolved: ["src/b.ts", "src/c.ts"] });
      for (const text of [result.packet, result.stderr]) {
        expect(text).not.toContain(HIDDEN_CANARY);
        expect(text).not.toContain(away);
      }
    });

    it("names the link when it was the only source file, and reviews nothing", () => {
      const repo = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m6-only-unresolved-")));
      roots.push(repo);
      symlinkSync(MISSING_TARGET, join(repo, "gone.js"));
      const result = run(repo);
      expect(result.status).toBe(1);
      expect(result.stderr).toContain("links that could not be resolved, not read: gone.js");
      expect(result.sidecar).toMatchObject({ target: repo, unreadable: [], notRegular: [], outsideTarget: [], unresolved: ["gone.js"] });
    });

    it("names a folder link whose chain is too long to follow, by any name (GitLab#4079)", () => {
      const repo = target();
      symlinkSync("./".repeat(300) + "src", join(repo, "long-folder"));
      const result = run(repo);
      expect(result.status, result.stderr).toBe(0);
      expect(result.sidecar).toMatchObject({ unresolved: ["long-folder"] });
      expect(result.packet).toContain("or through a link chain longer than the audit follows");
      expect(result.packet).not.toContain("long-folder/a.ts");
    });

    it("names nothing as unresolved on a target with no such link", () => {
      const repo = target();
      const result = run(repo);
      expect(result.sidecar).toMatchObject({ target: repo, unreadable: [], notRegular: [], outsideTarget: [], unresolved: [] });
      expect(result.packet).not.toContain("could not be resolved");
    });

    const probeRows: [string, (repo: string) => void, string[]][] = [
      ["one link to nothing", (repo) => symlinkSync(MISSING_TARGET, join(repo, "src", "c.ts")), ["src/c.ts"]],
      ["two links, the package.json one sorting first", (repo) => {
        mkdirSync(join(repo, "pkg"));
        symlinkSync("nowhere.json", join(repo, "pkg", "package.json"));
        symlinkSync(MISSING_TARGET, join(repo, "src", "c.ts"));
      }, ["pkg/package.json", "src/c.ts"]],
      ["two links, the package.json one sorting last", (repo) => {
        mkdirSync(join(repo, "z"));
        symlinkSync("nowhere.json", join(repo, "z", "package.json"));
        symlinkSync(MISSING_TARGET, join(repo, "src", "c.ts"));
      }, ["src/c.ts", "z/package.json"]],
    ];
    for (const [label, plant, named] of probeRows) {
      it(`${label}: the M6 reason, the M6-ALIAS-01 row and the rendered report name each, and say nothing of where it leads`, async () => {
        const repo = target();
        plant(repo);
        const { reason, findings, html } = await probe(repo);
        const many = named.length !== 1;
        expect(reason).toContain(`${named.length} symbolic link${many ? "s" : ""} (${named.join(", ")}) could not be resolved, so simplify-scan did not read ${many ? "them" : "it"} and ${many ? "they were" : "it was"} not in the packet (M6-ALIAS-01)`);
        const row = findings.find((finding) => finding.id === "M6-ALIAS-01");
        expect(row?.title).toBe(many ? `${named.length} symbolic links that could not be resolved not assessed` : "1 symbolic link that could not be resolved not assessed");
        expect(row?.evidence).toContain(named.join("; "));
        expect(row?.evidence).toContain("not known");
        expect(row?.evidence).not.toContain("outside");
        expect(findings.some((finding) => finding.id === "M6-ALIAS-00")).toBe(false);
        for (const name of named) expect(html).toContain(name);
        expect(html).toContain("not assessed, not clean");
        expect(html).not.toContain(MISSING_TARGET);
        expect(html).not.toContain(repo);
      });
    }

    it("adds no M6-ALIAS-01 row when every link resolves", async () => {
      const repo = target();
      symlinkSync("a.ts", join(repo, "src", "same.ts"));
      const { reason, findings } = await probe(repo);
      expect(findings.some((finding) => finding.id === "M6-ALIAS-01")).toBe(false);
      expect(reason).not.toContain("M6-ALIAS-01");
    });
  });

  // 467-R1-2: the packet embeds the client's own files, so a marker line in one is the client's, not the CLI's.
  it("takes no folder from a forged marker line in a source file and in package.json when none was unreadable", async () => {
    const repo = target({ forged: true });
    const { reason, findings, html } = await probe(repo);
    expect(findings.some((finding) => finding.id === "M6-UNREAD-00")).toBe(false);
    for (const text of [reason, html]) {
      expect(text).not.toContain("forged/");
      expect(text).not.toContain("also-forged/");
    }
  });

  it("says the list is unknown, and adds no folder or row, when simplify-scan leaves no readable list", async () => {
    const repo = target();
    const { reason, findings } = await probe(repo, async (_command, argv) => ({ ok: true, output: argv.includes("simplify-scan") ? FORGED : "loaded 2 source files (1 product source, 1 test)" }));
    expect(reason).toContain("gave no readable list of the folders it could not list or the files it could not read");
    expect(reason).toContain("whether any folder or file is missing from the packet is not known");
    expect(reason).not.toContain("forged/");
    expect(findings.some((finding) => finding.id === "M6-UNREAD-00")).toBe(false);
  });
});
