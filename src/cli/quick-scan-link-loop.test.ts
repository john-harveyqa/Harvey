// GitLab #2617: on a tree whose directory links form a loop (`.gitignore` listing `ignored/`, `ignored/self -> .`,
// `ignored/loop -> ../linked`, `linked/back -> ../ignored`) quick-scan exited 1 in about a second with the scope copy's
// cyclic-alias refusal for ignored/loop and wrote no file. It now finishes, records the mechanical scan as not run with the
// looping links named in M1-LOOP-00, and still runs the passes that read the target in place. Failing direction: on main
// the CLI exits 1 here, so `run` throws. The mechanical scan stops before any external tool, so no binary gate applies and
// each run takes seconds; the row then goes through run-audit's real M1 probe to the rendered engagement report.
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { execFileSync } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { runAudit } from "../audit-runner.js";
import { AUDIT_RUNNERS } from "../audit-runners.js";
import { omitTooLongFolders, readEntriesSafe } from "../fs-walk.js";
import { assembleEngagementDocument } from "../audit-report.js";
import type { Finding, ReportMeta } from "../findings.js";
import { runJscpd } from "../scan/duplication.js";
import { checkPublicDirSensitive, runCrossFileGuardListPass, runViteConfigExplicitPass } from "../scan/semgrep.js";
import { checkWebExtensionManifest } from "../scan/webext-manifest.js";
import { productSourceInventoryForTarget } from "../source-inventory.js";
import { CLI, createQuickScanTestHarness } from "./quick-scan-test-support.js";

const { run, cleanup } = createQuickScanTestHarness();
// The mesh row: MEASURED 2026-12-06 by hand, the 5-folder mesh run took 3 s wall at 356 MB peak RSS, so a 20 s CPU budget
// with a wall ceiling under the light suite's 30 s test timeout ends a run that blows up before vitest does.
const bounded = createQuickScanTestHarness({ cpuBound: { budgetMs: 20_000, stallMs: 15_000, wallCeilingMs: 27_000 } });
const dirs: string[] = [];
afterEach(async () => {
  await cleanup();
  await bounded.cleanup();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

// GitLab #2656: whether the temporary folder's disk folds letter case (the macOS default; Linux CI does not). On a disk
// that does not, `src/l1 -> ../SRC` names a folder that does not exist, so there is no second spelling of `src` to resolve.
const CASE_INSENSITIVE_DISK = (() => {
  const probe = mkdtempSync(join(tmpdir(), "harvey-case-probe-"));
  try {
    writeFileSync(join(probe, "probe"), "");
    return existsSync(join(probe, "PROBE"));
  } finally {
    rmSync(probe, { recursive: true, force: true });
  }
})();
const CASE_LINKS = { "src/l1": "../SRC", "src/l2": "../Src", "src/l3": "../sRc", "src/l4": "../srC" };
const CASE_ONLY = "a case-insensitive disk only: on a case-sensitive one ../SRC is another folder";

const distinct = (name: string, factor: number) => `export function ${name}(a: number): number {\n  let total = ${factor};\n  for (let i = 0; i < a; i++) {\n    total += i * ${factor};\n  }\n  return total;\n}\n`;

type Tree = { files: Record<string, string>; folders: string[]; links: Record<string, string>; git: "none" | "all" | "force-ignored" };

// The issue's tree, in a plain folder and in a Git checkout that tracks its ignored links.
const issueTree = (git: Tree["git"]): Tree => ({
  files: { ".gitignore": "ignored/\n", "linked/also.ts": distinct("also", 9) },
  folders: ["ignored"],
  links: { "ignored/self": ".", "ignored/loop": "../linked", "linked/back": "../ignored" },
  git,
});
// GitLab #2632: the shape the earlier attempt (!477) still refused, a product folder's link into __mocks__ with a link back.
const mocksTree: Tree = {
  files: { "Lib/real.ts": distinct("real", 7), "__mocks__/api/mock.ts": distinct("mock", 11) },
  folders: [],
  links: { "Lib/api": "../__mocks__/api", "__mocks__/api/back": "../../Lib" },
  git: "all",
};

function build(tree: Tree): string {
  const repo = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quick-link-loop-")));
  dirs.push(repo);
  const files: Record<string, string> = {
    "package.json": JSON.stringify({ name: "x", version: "1.0.0" }),
    "src/main.ts": distinct("main", 3),
    "src/other.ts": distinct("other", 5),
    ...tree.files,
  };
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), text);
  }
  for (const folder of tree.folders) mkdirSync(join(repo, folder), { recursive: true });
  for (const [path, linkTarget] of Object.entries(tree.links)) symlinkSync(linkTarget, join(repo, path));
  if (tree.git !== "none") {
    execFileSync("git", ["init", "-q", repo]);
    execFileSync("git", ["-C", repo, "add", "-A"]);
    if (tree.git === "force-ignored") execFileSync("git", ["-C", repo, "add", "-f", "ignored"]);
  }
  return repo;
}

type Row = { module: string; status: string; reason?: string; measure?: string; scope: string; needs?: string };
const meta: ReportMeta = {
  client: "Link loop fixture", subtitle: "quick-scan", date: "2026-12-06", commit: "fixture",
  auditor: "Harvey", confidential: false, overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture",
  headline: "Loop disclosure", scope: "Owned fixture", methodology: "Offline", outOfScope: "Live",
};

describe("quick-scan CLI over a directory-link loop (#2617)", () => {
  it.each([
    ["the issue's tree in a plain folder", issueTree("none"), "ignored/loop, linked/back"],
    ["the issue's tree in a Git checkout that tracks the ignored links", issueTree("force-ignored"), "ignored/loop, linked/back"],
    ["the GitLab #2632 tree, a product link into __mocks__ with a link back", mocksTree, "Lib/api, __mocks__/api/back"],
  ])("finishes on %s and names the looping links as not assessed", async (_kind, tree, links) => {
    const repo = build(tree);
    const outputs = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quick-link-loop-out-")));
    dirs.push(outputs);
    const out = join(outputs, "quick.json");
    const findingsOut = join(outputs, "raw.json");
    await run([CLI, "--dir", repo, "--json", "--out", out, "--findings-out", findingsOut]);

    const raw = JSON.parse(readFileSync(findingsOut, "utf8")) as Finding[];
    const loop = raw.find((finding) => finding.id === "M1-LOOP-00");
    expect(loop?.title).toBe("Mechanical (M1) scan not run: 2 directory links in the target form a loop");
    expect(loop?.evidence).toContain(`${links}.`);
    // What the product-only detectors read (GitLab #2632 criterion 2): none of the mechanical scan's, the in-place rows below.
    expect(loop?.evidence).toContain("the mechanical scan did not run and none of its passes read any file of this target");
    const rows = (JSON.parse(readFileSync(out, "utf8")) as { scorecard: { dimensions: Row[] } }).scorecard.dimensions;
    const row = (module: string) => rows.find((candidate) => candidate.module === module)!;
    expect(row("M1")).toMatchObject({ status: "not-assessed" });
    expect(row("M1").reason).toContain(`The mechanical (M1) scan did not run: 2 directory links in the target form a loop (${links})`);
    expect(row("M1").needs).toContain("remove the directory-link loop");
    expect(row("M6")).toMatchObject({ status: "not-assessed" });
    expect(row("M6").reason).toContain(links);
    // The passes that read the target in place still produce their results (M10: no schema in these trees).
    for (const module of ["M4", "M5", "M7", "M9"]) expect(row(module).status, module).toBe("graded");
    // M8 is graded with no test files and an indicator when there are some (the __mocks__ tree has one).
    expect(["graded", "indicator-only"], "M8").toContain(row("M8").status);
    expect(row("M10").reason).toContain("No SQL migrations under supabase/migrations");
    // GitLab !481 481-S1-3: the reasons point to M1-LOOP-00, so the free report itself carries it, every link included.
    const report = JSON.parse(readFileSync(out, "utf8")) as { mechanicalScanNotRun?: Finding };
    expect(report.mechanicalScanNotRun?.id).toBe("M1-LOOP-00");
    expect(report.mechanicalScanNotRun?.evidence).toContain(`${links}.`);
    expect(row("M5").scope).toContain("only the graded dead-code checks read these files, in place");
    for (const text of [readFileSync(out, "utf8"), readFileSync(findingsOut, "utf8")]) {
      expect(text).not.toContain(repo);
      expect(text).not.toContain(tmpdir());
    }

    // run-audit's M1 probe reads the same two files: M1 is recorded not assessed with that reason, and the row is delivered.
    const result = await runAudit(AUDIT_RUNNERS, {
      targetDir: repo,
      env: { connected: false, dynamic: false, llm: false },
      captureDir: outputs,
      exists: existsSync,
      exec: async (_command, argv) => {
        if (!argv.includes("quick-scan")) return { ok: false, output: "not run by this test", stderr: "" };
        copyFileSync(out, argv[argv.indexOf("--out") + 1]!);
        copyFileSync(findingsOut, argv[argv.indexOf("--findings-out") + 1]!);
        return { ok: true, output: "", stderr: "" };
      },
      readFindings: (path) => JSON.parse(readFileSync(path, "utf8")) as Finding[],
      readArtifact: (path) => JSON.parse(readFileSync(path, "utf8")) as unknown,
    });
    const m1 = result.recorded.find((recorded) => recorded.module === "M1");
    expect(m1?.status).not.toBe("ran");
    expect(m1?.reason).toContain(links);
    const html = buildHtml(assembleEngagementDocument(result.recorded, { connected: false, dynamic: false, llm: false }, result.findings, meta));
    expect(html).toContain("M1-LOOP-00");
    expect(html).toContain("Mechanical (M1) scan not run");
  });

  // GitLab !481 481-S1-3: the text report carries the row the reasons point to. Fails at 09671ac37, whose text had no row.
  it("prints M1-LOOP-00, every link included, in the text report", async () => {
    const repo = build(issueTree("none"));
    const outputs = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quick-link-loop-out-")));
    dirs.push(outputs);
    const out = join(outputs, "quick.txt");
    await run([CLI, "--dir", repo, "--out", out]);
    const text = readFileSync(out, "utf8");
    expect(text).toContain("── M1-LOOP-00: Mechanical (M1) scan not run: 2 directory links in the target form a loop");
    for (const link of ["ignored/loop,", "linked/back."]) expect(text).toContain(link);
    expect(text).not.toContain(repo);
  });

  // GitLab !481 481-S1-2: at 09671ac37 the in-place passes ran past the loop, and a 6-folder link mesh ended in a 4.2 GB
  // out-of-memory abort with no output (a 5-folder mesh: 6 files counted as 327). Past the logical-tree budget none of them
  // runs. The child's V8 heap is capped at 256 MB and its CPU at the harness bound above, so either blow-up fails the row.
  // The 6-folder mesh is measured by hand, not here: main's own product inventory walk, before the loop is met, takes
  // 36-57 s and about 0.85-1 GB on it (GitLab #2611), past the light suite's 30 s.
  it.each([5])("finishes on a %s-folder link mesh with every in-place row not assessed, under a heap and CPU bound", async (folders) => {
    const files: Record<string, string> = {};
    const links: Record<string, string> = {};
    for (let index = 0; index < folders; index++) {
      files[`f${index}/a${index}.ts`] = distinct(`a${index}`, index + 2);
      for (let other = 0; other < folders; other++) if (other !== index) links[`f${index}/to${other}`] = `../f${other}`;
    }
    const repo = build({ files, folders: [], links, git: "none" });
    const outputs = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quick-link-loop-out-")));
    dirs.push(outputs);
    const out = join(outputs, "quick.json");
    await bounded.run(["--max-old-space-size=256", CLI, "--dir", repo, "--json", "--out", out]);
    const report = JSON.parse(readFileSync(out, "utf8")) as { size?: unknown; mechanicalScanNotRun?: Finding; scorecard: { grade?: string; dimensions: Row[] } };
    const rows = report.scorecard.dimensions;
    for (const module of ["M1", "M4", "M5", "M6", "M7", "M8", "M9", "M10"]) expect(rows.find((row) => row.module === module)?.status, module).toBe("not-assessed");
    for (const module of ["M4", "M5", "M7", "M8", "M9", "M10"]) {
      const row = rows.find((candidate) => candidate.module === module)!;
      expect(row.reason, module).toMatch(/^The passes that read the target in place did not run either\./);
      expect(row.needs, module).toContain("remove the directory-link loop");
    }
    expect(report.scorecard.grade).toBeUndefined();
    expect(report.size).toBeUndefined();
    expect(report.mechanicalScanNotRun?.evidence).toContain("f0/to1, ");
    expect(report.mechanicalScanNotRun?.evidence).toContain(`f${folders - 1}/to${folders - 2}. `);
  });

  // GitLab !481 round 2: two links to the tree's own root (`x -> .`, `y -> .`) stay within the logical-tree budget, since
  // the budget walk enters neither, so the in-place passes run. jscpd follows links itself (fast-glob), and following these
  // doubles the tree at every level until its 60 s timeout. It must leave them out the way the inventory does: each is a
  // source-alias gap whose ignore entry prunes it, as on main for a tree the copy accepts (GitLab #2470).
  it("grades M4 on exactly the files the walk admits when two links to the root sit beside the loop", async () => {
    const tree = issueTree("none");
    const repo = build({ ...tree, links: { ...tree.links, x: ".", y: "." } });
    const outputs = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quick-link-loop-out-")));
    dirs.push(outputs);
    const out = join(outputs, "quick.json");
    const findingsOut = join(outputs, "raw.json");
    await bounded.run(["--max-old-space-size=256", CLI, "--dir", repo, "--json", "--out", out, "--findings-out", findingsOut]);
    const report = JSON.parse(readFileSync(out, "utf8")) as { mechanicalScanNotRun?: Finding; scorecard: { dimensions: Row[] } };
    expect(report.mechanicalScanNotRun?.evidence).toContain("ignored/loop, linked/back.");
    const m4 = report.scorecard.dimensions.find((row) => row.module === "M4")!;
    expect(m4.status).toBe("graded");
    // src/main.ts, src/other.ts and linked/also.ts, 7 lines each, read once: no copy reached through x or y.
    expect(m4.measure).toBe("0% duplicated (0 of 21 comparable lines)");
    expect(m4.scope).toMatch(/Not read by this row: \d+ path\(s\) the audit did not follow or open/);
    const alias = (JSON.parse(readFileSync(findingsOut, "utf8")) as Finding[]).find((finding) => finding.id === "M1-ALIAS-00");
    for (const link of ["x", "y"]) expect(alias?.evidence).toContain(`${link} (Source directory alias ${link} forms a cycle`);
  });

  // GitLab #2656 (!481 481-S1-2, round 3): links back to `src` spelled SRC, Src, sRc and srC. The folder walker resolves
  // them natively and saw `src`, so the budget passed, while the inventory's JS realpath kept each spelling, missed the
  // cycle, and jscpd read every copy (at 77af1f5db: "98.46% duplicated (17,920 of 18,200 comparable lines)" for four, past
  // jscpd's 60 s for six). One identity rule now: each is a cycle, named in M1-ALIAS-00 and pruned from jscpd.
  it.runIf(CASE_INSENSITIVE_DISK)(`grades M4 on the real line count beside the loop when four links name src in other letter cases (${CASE_ONLY})`, async () => {
    const tree = issueTree("none");
    const repo = build({ ...tree, links: { ...tree.links, ...CASE_LINKS } });
    const outputs = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quick-link-loop-out-")));
    dirs.push(outputs);
    const out = join(outputs, "quick.json");
    const findingsOut = join(outputs, "raw.json");
    await bounded.run(["--max-old-space-size=256", CLI, "--dir", repo, "--json", "--out", out, "--findings-out", findingsOut]);
    const report = JSON.parse(readFileSync(out, "utf8")) as { mechanicalScanNotRun?: Finding; scorecard: { dimensions: Row[] } };
    expect(report.mechanicalScanNotRun?.evidence).toContain("ignored/loop, linked/back.");
    const m4 = report.scorecard.dimensions.find((row) => row.module === "M4")!;
    expect(m4.status).toBe("graded");
    expect(m4.measure).toBe("0% duplicated (0 of 21 comparable lines)");
    const alias = (JSON.parse(readFileSync(findingsOut, "utf8")) as Finding[]).find((finding) => finding.id === "M1-ALIAS-00");
    for (const link of Object.keys(CASE_LINKS)) expect(alias?.evidence).toContain(`${link} (Source directory alias ${link} forms a cycle`);
  });

  // GitLab #2656 without a loop: the mechanical scan runs on this tree, so the row reads the two inputs M4 is built from,
  // in process, rather than starting the whole scan (GitLab #2656 records main's 98.46% on its four-spelling tree).
  it.runIf(CASE_INSENSITIVE_DISK)(`records each other-case link to src as a cycle and keeps it out of jscpd's input on a tree with no other loop (${CASE_ONLY})`, () => {
    const repo = build({ files: {}, folders: [], links: CASE_LINKS, git: "none" });
    const inventory = productSourceInventoryForTarget(repo);
    const cycles = inventory.unresolvedConfigurations.filter((gap) => gap.kind === "source-alias").map((gap) => gap.path).sort();
    expect(cycles).toEqual(Object.keys(CASE_LINKS));
    for (const link of Object.keys(CASE_LINKS)) expect(inventory.jscpdIgnoreGlobs).toContain(`${link}/**`);
    const report = runJscpd(repo, { timeoutMs: 20_000, sourceFileCount: () => 2, ignoreGlobs: inventory.jscpdIgnoreGlobs }) as { statistics?: { total?: { lines?: number; duplicatedLines?: number } } };
    // src/main.ts and src/other.ts, 7 lines each, read once.
    expect(report.statistics?.total).toMatchObject({ lines: 14, duplicatedLines: 0 });
  });
});

// GitLab#4106: each folder links to the next by a 250-byte name, so the names through the links pass the longest path the
// system opens (1,024 bytes on macOS, 4,096 on Linux) while every real path stays short. The scope copy holds the same links,
// and quick-scan exited 1 with ENAMETOOLONG when a pass over the copy listed one of those names.
const LONG = "a".repeat(250);
const LEVELS = Math.ceil((process.platform === "linux" ? 4096 : 1024) / LONG.length) + 1;
const folder = (i: number) => `c${String(i).padStart(2, "0")}`;
const longLinks = (): string => build({
  files: {},
  // A real folder in each one, so a walk also meets a folder, not only a link, at a name too long to open.
  folders: Array.from({ length: LEVELS + 1 }, (_, i) => `${folder(i)}/${"d".repeat(LONG.length)}`),
  links: Object.fromEntries(Array.from({ length: LEVELS }, (_, i) => [`${folder(i)}/${LONG}`, `../${folder(i + 1)}`])),
  git: "none",
});

describe("quick-scan over folder links whose names are too long to open (GitLab#4106)", () => {
  it("finishes and names what it could not read", async () => {
    const repo = longLinks();
    const outputs = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quick-long-links-out-")));
    dirs.push(outputs);
    const out = join(outputs, "quick.json");
    const findingsOut = join(outputs, "raw.json");
    // No scanner on PATH, as on the hosted runner: with them one run takes minutes. The extension-manifest search walks the
    // copy either way, and the next test holds the Semgrep file walk.
    const path = process.env.PATH;
    process.env.PATH = "/usr/bin:/bin";
    try {
      await bounded.run([CLI, "--dir", repo, "--json", "--out", out, "--findings-out", findingsOut]);
    } finally {
      process.env.PATH = path;
    }

    const unread = (JSON.parse(readFileSync(findingsOut, "utf8")) as Finding[]).find((finding) => finding.id === "M1-UNREAD-00");
    expect(unread?.evidence).toContain(`${folder(0)}/${LONG}`);
    const m1 = (JSON.parse(readFileSync(out, "utf8")) as { scorecard: { dimensions: Row[] } }).scorecard.dimensions.find((row) => row.module === "M1")!;
    expect(m1.scope).toContain("path(s) the audit could not read (c00/");
  });

  // The two passes over the copy that ended the run, here without the scanners they sit beside.
  it("lists only what it can open under a root whose too-long names are already named, and throws elsewhere", () => {
    const repo = longLinks();
    expect(() => checkWebExtensionManifest(repo)).toThrow(/ENAMETOOLONG/);
    expect(() => runViteConfigExplicitPass(repo)).toThrow(/ENAMETOOLONG/);
    const restore = omitTooLongFolders(repo);
    try {
      expect(checkWebExtensionManifest(repo)).toEqual([]);
      expect(runViteConfigExplicitPass(repo)).toEqual({ results: [], scanned: [] });
      // A short name is still listed.
      expect(readEntriesSafe(join(repo, "src")).entries.map((entry) => entry.name).sort()).toEqual(["main.ts", "other.ts"]);
    } finally {
      restore();
    }
    expect(() => checkWebExtensionManifest(repo)).toThrow(/ENAMETOOLONG/);
  });

  // 557-S1-1: every folder on the way opens and only the files' own paths are too long, so a check that reads nothing but
  // the name still has to be given them, and a reader has to pass them.
  it("still lists a file whose own path is too long, so a name under public/ is reported and a reader passes it", () => {
    const repo = build({ files: {}, folders: ["public"], links: {}, git: "none" });
    const limit = process.platform === "linux" ? 4096 : 1024;
    const hops: string[] = [];
    for (let room = limit - 100 - Buffer.byteLength(join(repo, "public")); room > 1; room -= hops.at(-1)!.length + 1) hops.push("a".repeat(Math.min(250, room - 1)));
    let from = "public";
    for (const [i, hop] of hops.entries()) {
      mkdirSync(join(repo, folder(i)));
      symlinkSync(`../${folder(i)}`, join(repo, from, hop));
      from = folder(i);
    }
    const secret = `.env.${"s".repeat(195)}`;
    writeFileSync(join(repo, from, secret), "");
    writeFileSync(join(repo, from, `${"t".repeat(197)}.ts`), "export const a = 1;\n");
    const restore = omitTooLongFolders(repo);
    try {
      expect(checkPublicDirSensitive(repo).map((finding) => [finding.severity, finding.location])).toEqual([["High", `public/${hops.join("/")}/${secret}`]]);
      expect(runCrossFileGuardListPass(repo)).toEqual({ results: [], scanned: [] });
    } finally {
      restore();
    }
  });

  // 557-R1-1: macOS counts what a link says it leads to with the rest of the name, so this name of about 500 bytes is
  // refused. Linux counts only the name as spelled.
  it.runIf(process.platform === "darwin")("leaves out a folder refused for what a link on the way says, far short of the limit (macOS counts link text; Linux does not)", () => {
    const deep = ["p", "q", "r"].map((letter) => letter.repeat(200)).join("/");
    const repo = build({
      files: {},
      folders: [`deep/${deep}`, `c/${"s".repeat(200)}/${"t".repeat(240)}`],
      links: { y: `deep/${deep}`, [`deep/${deep}/k`]: "../../../../c" },
      git: "none",
    });
    expect(() => checkWebExtensionManifest(repo)).toThrow(/ENAMETOOLONG/);
    const restore = omitTooLongFolders(repo);
    try {
      expect(checkWebExtensionManifest(repo)).toEqual([]);
    } finally {
      restore();
    }
  });
});
