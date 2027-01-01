import { execFile, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { renderReport } from "../report-template/render.mjs";
import { buildPassArtifact, writePassArtifact } from "./audit-pass-artifact.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { validateFindings } from "./findings.js";
import { PACKET_FILE_RULE, type PacketOmissions, readPacketOmissions } from "./simplify-scan.js";

// GitLab #3876: the review packet holds every source file the free M6 indicator layer examines. Both CLIs are the real ones.
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const roots: string[] = [];
afterEach(() => {
  vi.unstubAllEnvs();
  for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true });
});
const temporary = (): string => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "harvey-m6-agreement-")));
  roots.push(dir);
  return dir;
};
function tree(files: Record<string, string>): string {
  const repo = temporary();
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), text);
  }
  return repo;
}
const source = (name: string): string => `export const ${name} = 1;\n`;
const headings = (packet: string): string[] => [...packet.matchAll(/^### (?:\[hotspot #\d+\] )?(.+\.(?:[cm]?[jt]s|[jt]sx))$/gm)].map((match) => match[1]!).sort();
// Asynchronous, so the worker's event loop is not held while a CLI runs.
const tsx = (argv: string[], launcher: string[] = []) => new Promise<{ status: number; stdout: string; stderr: string }>((done) => {
  const [command, ...args] = [...launcher, "node_modules/.bin/tsx", ...argv];
  execFile(command!, args, { cwd: REPO_ROOT, maxBuffer: 1 << 26 }, (error, stdout, stderr) => done({ status: error ? 1 : 0, stdout, stderr }));
});

// How to start a CLI that a closed folder really stops: as it is, or, for a process that may open everything (root),
// through setpriv with the override capabilities dropped. undefined where neither is refused.
function refusedLauncher(): string[] | undefined {
  const closed = mkdtempSync(join(tmpdir(), "harvey-m6-closed-"));
  chmodSync(closed, 0o000);
  const drop = ["setpriv", "--bounding-set=-dac_override,-dac_read_search", "--inh-caps=-dac_override,-dac_read_search"];
  const lists = "require('node:fs').readdirSync(process.argv[1])";
  try {
    return [[], drop].find((launcher) => {
      const [command, ...args] = [...launcher, process.execPath, "-e", lists, closed];
      return /EACCES/.test(spawnSync(command!, args, { encoding: "utf8" }).stderr ?? "");
    });
  } finally {
    chmodSync(closed, 0o700);
    rmSync(closed, { recursive: true });
  }
}
const REFUSED = refusedLauncher();

async function packetOf(repo: string, flags: string[] = [], launcher: string[] = []): Promise<{ files: string[]; sidecar: string; text: string }> {
  const out = join(temporary(), "packet.md");
  const run = await tsx(["src/cli/simplify-scan.ts", repo, "--out", out, ...flags], launcher);
  expect(run.status, run.stderr).toBe(0);
  const text = readFileSync(out, "utf8");
  return { files: headings(text), sidecar: `${out}.omissions.json`, text };
}
const git = (cwd: string, ...commands: string[][]): void => {
  for (const argv of commands) {
    const run = spawnSync("git", ["-c", "user.email=a@b", "-c", "user.name=a", "-c", "commit.gpgsign=false", ...argv], { cwd, encoding: "utf8" });
    expect(run.status, run.stderr).toBe(0);
  }
};

describe("the M6 packet holds the source the indicator layer examines (GitLab #3876)", () => {
  const PACKAGE = `${JSON.stringify({ name: "fixture", version: "1.0.0" })}\n`;
  const EXAMINED = ["build/z.ts", "coverage/v.ts", "dist/w.mjs", "src/a.ts", "src/b.ts", "src/c.cjs", "src/d.mts", "src/e.cts", "src/user.spec.helpers.ts"];

  // Records the sidecar's verdict and runs the real M6 row over `repo` as it stands now, with both CLIs real.
  async function recordedVerdictRow(repo: string, omissions: PacketOmissions, preload: string[] = [], launcher: string[] = []) {
    const artifactsDir = temporary();
    writePassArtifact(artifactsDir, buildPassArtifact({ module: "M6", target: repo, pass: "verdict", generatedAt: new Date().toISOString(), findings: [], packetOmissions: omissions }));
    let indicatorOutput = "";
    const context = (): RunContext => ({
      targetDir: repo, env: { connected: false, dynamic: false, llm: true }, captureDir: temporary(), artifactsDir,
      exists: existsSync, readFindings: () => [],
      readArtifact: (path) => (existsSync(path) ? (JSON.parse(readFileSync(path, "utf8")) as unknown) : undefined),
      exec: async (_command, argv) => {
        expect(["detect-static", "simplify-scan"]).toContain(argv[0]);
        const cli = argv[0] === "detect-static" ? "src/cli/static-detect.ts" : "src/cli/simplify-scan.ts";
        const run = await tsx([...preload, cli, ...argv.slice(1)], launcher);
        if (argv[0] === "detect-static") indicatorOutput = run.stdout;
        return { ok: run.status === 0, output: run.stdout + run.stderr };
      },
    });
    const only = AUDIT_RUNNERS.map((runner) => runner.module === "M6" ? runner : { module: runner.module, producers: [], run: () => ({ status: "ran" as const, detail: "stand-in" }) });
    const audit = await runAudit(only, context());
    const row = audit.recorded.find((entry) => entry.module === "M6");
    // The same run without a capture folder, as a coverage-only run-audit has none.
    const uncaptured = (await runAudit(only, { ...context(), captureDir: undefined })).recorded.find((entry) => entry.module === "M6");
    expect(uncaptured).toMatchObject({ status: row!.status, ...(row!.reason ? { reason: row!.reason } : {}) });
    return { row, indicatorOutput, audit, env: context().env };
  }

  // The M6 row of the client's rendered report.
  async function renderedM6({ audit, env }: Awaited<ReturnType<typeof recordedVerdictRow>>): Promise<string> {
    const document = assembleEngagementDocument(audit.recorded, env, audit.findings, {
      client: "C", subtitle: "s", date: "2026-12-31", commit: "abc", auditor: "a", confidential: true,
      overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
    });
    expect(document.conservation).toMatchObject({ ok: true, unaccounted: 0 });
    expect(validateFindings(document).errors).toEqual([]);
    const htmlPath = join(temporary(), "report.html");
    await renderReport(document, { htmlPath });
    return /<tr><td class="b">M6<\/td>[\s\S]*?<\/tr>/.exec(readFileSync(htmlPath, "utf8"))?.[0] ?? "";
  }

  it("a recorded verdict at run-audit covers every product file the indicator layer counted", async () => {
    const repo = tree({ "package.json": PACKAGE, ...Object.fromEntries(EXAMINED.map((path, i) => [path, source(`v${i}`)])), "src/a.test.cts": source("t") });
    // A second name for a folder is read under both names by both walks.
    symlinkSync("src", join(repo, "alias"));
    const aliased = EXAMINED.filter((path) => path.startsWith("src/")).map((path) => path.replace("src/", "alias/"));
    const { files, sidecar } = await packetOf(repo);

    const { row, indicatorOutput } = await recordedVerdictRow(repo, readPacketOmissions(sidecar, repo));
    const total = EXAMINED.length + aliased.length;
    expect(indicatorOutput).toContain(`(${total} product source,`);
    expect(readPacketOmissions(sidecar, repo).scope).toEqual({ packaged: total, total });
    expect(row?.reason).toBeUndefined();
    expect(row?.status).toBe("ran");
    expect(files).toEqual([...aliased, ...EXAMINED]);
  });

  // GitLab #3998: the two cases that read `ran` before the recorded packet was compared.
  it("M6 is partial for a source file added after the packet was built, though the counts still agree", async () => {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "tools/seed.test.ts": source("seed") });
    const { sidecar } = await packetOf(repo);
    const recorded = readPacketOmissions(sidecar, repo);
    renameSync(join(repo, "src/a.ts"), join(repo, "src/added.ts"));

    const { row, indicatorOutput } = await recordedVerdictRow(repo, recorded);
    expect(indicatorOutput).toContain("(1 product source,");
    expect(recorded.scope).toEqual({ packaged: 1, total: 1 });
    expect(row?.status).toBe("partial");
    expect(row?.reason).toContain("the M6 indicator layer examined 1 source file (src/added.ts) that the review packet behind a recorded M6 verdict neither held nor listed as left out");
    // The pass artifact holds digests, so it names no file the packet held.
    expect(JSON.stringify(recorded)).not.toContain("src/a.ts");
  });

  it("M6 is partial for a verdict whose record does not say which file rule built its packet", async () => {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a") });
    const { sidecar } = await packetOf(repo);
    const { population, ...older } = readPacketOmissions(sidecar, repo);
    expect(population?.rule).toBe(PACKET_FILE_RULE);

    const { row } = await recordedVerdictRow(repo, older);
    expect(row?.status).toBe("partial");
    expect(row?.reason).toContain("was built under an older file rule, or its record does not say which rule built it");
    expect(row?.reason).toContain("Rebuild the packet with simplify-scan --out");
  });

  it("M6 is partial, in the rendered report, for a source file rewritten after the packet was built (GitLab #4006)", async () => {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "src/b.ts": source("b") });
    const { sidecar } = await packetOf(repo);
    const recorded = readPacketOmissions(sidecar, repo);
    const unchanged = await recordedVerdictRow(repo, recorded);
    expect(unchanged.row?.reason).toBeUndefined();
    expect(unchanged.row?.status).toBe("ran");

    writeFileSync(join(repo, "src/a.ts"), source("rewritten"));
    const changed = await recordedVerdictRow(repo, recorded);
    expect(changed.row?.status).toBe("partial");
    const said = "1 source file (src/a.ts) that the review packet behind a recorded M6 verdict held has different content now";
    expect(changed.row?.reason).toContain(said);
    expect(await renderedM6(changed)).toContain(said);
  });

  const DECLARES = (name: string): string => JSON.stringify({ name: "p", dependencies: { [name]: "^1.0.0" } });
  it.each([
    ["replaced in the held manifest", (repo: string) => writeFileSync(join(repo, "package.json"), DECLARES("lodash")), "1 package.json manifest (package.json) that the review packet behind a recorded M6 verdict held declares different dependencies now"],
    ["added by a new manifest", (repo: string) => {
      mkdirSync(join(repo, "web"));
      writeFileSync(join(repo, "web/package.json"), DECLARES("lodash"));
    }, "1 package.json manifest (web/package.json) that declares dependencies now was neither held nor listed as left out"],
    ["removed with its manifest", (repo: string) => rmSync(join(repo, "package.json")), "1 package.json manifest that declared dependencies in the review packet behind a recorded M6 verdict is not found"],
  ])("M6 is partial, in the rendered report, for a dependency %s after the packet was built (GitLab #4086)", async (_label, change, said) => {
    const repo = tree({ "package.json": DECLARES("zod"), "src/a.ts": source("a") });
    const { sidecar } = await packetOf(repo);
    const recorded = readPacketOmissions(sidecar, repo);
    const unchanged = await recordedVerdictRow(repo, recorded);
    expect(unchanged.row?.reason).toBeUndefined();
    expect(unchanged.row?.status).toBe("ran");

    change(repo);
    const changed = await recordedVerdictRow(repo, recorded);
    expect(changed.row?.status).toBe("partial");
    expect(changed.row?.reason).toContain(said);
    expect(await renderedM6(changed)).toContain(said.replaceAll('"', "&quot;"));
  });

  // GitLab #4093: git does not list a file that is not yet added, so the indicator layer does not read it.
  const PAIR = { "package.json": PACKAGE, "src/a.ts": source("a"), "src/b.ts": source("b") };
  it.each([
    ["renamed and rewritten without a commit", (repo: string) => {
      renameSync(join(repo, "src/a.ts"), join(repo, "src/c.ts"));
      writeFileSync(join(repo, "src/c.ts"), source("rewritten"));
    }, "src/c.ts", 1],
    ["added beside the held files without a commit", (repo: string) => {
      writeFileSync(join(repo, "src/c.ts"), source("c"));
    }, "src/c.ts", 2],
  ])("M6 is partial, in the rendered report, for a source file %s in a git target (GitLab #4093)", async (_label, change, added, listed) => {
    const repo = tree(PAIR);
    git(repo, ["init", "-q"], ["add", "."], ["commit", "-qm", "r"]);
    const { sidecar } = await packetOf(repo);
    const recorded = readPacketOmissions(sidecar, repo);
    const unchanged = await recordedVerdictRow(repo, recorded);
    expect(unchanged.row?.reason).toBeUndefined();
    expect(unchanged.row?.status).toBe("ran");

    change(repo);
    const changed = await recordedVerdictRow(repo, recorded);
    expect(changed.indicatorOutput).toContain(`(${listed} product source,`);
    expect(changed.row?.status).toBe("partial");
    const said = `1 source file (${added}) that a review packet built now would take was neither held nor listed as left out by the review packet behind a recorded M6 verdict`;
    expect(changed.row?.reason).toContain(said);
    expect(await renderedM6(changed)).toContain(said);
  });

  it("does not report a generated file in a build folder, which no packet takes, as one the packet lacks (GitLab #4093)", async () => {
    const repo = tree(PAIR);
    const { sidecar } = await packetOf(repo);
    const recorded = readPacketOmissions(sidecar, repo);
    mkdirSync(join(repo, "build"));
    writeFileSync(join(repo, "build/vendor.min.js"), source("min"));

    const { row } = await recordedVerdictRow(repo, recorded);
    expect(row?.reason).toBeUndefined();
    expect(row?.status).toBe("ran");
  });

  // 523-S1-1: a record that does not hold one digest for each packed file has compared nothing for the others.
  const sha = (text: string): string => createHash("sha256").update(text).digest("hex");
  const entries = (contents: Record<string, string>) => Object.entries(contents);
  const damaged: [string, (contents: Record<string, string>) => Record<string, string>][] = [
    ["an empty object", () => ({})],
    ["junk keys", (contents) => Object.fromEntries(entries(contents).map((_, i) => [`junk${i}`, "junk"]))],
    ["keys of files the packet did not find", (contents) => Object.fromEntries(entries(contents).map(([, text], i) => [sha(`other${i}`), text]))],
    ["one missing entry", (contents) => Object.fromEntries(entries(contents).filter(([path]) => path !== sha("src/a.ts")))],
    ["a value that is not a digest", (contents) => ({ ...contents, [sha("src/a.ts")]: "not a digest" })],
  ];
  it.each(damaged)("M6 is partial for a rewritten file when the record's content digests are %s (523-S1-1)", async (_label, damage) => {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "src/b.ts": source("b") });
    const { sidecar } = await packetOf(repo);
    const recorded = readPacketOmissions(sidecar, repo);
    const population = recorded.population!;
    writeFileSync(join(repo, "src/a.ts"), source("rewritten"));

    const { row } = await recordedVerdictRow(repo, { ...recorded, population: { ...population, contents: damage(population.contents!) } });
    expect(row?.status).toBe("partial");
    expect(row?.reason).toContain("does not record the content of the files its review packet held");
  });

  it("compares the files of a hotspot-scoped packet, whose record holds fewer digests than the files found", async () => {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "src/b.ts": source("b") });
    const hotspots = join(temporary(), "hotspots.txt");
    writeFileSync(hotspots, "src/a.ts\n");
    const { sidecar } = await packetOf(repo, ["--hotspots", hotspots]);
    const recorded = readPacketOmissions(sidecar, repo);
    writeFileSync(join(repo, "src/a.ts"), source("rewritten"));

    const { row } = await recordedVerdictRow(repo, recorded);
    expect(row?.reason).toContain("1 source file (src/a.ts) that the review packet behind a recorded M6 verdict held has different content now");
    expect(row?.reason).not.toContain("does not record the content");
  });

  // A macOS disk takes one file under either letter case and either Unicode form, and lists the one it stored. This
  // preload gives a child that lookup below `repo`; on a disk that already does it, it changes nothing.
  function insensitiveDisk(repo: string): string[] {
    const shim = join(temporary(), "insensitive.mjs");
    writeFileSync(shim, `import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
const root = ${JSON.stringify(repo)};
const fold = (name) => name.normalize("NFC").toLowerCase();
const list = fs.readdirSync, lstat = fs.lstatSync, native = fs.realpathSync.native;
const stored = (path) => {
  if (typeof path !== "string" || !path.startsWith(root + "/")) return path;
  let at = root;
  for (const name of path.slice(root.length + 1).split("/")) {
    try { lstat(join(at, name)); at = join(at, name); continue; } catch {}
    let names;
    try { names = list(at); } catch { return path; }
    at = join(at, names.find((entry) => fold(entry) === fold(name)) ?? name);
  }
  return at;
};
for (const call of ["lstatSync", "statSync", "copyFileSync", "existsSync", "openSync", "readFileSync", "accessSync", "readdirSync", "opendirSync", "realpathSync"]) {
  const real = fs[call];
  fs[call] = (path, ...rest) => real(stored(path), ...rest);
}
fs.realpathSync.native = (path, ...rest) => native(stored(path), ...rest);
syncBuiltinESMExports();
`);
    return ["--import", shim];
  }

  it("matches a file git spells in another letter case or Unicode form than the disk (GitLab #3998)", async () => {
    const composed = "src/caf\u00e9.ts";
    const decomposed = "src/cafe\u0301.ts";
    const indexed = ["dist/card.ts", "src/button.ts", composed];
    const onDisk = ["dist/Card.ts", "src/Button.ts", decomposed];
    const repo = tree({ "package.json": PACKAGE, ...Object.fromEntries(indexed.map((path, i) => [path, source(`v${i}`)])) });
    git(repo, ["init", "-q"], ["-c", "core.precomposeunicode=false", "add", "."]);
    indexed.forEach((path, i) => renameSync(join(repo, path), join(repo, onDisk[i]!)));
    const preload = insensitiveDisk(repo);

    const out = join(temporary(), "packet.md");
    const run = await tsx([...preload, "src/cli/simplify-scan.ts", repo, "--out", out]);
    expect(run.status, run.stderr).toBe(0);
    expect(headings(readFileSync(out, "utf8"))).toEqual(onDisk);
    const { row, indicatorOutput } = await recordedVerdictRow(repo, readPacketOmissions(`${out}.omissions.json`, repo), preload);
    expect(indicatorOutput).toContain("(3 product source,");
    expect(row?.reason).toBeUndefined();
    expect(row?.status).toBe("ran");
  });

  it("leaves out of a build folder what the indicator layer does not read: configured output and generated files", async () => {
    const minified = `export const m="${"x".repeat(5000)}";\n`;
    const repo = tree({
      "package.json": `${JSON.stringify({ name: "fixture", version: "1.0.0", devDependencies: { vite: "5.0.0" } })}\n`,
      "src/a.ts": source("a"), "dist/bundled.js": source("bundled"), "build/z.ts": source("z"), "build/vendor.min.js": source("min"), "build/chunk.js": minified,
    });
    expect((await packetOf(repo)).files).toEqual(["build/z.ts", "src/a.ts"]);
  });

  it("in a git work tree takes only the tracked files of a build folder", async () => {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "src/new.cjs": source("untracked"), "build/z.ts": source("z"), "build/out.js": source("out"), ".next/server/page.js": source("page") });
    git(repo, ["init", "-q"], ["update-index", "--add", "package.json", "src/a.ts", "build/z.ts"]);
    expect((await packetOf(repo)).files).toEqual(["build/z.ts", "src/a.ts", "src/new.cjs"]);
  });

  // 472-R1-1: git lists a submodule as one entry with nothing beneath it, and the indicator layer's copy takes its folder whole.
  it("takes a submodule that stands at, or inside, a build-named folder", async () => {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "build/s.ts": source("s"), "dist/common/c.ts": source("c") });
    for (const nested of ["build", "dist/common"]) git(join(repo, nested), ["init", "-q"], ["add", "."], ["commit", "-qm", "n"]);
    git(repo, ["init", "-q"], ["add", "package.json", "src/a.ts", "build", "dist/common"]);
    const indicator = await tsx(["src/cli/static-detect.ts", repo]);
    expect(indicator.stdout).toContain("(3 product source,");
    expect((await packetOf(repo)).files).toEqual(["build/s.ts", "dist/common/c.ts", "src/a.ts"]);
  });

  // 472-R1-2: the generated-file rule saw only the hotspot-scoped files, so build output counted as unreviewed source.
  it("does not count generated build output as unreviewed source in a hotspot-scoped packet", async () => {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "build/v.min.js": source("min"), "dist/chunk.js": `export const m="${"x".repeat(5000)}";\n` });
    const hotspots = join(temporary(), "hotspots.txt");
    writeFileSync(hotspots, "src/a.ts\n");
    const packet = await packetOf(repo, ["--hotspots", hotspots]);
    expect(readPacketOmissions(packet.sidecar, repo).scope).toEqual({ packaged: 1, total: 1 });
    expect(packet.text).not.toContain("SCOPED REVIEW");
  });

  // 472-S1-2: the indicator layer's copy takes a link only with what it leads to.
  it("takes a link in a build folder only when git lists what it leads to", async () => {
    const repo = tree({ "package.json": PACKAGE, ".gitignore": ".env.local\nlocal.ts\n", ".env.local": source("MARKER"), "src/a.ts": source("a"), "tools/t.ts": source("t"), "tools/local.ts": source("local") });
    mkdirSync(join(repo, "dist"));
    for (const [link, to] of [["dist/env.js", "../.env.local"], ["dist/ok.ts", "../src/a.ts"], ["dist/shared", "../tools"]] as const) symlinkSync(to, join(repo, link));
    git(repo, ["init", "-q"], ["add", "."]);
    const packet = await packetOf(repo);
    expect(packet.files.filter((path) => path.startsWith("dist/"))).toEqual(["dist/ok.ts", "dist/shared/t.ts"]);
    expect(packet.text).not.toContain("MARKER");
  });

  const ignored = (path: string): void => {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, source("MARKER"));
  };
  const committed = (repo: string): string => {
    git(repo, ["init", "-q"], ["add", "."], ["commit", "-qm", "r"]);
    return repo;
  };
  const repository = (): string => committed(tree({ "package.json": PACKAGE, ".gitignore": "dist/\n", "src/a.ts": source("a") }));

  // The real M6 row for a packet run that stopped with `stderr`.
  async function m6Row(target: string, stderr: string) {
    const context: RunContext = {
      targetDir: target, env: { connected: false, dynamic: false, llm: true }, captureDir: temporary(), artifactsDir: temporary(),
      exists: existsSync, readFindings: () => [], readArtifact: () => undefined,
      exec: async (_command, argv) => {
        if (argv[0] === "detect-static") return { ok: true, output: "loaded 1 source files (1 product source, 0 config, 0 test/story)" };
        return { ok: false, output: stderr };
      },
    };
    const only = AUDIT_RUNNERS.map((runner) => runner.module === "M6" ? runner : { module: runner.module, producers: [], run: () => ({ status: "ran" as const, detail: "stand-in" }) });
    return (await runAudit(only, context)).recorded.find((entry) => entry.module === "M6");
  }
  async function refuses(target: string, cause: string, launcher: string[] = []): Promise<string> {
    const out = join(temporary(), "packet.md");
    const run = await tsx(["src/cli/simplify-scan.ts", target, "--out", out], launcher);
    expect(run.status, run.stderr).toBe(1);
    expect(existsSync(out)).toBe(false);
    expect(run.stderr).toContain(`NOT ASSESSED: ${cause}, so no review packet was built`);
    expect(run.stdout + run.stderr).not.toContain("MARKER");
    const row = await m6Row(target, run.stderr);
    expect(row?.status).toBe("partial");
    expect(row?.reason).toContain(`${cause}, so no review packet was built`);
    return run.stderr;
  }
  const NOT_LISTED = "git would not list the tracked files under the target";
  const UNTRACKED_BELOW = "the indicator layer reads untracked build-folder source that is not handed to reviewers";

  // 472-S1-1, 472-S2-2: the whole tree is read only where nothing says a repository is there. git answers "not a git
  // repository" for each damaged or orphaned one below.
  const refusingTargets: Record<string, (repo: string) => string> = {
    "a linked worktree the run does not name": (repo) => {
      const worktree = join(temporary(), "wt");
      git(repo, ["worktree", "add", "-q", worktree]);
      ignored(join(worktree, "dist/server.js"));
      return worktree;
    },
    "a damaged index": (repo) => {
      writeFileSync(join(repo, ".git/index"), "junk");
      return repo;
    },
    "a worktree whose main repository is gone": (repo) => {
      const worktree = join(temporary(), "wt");
      git(repo, ["worktree", "add", "-q", worktree]);
      renameSync(join(repo, ".git"), join(temporary(), "gone"));
      ignored(join(worktree, "dist/server.js"));
      return worktree;
    },
    "a damaged HEAD": (repo) => {
      writeFileSync(join(repo, ".git/HEAD"), "junk\n");
      return repo;
    },
    "a dangling .git link": (repo) => {
      rmSync(join(repo, ".git"), { recursive: true });
      symlinkSync(join(repo, "nowhere"), join(repo, ".git"));
      return repo;
    },
    "an empty .git folder above the target": (repo) => {
      rmSync(join(repo, ".git"), { recursive: true });
      mkdirSync(join(repo, ".git"));
      ignored(join(repo, "pkg/dist/server.js"));
      writeFileSync(join(repo, "pkg/a.ts"), source("a"));
      return join(repo, "pkg");
    },
  };
  it.each(Object.keys(refusingTargets))("builds no packet, and M6 says why, when git will not list a build folder's files: %s", async (name) => {
    const repo = repository();
    ignored(join(repo, "dist/server.js"));
    await refuses(refusingTargets[name]!(repo), NOT_LISTED);
  });

  // 472-S2-1: a submodule is one entry of git's list, which says nothing of which files beneath it are tracked.
  const belowTargets: Record<string, () => string> = {
    "a submodule's ignored output": () => {
      const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "build/z/z.ts": source("z"), "packages/lib/src/l.ts": source("l"), "packages/lib/.gitignore": "dist/\n" });
      committed(join(repo, "build/z"));
      committed(join(repo, "packages/lib"));
      committed(repo);
      ignored(join(repo, "packages/lib/dist/server.js"));
      return repo;
    },
    "a submodule's submodule": () => {
      const repo = tree({ "package.json": PACKAGE, "lib/inner/.gitignore": "dist/\n", "lib/inner/i.ts": source("i"), "lib/l.ts": source("l") });
      for (const dir of ["lib/inner", "lib", "."]) committed(join(repo, dir));
      ignored(join(repo, "lib/inner/dist/server.js"));
      return repo;
    },
    "a link into a submodule's ignored file": () => {
      const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "packages/lib/.gitignore": ".env.local\n" });
      committed(join(repo, "packages/lib"));
      ignored(join(repo, "packages/lib/.env.local"));
      mkdirSync(join(repo, "dist"));
      symlinkSync("../packages/lib/.env.local", join(repo, "dist/e.js"));
      return committed(repo);
    },
    "a repository below a target that is none": () => {
      const repo = tree({ "package.json": PACKAGE, "app/.gitignore": "dist/\n", "app/a.ts": source("a") });
      committed(join(repo, "app"));
      ignored(join(repo, "app/dist/server.js"));
      return repo;
    },
  };
  it.each(Object.keys(belowTargets))("builds no packet, rather than hand over or drop what only the indicator copy reads: %s", async (name) => {
    const stderr = await refuses(belowTargets[name]!(), UNTRACKED_BELOW);
    expect(stderr).toContain("holds 1 build-folder source file(s) git does not list");
  });

  // A submodule added by git keeps its repository in the target's own, which the run names to have its files listed.
  it("takes only the tracked build files of a submodule whose repository the run names, and builds nothing unnamed", async () => {
    const lib = committed(tree({ ".gitignore": "dist/\n", "src/l.ts": source("l"), "build/t.ts": source("t") }));
    const repo = repository();
    git(repo, ["-c", "protocol.file.allow=always", "submodule", "add", "-q", lib, "packages/lib"], ["commit", "-qm", "s"]);
    await refuses(repo, NOT_LISTED);

    vi.stubEnv("HARVEY_REVIEWED_REPOSITORY", repo);
    expect((await packetOf(repo)).files).toEqual(["packages/lib/build/t.ts", "packages/lib/src/l.ts", "src/a.ts"]);
    ignored(join(repo, "packages/lib/dist/server.js"));
    await refuses(repo, UNTRACKED_BELOW);
  });

  // 472-R3-2: for a target that is no repository the copy leaves worktree folders out, so their files stop nothing.
  it("does not stop for a build file in a linked worktree, which the indicator copy leaves out", async () => {
    const repo = tree({ "r1/package.json": PACKAGE, "r1/build/z.ts": source("z"), "r1/src/l.ts": source("l") });
    committed(join(repo, "r1"));
    git(join(repo, "r1"), ["worktree", "add", "-q", join(repo, "r1/.claude/worktrees/w")]);
    const indicator = await tsx(["src/cli/static-detect.ts", repo]);
    expect(indicator.stdout).toContain("(2 product source,");
    expect((await packetOf(repo)).files).toEqual(["r1/.claude/worktrees/w/src/l.ts", "r1/build/z.ts", "r1/src/l.ts"]);
  });

  // 472-R3-1: asking a closed folder whether it holds a `.git` entry is refused (GitLab #2571).
  const skipUnrefused = REFUSED === undefined;
  const closedFolders: [string, string, number, string][] = [
    ["a closed build folder", "build/z.ts", 0o000, "build/"],
    ["a closed folder inside build", "build/locked/q.ts", 0o000, "build/locked/"],
    ["a list-only folder inside dist", "dist/listonly/q.ts", 0o444, "dist/listonly/q.ts"],
  ];
  it.skipIf(skipUnrefused).each(closedFolders)("names what it may not open in a target that is no repository: %s (skipped where the process may open everything and setpriv cannot stop it)", async (_name, file, mode, named) => {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), [file]: source("closed") });
    const closed = join(repo, dirname(file));
    chmodSync(closed, mode);
    try {
      const packet = await packetOf(repo, [], REFUSED);
      expect(packet.files).toEqual(["src/a.ts"]);
      expect(readPacketOmissions(packet.sidecar, repo).unreadable).toEqual([named]);
    } finally {
      chmodSync(closed, 0o700);
    }
  });

  it.skipIf(skipUnrefused)("stops with the reason, not a stack trace, when a listed submodule folder may not be searched (skipped where the process may open everything and setpriv cannot stop it)", async () => {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "build/s.ts": source("s") });
    committed(join(repo, "build"));
    git(repo, ["init", "-q"], ["add", "package.json", "src/a.ts", "build"]);
    chmodSync(join(repo, "build"), 0o444);
    try {
      expect(await refuses(repo, NOT_LISTED, REFUSED)).not.toContain("EACCES");
    } finally {
      chmodSync(join(repo, "build"), 0o700);
    }
  });

  it.skipIf(skipUnrefused)("names a listed submodule that stands in a folder it may not search (skipped where the process may open everything and setpriv cannot stop it)", async () => {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "build/p/lib/s.ts": source("s") });
    committed(join(repo, "build/p/lib"));
    git(repo, ["init", "-q"], ["add", "package.json", "src/a.ts", "build/p/lib"]);
    chmodSync(join(repo, "build/p"), 0o444);
    try {
      const packet = await packetOf(repo, [], REFUSED);
      expect(packet.files).toEqual(["src/a.ts"]);
      expect(readPacketOmissions(packet.sidecar, repo).unreadable).toEqual(["build/p/lib/"]);
    } finally {
      chmodSync(join(repo, "build/p"), 0o700);
    }
  });

  // GitLab #4239: a link out of the target, a named pipe and a file the audit may not read, all added after the packet was
  // built. A packet built now leaves each of them out, so the row must not say one "would take" it.
  it.skipIf(skipUnrefused)("words a file the audit cannot read apart from one a packet built now would take (skipped where the process may open everything and setpriv cannot stop it) (GitLab #4239)", async () => {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "src/b.ts": source("b") });
    const { sidecar } = await packetOf(repo);
    const recorded = readPacketOmissions(sidecar, repo);
    const outside = join(temporary(), "outside.ts");
    writeFileSync(outside, source("outside"));
    symlinkSync(outside, join(repo, "src/out.ts"));
    expect(spawnSync("mkfifo", [join(repo, "src/pipe.ts")]).status).toBe(0);
    writeFileSync(join(repo, "src/locked.ts"), source("locked"));
    chmodSync(join(repo, "src/locked.ts"), 0o000);
    try {
      const run = await recordedVerdictRow(repo, recorded, [], REFUSED);
      expect(run.row?.status).toBe("partial");
      const said = "3 source files (src/locked.ts, src/out.ts, src/pipe.ts) are in the target now";
      expect(run.row?.reason).toContain(said);
      expect(run.row?.reason).not.toContain("that a review packet built now would take");
      expect(await renderedM6(run)).toContain(said);
    } finally {
      chmodSync(join(repo, "src/locked.ts"), 0o600);
    }
  });

  // GitLab #4262: names that are in the target and in none of the source files a packet built now would take, so the row
  // missed them: one in a build-named folder (its readability is asked before the packet takes it) and a link to nothing.
  const HELD = "neither held nor listed as left out by the review packet behind a recorded M6 verdict";
  type Added = { path: string; make: (path: string) => void };
  const locked = (path: string): Added => ({ path, make: (at) => { writeFileSync(at, source("locked")); chmodSync(at, 0o000); } });
  const pipe = (path: string): Added => ({ path, make: (at) => expect(spawnSync("mkfifo", [at]).status).toBe(0) });
  const broken = (path: string): Added => ({ path, make: (at) => symlinkSync("gone-to-nowhere", at) });

  async function addedAfterThePacket(added: Added[], launcher: string[] = []) {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "build/z.ts": source("z"), "pkgs/w/w.ts": source("w") });
    const { sidecar } = await packetOf(repo);
    const recorded = readPacketOmissions(sidecar, repo);
    for (const one of added) one.make(join(repo, one.path));
    try {
      const run = await recordedVerdictRow(repo, recorded, [], launcher);
      const document = await renderedM6(run);
      expect(run.row?.status).toBe("partial");
      return { reason: run.row?.reason ?? "", document };
    } finally {
      for (const one of added) if (existsSync(join(repo, one.path)) && lstatSync(join(repo, one.path)).isFile()) chmodSync(join(repo, one.path), 0o600);
    }
  }
  const says = (run: { reason: string; document: string }, ...sentences: string[]): void => {
    for (const sentence of sentences) {
      expect(run.reason).toContain(sentence);
      expect(run.document).toContain(sentence);
    }
    expect(run.reason).not.toContain("that a review packet built now would take");
  };

  it.skipIf(skipUnrefused)("names a file in a build folder that the audit may not read, added after the packet was built (skipped where the process may open everything and setpriv cannot stop it) (GitLab #4262)", async () => {
    says(await addedAfterThePacket([locked("build/locked.ts")], REFUSED), `1 source file (build/locked.ts) is in the target now but was ${HELD}, and it is not readable as a source file`, "would leave it out and the reviewers did not judge it");
  });

  it("names a named pipe in a build folder added after the packet was built (GitLab #4262)", async () => {
    says(await addedAfterThePacket([pipe("build/pipe.ts")]), `1 source file (build/pipe.ts) is in the target now but was ${HELD}, and it is not readable as a source file`);
  });

  it("words one unreadable source file in the singular (GitLab #4262)", async () => {
    says(await addedAfterThePacket([pipe("src/pipe.ts")]), "and it is not readable as a source file");
  });

  it("names a link to nothing added after the packet was built, as unresolved (GitLab #4262)", async () => {
    const run = await addedAfterThePacket([broken("src/broken.ts")]);
    says(run, "1 symbolic link (src/broken.ts) in the target now could not be resolved and is not listed as left out by the review packet behind a recorded M6 verdict, so a packet built now would not read it");
    expect(run.reason).not.toContain("source file (src/broken.ts)");
  });

  it.skipIf(skipUnrefused)("names all of them in one run, and counts a package.json apart from the source files (skipped where the process may open everything and setpriv cannot stop it) (GitLab #4262)", async () => {
    const run = await addedAfterThePacket([broken("src/broken.ts"), pipe("build/pipe.ts"), locked("pkgs/w/package.json"), broken("build/gone.ts"), locked("build/locked.ts")], REFUSED);
    says(
      run,
      `2 source files (build/locked.ts, build/pipe.ts) are in the target now but were ${HELD}, and they are not readable as source files`,
      `2 symbolic links (build/gone.ts, src/broken.ts) in the target now could not be resolved and are not listed as left out`,
      "1 package.json file (pkgs/w/package.json) in the target now cannot be read and is not listed as left out",
    );
  });

  it.each([
    ["one", [pipe("pkgs/w/package.json")], "1 package.json file (pkgs/w/package.json) in the target now cannot be read and is not listed"],
    ["a link to nothing", [broken("pkgs/w/package.json")], "1 symbolic link (pkgs/w/package.json) in the target now could not be resolved and is not listed"],
  ])("does not count an unreadable package.json as a source file: %s (GitLab #4262)", async (_label, added, said) => {
    const run = await addedAfterThePacket(added);
    says(run, said);
    expect(run.reason).not.toContain("source file");
  });

  // GitLab #4086 beside #4262: a manifest the packet held gets the one sentence about it, and a new one the other.
  it.each([
    ["a named pipe", pipe("package.json")],
    ["a link to nothing", broken("package.json")],
  ])("says once that a held package.json now %s cannot be read, beside a new unreadable one (GitLab #4086)", async (_label, replaced) => {
    const heldGone: Added = { path: replaced.path, make: (at) => { rmSync(at); replaced.make(at); } };
    const run = await addedAfterThePacket([heldGone, pipe("pkgs/w/package.json")]);
    says(
      run,
      "1 package.json manifest (package.json) could not be read now, so whether the dependencies declared there differ",
      "1 package.json file (pkgs/w/package.json) in the target now cannot be read and is not listed as left out",
    );
    expect(run.reason).not.toContain("symbolic link");
    expect(run.reason).not.toContain("are not found");
    expect(run.reason.split("(package.json)")).toHaveLength(2);
  });

  // 472-R3-1: a file git does not list, in a list-only folder of a nested repository, is asked about by itself.
  const listOnlyBelow: [string, boolean][] = [
    ["a target that is no repository", false],
    ["a submodule of a git target", true],
  ];
  it.skipIf(skipUnrefused).each(listOnlyBelow)("names an unlisted file it may not ask about in a nested repository's list-only build folder: %s (skipped where the process may open everything and setpriv cannot stop it)", async (_name, submodule) => {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "r1/src/l.ts": source("l") });
    committed(join(repo, "r1"));
    if (submodule) git(repo, ["init", "-q"], ["add", "package.json", "src/a.ts", "r1"]);
    ignored(join(repo, "r1/build/o.ts"));
    chmodSync(join(repo, "r1/build"), 0o444);
    try {
      const packet = await packetOf(repo, [], REFUSED);
      expect(packet.files).toEqual(["r1/src/l.ts", "src/a.ts"]);
      expect(packet.text).not.toContain("MARKER");
      expect(readPacketOmissions(packet.sidecar, repo).unreadable).toEqual(["r1/build/o.ts"]);
    } finally {
      chmodSync(join(repo, "r1/build"), 0o700);
    }
  });

  // A folder that only looks like a submodule: git would answer for the repository above it.
  it("builds no packet when a listed submodule folder holds files and no repository", async () => {
    const repo = tree({ "package.json": PACKAGE, "src/a.ts": source("a"), "build/z.ts": source("z") });
    committed(join(repo, "build"));
    git(repo, ["init", "-q"], ["add", "package.json", "src/a.ts", "build"]);
    rmSync(join(repo, "build/.git"), { recursive: true });
    await refuses(repo, NOT_LISTED);
  });
});
