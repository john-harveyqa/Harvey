import { existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { boundedTextCache, createCitedFileReader, createInstallCheck, normalizeKnipReportPaths } from "./knip-cited-files.js";

// 414-R4-2, 414-S4-1: what is read and held is counted per file, not per spelling of its name. The measure is work (loads
// and characters held), not time.
describe("normalizeKnipReportPaths", () => {
  const dir = "/work/target";

  it("gives every spelling of one file the same path, in the file list and on the issues", () => {
    const spellings = ["a/b.yml", "./a/b.yml", "a/./b.yml", "x/../a/b.yml", "a//b.yml", `${dir}/a/b.yml`, `${dir}/x/../a/b.yml`];
    const report = { files: [...spellings], issues: spellings.map((file) => ({ file })) };
    normalizeKnipReportPaths(report, dir);
    expect(new Set(report.files)).toEqual(new Set(["a/b.yml"]));
    expect(new Set(report.issues.map((issue) => issue.file))).toEqual(new Set(["a/b.yml"]));
  });

  // A path outside the run folder reaches here only inside the boundary (refuseKnipReportOutside runs first): a member's
  // run reports a sibling member as `../../packages/ui/x.ts`. It is written relative too, climbing as little as it can.
  it("writes a path outside the run folder relative to it, in its shortest form", () => {
    const report = { files: ["../out.yml", "/work/packages/ui/x.ts", "../target/../../work/packages/ui/x.ts", "..dots/x.yml"], issues: [] };
    normalizeKnipReportPaths(report, dir);
    expect(report.files).toEqual(["../out.yml", "../packages/ui/x.ts", "../packages/ui/x.ts", "..dots/x.yml"]);
  });

  // 423-S1-1, 423-R1-1: the run folder given through a link (any macOS target under /tmp or /var/folders), and the
  // report naming a project file by its real path. It stayed absolute and became an M5 row's title.
  it("writes a path that names the run folder by its real path relative to it", () => {
    const report = { files: ["/private/work/target/src/a.ts", "/work/target/src/b.ts", "/private/work/packages/ui/x.ts"], issues: [{ file: "/private/work/target/src/a.ts" }] };
    normalizeKnipReportPaths(report, dir, "/private/work/target");
    expect(report.files).toEqual(["src/a.ts", "src/b.ts", "../packages/ui/x.ts"]);
    expect(report.issues).toEqual([{ file: "src/a.ts" }]);
  });
});

describe("boundedTextCache, keyed by file identity", () => {
  const dirs: string[] = [];
  const temp = (): string => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "harvey-cited-identity-")));
    dirs.push(dir);
    return dir;
  };
  afterEach(() => {
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });
  // The function both CLI sites call: stat, key by device and inode, read only on a miss.
  const reader = (totalLimit: number) => {
    const cache = createCitedFileReader(totalLimit);
    const read: string[] = [];
    const text = (path: string): string | undefined =>
      cache.read(path, 64 * 1024 * 1024, (loaded) => {
        read.push(loaded);
        return readFileSync(loaded, "utf8");
      })?.text;
    return { text, read, cache };
  };

  it("loads one file once whether it is named by a link, a hard link or a path written another way", () => {
    const dir = temp();
    writeFileSync(join(dir, "abcdef.yml"), "catalog:\n");
    symlinkSync(join(dir, "abcdef.yml"), join(dir, "s1"));
    linkSync(join(dir, "abcdef.yml"), join(dir, "hard"));
    mkdirSync(join(dir, "x"));
    const { text, read, cache } = reader(64 * 1024 * 1024);
    for (const name of ["abcdef.yml", "s1", "hard", "./abcdef.yml", "x/../abcdef.yml", "x/../s1"]) expect(text(join(dir, name))).toBe("catalog:\n");
    expect(read).toHaveLength(1);
    expect(cache.loads()).toBe(1);
  });

  // A file system that ignores case (APFS, the default) gives the variants of a name one identity. On one that does not,
  // the variants are not files and the row is skipped, so this asserts only what the host can show.
  it("loads one file once whatever case it is named in, where the file system ignores case", () => {
    const dir = temp();
    mkdirSync(join(dir, "abcdef"));
    writeFileSync(join(dir, "abcdef", ".yarnrc.yml"), "catalog:\n");
    const variants = ["ABCdef", "abcDEF", "AbCdEf", "ABCDEF"].map((name) => join(dir, name, ".yarnrc.yml"));
    const exists = variants.filter((path) => existsSync(path));
    const { text, read } = reader(64 * 1024 * 1024);
    for (const path of [join(dir, "abcdef", ".yarnrc.yml"), ...exists]) text(path);
    expect(read).toHaveLength(1);
  });

  it("holds one copy of a 2 MiB text named 100 ways", () => {
    const dir = temp();
    const big = "x".repeat(2 * 1024 * 1024);
    writeFileSync(join(dir, "pnpm-workspace.yaml"), big);
    for (let i = 0; i < 99; i += 1) symlinkSync(join(dir, "pnpm-workspace.yaml"), join(dir, `link-${i}`));
    const { text, read } = reader(64 * 1024 * 1024);
    const held = new Set<string | undefined>([text(join(dir, "pnpm-workspace.yaml"))]);
    for (let i = 0; i < 99; i += 1) held.add(text(join(dir, `link-${i}`)));
    expect(read).toHaveLength(1);
    expect(held.size).toBe(1);
    expect([...held][0]).toBe(big);
  });

  it("stops holding text past the total limit, and a file past it reads as undefined", () => {
    const loads: string[] = [];
    const cache = boundedTextCache(10);
    const get = (key: string) => cache.get(key, () => {
      loads.push(key);
      return "x".repeat(4);
    });
    expect([get("a"), get("b"), get("c"), get("d")]).toEqual(["xxxx", "xxxx", undefined, undefined]);
    expect(get("c")).toBeUndefined();
    expect(loads).toEqual(["a", "b", "c", "d"]);
  });

  it("gives two names of one file the same identity, and two files different ones", () => {
    const dir = temp();
    writeFileSync(join(dir, "a.yml"), "a\n");
    writeFileSync(join(dir, "b.yml"), "b\n");
    symlinkSync(join(dir, "a.yml"), join(dir, "a-link"));
    const cited = createCitedFileReader(1024);
    const read = (name: string) => cited.read(join(dir, name), 1024, (path) => readFileSync(path, "utf8"));
    expect(read("a-link")?.identity).toBe(read("a.yml")?.identity);
    expect(read("b.yml")?.identity).not.toBe(read("a.yml")?.identity);
  });

  it("reads nothing for a directory, a missing file or a file over the size limit", () => {
    const dir = temp();
    mkdirSync(join(dir, "d"));
    writeFileSync(join(dir, "big.yml"), "x".repeat(11));
    const cited = createCitedFileReader(1024);
    let loads = 0;
    const read = (name: string) => cited.read(join(dir, name), 10, () => {
      loads += 1;
      return "x";
    });
    expect([read("d"), read("missing.yml"), read("big.yml")]).toEqual([undefined, undefined, undefined]);
    expect(loads).toBe(0);
  });

  // 414-R6-1: the identity logic lives in createCitedFileReader and nowhere else, so these tests run the lines the CLI
  // runs; what remains to hold is that both CLI sites go through it and neither keys a cache by path again.
  it("is the only way src/cli/quality-scan.ts keys a cited file's text", () => {
    const source = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "cli", "quality-scan.ts"), "utf8");
    expect(source.match(/createCitedFileReader\(KNIP_SEARCH_LIMIT\)/g)).toHaveLength(3);
    expect(source.match(/\b(?:texts|cited|runTexts)\.read\(/g)).toHaveLength(4);
    expect(source).not.toMatch(/boundedTextCache|fileIdentityKey/);
  });

  it("does not load again a file that could not be read", () => {
    const cache = boundedTextCache(10);
    let loads = 0;
    const get = () => cache.get("/x", () => {
      loads += 1;
      return undefined;
    });
    expect([get(), get()]).toEqual([undefined, undefined]);
    expect(loads).toBe(1);
  });
});

// GitLab #2463: knip learns which program a package provides from its installed copy (node_modules/<name>/package.json in the
// workspace folder, else the run folder), and looks a binary up in the workspace that owns the cited file and then in that
// workspace's ancestors, so a declared package that is not installed there makes its programs "unlisted".
describe("createInstallCheck", () => {
  const dirs: string[] = [];
  const temp = (): string => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "harvey-uninstalled-")));
    dirs.push(dir);
    return dir;
  };
  afterEach(() => {
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });
  const install = (base: string, name: string): void => {
    mkdirSync(join(base, "node_modules", name), { recursive: true });
    writeFileSync(join(base, "node_modules", name, "package.json"), JSON.stringify({ name }));
  };
  const manifest = (dependencies: Record<string, string> = {}, devDependencies: Record<string, string> = {}): string => JSON.stringify({ dependencies, devDependencies });
  const place = (dir: string, text: string): void => {
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "package.json"), text);
  };
  /** The check over real folders, reading each manifest the way the CLI's reader does (identity from stat). */
  const check = (runDir: string, workspaceDirs: string[], statLimit = 20_000) => {
    const reader = createCitedFileReader(64 * 1024 * 1024);
    return createInstallCheck({ runDir, workspaceDirs, statLimit, readManifest: (path) => reader.read(path, 2 * 1024 * 1024, (loaded) => readFileSync(loaded, "utf8")) });
  };
  const TOOLS = manifest({ left: "1" }, { "@scope/tool": "1", typescript: "5" });

  it("is true when a declared dependency or devDependency is missing, and false when all are installed", () => {
    const run = temp();
    place(run, TOOLS);
    expect(check(run, []).declaresUninstalled("a.mjs")).toBe(true);
    for (const name of ["left", "@scope/tool"]) install(run, name);
    expect(check(run, []).declaresUninstalled("a.mjs")).toBe(true);
    install(run, "typescript");
    expect(check(run, []).declaresUninstalled("a.mjs")).toBe(false);
  });

  // 436-R2-1 (a, c): a package.json in a folder that is not a knip workspace decides nothing, so the root's answer stands.
  it("lets the root workspace decide for a file under a folder whose package.json is not a workspace", () => {
    const run = temp();
    place(run, manifest({}, { typescript: "5" }));
    place(join(run, "scripts"), JSON.stringify({ type: "module" }));
    expect(check(run, []).declaresUninstalled("scripts/build.mjs")).toBe(true);
  });

  // 436-R2-1 (d, d2): the reverse. A non-workspace manifest that declares an uninstalled package does not demote a root
  // that declares nothing, installed or not.
  it("never lets a non-workspace package.json demote a row", () => {
    const run = temp();
    place(run, manifest());
    place(join(run, "scripts"), manifest({}, { zx: "1" }));
    expect(check(run, []).declaresUninstalled("scripts/build.mjs")).toBe(false);
    expect(check(run, [join(run, "scripts")]).declaresUninstalled("scripts/build.mjs")).toBe(true);
  });

  // 436-R2-1 (b, b2): knip checks the owning workspace and then its ancestors; an install at the root removes the row.
  it("climbs from the owning workspace through its ancestor workspaces, as knip does", () => {
    const run = temp();
    const member = join(run, "packages", "utils");
    place(run, manifest({}, { typescript: "5" }));
    place(member, manifest());
    expect(check(run, [member]).declaresUninstalled("packages/utils/package.json")).toBe(true);
    install(run, "typescript");
    expect(check(run, [member]).declaresUninstalled("packages/utils/package.json")).toBe(false);
  });

  it("does not climb to a sibling workspace, and answers false for a file outside the run folder", () => {
    const run = temp();
    const [one, two] = [join(run, "packages", "one"), join(run, "packages", "two")];
    place(run, manifest());
    place(one, manifest({}, { typescript: "5" }));
    place(two, manifest());
    const found = check(run, [one, two]);
    expect(found.declaresUninstalled("packages/two/x.mjs")).toBe(false);
    expect(found.declaresUninstalled("packages/one/x.mjs")).toBe(true);
    expect(found.declaresUninstalled("../elsewhere/x.mjs")).toBe(false);
  });

  it("looks in the run folder as well as the workspace folder, as knip does", () => {
    const run = temp();
    const member = join(run, "apps", "web");
    place(member, TOOLS);
    for (const name of ["left", "@scope/tool", "typescript"]) install(run, name);
    expect(check(run, [member]).declaresUninstalled("apps/web/x.mjs")).toBe(false);
  });

  // 436-R2-2: the budget counts lookups per (folder, name), so hoisted lookups are shared; once it is spent the answer is
  // main's (false), never "not installed".
  it("shares each lookup across workspaces, and gives main's answer once the run's lookups are spent", () => {
    const run = temp();
    const members = [1, 2, 3, 4, 5].map((i) => join(run, "packages", `m${i}`));
    place(run, manifest());
    for (const member of members) place(member, manifest({ left: "1" }, { typescript: "5" }));
    for (const name of ["left", "typescript"]) install(run, name);
    // Two names, each found at the run folder after one miss in the member folder: 4 lookups for the first member, and
    // the run folder's two are shared by the other four members (2 more each).
    const shared = check(run, members, 4 + 4 * 2);
    for (const member of members) expect(shared.declaresUninstalled(`${member.slice(run.length + 1)}/x.mjs`)).toBe(false);

    // One folder, one declared package that is not installed: one lookup answers true, and with none left the answer is false.
    const missing = temp();
    place(missing, manifest({}, { typescript: "5" }));
    expect(check(missing, [], 1).declaresUninstalled("a.mjs")).toBe(true);
    expect(check(missing, [], 0).declaresUninstalled("a.mjs")).toBe(false);
  });

  // 436-S1-1: a manifest is parsed once per file identity, whatever the folder spellings that reach it.
  it("parses one manifest once when links give its folder many spellings", () => {
    const run = temp();
    place(run, TOOLS);
    const links = Array.from({ length: 10 }, (_, i) => join(run, `l${i}`));
    for (const link of links) symlinkSync(".", link, "dir");
    const found = check(run, links);
    for (const [i] of links.entries()) found.declaresUninstalled(`l${i}/x.mjs`);
    expect(found.parses()).toBe(1);
  });

  it("does not count optional or peer dependencies, a name that is not a package name, or a manifest it cannot read", () => {
    for (const text of [
      JSON.stringify({ dependencies: { left: "1" }, optionalDependencies: { fsevents: "1" }, peerDependencies: { react: "1" } }),
      JSON.stringify({ dependencies: { "../../etc": "1", "/abs": "1" } }),
      "{not json", "[]", "null", "42",
    ]) {
      const run = temp();
      install(run, "left");
      place(run, text);
      expect(check(run, []).declaresUninstalled("a.mjs"), text).toBe(false);
    }
  });
});
