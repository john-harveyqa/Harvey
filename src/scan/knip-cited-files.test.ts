import { existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { statSafe } from "../fs-walk.js";
import { boundedTextCache, fileIdentityKey, normalizeKnipReportPaths } from "./knip-cited-files.js";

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

  it("leaves a path that resolves outside the run folder as written, for the refusal that runs first", () => {
    const report = { files: ["../out.yml", "/etc/hosts", "..dots/x.yml"], issues: [] };
    normalizeKnipReportPaths(report, dir);
    expect(report.files).toEqual(["../out.yml", "/etc/hosts", "..dots/x.yml"]);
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
  // What execKnip does for each cited name: stat it, key the text by device and inode, read only on a miss.
  const reader = (totalLimit: number) => {
    const cache = boundedTextCache(totalLimit);
    const read: string[] = [];
    const text = (path: string): string | undefined => {
      const info = statSafe(path)!;
      return cache.get(fileIdentityKey(info), () => {
        read.push(path);
        return readFileSync(path, "utf8");
      });
    };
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
