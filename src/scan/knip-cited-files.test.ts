import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { boundedTextCache, normalizeKnipReportPaths } from "./knip-cited-files.js";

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

describe("boundedTextCache", () => {
  const dir = "/work/target";
  const load = (texts: Record<string, string>) => {
    const read: string[] = [];
    const cache = boundedTextCache(64 * 1024 * 1024, (path) => {
      read.push(path);
      return texts[path];
    });
    return { cache, read };
  };

  it("loads a file once however it is spelled, when the key is the resolved path", () => {
    const { cache, read } = load({ [resolve(dir, ".yarnrc.yml")]: "catalog:\n" });
    const spellings = [".yarnrc.yml", "./.yarnrc.yml", "x/../.yarnrc.yml", "a/b/../../.yarnrc.yml", "./x/./../.yarnrc.yml", "q//../.yarnrc.yml", "z/../x/../.yarnrc.yml", ".//.yarnrc.yml", "y/./../.yarnrc.yml", "w/../.yarnrc.yml"];
    for (const spelling of spellings) expect(cache.get(resolve(dir, spelling))).toBe("catalog:\n");
    expect(read).toHaveLength(1);
    expect(cache.loads()).toBe(1);
  });

  it("holds one copy of a 2 MiB text named 100 ways", () => {
    const big = "x".repeat(2 * 1024 * 1024);
    const { cache, read } = load({ [resolve(dir, "pnpm-workspace.yaml")]: big });
    const held = new Set<string | undefined>();
    for (let i = 0; i < 100; i += 1) held.add(cache.get(resolve(dir, `${"d/../".repeat(i % 7)}${"./".repeat(i % 5)}pnpm-workspace.yaml`)));
    expect(read).toHaveLength(1);
    expect(held.size).toBe(1);
    expect([...held][0]).toBe(big);
  });

  it("stops holding text past the total limit, and a file past it reads as undefined", () => {
    const loads: string[] = [];
    const cache = boundedTextCache(10, (key) => {
      loads.push(key);
      return "x".repeat(4);
    });
    expect([cache.get("a"), cache.get("b"), cache.get("c"), cache.get("d")]).toEqual(["xxxx", "xxxx", undefined, undefined]);
    expect(cache.get("c")).toBeUndefined();
    expect(loads).toEqual(["a", "b", "c", "d"]);
  });

  it("does not load again a file that could not be read", () => {
    const { cache, read } = load({});
    expect([cache.get("/x"), cache.get("/x")]).toEqual([undefined, undefined]);
    expect(read).toHaveLength(1);
  });
});
