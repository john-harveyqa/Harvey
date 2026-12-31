import { describe, expect, it, vi } from "vitest";
import { readWorkspaceYaml } from "./client-workspace-yaml.js";
import { catalogFileKey, knipToFindings, type KnipReport } from "./quality-scan.js";

// The real parser, counted. What these rows pin is work (how many times a file is parsed, and for which entries),
// not elapsed time, which measures the host as well as the code (docs/runbooks/flaky-test-policy.md, growth rows).
vi.mock("./client-workspace-yaml.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./client-workspace-yaml.js")>();
  return { ...actual, readWorkspaceYaml: vi.fn(actual.readWorkspaceYaml) };
});
const parseSpy = vi.mocked(readWorkspaceYaml);

const run = (report: KnipReport, files: Record<string, string | { identity: string; text: string }>): string[] => {
  parseSpy.mockClear();
  return knipToFindings(report, {}, new Set(), new Set(), new Set(), new Set(), new Map(Object.entries(files).map(([key, file]) => [key, typeof file === "string" ? { identity: `file named ${key}`, text: file } : file])))
    .filter((f) => f.title.includes("catalog")).map((f) => f.title);
};
const issueCiting = (file: string, names: string[]): KnipReport["issues"][number] =>
  ({ file, exports: [], types: [], catalog: names.map((name) => ({ name })) });

// 414-R3-2, 414-S3-1: the cited file is the audited project's to size and to name.
describe("the YAML a catalog row is placed by", () => {
  it("parses one cited file once however many issues and entries cite it", () => {
    const text = "catalog:\n  a: 1\n  b: 1\n";
    const report: KnipReport = { files: [], issues: [1, 2, 3, 4].map(() => issueCiting("pnpm-workspace.yaml", ["a", "b"])) };
    expect(run(report, { "pnpm-workspace.yaml": text })).toHaveLength(4);
    expect(parseSpy).toHaveBeenCalledTimes(1);
  });

  // 414-R4-2: a report names one file many ways. The text map holds the file under every spelling here, which is what a
  // caller that keys by the string as written builds; one parse is all it costs.
  it("parses one file once however its path is written", () => {
    const spellings = [".yarnrc.yml", "./.yarnrc.yml", "x/../.yarnrc.yml", "./x/../.yarnrc.yml", "a/b/../../.yarnrc.yml", "././.yarnrc.yml", "y/./../.yarnrc.yml", "z/../x/../.yarnrc.yml", ".//.yarnrc.yml", "q/../.yarnrc.yml"];
    const text = "catalog:\n  a: 1\n";
    const files = Object.fromEntries(spellings.map((spelling) => [spelling, text]));
    const report: KnipReport = { files: [], issues: spellings.map((spelling) => issueCiting(spelling, ["a"])) };
    expect(run(report, files)).toHaveLength(10);
    expect(parseSpy).toHaveBeenCalledTimes(1);
    expect(new Set(spellings.map(catalogFileKey))).toEqual(new Set([".yarnrc.yml"]));
  });

  // 414-S3-1: a file system that ignores case or Unicode form, and a link inside the target, give one file many names
  // that no rewriting of the written path can join. The CLI reads such a file once (keyed by device and inode) and
  // hands every name the same text, so the parse is keyed by the text.
  // The parse cache is keyed by the file's identity, which the CLI computes with the read; the key is not the text, whose
  // hash V8 takes from the length alone past 16,383 characters (414-R6-3).
  it("parses one file once when four case variants of a path and a link to it all carry its identity", () => {
    const text = "catalog:\n  a: 1\n";
    const names = ["abcdef/.yarnrc.yml", "ABCdef/.yarnrc.yml", "abcDEF/.yarnrc.yml", "ABCDEF/.yarnrc.yml", "s1/.yarnrc.yml"];
    const report: KnipReport = { files: [], issues: names.map((name) => issueCiting(name, ["a"])) };
    expect(run(report, Object.fromEntries(names.map((name) => [name, { identity: "16777230:4242", text }])))).toHaveLength(5);
    expect(parseSpy).toHaveBeenCalledTimes(1);
  });

  it("parses two files of identical text twice, because the key is the file and not the text", () => {
    const text = "catalog:\n  a: 1\n";
    const files = { "pnpm-workspace.yaml": { identity: "1:10", text }, "sub/pnpm-workspace.yaml": { identity: "1:11", text } };
    const report: KnipReport = { files: [], issues: Object.keys(files).map((name) => issueCiting(name, ["a"])) };
    run(report, files);
    expect(parseSpy).toHaveBeenCalledTimes(2);
  });

  // 414-R6-2: a library warning per unknown tag went to stderr, unredacted and unbounded.
  it("writes nothing to stderr for a text full of unknown tags", () => {
    const warned = vi.spyOn(process, "emitWarning").mockImplementation(() => undefined);
    const written = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    try {
      const text = `catalog:\n  a: 1\n${Array.from({ length: 500 }, (_, i) => `t${i}: !unknown${i} v\n`).join("")}`;
      run({ files: [], issues: [issueCiting("pnpm-workspace.yaml", ["a"])] }, { "pnpm-workspace.yaml": text });
      expect(parseSpy).toHaveBeenCalledTimes(1);
      expect(warned).not.toHaveBeenCalled();
      expect(written).not.toHaveBeenCalled();
    } finally {
      warned.mockRestore();
      written.mockRestore();
    }
  });

  // 414-S3-1: the parse has its own total budget, whatever the names, links or number of distinct files.
  it("parses no more than the budget of characters over 40 distinct near-cap files", () => {
    const filler = `# ${"x".repeat(1022)}\n`.repeat(2044);
    const texts = Array.from({ length: 40 }, (_, i) => `${filler}overrides:\n  a${i}: 1\n`);
    for (const text of texts) expect(text.length).toBeLessThanOrEqual(2 * 1024 * 1024);
    expect(texts[0]!.length).toBeGreaterThan(2 * 1024 * 1024 - 4096);
    const names = texts.map((_, i) => `pkg${i}/pnpm-workspace.yaml`);
    const report: KnipReport = { files: [], issues: names.map((name, i) => issueCiting(name, [`a${i}`])) };
    const titles = run(report, Object.fromEntries(names.map((name, i) => [name, texts[i]!])));
    const parsedCharacters = parseSpy.mock.calls.reduce((sum, call) => sum + String(call[0]).length, 0);
    expect(parsedCharacters).toBeLessThanOrEqual(4 * 1024 * 1024);
    expect(parseSpy.mock.calls.length).toBeGreaterThan(0);
    // A text with no catalog is the package.json catalog's (bun) when it was parsed; every file past the budget is not
    // parsed, and its row names no package manager.
    expect(titles).toHaveLength(40);
    expect(titles.filter((title) => title.includes("bun catalog"))).toHaveLength(parseSpy.mock.calls.length);
  });

  // GitLab#3801: aliases cost the parser their number, so a file with many is read like any other.
  it("places a catalog in a text of 600 anchors and 600 aliases", () => {
    const text = `catalog:\n  a: 1\n${Array.from({ length: 600 }, (_, i) => `x${i}: &a${i} [1]\ny${i}: *a${i}\n`).join("")}`;
    const found = run({ files: [], issues: [issueCiting("pnpm-workspace.yaml", ["a"])] }, { "pnpm-workspace.yaml": text, "package.json": "{}" });
    expect(found).toEqual(["Unused pnpm catalog entry declared in pnpm-workspace.yaml"]);
  });

  it("parses each different cited file once, in either order", () => {
    const files = { "pnpm-workspace.yaml": "catalog:\n  a: 1\n", ".yarnrc.yml": "catalog:\n  a: 2\n" };
    for (const order of [["pnpm-workspace.yaml", ".yarnrc.yml"], [".yarnrc.yml", "pnpm-workspace.yaml"]]) {
      const report: KnipReport = { files: [], issues: [...order, ...order].map((file) => issueCiting(file, ["a"])) };
      run(report, files);
      expect(parseSpy).toHaveBeenCalledTimes(2);
    }
  });

  it.each(["package.json", "big.yaml", "other.yml", ".yarnrc.yaml", "sub/catalog.yaml"])("never parses %s", (file) => {
    run({ files: [], issues: [issueCiting(file, ["a"])] }, { [file]: "catalog:\n  a: 1\n" });
    expect(parseSpy).not.toHaveBeenCalled();
  });

  it("asks the shared bounded parser for the two catalog sections and nothing else", () => {
    const text = "catalog:\n  a: 1\n";
    run({ files: [], issues: [issueCiting("pnpm-workspace.yaml", ["a"])] }, { "pnpm-workspace.yaml": text });
    expect(parseSpy).toHaveBeenCalledWith(text, ["catalog", "catalogs"]);
  });

  it("places a catalog of 150,000 keys in a text under the size cap, and four forged issues citing it cost one parse", () => {
    const names = Array.from({ length: 150_000 }, (_, i) => `k${i}`);
    const text = `catalog:\n${names.map((n) => `  ${n}: 1\n`).join("")}`;
    expect(text.length).toBeLessThan(2 * 1024 * 1024);
    const report: KnipReport = { files: [], issues: [1, 2, 3, 4].map(() => issueCiting("pnpm-workspace.yaml", ["k0", "k149999"])) };
    expect(run(report, { "pnpm-workspace.yaml": text })).toEqual(Array(4).fill("Unused catalog entries reported at pnpm-workspace.yaml"));
    expect(parseSpy).toHaveBeenCalledTimes(1);
  });
});
