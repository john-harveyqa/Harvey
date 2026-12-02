import { describe, expect, it, vi } from "vitest";
import { parse } from "yaml";
import { catalogFileKey, knipToFindings, type KnipReport } from "./quality-scan.js";

// The real parser, counted. What these rows pin is work (how many times a file is parsed, and with which options),
// not elapsed time, which measures the host as well as the code (docs/runbooks/flaky-test-policy.md, growth rows).
vi.mock("yaml", async (importOriginal) => {
  const actual = await importOriginal<typeof import("yaml")>();
  return { ...actual, parse: vi.fn(actual.parse) };
});
const parseSpy = vi.mocked(parse);

const run = (report: KnipReport, files: Record<string, string>): string[] => {
  parseSpy.mockClear();
  return knipToFindings(report, {}, new Set(), new Set(), new Set(), new Set(), new Map(Object.entries(files)))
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
  it("parses one file once however its path is spelled", () => {
    const spellings = [".yarnrc.yml", "./.yarnrc.yml", "x/../.yarnrc.yml", "./x/../.yarnrc.yml", "a/b/../../.yarnrc.yml", "././.yarnrc.yml", "y/./../.yarnrc.yml", "z/../x/../.yarnrc.yml", ".//.yarnrc.yml", "q/../.yarnrc.yml"];
    const text = "catalog:\n  a: 1\n";
    const files = Object.fromEntries(spellings.map((spelling) => [spelling, text]));
    const report: KnipReport = { files: [], issues: spellings.map((spelling) => issueCiting(spelling, ["a"])) };
    expect(run(report, files)).toHaveLength(10);
    expect(parseSpy).toHaveBeenCalledTimes(1);
    expect(new Set(spellings.map(catalogFileKey))).toEqual(new Set([".yarnrc.yml"]));
  });

  it("parses each different cited file once, in either order", () => {
    const files = { "pnpm-workspace.yaml": "catalog:\n  a: 1\n", ".yarnrc.yml": "catalog:\n  a: 1\n" };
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

  it("parses with the quadratic duplicate-key check and the line-position work switched off", () => {
    const text = "catalog:\n  a: 1\n";
    run({ files: [], issues: [issueCiting("pnpm-workspace.yaml", ["a"])] }, { "pnpm-workspace.yaml": text });
    expect(parseSpy).toHaveBeenCalledWith(text, { uniqueKeys: false, prettyErrors: false });
  });

  it("places a catalog of 150,000 keys in a text under the size cap, and four forged issues citing it cost one parse", () => {
    const names = Array.from({ length: 150_000 }, (_, i) => `k${i}`);
    const text = `catalog:\n${names.map((n) => `  ${n}: 1\n`).join("")}`;
    expect(text.length).toBeLessThan(2 * 1024 * 1024);
    const report: KnipReport = { files: [], issues: [1, 2, 3, 4].map(() => issueCiting("pnpm-workspace.yaml", ["k0", "k149999"])) };
    expect(run(report, { "pnpm-workspace.yaml": text })).toEqual(Array(4).fill("Unused catalog entries declared in pnpm-workspace.yaml"));
    expect(parseSpy).toHaveBeenCalledTimes(1);
  });
});
