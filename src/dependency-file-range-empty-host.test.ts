// GitLab#3600: a `file:` dependency range whose printed form has an empty host (`file:///srv/...`, or a relative path with a
// query, which a URL parse rewrites to three slashes) printed every path segment and the fragment unjudged, because the shared
// rule (maskSourceTokens, src/sbom.ts) returned a source with no host as written. It reaches the client through
// redactDependencyRange, the SUP-NON-REGISTRY finding, the HTML, the SARIF and the stored-range validator. Every credential
// here is built at run time from parts.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { redactDependencyRange, reprintStoredFindings, validateFindings, type Finding } from "./findings.js";
import { maskSourceTokens } from "./sbom.js";
import { checkNonRegistryDependencies } from "./scan/supply-chain.js";
import { toSarif } from "./sarif.js";
import { buildHtml } from "../report-template/render.mjs";

function randomness(seed: number): () => number {
  let state = seed;
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return (t ^ (t >>> 14)) >>> 0;
  };
}
const MIXED = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const draw = (next: () => number, length: number): string => Array.from({ length }, () => MIXED[next() % MIXED.length]!).join("");

const example = JSON.parse(readFileSync(new URL("../report-template/findings.atc.json", import.meta.url), "utf8"));
const WORDS = [["to", "ken"], ["api", "_key"], ["pass", "word"]].map((parts) => parts.join(""));

// The four shapes of the issue, then the other spellings that end at the same empty host.
const SHAPES: [string, (word: string, body: string) => string][] = [
  ["relative path, equals sign, query", (word, body) => `file:../${word}=${body}/lib?x=1`],
  ["relative path, space, query", (word, body) => `file:../${word} ${body}/lib?x=1`],
  ["three slashes, equals sign", (word, body) => `file:///srv/${word}=${body}/lib`],
  ["three slashes, bare token last", (_word, body) => `file:///srv/lib/${body}`],
  ["four slashes", (word, body) => `file:////srv/${word}=${body}/lib`],
  ["upper-case scheme", (word, body) => `FILE:///srv/${word}=${body}/lib`],
  ["git over file", (word, body) => `git+file:///srv/${word}=${body}/lib.git`],
  ["encoded space", (word, body) => `file:///srv/${word}%20${body}/lib`],
  ["relative path, keyed fragment", (word, body) => `file:../${word}=${body}/lib#a=b`],
  ["token as the fragment", (_word, body) => `file:///srv/lib#${body}`],
];
const ISSUE_SHAPES = 4;

interface Row { shape: string; range: string; body: string }
function rows(seed: number, perShape: number, shapes = SHAPES): Row[] {
  const next = randomness(seed);
  return shapes.flatMap(([shape, build]) => Array.from({ length: perShape }, (_, i) => {
    const body = draw(next, 24);
    return { shape, range: build(WORDS[i % WORDS.length]!, body), body };
  }));
}

describe("GitLab#3600: a file: range with an empty host has its path judged", () => {
  it("hides distinct random bodies in the helper, the finding, the HTML and the SARIF, and printing twice changes nothing", () => {
    const all = rows(3600, 30);
    expect(all).toHaveLength(SHAPES.length * 30);
    expect(new Set(all.map((row) => row.body)).size).toBe(all.length);
    const printed: string[] = [];
    for (const row of all) {
      const once = redactDependencyRange(row.range);
      if (once.includes(row.body)) printed.push(`helper: ${row.shape}`);
      if (redactDependencyRange(once) !== once) printed.push(`printed twice differs: ${row.shape}`);
      if (maskSourceTokens(maskSourceTokens(row.range)) !== maskSourceTokens(row.range)) printed.push(`masked twice differs: ${row.shape}`);
      const [finding] = checkNonRegistryDependencies([{ manifest: "package.json", name: "lib", range: row.range }]);
      expect(finding, row.shape).toBeDefined();
      if (JSON.stringify(finding).includes(row.body)) printed.push(`finding: ${row.shape}`);
      if (JSON.stringify(toSarif([finding!], { coverage: [] })).includes(row.body)) printed.push(`sarif: ${row.shape}`);
      if (buildHtml({ meta: {}, findings: [finding] } as never).includes(row.body)) printed.push(`html: ${row.shape}`);
    }
    expect([...new Set(printed)]).toEqual([]);
  });

  it("judges many ranges in one run, in two orders, with ordinary paths beside them", () => {
    const hidden = rows(36001, 3);
    const ordinary = ["file:///srv/packages/my-lib", "file:///home/dev/password-reset-flow", "file:///srv/token-bucket-limiter/lib"];
    const mixed = hidden.flatMap((row, i) => [{ range: row.range, body: row.body }, { range: ordinary[i % ordinary.length]!, body: "" }]);
    for (const ordered of [mixed, [...mixed].reverse()]) {
      const findings = checkNonRegistryDependencies(ordered.map((row, i) => ({ manifest: "package.json", name: `lib${i}`, range: row.range })));
      const texts = [JSON.stringify(findings), JSON.stringify(toSarif(findings, { coverage: [] })), buildHtml({ meta: {}, findings } as never)];
      expect(ordered.filter((row) => row.body !== "" && texts.some((text) => text.includes(row.body))).map((row) => row.range.replace(row.body, "<body>")).slice(0, 3)).toEqual([]);
      for (const range of ordinary) expect(texts[0]).toContain(range);
      expect(validateFindings({ ...example, findings }).errors).toEqual([]);
    }
  });

  it("rejects a stored range that holds one and reprints an older report hidden", () => {
    for (const row of rows(36002, 3, SHAPES.slice(0, ISSUE_SHAPES))) {
      const [finding] = checkNonRegistryDependencies([{ manifest: "package.json", name: "lib", range: row.range }]);
      expect(validateFindings({ ...example, findings: [finding] }).errors).toEqual([]);
      const edge = finding!.dependencyRangeEvidence!.edges[0]!;
      // What main stored for this range: its own print, which held the body.
      const range = /\?/.test(row.range) ? `${new URL(row.range).href.split("?")[0]}?[redacted]` : row.range;
      const stored = { ...finding!, evidence: finding!.evidence.split(edge.range).join(range), dependencyRangeEvidence: { ...finding!.dependencyRangeEvidence!, edges: [{ ...edge, range, redacted: false }] } } as Finding;
      expect(JSON.stringify(stored), row.shape).toContain(row.body);
      const rejected = validateFindings({ ...example, findings: [stored] });
      expect(rejected.ok, row.shape).toBe(false);
      expect(rejected.errors.join("\n")).toContain("dependencyRangeEvidence");
      const reprinted = reprintStoredFindings([stored]);
      expect(reprinted.errors).toEqual([]);
      expect(JSON.stringify(reprinted.findings), row.shape).not.toContain(row.body);
    }
  });

  it("prints an ordinary file: path with an empty host as it did before, an archive named by its commit included", () => {
    const commit = "0123456789abcdef0123456789abcdef01234567";
    // Each of these printed as written on main (measured there), and still does.
    const asWritten = [
      "file:///srv/lib", "file:///srv/packages/my-lib", "file:///srv/vendor/lodash-4.17.21.tgz", `file:///srv/vendor/${commit}.tgz`, `file:///srv/vendor/${commit}.tar.gz`,
      "file:///C:/Users/dev/project/lib", "file:///home/dev/work/token-bucket-limiter/lib", "file:///home/dev/password-reset-flow", "file:///srv/inboxapp-service-2024/lib",
      "file:///srv/disk-usage-analyzer-rewrite/v1.2.3/lib.tgz", "file:///opt/releases/2024/build-1234/app.tar.gz", "file:///srv/a%20b/lib", "file:///srv/deadbeefcafe/lib",
      "file:///srv/lib/", "file:///srv//lib", "file:////srv/lib", "FILE:///srv/Lib", "file:///", "file://", "file:///srv/lib#main", "file:///srv/lib#semver:^1.2.3",
      "git+file:///srv/repos/lib.git", "git+file:///srv/repos/lib.git#v1.2.3", "file:///srv/vendor/0123456789ab….tgz", "file:///srv/redacted/lib",
    ];
    for (const range of asWritten) {
      expect(redactDependencyRange(range), range).toBe(range);
      expect(maskSourceTokens(range), range).toBe(range);
      const [finding] = checkNonRegistryDependencies([{ manifest: "package.json", name: "lib", range }]);
      expect(finding!.dependencyRangeEvidence!.edges[0]!.range, range).toBe(range);
      expect(validateFindings({ ...example, findings: [finding] }).errors).toEqual([]);
    }
    // A query is dropped as before, and the path beside it stays.
    expect(redactDependencyRange("file:///srv/lib?x=1")).toBe("file:///srv/lib?[redacted]");
    expect(redactDependencyRange("file:./packages/a?x=1")).toBe("file:///packages/a?[redacted]");
  });
});
