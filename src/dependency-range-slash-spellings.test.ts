// GitLab#3756: an http(s) dependency range written with three or more slashes, with backslashes, with one slash or with none
// is the same address to a URL parser as the one written with two, but the shared rule (maskSourceTokens, src/sbom.ts) saw an
// empty host and returned it as written: host, path and fragment unjudged. The comments on the issue add three neighbours:
// `git+file:` with fewer than two slashes, a source with whitespace in it (read as prose, so a bare token as its last segment
// or its fragment printed), and a source with no scheme. Each reaches the client through redactDependencyRange, the
// SUP-NON-REGISTRY finding, the HTML, the SARIF and the stored-range validator. Every credential here is built at run time
// from parts.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { redactDependencyRange, reprintStoredFindings, validateFindings, type Finding } from "./findings.js";
import { lockfileSourceForReport, maskSourceTokens } from "./sbom.js";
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

type Shape = [string, (word: string, body: string) => string];
// Where a body stands in an address, after the spelling of the scheme and its slashes. The address written with two slashes
// hid each of these on main.
const PLACES: Shape[] = [
  ["word=value in a repository's middle segment", (word, body) => `example.com/org/${word}=${body}/lib.git`],
  ["token as a tarball's file name", (_word, body) => `example.com/a/b/${body}.tgz`],
  ["token as the last segment", (_word, body) => `example.com/org/${body}`],
  ["token as the fragment", (_word, body) => `example.com/org/lib.git#${body}`],
  ["token as a host label", (_word, body) => `${body}.example.com/org/lib.git`],
];
// The spellings a URL parser reads as two slashes. The first seven are the rows of the issue; the four-slash row is its bar.
const SPELLINGS: [string, string][] = [
  ["https, three slashes", "https:///"], ["http, three slashes", "http:///"], ["https, four slashes", "https:////"], ["https, five slashes", "https://///"],
  ["upper-case https, three slashes", "HTTPS:///"], ["git+https, three slashes", "git+https:///"], ["git+http, three slashes", "git+http:///"],
  ["git+https, four slashes", "git+https:////"], ["no scheme, three slashes", "///"], ["no scheme, four slashes", "////"],
  ["https, three backslashes", "https:\\\\\\"], ["https, slash backslash slash", "https:/\\/"], ["https, two backslashes", "https:\\\\"], ["https, one slash", "https:/"],
  ["https, no slash", "https:"], ["no scheme, three backslashes", "\\\\\\"], ["no scheme, two backslashes", "\\\\"],
];
const SLASH_SHAPES: Shape[] = SPELLINGS.flatMap(([spelling, lead]) => PLACES.map(([place, build]): Shape => [`${spelling}: ${place}`, (word, body) => `${lead}${build(word, body)}`]));
const ISSUE_SHAPES = 7 * PLACES.length;

// `git+` before a local scheme, written with fewer than two slashes.
const GIT_FILE_SHAPES: Shape[] = [["git+file, one slash", "git+file:/srv/"], ["git+file, no slash", "git+file:srv/"], ["git+file, relative", "git+file:../"], ["git+file, backslashes", "git+file:\\\\srv\\"], ["upper-case git+file", "GIT+FILE:/srv/"], ["git+link, relative", "git+link:../"]].flatMap(([spelling, lead]): Shape[] => [
  [`${spelling}: word=value in a folder`, (word, body) => `${lead}${word}=${body}/lib`],
  [`${spelling}: token as the last segment`, (_word, body) => `${lead}lib/${body}`],
  [`${spelling}: token as the fragment`, (_word, body) => `${lead}lib#${body}`],
]);

// A source with whitespace in it. The word=value rows were hidden on main and stay hidden; the others printed.
const WHITESPACE: [string, string][] = [["blank", " "], ["tab", "\t"], ["line break", "\n"]];
const SPACED_SHAPES: Shape[] = [["file, three slashes", "file:///srv/"], ["file, relative", "file:../"], ["git+file, three slashes", "git+file:///srv/"], ["https", "https://example.com/"], ["git+https", "git+https://example.com/"], ["https, three slashes", "https:///example.com/"], ["no scheme", "//example.com/"], ["github shorthand", "github:"]].flatMap(([spelling, lead]): Shape[] => [
  ...WHITESPACE.flatMap(([name, ws]): Shape[] => [
    [`${spelling}, ${name} in a folder: token as the last segment`, (_word, body) => `${lead}my${ws}dir/${body}`],
    [`${spelling}, ${name} in a folder: token as the fragment`, (_word, body) => `${lead}my${ws}dir/lib#${body}`],
    [`${spelling}, ${name} in a folder: word=value in a folder`, (word, body) => `${lead}my${ws}dir/${word}=${body}/lib`],
  ]),
  [`${spelling}, trailing blank: token as the last segment`, (_word, body) => `${lead}lib/${body} `],
  [`${spelling}, blank before the fragment: token as the fragment`, (_word, body) => `${lead}lib #${body}`],
]);
const SPACED_HOST_SHAPES: Shape[] = [["https", "https://"], ["https, three slashes", "https:///"], ["https, backslashes", "https:\\\\"], ["no scheme", "//"], ["no scheme, leading blank, backslashes", " \\\\"]].map(([spelling, lead]): Shape => [`${spelling}, blank in a folder: token as a host label`, (_word, body) => `${lead}${body}.example.com:8443/my dir/lib.git`]);
const SHAPES = [...SLASH_SHAPES, ...GIT_FILE_SHAPES, ...SPACED_SHAPES, ...SPACED_HOST_SHAPES];

interface Row { shape: string; range: string; body: string }
// A body is one the address written with two slashes hides, as a last segment and as a tarball's file name. A draw the rule
// reads as a name there (about one in a thousand: it printed on main and still prints) is drawn again; `redrawn` counts those.
const hiddenWithTwoSlashes = (body: string): boolean => !maskSourceTokens(`https://example.com/org/${body}`).includes(body) && !maskSourceTokens(`https://example.com/a/b/${body}.tgz`).includes(body);
let redrawn = 0;
function rows(seed: number, perShape: number, shapes = SHAPES): Row[] {
  const next = randomness(seed);
  return shapes.flatMap(([shape, build]) => Array.from({ length: perShape }, (_, i) => {
    let body = draw(next, 24);
    for (; !hiddenWithTwoSlashes(body); redrawn++) body = draw(next, 24);
    return { shape, range: build(WORDS[i % WORDS.length]!, body), body };
  }));
}

describe("GitLab#3756: every spelling of an address is judged as the address is", () => {
  // Every shape with 30 bodies of its own, drawn once; checked a group of shapes at a time so no one test holds them all.
  const ALL = rows(3756, 30);
  const GROUP = 28 * 30;
  it("draws 30 distinct bodies a shape", () => {
    expect(ALL).toHaveLength(SHAPES.length * 30);
    expect(new Set(ALL.map((row) => row.body)).size).toBe(ALL.length);
    expect(redrawn).toBeLessThan(ALL.length / 100);
    expect(Math.ceil(ALL.length / GROUP)).toBe(7);
  });

  it.each([0, 1, 2, 3, 4, 5, 6])("hides distinct random bodies in the helper, the finding, the HTML and the SARIF, and printing twice changes nothing (shapes group %i of 7)", (group) => {
    const printed: string[] = [];
    for (const row of ALL.slice(group * GROUP, (group + 1) * GROUP)) {
      const once = redactDependencyRange(row.range);
      if (once.includes(row.body)) printed.push(`helper: ${row.shape}`);
      if (redactDependencyRange(once) !== once) printed.push(`printed twice differs: ${row.shape}`);
      if (maskSourceTokens(maskSourceTokens(row.range)) !== maskSourceTokens(row.range)) printed.push(`masked twice differs: ${row.shape}`);
      if (lockfileSourceForReport(row.range).includes(row.body)) printed.push(`lockfile helper: ${row.shape}`);
      const [finding] = checkNonRegistryDependencies([{ manifest: "package.json", name: "lib", range: row.range }]);
      expect(finding, row.shape).toBeDefined();
      if (JSON.stringify(finding).includes(row.body)) printed.push(`finding: ${row.shape}`);
      if (JSON.stringify(toSarif([finding!], { coverage: [] })).includes(row.body)) printed.push(`sarif: ${row.shape}`);
      if (buildHtml({ meta: {}, findings: [finding] } as never).includes(row.body)) printed.push(`html: ${row.shape}`);
    }
    expect([...new Set(printed)]).toEqual([]);
  });

  it("hides a hexadecimal token of 32, 40 or 64 characters as the fragment or the last segment of a source with whitespace", () => {
    const next = randomness(37565);
    const hex = (length: number): string => Array.from({ length }, () => "0123456789abcdef"[next() % 16]!).join("");
    const printed: string[] = [];
    let rows = 0;
    for (const [spelling, lead] of [["https", "https://example.com/"], ["git+https", "git+https://example.com/"], ["https, three slashes", "https:///example.com/"], ["file, relative", "file:../"], ["file, three slashes", "file:///srv/"], ["git+file, one slash", "git+file:/srv/"]] as const) {
      for (const [name, ws] of WHITESPACE) for (const length of [32, 40, 64]) for (const place of ["fragment", "last segment"] as const) for (let i = 0; i < 6; i++) {
        const body = hex(length);
        const range = place === "fragment" ? `${lead}my${ws}dir/lib#${body}` : `${lead}my${ws}dir/${body}`;
        // A commit-named folder on the client's own disk is a vendored copy and prints, with whitespace or without (GitLab#2708).
        if (place === "last segment" && /file:/.test(lead)) continue;
        rows++;
        const shape = `${spelling}, ${name} in a folder, ${length} characters as the ${place}`;
        const once = redactDependencyRange(range);
        if (once.includes(body)) printed.push(`helper: ${shape}`);
        if (redactDependencyRange(once) !== once) printed.push(`printed twice differs: ${shape}`);
        // The fragment prints what the same fragment of a source without whitespace prints: the prefix of 12 characters.
        if (place === "fragment" && !once.endsWith(`#${body.slice(0, 12)}…`)) printed.push(`not the prefix: ${shape}`);
        const [finding] = checkNonRegistryDependencies([{ manifest: "package.json", name: "lib", range }]);
        expect(finding, shape).toBeDefined();
        if (JSON.stringify(finding).includes(body)) printed.push(`finding: ${shape}`);
        if (JSON.stringify(toSarif([finding!], { coverage: [] })).includes(body)) printed.push(`sarif: ${shape}`);
        if (buildHtml({ meta: {}, findings: [finding] } as never).includes(body)) printed.push(`html: ${shape}`);
      }
    }
    expect(rows).toBe(6 * 3 * 3 * 6 + 3 * 3 * 3 * 6);
    expect([...new Set(printed)]).toEqual([]);
  });

  it("prints an http(s) address in any spelling as the same address written with two slashes prints", () => {
    const next = randomness(37561);
    const places: Shape[] = [...PLACES, ["nothing to hide, a repository", () => "example.com/org/lib.git#v1.2.3"], ["nothing to hide, a tarball", () => "example.com/a/b/lib-1.2.3.tgz"], ["nothing to hide, a port", () => "example.com:8443/org/lib"]];
    const differs: string[] = [];
    for (const scheme of ["https:", "http:", "git+https:", "git+http:"]) for (const slashes of ["", "/", "///", "////", "/////", "\\\\", "\\\\\\", "/\\", "\\/"]) for (const [place, build] of places) for (let i = 0; i < 5; i++) {
      const tail = build(WORDS[i % WORDS.length]!, draw(next, 24));
      if (redactDependencyRange(`${scheme}${slashes}${tail}`) !== redactDependencyRange(`${scheme}//${tail}`)) differs.push(`${scheme}${slashes} ${place}`);
    }
    expect([...new Set(differs)]).toEqual([]);
  });

  it("judges many ranges in one run, in two orders, with ordinary sources beside them", () => {
    const hidden = rows(37562, 1);
    const ordinary = ["https://example.com/org/password-reset-flow.git", "git+https://example.com/org/token-bucket-limiter.git#v1.2.3", "file:../My Projects/lib"];
    const mixed = hidden.flatMap((row, i) => [{ range: row.range, body: row.body }, { range: ordinary[i % ordinary.length]!, body: "" }]);
    for (const ordered of [mixed, [...mixed].reverse()]) {
      const findings = checkNonRegistryDependencies(ordered.map((row, i) => ({ manifest: "package.json", name: `lib${i}`, range: row.range })));
      const texts = [JSON.stringify(findings), JSON.stringify(toSarif(findings, { coverage: [] })), buildHtml({ meta: {}, findings } as never)];
      expect(ordered.filter((row) => row.body !== "" && texts.some((text) => text.includes(row.body))).map((row) => row.range.replace(row.body, "<body>")).slice(0, 3)).toEqual([]);
      for (const range of ordinary) expect(texts[0]).toContain(JSON.stringify(range).slice(1, -1));
      expect(validateFindings({ ...example, findings }).errors).toEqual([]);
    }
  });

  it("rejects a stored range that holds one and reprints an older report hidden", () => {
    // What main stored for each of these: the range as it was written, which held the body.
    const shapes = [...SLASH_SHAPES.slice(0, ISSUE_SHAPES), ...GIT_FILE_SHAPES.slice(0, 3), ...SPACED_SHAPES.slice(0, 2)];
    for (const row of rows(37563, 2, shapes)) {
      const [finding] = checkNonRegistryDependencies([{ manifest: "package.json", name: "lib", range: row.range }]);
      expect(validateFindings({ ...example, findings: [finding] }).errors, row.shape).toEqual([]);
      const edge = finding!.dependencyRangeEvidence!.edges[0]!;
      const stored = { ...finding!, evidence: finding!.evidence.split(edge.range).join(row.range), dependencyRangeEvidence: { ...finding!.dependencyRangeEvidence!, edges: [{ ...edge, range: row.range, redacted: false }] } } as Finding;
      expect(JSON.stringify(stored), row.shape).toContain(row.body);
      const rejected = validateFindings({ ...example, findings: [stored] });
      expect(rejected.ok, row.shape).toBe(false);
      expect(rejected.errors.join("\n")).toContain("dependencyRangeEvidence");
      const reprinted = reprintStoredFindings([stored]);
      expect(reprinted.errors, row.shape).toEqual([]);
      expect(JSON.stringify(reprinted.findings), row.shape).not.toContain(row.body);
    }
  });

  it("prints an ordinary source as it did before, whitespace and a share on a file server included", () => {
    const commit = "0123456789abcdef0123456789abcdef01234567";
    // Each of these printed as written on main (measured there), and still does.
    const asWritten = [
      "https://example.com/org/lib.git", "https://example.com/org/lib.git#v1.2.3", "git+https://example.com:8443/org/token-bucket-limiter.git",
      "http://example.com/org/password-reset-flow.git", "//example.com/org/lib", "\\\\server\\share\\lib", "\\\\server\\share\\My Projects\\lib",
      "file:../My Projects/lib", "file:///srv/My Projects/packages/my-lib", "link:../web-app copy/ui", "file:../lib ", "git+file:///srv/repos/my repo/lib.git#v1.2.3",
      "git+file:/srv/repos/lib.git", "git+file:../repos/lib.git#main", "git+file:\\\\srv\\repos\\lib.git", "github:org/lib", "github:org/lib#semver:^1.2.3", "org/lib#main",
      "https://example.com/one and https://other.example/two", "git+https://example.com/org/lib.git (see the readme)", "github:org/lib or gitlab:org/lib",
"https://example.com/My Projects/password-reset-flow/lib.git#feature/login", "file:///srv/redacted/my dir/lib",
    ];
    const NO_FINDING = ["link:../web-app copy/ui", "org/lib#main"];
    const noFinding: string[] = [];
    for (const range of asWritten) {
      expect(redactDependencyRange(range), JSON.stringify(range)).toBe(range);
      expect(maskSourceTokens(range), JSON.stringify(range)).toBe(range);
      const [finding] = checkNonRegistryDependencies([{ manifest: "package.json", name: "lib", range }]);
      // A `link:` source and a bare `owner/repo#ref` raise no finding; every other row does.
      if (!finding) noFinding.push(range);
      else {
        expect(finding.dependencyRangeEvidence!.edges[0]!.range, JSON.stringify(range)).toBe(range);
        expect(validateFindings({ ...example, findings: [finding] }).errors).toEqual([]);
      }
    }
    expect(noFinding).toEqual(NO_FINDING);
    // An ordinary address in another spelling prints with two slashes, as a URL parser reads it; a share prints as written
    // until a part of it is hidden.
    expect(redactDependencyRange("https:///example.com/org/lib.git")).toBe("https://example.com/org/lib.git");
    expect(redactDependencyRange("git+https:\\\\example.com\\org\\lib.git#v1.2.3")).toBe("git+https://example.com/org/lib.git#v1.2.3");
    expect(redactDependencyRange("https:///example.com/a/b/lib-1.2.3.tgz")).toBe(redactDependencyRange("https://example.com/a/b/lib-1.2.3.tgz"));
    // A full commit after the hash mark prints as its prefix, with whitespace in the source or without.
    expect(redactDependencyRange(`git+https://example.com/org/lib.git#${commit}`)).toBe("git+https://example.com/org/lib.git#0123456789ab…");
    expect(redactDependencyRange(`git+https://example.com/org/na\tme/lib.git#${commit}`)).toBe("git+https://example.com/org/na\tme/lib.git#0123456789ab…");
    expect(redactDependencyRange(`git+https://example.com/my repo/lib.git#${commit}`)).toBe("git+https://example.com/my repo/lib.git#0123456789ab…");
    expect(redactDependencyRange(`file:../my repo/lib#${commit}`)).toBe("file:../my repo/lib#0123456789ab…");
    const body = draw(randomness(37564), 24);
    expect(redactDependencyRange(`\\\\server\\share\\${body}`)).toBe("//server/share/redacted");
  });
});
