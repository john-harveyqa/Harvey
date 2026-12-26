// src/review-replay-cases.json is public, and a case's text is mostly reduced from private text
// (GitLab #3410). Every value below is made up by hand; digest, revision and key shapes are built at run
// time so this file holds none.
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { runEntry } from "./cli/run-entry-test-support.js";
import { privacyCounts, privacyDrift, privacyHits, type PrivacyCounts, type PrivacyRule } from "./review-replay-privacy.js";
import { publishable } from "./review-threads-github.js";

const ROOT = join(import.meta.dirname, "..");
const hex = (length: number, seed = "3f9a1c7e"): string => seed.repeat(Math.ceil(length / seed.length)).slice(0, length);
const OWN = [hex(40, "a1b2c3d4"), hex(40, "e5f60718")];

const REFUSED: [PrivacyRule, string, number][] = [
  ["private-note", "posted as note 1234567890 on the issue", 1],
  ["private-note", "operator rulings (notes 1234567890, 2345678901 and `3456789012`)", 3],
  ["private-note", "see issues/12#note_55 for the wording", 1],
  ["digest", `both files read ${hex(64)}`, 1],
  ["digest", `the output's sha256 \`${hex(8)}...\` did not move`, 1],
  ["digest", `the output's SHA-256: ${hex(64)}`, 1],
  ["digest", `integrity sha512-${"Ab3d".repeat(12)}`, 1],
  ["foreign-revision", `the audited source was at ${hex(40, "0fedcba9")}`, 1],
  ["private-url", "see https://gitlab.com/example-group/example-project/-/issues/3", 1],
  ["private-url", "cloned from git@gitlab.com:example-group/example-project.git", 1],
  ["engagement-name", "written under harvey-engagements/some-slug/ on the run", 1],
  ["engagement-name", "the folder audit-runs/2026-01-02-some-slug holds it", 1],
  ["engagement-name", "carried forward as engagement-findings.json and engagement.sarif", 2],
  ["engagement-name", "rendered from findings.somebody.json", 1],
  ["local-path", "log at /Users/somebody/work/run.log", 1],
  ["local-path", "log at ~/.cache/some-tool/run.log", 1],
  ["local-path", "scratch files in /private/tmp/session/x and /tmp/probe-1/y", 2],
  ["local-path", "at C:\\Users\\somebody\\run", 1],
  ["local-path", "quoted as \\/Users\\/somebody\\/work\\/run.log", 1],
  ["mail-address", "reported by first.last@somecompany.io yesterday", 1],
  ["product-measurement", "on real working trees (ATC fresh clone 7013582 of 8861047)", 1],
  ["product-measurement", "AoP: 9300418 changed on both sides", 1],
  ["product-measurement", "it blanked 4873019 of AoP's 5309264 previews", 1],
  ["product-measurement", "| ATC | 9,417,305 | 8,209,641 |", 1],
  ["product-measurement", "the walk on atc-fresh took 8370259.4 s", 1],
  ["credential", `the value was ${"sk_" + "live_"}${"q7".repeat(10)}`, 1],
  ["credential", `${"sk_" + "live_"}${"q7".repeat(10)} and ${"whsec" + "_"}${"v3".repeat(10)}`, 2],
  ["credential", `-----BEGIN RSA ${"PRIVATE"} KEY-----`, 1],
];

const HARMLESS: string[] = [
  "note 8 of the list, and the note, 2026-10-01, says so",
  "footnote 1234567890 is not a note id",
  `head ${OWN[1]} on base ${OWN[0]}, merged as ${hex(12)}`,
  "the reviewedSourceSha256 field on 15 rows moved, and sha256 of the file is compared",
  "see https://github.com/john-harveyqa/Harvey/pull/1 and https://example.com/a.tgz",
  "docs/runbooks/engagement-access.md, engagement-requirements.ts and the engagement directory",
  "report-template/findings.atc.json, findings.quality.json and findings.annotated.json",
  "no `/Users/`, `/home/` or `/private/tmp` path survives; /var/run/some.sock and /opt/tool/bin are system paths",
  "git@github.com:someorg/somerepo.git, https://x:y@h/z, user@example.com, a@b.test and minimist@1.2.5",
  "AoP and ATC jobs on the same runners. 9371406 targets were measured.",
  "a measurement of 7013582 of 8861047 files with no product named",
  "`findings.atc.json` holds 9473860 findings and an ATC-shaped row",
];

describe("privacyHits", () => {
  // The values here must be made up: a figure or id copied from a case would repeat it where nothing looks.
  // A measured figure is short, and a short one turns up by chance in a sha or a line number. So a figure in a
  // row about a product, a note or a count has seven digits or more, which no real measurement here reaches
  // and chance does not repeat. Dates and single digits are left to the whole-input check.
  it("is tested with made-up values only", () => {
    const committed = readFileSync(join(ROOT, "src", "review-replay-cases.json"), "utf8");
    const inputs = [...REFUSED.map(([, text]) => text), ...HARMLESS];
    const figures = inputs
      .filter((text) => /ATC|AoP|atc-fresh|notes? \d|\d+ of \d+/.test(text))
      .flatMap((text) => text.replace(/\d{4}-\d\d-\d\d/g, "").match(/\d(?:[\d,.]*\d)?/g) ?? []);
    const short = figures.filter((figure) => /^\d{2,6}$/.test(figure.replace(/\D/g, "")));
    expect(short, "a figure in the TEST TABLE of this file is short enough to be a real one: change it there to a made-up one of seven or more digits").toEqual([]);
    const held = [
      ...inputs.filter((input) => committed.includes(input)),
      ...figures.filter((figure) => figure.length > 1 && new RegExp(`(?<!\\d)${figure.replaceAll(".", "\\.")}(?!\\d)`).test(committed)),
    ];
    expect(held, "a value in the TEST TABLE of this file also stands in the cases file: change it in the table, not in the case").toEqual([]);
  });
  it.each(REFUSED)("counts %s in %j", (rule, text, count) => {
    expect(privacyHits(text, OWN)).toEqual({ [rule]: count });
  });
  it.each(HARMLESS)("passes %j", (text) => {
    expect(privacyHits(text, OWN)).toEqual({});
  });
});

// GitLab #3576: the local-path rule is a second copy of the one a public post is rewritten with, so both are asked
// about the same made-up paths.
describe("the local-path rule reads what the public-post rule replaces", () => {
  const roots = [["Users"], ["home"], ["Volumes"], ["root"], ["private", "tmp"], ["private", "var"], ["var", "folders"], ["var", "tmp"], ["tmp"]];
  const slashes = ["/", "\\/", "\\\\/", `${"\\".repeat(8)}/`];
  // What may stand before the path: nothing, punctuation, a written-out escape, a terminal colour raw and written out.
  const openings = ["", "in ", '"', "a\\n", "a\\x0a", "a\\u000a", "\u001b[0;31m", "a\\u001b[38:5:1m"];
  const shared = (text: string): boolean => publishable([{ id: "row", body: text }], []).rewritten.length > 0;

  it.each(slashes)("with %j before each slash, both rules match every root and opening", (slash) => {
    const rows = openings.flatMap((open) => [
      ...roots.map((root) => `${open}${slash}${[...root, "somebody", "run.log"].join(slash)}`),
      `${open}~${slash}somebody${slash}run.log`,
      `${open}${slash}home${slash}ém-some${slash}run.log`,
      ...["@some", "+some", "\\u00e9mile", ".."].map((name) => `${open}${slash}Users${slash}${name}${slash}run.log`),
    ]);
    expect(rows).toHaveLength(openings.length * (roots.length + 6));
    expect(rows.filter((text) => !shared(text)), "not replaced by the public-post rule").toEqual([]);
    expect(rows.filter((text) => privacyHits(text)["local-path"] !== 1), "not counted once by the privacy rule").toEqual([]);
  });

  it.each(["a/tmp/x", "~somebody", "/opt\\/tool\\/bin"])("neither rule matches %j", (text) => {
    expect(shared(text)).toBe(false);
    expect(privacyHits(text)["local-path"]).toBeUndefined();
  });
});

describe("privacyCounts", () => {
  const note = "note 1234567890";
  const found = (where: object): PrivacyCounts => privacyCounts(JSON.stringify(where));
  const entry = { id: "c", base: OWN[0], head: OWN[1], intent: "x" };

  it.each([
    ["intent", { intent: note }],
    ["provenance", { provenance: note }],
    ["a known note", { known: [{ file: "f", note }] }],
    ["an expected class", { expected: [{ class: note }] }],
    ["baseline evidence", { baseline: { evidence: note } }],
    ["a commit message", { headMessage: note }],
    ["a citation", { citedAs: [note] }],
    ["a field added later", { extra: { deeper: [note] } }],
  ])("reads %s", (_name, fields) => {
    expect(found({ cases: [{ ...entry, ...fields }] })).toEqual({ c: { "private-note": 1 } });
  });

  it("reads the entries that are not cases and the file header", () => {
    expect(found({ about: note, cases: [entry], escapeExclusions: [{ issue: 7, reason: note }], notReplayable: [{ reason: note }] }))
      .toEqual({ "(file header)": { "private-note": 1 }, "escapeExclusions:7": { "private-note": 1 }, "notReplayable:0": { "private-note": 1 } });
  });

  it("keeps each case's own shas apart when several are read together, in either order", () => {
    const other = { id: "d", base: hex(40, "11223344"), head: hex(40, "55667788"), intent: `at ${OWN[1]}` };
    for (const cases of [[{ ...entry, intent: `at ${OWN[1]}` }, other], [other, { ...entry, intent: `at ${OWN[1]}` }]]) {
      expect(found({ cases })).toEqual({ d: { "foreign-revision": 1 } });
    }
  });
});

describe("privacyDrift", () => {
  const counts: PrivacyCounts = { old: { "private-note": 2 } };

  it("is quiet at exactly the excused count", () => {
    expect(privacyDrift(counts, { old: { "private-note": 2 } })).toEqual({ over: [], under: [] });
  });
  it.each([
    ["a new case", counts, {}],
    ["one more match in an excused case", counts, { old: { "private-note": 1 } }],
    ["another rule in an excused case", counts, { old: { digest: 2 } }],
  ])("refuses %s", (_name, now, baseline) => {
    expect(privacyDrift(now, baseline as PrivacyCounts).over).toHaveLength(1);
  });
  it.each(["many", "2", -1, 1.5, null])("refuses a baseline count of %j, which would otherwise excuse the row", (count) => {
    for (const now of [counts, {}]) {
      expect(privacyDrift(now, { old: { "private-note": count as number } }).over).toEqual(["old: rule private-note has a baseline count that is not a whole number of 0 or more"]);
    }
  });
  it("says what to lower or remove once a case is cleaned", () => {
    expect(privacyDrift(counts, { old: { "private-note": 3 }, gone: { digest: 1 } }).under).toEqual([
      "old: rule private-note matches 2, 3 excused; lower it to 2 (--update-baseline does)",
      "gone: rule digest matches 0, 1 excused; remove the row (--update-baseline does)",
    ]);
  });
});

describe("the committed cases", () => {
  it("hold no private text beyond what review-replay-privacy.baseline.json excuses, and every excuse is still needed", () => {
    const counts = privacyCounts(readFileSync(join(ROOT, "src", "review-replay-cases.json"), "utf8"));
    const { excused } = JSON.parse(readFileSync(join(ROOT, "review-replay-privacy.baseline.json"), "utf8")) as { excused: PrivacyCounts };
    expect(privacyDrift(counts, excused)).toEqual({ over: [], under: [] });
  });
});

describe("replay-case-privacy CLI entry", () => {
  it("fails on unexcused private text, and --update-baseline creates a baseline but never raises one", async () => {
    const dir = mkdtempSync(join(tmpdir(), "replay-privacy-"));
    const cases = join(dir, "cases.json");
    const baseline = join(dir, "baseline.json");
    const write = (notes: number): void => writeFileSync(cases, JSON.stringify({ cases: [{ id: "made-up", intent: Array.from({ length: notes }, (_, i) => `posted as note ${1234567890 + i} on the issue`).join("; ") }] }));
    const run = (...extra: string[]) => runEntry(() => import("./cli/replay-case-privacy.js"), ["--cases", cases, "--baseline", baseline, ...extra]);
    try {
      write(1);
      expect((await run()).code).toBe(1);
      expect(existsSync(baseline)).toBe(false);
      expect((await run("--update-baseline")).code).toBe(0);
      expect((await run()).code).toBe(0);
      const excused = readFileSync(baseline, "utf8");
      write(2);
      expect((await run("--update-baseline")).code).toBe(1);
      expect(readFileSync(baseline, "utf8")).toBe(excused);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
