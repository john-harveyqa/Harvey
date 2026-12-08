// #1237 — the line grammar of src/acceptance-conservation.ts, pinned shape by shape.
//
// The gate decides "this PR body accounts for every criterion" by reading text with a dozen small
// regular expressions: what a closing keyword is, what a disposition line is, where an acceptance
// section starts and stops, what a bullet is. The guard census reported most of those expressions'
// mutants as surviving — an anchor dropped, a `\s*` narrowed, a class widened — because the existing
// tests exercised the shapes the authors had in mind, not the neighbours a loosened expression would
// start accepting. Each case here pairs an input the expression must accept with the nearest input it
// must refuse, read through the exported parser that consumes it.

import { describe, expect, it } from "vitest";
import {
  checkAcceptance,
  evidenceProblems,
  parseAcceptanceCriteria,
  parseBody,
  supersedingAcceptanceComments,
  type IssueLookup,
  type IssueRecord,
} from "./acceptance-conservation.js";

const closed = (body: string, repo?: string) => parseBody(body, repo).closes.map((c) => c.ref);
const dispositions = (body: string) => parseBody(body).dispositions;
const texts = (body: string) => parseAcceptanceCriteria(body).criteria.map((c) => c.text);

describe("closing keywords — exactly what GitHub's own parser would act on (#1237)", () => {
  it.each([
    ["Closes #1", "#1"], ["closed #2", "#2"], ["close #3", "#3"], ["CLOSES #4", "#4"],
    ["Fixes #5", "#5"], ["fix #6", "#6"], ["fixed #7", "#7"],
    ["Resolves #8", "#8"], ["resolved #9", "#9"], ["resolve #10", "#10"],
    ["Closes: #11", "#11"], ["closes   #12", "#12"], ["Closes\t#13", "#13"], ["Closes : #14", "#14"],
    ["see Closes #15 here", "#15"],
    ["Closes owner/repo#16", "owner/repo#16"],
    ["Closes https://github.com/o/r/issues/17", "https://github.com/o/r/issues/17"],
    ["Closes http://host/o/r/issues/18", "http://host/o/r/issues/18"],
    ["Closes my.org/my-repo#19", "my.org/my-repo#19"],
  ])("reads %j as closing %s", (body, ref) => {
    expect(closed(body)).toEqual([ref]);
  });

  it.each([
    "Closes#20", "Disclosed #21", "closing #22", "Closes 23", "Unfixed #24", "Closes # 25", "Prefix: #26", "resolver #27", "closesx #28",
  ])("does not read %j as a closing reference", (body) => {
    expect(closed(body)).toEqual([]);
  });

  it("collects several references, and a repeated one once", () => {
    expect(closed("Closes #1\nFixes #2\nresolves #1")).toEqual(["#1", "#2"]);
  });

  it("is negation-blind on purpose: the gate must see what the merge will act on", () => {
    expect(closed("## Does NOT close #1206")).toEqual(["#1206"]);
  });

  it("normalises a cross-repo form naming THIS repo to a bare one, case-insensitively, and keeps another repo's", () => {
    const parsed = parseBody("Closes o/r#5\nCloses O/R#6\nCloses other/repo#7\nCloses https://github.com/o/r/issues/8", "o/r");
    expect(parsed.closes).toEqual([
      { number: 5, ref: "o/r#5" },
      { number: 6, ref: "O/R#6" },
      { repo: "other/repo", number: 7, ref: "other/repo#7" },
      { number: 8, ref: "https://github.com/o/r/issues/8" },
    ]);
    // Without a repo to compare against, nothing is normalised.
    expect(parseBody("Closes o/r#5").closes).toEqual([{ repo: "o/r", number: 5, ref: "o/r#5" }]);
  });

  it("discloses a closing URL that resolves to no readable issue instead of dropping it, once", () => {
    const url = "https://github.com/orgs/acme/projects/1/issues/5";
    const parsed = parseBody(`Closes ${url}\nFixes ${url}`);
    expect(parsed.closes).toEqual([]);
    expect(parsed.unresolvedCloses).toEqual([url]);
  });
});

describe("disposition lines — the one grammar that maps a criterion (#1237)", () => {
  it.each([
    ["ACCEPTANCE #1.2 met: x evidence", { issue: 1, index: 2, disposition: "met", detail: "x evidence" }],
    ["acceptance #12.34 MET: Shout", { issue: 12, index: 34, disposition: "met", detail: "Shout" }],
    ["ACCEPTANCE   #3.4   split  :  #5  ", { issue: 3, index: 4, disposition: "split", detail: "#5" }],
    ["ACCEPTANCE #1.1 relayed: asked", { issue: 1, index: 1, disposition: "relayed", detail: "asked" }],
    ["ACCEPTANCE #1.1 ruled-unmet: operator @a — b", { issue: 1, index: 1, disposition: "ruled-unmet", detail: "operator @a — b" }],
    ["- ACCEPTANCE #1.1 met: bulleted", { issue: 1, index: 1, disposition: "met", detail: "bulleted" }],
    ["  > * ACCEPTANCE #1.1 met: quoted", { issue: 1, index: 1, disposition: "met", detail: "quoted" }],
    ["| ACCEPTANCE #1.1 met: tabled", { issue: 1, index: 1, disposition: "met", detail: "tabled" }],
    ["- [x] ACCEPTANCE #1.1 met: checked", { issue: 1, index: 1, disposition: "met", detail: "checked" }],
    ["- [ ] ACCEPTANCE #1.1 met: unchecked", { issue: 1, index: 1, disposition: "met", detail: "unchecked" }],
    ["ACCEPTANCE #1.1 met: detail with: colons — and dashes", { issue: 1, index: 1, disposition: "met", detail: "detail with: colons — and dashes" }],
  ])("reads %j", (line, want) => {
    const [d, ...rest] = dispositions(line);
    expect(d).toMatchObject(want);
    expect(rest).toEqual([]);
    expect(parseBody(line).parseErrors).toEqual([]);
  });

  it.each([
    "xACCEPTANCE #1.1 met: not at the start",
    "1. ACCEPTANCE #1.1 met: numbered list marker is not decoration",
    "Note: ACCEPTANCE #1.1 met: prose before",
    "ACCEPTANCE: no number",
  ])("ignores %j entirely — neither a disposition nor a malformed attempt", (line) => {
    expect(dispositions(line)).toEqual([]);
    expect(parseBody(line).parseErrors).toEqual([]);
  });

  it.each([
    ["ACCEPTANCE #1.1 met:", "carries no detail after the colon"],
    ["ACCEPTANCE #1.1 met:   ", "carries no detail after the colon"],
    ["ACCEPTANCE #1.1 met", "carries no detail after the colon"],
    ["ACCEPTANCE #1.1 met — evidence", "separated from its evidence by a dash (`—`)"],
    ["ACCEPTANCE #1.1 met – evidence", "separated from its evidence by a dash (`–`)"],
    ["ACCEPTANCE #1.1 met - evidence", "separated from its evidence by a dash (`-`)"],
    ["ACCEPTANCE #1.1 met (see below): evidence", "a parenthetical sits between the verdict and the colon"],
    ["ACCEPTANCE #1.1 met by hand: evidence", "must be followed by `: <detail>` with nothing between the verdict and the colon"],
    ["ACCEPTANCE #1.1 metx: evidence", "`metx` is not a disposition"],
    ["ACCEPTANCE #1.1 done: evidence", "`done` is not a disposition"],
    ["ACCEPTANCE #1.1 no-stated-criteria: bar", "is a WHOLE-ISSUE declaration and takes no criterion number"],
    ["ACCEPTANCE #1 met: evidence", "malformed ACCEPTANCE line — expected `ACCEPTANCE #<issue>.<n>"],
    ["ACCEPTANCE #1 no-stated-criteria:", "malformed ACCEPTANCE line — expected `ACCEPTANCE #<issue>.<n>"],
  ])("diagnoses %j as malformed, naming %s", (line, defect) => {
    expect(dispositions(line)).toEqual([]);
    const { parseErrors } = parseBody(line);
    expect(parseErrors).toHaveLength(1);
    expect(parseErrors[0]).toContain("malformed ACCEPTANCE line");
    expect(parseErrors[0]).toContain(defect);
    expect(parseErrors[0]).toMatch(/^the PR body, line 1: /);
  });

  it("writes the corrected line into each near-miss diagnostic, dropping only the offending separator", () => {
    expect(parseBody("ACCEPTANCE #1.1 met — all green").parseErrors[0]).toContain("Write `ACCEPTANCE #1.1 met: all green`");
    expect(parseBody("ACCEPTANCE #1.1 MET - x").parseErrors[0]).toContain("Write `ACCEPTANCE #1.1 met: x`");
    expect(parseBody("ACCEPTANCE #1.1 met —").parseErrors[0]).toContain("Write `ACCEPTANCE #1.1 met: <detail>`");
    expect(parseBody("ACCEPTANCE #1.1 met (flaky): all green").parseErrors[0]).toContain('Write `ACCEPTANCE #1.1 met: all green` and fold "flaky" into the detail');
    expect(parseBody("ACCEPTANCE #1.1 met ():").parseErrors[0]).toContain("Write `ACCEPTANCE #1.1 met: <detail>`.");
    expect(parseBody("ACCEPTANCE #1.1 met ():").parseErrors[0]).not.toContain("fold");
    expect(parseBody("ACCEPTANCE #4.5 no-stated-criteria: bar").parseErrors[0]).toContain("Write `ACCEPTANCE #4 no-stated-criteria:");
  });

  it("reports the line number of the malformed line, not of the body", () => {
    expect(parseBody("a\nb\nACCEPTANCE #1.1 met:").parseErrors[0]).toMatch(/^the PR body, line 3: /);
    expect(parseBody("ACCEPTANCE #1.1 met:", undefined, "#7 comment 2").parseErrors[0]).toMatch(/^#7 comment 2, line 1: /);
  });

  it("records the line number and venue of a good disposition", () => {
    expect(parseBody("x\n\nACCEPTANCE #1.1 met: evidence here", undefined, "linked PR #9").dispositions[0]).toMatchObject({ line: 3, venue: "linked PR #9" });
  });

  it("reads a whole-issue no-stated-criteria line, case-insensitively and with spacing around the colon", () => {
    for (const line of ["ACCEPTANCE #7 no-stated-criteria: the bar", "acceptance #7 NO-STATED-CRITERIA : the bar", "- ACCEPTANCE   #7   no-stated-criteria:   the bar  "]) {
      expect(parseBody(line).noCriteria, line).toEqual([{ issue: 7, bar: "the bar", line: 1, venue: "the PR body" }]);
    }
    expect(parseBody("ACCEPTANCE #7 no-stated-criteria:").noCriteria).toEqual([]);
    expect(parseBody("ACCEPTANCE #7.2 no-stated-criteria: bar").noCriteria).toEqual([]);
  });

  it("treats fenced blocks, in both fence styles and at any indent, as quotation — and an unclosed fence swallows the rest", () => {
    const body = ["```", "ACCEPTANCE #1.1 met: in a backtick fence", "```", "ACCEPTANCE #1.2 met: outside", "~~~", "ACCEPTANCE #1.3 met: in a tilde fence", "~~~", "  ```js", "ACCEPTANCE #1.4 met: in an indented fence", "  ```", "ACCEPTANCE #1.5 met: after"].join("\n");
    expect(dispositions(body).map((d) => d.index)).toEqual([2, 5]);
    expect(dispositions("```\nACCEPTANCE #1.1 met: never closed").map((d) => d.index)).toEqual([]);
    // Fence state does not leak between venues.
    expect(parseBody("```\nunclosed").dispositions).toEqual([]);
    expect(parseBody("ACCEPTANCE #1.1 met: a second body").dispositions).toHaveLength(1);
    // A fence marker must start the line.
    expect(dispositions("text ```\nACCEPTANCE #1.1 met: still parsed").map((d) => d.index)).toEqual([1]);
  });

  it("reads `remainder:` lines only at the start of the line and only with a number boundary", () => {
    const rem = (line: string) => parseBody(line).remainders.map((r) => r.remainder);
    expect(rem("remainder: #12")).toEqual([12]);
    expect(rem("Remainder:#13")).toEqual([13]);
    expect(rem("REMAINDER   :   #14 and more")).toEqual([14]);
    expect(rem("- remainder: #15")).toEqual([15]);
    expect(rem("remainder: 16")).toEqual([]);
    expect(rem("my remainder: #17")).toEqual([]);
    expect(rem("remainder: #18abc")).toEqual([]);
    expect(rem("remainders: #19")).toEqual([]);
  });

  // GitLab #1772: the rule is no longer "the first reference". The marked or sole prose reference is the
  // remainder, so the unterminated-backtick case below names its target with `to`; two unmarked references
  // are refused (src/acceptance-conservation.test.ts, "which #N of a split detail is the remainder").
  it("derives a split's remainder from the marked or sole prose reference, ignoring quoted code, and flags a split naming none", () => {
    const remainders = (detail: string) => parseBody(`ACCEPTANCE #1.1 split: ${detail}`).remainders;
    expect(remainders("#5")).toEqual([{ kind: "remainder", remainder: 5, original: 1, line: 1, venue: "the PR body" }]);
    expect(remainders("`RELAY COMPLETED (#1753)` the rest went to #9")).toMatchObject([{ remainder: 9 }]);
    expect(remainders("``double (#1)`` then #2")).toMatchObject([{ remainder: 2 }]);
    expect(remainders("`unterminated (#3) and to #4")).toMatchObject([{ remainder: 4 }]);
    expect(remainders("`unterminated (#3) and #4")).toEqual([]);
    expect(remainders("moved elsewhere")).toEqual([]);
    expect(remainders("only `#6` quoted")).toEqual([]);
  });

  it("carries the next line as a wrap hint only when it reads as prose continuing the disposition", () => {
    const wrapped = (next?: string) => parseBody(next === undefined ? "ACCEPTANCE #1.1 met: x" : `ACCEPTANCE #1.1 met: x\n${next}`).dispositions[0]!.wrappedInto;
    expect(wrapped("  continues the evidence  ")).toBe("continues the evidence");
    expect(wrapped()).toBeUndefined();
    for (const structure of [
      "", "   ", "- a bullet", "* a bullet", "+ a bullet", "1. numbered", "2) numbered", "# heading", "###### deep", "```", "> quote", "| table |",
      "ACCEPTANCE #1.2 met: next", "acceptance #1.2 met: next", "remainder: #4", "Remainder : #4", "Closes #9", "fixes owner/repo#9", "resolved: #9",
    ]) {
      expect(wrapped(structure), JSON.stringify(structure)).toBeUndefined();
    }
    // `#` with no following space is prose, not a heading; a closing word with no number is prose.
    expect(wrapped("#hashtag continues")).toBe("#hashtag continues");
    expect(wrapped("it closes the loop")).toBe("it closes the loop");
    expect(wrapped("closes # nothing")).toBe("closes # nothing");
  });
});

describe("acceptance sections — where the bar starts and stops (#1237)", () => {
  const section = (...lines: string[]) => texts(lines.join("\n"));

  it.each([
    ["## Acceptance"], ["# Acceptance"], ["###### Acceptance"], ["### Acceptance criteria"], ["## acceptance"], ["## ACCEPTANCE (revised)"],
    ["**Acceptance**"], ["**Acceptance criteria:**"], ["Acceptance:"], ["Acceptance criteria:"], ["  Acceptance :  "],
  ])("starts a section at %j", (head) => {
    expect(section(head, "- one", "- two")).toEqual(["one", "two"]);
  });

  it.each([["## Not acceptance"], ["## Acceptances"], ["## Unacceptance"], ["Acceptance: ship when green"], ["acceptance"], ["## Accept"]])(
    "does not start a section at %j",
    (head) => {
      expect(section(head, "- one", "- two")).toEqual([]);
    },
  );

  it("ends a Markdown section at a heading of the same or higher level, not at a deeper one", () => {
    expect(section("## Acceptance", "- one", "### Sub", "- two", "## Other", "- not")).toEqual(["one", "two"]);
    expect(section("## Acceptance", "- one", "# Top", "- not")).toEqual(["one"]);
    expect(section("### Acceptance", "- one", "## Higher", "- not")).toEqual(["one"]);
    expect(section("## Acceptance", "- one", "#### Deeper", "- two")).toEqual(["one", "two"]);
  });

  it("does not end a section at a bold pseudo-heading, unless the section was opened by one", () => {
    expect(section("## Acceptance", "- one", "**This one matters.**", "- two")).toEqual(["one", "two"]);
    expect(section("**Acceptance**", "- one", "**Next**", "- not")).toEqual(["one"]);
  });

  it("ends any section at a standalone plain label, and a plain-label section at any heading", () => {
    expect(section("## Acceptance", "- one", "Scope:", "- not")).toEqual(["one"]);
    expect(section("Acceptance:", "- one", "## Notes", "- not")).toEqual(["one"]);
    expect(section("Acceptance:", "- one", "###### Notes", "- not")).toEqual(["one"]);
    expect(section("Acceptance:", "- one", "Scope:", "- not")).toEqual(["one"]);
    // Prose ending in a colon after a sentence is a label only when it is the whole line.
    expect(section("## Acceptance", "- one", "This is prose: yes", "- two")).toEqual(["one", "two"]);
  });

  it.each([
    ["- dash", "dash"], ["* star", "star"], ["+ plus", "plus"], ["1. numbered", "numbered"], ["12) paren", "paren"], ["- [ ] unchecked", "unchecked"], ["- [x] checked", "checked"], ["- [X] CHECKED", "CHECKED"],
  ])("reads the bullet %j as the criterion %j", (bullet, text) => {
    expect(section("## Acceptance", bullet)).toEqual([text]);
  });

  it.each(["-nospace", "-", "- ", "1.nospace", "text", "1 two"])("does not read %j as a bullet", (line) => {
    expect(section("## Acceptance", line)).toEqual([]);
  });

  // BEHAVIOUR CHANGE (GitLab #2680, fix round 1 of !503). This row used to expect that a LATER, less-indented
  // bullet folded every earlier one: [shallower] with 4 folded. CommonMark lists `- a`, `- b` and
  // `- shallower` as top-level items, and the old rule let a bullet the section reaches past a code block
  // drop real criteria from grading. A bullet now nests only under an EARLIER, less-indented one.
  it("keeps the bullets that no earlier bullet nests as criteria and counts the rest as folded elaboration", () => {
    const parsed = parseAcceptanceCriteria(["## Acceptance", "  - a", "    - nested", "  - b", "      - deeper", "- shallower"].join("\n"));
    expect(parsed.criteria).toEqual([{ index: 1, text: "a" }, { index: 2, text: "b" }, { index: 3, text: "shallower" }]);
    expect(parsed.nestedFolded).toBe(2);
    expect(parsed.source).toBe("acceptance-section");
    const flat = parseAcceptanceCriteria("## Acceptance\n- a\n    - n\n- b");
    expect(flat.criteria.map((c) => c.index)).toEqual([1, 2]);
    expect(flat.nestedFolded).toBe(1);
  });

  it("reports a section with no bullets as no criteria, and falls back to a checklist only without a section", () => {
    expect(parseAcceptanceCriteria("## Acceptance\njust prose")).toEqual({ criteria: [], nestedFolded: 0, source: "none" });
    expect(parseAcceptanceCriteria("intro\n- [ ] a\n- [x] b\n  - [ ] indented\n- c\n- [ ]\n")).toEqual({
      criteria: [{ index: 1, text: "a" }, { index: 2, text: "b" }, { index: 3, text: "indented" }],
      nestedFolded: 0,
      source: "checklist",
    });
    expect(parseAcceptanceCriteria("nothing to see")).toEqual({ criteria: [], nestedFolded: 0, source: "none" });
    // A section wins over a checklist elsewhere in the body.
    expect(parseAcceptanceCriteria("- [ ] stray\n## Acceptance\n- real").criteria).toEqual([{ index: 1, text: "real" }]);
  });

  it("handles CRLF bodies the same as LF", () => {
    expect(parseAcceptanceCriteria("## Acceptance\r\n- one\r\n- two\r\n").criteria.map((c) => c.text)).toEqual(["one", "two"]);
  });
});

describe("a comment that moves the bar — which shapes are flagged and which are not (#1237)", () => {
  const flagged = (...bodies: string[]) => supersedingAcceptanceComments(bodies.map((body) => ({ body })));

  it.each([
    "## Acceptance", "## Revised acceptance", "## Updated acceptance criteria", "## Corrected acceptance", "## Amended acceptance", "## New acceptance",
    "## Replacement acceptance", "## Final acceptance", "## Restated acceptance", "### acceptance (v2)", "**Acceptance**",
  ])("flags a list under the announcing heading %j", (head) => {
    expect(flagged(`${head}\n- one\n- two`)).toEqual([{ url: "comment 1", heading: head.replace(/^#+\s*/, "").replace(/^\*\*(.+)\*\*$/, "$1"), bullets: 2 }]);
  });

  it.each(["## Notes on acceptance", "## Acceptable", "## Not acceptance", "## Reviewed acceptance"])("does not flag a list under %j", (head) => {
    expect(flagged(`${head}\n- one\n- two`)).toEqual([]);
  });

  it("needs two bullets under the heading, and a single one is prose about the existing bar", () => {
    expect(flagged("## Acceptance\n- one")).toEqual([]);
    expect(flagged("## Acceptance\n- one\n- two")).toHaveLength(1);
  });

  it("does not flag a status report: a list whose items already carry verdicts", () => {
    for (const verdict of ["[x]", "✅", "❌", "**done**", "**met**", "**not met**", "**shipped**", "**held**", "— MET", "DONE"]) {
      expect(flagged(`## Acceptance\n- one ${verdict}\n- two ${verdict}`), verdict).toEqual([]);
    }
    // Exactly half verdicts is already a status report: the heuristic flags only STRICTLY below half.
    expect(flagged("## Acceptance\n- one ✅\n- two")).toEqual([]);
    expect(flagged("## Acceptance\n- one ✅\n- two ✅\n- three")).toEqual([]);
    expect(flagged("## Acceptance\n- one ✅\n- two\n- three")).toHaveLength(1);
    // A verdict word with no boundary is not a verdict.
    expect(flagged("## Acceptance\n- the METAL gate\n- the UNDONE gate")).toHaveLength(1);
  });

  it("bounds the list at the next heading of the same or higher level, so a later section cannot dilute the verdict ratio", () => {
    expect(flagged("## Acceptance\n- one ✅\n- two ✅\n## Later\n- a\n- b\n- c")).toEqual([]);
    expect(flagged("## Acceptance\n- one\n### Detail\n- two")).toEqual([{ url: "comment 1", heading: "Acceptance", bullets: 2 }]);
    expect(flagged("### Acceptance\n- one\n## Higher\n- two\n- three")).toEqual([]);
  });

  it("flags two or more unchecked boxes with no heading, and not one, nor checked ones", () => {
    expect(flagged("- [ ] a\n- [ ] b")).toEqual([{ url: "comment 1", heading: "a checklist (no acceptance heading)", bullets: 2 }]);
    expect(flagged("- [ ] a")).toEqual([]);
    expect(flagged("- [x] a\n- [x] b")).toEqual([]);
    expect(flagged("  * [ ] a\n  + [ ] b")).toHaveLength(1);
    expect(flagged("- [ ]\n- [ ]")).toEqual([]);
  });

  it("skips a comment carrying a disposition record or the close gate's own banner", () => {
    expect(flagged("## Acceptance\n- one\n- two\nACCEPTANCE #1.1 met: evidence here")).toEqual([]);
    expect(flagged("## Acceptance\n- one\n- two\nACCEPTANCE #1 no-stated-criteria: the bar was this")).toEqual([]);
    expect(flagged("- ACCEPTANCE #1.1 met: bulleted record\n- [ ] a\n- [ ] b")).toEqual([]);
    expect(flagged("**Acceptance conservation (#1341): this issue closed with criteria nothing accounted for.**\n## Acceptance\n- one\n- two")).toEqual([]);
    expect(flagged("intro\nAcceptance conservation (#9) said so\n## Acceptance\n- one\n- two")).toEqual([]);
  });

  it("names the comment by its url when it has one and by its position when it has not", () => {
    const hit = supersedingAcceptanceComments([{ body: "x" }, { body: "## Acceptance\n- a\n- b", url: "https://example.invalid/c2" }, { body: "## Acceptance\n- a\n- b" }]);
    expect(hit.map((h) => h.url)).toEqual(["https://example.invalid/c2", "comment 3"]);
  });
});

describe("ruled-unmet attribution and evidence thresholds (#1237)", () => {
  const lookup: IssueLookup = (n, repo): IssueRecord | undefined => (repo || n !== 1 ? undefined : { number: 1, state: "OPEN", body: "## Acceptance\n- one", comments: [] });
  const verdict = (detail: string, verb = "ruled-unmet") => checkAcceptance(`Closes #1\nACCEPTANCE #1.1 ${verb}: ${detail}`, lookup).issues[0]!.criteria[0]!.problems;

  it.each([
    "operator @jharvieux — declined and retired for good",
    "OPERATOR @JHarvieux — the ruling is long enough",
    "operator @a — a ruling that is long enough",
    "operator @a1 – en dash separates it",
    "operator @ab-cd - hyphen separates it fine",
    `operator @${"a".repeat(39)} — maximal login length`,
    "operator @a--b — double hyphen inside a login is allowed",
  ])("accepts the attribution %j", (detail) => {
    expect(verdict(detail)).toEqual([]);
  });

  it.each([
    "operator jharvieux — no at sign here at all",
    "the operator @jharvieux — not at the start",
    "operator @-bad — login starts with a hyphen",
    "operator @bad- — login ends with a hyphen",
    `operator @${"a".repeat(40)} — login is one too long`,
    "operator @jharvieux the ruling has no separator",
    "operator @jharvieux —",
    "operator @jharvieux —   ",
    "operator  — no login",
    "operators @jharvieux — plural",
  ])("refuses the attribution %j as not machine-checkable", (detail) => {
    expect(verdict(detail)).toEqual([expect.stringContaining("`ruled-unmet` needs a machine-checkable operator attribution and ruling")]);
  });

  it("holds the ruling itself to twelve characters, trimmed, and says how many it had", () => {
    expect(verdict("operator @a — twelve chars")).toEqual([]);
    expect(verdict("operator @a — eleven char")).toEqual([expect.stringContaining("carries a ruling of 11 characters")]);
    expect(verdict("operator @a — 12 characters ")).toEqual([]);
  });

  it("holds `met` evidence to a bare-assertion list, a length floor, and at least one checkable shape", () => {
    for (const bare of ["done", "Yes", "OK", "okay", "complete", "completed", "verified", "works", "work", "fixed", "met", "n/a", "na", "as stated", "as described", "implemented", "shipped", "true", "Done.", "done!!", "  done  "]) {
      expect(evidenceProblems(bare), bare).toEqual([expect.stringContaining("carries a bare assertion")]);
    }
    expect(evidenceProblems("done and dusted, see x")[0]).not.toContain("bare assertion");
    expect(evidenceProblems("short text")).toEqual(["`met` evidence is 10 characters — too short to point at anything"]);
    expect(evidenceProblems("  eleven chr  ")).toEqual(["`met` evidence is 10 characters — too short to point at anything"]);
    expect(evidenceProblems("src/a.ts:1 ok")).toEqual([]);
    expect(evidenceProblems("twelve chars")[0]).toContain("names none of");
  });

  it("recognises each checkable evidence shape, and refuses its look-alikes", () => {
    const ok = (text: string) => evidenceProblems(text).length === 0;
    // a backticked command, path or identifier
    expect(ok("ran `verify` today fine")).toBe(true);
    expect(ok("ran `some --flag` today")).toBe(true);
    expect(ok("ran `a b c d` today fine")).toBe(false);
    expect(ok("ran `abc` today fine words")).toBe(false);
    expect(ok("ran `x y` is two plain words here")).toBe(false);
    // a command
    for (const tool of ["pnpm", "npm", "npx", "node", "tsx", "vitest", "git", "gh", "semgrep", "docker", "make", "curl", "psql"]) {
      expect(ok(`we ran ${tool} something today`), tool).toBe(true);
    }
    expect(ok("we ran pnpm")).toBe(false);
    expect(ok("we ran xpnpm something today")).toBe(false);
    // a file path
    for (const file of ["a.ts", "dir/b.tsx", "c.jsx", "d.js", "e.mjs", "f.cjs", "g.json", "h.mdx", "i.md", "j.yml", "k.yaml", "l.sql", "m.sh", "n.py", "o.toml", "p.ts:12"]) {
      expect(ok(`the change is in ${file} today`), file).toBe(true);
    }
    expect(ok("the change is in notes.txt today")).toBe(false);
    expect(ok("the change is in a.tsfoo today")).toBe(false);
    // a quoted test name
    expect(ok('the test "does the right thing" passes')).toBe(true);
    expect(ok('the test "sevenxx" passes today')).toBe(false);
    expect(ok('the test "eightxxx" passes today')).toBe(true);
    // a commit sha mixes digits and hex letters
    expect(ok("landed as 1a2b3c4 on main")).toBe(true);
    expect(ok("landed as 1234567 on main today")).toBe(false);
    expect(ok("landed as defaced on main today")).toBe(false);
    expect(ok(`landed as ${"1a".repeat(20)} on main`)).toBe(true);
    expect(ok(`landed as ${"1a".repeat(21)} on main`)).toBe(false);
  });
});
