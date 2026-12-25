// #1315/#1316. The CLI (src/cli/validate-acceptance.ts) proves the WIRING against live `gh`; this
// file proves the LOGIC, by seeding each violation shape and asserting the gate fails on it. A gate
// nobody has watched fail is not evidence that it can — the repo has shipped that twice (#1246's
// five falsifiers that exited non-zero on a shell redirect, #1287's four alert paths).

import { describe, expect, it } from "vitest";
import {
  checkAcceptance,
  evidenceProblems,
  issueDoesNotExist,
  formatAcceptance,
  parseAcceptanceCriteria,
  parseBody,
  SELFTEST_BODY,
  SELFTEST_LOOKUP,
  SELFTEST_WORLD,
  seedBareEvidence,
  seedDropDisposition,
  seedFollowUp,
  seedRemainder,
  selftestCases,
  checkClosedIssue,
  closeActions,
  closeFailureComment,
  closeSelftestCases,
  formatClosedIssue,
  unbacktickedPnpmReferences,
  type IssueLookup,
  type IssueComment,
  type IssueRecord,
} from "./acceptance-conservation.js";

// `comments` takes plain strings here and is normalised, so the ~16 fixtures below stay readable
// after #1603 gave every comment a permalink for the superseding-bar flag to name.
const issue = (over: Partial<Omit<IssueRecord, "comments">> & { number: number; comments?: (string | IssueComment)[] }): IssueRecord => ({
  state: "OPEN",
  body: "## Acceptance\n- first\n- second\n",
  ...over,
  comments: (over.comments ?? []).map((c) => (typeof c === "string" ? { body: c, url: `https://example.invalid/#c${c.length}` } : c)),
});

/** Same-repo records only; the `crossRepo` lookup in "holds a cross-repo issue to its own acceptance criteria" is the one that distinguishes the repo. */
const lookupOf = (...records: IssueRecord[]): IssueLookup => (n, repo) => (repo ? undefined : records.find((r) => r.number === n));

const problems = (body: string, lookup: IssueLookup): string[] => {
  const r = checkAcceptance(body, lookup);
  return [
    ...r.parseErrors,
    ...r.issues.flatMap((i) => [...i.problems, ...i.criteria.flatMap((c) => c.problems)]),
    ...r.remainders.flatMap((rm) => rm.conditions.filter((c) => c.status === "fail").map((c) => `${c.name}: ${c.detail}`)),
  ];
};

const BOTH_MET = "Closes #10\n\nACCEPTANCE #10.1 met: `pnpm verify` — 25 files, 0 failures\nACCEPTANCE #10.2 met: src/foo.ts:12 now throws\n";

describe("parseAcceptanceCriteria", () => {
  it("reads the bullets of an ## Acceptance section and stops at the next heading", () => {
    const { criteria, source } = parseAcceptanceCriteria("intro\n\n## Acceptance\n- one\n- two\n\n## Scope note\n- not a criterion\n");
    expect(criteria.map((c) => c.text)).toEqual(["one", "two"]);
    expect(source).toBe("acceptance-section");
  });

  it("counts a nested bullet as elaboration of its parent, and REPORTS that it did", () => {
    const { criteria, nestedFolded } = parseAcceptanceCriteria("## Acceptance\n- one\n  - detail of one\n- two\n");
    expect(criteria).toHaveLength(2);
    expect(nestedFolded).toBe(1);
  });

  it("NEGATIVE CONTROL: a standalone bold line does NOT end the section — it used to drop the rest silently", () => {
    const { criteria, nestedFolded } = parseAcceptanceCriteria("## Acceptance\n- one\n\n**This one matters.**\n\n- two\n- three\n");
    expect(criteria.map((c) => c.text)).toEqual(["one", "two", "three"]);
    expect(nestedFolded).toBe(0);
  });

  it("NEGATIVE CONTROL: a `###` sub-heading does not end the section either", () => {
    expect(parseAcceptanceCriteria("## Acceptance\n- one\n\n### Sub\n\n- two\n- three\n").criteria).toHaveLength(3);
  });

  it("still ends the section at a heading AT OR ABOVE the acceptance heading's level", () => {
    expect(parseAcceptanceCriteria("### Acceptance\n- one\n\n## Scope\n- not a criterion\n").criteria).toHaveLength(1);
    expect(parseAcceptanceCriteria("# Acceptance\n- one\n\n# Scope\n- not a criterion\n").criteria).toHaveLength(1);
  });

  it("ends a BOLD acceptance heading at the next bold line — that convention has no levels to compare", () => {
    expect(parseAcceptanceCriteria("**Acceptance**\n- one\n\n**Scope note**\n- not a criterion\n").criteria).toHaveLength(1);
  });

  it("reads a standalone plain Acceptance: section with positional numbering", () => {
    const { criteria, source } = parseAcceptanceCriteria("intro\n\nAcceptance:\n\n- first\n- second\n");
    expect(criteria).toEqual([
      { index: 1, text: "first" },
      { index: 2, text: "second" },
    ]);
    expect(source).toBe("acceptance-section");
  });

  it("folds nested bullets and bounds a plain Acceptance: section at the next plain label", () => {
    const parsed = parseAcceptanceCriteria([
      "Acceptance:",
      "- first",
      "  - detail of first",
      "- second",
      "",
      "Scope:",
      "- not a criterion",
    ].join("\n"));
    expect(parsed.criteria.map((criterion) => criterion.text)).toEqual(["first", "second"]);
    expect(parsed.nestedFolded).toBe(1);
  });

  it("bounds a plain Acceptance: section at a following Markdown heading", () => {
    expect(parseAcceptanceCriteria("Acceptance:\n- one\n\n## Scope\n- not a criterion\n").criteria).toHaveLength(1);
  });

  it("keeps Markdown and plain Acceptance section boundaries equivalent when a plain label follows", () => {
    const plain = parseAcceptanceCriteria("Acceptance:\n- one\n\nScope:\n- not a criterion\n");
    const markdown = parseAcceptanceCriteria("## Acceptance\n- one\n\nScope:\n- not a criterion\n");
    expect(markdown).toEqual(plain);
  });

  it("falls back to a checklist when the issue has no Acceptance heading", () => {
    const { criteria, source } = parseAcceptanceCriteria("Do the thing.\n\n- [ ] ship it\n- [x] test it\n");
    expect(criteria.map((c) => c.text)).toEqual(["ship it", "test it"]);
    expect(source).toBe("checklist");
  });

  it("reports NO criteria for an issue that is prose only — the case where closing-unmet is easiest", () => {
    expect(parseAcceptanceCriteria("Please make the scanner faster.").source).toBe("none");
  });

  // GitLab #2654. The invariant: a body with no certainly-hidden line reads exactly as it always did;
  // only whole lines inside an exactly-read HTML comment are removed before the raw rules run.
  describe("hidden comment lines are removed, everything else reads raw (#2654)", () => {
    const texts = (body: string): string[] => parseAcceptanceCriteria(body).criteria.map((c) => c.text);

    it("a heading wholly inside a multi-line comment does not end the section", () => {
      expect(texts("## Acceptance\n- one\n\n<!--\n## Notes\n-->\n\n- two\n")).toEqual(["one", "two"]);
    });

    it("a label wholly inside a multi-line comment does not end the section", () => {
      expect(texts("## Acceptance\n- one\n\n<!--\nScope:\n-->\n\n- two\n")).toEqual(["one", "two"]);
    });

    it("a bullet inside a comment is not a criterion", () => {
      expect(texts("## Acceptance\n- one\n\n<!--\n- ghost\n-->\n\n- two\n")).toEqual(["one", "two"]);
    });

    it("several comments in one body, in either order, leave the visible criteria", () => {
      const a = "\n<!--\n## A\n-->\n\n";
      const b = "\n<!--\nScope:\n-->\n\n";
      expect(texts(`## Acceptance\n- one\n${a}- two\n${b}- three\n\n## Out\n- no\n`)).toEqual(["one", "two", "three"]);
      expect(texts(`## Acceptance\n- one\n${b}- two\n${a}- three\n\n## Out\n- no\n`)).toEqual(["one", "two", "three"]);
    });

    it("a real heading after a hidden one still ends the section", () => {
      expect(texts("## Acceptance\n- one\n\n<!--\n## x\n-->\n## Scope\n- no\n")).toEqual(["one"]);
    });

    it("an Acceptance heading inside a comment does not start a section", () => {
      expect(parseAcceptanceCriteria("<!--\n## Acceptance\n- ghost\n-->\nprose\n").source).toBe("none");
    });

    // BEHAVIOUR CHANGE (GitLab #2671 shape 7): GitLab hides everything after a line-start `<!--` that never
    // closes, so `two` is no longer a criterion (rendered: src/__fixtures__/acceptance-rendered.json).
    it("a comment that never closes hides the rest of the body, as the page does", () => {
      expect(texts("## Acceptance\n- one\n\n<!--\n## Notes\n- two\n")).toEqual(["one"]);
      expect(texts("## Acceptance\n- one\n\n<!--\n- two\n")).toEqual(["one"]);
    });

    it("a line with a mid-line opener stays whole: `Note: <!--` is not cut into a bare label", () => {
      expect(texts("## Acceptance\n- one\n\nNote: <!-- remark\n\n- two\n- three\n")).toEqual(["one", "two", "three"]);
    });

    it("indented bullets keep their level when a later section starts with an unindented bullet", () => {
      expect(texts("## Acceptance\n  - one\n  - two\n\n## Later\n\n- unrelated\n")).toEqual(["one", "two"]);
    });

    // BEHAVIOUR CHANGE (GitLab #2680), not a rewording. This row's original input put `## Later` inside a code
    // block and expected [one, two], because main ended the section at that fenced heading. The heading is code,
    // so `- unrelated` is a bullet of the section and is now a criterion too. one and two must stay graded.
    it("indented bullets stay graded when a code block holding a heading is followed by an unindented bullet", () => {
      expect(texts("## Acceptance\n  - one\n  - two\n\n```\n## Later\n```\n- unrelated\n")).toEqual(["one", "two", "unrelated"]);
    });

    it("a section that starts inside a code block may end inside it, as before", () => {
      const body = "```md\n## Acceptance\n- one\n- two\n\n## Notes\n- other\n```\n\n## Execution contract\n- contract\n";
      expect(texts(body)).toEqual(["one", "two"]);
    });

    it("a code block's own comment is not read as hidden", () => {
      expect(texts("## Acceptance\n- one\n```\n<!--\n- two\n-->\n```\n- three\n")).toEqual(["one", "two", "three"]);
    });

    // The 16 front-matter variants of the round-2 security probe, plus the three plain markers. GitLab #2671
    // reads front matter by GitLab's own pattern (gems/gitlab-banzai/lib/gitlab/front_matter.rb), measured
    // against its Markdown API: every row here is front matter, so its comment is code and crit A stays, except
    // the two below whose markers GitLab renders as rules (a one-space indent, a four-dash closer).
    it.each([
      ["---", "---\n## Acceptance\n<!--\n- crit A\n-->\n---\n- crit B"],
      ["+++", "+++\n## Acceptance\n<!--\n- crit A\n-->\n+++\n- crit B"],
      [";;;", ";;;\n## Acceptance\n<!--\n- crit A\n-->\n;;;\n- crit B"],
      ["trail", "---   \n## Acceptance\n<!--\n- crit A\n-->\n---\n- crit B"],
      ["trailtab", "---\t\n## Acceptance\n<!--\n- crit A\n-->\n---\n- crit B"],
      ["bom", "\uFEFF---\n## Acceptance\n<!--\n- crit A\n-->\n---\n- crit B"],
      ["blank", "\n---\n## Acceptance\n<!--\n- crit A\n-->\n---\n- crit B"],
      ["spaces2blank", "  \n---\n## Acceptance\n<!--\n- crit A\n-->\n---\n- crit B"],
      ["langtag", "---yaml\n## Acceptance\n<!--\n- crit A\n-->\n---\n- crit B"],
      ["langtagsp", "--- yaml\n## Acceptance\n<!--\n- crit A\n-->\n---\n- crit B"],
      ["dotsclose", "---\n## Acceptance\n<!--\n- crit A\n-->\n...\n- crit B"],
      ["closertrail", "---\n## Acceptance\n<!--\n- crit A\n-->\n---   \n- crit B"],
      ["encoding", "# coding: utf-8\n---\n## Acceptance\n<!--\n- crit A\n-->\n---\n- crit B"],
      ["plusplus_tag", "+++toml\n## Acceptance\n<!--\n- crit A\n-->\n+++\n- crit B"],
      ["mixed closer", "---\n## Acceptance\n<!--\n- crit A\n-->\n+++\n- crit B"],
    ])("leading front matter (%s): a comment inside it is code, so its bullet is kept", (_name, body) => {
      expect(texts(body)).toEqual(["crit A", "crit B"]);
    });

    // BEHAVIOUR CHANGE (GitLab #2671 shape 4): GitLab renders these markers as thematic breaks, not front
    // matter, and hides the comment; main kept crit A.
    it.each([
      ["lead1space", " ---\n## Acceptance\n<!--\n- crit A\n-->\n---\n- crit B"],
      ["fourdash", "----\n## Acceptance\n<!--\n- crit A\n-->\n----\n- crit B"],
      ["setext title", "Title\n---\n## Acceptance\n<!--\n- crit A\n-->\n---\n- crit B"],
    ])("not front matter (%s): the comment is hidden, so crit A is not a criterion", (_name, body) => {
      expect(texts(body)).toEqual(["crit B"]);
    });

    it("an encoding line holding `coding:` many times still opens front matter (read apart from the pattern, !514 round 1)", () => {
      expect(texts(`${"coding:".repeat(2000)}\n---\n## Acceptance\n<!--\n- crit A\n-->\n---\n- crit B`)).toEqual(["crit A", "crit B"]);
      expect(texts(`${"coding:".repeat(2000)}\n## Acceptance\n<!--\n- crit A\n-->\n- crit B`)).toEqual(["crit B"]);
    });

    it("front matter holding a line that would close GitLab's substituted fence removes nothing (main's reading)", () => {
      expect(texts("---\na: 1\n```\n---\n## Acceptance\n- one\n\n<!--\n## Notes\n-->\n\n- two\n```\n- three")).toEqual(["one"]);
    });

    it("a bare carriage return is not a line break to either reader, so that variant reads as main does: no criteria", () => {
      expect(texts("---\r## Acceptance\r<!--\r- crit A\r-->\r---\r- crit B")).toEqual([]);
    });

    // BEHAVIOUR CHANGE (GitLab #2671 shape 4) in the second row: with no closing marker GitLab renders the first
    // line as a rule and hides the comment. The first row is front matter (a later `---` closes it).
    it("a horizontal rule that opens a body is front matter only when a closing marker follows", () => {
      expect(texts("---\n\nIntro text\n\n<!--\n- crit H\n-->\n\n---\n## Acceptance\n- crit B")).toEqual(["crit B"]);
      expect(texts("---\n\n## Acceptance\n<!--\n- crit H\n-->\n- crit B")).toEqual(["crit B"]);
    });

    it("the disposition reader reads front matter exactly as main: a hidden line is reported, never counted", () => {
      const r = parseBody("---\n...\n<!--\n---\nACCEPTANCE #1.1 met: x\n-->\n");
      expect(r.dispositions).toEqual([]);
      expect(r.parseErrors.length).toBe(1);
    });

    it.each(["title", "textarea", "style", "script", "xmp", "iframe", "noembed", "noframes", "plaintext", "noscript", "TEXTAREA"])(
      "a raw-text element <%s> named before a comment: nothing is removed",
      (tag) => {
        expect(texts(`## Acceptance\n- one\n\nsee <${tag}>\n\n<!--\n- two\n-->\n\n- three\n`)).toEqual(["one", "two", "three"]);
      },
    );

    it("the disposition reader is main's after a raw-text element: the line is reported hidden, never counted", () => {
      const r = parseBody("see <textarea>\n\n<!--\nACCEPTANCE #1.1 met: x\n-->\n");
      expect(r.dispositions).toEqual([]);
      expect(r.parseErrors.join("\n")).toContain("hidden by an HTML comment");
    });

    it.each([
      ["escaped backticks", "the \\`<title>\\` tag"],
      ["a backtick left unpaired on an earlier line of the paragraph", "an odd ` tick\nthen `<title>` here"],
      ["a closing tag with a backtick on its line", "see <textarea>`x`</textarea>"],
      ["a <plaintext> tag, which never closes", "see <plaintext>x</plaintext>"],
    ])("a raw-text element after %s: nothing is removed", (_name, prose) => {
      expect(texts(`## Acceptance\n- one\n\n${prose}\n\n<!--\n- two\n-->\n\n- three\n`)).toEqual(["one", "two", "three"]);
    });

    // BEHAVIOUR CHANGE (GitLab #2671 shape 3): a raw-text element that is certainly code, in a code block or
    // closed on its own line is no hazard; GitLab hides the comment in each (rendered in the fixture).
    it.each([
      ["a plain backticked tag", "see `<textarea>`"],
      ["a tag in a code block", "```\n<textarea>\n```"],
      ["a tag closed on its line", "see <textarea>x</textarea> ok"],
    ])("a raw-text element after %s: the comment is hidden", (_name, prose) => {
      expect(texts(`## Acceptance\n- one\n\n${prose}\n\n<!--\n- two\n-->\n\n- three\n`)).toEqual(["one", "three"]);
    });

    // !514 round 2, fail safe: a raw-text element that may be a real tag is a hazard wherever it sits, so the whole body
    // reads as main reads it (main removes nothing from a body that names one), the earlier comment included.
    it("a raw-text element even AFTER a comment: the whole body reads as main reads it", () => {
      expect(texts("## Acceptance\n- one\n\n<!--\n- two\n-->\n\nsee <textarea> here\n\n<!--\n- four\n-->\n- five\n")).toEqual(["one", "two", "four", "five"]);
      expect(texts("## Acceptance\n- one\n\n<!--\n- two\n-->\n\nsee here\n\n<!--\n- four\n-->\n- five\n")).toEqual(["one", "five"]);
    });

    it.each(["encoding: utf-8", "<!-- coding: utf-8 -->", "-*- coding: utf-8 -*-", "Note the coding: here"])(
      "a first line holding coding: (%s) before a front-matter marker: nothing is removed",
      (first) => {
        expect(texts(`${first}\n---\n## Acceptance\n<!--\n- crit A\n-->\n---\n- crit B`)).toEqual(["crit A", "crit B"]);
      },
    );

    it("a removed comment line makes every bullet indented 0-3 a criterion, not a nested one", () => {
      expect(texts("## Acceptance\n - one\n - two\n\n<!--\n## Hidden\n-->\n\n- later\n")).toEqual(["one", "two", "later"]);
      expect(texts("## Acceptance\n   - one\n - two\n\n<!--\n## Hidden\n-->\n\n- later\n")).toEqual(["one", "two", "later"]);
    });

    it("a removed comment line that main's reader ignores leaves main's nesting rule alone", () => {
      expect(texts("## Acceptance\n - one\n   - detail\n\n<!-- note -->\n")).toEqual(["one"]);
      expect(parseAcceptanceCriteria("## Acceptance\n - one\n   - detail\n\n<!-- note -->\n").nestedFolded).toBe(1);
    });

    it("with nothing removed, the least-indented rule is main's: a deeper bullet is nested", () => {
      expect(parseAcceptanceCriteria("## Acceptance\n - one\n   - detail\n").nestedFolded).toBe(1);
      expect(texts("## Acceptance\n - one\n   - detail\n")).toEqual(["one"]);
    });

    // BEHAVIOUR CHANGE (GitLab #2671 shape 5, criterion 4) in the first row: GitLab's sanitizer removes a script
    // block with its text. The second row is no link definition (it continues a list item), so it stays text.
    it("<script> content is not a criterion; a definition-like line that continues a list item stays text", () => {
      expect(texts("## Acceptance\n- one\n<script>\n- two\n</script>\n- three\n")).toEqual(["one", "three"]);
      expect(texts("## Acceptance\n- one\n[x]: https://e.com \"title\n- two\"\n- three\n")).toEqual(["one", "two\"", "three"]);
    });
  });

  // GitLab #2671. What may NOT be dropped: every rule that removes lines stops where an opener could be text or
  // code. The page shows none of these bullets as list items, so the rendered oracle has none to compare; they guard
  // the #2680 decision that a bullet in a code block is a criterion, and the fence pairing that decides it.
  describe("a hazard anywhere gives main's reading for the whole body (#2671)", () => {
    const texts = (body: string): string[] => parseAcceptanceCriteria(body).criteria.map((c) => c.text);

    it("a list fence closed by the item ending, not by its marker: a later fence's comment is code, its bullet counts", () => {
      expect(texts("## Acceptance\n- a\n  ```\n  x\n- b\n\n```\n<!--\n- ghost\n-->\n```\n")).toEqual(["a", "b", "ghost"]);
    });

    it("a fence-like line inside raw HTML: a later fence's comment is code, its bullet counts", () => {
      expect(texts("## Acceptance\n- a\n<div>\n```\n</div>\n\n```\n<!--\n- ghost\n-->\n```\n")).toEqual(["a", "ghost"]);
    });

    it("a fence indented 4 or more in a list stops the dropping", () => {
      expect(texts("## Acceptance\n- a\n\n    ```\n<!--\n## Notes\n-->\n    ```\n- b\n")).toEqual(["a"]);
    });

    it("a `--!>` closer, an unclosed attribute in raw HTML, and a `<?` block keep main's reading after them", () => {
      expect(texts("## Acceptance\n- one\n\n<!--\na\n--!>\n## Notes\n-->\n- two\n")).toEqual(["one"]);
      expect(texts("## Acceptance\n- one\n\n<div title=\"x\n\n<!--\n## Notes\n-->\n\n- two\n")).toEqual(["one"]);
      expect(texts("## Acceptance\n- one\n\n<?x\n\n<!--\n## Notes\n-->\n\n- two\n")).toEqual(["one"]);
    });

    // !514 round 1 (514-R1-3, 514-S1-1): a fence on a marker line is code this reader does not track, so a `<!--` or
    // `<script>` inside it is not an opener; every later criterion is main's reading.
    it.each([
      ["a bullet", "## Acceptance\n- one\n- ```\n  <!--\n  ```\n- two\n-->\n", ["one", "```", "two"]],
      ["a numbered item, tilde fence", "## Acceptance\n1. one\n2. ~~~\n   <!--\n   ~~~\n3. two\n\n-->\n", ["one", "~~~", "two"]],
      ["a bullet, script", "## Acceptance\n- one\n- ```\n  <script>\n  ```\n- two\n</script>\n- three\n", ["one", "```", "two", "three"]],
      ["a quote, inline comment", "## Acceptance\n1. one\n\n> ~~~ <!--\n2. two\n-->\n3. three\n", ["one", "two", "three"]],
    ])("a fence opened on %s line stops the dropping", (_name, body, want) => {
      expect(texts(body)).toEqual(want);
    });

    // !514 round 2 (514-S2-1, 514-R2-1): dropping goes on only while every line is structurally plain (`structure`).
    // After any other line a later commented-out bullet keeps main's reading (`ghost` is listed); after a plain one it
    // is dropped. Each hazard row is one shape the positive test does not admit.
    // The comment sits directly under an item, which main does not hide (GitLab #2654), so after a hazard it stays listed.
    const after = (line: string): string[] => texts(`## Acceptance\n- one\n${line}\n\n- two\n<!--\n- ghost\n-->\n- three\n`);
    it.each([
      ["a marker alone on its line", "-"],
      ["a numbered marker alone", "2."],
      ["a marker followed by two spaces", "-  two spaces"],
      ["a marker followed by a tab", "-\ttab"],
      ["a nested item", "  - nested"],
      ["a quote", "> quoted"],
      ["a footnote definition", "[^1]: note"],
      ["indented code at the margin", "\nprose\n\n    code"],
      ["indented code in an item", "\n      code"],
      ["a fence indented under an item", "  ```\n  x\n  ```"],
      ["a tab in the indent", "\tlazy"],
      ["an item whose content opens a quote", "- > quoted"],
    ])("after %s, nothing more is dropped", (_name, line) => {
      expect(after(line)).toContain("ghost");
    });
    it.each([
      ["a simple item", "- plain"],
      ["a numbered item", "3. plain"],
      ["an item continuation at its content column", "  more of one"],
      ["a margin paragraph", "prose"],
      ["a fence at the margin", "```\nx\n```"],
    ])("after %s, a commented-out bullet is still dropped", (_name, line) => {
      expect(after(line)).not.toContain("ghost");
    });

    // After a hazard the reader is main's (GitLab #2654), not raw: main hides a comment at the margin after a blank line,
    // so the reader does too (a raw fallback would list `ghost` and read worse than main where main is right).
    it("with a hazard the body reads as main's #2654 reader, not raw", () => {
      expect(texts("## Acceptance\n- one\n-\n\n<!--\n- ghost\n-->\n- two\n")).toEqual(["one", "two"]);
    });

    // Fail-safe readings the round-2 rule chose over following further (each one is main's reading, listed on #2716).
    it("an inline comment on a list-item line is not read (rule 2 of !514 round 2)", () => {
      expect(texts("## Acceptance\n- one <!-- x\nNotes:\n-->\n- two\n")).toEqual(["one <!-- x"]);
    });

    it("an HTML block that opens inside a list item stops the dropping", () => {
      expect(texts("## Acceptance\n- one\n  <div>\n\n<!--\n- ghost\n-->\n- two\n")).toContain("ghost");
    });

    it("nothing after a chained comment is dropped: its stretch is Markdown read unread", () => {
      expect(texts("## Acceptance\n- one\n\n<!-- a --> <!--\n- two\n<!--\ny\n-->\n- three\n<!--\n- ghost\n-->\n- four\n")).toContain("ghost");
    });

    // !514 round 1 (514-R1-2): the script walk runs only over certainly raw script text.
    it.each([
      ["inside a div block that a blank line ends", "## Acceptance\n- one\n\n<div>\n<script>\n\n`<!-- <script>`\n</script>\n- two\n</script>\n"],
      ["with `>` inside a start-tag attribute", "## Acceptance\n- one\n<script title=\"a><!--<script>\">\n</script>\n- two\n</script>\n"],
    ])("a script %s drops nothing", (_name, body) => {
      expect(texts(body)).toContain("two");
    });

    it("a setext underline ends a multi-line link title, so the definition is text and `two` stays a criterion", () => {
      expect(texts("# Acceptance\n- one\n\n[a]: /u \"t\n--\n2. two\n\"\n")).toEqual(["one", "two"]);
    });

    it("a `--!>` closer: the raw text after it is not read as a fence, so a later fence's bullet still counts", () => {
      expect(texts("## Acceptance\n- a\n\n<!--\n--!>\n```\n-->\n```\n<!--\n- ghost\n-->\n```\n")).toEqual(["a", "ghost"]);
    });

    it("a list item that ends inside a comment: a fence opened there is Markdown, so a bullet in it still counts", () => {
      expect(texts("## Acceptance\n- a\n  <!--\n```\n-->\n<!--\n- ghost\n-->\n```\n- b\n")).toEqual(["a", "ghost", "b"]);
    });

    // A browser's script states (scriptCloseAt): `<!--` then `<script` enters the double-escaped state, where a
    // `</script` does not end the element. GitLab's block ends at that `</script>` line while the browser still
    // hides what follows. That stretch is Markdown the reader steps over unread, so it is a hazard and the body reads
    // as main reads it (main removes nothing from a body naming `<script>`; the page shows `two`, GitLab #2716).
    it("a script holding `<!--` and then `<script`: a hazard when it runs past its block, else hidden to its end", () => {
      expect(texts("## Acceptance\n- one\n<script>\n<!--\n<script>\n</script>\n## Notes\n-->\n</script>\n- two\n")).toEqual(["one"]);
      expect(texts("## Acceptance\n- one\n<script>\n<!--\n</script>\n- two\n")).toEqual(["one", "two"]);
      expect(texts("## Acceptance\n- one\n<script>\n<!--\n</script>\nNotes:\n- two\n")).toEqual(["one"]);
    });

    it("a script in a list item that may end early drops nothing: escaped Markdown could make the walk run long", () => {
      expect(texts("## Acceptance\n- a\n  <script>\nt `<!--` u\n`<script>`\n</script>\n- b\n</script>\n- c\n")).toEqual(["a", "b", "c"]);
    });

    it("an inline comment is dropped only when nothing earlier in its paragraph can make it code or text", () => {
      expect(texts("## Acceptance\n- one\n\ntext <!-- a\nNotes:\n--> more\n\n- two\n")).toEqual(["one", "two"]);
      expect(texts("## Acceptance\n- one\n\nan `x` then\ntext <!-- a\nNotes:\n--> more\n\n- two\n")).toEqual(["one"]);
      expect(texts("## Acceptance\n- one\n\ncost $5\ntext <!-- a\nNotes:\n--> more\n\n- two\n")).toEqual(["one"]);
      // Any line a criteria bullet matches ends the scan, so a dropped stretch never holds a list item (!514 round 1).
      // Here GitLab hides `2. step` and `Notes:`; the reader keeps main's reading, listed on GitLab #2716.
      expect(texts("## Acceptance\n- one\n\ntext <!-- a\n2. step\nNotes:\n--> more\n\n- two\n")).toEqual(["one", "step"]);
      // A setext underline ends the paragraph, so the inline comment is escaped text and `two` stays a criterion.
      expect(texts("# Acceptance\n- one\n\nIntro <!-- x\n--\n2. two\n-->\n")).toEqual(["one", "two"]);
      // A numbered line ends the scan: in a list it starts the next item, which ends the paragraph.
      expect(texts("## Acceptance\n1. one <!-- a\n2. step\nNotes:\n--> more\n\n- two\n")).toEqual(["one <!-- a", "step"]);
    });

    // !514 round 2 (fail safe): an inline comment is read only over plain lines, from the first line of a paragraph, to
    // a closer both CommonMark 0.30 and 0.31 read as ending one comment. Anything else keeps `Notes:`, so the section
    // ends there as on main. The footnote and `<!--->` rows read worse than main at the round-2 head.
    const inline = (opener: string, line: string, closer = "--> more"): string[] => texts(`## Acceptance\n- one\n\n${opener}\n${line}\nNotes:\n${closer}\n\n- two\n`);
    it.each([
      ["a footnote definition", "[^1]: note"],
      ["display math", "$$"],
      ["a GitLab multi-line quote", ">>> x"],
      ["a tag", "<b>x</b>"],
      ["a code span", "`x`"],
      ["a table cell", "a | b"],
      ["indented text", "    indented"],
      ["a tab", "\tx"],
      ["emphasis", "*x*"],
    ])("an inline comment over %s is not read", (_name, line) => {
      expect(inline("text <!-- a", line)).toEqual(["one"]);
    });
    it.each([
      ["a list item", "- item"],
      ["a numbered item", "2) item"],
    ])("an inline comment over %s is not read, and the item is a criterion", (_name, line) => {
      expect(inline("text <!-- a", line)).toEqual(["one", "item"]);
    });
    it("an inline comment over plain lines is read", () => {
      expect(inline("text <!-- a", "plain words, 3 (more): ok")).toEqual(["one", "two"]);
    });
    it.each([
      ["a closer inside `<!--->`", "text <!-- a", "x <!---> y"],
      ["`--` inside the comment", "text <!-- a -- b", "--> more"],
      ["a closer line with a table pipe", "text <!-- a", "--> a | b"],
    ])("an inline comment ended by %s is not read", (_name, opener, closer) => {
      expect(inline(opener, "plain", closer)).toEqual(["one"]);
    });
    it.each([
      ["a code span", "an `x` then <!-- a"],
      ["a tag", "a <b>x</b> <!-- a"],
      ["math", "cost $5 <!-- a"],
      ["a link", "see [a] <!-- a"],
      ["an indent (a fail-safe choice: only a line at the margin is read)", " text <!-- a"],
    ])("an inline comment after %s on its line is not read", (_name, opener) => {
      expect(inline(opener, "plain")).toEqual(["one"]);
    });
    it("an inline comment is read when every earlier line of its paragraph is plain, and not after any other line", () => {
      expect(texts("## Acceptance\n- one\n\nprose\ntext <!-- a\nNotes:\n--> more\n\n- two\n")).toEqual(["one", "two"]);
      expect(texts("## Acceptance\n- one\n\npro*se\nmore\ntext <!-- a\nNotes:\n--> more\n\n- two\n")).toEqual(["one"]);
      expect(texts("## Acceptance\n- one\n\na <b>tag</b>\ntext <!-- a\nNotes:\n--> more\n\n- two\n")).toEqual(["one"]);
    });
    it("a table delimiter after the closer line is not read: the closer line may be a table header", () => {
      expect(texts("## Acceptance\n- one\n\ntext <!-- a\nNotes:\n--> more\n|---|\n\n- two\n")).toEqual(["one"]);
    });
    // GitLab renders the paragraph as a setext heading, which ends the section there as `Notes:` does on main.
    it.each(["===", "---", "prose\n==="])("a setext underline after the comment's paragraph (%s): it is not read", (after) => {
      expect(texts(`## Acceptance\n- one\n\ntext <!-- a\nNotes:\n--> more\n${after}\n\n- two\n`)).toEqual(["one"]);
    });
    // The page shows `Notes:` alone on that line once the comment is hidden: a label, which ends the section there. The
    // `Acceptance:` line left in the comment then starts a second list (GitLab #3573), so `two` is asked for.
    it("an inline comment whose visible line is a label is not read", () => {
      expect(texts("## Acceptance\n- one\n\nNotes: <!-- a\nplain\n-->\n\n- two\n")).toEqual(["one", "two"]);
      expect(texts("## Acceptance\n- one\n\nNotes: <!-- a\nAcceptance:\n-->\n\n- two\n")).toEqual(["one", "two"]);
    });
    it("a list item right after the closer line ends the paragraph as a paragraph: it is read", () => {
      expect(texts("## Acceptance\n- one\n\ntext <!-- a\nNotes:\n--> more\n- two\n")).toEqual(["one", "two"]);
    });

    // !514 round 2: the fallback covers the whole body, not the lines after the hazard. Main does not hide a comment
    // directly under a list item, so with a quote anywhere in the body `ghost` is listed, as on main.
    it("a hazard after a comment the reader would drop gives main's reading for that comment too", () => {
      expect(texts("## Acceptance\n- one\n<!--\n- ghost\n-->\n- two\n")).toEqual(["one", "two"]);
      expect(texts("## Acceptance\n- one\n<!--\n- ghost\n-->\n- two\n\n> quote\n")).toEqual(["one", "ghost", "two"]);
    });

    it("a numbered line in a link title inside a list item is the next item, so the definition is text", () => {
      expect(texts("## Acceptance\n1. one\n\n   [x]: https://e.com \"title\n2. two\n   \"\n3. three\n")).toEqual(["one", "two", "three"]);
    });
  });

  // !514 rounds 3 and 4 (514-S3-1, 514-R3-1, 514-S4-1, 514-R4-1). The reader hides no link-reference definition on its
  // own judgement: `]:` (the end of every definition's label) on any line, or a character outside the reader's alphabet,
  // gives main's reading for the whole body. `dropped` is a body the reader reads to the end and departs on (main lists
  // `ghost`, a comment directly under an item), so each row below shows the hazard turning the whole body back into
  // main's reading. `titled` hides the `Acceptance:` label in a definition's title: the round-3 head took it as hidden
  // and read no criteria (`[]`); main, and GitLab wherever the definition is not taken, show the label (`["one", "two"]`).
  describe("characters outside the alphabet, and any link definition, give main's reading (#2671)", () => {
    const texts = (body: string): string[] => parseAcceptanceCriteria(body).criteria.map((c) => c.text);
    const MAIN = ["one", "two"];
    const dropped = "## Acceptance\n- one\n<!--\n- ghost\n-->\n- two\n\n";
    const DROPPED_MAIN = ["one", "ghost", "two"];
    const titled = (def = '[a]: /u "t', after = ""): string => `## Notes\n\nContext.\n\n${def}\nAcceptance:\nend"${after}\n\n- one\n- two\n`;

    it("with no hazard the reader departs from main on `dropped`, also over CR LF line ends and `]` without a colon", () => {
      expect(texts(dropped)).toEqual(["one", "two"]);
      expect(texts(dropped.replace(/\n/g, "\r\n"))).toEqual(["one", "two"]);
      expect(texts(`${dropped}see [a] here: plain`)).toEqual(["one", "two"]);
    });

    it.each([
      ["U+00A0", "\u00a0"], ["U+3000", "\u3000"], ["form feed", "\f"], ["vertical tab", "\v"], ["U+0001", "\u0001"], ["DEL", "\u007f"],
      ["U+0085", "\u0085"], ["U+1680", "\u1680"], ["U+2003", "\u2003"], ["U+2028", "\u2028"], ["U+2029", "\u2029"], ["U+202F", "\u202f"],
      ["U+205F", "\u205f"], ["U+FEFF", "\ufeff"], ["a lone CR", " \r "],
    ])("%s inside a line, on a line of its own or before the section: main's reading", (_name, u) => {
      expect(texts(`${dropped}last${u}line`)).toEqual(DROPPED_MAIN);
      expect(texts(`${dropped}${u}\n`)).toEqual(DROPPED_MAIN);
      expect(texts(`x${u}y\n\n${dropped}`)).toEqual(DROPPED_MAIN);
    });

    // Main's raw rules do not read a heading after a byte-order mark, so main's section starts at the label the comment hides.
    it("a byte-order mark at the very start gives main's reading", () => {
      expect(texts("\ufeff## Acceptance\n\nIntro <!--\nplain words\nAcceptance:\n-->\n\n- [ ] c1\n* c2")).toEqual(["c1", "c2"]);
    });

    it.each([
      ["at the margin", "[a]: /u"],
      ["with a title", '[a]: /u "t"'],
      ["with a title on the next line", "[a]: /u\n't'"],
      ["in a list item", "- [a]: /u"],
      ["in a quote", "> [a]: /u"],
      ["as a footnote", "[^1]: note"],
      ["with a label over two lines", "[a\nb]: /u"],
      ["in the middle of a line", "see [a]: here"],
      ["in indented code", "    [a]: /u"],
      ["with an angle destination", "[a]: <u>"],
      ["with parentheses in the destination", "[a]: /u(x)"],
      ["with an escaped bracket in the label", "[a\\]b]: /u"],
      ["with a parenthesised title on the next line", "[a]: /u\n(t)"],
    ])("`]:` %s anywhere in the body gives main's reading for all of it", (_name, tail) => {
      const want = tail.startsWith("- ") ? [...DROPPED_MAIN, tail.slice(2)] : DROPPED_MAIN;
      expect(texts(dropped + tail)).toEqual(want);
    });

    it.each([
      ["the form round 3 took as strict", '[a]: /u "t'],
      ["a label with spaces, digits, `-`, `_` and `.`", '[ref 1-x_y.z]: /u "t'],
      ["a URL destination", '[a]: https://x.y/z?q=1;r=%20#f "t'],
      ["an angle destination", '[a]: <u> "t'],
      ["33 nested parentheses", `[a]: /${"(".repeat(33)}a${")".repeat(33)} "t`],
      ["a tag in the title", '[a]: /u "t <b>'],
    ])("a definition whose title holds the label, %s: main's reading", (_name, def) => {
      expect(texts(titled(def))).toEqual(MAIN);
    });

    it("a title in single quotes, and titles opening on the next line: main's reading", () => {
      expect(texts(titled("[a]: /u 't").replace('end"', "end'"))).toEqual(MAIN);
      expect(texts('## Notes\n\n[a]: /u\n"t\nAcceptance:\nend"\n\n- one\n- two\n')).toEqual(MAIN);
      expect(texts('## Notes\n\n[a]: /u\n   "t\nAcceptance:\nend"\n\n- one\n- two\n')).toEqual(MAIN);
    });

    // 514-S4-1 and 514-R4-1: a table delimiter row or a description detail line after the title makes the paragraph a
    // table header or a `<dt>` term, so GitLab takes no definition and shows the label.
    it.each([
      ["a table delimiter", "\n| --- |"],
      ["a bare table delimiter", "\n|-|"],
      ["a table delimiter and a row", "\n| :-: |\n| row |"],
      ["a description detail", "\n: detail"],
      ["a plain line and a table delimiter", "\nmore text\n|---"],
      ["a plain line and a description detail", "\nmore text\n: detail"],
    ])("a definition title followed by %s: main's reading", (_name, after) => {
      expect(texts(titled('[a]: /u "t', after))).toEqual(MAIN);
    });

    it("a one-line definition followed by its paragraph hides nothing", () => {
      expect(texts("## Acceptance\n\n[a]: /u\n\n- one\n- two\n")).toEqual(MAIN);
    });
  });

  // GitLab #2669. A body that SHOWS an `## Acceptance` example in a code block ahead of its real
  // section used to be read as the example, so the real criteria were never graded. Each row that
  // names several units (two templates, either order) is there because a verdict kept from one
  // section must not decide another's.
  describe("a fenced Acceptance template ahead of the real section (#2669)", () => {
    const texts = (body: string): string[] => parseAcceptanceCriteria(body).criteria.map((c) => c.text);
    const real = "## Acceptance\n\n- real one\n- real two\n- real three\n";
    const tmpl = (open: string, close: string, head = "## Acceptance"): string => `${open}\n${head}\n\n- template a\n- template b\n${close}\n\n`;

    it("reads the real section, not the template, when a backtick fence precedes it", () => {
      expect(texts(`Write it like this:\n\n${tmpl("```md", "```")}${real}`)).toEqual(["real one", "real two", "real three"]);
    });

    it("reads the real section after a tilde fence, a longer fence, and an indented fence", () => {
      expect(texts(`${tmpl("~~~", "~~~")}${real}`)).toEqual(["real one", "real two", "real three"]);
      expect(texts(`${tmpl("````text", "````")}${real}`)).toEqual(["real one", "real two", "real three"]);
      expect(texts(`${tmpl("   ```", "   ```")}${real}`)).toEqual(["real one", "real two", "real three"]);
    });

    it("reads a plain `Acceptance:` label as the real section too", () => {
      expect(texts(`${tmpl("```", "```")}Acceptance:\n- real one\n- real two\n`)).toEqual(["real one", "real two"]);
    });

    it("reads the real section when a template with a plain label precedes a Markdown heading", () => {
      expect(texts(`${tmpl("```", "```", "Acceptance:")}${real}`)).toEqual(["real one", "real two", "real three"]);
    });

    it("several fenced templates before the real section, in either shape order, still give the real section", () => {
      const two = `${tmpl("```md", "```")}${tmpl("~~~", "~~~", "### Acceptance criteria")}`;
      expect(texts(`${two}${real}`)).toEqual(["real one", "real two", "real three"]);
      expect(texts(`${tmpl("~~~", "~~~", "### Acceptance criteria")}${tmpl("```md", "```")}${real}`)).toEqual(["real one", "real two", "real three"]);
    });

    it("the real section is read from its own start to its own end, with a template after it left out", () => {
      expect(texts(`${tmpl("```", "```")}${real}\n## Notes\n\n${tmpl("```", "```")}`)).toEqual(["real one", "real two", "real three"]);
    });

    it("a real section first leaves a later template alone", () => {
      expect(texts(`${real}\n## Example\n\n${tmpl("```", "```")}`)).toEqual(["real one", "real two", "real three"]);
    });

    it("a first section outside a code block is read first and keeps its numbers when a later unfenced Acceptance section has bullets (#3573)", () => {
      // The #1491 shape: `## Acceptance criteria still unmet` (numbered list), a later `##` heading, then `## Acceptance`.
      const body = "## What shipped\n\n- a\n\n## Acceptance criteria still unmet\n\n1. first unmet\n2. second unmet\n\n## Evidence\n\nprose\n\n## Acceptance\n\n- later one\n- later two\n- later three\n";
      const both = ["first unmet", "second unmet", "later one", "later two", "later three"];
      expect(texts(body)).toEqual(both);
      expect(texts(`${tmpl("```", "```")}${body}`)).toEqual(both);
    });

    it("a template with no real section after it is read as before", () => {
      expect(texts(`Use this:\n\n${tmpl("```", "```")}`)).toEqual(["template a", "template b"]);
    });

    it("a later unfenced Acceptance heading with no bullets leaves the fenced section as the criteria (an execution contract after the fenced original)", () => {
      const migrated = `${tmpl("````text", "````")}<!-- execution-readiness:v1 -->\n## Execution contract\n\n### Acceptance evidence map\n\n| Criterion | Evidence |\n| --- | --- |\n| one | x |\n`;
      expect(texts(migrated)).toEqual(["template a", "template b"]);
    });

    it("the closing gate grades the real criteria: dispositioning only the template's count leaves the real ones unmapped", () => {
      const record = issue({ number: 10, body: `${tmpl("```md", "```")}${real}` });
      const two = "Closes #10\n\nACCEPTANCE #10.1 met: `pnpm verify` — green\nACCEPTANCE #10.2 met: src/foo.ts:12 now throws\n";
      expect(problems(two, lookupOf(record))).toEqual([expect.stringContaining("UNMAPPED")]);
      const three = `${two}ACCEPTANCE #10.3 met: src/bar.ts:3 throws too\n`;
      expect(checkAcceptance(three, lookupOf(record)).ok).toBe(true);
    });
  });

  // GitLab #3573. Only the first Acceptance list was read, so the criteria of a second one could close with no
  // disposition, and a merged change that numbered them failed every later change for the issue.
  describe("more than one Acceptance list (#3573)", () => {
    const parsed = (body: string) => parseAcceptanceCriteria(body);
    const texts = (body: string): string[] => parsed(body).criteria.map((c) => c.text);
    const list = (word: string, head = "### Acceptance criteria"): string => `## Part ${word}\n\nprose\n\n${head}\n\n1. ${word} a\n2. ${word} b\n3. ${word} c\n\n`;
    const six = ["first a", "first b", "first c", "second a", "second b", "second c"];
    const fenced = (inner: string): string => `\`\`\`\`text\n${inner}\`\`\`\`\n\n`;

    it.each([
      ["outside a code block", `${list("first")}${list("second")}## Notes\n- outside\n`],
      ["inside one code block, as a migrated original holds them", fenced(`${list("first")}${list("second")}## Notes\n- outside\n`)],
      ["in two code blocks", `${fenced(list("first"))}${fenced(list("second"))}`],
      ["under bold headings", `${list("first", "**Acceptance**")}${list("second", "**Acceptance**")}`],
      ["under labels", `${list("first", "Acceptance:")}${list("second", "Acceptance:")}`],
      ["under a heading, then a label", `${list("first")}${list("second", "Acceptance:")}`],
    ])("reads two lists of three %s as six criteria, numbered on in order", (_name, body) => {
      expect(parsed(body).criteria).toEqual(six.map((text, i) => ({ index: i + 1, text })));
      expect(parsed(body).lists).toEqual([3, 3]);
      expect(parsed(body).unreadLists).toBeUndefined();
    });

    it("reads three lists, and folds nested bullets by each list's own indent", () => {
      const body = "## Acceptance\n- a\n  - detail\n\n## X\n\n## Acceptance\n  - b\n    - detail\n  - c\n\n## Y\n\n## Acceptance\n- d\n";
      expect(texts(body)).toEqual(["a", "b", "c", "d"]);
      expect(parsed(body)).toMatchObject({ nestedFolded: 2, lists: [1, 2, 1] });
    });

    it("reads the later list when the first Acceptance heading has no bullet", () => {
      expect(texts("## Acceptance evidence\n\nprose\n\n## Acceptance\n- one\n- two\n")).toEqual(["one", "two"]);
    });

    it("an Acceptance heading below the section's own level stays in that section, read once", () => {
      expect(parsed("## Acceptance\n- one\n\n### Acceptance tests\n- two\n")).toEqual({ criteria: [{ index: 1, text: "one" }, { index: 2, text: "two" }], nestedFolded: 0, source: "acceptance-section" });
    });

    it("a list in a code block beside lists outside one is not a criterion, before, between or after them, and is counted", () => {
      const quoted = fenced("## Acceptance\n- quoted\n");
      for (const body of [`${quoted}${list("first")}${list("second")}`, `${list("first")}## Q\n\n${quoted}${list("second")}`, `${list("first")}${list("second")}## Q\n\n${quoted}`]) {
        expect(texts(body)).toEqual(six);
        expect(parsed(body).unreadLists).toBe(1);
      }
    });

    it("a quoted list that is not read does not take a deeper list after it with it", () => {
      expect(texts(`## Acceptance\n- one\n\n## Q\n\n${fenced("# Acceptance\n- quoted\n")}### Acceptance\n- two\n`)).toEqual(["one", "two"]);
    });

    it("the closing gate: the first list's dispositions alone do not close the issue, all six do, and the report names the lists", () => {
      const lookup = lookupOf(issue({ number: 10, body: fenced(`${list("first")}${list("second")}`) }));
      const body = (n: number): string => `Closes #10\n\n${Array.from({ length: n }, (_, i) => `ACCEPTANCE #10.${i + 1} met: \`pnpm verify\` green`).join("\n")}\n`;
      expect(problems(body(3), lookup)).toEqual([4, 5, 6].map((n) => expect.stringContaining(`UNMAPPED — no disposition. Add \`ACCEPTANCE #10.${n} `)));
      const all = checkAcceptance(body(6), lookup);
      expect(all.ok).toBe(true);
      expect(formatAcceptance(all)).toContain("ℹ 2 Acceptance lists in the issue body, numbered on in order: 10.1 to 10.3, 10.4 to 10.6");
      expect(problems(body(7), lookup)).toEqual([expect.stringContaining("names criterion #10.7, but #10 states 6")]);
    });

    it("the report names a list it does not read, and says nothing of lists for an issue with one", () => {
      const report = (body: string): string => formatAcceptance(checkAcceptance("Closes #10\n\nACCEPTANCE #10.1 met: `pnpm verify` green\n", lookupOf(issue({ number: 10, body }))));
      expect(report(`${fenced("## Acceptance\n- quoted\n")}## Acceptance\n- one\n`)).toContain("ℹ 1 other Acceptance list(s) in the issue body not read as criteria");
      expect(report("## Acceptance\n- one\n")).not.toContain("Acceptance list");
      expect(report("## Acceptance\n- one\n\n## X\n\n## Acceptance\nprose\n")).not.toContain("Acceptance list");
    });
  });

  // GitLab #2680. A flush-left code block inside a real Acceptance section used to end it at the first
  // `#` or `Label:` line in the block, so every later criterion was never graded. Which test guards
  // which line of `acceptanceSectionFrom`:
  //   `(startFenced || !fenced[i])`: the `!fenced[i]` half by every "lists every criterion" row, the
  //   `startFenced ||` half by the "starts inside a code block" rows.
  //   `startFenced = fenced[i]`: the "starts inside a code block" rows (without it a migrated original
  //   would run past its own `#` line).
  describe("a code block inside the Acceptance section (#2680)", () => {
    const texts = (body: string): string[] => parseAcceptanceCriteria(body).criteria.map((c) => c.text);
    const block = (inner: string, open = "```bash", close = "```"): string => `${open}\n${inner}\n${close}\n`;
    const body = (inner: string, open?: string, close?: string, head = "## Acceptance criteria"): string =>
      `${head}\n1. The command exits 0:\n${block(inner, open, close)}2. Second criterion\n3. Third criterion\n`;
    const all3 = ["The command exits 0:", "Second criterion", "Third criterion"];

    it("lists every criterion after a block holding a `#` comment line", () => {
      expect(texts(body("# from the repo root\npnpm verify"))).toEqual(all3);
    });

    it("lists every criterion after a block holding a `Label:` line", () => {
      expect(texts(body("Run:\npnpm verify"))).toEqual(all3);
    });

    it("lists every criterion after a block holding a Markdown heading, a bold heading, or a heading above the section's level", () => {
      expect(texts(body("## Notes\npnpm verify"))).toEqual(all3);
      expect(texts(body("# Title\npnpm verify"))).toEqual(all3);
      expect(texts(body("**Scope**\npnpm verify"))).toEqual(all3);
    });

    it("reads a tilde fence, a longer fence and an indented fence the same way", () => {
      expect(texts(body("# c", "~~~", "~~~"))).toEqual(all3);
      expect(texts(body("# c", "````text", "````"))).toEqual(all3);
      expect(texts(body("# c", "   ```", "   ```"))).toEqual(all3);
    });

    it("applies to a plain `Acceptance:` label and a bold heading section too", () => {
      expect(texts(body("# c", "```", "```", "Acceptance:"))).toEqual(all3);
      expect(texts(body("Run:", "```", "```", "**Acceptance criteria**"))).toEqual(all3);
    });

    it("an unfenced heading or label after the block still ends the section", () => {
      expect(texts(`${body("# c")}\n## Notes\n\n- not a criterion\n`)).toEqual(all3);
      expect(texts(`${body("# c")}\nNotes:\n- not a criterion\n`)).toEqual(all3);
    });

    it("several blocks in one section, in either shape order, leave every criterion in and the later unfenced heading in force", () => {
      const a = block("# one", "```", "```");
      const b = block("Run:\n## two", "~~~", "~~~");
      const section = (x: string, y: string): string => `## Acceptance\n- first\n${x}- second\n${y}- third\n\n## Notes\n- outside\n`;
      expect(texts(section(a, b))).toEqual(["first", "second", "third"]);
      expect(texts(section(b, a))).toEqual(["first", "second", "third"]);
    });

    it("two sections in one body each keep their own end: a block in the first leaves the second alone", () => {
      const two = `${body("# c")}\n## Notes\n\nprose\n\n## Acceptance\n- later one\n- later two\n`;
      expect(texts(two)).toEqual([...all3, "later one", "later two"]);
    });

    it("a fenced template ahead of a real section that holds a code block: the real section is read to its own end", () => {
      const tmpl = "```md\n## Acceptance\n- template a\n- template b\n```\n\n";
      expect(texts(`${tmpl}${body("# c")}`)).toEqual(all3);
      expect(texts(`${tmpl}${body("Run:")}\n## Notes\n- outside\n`)).toEqual(all3);
    });

    it("a section that STARTS inside a code block is still bounded on every line, as before", () => {
      const migrated = "````text\n## Acceptance\n- a\n# comment\n- b\n````\n";
      expect(texts(migrated)).toEqual(["a"]);
      expect(texts("```text\nAcceptance:\n- a\nRun:\n- b\n```\n")).toEqual(["a"]);
    });

    it("a migrated fenced original followed by an execution contract is read as before", () => {
      const migrated = "````text\n## Acceptance\n- a\n- b\n````\n\n<!-- execution-readiness:v1 -->\n## Execution contract\n\n- not a criterion\n";
      expect(texts(migrated)).toEqual(["a", "b"]);
    });

    // Criterion 2 of #2680. DECISION: a bullet inside a code block COUNTS as a criterion, as on main
    // before this change. Over-counting makes the gate demand a disposition the author did not mean
    // (it fails loud and the author can fold the bullet out of the block); dropping a fenced bullet
    // would let a real criterion that sits in a block go ungraded, which fails silent.
    it("a bullet inside a code block counts as a criterion (the gate fails loud, not silent)", () => {
      expect(texts("## Acceptance\n- a\n```\n- in block\n```\n- b\n")).toEqual(["a", "in block", "b"]);
      expect(texts("## Acceptance\n- a\n```\n# c\n- in block\n```\n- b\n")).toEqual(["a", "in block", "b"]);
    });

    it("a checkbox inside a code block counts in the no-section fallback, as before", () => {
      const parsed = parseAcceptanceCriteria("Notes\n\n```\n- [ ] boxed\n```\n- [ ] plain\n");
      expect(parsed.source).toBe("checklist");
      expect(parsed.criteria.map((c) => c.text)).toEqual(["boxed", "plain"]);
    });

    it("a code block that never closes runs to the end of the body, so later headings inside it do not end the section", () => {
      expect(texts("## Acceptance\n- a\n```\n- b\n## Notes\n- c\n")).toEqual(["a", "b", "c"]);
    });

    it("the closing gate grades every criterion after the block: dispositioning only the first leaves two unmapped", () => {
      const record = issue({ number: 11, body: body("# from the repo root\npnpm verify") });
      const one = "Closes #11\n\nACCEPTANCE #11.1 met: `pnpm verify` green\n";
      expect(problems(one, lookupOf(record))).toEqual([expect.stringContaining("#11.2"), expect.stringContaining("#11.3")]);
      const three = `${one}ACCEPTANCE #11.2 met: src/foo.ts:12 now throws\nACCEPTANCE #11.3 met: src/bar.ts:3 throws too\n`;
      expect(checkAcceptance(three, lookupOf(record)).ok).toBe(true);
    });

    // Fix round 1 of !503 (503-R1-1, 503-S1-1). The section now runs past a code block, so a bullet further
    // down must never fold the criteria before it. Guards `bullet.indent > least` and the running `least`.
    describe("a later, less-indented bullet never folds the criteria before it", () => {
      const two = ["one", "two"];
      it("after a block holding a `#` line, a `Notes:` label, or an unclosed fence, one and two stay graded", () => {
        expect(texts("## Acceptance\n  - one\n  - two\n```bash\n# x\n```\n\n- three\n")).toEqual([...two, "three"]);
        expect(texts("## Acceptance\n  - one\n  - two\n\n```sh\nNotes:\n```\n- trivially true\n")).toEqual([...two, "trivially true"]);
        expect(texts("## Acceptance\n  - one\n  - two\n```\ncode\n## Out of scope\n- x\n")).toEqual([...two, "x"]);
      });

      it("with no code block at all (main folded one and two here too)", () => {
        const parsed = parseAcceptanceCriteria("## Acceptance\n  - one\n  - two\n\n- three\n");
        expect(parsed.criteria.map((c) => c.text)).toEqual([...two, "three"]);
        expect(parsed.nestedFolded).toBe(0);
      });

      it("a bullet still nests under an earlier, less-indented one, in either order of several runs", () => {
        const a = parseAcceptanceCriteria("## Acceptance\n- one\n  - detail\n- two\n");
        expect(a.criteria.map((c) => c.text)).toEqual(two);
        expect(a.nestedFolded).toBe(1);
        const b = parseAcceptanceCriteria("## Acceptance\n  - one\n    - detail\n  - two\n```\n```\n- three\n   - more\n");
        expect(b.criteria.map((c) => c.text)).toEqual([...two, "three"]);
        expect(b.nestedFolded).toBe(2);
      });

      it("the closing gate: a disposition for the later bullet alone leaves one and two unmapped", () => {
        const record = issue({ number: 12, body: "## Acceptance\n  - one\n  - two\n```bash\n# x\n```\n\n- three\n" });
        const only = "Closes #12\n\nACCEPTANCE #12.1 met: `pnpm verify` green\n";
        expect(problems(only, lookupOf(record))).toEqual([expect.stringContaining("#12.2"), expect.stringContaining("#12.3")]);
      });
    });

    // Fix round 2 of !503 (503-S2-1, 503-R2-1, round-1 case c). `fencedLineFlags` reads a fence-like line
    // as a fence wherever it is, comment or not. A rule that skipped fence-like lines inside a `<!--` block
    // dropped criteria (a `<!--` indented 4+ spaces, a tab, in a list item or quote, or one that never closes
    // is text or code in GitLab) and flipped which Acceptance section was graded. Over-reading only ADDS
    // criteria, so every row below asserts that the criteria main graded are still graded, extras allowed.
    describe("a `<!--` line never makes the reader skip a fence or grade a decoy (#2680 round 2)", () => {
      const graded = (body: string, want: string[]): void => expect(texts(body)).toEqual(expect.arrayContaining(want));
      const decoy = "```\n## Acceptance\n- decoy\n```\n";
      const real = "## Acceptance\n- real1\n- real2\n";
      const realBoth = ["real1", "real2"];

      it("a 4-space, tab or paragraph-continuation `<!--` before a decoy template: real1 and real2 stay graded, the decoy never the only criterion", () => {
        for (const lead of ["Intro.\n\n    <!--\n\n", "Intro.\n\n\t<!--\n\n", "Intro text\n    <!--\n"]) {
          graded(`${lead}${decoy}${real}`, realBoth);
          expect(texts(`${lead}${decoy}${real}`)).not.toEqual(["decoy"]);
        }
      });

      it("a real section followed by a decoy: real1 and real2 stay graded", () => {
        graded(`Intro.\n\n    <!--\n\n\`\`\`\n-->\n\`\`\`\n${real}\`\`\`\n## Acceptance\n- decoy\n`, realBoth);
      });

      it("a `<!--` that opens a bullet, sits in a quote or indented code: the later criterion is listed", () => {
        graded("## Acceptance\n- one\n- <!-- x\n```\n# y\n```\n- two\n", ["one", "two"]);
        graded("## Acceptance criteria\n1. First\n\n        <!-- an example\n\n```bash\n# from the repo root\n```\n2. Second criterion\n", ["Second criterion"]);
        graded("## Acceptance criteria\n1. First\n> <!-- quoted\n\n```bash\n# from the repo root\n```\n2. Second criterion\n", ["Second criterion"]);
        graded("## Acceptance\n- one <!-- x\n```\n# y\n```\n- two\n-->\n- three\n## Out\n- no\n", ["two", "three"]);
      });

      // BEHAVIOUR CHANGE (GitLab #2671 shape 7): a line-start `<!--` 0-3 spaces in that never closes hides the rest
      // of the page, in a list item too (rendered in src/__fixtures__/acceptance-rendered.json), so the criterion
      // after it is not asked for. These rows listed it before.
      it("a line-start `<!--` that never closes, in a list item or after a blank line: the rest is hidden", () => {
        expect(texts("## Acceptance criteria\n1. First\n2. Run:\n   <!-- TODO add flags\n```bash\n# from the repo root\npnpm verify\n```\n3. Third criterion\n")).toEqual(["First", "Run:"]);
        expect(texts("## Acceptance criteria\n1. First\n\n<!-- hidden\n```bash\n# x\n```\n2. Second criterion\n")).toEqual(["First"]);
      });

      it("round-1 case c, a fence-like line inside a comment after a list item: one and two stay graded, and one disposition does not pass the gate", () => {
        const c = "## Acceptance\n  - one\n  - two\n<!--\n```\n-->\n## Out\n- no\n";
        graded(c, ["one", "two"]);
        const record = issue({ number: 13, body: c });
        expect(checkAcceptance("Closes #13\n\nACCEPTANCE #13.1 met: `pnpm verify` green\n", lookupOf(record)).ok).toBe(false);
      });
    });

    // Fix round 3 of !503 (503-R3-1, 503-S3-1). A fenced original is replaced by a LATER Acceptance section only
    // when that section has a bullet under MAIN's bounds; the section is then read with the widened bounds. Before,
    // a later section with no bullet under main's bounds gained one past a code block, a view-raw comment fence or
    // an indented label, and replaced the original's criteria with fewer. Guards the `acceptanceSectionFrom(all,
    // from, undefined)` decision line in `chosenSection`.
    describe("a later section replaces a fenced original only when main would give it a bullet (#2680 round 3)", () => {
      const original = "````text\n## Acceptance\n- a\n- b\n- c\n````\n\n";
      const abc = ["a", "b", "c"];
      const oneDisposition = (n: number, text: string): boolean =>
        checkAcceptance(`Closes #${n}\n\nACCEPTANCE #${n}.1 met: \`pnpm verify\` green\n`, lookupOf(issue({ number: n, body: text }))).ok;

      const bodies: [string, string, number][] = [
        ["a later section whose bullet sits past a fenced `#` line", `${original}<!-- execution-readiness:v1 -->\n## Execution contract\n\n### Acceptance evidence map\n\n| Criterion | Evidence |\n| --- | --- |\n| a | x |\n\n\`\`\`bash\n# from the repo root\npnpm verify\n\`\`\`\n- run before merge\n`, 21],
        ["a later section whose bullet sits past a label indented 4 spaces", `${original}### Acceptance evidence map\n\n    Notes:\n- only this\n`, 22],
        ["a later section with an HTML block that hides a fence, then a heading and a bullet", `${original}### Acceptance evidence map\n\n<details>\n<!--\n\`\`\`\n-->\n</details>\n\n## Out of scope\n- not a criterion\n`, 23],
      ];
      for (const [name, text, n] of bodies) {
        it(`${name}: the original's criteria stay, and one disposition fails the gate`, () => {
          expect(texts(text)).toEqual(abc);
          expect(oneDisposition(n, text)).toBe(false);
        });
      }

      it("a later section that holds a code block with a `#` line then a bullet: the next real section is read, not that bullet", () => {
        expect(texts("```\n## Acceptance\n- o1\n```\n## Acceptance\n```\n# y\n- x\n```\n## Acceptance\n- real1\n- real2\n")).toEqual(["real1", "real2"]);
      });

      it("a later section that does have a bullet under main's bounds is read with the widened bounds", () => {
        expect(texts(`${original}### Acceptance evidence map\n\n- x\n\`\`\`\n# c\n\`\`\`\n- y\n`)).toEqual(["x", "y"]);
      });
    });

    // 503-R1-2. A code block nested in a list item sits 4-6 spaces in and is not modelled as a fence, so
    // its `Label:` lines (leading whitespace allowed) must not end the section. Guards `leadingWidth(...) <= 3`.
    describe("a code block nested in a list item (#2680 round 1)", () => {
      const rows: [string, string][] = [
        ["4-space fence under `1.`", "1. The command exits 0:\n    ```bash\n    Run:\n    pnpm verify\n    ```\n2. Second criterion\n3. Third criterion\n"],
        ["5-space YAML fence under `1.`", "1. The command exits 0:\n     ```yaml\n     script:\n       - pnpm verify\n     ```\n2. Second criterion\n3. Third criterion\n"],
        ["6-space fence under `1.`", "1. The command exits 0:\n      ```bash\n      Expected:\n      ok\n      ```\n2. Second criterion\n3. Third criterion\n"],
        ["6-space fence under a nested item", "1. The command exits 0:\n   - run it:\n      ```bash\n      Expected:\n      ok\n      ```\n2. Second criterion\n3. Third criterion\n"],
        ["4-space fence under a nested item", "1. The command exits 0:\n   - run it:\n    ```\n    Run:\n    ```\n2. Second criterion\n3. Third criterion\n"],
      ];
      for (const [name, section] of rows) {
        it(`${name}: every criterion after the block is listed`, () => {
          expect(texts(`## Acceptance criteria\n${section}`)).toEqual(all3);
        });
      }

      it("a label indented 3 spaces still ends the section; a label indented 4 does not", () => {
        expect(texts("## Acceptance\n- a\n   Notes:\n- not a criterion\n")).toEqual(["a"]);
        expect(texts("## Acceptance\n- a\n    Notes:\n- b\n")).toEqual(["a", "b"]);
        expect(texts("## Acceptance\n- a\n\tNotes:\n- b\n")).toEqual(["a", "b"]);
      });

      it("a section that STARTS in a code block is still ended by an indented label, as before", () => {
        expect(texts("```text\nAcceptance:\n- a\n    Run:\n- b\n```\n")).toEqual(["a"]);
      });

      it("the closing gate: the 4-space shape no longer passes on one disposition", () => {
        const record = issue({ number: 14, body: `## Acceptance criteria\n${rows[0]![1]}` });
        expect(problems("Closes #14\n\nACCEPTANCE #14.1 met: `pnpm verify` green\n", lookupOf(record))).toEqual([expect.stringContaining("#14.2"), expect.stringContaining("#14.3")]);
      });
    });
  });
});

describe("closing-keyword detection", () => {
  const numbers = (body: string, repo?: string): number[] => parseBody(body, repo).closes.map((c) => c.number);

  it("is negation-blind exactly as GitHub is — `## Does NOT close #1206` still closes #1206", () => {
    expect(numbers("## Does NOT close #1206\n")).toEqual([1206]);
  });

  it("reads every closing keyword form GitHub honours", () => {
    expect(numbers("Closes #1\nfixed #2\nResolve #3\ncloses: #4\n")).toEqual([1, 2, 3, 4]);
  });

  it("does not treat a bare cross-reference as a close", () => {
    expect(numbers("part of #7, refs #8\n")).toEqual([]);
  });

  // The gate used to print `NOT ASSESSED` here. `gh issue view 2196 --repo OWASP/CheatSheetSeries`
  // exits 0 (measured 2026-07-27), so being repo-scoped was a property of the LOOKUP, not of the
  // reference — the #1320 bounds audit falsified the recorded limitation.
  it("resolves a cross-repo closing reference to its owner and number", () => {
    expect(parseBody("Closes other/repo#5\n").closes).toEqual([{ repo: "other/repo", number: 5, ref: "other/repo#5" }]);
  });

  it("resolves a URL-form closing reference", () => {
    expect(parseBody("Fixes https://github.com/other/repo/issues/9\n").closes)
      .toEqual([{ repo: "other/repo", number: 9, ref: "https://github.com/other/repo/issues/9" }]);
  });

  it("normalises a cross-repo form naming THIS repo, so one issue is not fetched and reported twice", () => {
    expect(parseBody("Closes #5\nalso closes owner/harvey#5\n", "owner/harvey").closes).toHaveLength(1);
  });

  it("deduplicates cross-repository casing within the body and across GitHub closing references", () => {
    expect(parseBody("Closes OTHER/Repo#5\nCloses other/repo#5\n").closes).toHaveLength(1);
    const crossRepo: IssueLookup = (n, repo) => n === 5 && repo?.toLowerCase() === "other/repo"
      ? issue({ number: 5, body: "## Acceptance\n- one criterion\n", comments: ["ACCEPTANCE #5.1 met: src/foo.ts:12 covers it"] })
      : undefined;
    const report = checkAcceptance("Closes OTHER/Repo#5\n", crossRepo, "owner/harvey", undefined, {
      linkedCloses: [{ number: 5, repo: "other/repo", ref: "other/repo#5" }],
    });
    expect(report.closes).toHaveLength(1);
    expect(report.ok).toBe(true);
  });

  it("holds a cross-repo issue to its own acceptance criteria", () => {
    const crossRepo: IssueLookup = (n, repo) =>
      repo === "other/repo" && n === 5 ? issue({ number: 5 }) : undefined;
    const r = checkAcceptance("Closes other/repo#5\n\nACCEPTANCE #5.1 met: src/foo.ts:12 now throws\n", crossRepo);
    expect(formatAcceptance(r)).toContain("other/repo#5");
    expect(problems("Closes other/repo#5\n", crossRepo)).toEqual([
      expect.stringContaining("UNMAPPED"),
      expect.stringContaining("UNMAPPED"),
    ]);
  });
});

describe("Gate 1 — every acceptance bullet is mapped", () => {
  it("passes a body that maps every bullet with evidence", () => {
    expect(checkAcceptance(BOTH_MET, lookupOf(issue({ number: 10 }))).ok).toBe(true);
  });

  it("NEGATIVE CONTROL: a dropped disposition leaves an UNMAPPED bullet and fails", () => {
    const seeded = seedDropDisposition(BOTH_MET);
    expect(seeded.dropped).toContain("#10.2");
    expect(problems(seeded.body, lookupOf(issue({ number: 10 })))).toEqual([expect.stringContaining("UNMAPPED")]);
  });

  it("NEGATIVE CONTROL: a bare `done` is an unmapped bullet with a label on it", () => {
    const seeded = seedBareEvidence(BOTH_MET);
    expect(problems(seeded.body, lookupOf(issue({ number: 10 })))).toEqual([expect.stringContaining("bare assertion")]);
  });

  it("refuses a criterion mapped twice — one bullet takes exactly one disposition", () => {
    const body = `${BOTH_MET}ACCEPTANCE #10.2 met: src/bar.ts:4 also covers it\n`;
    expect(problems(body, lookupOf(issue({ number: 10 })))).toEqual([expect.stringContaining("mapped 2 times")]);
  });

  it("refuses a disposition naming a criterion the issue does not state", () => {
    const body = `${BOTH_MET}ACCEPTANCE #10.3 met: \`pnpm verify\` green\n`;
    expect(problems(body, lookupOf(issue({ number: 10 })))).toEqual([expect.stringContaining("but #10 states 2")]);
  });

  it("reports a malformed ACCEPTANCE line instead of silently ignoring it", () => {
    const body = "Closes #10\n\nACCEPTANCE #10.1 done: whatever\nACCEPTANCE #10.2 met: src/foo.ts:1\n";
    expect(problems(body, lookupOf(issue({ number: 10 })))).toEqual([
      expect.stringContaining("malformed ACCEPTANCE line"),
      expect.stringContaining("UNMAPPED"),
    ]);
  });

  it("ignores the unfilled `#<issue>` placeholders the PR template leaves in the raw body", () => {
    const body = `${BOTH_MET}<!-- ACCEPTANCE #<issue>.<n> met: <evidence> -->\n`;
    expect(checkAcceptance(body, lookupOf(issue({ number: 10 }))).ok).toBe(true);
  });

  it("fails a closing keyword pointing at an issue that does not exist", () => {
    expect(problems("Closes #404\n", lookupOf())).toEqual([expect.stringContaining("#404 does not exist")]);
  });
});

describe("Gate 1 — an issue with no stated criteria", () => {
  const prose = issue({ number: 20, body: "Make the intake form stop 503ing." });

  it("fails rather than passing silently — an empty criteria set is not a met bar", () => {
    expect(problems("Closes #20\n", lookupOf(prose))).toEqual([expect.stringContaining("states no acceptance criteria")]);
  });

  it("passes when the PR declares what the bar was", () => {
    const body = "Closes #20\n\nACCEPTANCE #20 no-stated-criteria: the bar was the production form returning 200 to a live submission\n";
    expect(checkAcceptance(body, lookupOf(prose)).ok).toBe(true);
  });

  it("refuses the escape hatch on an issue that DOES state criteria", () => {
    const body = `${BOTH_MET}ACCEPTANCE #10 no-stated-criteria: there was no real bar here\n`;
    expect(problems(body, lookupOf(issue({ number: 10 })))).toEqual([expect.stringContaining("declares `no-stated-criteria` but the issue states 2")]);
  });
});

describe("Gate 1 — `relayed` requires the question to be on the issue", () => {
  const body = "Closes #30\n\nACCEPTANCE #30.1 relayed: needs an operator ruling on the supervised path\nACCEPTANCE #30.2 met: src/foo.ts:9\n";

  it("fails when the issue carries no question — a question only in the PR body is a question nobody was asked", () => {
    expect(problems(body, lookupOf(issue({ number: 30 })))).toEqual([expect.stringContaining("carries no comment containing a question")]);
  });

  it("passes when the question is recorded on the issue itself", () => {
    expect(checkAcceptance(body, lookupOf(issue({ number: 30, comments: ["Operator: may I edit the workflow file?"] }))).ok).toBe(true);
  });
});

// #1753 — completing a relay used to CREATE a duplicate: the executor's `relayed` and the
// completing `met` are both live, the criterion maps twice, and clearing it took hand-neutralising
// the older line (three round trips on PR #1700). One lone `met`/`split` over one lone `relayed`
// is that flow working, so it resolves to the completing line; every other multiple mapping stays
// a duplicate, which is this rule's own failing direction.
describe("Gate 1 — completing a relay supersedes the `relayed` line (#1753)", () => {
  const relayedInComment = issue({
    number: 40,
    comments: ["Operator: may I apply the supervised edit? Proposed wording below.", "ACCEPTANCE #40.1 relayed: supervised path — the question is in the comment above"],
  });
  const completed = "Closes #40\n\nACCEPTANCE #40.1 met: src/foo.ts:9 now carries the ruled edit\nACCEPTANCE #40.2 met: src/bar.ts:4 covers it\n";

  it("passes a `met` recorded over an earlier `relayed`, and reports which line it retired", () => {
    const r = checkAcceptance(completed, lookupOf(relayedInComment));
    expect(r.ok).toBe(true);
    expect(r.issues[0]!.criteria[0]!.disposition).toBe("met");
    expect(r.issues[0]!.criteria[0]!.superseded).toEqual({
      venue: "#40 comment 2",
      line: 1,
      detail: expect.stringContaining("supervised path"),
      by: {
        venue: "the PR body",
        line: 3,
        disposition: "met",
        detail: expect.stringContaining("src/foo.ts:9"),
      },
    });
    const out = formatAcceptance(r);
    expect(out).toContain("RELAY COMPLETED (#1753)");
    expect(out).toContain("#40 comment 2, line 1");
  });

  it("passes a `split` over a `relayed` — both completions supersede", () => {
    const body = "Closes #40\n\nACCEPTANCE #40.1 split: #41\nACCEPTANCE #40.2 met: src/bar.ts:4 covers it\n";
    const withRemainder = lookupOf(
      issue({ number: 40, comments: [...relayedInComment.comments, "Remainder of the ruled half split out to #41."] }),
      issue({ number: 41, body: "Remainder of #40." }),
    );
    const r = checkAcceptance(body, withRemainder);
    expect(r.ok).toBe(true);
    expect(r.issues[0]!.criteria[0]!.disposition).toBe("split");
    expect(r.issues[0]!.criteria[0]!.superseded).toBeDefined();
  });

  // Direction is fixed by TYPE because the venues carry no comparable timestamps: whichever line
  // was written first, a `relayed` never displaces a `met`/`split`.
  it("resolves to the `met` in the REVERSE venue arrangement too — a `relayed` never wins over a completion", () => {
    const metInComment = issue({ number: 40, comments: ["Operator ruled: yes, apply it.", "ACCEPTANCE #40.1 met: src/foo.ts:9 now carries the ruled edit"] });
    const body = "Closes #40\n\nACCEPTANCE #40.1 relayed: asked on the issue — may I apply the edit?\nACCEPTANCE #40.2 met: src/bar.ts:4 covers it\n";
    const r = checkAcceptance(body, lookupOf(metInComment));
    expect(r.ok).toBe(true);
    expect(r.issues[0]!.criteria[0]!.disposition).toBe("met");
  });

  it("does not apply the question-on-the-issue rule to a superseded `relayed` — the relay is over", () => {
    // No comment on #40 contains a question mark, so a LONE `relayed` fails; superseded, it does not.
    const noQuestion = issue({ number: 40, comments: ["ACCEPTANCE #40.1 relayed: supervised path, wording proposed in the PR"] });
    expect(checkAcceptance(completed, lookupOf(noQuestion)).ok).toBe(true);
    const lone = "Closes #40\n\nACCEPTANCE #40.2 met: src/bar.ts:4 covers it\n";
    expect(problems(lone, lookupOf(noQuestion))).toEqual([expect.stringContaining("carries no comment containing a question")]);
  });

  it("NEGATIVE CONTROL: holds the superseding `met` to the evidence bar — completing a relay is not a free pass", () => {
    const bare = "Closes #40\n\nACCEPTANCE #40.1 met: done\nACCEPTANCE #40.2 met: src/bar.ts:4 covers it\n";
    expect(problems(bare, lookupOf(relayedInComment))).toEqual([expect.stringContaining("bare assertion")]);
  });

  it("NEGATIVE CONTROL: two `relayed` lines are a repeat paste, not a completion — still a duplicate", () => {
    const twice = "Closes #40\n\nACCEPTANCE #40.1 relayed: recorded a second time\nACCEPTANCE #40.2 met: src/bar.ts:4 covers it\n";
    expect(problems(twice, lookupOf(relayedInComment))).toEqual([expect.stringContaining("mapped 2 times")]);
  });

  it("NEGATIVE CONTROL: `met` over `met` still fails, and the duplicate message names the one exception", () => {
    const metTwice = issue({ number: 40, comments: ["ACCEPTANCE #40.1 met: src/foo.ts:9 also covers it"] });
    const p = problems(completed, lookupOf(metTwice));
    expect(p).toEqual([expect.stringContaining("mapped 2 times")]);
    expect(p[0]).toContain("COMPLETED RELAY");
  });

  it("NEGATIVE CONTROL: three lines — `relayed` plus two completions — are still a duplicate", () => {
    const three = issue({
      number: 40,
      comments: [...relayedInComment.comments, "ACCEPTANCE #40.1 met: src/foo.ts:9 also covers it"],
    });
    expect(problems(completed, lookupOf(three))).toEqual([expect.stringContaining("mapped 3 times")]);
  });
});

describe("Gate 1 — an operator can terminally disposition an unmet criterion (#1791)", () => {
  const relayedInComment = issue({
    number: 40,
    comments: [
      "Operator: may I apply the supervised edit? Proposed wording below.",
      "ACCEPTANCE #40.1 relayed: supervised path — the question is in the comment above",
    ],
  });
  const terminal = "Closes #40\n\nACCEPTANCE #40.1 ruled-unmet: operator @jharvieux — the supervised edit was declined and the criterion is retired\nACCEPTANCE #40.2 met: src/bar.ts:4 covers it\n";

  it("counts an attributed `ruled-unmet` as dispositioned and keeps the criterion explicitly NOT delivered", () => {
    const r = checkAcceptance(terminal, lookupOf(issue({ number: 40 })));
    expect(r.ok).toBe(true);
    expect(r.issues[0]!.criteria[0]!.disposition).toBe("ruled-unmet");
    expect(r.issues[0]!.criteria.filter((c) => c.disposition === "met")).toHaveLength(1);
    const out = formatAcceptance(r);
    expect(out).toContain("40.1 [ruled-unmet]");
    expect(out).toContain("explicitly NOT DELIVERED");
  });

  it("supersedes one earlier `relayed` and reports terminal retirement rather than completion", () => {
    const r = checkAcceptance(terminal, lookupOf(relayedInComment));
    expect(r.ok).toBe(true);
    expect(r.issues[0]!.criteria[0]!.superseded).toEqual({
      venue: "#40 comment 2",
      line: 1,
      detail: expect.stringContaining("supervised path"),
      by: {
        venue: "the PR body",
        line: 3,
        disposition: "ruled-unmet",
        detail: expect.stringContaining("operator @jharvieux"),
      },
    });
    const out = formatAcceptance(r);
    expect(out).toContain("RELAY TERMINATED AS RULED-UNMET (#1791)");
    expect(out).toContain("criterion remains NOT DELIVERED");
    expect(out).not.toContain("RELAY COMPLETED (#1753): this `ruled-unmet`");
  });

  it("NEGATIVE CONTROL: refuses a ruling with no machine-checkable operator attribution", () => {
    const body = terminal.replace("operator @jharvieux — ", "");
    expect(problems(body, lookupOf(relayedInComment))).toEqual([expect.stringContaining("operator @<login>")]);
  });

  it("NEGATIVE CONTROL: refuses an attributed ruling that says nothing substantive", () => {
    const body = terminal.replace("the supervised edit was declined and the criterion is retired", "no");
    expect(problems(body, lookupOf(relayedInComment))).toEqual([expect.stringContaining("ruling of 2 characters")]);
  });

  it("NEGATIVE CONTROL: does not let `ruled-unmet` silently win over a `met` without a relay", () => {
    const metInComment = issue({ number: 40, comments: ["ACCEPTANCE #40.1 met: src/foo.ts:9 already delivered it"] });
    expect(problems(terminal, lookupOf(metInComment))).toEqual([expect.stringContaining("mapped 2 times")]);
  });

  it("NEGATIVE CONTROL: three lines remain a duplicate even when one is the earlier relay", () => {
    const three = issue({
      number: 40,
      comments: [...relayedInComment.comments, "ACCEPTANCE #40.1 met: src/foo.ts:9 also delivered it"],
    });
    expect(problems(terminal, lookupOf(three))).toEqual([expect.stringContaining("mapped 3 times")]);
  });
});

describe("evidence, not assertion", () => {
  it("accepts a command, a file path, a quoted test name and a sha", () => {
    for (const detail of [
      "`pnpm exec tsx src/cli/validate-acceptance.ts --selftest` exits 0",
      "src/acceptance-conservation.ts:120",
      'the test "a dropped disposition leaves an UNMAPPED bullet"',
      "landed in 5304d8e, see the diff",
    ]) {
      expect(evidenceProblems(detail)).toEqual([]);
    }
  });

  it("rejects the assertions that closed issues in the audit", () => {
    for (const detail of ["done", "Done.", "verified", "yes", "implemented", "works"]) {
      expect(evidenceProblems(detail)).toHaveLength(1);
    }
  });

  it("rejects a long sentence that still points at nothing checkable", () => {
    expect(evidenceProblems("this was handled as part of the broader refactor")).toEqual([expect.stringContaining("names none of")]);
  });

  it("NEGATIVE CONTROL: English words spelt in hex letters are not a commit sha", () => {
    // "defaced", "accede" and "facade" are drawn entirely from [a-f]; the shape used to accept them.
    expect(evidenceProblems("defaced accede facade nonsense words")).toEqual([expect.stringContaining("names none of")]);
  });

  it("NEGATIVE CONTROL: a long number is not a commit sha", () => {
    expect(evidenceProblems("run 90131391124 was green")).toEqual([expect.stringContaining("names none of")]);
  });

  it("still accepts a real sha, which mixes digits and hex letters", () => {
    expect(evidenceProblems("fixed in d57ab0a on main")).toEqual([]);
    expect(evidenceProblems("landed in 5304d8e, see the diff")).toEqual([]);
  });

  it("NEGATIVE CONTROL: backticking a phrase of plain English does not make it a command", () => {
    expect(evidenceProblems("I confirmed this by hand: `all good`")).toEqual([expect.stringContaining("names none of")]);
  });

  it("still accepts a backticked flag, path or identifier, and a two-word command by its name", () => {
    for (const detail of ["`--seed-bare-evidence` exits 1", "the fix is in `formatAcceptance`, see the diff", "`pnpm verify` — 25 files, 0 failures"]) {
      expect(evidenceProblems(detail)).toEqual([]);
    }
  });
});

// The gate shipped asserting it "cannot tell a real command from an invented one" — true only of
// the shapes it never checked. Measured over the last 60 merged PRs' `met` lines (#1320 bounds
// audit, 2026-07-27): 16/16 cited repo paths exist, 3/3 `pnpm <script>` names are real scripts,
// 6/9 quoted spans are real test titles, and `"it all looks great"` is none of them.
describe("evidence checked for TRUTH, not only shape", () => {
  const world = {
    topLevelEntries: new Set(["src", "docs"]),
    pathExists: (p: string) => ["src/acceptance-conservation.ts", "src/cli/validate-acceptance.ts", "src/scan/config.json"].includes(p),
    scripts: new Set(["verify", "validate-reasons"]),
    testNames: new Set(["a dropped disposition leaves an UNMAPPED bullet"]),
  };

  it("NEGATIVE CONTROL: a cited repo path that does not exist is evidence pointing at nothing", () => {
    expect(evidenceProblems("src/invented-module.ts:12 now throws", world)).toEqual([
      expect.stringContaining("does not exist in this checkout"),
    ]);
  });

  it("NEGATIVE CONTROL: `pnpm <script>` naming no script in package.json is an invented command", () => {
    expect(evidenceProblems("`pnpm validate-everything` — all green", world)).toEqual([
      expect.stringContaining("not a script in package.json"),
    ]);
  });

  it("NEGATIVE CONTROL: a quoted sentence is not a quoted test name once the suite can be asked", () => {
    expect(evidenceProblems('the reviewer said "it all looks great" about this', world)).toEqual([
      expect.stringContaining("names none of"),
    ]);
    // The doc's own example passes the shape-only floor, which is why it was disclosed as loose.
    expect(evidenceProblems('the reviewer said "it all looks great" about this')).toEqual([]);
  });

  it("accepts the real thing on all three: an existing path, a real script, a real test title", () => {
    for (const detail of [
      "src/acceptance-conservation.ts:120",
      "`pnpm verify` — 25 files, 0 failures",
      'the test "a dropped disposition leaves an UNMAPPED bullet"',
    ]) {
      expect(evidenceProblems(detail, world)).toEqual([]);
    }
  });

  // #1266's PR hit this for real: a `.json` citation was reported as pointing at a nonexistent
  // `.js` file, because FILE_PATH's extension alternation is first-match, not longest-match, and
  // `js` was listed before `json` (a prefix of it) — same risk for `ts`/`tsx`.
  it("NEGATIVE CONTROL (#1266): a cited .json path is not truncated to a nonexistent .js path", () => {
    expect(evidenceProblems("regenerated `src/scan/config.json`", world)).toEqual([]);
  });

  // #1400. Ordering fixed `.json` one pair at a time and left `.jsx` and `.mdx` truncating; the
  // `(?!\w)` boundary fixes the class. Both directions per extension on purpose: a fix that made
  // every `.json`/`.jsx` citation pass unconditionally would hide the check's actual job.
  describe("an extension that is a PREFIX of another is neither truncated nor waved through (#1400)", () => {
    const extWorld = {
      ...world,
      topLevelEntries: new Set(["src", "docs", "dry-run", "targets"]),
      pathExists: (p: string) =>
        [
          "dry-run/findings.json",
          "src/Panel.tsx",
          "targets/calibration/components/AdminPanel.jsx",
          "docs/design/ruling.mdx",
          "docs/design/ruling.md",
          "src/scan/rules.yaml",
          "src/scan/rules.yml",
        ].includes(p),
    };

    for (const [ext, real, fake] of [
      ["json", "dry-run/findings.json", "dry-run/invented.json"],
      ["tsx", "src/Panel.tsx", "src/Invented.tsx"],
      ["jsx", "targets/calibration/components/AdminPanel.jsx", "targets/calibration/components/Invented.jsx"],
      ["mdx", "docs/design/ruling.mdx", "docs/design/invented.mdx"],
      ["yaml", "src/scan/rules.yaml", "src/scan/invented.yaml"],
      ["yml", "src/scan/rules.yml", "src/scan/invented.yml"],
    ] as const) {
      it(`a real .${ext} citation passes and a fake one still fails`, () => {
        expect(evidenceProblems(`the file \`${real}\` carries the change`, extWorld), real).toEqual([]);
        expect(evidenceProblems(`the file \`${fake}\` carries the change`, extWorld), fake).toEqual([
          expect.stringContaining(`\`${fake}\`, which does not exist`),
        ]);
      });
    }
  });

  it("leaves a path outside this repo's top level alone rather than failing on a foreign tree", () => {
    expect(evidenceProblems("upstream/lib/parser.ts:44 is the culprit", world)).toEqual([]);
  });

  it("does not read `pnpm exec <binary>` as a script name", () => {
    expect(evidenceProblems("`pnpm exec tsx src/cli/validate-acceptance.ts --selftest` exits 0", world)).toEqual([]);
  });

  // The over-refusal these fix: the old shape read the next token after `pnpm` as a script name
  // whatever it was, so a correct workspace command was reported to its author as an invention.
  it("NEGATIVE CONTROL: a flag is not a script name, and a workspace command is not an invention", () => {
    for (const detail of [
      "`pnpm --filter site build` — 0 errors",
      "`pnpm -F site build` — 0 errors",
      "`pnpm -r build` across the workspace",
      "`pnpm i` then `pnpm verify` — green",
    ]) {
      expect(evidenceProblems(detail, world), detail).toEqual([]);
    }
  });

  it("NEGATIVE CONTROL: prose mentioning pnpm is not a script reference", () => {
    expect(evidenceProblems("ran pnpm and it worked, see src/acceptance-conservation.ts:1", world)).toEqual([]);
  });

  it("truth-checks an unbackticked command only when its syntax cannot be ordinary prose", () => {
    for (const detail of [
      "pnpm verify:changed selected the full local gate",
      "pnpm run validate-everything completed",
    ]) {
      expect(evidenceProblems(detail, world), detail).toEqual([
        expect.stringContaining("not a script in package.json"),
      ]);
    }
    expect(evidenceProblems("pnpm verify completed", world)).toEqual([]);
  });

  it("accepts existing unbackticked commands while retaining the prose guard", () => {
    const actualScripts = { ...world, scripts: new Set(["verify:changed", "validate-reasons"]) };
    expect(evidenceProblems("pnpm verify:changed selected the full local gate", actualScripts)).toEqual([]);
    expect(evidenceProblems("pnpm run validate-reasons completed", actualScripts)).toEqual([]);
    expect(evidenceProblems("ran pnpm and it worked", actualScripts)).toEqual([]);
  });

  it("keeps unbackticked selectors out of the root script check but validates flags and pnpm run", () => {
    const actualScripts = { ...world, scripts: new Set(["verify:changed", "exec"]) };
    for (const detail of [
      "pnpm --filter site build completed",
      "pnpm run --filter site build completed",
      "pnpm -r build completed",
      "pnpm --silent verify:changed completed",
      "pnpm --reporter append-only verify:changed completed",
      "`pnpm --reporter append-only verify:changed` completed",
      "pnpm run exec completed",
      "`pnpm run exec` completed",
    ]) expect(evidenceProblems(detail, actualScripts), detail).toEqual([]);

    for (const detail of [
      "pnpm --silent validate-everything completed",
      "pnpm --reporter append-only validate-everything completed",
      "pnpm run exec completed",
      "`pnpm run exec` completed",
    ]) {
      expect(evidenceProblems(detail, world), detail).toEqual([
        expect.stringContaining("not a script in package.json"),
      ]);
    }
  });

  it("reads terminal punctuation without truncating an invalid pnpm script token", () => {
    expect(unbacktickedPnpmReferences("pnpm verify.")).toEqual([{ name: "verify", explicitRun: false }]);
    expect(unbacktickedPnpmReferences("pnpm missing-script-2051.")).toEqual([{ name: "missing-script-2051", explicitRun: false }]);
    expect(unbacktickedPnpmReferences("pnpm run missing-script-2051.")).toEqual([{ name: "missing-script-2051", explicitRun: true }]);
    expect(unbacktickedPnpmReferences("pnpm verify@next.")).toEqual([]);
    expect(evidenceProblems("`pnpm missing-script-2051.`", world)).toEqual([]);
  });

  it("SCOPE CONTROL: a genuinely invented script inside backticks still fails", () => {
    expect(evidenceProblems("`pnpm --silent validate-everything` — all green", world)).toEqual([
      expect.stringContaining("not a script in package.json"),
    ]);
  });

  // 2 of the 9 quoted spans measured over the last 60 merged PRs are real titles truncated at the
  // title's em-dash; exact set membership scored both as misses.
  it("counts a quoted span that is a real test title truncated at the em-dash", () => {
    const truncating = { ...world, testNames: new Set(["NEGATIVE CONTROL: a remainder pointing at a CLOSED issue fails — the #715 → #161 shape"]) };
    expect(evidenceProblems('the test "NEGATIVE CONTROL: a remainder pointing at a CLOSED issue fails"', truncating)).toEqual([]);
  });

  it("NEGATIVE CONTROL: prefix tolerance does not accept a quote that no title starts with", () => {
    const truncating = { ...world, testNames: new Set(["NEGATIVE CONTROL: a remainder pointing at a CLOSED issue fails — the #715 → #161 shape"]) };
    expect(evidenceProblems('the reviewer said "a remainder pointing at a CLOSED issue"', truncating)).toEqual([
      expect.stringContaining("names none of"),
    ]);
  });
});

describe("a closing reference this gate cannot resolve is disclosed, not thrown", () => {
  const MALFORMED = "Closes https://github.com/orgs/acme/projects/1/issues/5\n";

  it("NEGATIVE CONTROL: an issue URL with extra path segments no longer kills the run", () => {
    expect(() => parseBody(MALFORMED)).not.toThrow();
    expect(parseBody(MALFORMED)).toMatchObject({ closes: [], unresolvedCloses: ["https://github.com/orgs/acme/projects/1/issues/5"] });
  });

  it("prints a NOT ASSESSED row rather than reporting a green no-op", () => {
    const r = checkAcceptance(MALFORMED, lookupOf());
    expect(r.noop).toBe(false);
    const out = formatAcceptance(r);
    expect(out).toContain("ℹ NOT ASSESSED  closing reference `https://github.com/orgs/acme/projects/1/issues/5`");
    expect(out).not.toContain("carries no closing keyword");
  });

  it("still resolves the three forms GitHub honours, so the disclosure is not a catch-all", () => {
    expect(parseBody("Closes #5\nFixes owner/repo#6\nResolves https://github.com/owner/repo/issues/7\n").unresolvedCloses).toEqual([]);
  });
});

// `undefined` from a lookup means DOES NOT EXIST. The cross-repo work widened the CLI's sentinel to
// `repository`, which reports a repo the token cannot READ as one that does not EXIST.
describe("issueDoesNotExist — the only gh failure that may become `does not exist`", () => {
  it("reads an issue that resolved to nothing", () => {
    expect(issueDoesNotExist("GraphQL: Could not resolve to an Issue with the number of 99999. (repository.issue)")).toBe(true);
  });

  it("NEGATIVE CONTROL: a repository that does not resolve is UNREADABLE, not absent", () => {
    expect(issueDoesNotExist("GraphQL: Could not resolve to a Repository with the name 'acme/private'. (repository)")).toBe(false);
  });

  it("NEGATIVE CONTROL: an auth failure is not an absent issue either", () => {
    expect(issueDoesNotExist("gh: To use GitHub CLI in a GitHub Actions workflow, set the GH_TOKEN environment variable")).toBe(false);
  });

  it("says so when no checkout was supplied, rather than looking like a verified run", () => {
    const r = checkAcceptance("Closes #10\n\nACCEPTANCE #10.1 met: src/nope.ts:1\nACCEPTANCE #10.2 met: src/nope.ts:2\n", lookupOf(issue({ number: 10 })));
    expect(r.evidenceVerified).toBe(false);
    expect(formatAcceptance(r)).toContain("checked for SHAPE only");
  });
});

describe("Gate 2 — remainder liveness", () => {
  const original = issue({ number: 40, body: "## Acceptance\n- one\n", comments: ["Remainder filed as #41."] });

  it("passes a split whose remainder exists, is OPEN and is cross-linked from the original", () => {
    const body = "Closes #40\n\nACCEPTANCE #40.1 split: #41\n";
    expect(checkAcceptance(body, lookupOf(original, issue({ number: 41 }))).ok).toBe(true);
  });

  it("ignores inline-quoted issue references when harvesting a split remainder (#1788)", () => {
    const quotedRule = issue({
      number: 40,
      body: "## Acceptance\n- one\n",
      comments: ["Remainder filed as #1900."],
    });
    const body = "Closes #40\n\nACCEPTANCE #40.1 split: quoted gate output `RELAY COMPLETED (#1753)`; remainder filed as #1900\n";
    const r = checkAcceptance(body, lookupOf(quotedRule, issue({ number: 1753, state: "CLOSED" }), issue({ number: 1900 })));

    expect(r.ok).toBe(true);
    expect(r.remainders.map((remainder) => remainder.remainder)).toEqual([1900]);
  });

  it("treats an inline-quoted #N with no prose target as a numberless split", () => {
    const body = "Closes #40\n\nACCEPTANCE #40.1 split: quoted gate output `RELAY COMPLETED (#1753)` only\n";

    expect(problems(body, lookupOf(original, issue({ number: 1753 })))).toEqual([
      expect.stringContaining("names no remainder issue"),
    ]);
  });

  it("NEGATIVE CONTROL: still checks a genuinely wrong prose split target", () => {
    const wrong = issue({ number: 40, body: "## Acceptance\n- one\n", comments: ["Remainder filed as #1900."] });
    const body = "Closes #40\n\nACCEPTANCE #40.1 split: quoted `#1753`; remainder filed as #1900\n";

    expect(problems(body, lookupOf(wrong, issue({ number: 1900, state: "CLOSED" })))).toEqual([
      expect.stringContaining("#1900 is CLOSED"),
    ]);
  });

  it("NEGATIVE CONTROL: a remainder pointing at a CLOSED issue fails — the #715 → #161 shape", () => {
    const body = seedRemainder("Closes #40\n\nACCEPTANCE #40.1 met: src/foo.ts:1\n", 41);
    const closed = issue({ number: 41, state: "CLOSED" });
    expect(problems(body, lookupOf(original, closed))).toEqual([expect.stringContaining("is CLOSED")]);
  });

  it("NEGATIVE CONTROL: a remainder pointing at a nonexistent issue fails", () => {
    const body = seedRemainder("Closes #40\n\nACCEPTANCE #40.1 met: src/foo.ts:1\n", 9999);
    expect(problems(body, lookupOf(original))).toEqual([expect.stringContaining("#9999 does not exist")]);
  });

  // PINS THE DISCLOSED BOUND, and is the falsifier for the reason block beside `checkRemainder`:
  // when a rule lands that refuses the #1316 → #1260 shape, this test FAILS and the falsifier exits
  // 0, which is the signal the recorded bound has outlived its truth. Do not "fix" it by loosening
  // the assertion — replace it with the tighter rule's own control.
  it("a historical aside satisfies cross-linked — the bound Gate 2 discloses, pinned so it cannot change silently", () => {
    const aside = issue({ number: 40, body: "## Acceptance\n- one\n\nRecovered only by this audit, 16 days later, as #41.\n" });
    const r = checkAcceptance("Closes #40\n\nACCEPTANCE #40.1 split: #41\n", lookupOf(aside, issue({ number: 41 })));
    expect(r.remainders[0]!.conditions.find((c) => c.name === "cross-linked")!.status).toBe("pass");
  });

  it("fails when the original never cross-links the remainder — the deferral is discoverable only from the PR", () => {
    const body = "Closes #40\n\nACCEPTANCE #40.1 split: #41\n";
    const uncrosslinked = issue({ number: 40, body: "## Acceptance\n- one\n" });
    expect(problems(body, lookupOf(uncrosslinked, issue({ number: 41 })))).toEqual([expect.stringContaining("references #41")]);
  });

  it("reports ALL THREE conditions separately, not merely that one failed", () => {
    const body = "Closes #40\n\nACCEPTANCE #40.1 split: #41\n";
    const r = checkAcceptance(body, lookupOf(original, issue({ number: 41, state: "CLOSED" })));
    const conditions = r.remainders[0]!.conditions;
    expect(conditions.map((c) => [c.name, c.status])).toEqual([["exists", "pass"], ["open", "fail"], ["cross-linked", "pass"]]);
  });

  it("refuses a split that names no remainder at all — a split with no remainder is a deletion", () => {
    const body = "Closes #40\n\nACCEPTANCE #40.1 split: deferred for now\n";
    expect(problems(body, lookupOf(original))).toEqual([expect.stringContaining("names no remainder issue")]);
  });

  // GitLab #1772: an executor's detail names the original criterion before the remainder. The first `#N` of
  // the line is not the remainder; the gate shipped reading it and graded #1469.1 against closed #1156.
  describe("which #N of a split detail is the remainder (GitLab #1772)", () => {
    const remaindersOf = (body: string, ...records: ReturnType<typeof issue>[]) => checkAcceptance(body, lookupOf(...records)).remainders.map((r) => r.remainder);
    const into1469 = issue({ number: 1469, body: "## Acceptance\n- one\n\nCarried verbatim to #1659.\n" });

    it("resolves the !114 line, verbatim, to the remainder and not to the original criterion's issue", () => {
      const body = "Closes #1469\n\nACCEPTANCE #1469.1 split: (#1156.3) carried verbatim to #1659, with evidence that no manifest or runner exists\n";
      const closedSource = issue({ number: 1156, state: "CLOSED" });
      expect(remaindersOf(body, into1469, closedSource, issue({ number: 1659 }))).toEqual([1659]);
      expect(checkAcceptance(body, lookupOf(into1469, closedSource, issue({ number: 1659 }))).remainders[0]).toMatchObject({ remainder: 1659, original: 1469, ok: true });
    });

    it("fails a dead remainder written after a live number: the opposite shape, a false pass under a first-number rule", () => {
      const body = "Closes #40\n\nACCEPTANCE #40.1 split: measured with the #1093 harness, remainder GitLab #41\n";
      expect(problems(body, lookupOf(original, issue({ number: 1093 }), issue({ number: 41, state: "CLOSED" })))).toEqual([expect.stringContaining("#41 is CLOSED")]);
    });

    it("prefers the numbers a `to`, `into`, `as`, `in` or `remainder` marks, and treats every marked number as a remainder", () => {
      const both = issue({ number: 40, body: "## Acceptance\n- one\n\n#1803 #1804\n" });
      expect(remaindersOf("Closes #40\n\nACCEPTANCE #40.1 split: 1 row to #1803 and 4 to #1804 (split record: #40 note 1)\n", both, issue({ number: 1803 }), issue({ number: 1804 }))).toEqual([1803, 1804]);
      for (const marker of ["to", "into", "as", "in", "remainder", "remainder is", "remainder:", "to GitLab", "remainder GitHub"]) {
        const marked = issue({ number: 40, body: "## Acceptance\n- one\n\n#41\n" });
        expect(remaindersOf(`Closes #40\n\nACCEPTANCE #40.1 split: see #99 for context, ${marker} #41\n`, marked, issue({ number: 41 })), marker).toEqual([41]);
      }
    });

    it("never reads a criterion reference, a `from` source or the split's own issue as the remainder", () => {
      expect(remaindersOf("Closes #40\n\nACCEPTANCE #40.1 split: (#1408.3) split from #1121 criterion 7, #40 stays open, carried to remainder #41\n", issue({ number: 40, body: "## Acceptance\n- one\n\n#41\n" }), issue({ number: 41 }))).toEqual([41]);
    });

    it("refuses two unmarked numbers with a message naming the rule, and a detail whose only numbers are not remainders", () => {
      const two = problems("Closes #40\n\nACCEPTANCE #40.1 split: the producer half is #1166 (closed) and the rendering half is #1168 (open)\n", lookupOf(original, issue({ number: 1166 }), issue({ number: 1168 })));
      expect(two).toEqual([expect.stringMatching(/`split` names #1166, #1168 and none follows `to`, `into`, `as`, `in` or `remainder`.*`to #N` or `remainder #N`/)]);
      expect(checkAcceptance("Closes #40\n\nACCEPTANCE #40.1 split: the producer half is #1166 and the rendering half is #1168\n", lookupOf(original, issue({ number: 1166 }), issue({ number: 1168 }))).remainders).toEqual([]);
      const selfOnly = problems("Closes #40\n\nACCEPTANCE #40.1 split: the effective half stays relayed on #40 and (#1156.3) is carried\n", lookupOf(original));
      expect(selfOnly).toEqual([expect.stringContaining("only issue numbers in it are criterion references")]);
    });
  });

  // 254-R1-2: GitLab bodies carry no closing keyword (`refs #5`), so a refused row used to be read by nobody:
  // ok=true, noop=true and "no `split` disposition". Base checked remainder #6 on the same body and failed it.
  describe("a refused split on a body that closes nothing (254-R1-2)", () => {
    const refused = "ACCEPTANCE #5.1 split: #6 and #7";
    const five = issue({ number: 5, body: "## Acceptance\n- one\n" });
    const lookup = lookupOf(five, issue({ number: 6 }), issue({ number: 7 }));

    it.each(["refs #5", "Intended close: refs #5", "no issue reference at all"])("fails a refused split with the rule's message under %j", (opening) => {
      const report = checkAcceptance(`${opening}\n\n${refused}\n`, lookup);
      expect(report.ok).toBe(false);
      expect(report.noop).toBe(false);
      expect(report.parseErrors).toEqual([expect.stringMatching(/^the PR body, line 3: ACCEPTANCE #5\.1 `split` names #6, #7 and none follows `to`.*`to #N` or `remainder #N`/)]);
      const out = formatAcceptance(report);
      expect(out).toContain("1 `split` disposition(s) yield no remainder issue");
      expect(out).not.toContain("no `split` disposition");
      expect(out).not.toContain("nothing for either gate to assert");
      expect(out.split("\n").at(-1)).toBe("✗ acceptance conservation FAILED — a disposition line is malformed or refused, and this PR closes no issue by keyword.");
    });

    it("still checks a marked split on the same body, and a refused self-split or criterion-only row", () => {
      expect(checkAcceptance("refs #5\n\nACCEPTANCE #5.1 split: carried to #6\n", lookup).remainders.map((r) => r.remainder)).toEqual([6]);
      for (const detail of ["stays relayed on #5", "(#1156.3) is carried", "deferred for now"]) {
        expect(checkAcceptance(`refs #5\n\nACCEPTANCE #5.1 split: ${detail}\n`, lookup).ok, detail).toBe(false);
      }
    });

    it("reports a closing body's refused row once, through its issue, and not as a second parse error", () => {
      const report = checkAcceptance(`Closes #5\n\n${refused}\n`, lookup);
      expect(report.parseErrors).toEqual([]);
      expect(problems(`Closes #5\n\n${refused}\n`, lookup).filter((p) => p.includes("names #6, #7"))).toHaveLength(1);
      expect(formatAcceptance(report)).toContain("1 `split` disposition(s) yield no remainder issue");
    });

    it("counts the split rows of every venue for the Gate 2 sentence, so it never says 'no split disposition' when one exists", () => {
      const out = formatAcceptance(checkAcceptance(`refs #5\n\nACCEPTANCE #5.1 split: moved elsewhere\nACCEPTANCE #5.2 split: also moved\n`, lookup));
      expect(out).toContain("2 `split` disposition(s) yield no remainder issue");
      expect(out).not.toContain("no `remainder:` line, no `follow-up:` line and no `split` disposition");
    });

    // 254-R2-1: the summary's Gate 1 cause comes from what failed, not from how many closes there are.
    describe("the one-line summary names the cause that holds", () => {
      const summary = (body: string, ...records: ReturnType<typeof issue>[]): string => formatAcceptance(checkAcceptance(body, lookupOf(...records))).split("\n").at(-1)!;
      const linked = issue({ number: 5, body: "## Acceptance\n- one\n\nCarried to #6.\n" });
      const FAILED = "✗ acceptance conservation FAILED — ";

      it("(a) does not say the PR closes no issue by keyword when a closing reference was found and could not be read", () => {
        const body = "Closes https://example.com/a/b/-/issues/5\n\nACCEPTANCE #5.1 split: #6 and #7\n";
        const report = checkAcceptance(body, lookup);
        expect({ closes: report.closes.length, unresolved: report.unresolvedCloses.length, parseErrors: report.parseErrors.length }).toEqual({ closes: 0, unresolved: 1, parseErrors: 1 });
        expect(summary(body, five, issue({ number: 6 }), issue({ number: 7 }))).toBe(`${FAILED}a disposition line is malformed or refused.`);
      });

      it("(b) does not claim an unaccounted criterion when the only failure is a refused row about an issue the body does not close", () => {
        const body = "Closes #5\n\nACCEPTANCE #5.1 split: carried to #6\nACCEPTANCE #8.1 split: #6 and #7\n";
        const report = checkAcceptance(body, lookupOf(linked, issue({ number: 6 }), issue({ number: 7 })));
        expect({ issuesOk: report.issues.every((i) => i.ok), parseErrors: report.parseErrors.length }).toEqual({ issuesOk: true, parseErrors: 1 });
        expect(summary(body, linked, issue({ number: 6 }), issue({ number: 7 }))).toBe(`${FAILED}a disposition line is malformed or refused.`);
      });

      it("names both causes, joined, when a refused row and an unaccounted criterion both hold", () => {
        const two = issue({ number: 5, body: "## Acceptance\n- one\n- two\n\nCarried to #6.\n" });
        const body = "Closes #5\n\nACCEPTANCE #5.1 split: carried to #6\nACCEPTANCE #8.1 split: #6 and #7\n";
        expect(summary(body, two, issue({ number: 6 }), issue({ number: 7 }))).toBe(`${FAILED}a disposition line is malformed or refused; and an issue would close with a criterion this PR did not account for.`);
      });

      it("still says 'closes no issue by keyword' when no closing reference exists at all, and 'would close' when only a criterion is missing", () => {
        expect(summary("refs #5\n\nACCEPTANCE #5.1 split: #6 and #7\n", five, issue({ number: 6 }), issue({ number: 7 }))).toBe(`${FAILED}a disposition line is malformed or refused, and this PR closes no issue by keyword.`);
        expect(summary("Closes #5\n", five)).toBe(`${FAILED}an issue would close with a criterion this PR did not account for.`);
      });
    });

    it("keeps the sweep's own #1772.2 row, as written in the MR body, pointing at #1957", () => {
      const row = "ACCEPTANCE #1772.2 split: the refusal half is met by `splitRemainders` in `src/acceptance-conservation.ts` (two unmarked numbers refused naming the rule, test `refuses two unmarked numbers with a message naming the rule`) and the rule is in `.gitlab/merge_request_templates/Default.md`; recording it in `.claude/agents/sweep-executor.md`, `.codex/agents/sweep-executor.toml` and the drift test is carried to #1957, which could not be done here because the two profiles are compared line for line and the Codex copy is outside the grant";
      expect(parseBody(row).remainders).toEqual([expect.objectContaining({ remainder: 1957, original: 1772 })]);
    });
  });

  it("does not report a numberless split as `no split disposition` — that reads as nothing deferred", () => {
    const out = formatAcceptance(checkAcceptance("Closes #40\n\nACCEPTANCE #40.1 split: deferred for now\n", lookupOf(original)));
    expect(out).toContain("1 `split` disposition(s) yield no remainder issue");
    expect(out).not.toContain("no `remainder:` line, no `follow-up:` line and no `split` disposition");
  });

  it("names the DEFERRAL as the failure when the only fault is a dead remainder", () => {
    const body = seedRemainder("Closes #40\n\nACCEPTANCE #40.1 met: src/foo.ts:1\n", 41);
    const out = formatAcceptance(checkAcceptance(body, lookupOf(original, issue({ number: 41, state: "CLOSED" }))));
    expect(out).toContain("a deferral points at an issue that is closed or does not exist");
    expect(out).not.toContain("a criterion this PR did not account for");
  });

  it("names BOTH halves when a criterion is unmapped and a remainder is dead", () => {
    const body = seedRemainder("Closes #40\n", 41);
    const out = formatAcceptance(checkAcceptance(body, lookupOf(original, issue({ number: 41, state: "CLOSED" }))));
    expect(out).toContain("a criterion this PR did not account for; and a deferral points at an issue");
  });

  it("checks a bare `remainder:` line even on a PR that closes nothing, and does not invent an original", () => {
    const r = checkAcceptance("remainder: #41\n", lookupOf(issue({ number: 41, state: "CLOSED" })));
    expect(r.noop).toBe(false);
    expect(r.remainders[0]!.conditions.map((c) => c.status)).toEqual(["pass", "fail", "not-assessed"]);
  });
});

// #1048. Over one sweep, eight follow-ups were REPORTED to a supervisor and never filed, and the only
// thing that caught any of them was a human reading the report against the tracker. `remainder:` was
// already gated; a declared `follow-up: #N` line now is, so a follow-up that exists only as prose has
// a gateable form it is expected to take, and a number that points at nothing fails the PR.
describe("Gate 2 — a declared follow-up must be a filed follow-up (#1048)", () => {
  const original = issue({ number: 40, body: "## Acceptance\n- one\n" });
  const closing = "Closes #40\n\nACCEPTANCE #40.1 met: src/foo.ts:1\n";

  it("passes a `follow-up:` line pointing at a live issue, and does not demand a cross-link from the original", () => {
    const r = checkAcceptance(seedFollowUp(closing, 42), lookupOf(original, issue({ number: 42, labelNames: ["P2", "sonnet"] })));
    expect(r.ok).toBe(true);
    expect(r.remainders).toHaveLength(1);
    expect(r.remainders[0]!.kind).toBe("follow-up");
    expect(r.remainders[0]!.conditions.map((c) => [c.name, c.status])).toEqual([["exists", "pass"], ["open", "pass"], ["cross-linked", "not-assessed"], ["priority", "pass"]]);
  });

  // GitLab #2592: a follow-up is filed with exactly one priority label, so no P1 is left unrated.
  it("NEGATIVE CONTROL: a `follow-up:` pointing at an open issue with no priority label fails", () => {
    expect(problems(seedFollowUp(closing, 42), lookupOf(original, issue({ number: 42, labelNames: ["sonnet", "bug"] })))).toEqual([expect.stringContaining("priority: #42 carries no priority label")]);
  });

  it("NEGATIVE CONTROL: a `follow-up:` carrying two priority labels fails", () => {
    expect(problems(seedFollowUp(closing, 42), lookupOf(original, issue({ number: 42, labelNames: ["P1", "P3"] })))).toEqual([expect.stringContaining("2 priority labels (P1, P3)")]);
  });

  it("reports the priority as not-assessed, never passed, when the lookup supplied no labels", () => {
    const r = checkAcceptance(seedFollowUp(closing, 42), lookupOf(original, issue({ number: 42 })));
    expect(r.remainders[0]!.conditions.find((c) => c.name === "priority")!.status).toBe("not-assessed");
  });

  it("holds several follow-ups to their own labels in one run, in either order", () => {
    const labelled = issue({ number: 42, labelNames: ["P3"] });
    const bare = issue({ number: 43, labelNames: ["haiku"] });
    for (const order of [[42, 43], [43, 42]]) {
      const body = order.reduce((b, n) => seedFollowUp(b, n), closing);
      expect(problems(body, lookupOf(original, labelled, bare))).toEqual([expect.stringContaining("#43 carries no priority label")]);
    }
  });

  it("does not demand a priority of a `remainder:` line", () => {
    expect(problems(`${closing}\nremainder: #42\n`, lookupOf(issue({ number: 40, body: "## Acceptance\n- one\nsee #42", labelNames: [] }), issue({ number: 42, labelNames: [] }))).filter((p) => p.startsWith("priority"))).toEqual([]);
  });

  it("NEGATIVE CONTROL: a `follow-up:` line pointing at an issue that does not exist fails — the reported-but-never-filed shape", () => {
    expect(problems(seedFollowUp(closing, 9999), lookupOf(original))).toEqual([expect.stringContaining("#9999 does not exist")]);
  });

  it("NEGATIVE CONTROL: a `follow-up:` line pointing at a CLOSED issue fails", () => {
    expect(problems(seedFollowUp(closing, 42), lookupOf(original, issue({ number: 42, state: "CLOSED" })))).toEqual([expect.stringContaining("#42 is CLOSED")]);
  });

  it("is checked on a PR that closes nothing — a follow-up alone is not the green no-op", () => {
    const r = checkAcceptance("Refactors the seeder. refs #40\n\nfollow-up: #9999\n", lookupOf(original));
    expect(r.noop).toBe(false);
    expect(r.ok).toBe(false);
  });

  it("reads one issue per line, case-insensitively, and not a follow-up mentioned in prose", () => {
    const r = checkAcceptance("Follow-Up: #42\nWill file a follow-up for the flaky seeder (#43) later.\n", lookupOf(issue({ number: 42 })));
    expect(r.remainders.map((x) => [x.kind, x.remainder])).toEqual([["follow-up", 42]]);
    expect(r.ok).toBe(true);
  });

  it("treats a `follow-up:` line inside a code fence as quotation", () => {
    const r = checkAcceptance("```\nfollow-up: #9999\n```\n", lookupOf());
    expect(r.noop).toBe(true);
  });

  it("keeps a remainder and a follow-up naming the same issue as two rows — they are different claims", () => {
    const r = checkAcceptance("remainder: #42\nfollow-up: #42\n", lookupOf(issue({ number: 42 })));
    expect(r.remainders.map((x) => x.kind)).toEqual(["remainder", "follow-up"]);
  });

  it("names the follow-up row and counts it in the Gate 2 header", () => {
    const out = formatAcceptance(checkAcceptance(seedFollowUp(closing, 9999), lookupOf(original)));
    expect(out).toContain("Gate 2 (remainder liveness, #1316): 1 deferral reference(s) — follow-up #9999.");
    expect(out).toContain("✗ follow-up #9999");
    expect(out).toContain("a deferral points at an issue that is closed or does not exist");
  });
});

describe("the green no-op", () => {
  it("passes a PR that closes nothing and defers nothing — the gate must report on every PR", () => {
    const r = checkAcceptance("A docs tidy-up. Refs #12.\n", lookupOf());
    expect(r.noop).toBe(true);
    expect(r.ok).toBe(true);
    // A green run has to say WHY it was green: an unexplained pass is indistinguishable from a
    // check that did nothing because it was broken.
    expect(formatAcceptance(r)).toContain("Gate 1 (acceptance criteria, #1315): NO-OP");
    expect(formatAcceptance(r)).toContain("Gate 2 (remainder liveness, #1316): NO-OP");
  });

  it("states each gate's relevance separately — one may be in scope while the other is not", () => {
    const out = formatAcceptance(checkAcceptance(BOTH_MET, lookupOf(issue({ number: 10 }))));
    expect(out).toContain("Gate 1 (acceptance criteria, #1315): 1 closing reference(s) — #10.");
    expect(out).toContain("Gate 2 (remainder liveness, #1316): NO-OP");
  });
});

describe("the hermetic self-test CI runs", () => {
  it("scores exactly as the CLI's --selftest asserts, so CI and `pnpm verify` share one fixture", () => {
    for (const c of selftestCases()) {
      expect(checkAcceptance(c.body, SELFTEST_LOOKUP, undefined, SELFTEST_WORLD, c.extras).ok, c.name).toBe(c.expect === "pass");
    }
  });

  it("covers the healthy cases and at least three distinct seeded violations", () => {
    const cases = selftestCases();
    // Four passing cases: the healthy body, #1753's completed relay, #1791's terminally ruled
    // relay, and #1048's live follow-up — states pinned as deliberate because the gate once had no
    // honest way to pass them, or (the follow-up) did not read the line at all.
    expect(cases.filter((c) => c.expect === "pass")).toHaveLength(4);
    expect(cases.filter((c) => c.expect === "fail").length).toBeGreaterThanOrEqual(3);
  });
});

// #1562. The PR-level check said "safe to merge" about a state that was not: dispositions in BOTH
// the PR body and an issue comment map every criterion twice, the close-time check reads every venue
// cumulatively and fails, the PR check read the body alone and passed. MEASURED 2026-07-30 — PRs
// #1517 and #1519 merged green and the close gate re-opened all four issues they closed (#1305,
// #825, #1469, #1280). A false negative in a merge gate is the most expensive kind: it surfaces
// after the merge.
describe("venue parity — a green PR check predicts the close-time verdict (#1562)", () => {
  const CRITERIA = "## Acceptance\n- first\n- second\n";
  const mapped = [
    "ACCEPTANCE #700.1 met: src/acceptance-conservation.ts now checks it",
    "ACCEPTANCE #700.2 met: src/acceptance-conservation.test.ts covers it",
  ];
  const PR_BODY = `Closes #700\n\n${mapped.join("\n")}\n`;
  const withComments = (...comments: string[]): IssueLookup =>
    lookupOf(issue({ number: 700, body: CRITERIA, comments }));

  it("REGRESSION: fails a PR whose dispositions are ALSO recorded as issue comments", () => {
    const lookup = withComments(...mapped);
    expect(checkAcceptance(PR_BODY, lookup).ok).toBe(false);
    // Naming BOTH venues is what makes the failure fixable before merge — a line number alone
    // leaves the author guessing which of two surfaces holds the copy to delete.
    expect(problems(PR_BODY, lookup)).toEqual([
      expect.stringContaining("#700.1 is mapped 2 times — the PR body, line 3; #700 comment 1, line 1"),
      expect.stringContaining("#700.2 is mapped 2 times — the PR body, line 4; #700 comment 2, line 1"),
    ]);
  });

  it("keeps PASSING a correct single-venue PR — parity tightened the check, it did not break it", () => {
    expect(checkAcceptance(PR_BODY, withComments("A prose comment that disposes of nothing.")).ok).toBe(true);
  });

  it("accounts for a criterion dispositioned ONLY in an issue comment, as the close path does", () => {
    expect(checkAcceptance("Closes #700\n", withComments(...mapped)).ok).toBe(true);
  });

  it("says which venues it read, so a duplicate does not appear from nowhere", () => {
    const out = formatAcceptance(checkAcceptance(PR_BODY, withComments(...mapped)));
    expect(out).toContain("3 venues supplied disposition lines and are read CUMULATIVELY — the PR body, #700 comment 1, #700 comment 2");
  });

  // The invariant itself, rather than one instance of it: whatever the arrangement of venues, the
  // two gates return the same verdict. This is what would have caught the defect.
  //
  // WHAT IT DOES NOT COVER (#1573): DIVERGENCE, not LOSS. Both paths now collect the issue's
  // comments at one point — the `for (const c of closes)` loop in checkAcceptance — so a regression
  // that deletes comment-reading removes it from BOTH sides and this assertion stays green. Loss is
  // guarded elsewhere, and MEASURED 2026-07-31 by deleting that loop: 7 tests fail, none of them
  // this one — "REGRESSION: fails a PR whose dispositions are ALSO recorded as issue comments",
  // "accounts for a criterion dispositioned ONLY in an issue comment, as the close path does",
  // "says which venues it read, so a duplicate does not appear from nowhere", "passes a bare click
  // whose dispositions are recorded as issue comments — the venue #1341 chose", "ignores a closing
  // keyword for another issue in the surfaces it reads", and both `--selftest` parity tests. Do not
  // read a green parity assertion as covering the venue set's existence.
  //
  // WIDENED for #1581: the arrangement space used to vary body/comment arrangements over ONE linked
  // PR, so an issue closed by TWO of them was outside the space and parity was broken there while
  // this assertion read green. Every arrangement now names the PR under test AND the full linked-PR
  // set, which is the state both gates actually see.
  it("PR verdict == close verdict, over every arrangement of the venues", () => {
    const other = (body: string): { ref: string; body: string } => ({ ref: "#901", body });
    const arrangements = [
      { name: "dispositions in the PR body only", body: PR_BODY, comments: [], others: [] },
      { name: "dispositions in the issue comments only", body: "Closes #700\n", comments: mapped, others: [] },
      { name: "dispositions in BOTH — the #1517 shape", body: PR_BODY, comments: mapped, others: [] },
      { name: "dispositions nowhere", body: "Closes #700\n", comments: [], others: [] },
      { name: "one criterion mapped, one left unaccounted", body: `Closes #700\n\n${mapped[0]}\n`, comments: [], others: [] },
      { name: "one in each venue — no duplicate, both accounted for", body: `Closes #700\n\n${mapped[0]}\n`, comments: [mapped[1]!], others: [] },
      // #1581's own shape and its neighbours.
      { name: "TWO linked PRs that both disposition every criterion", body: PR_BODY, comments: [], others: [other(PR_BODY)] },
      { name: "TWO linked PRs, one criterion each — no duplicate", body: `Closes #700\n\n${mapped[0]}\n`, comments: [], others: [other(`Closes #700\n\n${mapped[1]}\n`)] },
      { name: "TWO linked PRs, only the OTHER one dispositions anything", body: "Closes #700\n", comments: [], others: [other(PR_BODY)] },
      { name: "THREE linked PRs, the third duplicating a comment", body: `Closes #700\n\n${mapped[0]}\n`, comments: [mapped[1]!], others: [other("refs #700\n"), { ref: "#902", body: `refs #700\n\n${mapped[1]}\n` }] },
    ];
    for (const a of arrangements) {
      const lookup = lookupOf(issue({ number: 700, body: CRITERIA, comments: a.comments, linkedPrs: [{ ref: "#900", body: a.body }, ...a.others] }));
      const pr = checkAcceptance(a.body, lookup, undefined, undefined, { selfPr: "#900" }).ok;
      const close = checkClosedIssue({ issue: 700, authorIsBot: false }, lookup).ok;
      expect(pr, `${a.name}: PR check ${pr}, close check ${close}`).toBe(close);
    }
  });

  // NEGATIVE CONTROL for the invariant above: it must be able to fail. An arrangement where the two
  // genuinely differ has to be visible, or "they always agree" is a statement about the assertion.
  // It reproduces the PRE-FIX behaviour directly — the PR path reading only its own body, with the
  // other linked PR's venue withheld — so what it watches fail is the defect, not a stand-in.
  it("NEGATIVE CONTROL: the parity assertion fails when one path is fed a venue the other is not", () => {
    const both = lookupOf(issue({ number: 700, body: CRITERIA, linkedPrs: [{ ref: "#900", body: PR_BODY }, { ref: "#901", body: PR_BODY }] }));
    const prOnly = lookupOf(issue({ number: 700, body: CRITERIA }));
    expect(checkAcceptance(PR_BODY, prOnly).ok).toBe(true);
    expect(checkClosedIssue({ issue: 700, authorIsBot: false }, both).ok).toBe(false);
  });

  // #1581's live shape, stated as the defect rather than as an arrangement: two PRs closing one
  // issue, each carrying the same disposition lines. MEASURED 2026-07-31 before the fix — PR check
  // ok = true, close check ok = false.
  it("REGRESSION: fails a PR whose criterion is ALSO dispositioned by a second linked closing PR", () => {
    const lookup = lookupOf(issue({ number: 700, body: CRITERIA, linkedPrs: [{ ref: "#900", body: PR_BODY }, { ref: "#901", body: PR_BODY }] }));
    const r = checkAcceptance(PR_BODY, lookup, undefined, undefined, { selfPr: "#900" });
    expect(r.ok).toBe(false);
    expect(r.issues[0]!.criteria[0]!.problems[0]).toContain("#700.1 is mapped 2 times — the PR body, line 3; linked PR #901, line 3");
  });

  it("does not read the PR under test as its own linked venue — `selfPr` excludes it", () => {
    const lookup = lookupOf(issue({ number: 700, body: CRITERIA, linkedPrs: [{ ref: "#900", body: PR_BODY }] }));
    expect(checkAcceptance(PR_BODY, lookup, undefined, undefined, { selfPr: "#900" }).ok).toBe(true);
    // and without the exclusion the same state is a duplicate, so the filter is load-bearing
    expect(checkAcceptance(PR_BODY, lookup).ok).toBe(false);
  });

  // The other half of the same false negative, reached by a different route: GitHub closes on a
  // Development-sidebar link with no keyword in the body at all, so a body-only close set green-
  // no-ops on a PR that WILL close the issue.
  it("checks an issue GitHub records as closing that the body never mentions", () => {
    const lookup = withComments();
    const sidebar = "Refactors the seeder. refs #700\n";
    expect(checkAcceptance(sidebar, lookup).ok).toBe(true);
    const r = checkAcceptance(sidebar, lookup, undefined, undefined, { linkedCloses: [{ number: 700, ref: "#700" }] });
    expect(r.ok).toBe(false);
    expect(r.noop).toBe(false);
    expect(r.closes.map((c) => c.number)).toEqual([700]);
  });

  it("does not report a sidebar close twice when the body ALSO carries the keyword", () => {
    const r = checkAcceptance(PR_BODY, withComments(), undefined, undefined, { linkedCloses: [{ number: 700, ref: "#700" }] });
    expect(r.closes).toHaveLength(1);
    expect(r.ok).toBe(true);
  });
});

// #1565. The grammar is exact and the parser is line-by-line, so a near-miss read as ABSENT: the
// author was told the bullet was UNMAPPED rather than what was wrong with the line they wrote.
// Every shape here was hit by a real executor on 2026-07-30 and cost a CI round trip. Each test
// pins the SPECIFIC defect the message must name — it fails if the message degrades back to the
// generic "expected <grammar>", which is what the old one said for all four.
describe("a near-miss disposition line is reported as MALFORMED, naming the defect (#1565)", () => {
  const withLine = (line: string): string[] => problems(`Closes #10\n\n${line}\nACCEPTANCE #10.2 met: src/foo.ts:1\n`, lookupOf(issue({ number: 10 })));

  it("names the DASH when an em-dash stands where the grammar needs a colon", () => {
    const [first] = withLine("ACCEPTANCE #10.1 met — src/foo.ts:1 now throws");
    expect(first).toContain("separated from its evidence by a dash");
    expect(first).toContain("needs a COLON");
    // The correction, spelled out — this is what turns a rejection into a one-edit fix.
    expect(first).toContain("ACCEPTANCE #10.1 met: src/foo.ts:1 now throws");
  });

  it("names the same defect for an en-dash and a plain hyphen, which read identically to the parser", () => {
    for (const dash of ["–", "-"]) {
      expect(withLine(`ACCEPTANCE #10.1 met ${dash} src/foo.ts:1 now throws`)[0]).toContain("separated from its evidence by a dash");
    }
  });

  it("names the PARENTHETICAL between the verdict and the colon", () => {
    const [first] = withLine("ACCEPTANCE #10.1 met (this PR): src/foo.ts:1 now throws");
    expect(first).toContain("parenthetical sits between the verdict and the colon");
    expect(first).toContain("ACCEPTANCE #10.1 met: src/foo.ts:1 now throws");
    expect(first).toContain('fold "this PR" into the detail');
  });

  it("says `no-stated-criteria` is a WHOLE-ISSUE declaration when it is written per-criterion", () => {
    const [first] = withLine("ACCEPTANCE #10.1 no-stated-criteria: the bar was a green verify");
    expect(first).toContain("WHOLE-ISSUE declaration and takes no criterion number");
    expect(first).toContain("ACCEPTANCE #10 no-stated-criteria:");
    // And it must say the escape hatch does not apply here, or the author just deletes the `.1`.
    expect(first).toContain("only when the issue states no criteria at all");
  });

  it("names an unrecognised verdict word rather than reciting the grammar at it", () => {
    const [first] = withLine("ACCEPTANCE #10.1 done: src/foo.ts:1 now throws");
    expect(first).toContain("`done` is not a disposition");
    expect(first).toContain("`met`, `split`, `relayed` and `ruled-unmet`");
  });

  it("names an empty detail after the colon", () => {
    expect(withLine("ACCEPTANCE #10.1 met:")[0]).toContain("carries no detail after the colon");
  });

  // NEGATIVE CONTROL for the whole family: a WELL-FORMED line must not be diagnosed at all, or the
  // new messages would be firing on the population they exist to leave alone.
  it("NEGATIVE CONTROL: a well-formed disposition produces no malformed-line message", () => {
    expect(problems(BOTH_MET, lookupOf(issue({ number: 10 })))).toEqual([]);
  });
});

// #1696. Venues are read cumulatively and FOREVER, so a comment that QUOTES a disposition line —
// which is exactly what a bug report about a malformed one does, and what issue #1696's own first
// comment did — used to poison its venue permanently: the issue documenting a malformation could
// never again close green. A fence is quotation, not assertion.
describe("a fenced code block is quotation, not assertion (#1696)", () => {
  const ten = lookupOf(issue({ number: 10 }));

  it("does not read a malformed line quoted in a fence, so a bug report cannot poison its venue", () => {
    const body = "Closes #10\n\n```\nACCEPTANCE #10.1 met — quoted verbatim in a report about this exact defect\n```\n\nACCEPTANCE #10.1 met: src/foo.ts:1 now throws\nACCEPTANCE #10.2 met: src/foo.ts:1 now throws\n";
    expect(problems(body, ten)).toEqual([]);
  });

  it("CONTROL: the identical line outside the fence is still diagnosed", () => {
    const body = "Closes #10\n\nACCEPTANCE #10.1 met — quoted verbatim in a report about this exact defect\n\nACCEPTANCE #10.1 met: src/foo.ts:1 now throws\nACCEPTANCE #10.2 met: src/foo.ts:1 now throws\n";
    expect(problems(body, ten).some((p) => p.includes("malformed ACCEPTANCE line"))).toBe(true);
  });

  it("does not let a WELL-FORMED line quoted in a fence map a criterion, or an example would count as a claim", () => {
    const body = "Closes #10\n\n```\nACCEPTANCE #10.1 met: src/foo.ts:1 now throws\n```\n\nACCEPTANCE #10.2 met: src/foo.ts:1 now throws\n";
    expect(problems(body, ten).some((p) => p.includes("UNMAPPED"))).toBe(true);
  });
});

describe("evidence truncated at a line break says so (#1565)", () => {
  const wrapped = [
    "Closes #10",
    "",
    "ACCEPTANCE #10.1 met: the whole point of this change, argued at length,",
    "which is that `pnpm verify` passes and src/foo.ts:12 now throws",
    "ACCEPTANCE #10.2 met: src/foo.ts:12 now throws",
  ].join("\n");

  it("names the continuation line rather than reporting a mystery evidence failure", () => {
    const found = problems(wrapped, lookupOf(issue({ number: 10 })));
    expect(found.some((p) => p.includes("names none of"))).toBe(true);
    const hint = found.find((p) => p.includes("TRUNCATED AT A LINE BREAK"));
    expect(hint).toBeDefined();
    expect(hint).toContain("line 3 is read to its end and line 4");
    expect(hint).toContain("which is that `pnpm verify` passes");
    expect(hint).toContain("Put the whole disposition on one line");
  });

  // NEGATIVE CONTROL: the hint decorates a failure, it never creates one. A disposition whose FIRST
  // line already carries evidence is correct, wrap or no wrap, and must stay silent — otherwise
  // every PR body with prose after its last disposition would start reporting a defect.
  it("NEGATIVE CONTROL: says nothing when the first line already carries evidence", () => {
    const body = `${BOTH_MET}\nAnd some closing prose about the change.\n`;
    expect(problems(body, lookupOf(issue({ number: 10 })))).toEqual([]);
  });

  it("does not read the NEXT disposition as a continuation of the one above it", () => {
    const body = "Closes #10\n\nACCEPTANCE #10.1 met: all good\nACCEPTANCE #10.2 met: src/foo.ts:1\n";
    const found = problems(body, lookupOf(issue({ number: 10 })));
    expect(found.some((p) => p.includes("TRUNCATED AT A LINE BREAK"))).toBe(false);
  });
});

describe("an out-of-range criterion number prints the criteria the gate parsed (#1565)", () => {
  it("lists them, numbered, so the author can renumber against the parse and not the rendering", () => {
    const body = `${BOTH_MET}ACCEPTANCE #10.3 met: \`pnpm verify\` green\n`;
    const [first] = problems(body, lookupOf(issue({ number: 10, body: "## Acceptance\n- the first bar\n- the second bar\n" })));
    expect(first).toContain("but #10 states 2");
    expect(first).toContain("1. the first bar  |  2. the second bar");
    expect(first).toContain("POSITIONAL");
  });
});

// #1603. The bar #1595 was graded against had been replaced in a comment, and the gate reported
// `3/3 criteria dispositioned` against the body's superseded list. Every case below is drawn from
// the whole-population census (893 closed issues, 707 comments, 2026-07-31) rather than invented:
// the positives are two of the twelve real hits, the negatives are the shapes the filters had to
// learn to spare.
describe("a comment that moves the bar is FLAGGED, not graded (#1603)", () => {
  const REVISED = [
    "## Revised acceptance — collapse on EVIDENCE, not position",
    "",
    "Supersedes the acceptance in the body above.",
    "",
    "- [ ] `reconcile_duplicates` closes a sibling only on positive evidence.",
    "- [ ] The redirect comment must not assert more than was verified.",
    "- [ ] Prove it in both directions in `src/alert-issue-race.test.ts`.",
  ].join("\n");
  const flags = (...comments: string[]): string[] =>
    checkAcceptance(BOTH_MET, lookupOf(issue({ number: 10, comments })))
      .issues[0]!.supersedingComments.map((s) => s.heading);

  it("fires on the #1595 shape — an acceptance list under a prose-tailed heading", () => {
    expect(flags(REVISED)).toEqual(["Revised acceptance — collapse on EVIDENCE, not position"]);
  });

  it("fires on a bare unchecked checklist, the other convention this repo writes criteria in", () => {
    expect(flags("## Remaining acceptance\n\n- [ ] remove the line from llms.txt\n- [ ] remove the matrix row\n")).toHaveLength(1);
  });

  it("names the comment URL, which is the whole point — a label the reader cannot open is not a flag", () => {
    const r = checkAcceptance(BOTH_MET, lookupOf(issue({ number: 10, comments: [{ body: REVISED, url: "https://github.com/o/r/issues/10#issuecomment-5" }] })));
    expect(formatAcceptance(r)).toContain("https://github.com/o/r/issues/10#issuecomment-5");
    expect(formatAcceptance(r)).toContain("THE BAR MAY HAVE MOVED");
  });

  it("does NOT fail the gate — grading a heuristic read of prose is the decision #1603 declined", () => {
    expect(checkAcceptance(BOTH_MET, lookupOf(issue({ number: 10, comments: [REVISED] }))).ok).toBe(true);
  });

  // Bulleted on purpose. The unbulleted form of this comment is spared by the bullet count alone,
  // so a test using it passes with the disposition exclusion DELETED — measured 2026-07-31, that
  // exact mutation survived the first draft of this suite.
  it("NEGATIVE: spares a disposition record, which is every executor's closing comment", () => {
    expect(flags("## Acceptance, dispositioned\n\n- ACCEPTANCE #10.1 met: src/foo.ts:12 now throws\n- ACCEPTANCE #10.2 met: src/bar.ts:4 covers it\n")).toEqual([]);
  });

  it("NEGATIVE: spares a whole-issue `no-stated-criteria` declaration for the same reason", () => {
    expect(flags("## Acceptance\n\n- ACCEPTANCE #10 no-stated-criteria: the bar was a green corpus-drift run\n- and the run that proved it\n")).toEqual([]);
  });

  it("NEGATIVE: spares the close gate's own failure comment, which is posted under a HUMAN token here", () => {
    expect(flags(closeFailureComment(checkClosedIssue({ issue: 700, authorIsBot: false }, () => undefined)))).toEqual([]);
  });

  it("NEGATIVE: spares a completion report — an `## Acceptance` heading over bullets that already carry verdicts", () => {
    expect(flags("## Acceptance\n\n- [x] all six re-scanned, dated\n- [x] nothing unscannable was skipped\n")).toEqual([]);
  });

  it("NEGATIVE: spares a single bullet under an acceptance heading, which is prose about the existing bar", () => {
    expect(flags("### Acceptance criterion 2 is met independently of the ruling\n\n- `SB-DRIFT-00` is emitted once per connected run.\n")).toEqual([]);
  });

  it("NEGATIVE: does not let a LATER section's bullets rescue a report — the #1174 dilution", () => {
    expect(flags("## Acceptance\n\n- [x] all six re-scanned\n- [x] nothing skipped\n\n## Defects found\n\n- #1470\n- #1471\n- #1473\n")).toEqual([]);
  });
});

describe("the seeders fail loud rather than planting nothing", () => {
  it("throws when there is no disposition line to drop", () => {
    expect(() => seedDropDisposition("Closes #1\n")).toThrow(/no .*disposition line/);
  });

  it("throws when there is no `met` to hollow out", () => {
    expect(() => seedBareEvidence(SELFTEST_BODY.replace("met:", "split: #9002 —"))).toThrow(/no `met` disposition/);
  });
});

// #1341 — the close path. Gate 1 reads PR bodies, and both of these close an issue with no PR body
// to read: a bare click touches no PR at all, and a Development-sidebar link closes on merge with no
// closing keyword in the body. Same rules, one more surface set.
describe("an issue that closes with no PR body to read (#1341)", () => {
  const CRITERIA = "## Acceptance\n- first\n- second\n";
  const closeLookup: IssueLookup = (n) => (n === 700 ? issue({ number: 700, body: CRITERIA }) : undefined);
  const bare = { issue: 700, authorIsBot: false };
  const mapped = [
    "ACCEPTANCE #700.1 met: src/acceptance-conservation.ts now checks it",
    "ACCEPTANCE #700.2 met: src/acceptance-conservation.test.ts covers it",
  ];
  /** Both venue kinds are read through the LOOKUP on both paths, which is what keeps the two in step. */
  const commented = (...comments: string[]): IssueLookup => (n) => (n === 700 ? issue({ number: 700, body: CRITERIA, comments }) : undefined);
  const linked = (...linkedPrs: { ref: string; body: string }[]): IssueLookup => (n) => (n === 700 ? issue({ number: 700, body: CRITERIA, linkedPrs }) : undefined);

  it("fails a BARE CLICK — no linked PR, no comment, and two criteria nobody accounted for", () => {
    const r = checkClosedIssue(bare, closeLookup);
    expect(r.ok).toBe(false);
    expect(r.contributed).toEqual([]);
    expect(formatClosedIssue(r)).toContain("a bare click");
  });

  it("passes a bare click whose dispositions are recorded as issue comments — the venue #1341 chose", () => {
    const r = checkClosedIssue(bare, commented(...mapped));
    expect(r.ok).toBe(true);
    expect(r.contributed).toEqual(["#700 comment 1", "#700 comment 2"]);
  });

  // The one that looks like a normal close and is not: GitHub acts on the sidebar link, so the issue
  // closes on merge while a body-reading gate sees a PR that closes nothing.
  it("fails a DEVELOPMENT-SIDEBAR close whose linked PR body carries no closing keyword and no dispositions", () => {
    const r = checkClosedIssue(bare, linked({ ref: "#800", body: "Refactors the seeder. refs #700" }));
    expect(r.ok).toBe(false);
    expect(r.surfacesRead).toEqual(["linked PR #800"]);
  });

  it("passes a sidebar close whose dispositions live in the linked PR's body, so nothing is written twice", () => {
    const r = checkClosedIssue(bare, linked({ ref: "#800", body: `refs #700\n\n${mapped.join("\n")}` }));
    expect(r.ok).toBe(true);
    expect(r.contributed).toEqual(["linked PR #800"]);
  });

  // Only disposition-bearing LINES cross over. A whole PR body would drag its other closing keywords
  // in and put unrelated issues on trial in a check scoped to one issue.
  it("ignores a closing keyword for another issue in the surfaces it reads", () => {
    const r = checkClosedIssue(bare, commented(`Closes #999 as well.\n${mapped.join("\n")}`));
    expect(r.ok).toBe(true);
    expect(r.report!.closes.map((c) => c.number)).toEqual([700]);
  });

  it("exempts a bot-opened issue, and says so rather than passing silently", () => {
    const r = checkClosedIssue({ ...bare, authorIsBot: true }, closeLookup);
    expect(r.ok).toBe(true);
    expect(formatClosedIssue(r)).toContain("NOT ASSESSED");
  });

  it("names both ways out in the comment it posts, so the failure is actionable where it lands", () => {
    const comment = closeFailureComment(checkClosedIssue(bare, closeLookup));
    expect(comment).toContain("ACCEPTANCE #700.<n>");
    expect(comment).toContain("close it through a PR whose body carries those lines");
  });

  it("scores exactly as the CLI's --selftest-close asserts, so CI and `pnpm verify` share one fixture", () => {
    for (const c of closeSelftestCases()) {
      expect(checkClosedIssue(c.input, c.lookup, undefined, SELFTEST_WORLD).ok, c.name).toBe(c.expect === "pass");
    }
  });

  // Both close paths, both directions. A control set that only ever proved one direction would leave
  // "the gate cannot fire" and "there was nothing to fire on" indistinguishable.
  it("covers each close path in both directions", () => {
    const names = closeSelftestCases().map((c) => `${c.name} ${c.expect}`);
    for (const path of ["BARE CLICK", "DEVELOPMENT SIDEBAR"]) {
      expect(names.filter((n) => n.includes(path) && n.endsWith("pass"))).toHaveLength(1);
      expect(names.filter((n) => n.includes(path) && n.endsWith("fail"))).toHaveLength(1);
    }
  });

  // #1696: the near-miss separator is the LIKELY defective input, and it used to reach a different
  // terminal state than the obviously-wrong one. The verdict half: it must FAIL the gate, and the
  // failure must name the exact line (#1645's diagnostic), never a bare UNMAPPED.
  it("fails a close whose disposition uses `met —` and names the malformed line, not just UNMAPPED", () => {
    const nearMiss = closeSelftestCases().find((c) => c.name.includes("near-miss"))!;
    const r = checkClosedIssue(nearMiss.input, nearMiss.lookup, undefined, SELFTEST_WORLD);
    expect(r.ok).toBe(false);
    const rendered = formatClosedIssue(r);
    expect(rendered).toContain("malformed ACCEPTANCE line");
    expect(rendered).toContain("ACCEPTANCE #9001.1 met —");
  });
});

// #1696 — ONE terminal state for a failed close. The divergence was never the parser: it was the
// "re-open once" rule, under which the terminal state depended on whether `acceptance-unaccounted`
// was already present. This is the failing direction for that rule's reintroduction.
describe("closeActions — a failed close has one terminal state (#1696)", () => {
  it("re-opens on failure whether or not the label is already present — the two must be identical", () => {
    expect(closeActions(false, true)).toEqual(closeActions(false, false));
    expect(closeActions(false, true)).toEqual({ comment: true, addLabel: true, reopen: true, removeLabel: false });
  });

  it("never re-opens a passing close, and removes the label only when it is present", () => {
    expect(closeActions(true, true)).toEqual({ comment: false, addLabel: false, reopen: false, removeLabel: true });
    expect(closeActions(true, false)).toEqual({ comment: false, addLabel: false, reopen: false, removeLabel: false });
  });
});

// GitLab #2629 — the grammar is read from raw Markdown, which holds text no reader of the rendered
// page sees. Each row states whether its shape is counted and why; the multi-unit rows share one run
// because a state kept across lines (a comment, a fence) goes wrong only when several shapes meet.
describe("a disposition a reader cannot see is not a disposition (GitLab #2629)", () => {
  const ten = lookupOf(issue({ number: 10 }));
  const first = "ACCEPTANCE #10.1 met: `pnpm verify` — 25 files, 0 failures";
  const second = "ACCEPTANCE #10.2 met: src/foo.ts:12 now throws";
  const dispositionLines = (body: string): number[] => parseBody(body).dispositions.map((d) => d.line);

  it("does not count a disposition inside a multi-line HTML comment, and reports where it hid", () => {
    const body = `Closes #10\n\n${first}\n<!--\n${second}\n-->\n`;
    expect(parseBody(body).dispositions.map((d) => d.index)).toEqual([1]);
    expect(problems(body, ten)).toEqual([expect.stringContaining("line 5: hidden by an HTML comment"), expect.stringContaining("UNMAPPED")]);
  });

  it("does not count a disposition inside a single-line HTML comment", () => {
    const body = `Closes #10\n\n${first}\n<!-- ${second} -->\n`;
    expect(checkAcceptance(body, ten).ok).toBe(false);
    expect(problems(body, ten)).toEqual([expect.stringContaining("line 4: hidden by an HTML comment"), expect.stringContaining("UNMAPPED")]);
  });

  it("counts the same line once the comment is gone — the failure is the comment, not the line", () => {
    expect(checkAcceptance(`Closes #10\n\n${first}\n${second}\n`, ten).ok).toBe(true);
  });

  it("counts a visible disposition that merely ends with a trailing comment", () => {
    expect(checkAcceptance(`Closes #10\n\n${first}\n${second} <!-- reviewed -->\n`, ten).ok).toBe(true);
  });

  it("reports an unterminated `<!--` and does not count what follows it, rather than dropping it silently", () => {
    const body = `Closes #10\n\n${first}\n<!-- draft\n${second}\n`;
    expect(dispositionLines(body)).toEqual([3]);
    expect(problems(body, ten)).toEqual([
      expect.stringContaining("line 5: hidden by an HTML comment"),
      expect.stringContaining("line 4: a comment opened with `<!--` at the start of a line is never closed"),
      expect.stringContaining("UNMAPPED"),
    ]);
  });

  it("does not let a CLOSED comment swallow the dispositions after it, in either order", () => {
    const hidden = "<!--\nACCEPTANCE #10.1 met: src/hidden.ts:1 never shown\n-->";
    const a = `Closes #10\n\n${hidden}\n${first}\n${second}\n`;
    const b = `Closes #10\n\n${first}\n${hidden}\n${second}\n`;
    for (const body of [a, b]) {
      expect(parseBody(body).dispositions.map((d) => d.index)).toEqual([1, 2]);
      expect(problems(body, ten)).toEqual([expect.stringContaining("hidden by an HTML comment")]);
    }
  });

  it("applies the same rule to `remainder:` and `follow-up:` lines", () => {
    const body = "A body.\n<!--\nremainder: #77\nfollow-up: #78\n-->\n";
    const parsed = parseBody(body);
    expect(parsed.remainders).toEqual([]);
    expect(parsed.parseErrors).toEqual([expect.stringContaining("line 3: hidden"), expect.stringContaining("line 4: hidden")]);
    expect(parseBody("A body.\nremainder: #77\nfollow-up: #78\n").remainders.map((r) => r.remainder)).toEqual([77, 78]);
  });

  it("does not count a `relayed` question that is only inside an HTML comment, a fence or inline code", () => {
    const body = "Closes #30\n\nACCEPTANCE #30.1 relayed: needs an operator ruling\nACCEPTANCE #30.2 met: src/foo.ts:9\n";
    for (const hiddenQuestion of ["<!-- May I edit the file? -->", "<!--\nMay I edit the file?\n-->", "```\nMay I edit the file?\n```", "Quoting `why?` only"]) {
      expect(problems(body, lookupOf(issue({ number: 30, comments: [hiddenQuestion] })))).toEqual([expect.stringContaining("carries no comment containing a question")]);
    }
    expect(checkAcceptance(body, lookupOf(issue({ number: 30, comments: ["<!-- note -->\nMay I edit the file?"] }))).ok).toBe(true);
  });

  it("does not count a disposition hidden in an ISSUE COMMENT venue, and counts the visible one beside it", () => {
    const lookup = lookupOf(issue({ number: 10, comments: [`${first}\n<!--\n${second}\n-->`] }));
    expect(problems("Closes #10\n", lookup)).toEqual([expect.stringContaining("hidden by an HTML comment"), expect.stringContaining("UNMAPPED")]);
  });

  it("does not count a quoted example in fenced code, backtick or tilde", () => {
    for (const quoted of [`\`\`\`\n${second}\n\`\`\``, `~~~\n${second}\n~~~`]) {
      const body = `Closes #10\n\n${first}\n${quoted}\n`;
      expect(parseBody(body).dispositions.map((d) => d.index)).toEqual([1]);
      expect(parseBody(body).parseErrors).toEqual([]);
    }
  });

  it("counts a block quote — visible, and `>` is grammar decoration (#1237) — so a reply-quote of a mapped line fails loud as a double mapping", () => {
    expect(dispositionLines(`> ${second}\n`)).toEqual([1]);
    expect(problems(`Closes #10\n\n${first}\n${second}\n> ${second}\n`, ten)).toEqual([expect.stringContaining("mapped 2 times")]);
  });

  it("does not count an example in inline code", () => {
    expect(dispositionLines(`Closes #10\n\n\`${second}\`\n`)).toEqual([]);
  });

  it("keeps fence and comment state apart: a marker inside the other block is literal text", () => {
    // a fence marker inside a comment opens no fence, so the line after the comment still counts
    expect(dispositionLines(`<!--\n\`\`\`\n-->\n${second}\n`)).toEqual([4]);
    // a comment opener inside a fence opens no comment, so the line after the fence still counts
    expect(dispositionLines(`\`\`\`\n<!--\n\`\`\`\n${second}\n`)).toEqual([4]);
    // a comment opener in a single-backtick span is exempt, so the line after it is counted
    expect(dispositionLines(`Use \`<!--\` to comment.\n${second}\n`)).toEqual([2]);
    // a tilde fence is not closed by a backtick fence
    expect(dispositionLines(`~~~\n\`\`\`\n${second}\n~~~\n${first}\n`)).toEqual([5]);
  });

  it("counts a disposition inside a collapsed <details> block — a click shows it", () => {
    const body = `Closes #10\n\n<details>\n<summary>Evidence</summary>\n\n${first}\n${second}\n\n</details>\n`;
    expect(checkAcceptance(body, ten).ok).toBe(true);
  });

  it("still ignores the unfilled `#<issue>` template placeholder inside a comment", () => {
    expect(parseBody("<!--\nACCEPTANCE #<issue>.<n> met: <evidence>\n-->\n").parseErrors).toEqual([]);
  });

  const PARSE_BOUND_MS = 5000;
  // 485 fix round 2. The view is EXACT or DOUBTFUL (see visibleView), so every shape below states one of
  // three outcomes. The GitLab render noted per row is from `glab api markdown -X POST -f gfm=true`
  // (the reviewers' saved renders); the gate does not claim to model it, only to never count a line the
  // render may hide.
  const D = "ACCEPTANCE #7.1 met: `src/x.ts`";
  type Outcome = "counted" | "hidden" | "doubtful" | "unterminated";
  const shapes: { name: string; render: string; outcome: Outcome; body: string }[] = [
    // certainly hidden: opens a top-level line, closer ends a line
    { name: "line-start comment, multi-line", render: "hidden", outcome: "hidden", body: `<!--\n${D}\n-->` },
    { name: "line-start comment, closed on its own line", render: "hidden", outcome: "hidden", body: `<!-- x\n${D}\n-->\n` },
    { name: "line-start comment closed with --!> is not exact (reasoned: an HTML block runs on to a line with -->)", render: "reasoned", outcome: "doubtful", body: `<!-- x\n${D}\n--!>` },
    { name: "line-start comment interrupting a paragraph", render: "hidden", outcome: "hidden", body: `Some text\n<!-- x\n${D}\n-->` },
    { name: "line-start comment after three spaces", render: "hidden", outcome: "hidden", body: `   <!-- x\n${D}\n-->` },
    { name: "line-start comment never closed", render: "hides the rest", outcome: "unterminated", body: `Intro\n<!-- draft\n${D}\n` },
    // counted: nothing in the text can hide a line
    { name: "closed whole-line comment, then a visible disposition", render: "visible", outcome: "counted", body: `<!--\nnote\n-->\n${D}\n` },
    { name: "MR template comment with #<issue> placeholders", render: "hidden placeholder", outcome: "counted", body: `<!--\nACCEPTANCE #<issue>.<n> met: <evidence>\n-->\n${D}\n` },
    { name: "fenced example holding <!--", render: "literal", outcome: "counted", body: `\`\`\`\n<!--\n\`\`\`\n${D}\n` },
    { name: "<details> without a comment", render: "visible", outcome: "counted", body: `<details>\n<summary>Evidence</summary>\n\n${D}\n\n</details>\n` },
    { name: "block quote without a comment", render: "visible", outcome: "counted", body: `> ${D}\n` },
    { name: "prose with no <!-- at all", render: "visible", outcome: "counted", body: `Intro text.\n\n${D}\n` },
    // exempt: `<!--` inside a single-backtick span (every condition of the exemption holds)
    { name: "merged !245 line 6: <id> and <!-- inside one span, bullet lines above", render: "visible", outcome: "counted", body: "- `src/review-threads.ts` (`plan`, `post`).\n- Each thread carries a hidden `<!-- harvey-review-finding: <id> -->` marker; `post` skips an id.\n\n" + D + "\n" },
    { name: "merged !158 line 11: marker literal in one span", render: "visible", outcome: "counted", body: "- `src/a.test.ts` \"tickets filed before\": seeded with a FROZEN marker literal `<!-- harvey-finding:ac2e6459a8e2 -->` (computed once).\n\n" + D + "\n" },
    { name: "merged !253 line 22: consecutive backtick lines above, marker in one span", render: "visible", outcome: "counted", body: "Criterion `a` in `b` and `c`\nuses the literal `FROZEN_LEGACY_MARKER` `<!-- harvey-finding:ac2e6459a8e2 -->`; fallback.\n" + D + "\n" },
    // each condition broken on its own stays doubtful
    { name: "exemption 1: a double-backtick span", render: "reasoned: a double-backtick span is code, but outside the single-span shape", outcome: "doubtful", body: `Note \`\` <!-- x \`\` here.\n${D}\n` },
    { name: "exemption 1: a single backtick that never closes", render: "visible", outcome: "doubtful", body: `Note \`<!-- x here.\n${D}\n` },
    { name: "exemption 2: a backslash on the line (saved render: hidden)", render: "hidden", outcome: "doubtful", body: `Note \\\` \`<!-- x \`\n${D}\n-->` },
    { name: "exemption 3: a < outside the span, a backtick inside an autolink (saved render: hidden)", render: "hidden", outcome: "doubtful", body: `See <https://example.com/a\`b> \`<!-- x\`\n${D}\n-->` },
    { name: "exemption 4: the span opened on the previous line (saved render: hidden)", render: "hidden", outcome: "doubtful", body: `A \`x\nb \`<!-- y\` z\n${D}\n-->` },
    { name: "exemption 5: a <div> line earlier in the body (reasoned: backticks are not code inside a raw HTML block)", render: "reasoned", outcome: "doubtful", body: `<div>\n\nNote \`<!-- x -->\` here.\n${D}\n` },
    { name: "exemption 5: a <pre> line earlier in the body (reasoned: <pre> ends at its closing tag, not a blank line)", render: "reasoned", outcome: "doubtful", body: `<pre>\n\nNote \`<!-- x -->\` here.\n${D}\n` },
    // 485 round 3: silent-pass shapes from the exemption and the fence state (each must be doubtful)
    { name: "link title consumes the first backtick (rendered: hidden)", render: "rendered", outcome: "doubtful", body: `See [a](/u "\`") <!-- \`\n${D}\n-->` },
    { name: "attribute value left open on the previous line (rendered: hidden)", render: "rendered", outcome: "doubtful", body: `Note <span title="\n\`"> <!-- \`\n${D}\n-->\n` },
    { name: "processing instruction opened on the previous line (reasoned)", render: "reasoned", outcome: "doubtful", body: `Run <?php\n\`?> <!-- \`\n${D}\n-->\n` },
    { name: "link title open across lines (reasoned)", render: "reasoned", outcome: "doubtful", body: `See [a](/u "t\n\`") <!-- \`\n${D}\n-->\n` },
    { name: "span mention after a --!> comment (rendered: hidden)", render: "rendered", outcome: "doubtful", body: `<!-- note --!>\nMention \`<!--\` here.\n${D}\n` },
    { name: "span mention after a multi-line --!> comment (reasoned)", render: "reasoned", outcome: "doubtful", body: `<!--\nnote\n--!>\nMention \`<!--\` here.\n${D}\n` },
    { name: "fence after a --!> comment (reasoned)", render: "reasoned", outcome: "doubtful", body: `<!-- n --!>\n\`\`\`\n<!--\n\`\`\`\n${D}\n` },
    { name: "fence inside a list item that the renderer closes with the item (rendered: hidden)", render: "rendered", outcome: "doubtful", body: `- note\n  \`\`\`\n  x\n<!--\n\`\`\`\n${D}\n` },
    { name: "fence line inside a <div> block (reasoned)", render: "reasoned", outcome: "doubtful", body: `<div>\n\`\`\`\n<!--\n\`\`\`\n</div>\n\n${D}\n` },
    { name: "an exact-looking comment inside <style> (rendered: shown as text)", render: "rendered", outcome: "doubtful", body: `<style>\n<!-- x\n${D}\n-->\n</style>\n` },
    // doubtful: a <!-- with no proof it is shown as text
    { name: "mid-line <!--, no closer anywhere (R1-1)", render: "visible", outcome: "doubtful", body: `Intro text.\nThe parser now blanks <!-- markers before parsing.\n\n${D}` },
    { name: "mid-line <!--, closer only in a later paragraph (R1-1)", render: "visible", outcome: "doubtful", body: `Note the <!-- opener here.\n\n${D}\n\nand --> later.` },
    { name: "<!-- in an indented code block (R1-1)", render: "visible literal", outcome: "doubtful", body: `Para.\n\n    <!-- literal\n\n${D}\n\n    -->` },
    { name: "mid-line <!--, closer in the same paragraph", render: "hidden", outcome: "doubtful", body: `A <!-- x\n${D}\n--> y` },
    { name: "<!-- after a quote marker", render: "hidden", outcome: "doubtful", body: `> <!-- note\n${D}\n-->` },
    { name: "<!-- in a list item", render: "hidden", outcome: "doubtful", body: `- <!-- note\n\n${D}\n-->` },
    { name: "<!-- in list-item continuation", render: "hidden", outcome: "doubtful", body: `- item\n\n    <!-- x\n${D}\n-->` },
    { name: "<!-- after an escaped backtick (R1-2)", render: "hidden", outcome: "doubtful", body: `Text \\\`<!-- \`\n${D}\n-->` },
    { name: "<!-- after a backtick inside an autolink (R1-2)", render: "hidden", outcome: "doubtful", body: `See <https://example.com/a\`b> <!-- note \`\n${D}\n-->` },
    { name: "4-space fence marker before a real <!-- (R1-2)", render: "hidden", outcome: "hidden", body: `Para.\n\n    \`\`\`\n<!--\n    \`\`\`\n${D}\n-->` },
    { name: "inside a <div> (R2-1)", render: "hides the rest", outcome: "doubtful", body: `<div>x <!-- note</div>\n\n${D}\n` },
    { name: "inside <details><summary> (R2-1)", render: "hides the rest", outcome: "doubtful", body: `<details>\n<summary>Notes <!-- draft</summary>\n\n${D}\n\n</details>\n` },
    { name: "second opener after a comment closed on the same line (R2-1)", render: "hides the rest", outcome: "doubtful", body: `<!-- a --> text <!-- b\n${D}\n` },
    { name: "second opener on a multi-line comment's closing line (R2-1)", render: "hides the rest", outcome: "doubtful", body: `<!-- a\nb --> c <!-- d\n\n${D}\n` },
    { name: "quote comment whose closer is after the container (R2-1)", render: "hides the rest", outcome: "doubtful", body: `> <!-- note\n-->\n${D}\n` },
    { name: "list comment whose closer is after the container (R2-1)", render: "hides the rest", outcome: "doubtful", body: `- <!-- note\n-->\n${D}\n` },
    { name: "<!-- inside a code span crossing lines (R2-2)", render: "visible", outcome: "doubtful", body: `Use \`foo\nbar <!-- baz\` here.\n${D}\n-->\n` },
    { name: "<!-- then a thematic break (R2-2)", render: "visible", outcome: "doubtful", body: `Text <!-- a\n***\n${D}\n-->\n` },
    { name: "<!-- in a table cell (R2-2)", render: "visible", outcome: "doubtful", body: `| a | b |\n|---|---|\n| <!-- x | y |\n${D}\n-->\n` },
    { name: "<!-- in indented code inside a list (R2-2)", render: "visible", outcome: "doubtful", body: `- a\n\n      <!-- x\n\n${D}\n` },
    { name: "mid-line <!-- closed with --!> (R2-2)", render: "hidden", outcome: "doubtful", body: `A <!-- x --!>\n${D}\n-->\n` },
    { name: "a closer followed by a code span holding <!-- (R2-2)", render: "visible", outcome: "doubtful", body: `<!-- a --> \`code <!-- x\` \n${D}\n` },
  ];

  it.each(shapes)("$name: GitLab renders it $render, so the gate says $outcome", ({ outcome, body }) => {
    const parsed = parseBody(body);
    const messages = parsed.parseErrors.join("\n");
    if (outcome === "counted") {
      expect(parsed.dispositions).toHaveLength(1);
      expect(parsed.parseErrors).toEqual([]);
      return;
    }
    expect(parsed.dispositions).toEqual([]);
    if (outcome === "hidden") expect(messages).toContain("hidden by an HTML comment");
    if (outcome === "unterminated") expect(messages).toContain("is never closed");
    if (outcome === "doubtful") {
      expect(messages).toContain("cannot prove GitLab renders as text");
      expect(messages).not.toContain("does not render");
      expect(messages).not.toContain("hidden by");
    }
  });

  it("a doubtful `<!--` fails only the grammar lines AFTER it; a disposition above it is counted", () => {
    const body = `Closes #10\n\n${first}\n${second}\nNote the <!-- opener here.\n`;
    expect(checkAcceptance(body, ten).ok).toBe(true);
    const below = `Closes #10\n\n${first}\nNote the <!-- opener here.\n${second}\n`;
    expect(problems(below, ten)).toEqual([expect.stringContaining("line 5: follows a `<!--` at line 4"), expect.stringContaining("UNMAPPED")]);
  });

  it("a doubtful zone also fails `remainder:` and `follow-up:` lines, and counts neither", () => {
    const parsed = parseBody("a <!-- x\nremainder: #77\nfollow-up: #78\n");
    expect(parsed.remainders).toEqual([]);
    expect(parsed.parseErrors).toEqual([expect.stringContaining("line 2: follows a `<!--` at line 1"), expect.stringContaining("line 3: follows a `<!--` at line 1")]);
  });

  it("a doubtful zone keeps fenced examples quiet", () => {
    expect(parseBody(`a <!-- x\n\`\`\`\n${D}\n\`\`\`\n`).parseErrors).toEqual([]);
  });

  it("a `<!--` in prose fails no `relayed` question check unless the question follows it", () => {
    const body = "Closes #30\n\nACCEPTANCE #30.1 relayed: needs an operator ruling\nACCEPTANCE #30.2 met: src/foo.ts:9\n";
    expect(checkAcceptance(body, lookupOf(issue({ number: 30, comments: ["May I edit the file? (see <!-- x)"] }))).ok).toBe(true);
    expect(problems(body, lookupOf(issue({ number: 30, comments: ["See <!-- x\nMay I edit the file?"] })))).toEqual([expect.stringContaining("carries no comment containing a question")]);
  });

  it("parses 1 MB of each hostile shape in linear time", () => {
    const MB = 1_000_000;
    const hostile: Record<string, string> = {
      "backslash-backtick pairs": "\\`".repeat(MB / 2),
      "mid-line openers, one per line": "a <!--x\n".repeat(MB / 8),
      "mid-line openers on one line": "a <!--".repeat(MB / 6),
      "line-start openers, never closed": "<!--x\n".repeat(MB / 6),
      "unclosed openers inside list items": "- <!--x\n".repeat(MB / 8),
      "tilde fence lines": "~~~\n".repeat(MB / 4),
      "backticks": "`".repeat(MB),
      "angle brackets": "<".repeat(MB),
    };
    const started = Date.now();
    for (const [name, body] of Object.entries(hostile)) {
      const t = Date.now();
      parseBody(body, undefined, "MR body");
      // A quadratic scan took 3-9 s per 100 KB here; a linear pass takes milliseconds.
      expect(Date.now() - t, name).toBeLessThan(PARSE_BOUND_MS);
    }
    expect(Date.now() - started).toBeLessThan(PARSE_BOUND_MS * 2);
  });
});
