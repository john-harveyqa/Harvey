// GitLab #2866: src/acceptance-conservation.ts is a control-plane file of the coverage ratchet, and the linux-x64
// re-baseline (GitHub PR 79) showed HTML and Markdown handling in it that no light-suite test reached. The reader
// decides which lines of an issue are criteria, so a hidden-comment rule that is wrong in one direction asks for a
// criterion nobody wrote, and in the other lets a real one go unasked. Every body here puts a bullet INSIDE the
// stretch under test, so the answer changes if the branch is removed: `hidden` appearing in a result means the
// reader fell back to main's reading (never fewer criteria), and its absence means the reader proved the stretch is
// hidden on the page.
import { describe, expect, it } from "vitest";
import { checkAcceptance, parseAcceptanceCriteria, type IssueLookup, type IssueRecord } from "./acceptance-conservation.js";

const texts = (body: string, html?: string): string[] => parseAcceptanceCriteria(body, html).criteria.map((c) => c.text);
const SECTION = "## Acceptance\n";
const TWO = "- first\n- second\n";
const FENCE = "```";

describe("the text after a comment's closer on its own line (GitLab #2866)", () => {
  it("reads a comment as hidden when what follows it holds an autolink, a bare `<` and a `<` at the end of the line", () => {
    expect(texts(`${SECTION}<!-- note\n- hidden\n--> see <https://example.com> and a < b and <\n${TWO}`)).toEqual(["first", "second"]);
  });

  it("gives main's reading when what follows the closer opens a tag that does not close on the line", () => {
    expect(texts(`${SECTION}<!-- note\n- hidden\n--> see <b\n${TWO}`)).toEqual(["hidden", "first", "second"]);
  });

  it("ends a comment at the first closer, `-->` before `--!>` on one line", () => {
    expect(texts(`${SECTION}<!-- a\n- hidden\n b --> x --!> y\n${TWO}`)).toEqual(["first", "second"]);
  });

  it("gives main's reading when the first closer is `--!>`, which the page may read differently", () => {
    expect(texts(`${SECTION}<!-- a\n- hidden\n b --!> x --> y\n${TWO}`)).toEqual(["hidden", "first", "second"]);
  });
});

describe("a comment that crosses a blank line inside an HTML block (GitLab #2866)", () => {
  it("hides it when no fence sits in the stretch", () => {
    expect(texts(`${SECTION}<div>\n<!-- a\n\n- hidden\n b -->\n</div>\n\n${TWO}`)).toEqual(["first", "second"]);
  });

  it("gives main's reading when a fence follows the blank line, because the page then shows code, not a comment", () => {
    expect(texts(`${SECTION}<div>\n<!-- a\n\n${FENCE}\n- hidden\n b -->\n</div>\n\n${TWO}`)).toEqual(["hidden", "first", "second"]);
    expect(texts(`${SECTION}<div>\n<!-- a\n\n~~~\n- hidden\n b -->\n</div>\n\n${TWO}`)).toEqual(["hidden", "first", "second"]);
  });

  it("treats a fence behind a quote marker the same way", () => {
    expect(texts(`${SECTION}<div>\n<!-- a\n\n> ${FENCE}\n- hidden\n b -->\n</div>\n\n${TWO}`)).toEqual(["hidden", "first", "second"]);
  });
});

describe("a script block whose end the reader cannot place (GitLab #2866)", () => {
  it("hides a script it can follow to a clean closer", () => {
    expect(texts(`${SECTION}<script>\nvar a = 1;\n- hidden\n</script>\n${TWO}`)).toEqual(["first", "second"]);
  });

  it("gives main's reading when a tag is left open after the closer", () => {
    expect(texts(`${SECTION}<script>\nvar a = 1;\n- hidden\n</script> <b\n${TWO}`)).toEqual(["hidden", "first", "second"]);
  });

  it("gives main's reading when a second script starts on the line the first one ends", () => {
    expect(texts(`${SECTION}<script>a</script><script>\n- hidden\n</script>\n${TWO}`)).toEqual(["hidden", "first", "second"]);
  });
});

describe("an inline comment in the last paragraph of a body (GitLab #2866)", () => {
  it("hides an `Acceptance:` label inside it when the body ends at the closer, so the checklist above is still read", () => {
    expect(parseAcceptanceCriteria("- [ ] real\n\ntext <!-- a\nAcceptance:\n--> tail").criteria.map((c) => c.text)).toEqual(["real"]);
  });

  it("does the same when plain text follows the closer to the end of the body", () => {
    expect(texts("- [ ] real\n\ntext <!-- a\nAcceptance:\n--> tail\nmore")).toEqual(["real"]);
  });
});

describe("the rendered page's items (GitLab #2866)", () => {
  const item = (line: number, text: string): string => `<li data-sourcepos="${line}:1-${line}:9">${text}</li>`;
  const section = (...items: string[]): string => `<h2>Acceptance</h2><ul>${items.join("")}</ul>`;

  it("decodes hexadecimal character references, and leaves an impossible code point as written", () => {
    expect(texts("intro\n", section(item(9, "caf&#x65;"), item(10, "bad&#0;&#x110000;x")))).toEqual(["cafe", "bad&#0;&#x110000;x"]);
  });

  it("asks for a page item whose source line is past the end of the body, under the text the page shows", () => {
    const parsed = parseAcceptanceCriteria(`${SECTION}- one\n`, section(item(2, "one"), item(40, "far")));
    expect(parsed.criteria.map((c) => c.text)).toEqual(["one", "far"]);
    expect(parsed.pageOnly).toBe(1);
  });

  it("reads a checklist the page shows when the body shows none, and names the source as a checklist", () => {
    const parsed = parseAcceptanceCriteria("just text\n", `<ul><li class="task-list-item">todo</li></ul>`);
    expect(parsed.source).toBe("checklist");
    expect(parsed.criteria.map((c) => c.text)).toEqual(["todo"]);
  });

  it("shows nothing from a script, style or template, closed or not, so hidden markup adds no criterion", () => {
    const base = `${SECTION}- one\n`;
    const real = item(2, "one");
    expect(texts(base, `<script>x<li>ghost</li></script>${section(real)}`)).toEqual(["one"]);
    expect(texts(base, `<style>.a{}</style><template><li>ghost</li></template>${section(real)}`)).toEqual(["one"]);
    expect(texts(base, `${section(real)}<script>never closed<li>ghost</li>`)).toEqual(["one"]);
    expect(texts(base, `${section(real)}<script>x<li>ghost</li></script`)).toEqual(["one"]);
  });
});

describe("a merged change that dispositions only the issue under check (GitLab #2866)", () => {
  const rec = (o: Partial<IssueRecord> & { number: number }): IssueRecord => ({ state: "OPEN", body: "", comments: [], ...o });
  const merged = { ref: "!3", body: "ACCEPTANCE #10 no-stated-criteria: the bar was a green run\nACCEPTANCE #11 no-stated-criteria: another issue's bar\n", dispositionsOnly: true };
  const lookup = (linked: boolean): IssueLookup => (n) =>
    n === 10 ? rec({ number: 10, body: "no criteria here", linkedPrs: [{ ...merged, dispositionsOnly: linked }] }) : n === 11 ? rec({ number: 11, body: `${SECTION}- a\n- b\n` }) : undefined;

  it("does not let its declaration for another issue stand in for that issue's own criteria", () => {
    const report = checkAcceptance("Closes #10\nCloses #11\n", lookup(true));
    expect(report.issues[0]!.problems).toEqual([]);
    expect(report.issues[1]!.problems).toEqual([]);
    expect(report.issues[1]!.criteria.map((c) => c.disposition)).toEqual([undefined, undefined]);
    expect(report.ok).toBe(false);
  });

  it("control: read as a full venue, the same line reaches issue 11 and is refused there", () => {
    const report = checkAcceptance("Closes #10\nCloses #11\n", lookup(false));
    expect(report.issues[1]!.problems).toEqual([expect.stringContaining("declares `no-stated-criteria` but the issue states 2")]);
  });
});
