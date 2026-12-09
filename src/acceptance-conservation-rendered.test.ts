// GitLab #2671. The criteria reader against GitLab's own renderer, not against a re-implementation of it.
// Every body below was rendered by GitLab's Markdown API (the command is in the fixture), and the page's
// criteria are read from that HTML: the top-level list items between the Acceptance heading and the next
// heading at or above its level, or a visible `Label:` line (main's boundary rules, applied to what the page
// shows). An 'exact' row (each of the seven shapes, and every mirror that reads the page exactly) must list
// exactly what the page shows, so a section extended into unrelated text fails too. A 'never-fewer' row is a
// mirror where a hazard leaves main's raw reading: the reader may list more than the page, never fewer, the
// direction that would let an unmet criterion go unasked.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { checkAcceptance, parseAcceptanceCriteria, type IssueRecord } from "./acceptance-conservation.js";

interface Row {
  name: string;
  kind: "exact" | "never-fewer";
  body: string;
  html: string;
}

const fixture = JSON.parse(readFileSync(new URL("./__fixtures__/acceptance-rendered.json", import.meta.url), "utf8")) as { command: string; rows: Row[] };

const LABEL = /^\s*[A-Za-z][A-Za-z0-9 /&()_-]{0,79}\s*:\s*$/;
const decode = (s: string): string => s.replace(/<[^>]*>/g, "").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, "&");

/** The criteria a reader of the rendered page sees: comments and scripts are not shown. */
function pageCriteria(html: string): string[] {
  const shown = html.replace(/<!--[\s\S]*?(?:-->|$)/g, "").replace(/<script[\s\S]*?(?:<\/script>|$)/gi, "");
  const start = /<h([1-6])\b[^>]*>(?:\s|<[^>]*>)*Acceptance/i.exec(shown);
  if (start === null) return [];
  const level = Number(start[1]);
  const rest = shown.slice(start.index + start[0].length);
  const tags = /<(\/?)(h[1-6]|ul|ol|li|p)\b[^>]*>/gi;
  const out: string[] = [];
  let depth = 0;
  for (let m = tags.exec(rest); m !== null; m = tags.exec(rest)) {
    const [whole, close, tag] = m;
    const name = tag!.toLowerCase();
    const after = m.index + whole.length;
    if (!close && name.startsWith("h") && Number(name[1]) <= level && depth === 0) break;
    if (name === "ul" || name === "ol") depth += close ? -1 : 1;
    else if (name === "p" && !close && depth === 0 && rest.slice(after, rest.indexOf("</p>", after)).split("\n").some((l) => LABEL.test(decode(l)))) break;
    else if (name === "li" && !close && depth === 1) {
      // An item left empty (its text was a comment) states no criterion; one that opens with a code block is named
      // CODE_BLOCK, as readerCriteria names a bullet whose text is a fence.
      const body = rest.slice(after).split(/<\/li>|<ul\b|<ol\b/i)[0]!;
      const text = /^\s*(?:<div\b[^>]*>\s*)?<pre\b/.test(body) ? CODE_BLOCK : decode(body).trim().split("\n")[0]!.trim();
      if (text !== "") out.push(text);
    }
  }
  return out;
}

const CODE_BLOCK = "(a code block)";
const readerCriteria = (body: string): string[] => parseAcceptanceCriteria(body).criteria.map((c) => (/^(?:`{3,}|~{3,})/.test(c.text) ? CODE_BLOCK : c.text));

const isSubsequence = (small: string[], big: string[]): boolean => {
  let k = 0;
  for (const x of big) if (k < small.length && x === small[k]) k++;
  return k === small.length;
};

describe("the criteria reader against GitLab's rendered page (#2671)", () => {
  it("the fixture was rendered by GitLab's Markdown API and holds a shape row and a mirror row for every shape", () => {
    expect(fixture.command).toContain("glab api -X POST markdown");
    for (let shape = 1; shape <= 7; shape++) {
      expect(fixture.rows.some((r) => r.kind === "exact" && r.name.startsWith(`shape ${shape}:`)), `shape ${shape}`).toBe(true);
      expect(fixture.rows.some((r) => r.name.startsWith(`shape ${shape} mirror:`)), `shape ${shape} mirror`).toBe(true);
    }
    expect(fixture.rows.every((r) => /^shape [1-7](?: mirror)?: /.test(r.name) && (r.kind === "exact" || r.kind === "never-fewer"))).toBe(true);
  });

  for (const row of fixture.rows) {
    it(`${row.kind}: ${row.name}`, () => {
      const page = pageCriteria(row.html);
      const reader = readerCriteria(row.body);
      if (row.kind === "exact") expect(reader).toEqual(page);
      else expect(isSubsequence(page, reader), `page ${JSON.stringify(page)} within reader ${JSON.stringify(reader)}`).toBe(true);
    });
  }

  // The page oracle itself must be able to tell the readings apart, or every row above passes vacuously.
  it("the page oracle drops a commented-out bullet and keeps the visible ones", () => {
    const row = fixture.rows.find((r) => r.name.startsWith("shape 1: a bullet in a comment"))!;
    expect(pageCriteria(row.html)).toEqual(["one", "two"]);
    expect(row.html).toContain("ghost");
  });
});

// The production seam: the closing gate grades the criteria the page shows, so a criterion after a hidden
// heading is asked for, and a commented-out bullet is not.
describe("the closing gate grades what the page shows (#2671)", () => {
  const record = (number: number, body: string): IssueRecord => ({ number, state: "OPEN", body, comments: [] });
  const lookupOf = (r: IssueRecord) => (n: number) => (n === r.number ? r : undefined);
  const one = (n: number): string => `Closes #${n}\n\nACCEPTANCE #${n}.1 met: \`pnpm verify\` green\n`;
  const two = (n: number): string => `${one(n)}ACCEPTANCE #${n}.2 met: src/foo.ts:12 now throws\n`;
  const body = (name: string): string => fixture.rows.find((r) => r.name === name)!.body;

  it.each([
    [31, "shape 1: a heading in a comment directly under a bullet"],
    [32, "shape 2: text after the closer"],
    [33, "shape 3: a raw-text element named in backticks"],
    [34, "shape 4: a setext heading underline (the issue's example)"],
    [35, "shape 5: a heading in a script block (the issue's form)"],
    [36, "shape 6: a comment below a details block (the issue's example)"],
  ])("#%i (%s): one disposition no longer closes it; two do", (n, name) => {
    const r = record(n, body(name));
    expect(checkAcceptance(one(n), lookupOf(r)).ok).toBe(false);
    expect(checkAcceptance(two(n), lookupOf(r)).ok).toBe(true);
  });

  // !514 round 1: each reviewer body from both verdicts. Dispositioning one criterion fewer than the page shows must
  // not close the issue; at the reviewed head it did, because the reader dropped a visible criterion.
  const reviewRows = fixture.rows.filter((r) => r.name.includes("review !514 514-") && !r.name.includes("control:"));
  it("holds a gate row for every reviewer body", () => {
    expect(reviewRows.length).toBeGreaterThanOrEqual(17);
  });
  reviewRows.forEach((row, k) => {
    it(`#${40 + k} (${row.name}): one disposition fewer than the page's criteria does not close it`, () => {
      const n = 40 + k;
      const shown = pageCriteria(row.html).length;
      const text = [`Closes #${n}`, "", ...Array.from({ length: shown - 1 }, (_, i) => `ACCEPTANCE #${n}.${i + 1} met: \`pnpm verify\` green`)].join("\n");
      expect(checkAcceptance(text, lookupOf(record(n, row.body))).ok).toBe(false);
    });
  });

  it("#37 (shape 7): a bullet the page hides after a comment that never closes is not asked for", () => {
    const r = record(37, body("shape 7: a comment that never closes (the issue's example)"));
    expect(checkAcceptance(one(37), lookupOf(r)).ok).toBe(true);
  });
});
