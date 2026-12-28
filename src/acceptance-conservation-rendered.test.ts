// GitLab #2671. The criteria reader against GitLab's own renderer, not against a re-implementation of it.
// Every body below was rendered by GitLab's Markdown API (the command is in the fixture), and the page's
// criteria are read from that HTML: the top-level list items between the Acceptance heading and the next
// heading at or above its level, or a visible `Label:` line (main's boundary rules, applied to what the page
// shows). An 'exact' row (each of the seven shapes, and every mirror that reads the page exactly) must list
// exactly what the page shows, so a section extended into unrelated text fails too. A 'never-fewer' row is a
// mirror where a hazard leaves main's raw reading: the reader may list more than the page, never fewer, the
// direction that would let an unmet criterion go unasked. A 'main' row is a body with a hazard where main's reading
// lists fewer than the page: the reader gives main's exact answer there (the !514 round-2 fail-safe), recorded in the
// row, and the gap is carried on GitLab #2716.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { checkAcceptance, formatAcceptance, parseAcceptanceCriteria, type IssueRecord } from "./acceptance-conservation.js";

interface Row {
  name: string;
  kind: "exact" | "never-fewer" | "main";
  body: string;
  html: string;
  /** For a 'main' row: main's reading, recorded with the reader before GitLab #2671. */
  main?: string[];
}

const fixture = JSON.parse(readFileSync(new URL("./__fixtures__/acceptance-rendered.json", import.meta.url), "utf8")) as { command: string; rows: Row[] };

const LABEL = /^\s*[A-Za-z][A-Za-z0-9 /&()_-]{0,79}\s*:\s*$/;
const decode = (s: string): string => s.replace(/<[^>]*>/g, "").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, "&");

// GitLab #2716 reviews 19-R1-2 and 19-R2-2: a heading, label or list in a quote, a list item or code is quotation, not
// one main's reader reads in the source, so it neither starts nor ends the section, and a quoted list is not counted. A
// details block, a table cell or a definition list is the author's layout: a heading in one starts the section as
// main's reader starts it there, and one opened inside the section does not end it. MEASURED 2026-12-10: on every row
// of this file and every departure this reading equals the earlier list-depth-only one.
const QUOTING = /^(?:blockquote|ul|ol|li|pre|code)$/i;
const LAYOUT = /^(?:details|summary|table|caption|thead|tbody|tfoot|tr|td|th|dl|dt|dd)$/i;

/**
 * The criteria a reader of the rendered page sees: comments and scripts are not shown. Reads either serialisation:
 * the Markdown API writes a line break as LF, the issue page (GraphQL `descriptionHtml`) as `&#x000A;`.
 */
function pageCriteria(page: string): string[] {
  const html = page.replace(/&#x000A;/g, "\n");
  const shown = html.replace(/<!--[\s\S]*?(?:-->|$)/g, "").replace(/<script[\s\S]*?(?:<\/script>|$)/gi, "");
  // Every tag, with the number of quoting and layout containers open before it.
  const seen: { close: boolean; name: string; index: number; end: number; nest: number; layout: number }[] = [];
  let nest = 0;
  let layout = 0;
  for (const m of shown.matchAll(/<(\/?)([a-z][a-z0-9]*)\b[^>]*>/gi)) {
    const close = m[1] === "/";
    const name = m[2]!.toLowerCase();
    if (close && QUOTING.test(name)) nest--;
    if (close && LAYOUT.test(name)) layout--;
    seen.push({ close, name, index: m.index, end: m.index + m[0].length, nest, layout });
    if (!close && QUOTING.test(name)) nest++;
    if (!close && LAYOUT.test(name)) layout++;
  }
  const inner = (t: { end: number; name: string }): string => shown.slice(t.end, shown.indexOf(`</${t.name}`, t.end));
  let level = 0;
  let from = seen.findIndex((t) => !t.close && /^h[1-6]$/.test(t.name) && t.nest === 0 && /^\s*acceptance/i.test(decode(inner(t))));
  if (from !== -1) level = Number(seen[from]!.name[1]);
  else {
    // With no Acceptance heading, a top-level paragraph line `Acceptance...:` starts the section, as main's plain
    // label does, and every heading ends it.
    const label = seen.findIndex((t) => !t.close && t.name === "p" && t.nest === 0 && inner(t).split("\n").some((l) => LABEL.test(decode(l)) && /^\s*acceptance\b/i.test(decode(l))));
    if (label !== -1) {
      level = 6;
      from = seen.findIndex((t, k) => k > label && t.close && t.name === "p");
    }
  }
  // With neither, and no "Acceptance" anywhere on the page, main's checklist rule: every task-list item, at any depth
  // (!514 round 3). Where the word shows in other text (raw HTML, a table cell), what a reader takes for the section is
  // not known, and the oracle reads nothing.
  if (from === -1) {
    if (/acceptance/i.test(decode(shown))) return [];
    return [...shown.matchAll(/<li\b[^>]*\btask-list-item\b[^>]*>([\s\S]*?)(?=<\/li>|<ul\b|<ol\b)/gi)].map((m) => decode(m[1]!).trim().split("\n")[0]!.trim()).filter((t) => t !== "");
  }
  const out: string[] = [];
  const startLayout = seen[from]!.layout;
  for (const t of seen.slice(from + 1)) {
    if (t.close) continue;
    const top = t.nest === 0 && t.layout <= startLayout;
    if (/^h[1-6]$/.test(t.name) && Number(t.name[1]) <= level && top) break;
    if (t.name === "p" && top && inner(t).split("\n").some((l) => LABEL.test(decode(l)))) break;
    if (t.name === "li" && t.nest === 1) {
      // An item left empty (its text was a comment, or a code block left empty when the item ended) states no
      // criterion. One that opens with a code block is CODE_BLOCK: the reader names that bullet by its source text
      // (a fence, or the code itself), so it matches whatever the reader lists there.
      const body = shown.slice(t.end).split(/<\/li>|<ul\b|<ol\b/i)[0]!;
      const code = /^\s*(?:<div\b[^>]*>\s*)?<pre\b/.test(body);
      const text = decode(body).trim();
      if (text !== "") out.push(code ? CODE_BLOCK : text.split("\n")[0]!.trim());
    }
  }
  return out;
}

const CODE_BLOCK = "(a code block)";
// The recorded main readings hold one Acceptance list: the reader before GitLab #3573 read no later one. The list it
// read is compared with them unchanged; the later lists' rows are in acceptance-conservation.test.ts (#3573).
const firstList = (body: string): string[] => {
  const r = parseAcceptanceCriteria(body);
  return r.criteria.slice(0, r.lists?.[0]).map((c) => c.text);
};
const readerCriteria = (body: string): string[] => parseAcceptanceCriteria(body).criteria.map((c) => c.text);

const matches = (page: string, reader: string): boolean => page === reader || page === CODE_BLOCK;
const isSubsequence = (small: string[], big: string[]): boolean => {
  let k = 0;
  for (const x of big) if (k < small.length && matches(small[k]!, x)) k++;
  return k === small.length;
};
const same = (page: string[], reader: string[]): boolean => page.length === reader.length && page.every((p, k) => matches(p, reader[k]!));

describe("the criteria reader against GitLab's rendered page (#2671)", () => {
  it("the fixture was rendered by GitLab's Markdown API and holds a shape row and a mirror row for every shape", () => {
    expect(fixture.command).toContain("glab api -X POST markdown");
    for (let shape = 1; shape <= 7; shape++) {
      expect(fixture.rows.some((r) => r.kind === "exact" && r.name.startsWith(`shape ${shape}:`)), `shape ${shape}`).toBe(true);
      expect(fixture.rows.some((r) => r.name.startsWith(`shape ${shape} mirror:`)), `shape ${shape} mirror`).toBe(true);
    }
    expect(fixture.rows.every((r) => /^shape [1-7](?: mirror)?: /.test(r.name) && (r.kind === "exact" || r.kind === "never-fewer" || (r.kind === "main" && Array.isArray(r.main))))).toBe(true);
  });

  for (const row of fixture.rows) {
    it(`${row.kind}: ${row.name}`, () => {
      const page = pageCriteria(row.html);
      const reader = readerCriteria(row.body);
      if (row.kind === "exact") expect(same(page, reader), `page ${JSON.stringify(page)} equals reader ${JSON.stringify(reader)}`).toBe(true);
      else if (row.kind === "never-fewer") expect(isSubsequence(page, reader), `page ${JSON.stringify(page)} within reader ${JSON.stringify(reader)}`).toBe(true);
      else {
        // Main's exact answer, and still not the page's: a known gap (GitLab #2716). If the page agreed, the row is 'exact'.
        expect(reader).toEqual(row.main);
        expect(same(page, reader), `page ${JSON.stringify(page)} differs from reader ${JSON.stringify(reader)}`).toBe(false);
      }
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
    expect(reviewRows.length).toBeGreaterThanOrEqual(22);
  });

  // !514 rounds 2 to 4 (514-S2-1, 514-S3-1, 514-R3-1, 514-S4-1, 514-R4-1): the reviewed head dropped the `Acceptance:`
  // label (behind indented code in a container; after a line JavaScript reads as blank and GitLab as text; in the title
  // of a link definition GitLab does not take, a table delimiter or description detail after the title among them), so
  // the issue read as stating no criteria and a `no-stated-criteria` line closed it.
  const labelRows = fixture.rows.filter((r) => /514-(?:S2|S3|R3|S4|R4)-1 /.test(r.name) && !r.name.includes("control:"));
  it("holds a no-stated-criteria gate row for each 514-S2-1, 514-S3-1, 514-R3-1, 514-S4-1 and 514-R4-1 body", () => {
    expect(labelRows.length).toBe(24);
  });
  labelRows.forEach((row, k) => {
    it(`#${90 + k} (${row.name}): a no-stated-criteria line does not close it`, () => {
      const n = 90 + k;
      // Where the page shows the label in a paragraph, the oracle reads its criteria; in a table cell or raw HTML it does not.
      if (row.kind === "exact") expect(pageCriteria(row.html).length).toBeGreaterThan(0);
      expect(checkAcceptance(`Closes #${n}\n\nACCEPTANCE #${n} no-stated-criteria: the body states no acceptance criteria, only an introduction and a list\n`, lookupOf(record(n, row.body))).ok).toBe(false);
    });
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

// !514 round 2, the fail-safe rule: the reader departs from main's reading (GitLab #2654, before #2671) only on a body
// it reads to the end; at any hazard it gives main's exact answer for the whole body. This differential holds it to
// that over generated, distinct bodies (markers x indentation x code, quote, list, footnote, comment-opener, closer,
// script, link-title and raw-HTML forms x positions; and, since round 3, link definitions valid and not x title
// placement, and characters outside the reader's alphabet x position; deterministic seeds; since round 4 every body
// holding `]:` reads as main): wherever the reader departs from main,
// GitLab's rendered page (recorded in the fixture) departs from main too, and the reader lists every criterion the
// page shows (it may still list a bullet the page hides where main's own raw reading does, GitLab #2716). Main's
// reading of every body is recorded in the fixture (see its `about`). The generator leaves out bold pseudo-headings
// (`**Acceptance**`), which the page oracle does not read as headings.
const differential = JSON.parse(readFileSync(new URL("./__fixtures__/acceptance-differential.json", import.meta.url), "utf8")) as {
  profiles: { seed: number; count: number; plain: number; shape: "block" | "paragraph" | "edge"; bodiesSha256: string; departures: number; mainDigests: string }[];
  named: { name: string; body: string; main: string[] }[];
  departures: { body: string; main: { source: string; criteria: string[] }; html: string }[];
};
const digest = (reading: string): string => createHash("sha256").update(reading).digest("hex").slice(0, 8);

function differentialBodies(seed: number, count: number, plain: number, shape: "block" | "paragraph" | "edge" = "block"): string[] {
  let s = seed >>> 0;
  const rand = (): number => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const pick = <T>(a: readonly T[]): T => a[Math.floor(rand() * a.length)]!;
  const MARKERS = ["", "", "", "", "- ", "* ", "1. ", "2) ", "> ", ">>> ", "[^1]: ", "-", "2.", "-  ", "-\t", "- [ ] ", "- - ", "* > "];
  const INDENTS = ["", "", "", "", " ", "  ", "   ", "    ", "      ", "\t"];
  const FORMS = [
    "```", "~~~", "<!--", "<!-- x -->", "-->", "<!--->", "<!-->", "--!>", "x --> tail", "--> <!--", "<!-- a --> <!--",
    "text <!-- x", "Intro <!-- a -- b", "See [a] <!-- note", "cost $5 <!-- x", "code <!--", "<!--- y",
    "Notes:", "Acceptance:", "Acceptance:  ", "## Notes", "Notes", "--", "---", "===", "Title",
    "<script>", "</script>", "`<!-- <script>`", "[a]: /u \"t", "[a]: /u", "\"t\"", "\"", "(t)",
    "<div>", "</div>", "<details>", "`<textarea>`", "<textarea>", "<style>", "$$", "| a |", "|---|", "prose", "more text",
  ];
  // Paragraph mode: an inline comment's paragraph, slot by slot (lines before the opener, the opener, the lines it
  // may run over, the closer, the line after), between criteria.
  const BEFORE = ["prose", "prose", "prose", "more text", "more text", "an `x` then", "cost $5", "a <b>x</b>", "see [a]", "*x*", "[^1]: note", "## Head", ""];
  const OPENERS = ["text <!-- a", "text <!-- a", "Intro <!-- x", "Intro <!-- x", "an `x` <!-- a", "cost $5 <!-- a", "see [a] <!-- a", " text <!-- a", "text <!-- a -- b", "text <!--- a", "text <!-->", "Notes: <!-- a"];
  const MIDDLE = ["Notes:", "Notes:", "Notes:", "Acceptance:", "Acceptance:", "plain words", "plain words", "## Notes", "plain words", "2. step", "- item", "[^1]: note", "$$", ">>> x", "    indented", "\tx", "*x*", "a | b", "--", "===", "`x`", "<b>x</b>", "[a]: /u", "q (t", "\"t\""];
  const CLOSERS = ["-->", "-->", "--> more", "--> more", "x --> tail", "--> a | b", "y <!---> z", "a -- b -->", "--!>", "x -->  <!--", "--> `y`"];
  const AFTER = ["", "", "|---|", "prose", "- c", "===", "---"];
  // Edge mode (!514 round 3): a link-reference definition or an inline comment after context, its validity varied
  // (label, destination, title quoting and placement, title lines) and, in most bodies, one character outside the
  // reader's alphabet placed on a line of its own, at the start, the end or the middle of a line.
  const UNUSUAL = ["", "", "", "", "", "", "", "", "\u00a0", "\u3000", "\f", "\v", "\u0001", "\u007f", "\u0085", "\u2028", "\u2003", "\ufeff", "\r"];
  const LABELS = ["a", "a", "a", "a", "a", "a", "ref 1", "ref 1", "x-y_z.1", "a\\]b", "^1", " a", "a".repeat(101), "", "a[b", "\u00dc"];
  const DESTS = ["/u", "/u", "/u", "/u", "/u", "/u", "/u", "https://x.y/z?q=1#f", "<u>", "/u(x)", "/u\\)", "/u&amp;x", `/${"(".repeat(33)}a${")".repeat(33)}`, "/u\"x", "<>"];
  const TITLES = ["", "", " \"t", " \"t", " \"t", " \"t", "\n\"t", "\n\"t", " 't", " 't", " (t", " \"t\\\"x", " \"t <b>", "\n\"t", "\n't", "\n(t", "\n  \"t", " \"t\"", "\n\"t\""];
  const MIDS = ["Acceptance:", "Acceptance:", "## Acceptance", "Notes:", "plain words", "- item", "", "  x", "a | b"];
  const ENDS = ["end\"", "end\"", "end\"", "end\"", "end\"", "end'", "end)", "end\" x", "end", "\""];
  const CONTEXT = [[], ["Context."], ["Context.", ""], ["a | b", "--|--"], ["<div>"], ["$$", ""], ["## Notes", ""], ["text"]];
  const HEADS = ["## Acceptance", "# Acceptance", "Acceptance:", "### Acceptance criteria"];
  const BULLETS = ["- ", "* ", "1. ", "2. ", "- [ ] "];
  const out = new Set<string>();
  while (out.size < count) {
    const lines: string[] = [];
    let n = 0;
    if (shape === "edge") {
      if (rand() < 0.3) lines.push(pick(HEADS), "");
      lines.push(...pick(CONTEXT));
      if (rand() < 0.5) lines.push(pick(["", " ", "\t"]));
      if (rand() < 0.3) {
        lines.push("Intro <!--");
        for (let k = Math.floor(rand() * 3); k > 0; k--) lines.push(pick(MIDS));
        lines.push(pick(["-->", "--> tail", "x -->"]));
      } else {
        const title = pick(TITLES);
        lines.push(...`[${pick(LABELS)}]: ${pick(DESTS)}${title}`.split("\n"));
        if (title !== "" && !title.endsWith("\"")) {
          for (let k = Math.floor(rand() * 3); k > 0; k--) lines.push(pick(MIDS));
          lines.push(pick(ENDS));
        }
      }
      if (lines.includes("<div>") && rand() < 0.7) lines.push("</div>");
      lines.push("", `${pick(BULLETS)}c${++n}`, `${pick(BULLETS)}c${++n}`);
      const u = pick(UNUSUAL);
      if (u !== "") {
        const at = Math.floor(rand() * lines.length);
        const l = lines[at]!;
        const where = Math.floor(rand() * 4);
        lines[at] = where === 0 ? u : where === 1 ? u + l : where === 2 ? l + u : l.slice(0, l.length >> 1) + u + l.slice(l.length >> 1);
      }
      out.add(lines.join("\n"));
      continue;
    }
    if (shape === "paragraph") {
      lines.push(pick(HEADS), `${pick(BULLETS)}c${++n}`, "");
      for (let p = Math.floor(rand() * 2); p >= 0; p--) {
        for (let k = Math.floor(rand() * 3); k > 0; k--) lines.push(pick(BEFORE));
        lines.push(pick(OPENERS));
        for (let k = Math.floor(rand() * 4); k > 0; k--) lines.push(pick(MIDDLE));
        lines.push(pick(CLOSERS));
        const after = pick(AFTER);
        lines.push(after === "- c" ? `- c${++n}` : after);
        if (rand() < 0.5) lines.push("", `${pick(BULLETS)}c${++n}`);
      }
      if (rand() < 0.8) lines.push("", `${pick(BULLETS)}c${++n}`);
      out.add(lines.join("\n"));
      continue;
    }
    const r0 = rand();
    if (r0 < 0.06) lines.push("---", "title: x", "---", "");
    else if (r0 < 0.1) lines.push("Title", "---", "");
    const len = 3 + Math.floor(rand() * 8);
    const head = Math.floor(rand() * Math.min(3, len));
    for (let k = 0; k < len; k++) {
      if (k === head) lines.push(pick(HEADS));
      const r = rand();
      if (r < 0.32) lines.push(`${pick(INDENTS.slice(0, 4))}${pick(BULLETS)}c${++n}`);
      else if (r < 0.42) lines.push("");
      else if (rand() < plain) lines.push(pick(FORMS));
      else lines.push(`${pick(INDENTS)}${pick(MARKERS)}${pick(FORMS)}`);
    }
    if (rand() < 0.7) lines.push(`${pick(BULLETS)}c${++n}`);
    out.add(lines.join("\n"));
  }
  return [...out];
}

describe("the reader departs from main only where GitLab's page does (!514 round 2)", () => {
  const recorded = new Map(differential.departures.map((d) => [d.body, d]));
  const reading = (body: string): string => {
    const criteria = firstList(body);
    // A body whose first Acceptance section has no bullet read as `none` on main.
    return JSON.stringify({ source: criteria.length === 0 ? "none" : parseAcceptanceCriteria(body).source, criteria });
  };

  for (const p of differential.profiles) {
    it(`seed ${p.seed}: ${p.count} distinct bodies, ${p.departures} departures, each where the page departs too, never fewer than it`, () => {
      const bodies = differentialBodies(p.seed, p.count, p.plain, p.shape);
      expect(createHash("sha256").update(bodies.join("\u0000")).digest("hex"), "the generator still makes the recorded bodies").toBe(p.bodiesSha256);
      expect(p.mainDigests.length).toBe(bodies.length * 8);
      const wrong: string[] = [];
      let departures = 0;
      bodies.forEach((body, k) => {
        const mainDigest = p.mainDigests.slice(k * 8, k * 8 + 8);
        const head = reading(body);
        if (digest(head) === mainDigest) return;
        departures++;
        const d = recorded.get(body);
        if (d === undefined) {
          wrong.push(`departs from main with no recorded render (render it with the fixture's command): ${JSON.stringify(body)}`);
          return;
        }
        expect(digest(JSON.stringify(d.main)), "the recorded main reading is the one digested").toBe(mainDigest);
        const page = pageCriteria(d.html);
        const h = (JSON.parse(head) as { criteria: string[] }).criteria;
        // A departure in the source alone (the same criteria, read from a checklist rather than a section) needs no
        // page departing from main; it still lists every criterion the page shows.
        const criteriaMoved = h.length !== d.main.criteria.length || h.some((c, i) => c !== d.main.criteria[i]);
        if ((criteriaMoved && same(page, d.main.criteria)) || !isSubsequence(page, h)) wrong.push(`${JSON.stringify(body)}: page ${JSON.stringify(page)}, main ${JSON.stringify(d.main.criteria)}, reader ${JSON.stringify(h)}`);
      });
      expect(wrong).toEqual([]);
      // The departures are the evidence; a reader that never departs would pass the loop above vacuously.
      expect(departures).toBe(p.departures);
    });
  }

  // The bodies that read worse than main at earlier heads of !514 (both round-2 findings, two the round-2 differential
  // found, and the round-3 and round-4 reviewer bodies). Each now reads exactly as main does, and never lists fewer criteria than the page.
  it.each(differential.named.map((n) => [n.name, n] as const))("%s: main's reading, never fewer than the page", (_name, n) => {
    expect(parseAcceptanceCriteria(n.body).criteria.map((c) => c.text)).toEqual(n.main);
    const row = fixture.rows.find((r) => r.body === n.body);
    expect(row, "the body is a rendered row of acceptance-rendered.json").toBeDefined();
    expect(isSubsequence(pageCriteria(row!.html), n.main)).toBe(true);
  });
});

// GitLab #2716: the reader with GitLab's rendered page, as the closing gate reads an issue (`IssueRecord.bodyHtml`,
// GraphQL `descriptionHtml`). Its criteria are main's, at main's numbers, then every item the page shows that main
// does not list (19-R1-3), so on every rendered body (this file's rows, the differential's departures, and the
// distinct bodies of acceptance-page.json) main's criteria are a numbered prefix of its list, it lists every criterion
// the page shows, and nothing beyond the two. The page names an item by its rendered text and the reader by its source
// text, so a reader criterion names a page item when it starts with it (a trailing comment) or reads as it with a
// footnote reference removed.
//
// The issue page writes every line break as `&#x000A;`, the Markdown API as a raw LF (19-R1-1). Every page here is
// read in the issue page's serialisation (`issuePage`), acceptance-page.json is stored in it, and each reading must
// equal the reading of the same page with raw LFs: a rule that looks at a raw newline fails here instead of doing
// nothing in production.
interface PageRow { name: string; body: string; endpoint: string; html: string; main: string[] }
const pageFixture = JSON.parse(readFileSync(new URL("./__fixtures__/acceptance-page.json", import.meta.url), "utf8")) as { command: string; endpoints: Record<string, string>; rows: PageRow[] };
const ISSUE_PAGE_ENDPOINT = "markdown-api, issue-page serialisation";
const issuePage = (html: string): string => html.replace(/\n/g, "&#x000A;");
const rawLines = (html: string): string => html.replace(/&#x000A;/g, "\n");
const names = (page: string, reader: string): boolean => matches(page, reader) || reader.startsWith(page) || page.startsWith(reader.replace(/\[\^[^\]]*\]/g, ""));
const within = (small: string[], big: string[], eq: (a: string, b: string) => boolean): boolean => {
  let k = 0;
  for (const x of big) if (k < small.length && eq(small[k]!, x)) k++;
  return k === small.length;
};
/** Page items no reader criterion names, each reader criterion naming at most one: the page's order is not the reader's. */
const unnamed = (page: string[], reader: string[]): string[] => {
  const left = [...reader];
  return page.filter((p) => {
    const k = left.findIndex((r) => names(p, r));
    if (k === -1) return true;
    left.splice(k, 1);
    return false;
  });
};
const withPage = (body: string, html: string): string[] => parseAcceptanceCriteria(body, issuePage(html)).criteria.map((c) => c.text);
const row = (name: string): PageRow => pageFixture.rows.find((r) => r.name.startsWith(`${name} `))!;
// The rows whose page shows a criterion main's reading does not name (by the page oracle above).
const MISSED = [
  "A1", "A2", "A3", "A4", "A5", "A6", "A8", "A9", "A10", "A11", "A12", "A13", "A14", "A15", "A16", "A17", "A18", "A19", "A20",
  "B9", "N1", "N2", "N3", "N4", "N7", "N20", "N21", "N31", "N39", "N40", "N48", "C2", "C7", "R1", "R2", "R3",
  "L1", "L2", "L3", "L5", "R4", "L6", "L7", "L8", "L9", "L10",
];

describe("with GitLab's rendered page, the reader lists every criterion main lists and every one the page shows (#2716)", () => {
  it("holds distinct bodies in the issue page's serialisation, and main misses a criterion the page shows in the A, C and R rows and the new shapes", () => {
    expect(pageFixture.command).toContain("glab api -X POST markdown");
    expect(new Set(pageFixture.rows.map((r) => r.body)).size).toBe(pageFixture.rows.length);
    expect(Object.keys(pageFixture.endpoints)).toEqual([ISSUE_PAGE_ENDPOINT]);
    for (const r of pageFixture.rows) {
      // 19-R1-1: a row in the Markdown API's raw-LF serialisation is not the page the gate reads.
      expect(r.endpoint, r.name).toBe(ISSUE_PAGE_ENDPOINT);
      expect(r.html.includes("\n"), `${r.name} carries a raw LF; the issue page writes &#x000A;`).toBe(false);
      // The reader without a page is main's, unchanged, on the list main reads.
      expect(firstList(r.body), r.name).toEqual(r.main);
    }
    const missed = pageFixture.rows.filter((r) => !within(pageCriteria(r.html), r.main, names)).map((r) => r.name.split(" ")[0]);
    expect(missed).toEqual(MISSED);
  });

  it("reads the A7 math span the same in both serialisations: a label inside it is no line of its own", () => {
    const a7 = row("A7");
    expect(withPage(a7.body, a7.html)).toEqual(["one", "two"]);
    expect(parseAcceptanceCriteria(a7.body, rawLines(a7.html)).criteria.map((c) => c.text)).toEqual(["one", "two"]);
  });

  const collections = {
    "acceptance-page.json": pageFixture.rows.map((r) => ({ name: r.name, body: r.body, html: r.html })),
    "acceptance-rendered.json": fixture.rows.map((r) => ({ name: r.name, body: r.body, html: r.html })),
    "the differential's departures": differential.departures.map((d, k) => ({ name: `departure ${k}`, body: d.body, html: d.html })),
  };
  for (const [from, rows] of Object.entries(collections)) {
    it(`${from}: ${rows.length} bodies, main's criteria a numbered prefix, never fewer than the page, never more than both, either serialisation`, () => {
      const wrong: string[] = [];
      for (const r of rows) {
        const main = parseAcceptanceCriteria(r.body).criteria;
        const page = pageCriteria(r.html);
        const read = parseAcceptanceCriteria(r.body, issuePage(r.html));
        const head = read.criteria.map((c) => c.text);
        // 19-R1-3: main's criteria keep main's numbers, whatever the page adds.
        if (JSON.stringify(read.criteria.slice(0, main.length)) !== JSON.stringify(main)) wrong.push(`${r.name}: main ${JSON.stringify(main)} is not the numbered prefix of ${JSON.stringify(read.criteria)}`);
        if (read.criteria.some((c, i) => c.index !== i + 1)) wrong.push(`${r.name}: numbers ${JSON.stringify(read.criteria.map((c) => c.index))}`);
        // 19-R2-1: every item the page shows is asked for, a positionless one too.
        const missing = unnamed(page, head);
        if (missing.length > 0) wrong.push(`${r.name}: page items ${JSON.stringify(missing)} not among ${JSON.stringify(head)}`);
        if (head.length > main.length + page.length) wrong.push(`${r.name}: ${head.length} criteria, more than main's ${main.length} and the page's ${page.length}`);
        // 19-R1-1: the issue page's serialisation reads as the raw-LF one.
        if (JSON.stringify(parseAcceptanceCriteria(r.body, rawLines(issuePage(r.html)))) !== JSON.stringify(read)) wrong.push(`${r.name}: the two serialisations read differently`);
        // 19-R1-3, 19-R2-1: a page with no source positions keeps main's numbers and asks for every item it shows, at
        // worst once more under its page text, never fewer.
        const bare = parseAcceptanceCriteria(r.body, issuePage(r.html).replace(/\sdata-sourcepos="[^"]*"/g, "")).criteria;
        if (JSON.stringify(bare.slice(0, main.length)) !== JSON.stringify(main)) wrong.push(`${r.name}: with no source positions main is not the numbered prefix of ${JSON.stringify(bare)}`);
        if (unnamed(page, bare.map((c) => c.text)).length > 0) wrong.push(`${r.name}: with no source positions a page item is missing from ${JSON.stringify(bare)}`);
        if (bare.length > main.length + page.length) wrong.push(`${r.name}: with no source positions ${bare.length} criteria, more than main's and the page's`);
      }
      expect(wrong).toEqual([]);
    });
  }

  it("keeps a bullet main lists where the page hides it (the fail-safe direction)", () => {
    for (const name of ["B2", "B7", "B8", "B10", "B14", "N6"]) {
      const r = row(name);
      expect(withPage(r.body, r.html), name).toEqual(r.main);
      expect(pageCriteria(r.html).length, name).toBeLessThan(r.main.length);
    }
  });

  // 19-R1-2, 19-R2-2: an Acceptance heading or label in a quote or a list item (quotation) starts no section on the page;
  // one in a details block, a table cell or a definition list (the author's layout) starts it as main starts it there,
  // and its items are asked for. A heading in a quote, or in a details block opened inside the section, ends none.
  it.each([
    ["C1", ["m1", "m2"]],
    ["C2", ["one", "two"]],
    ["C3", []],
    ["C4", ["d1", "one", "two"]],
    ["C5", ["t1", "one", "two"]],
    ["C6", ["one", "two"]],
    ["C7", ["one", "two"]],
    ["C8", ["one", "two"]],
    ["L1", ["one", "two"]],
    ["L2", ["one", "two"]],
    ["L3", ["one", "two"]],
    ["L4", ["a"]],
    ["L5", ["one", "two"]],
    // 354-S1-1: the heading in the block starts its own section while the label's or bold line's is open.
    ["L6", ["one", "two", "three"]],
    ["L7", ["one", "two", "three"]],
    ["L8", ["one", "two", "three"]],
    ["L9", ["one", "two", "three"]],
    ["L10", ["two", "three"]],
  ] as const)("%s: a quoted heading or label neither starts nor ends the page's section; one in the author's layout does", (name, expected) => {
    const r = row(name);
    expect(withPage(r.body, r.html)).toEqual(expected);
  });

  // GitLab #3573: a second list whose heading only the page shows (raw HTML) is read as the first is. Rendered with the
  // fixture's command.
  it("reads every Acceptance list the page shows, and stops each at its own end", () => {
    const body = "## Acceptance\n\n- one\n\n## Part two\n\n<h3>Acceptance</h3>\n\n- two\n- three\n\n## Notes\n\n- outside\n";
    const html = "<h2 id=\"user-content-acceptance\" data-sourcepos=\"1:1-1:13\" dir=\"auto\">Acceptance<a href=\"#acceptance\" aria-label=\"Link to heading 'Acceptance'\" data-heading-content=\"Acceptance\" class=\"anchor\"></a></h2>\n<ul data-sourcepos=\"3:1-3:5\" dir=\"auto\">\n<li data-sourcepos=\"3:1-3:5\">one</li>\n</ul>\n<h2 id=\"user-content-part-two\" data-sourcepos=\"5:1-5:11\" dir=\"auto\">Part two<a href=\"#part-two\" aria-label=\"Link to heading 'Part two'\" data-heading-content=\"Part two\" class=\"anchor\"></a></h2>\n<h3 dir=\"auto\">Acceptance</h3>\n<ul data-sourcepos=\"9:1-10:7\" dir=\"auto\">\n<li data-sourcepos=\"9:1-9:5\">two</li>\n<li data-sourcepos=\"10:1-10:7\">three</li>\n</ul>\n<h2 id=\"user-content-notes\" data-sourcepos=\"12:1-12:8\" dir=\"auto\">Notes<a href=\"#notes\" aria-label=\"Link to heading 'Notes'\" data-heading-content=\"Notes\" class=\"anchor\"></a></h2>\n<ul data-sourcepos=\"14:1-14:9\" dir=\"auto\">\n<li data-sourcepos=\"14:1-14:9\">outside</li>\n</ul>";
    expect(readerCriteria(body)).toEqual(["one"]);
    expect(withPage(body, html)).toEqual(["one", "two", "three"]);
  });

  // 354-S1-1: reading further sections must not lose an item of the one section the reader took before GitLab #3573,
  // the first Acceptance heading's wherever it stands. The page oracle above still reads that one section, so its items
  // are the floor, held over generated pages that mix label, bold and heading starts in and out of layout and quotes.
  it("never lists fewer items than the first Acceptance heading's section, over generated pages", () => {
    let seed = 3541;
    const pick = (n: number): number => (seed = (seed * 48271) % 2147483647) % n;
    const list = (k: number): string => `<ul><li>item ${k}</li></ul>`;
    const starts = ["<p>Acceptance:</p>", "<p><strong>Acceptance</strong></p>", "<h2>Acceptance</h2>", "<h3>Acceptance</h3>", "<h4>Acceptance tests</h4>"];
    const others = ["<h1>Top</h1>", "<h2>Notes</h2>", "<h3>Detail</h3>", "<h4>Small</h4>", "<p><strong>Detail</strong></p>", "<p>Notes:</p>", "<p>prose</p>"];
    const wraps: [string, string][] = [["<details>", "</details>"], ["<table><tr><td>", "</td></tr></table>"], ["<blockquote>", "</blockquote>"]];
    const lost: string[] = [];
    let floors = 0;
    for (let n = 0; n < 20000; n++) {
      let k = 0;
      const block = (): string => [starts, others][pick(2)]!.at(pick(5) - pick(3))! + (pick(3) > 0 ? list(++k) : "");
      const page = Array.from({ length: 2 + pick(5) }, () => {
        const wrap = wraps[pick(6)];
        return wrap ? `${wrap[0]}${block()}${pick(2) ? block() : ""}${wrap[1]}` : block();
      }).join("\n");
      // With no Acceptance heading outside a quote the oracle's label rule is looser than the reader's (a bold line ends
      // the reader's section), so only a heading gives a floor.
      if (!/<h[1-6]>Acceptance/.test(page.replace(/<blockquote>.*?<\/blockquote>/g, ""))) continue;
      const floor = pageCriteria(page);
      if (floor.length > 0) floors++;
      if (!isSubsequence(floor, withPage("", page))) lost.push(page);
    }
    expect(floors).toBeGreaterThan(5000);
    expect(lost).toEqual([]);
  });

  // 19-R1-3: a page item main does not list follows main's criteria, so `#N.k` keeps pointing at the criterion the body
  // gives k; an item with no source position (a raw HTML list) is asked for too, under the text the page shows
  // (19-R2-1), even when it repeats a criterion's text (R4: the page shows `first` twice).
  it.each([
    ["N39", ["three", "one- two"], 0],
    ["R1", ["second", "third", "first"], 1],
    ["R2", ["one", "two", "three"], 1],
    ["R3", ["one", "four", "two", "three"], 0],
    ["R4", ["first", "second", "first"], 1],
  ] as const)("%s: main's criteria keep main's numbers", (name, expected, unplaced) => {
    const r = row(name);
    const read = parseAcceptanceCriteria(r.body, issuePage(r.html));
    expect(read.criteria).toEqual(expected.map((text, i) => ({ index: i + 1, text })));
    expect(read.criteria.slice(0, r.main.length).map((c) => c.text)).toEqual(r.main);
    expect(read.pageUnplaced ?? 0).toBe(unplaced);
  });

  // 19-R2-1: a page item with no source position is a criterion like any other: the gate fails until it has a
  // disposition, and says that every bullet is mapped only when that is so.
  it("grades a page item with no source position, and says every bullet is mapped only when it is", () => {
    const report = (name: string, n: number, count: number) => {
      const r = row(name);
      const issue = record(n, r.body, r.html);
      const text = [`Closes #${n}`, "", ...dispositions(n, count)].join("\n");
      return checkAcceptance(text, (i) => (i === n ? issue : undefined));
    };
    expect(formatAcceptance(report("A5", 400, 0))).toContain("ℹ 2 criterion/criteria (400.2 to 400.3) shown only on GitLab's rendered page");
    const two = report("R1", 401, 2);
    expect(two.ok).toBe(false);
    expect(formatAcceptance(two)).toContain("ℹ 1 of them carry no source position on the page (raw HTML list items), so each is graded by the text the page shows");
    expect(formatAcceptance(two)).toContain("401.3 [—] first");
    expect(formatAcceptance(two)).not.toContain("every acceptance bullet of every issue this PR closes is mapped");
    const three = report("R1", 401, 3);
    expect(three.ok).toBe(true);
    expect(formatAcceptance(three)).toContain("every acceptance bullet of every issue this PR closes is mapped");
  });

  // The production seam: checkIssue grades the record's page. One disposition fewer than the page shows never closes
  // the issue; exactly main's criteria plus the page's items main does not name close it, and one fewer does not.
  // Several issues in one gate run are each graded by their own page.
  const record = (number: number, body: string, bodyHtml?: string): IssueRecord => ({ number, state: "OPEN", body, bodyHtml: bodyHtml === undefined ? undefined : issuePage(bodyHtml), comments: [] });
  const dispositions = (n: number, count: number): string[] => Array.from({ length: count }, (_, i) => `ACCEPTANCE #${n}.${i + 1} met: \`pnpm verify\` green`);
  // Collecting reads the fixture and the page oracle only, never the reader under test.
  const aRows = pageFixture.rows.filter((r) => !within(pageCriteria(r.html), r.main, names));
  aRows.forEach((row, k) => {
    it(`#${200 + k} (${row.name}): one disposition fewer than the page's criteria does not close it; main's and the page's together do`, () => {
      const n = 200 + k;
      const r = record(n, row.body, row.html);
      const lookup = (i: number) => (i === n ? r : undefined);
      const page = pageCriteria(row.html);
      const union = row.main.length + unnamed(page, row.main).length;
      expect(checkAcceptance([`Closes #${n}`, "", ...dispositions(n, page.length - 1)].join("\n"), lookup).ok).toBe(false);
      expect(checkAcceptance([`Closes #${n}`, "", ...dispositions(n, union - 1)].join("\n"), lookup).ok).toBe(false);
      expect(checkAcceptance([`Closes #${n}`, "", ...dispositions(n, union)].join("\n"), lookup).ok).toBe(true);
    });
  });

  it("grades each issue of one run by its own page, in any order", () => {
    const records = [["A1", 301], ["N31", 302], ["B10", 303]].map(([name, n]) => record(n as number, row(name as string).body, row(name as string).html));
    const lookup = (i: number) => records.find((r) => r.number === i);
    // A1: the page's 2 (main 1); N31: the page's 3 (main 1); B10: main's 3 (the page 2).
    const full = [...dispositions(301, 2), ...dispositions(302, 3), ...dispositions(303, 3)];
    for (const order of [[301, 302, 303], [303, 302, 301], [302, 301, 303]]) {
      const head = `Closes ${order.map((n) => `#${n}`).join(", closes ")}`;
      expect(checkAcceptance([head, "", ...full].join("\n"), lookup).ok, `order ${order.join(",")}`).toBe(true);
      for (const drop of ["ACCEPTANCE #301.2", "ACCEPTANCE #302.3", "ACCEPTANCE #303.3"]) {
        expect(checkAcceptance([head, "", ...full.filter((l) => !l.startsWith(drop))].join("\n"), lookup).ok, `order ${order.join(",")} without ${drop}`).toBe(false);
      }
    }
  });
});
