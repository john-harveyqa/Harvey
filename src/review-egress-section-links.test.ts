import { describe, expect, it, vi } from "vitest";
import { sectionLinksAsWords } from "./review-egress-prose.js";
import { postFindingsGithub, publishable, resolveFindingGithub, type GhApi } from "./review-threads-github.js";
import { parseVerdict } from "./review-threads.js";
import { fetchVerdict, postGate, postHandoff, postVerdict, type CommentsApi, type PrComment } from "./review-verdicts.js";

// GitLab #3976. A link to a section of a page was refused with no rule named: the shared redactor writes the `#` it
// redacts after as `?`, and the publish check could not line its output up. Every value here is made up and built
// from pieces, so this file holds no credential-shaped literal.

const REPO = { owner: "john-harveyqa", name: "Harvey" };
const HEAD = "e49634d667cfe3637a0d84a5b5a868f769b24efe";
const PAGE = "https://docs.example.com/guide";
const MIXED = "Zq8xY2wV" + "4uT6sR0p";
const VENDOR = "gh" + "p_" + "A1b2".repeat(9);
const WORD_PASSWORD = "hunter2" + "horse";
const verdict = (over: Record<string, unknown>): Record<string, unknown> => ({ pass: "security", mode: "review", reviewed_head_sha: HEAD, verdict: "clean", ...over });

function memory(): { api: CommentsApi; comments: PrComment[] } {
  const comments: PrComment[] = [];
  return { comments, api: { list: () => comments, post: (_repo, _pr, body) => { comments.push({ body, authorAssociation: "OWNER", login: "john-harveyqa", edited: false }); } } };
}
const refusalOf = (value: Record<string, unknown>, held: string[] = []): string => {
  const { api, comments } = memory();
  let said = "";
  try { postVerdict(api, REPO, 7, value, held); } catch (e) { said = (e as Error).message; }
  expect(comments, said).toHaveLength(said ? 0 : 1);
  return said;
};

const SECTIONS = [
  "adding-a-test", "Adding_a_test", "history", "step-2-and-on", "L12", "L12-L34",
  "issuecomment-4567890123", "pullrequestreview-4567890123", "discussion_r4567890123", "note_4567890123",
];

describe("a link to a section of a page (criterion 1)", () => {
  it.each(SECTIONS)("posts a verdict whose link ends in #%s, unchanged", (section) => {
    const summary = `the rule is at ${PAGE}#${section} for this`;
    const value = verdict({ summary });
    const { api } = memory();
    postVerdict(api, REPO, 7, value, []);
    expect(JSON.parse(fetchVerdict(api, REPO, 7, { pass: "security", head: HEAD }).json)).toEqual(value);
  });

  it("posts several of them in one field and across fields, in either order, inside quotes, brackets and marks", () => {
    const links = [`${PAGE}#one-section`, `(${PAGE}#two-section)`, `[x](${PAGE}#L3-L9).`, `<${PAGE}#history>,`, `**${PAGE}#history**`];
    for (const order of [links, [...links].reverse()]) {
      expect(refusalOf(verdict({ summary: order.join(" "), notes: order, last: `see \`${PAGE}#history\`` }))).toBe("");
    }
  });
});

const CARRIES: [string, string][] = [
  ["a token in an OAuth fragment", `${PAGE}#access_token=${MIXED}`],
  ["a provider key as the fragment", `${PAGE}#${VENDOR}`],
  ["a mixed random run as the fragment", `${PAGE}#${MIXED}`],
  ["a mixed random run behind a section word", `${PAGE}#section-${MIXED}`],
  ["a password in the fragment", `${PAGE}#password=${WORD_PASSWORD}`],
  ["a letter and digit word as the fragment", `${PAGE}#${WORD_PASSWORD}`],
  ["digit groups as the fragment", `${PAGE}#key-4815-1623`],
  ["a percent-encoded fragment", `${PAGE}#pass%20word`],
  ["a route inside the fragment", `${PAGE}#/reset/${MIXED}`],
  ["a token in the query", `${PAGE}?token=${MIXED}`],
  ["a query in front of a section", `${PAGE}?token=${MIXED}#history`],
  ["a password holding a number sign before the host", `https://admin:abc#history@db.example.com/x`],
  ["a second link with a value, joined by a comma", `${PAGE}#history,${PAGE}?token=${MIXED}`],
  ["a section name that runs on past the limit", `${PAGE}#${"long-".repeat(30)}end`],
];

describe("a fragment or a query that holds a value (criterion 3)", () => {
  it.each(CARRIES)("refuses %s, naming the rule and never the value", (_name, url) => {
    const clean = `${PAGE}#adding-a-test`;
    for (const summary of [`see ${url} now`, `see ${clean} and ${url}`, `see ${url} and ${clean}`]) {
      const said = refusalOf(verdict({ summary }));
      expect(said, summary).toMatch(/refusing to publish/);
      expect(said, summary).toMatch(/credential|vendor key prefix|base64 run/);
      for (const value of [MIXED, VENDOR, WORD_PASSWORD]) expect(said, summary).not.toContain(value);
    }
  });

  // A section's words are read as ordinary words: each of these plain spellings is refused, and so is the linked one.
  it.each([
    `#password ${MIXED}`, `#pwd: ${WORD_PASSWORD}`, `#pwd = ${WORD_PASSWORD}`, `#token: ${WORD_PASSWORD}`, `#history password = ${WORD_PASSWORD}`, `#history token:\n${MIXED}`,
  ])("refuses the words after %j as it refuses them without the link", (tail) => {
    const refused = (body: string): boolean => { try { publishable([{ id: "p", body }], []); return false; } catch { return true; } };
    expect(refused(`see ${tail.slice(1)}`), "the plain spelling").toBe(true);
    expect(refused(`see ${PAGE}${tail}`), "the linked spelling").toBe(true);
  });

  it("refuses a held value spelled like a section name, and one that holds the number sign", () => {
    for (const held of ["correct-horse-battery-staple", `${PAGE}#history`]) {
      const said = refusalOf(verdict({ summary: `see ${PAGE}#correct-horse-battery-staple or ${PAGE}#history` }), [held]);
      expect(said, held).toMatch(/refusing to publish/);
      expect(said, held).not.toContain(held);
    }
  });
});

// 487-S1-1: the link is itself the name in a name and value, so its section is not excused.
const NAMES = ["credentials", "auth", "service_role", "authorization", "private_key"];
const LETTERS_ONLY = "hunter" + "horse";
const SIGNS = [":", "=", "+=", "?=", "||=", "??=", "&&=", "=>", ":=", "\uFF1A", "\uFF1D", "\u2236"];
// What may stand between the section and the sign: the closing mark of the link, with its opening mark.
const AROUND: [string, string][] = [['"', '"'], ["'", "'"], ["`", "`"], ['config["', '"]'], ["(", ")"], ["[", "]"], ['\\"', '\\"'], ["\u201C", "\u201D"], ["", ""], ["**", "**"], ['"', '",']];

describe("a link followed by a colon or an equals sign (487-S1-1)", () => {
  it.each(NAMES)("refuses a value after a link whose section is %s, in a summary and in a finding", (name) => {
    for (const [open, close] of AROUND) for (const sign of [":", "="]) for (const gap of ["", " ", "\n"]) {
      const text = `${open}${PAGE}#${name}${close}${gap}${sign} ${LETTERS_ONLY}`;
      for (const value of [verdict({ summary: text }), verdict({ findings: [{ why: text }] })]) {
        const said = refusalOf(value);
        expect(said, text).toMatch(/refusing to publish/);
        expect(said, text).not.toContain(LETTERS_ONLY);
      }
    }
  });

  it.each(SIGNS)("refuses it for %j, whatever the section is called, alone or after an ordinary link", (sign) => {
    for (const name of ["auth", "history", "L12"]) for (const quote of ['"', "'"]) {
      const hit = `${quote}${PAGE}#${name}${quote} ${sign} ${quote}${LETTERS_ONLY}${quote}`;
      for (const text of [hit, `see ${PAGE}#history and ${hit}`, `${hit} and see ${PAGE}#history`]) {
        expect(() => publishable([{ id: "p", body: text }], []), text).toThrow(/refusing to publish/);
      }
    }
  });

  it("still posts a link followed by words, a comma or a value with no sign, and one quoted as a field value", () => {
    const summary = `"${PAGE}#auth", then (${PAGE}#credentials) says so; see ${PAGE}#history - it is short.`;
    expect(refusalOf(verdict({ summary, where: `${PAGE}#authorization`, links: [`${PAGE}#auth`, `${PAGE}#history`] }))).toBe("");
  });
});

describe("a link to a section of a page on the other post paths", () => {
  const link = `the rule is at ${PAGE}#adding-a-test for this`;

  it("posts it in a gate summary and in a handoff", () => {
    const gate = memory();
    postGate(gate.api, REPO, 7, { head_sha: HEAD, ok: false, missing: [link] }, []);
    expect(gate.comments[0]!.body).toContain(link);
    const handoff = memory();
    postHandoff(handoff.api, REPO, 7, `HANDOFF 2026-12-29 A\n${link}`, []);
    expect(handoff.comments[0]!.body).toBe(`HANDOFF 2026-12-29 A\n${link}`);
  });

  it("posts it in a review thread and in the reply that resolves it", () => {
    const sent: string[] = [];
    let threads: unknown[] = [];
    const api: GhApi = {
      graphql(document, variables) {
        if (document === "threads") return { repository: { pullRequest: { reviewThreads: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: threads } } } };
        if (document === "files") return { repository: { pullRequest: { id: "PR", reviews: { totalCount: 0 }, files: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [{ path: "a.ts" }] } } } };
        if (typeof variables.body === "string") sent.push(variables.body);
        return document === "openReview" ? { addPullRequestReview: { pullRequestReview: { id: "R" } } } : {};
      },
    };
    postFindingsGithub(api, REPO, 9, parseVerdict({ mr: 9, pass: "defect", findings: [{ id: "9-R1-1", class: "c", severity: "important", why: link }] }), false, []);
    expect(sent[0]).toContain(link);
    threads = [{ id: "T", isResolved: false, comments: { totalCount: 1, nodes: [{ body: sent[0], createdAt: "2026-12-29T00:00:00Z", viewerDidAuthor: true, authorAssociation: "OWNER", pullRequestReview: { state: "COMMENTED" } }] } }];
    resolveFindingGithub(api, REPO, 9, "9-R1-1", "wrong", link, []);
    expect(sent[1]).toBe(`Resolution: wrong ${link}`);
  });
});

// A quoted `[REDACTED]` marker touching a token leaves the redactor's output readable two ways.
describe("a redaction that cannot be lined up with the original (criterion 2)", () => {
  const unlined = `quoted: [REDACTED]${VENDOR}`;
  const rule = "redaction that could not be located: excerpt withheld: the redacted text could not be lined up with the original";

  it.each<[string, Record<string, unknown>, string]>([
    ["a top-level field", { summary: unlined }, "field summary:"],
    ["a field inside a list", { findings: [{ detail: "fine" }, { detail: unlined }] }, "field findings[1].detail:"],
    ["an item of a list", { notes: ["fine", unlined] }, "field notes[1]:"],
    ["a key", { detail: { [unlined]: "x" } }, "a key in field detail:"],
  ])("names the rule and the field for %s", (_name, over, field) => {
    const said = refusalOf(verdict(over));
    expect(said).toContain(`REVIEW VERDICT security ${HEAD} review, ${field}`);
    expect(said).toContain(rule);
    expect(said).not.toContain(VENDOR);
  });

  it("does not repeat a refused key in the name of the field under it", () => {
    const said = refusalOf(verdict({ detail: { [`see ${PAGE}?token=${MIXED}`]: unlined } }));
    expect(said).toContain("field detail.(key 1):");
    expect(said).not.toContain(MIXED);
  });
});

describe("how much the section reading reads", () => {
  it("looks at each run a fixed number of times, however many links the run holds", () => {
    const calls = (text: string): number => {
      const exec = vi.spyOn(RegExp.prototype, "exec");
      try { sectionLinksAsWords(text); return exec.mock.calls.length; } finally { exec.mockRestore(); }
    };
    const one = calls(`${PAGE}#history`);
    expect(one).toBeGreaterThan(0);
    expect(calls(`${"http://".repeat(2000)}#history`)).toBeLessThanOrEqual(one + 2);
    expect(calls(`${PAGE}#${"a-".repeat(5000)}`)).toBeLessThanOrEqual(one);
  });
});
