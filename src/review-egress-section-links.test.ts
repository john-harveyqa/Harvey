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

// GitLab #4017. Anchor spellings that are told from a credential value by their shape alone.
const ALLOWED: [string, string][] = [
  ["a dotted section number", "section-10.12"],
  ["a dotted number alone", "10.12"],
  ["a three-part dotted number", "4.2.1-limits"],
  ["a short number alone", "7"],
  ["a section that opens with a number", "1-install"],
  ["a section that opens with a long number", "2026-changes"],
  ["a listed name with digits", "oauth2-flow"],
  ["several listed names with digits", "sha256-and-utf8-on-ipv6"],
  ["a numbered step", "step3"],
  ["a version marker", "v2"],
  ["a full version marker", "release-v1.4.0-notes"],
  ["a double hyphen", "build--and--test"],
  ["a triple hyphen", "setup---linux"],
  ["a column range", "L12C5-L20C9"],
  ["a review comment in the files view", "r1234567890"],
  ["a commit comment", "commitcomment-4567890123"],
  ["a diff discussion", "discussion-diff-4567890123R45"],
];

// Refused by decision: each is also how a credential value is spelled.
const KEPT: [string, string][] = [
  ["a camelCase name", "createServer"],
  ["a word joined to digits", "hunter2"],
  ["a word and a year", "Summer2024"],
  ["digits inside a word", "pass4word-reset"],
  ["a percent-encoded name", "caf%C3%A9"],
  ["a number of four digits alone", "4815"],
  ["two numbers side by side", "key-4815-1623"],
  ["two numbers either side of a double hyphen", "key-4815--1623"],
  ["a dotted number beside a number", "10.12-1623"],
  ["a version beside a number", "v2-1623"],
  ["a long dotted run", "48.15.16.23.42"],
  ["a long run of digits", "4815162342"],
  ["a short review comment id", "r48151"],
];

const BESIDE = (anchor: string, text: string): string[] => [
  `${PAGE}#${anchor} then ${text}`,
  `${text} then ${PAGE}#${anchor}`,
  `${PAGE}#${anchor}: ${text}`,
  `${PAGE}#${anchor}=${text}`,
  `"${PAGE}#${anchor}": "${text}"`,
  `${PAGE}#${anchor}-${text}`,
  `${PAGE}#${anchor}--${text}`,
  `${PAGE}#${anchor}.${text}`,
];
const refused = (body: string): boolean => { try { publishable([{ id: "p", body }], []); return false; } catch { return true; } };

describe("an anchor told from a value by its shape (GitLab #4017)", () => {
  it.each(ALLOWED)("posts %s, #%s, unchanged, alone and beside others", (_name, anchor) => {
    for (const summary of [`see ${PAGE}#${anchor} for this`, `see ${PAGE}#history, (${PAGE}#${anchor}) and ${PAGE}#L3.`, `see ${PAGE}#${anchor} and ${PAGE}#history`]) {
      expect(refusalOf(verdict({ summary })), summary).toBe("");
    }
  });

  it("posts every allowed anchor in one text, in either order", () => {
    const links = ALLOWED.map(([, anchor]) => `${PAGE}#${anchor}`);
    for (const order of [links, [...links].reverse()]) expect(refusalOf(verdict({ summary: order.join(" "), notes: order }))).toBe("");
  });

  it.each(ALLOWED)("still refuses %s when a colon or an equals sign and a value follow", (_name, anchor) => {
    for (const text of [`"${PAGE}#${anchor}": ${LETTERS_ONLY}`, `${PAGE}#${anchor} = ${LETTERS_ONLY}`, `${PAGE}#${anchor}: ${LETTERS_ONLY}`]) {
      const said = refusalOf(verdict({ summary: text }));
      expect(said, text).toMatch(/refusing to publish/);
      expect(said, text).not.toContain(LETTERS_ONLY);
    }
  });

  it.each(KEPT)("keeps %s, #%s, refused and says to drop the fragment", (_name, anchor) => {
    const said = refusalOf(verdict({ summary: `see ${PAGE}#${anchor} for this` }));
    expect(said).toContain("drop the fragment from the link");
  });

  it("says to drop the fragment for a section link followed by a colon, which stays refused", () => {
    expect(refusalOf(verdict({ summary: `see ${PAGE}#history: the rule says` }))).toContain("drop the fragment from the link");
  });

  it("does not say it when the refused text is no fragment", () => {
    const said = refusalOf(verdict({ summary: `the key is ${VENDOR}` }));
    expect(said).toMatch(/refusing to publish/);
    expect(said).not.toContain("drop the fragment");
  });

  // Each value on its own as the anchor, and beside each allowed anchor.
  const VALUES: [string, string][] = [
    ["a mixed random run", MIXED],
    ["a provider key", VENDOR],
    ["a letter and digit password", WORD_PASSWORD],
    ["a password ending in digits", "sunshine" + "99"],
    ["a base64 run", "QUJDREVGR0hJSktMTU5PUFFS" + "U1RVVldYWVo0"],
    ["a hex key", "9f86d081884c7d659a2feaa0c55ad015".repeat(2)],
    ["a signed token", "eyJ" + "hbGciOiJub25lIn0.eyJhIjoiYmNkZWZnIn0.c2lnbmF0dXJlMTI"],
    ["a percent-encoded value", "pass%20word"],
    ["digit groups", "4815-1623-4108"],
  ];
  it.each(VALUES)("refuses %s as the anchor itself", (_name, value) => {
    expect(refused(`see ${PAGE}#${value}`)).toBe(true);
  });
  it.each(VALUES)("refuses %s joined into any allowed anchor", (_name, value) => {
    for (const [, anchor] of ALLOWED) for (const url of [`${PAGE}#${anchor}-${value}`, `${PAGE}#${value}-${anchor}`, `${PAGE}#${anchor}#${value}`]) {
      expect(refused(`see ${url}`), url.slice(0, PAGE.length + anchor.length + 1)).toBe(true);
    }
  });
  // Where the value alone is refused as text, it is refused with any allowed anchor beside it.
  it.each(VALUES)("refuses %s beside an allowed anchor wherever the same words are refused without the link", (_name, value) => {
    for (const [, anchor] of ALLOWED) {
      const plain = BESIDE("", value).map((t) => t.replaceAll(`${PAGE}#`, "page "));
      BESIDE(anchor, value).forEach((body, i) => { if (refused(plain[i]!)) expect(refused(body), `${anchor} shape ${i}`).toBe(true); });
    }
  });
});

describe("a refused review thread names the field (GitLab #4017)", () => {
  const api: GhApi = { graphql: (document) => (document === "threads" ? { repository: { pullRequest: { reviewThreads: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [] } } } } : {}) };
  const saidFor = (verdictFile: Record<string, unknown>): string => {
    try { postFindingsGithub(api, REPO, 9, parseVerdict({ mr: 9, pass: "defect", ...verdictFile }), true, []); return ""; } catch (e) { return (e as Error).message; }
  };
  const finding = (id: string, over: Record<string, unknown>): Record<string, unknown> => ({ id, class: "c", severity: "important", why: "fine", ...over });
  const bad = `token = ${MIXED}`;

  it.each<[string, Record<string, unknown>, string]>([
    ["class", { class: bad }, "class"],
    ["why", { why: bad }, "why"],
    ["fix", { fix: bad }, "fix"],
    ["confirmation", { confirmation: bad }, "confirmation"],
    ["instances", { instances: [{ file: `a/${VENDOR}`, line: 1 }] }, "instances"],
  ])("names %s", (_name, over, field) => {
    const said = saidFor({ findings: [finding("9-R1-1", {}), finding("9-R1-2", over)] });
    expect(said).toContain(`field findings[1].${field} of 9-R1-2 holds the refused text`);
    expect(said).not.toContain("9-R1-1");
    expect(said).not.toContain(MIXED);
    expect(said).not.toContain(VENDOR);
  });

  it("names every refused field of every finding, keeping the index of the verdict file", () => {
    const said = saidFor({ findings: [finding("9-R1-1", { severity: "pre-existing", why: bad }), finding("9-R1-2", { why: bad, fix: bad }), finding("9-R1-3", { fix: bad })] });
    expect(said).toContain("field findings[1].why, field findings[1].fix of 9-R1-2 holds");
    expect(said).toContain("field findings[2].fix of 9-R1-3 holds");
  });

  it("names a concern and a criterion's evidence in an acceptance verdict", () => {
    const said = saidFor({ blocking_concerns: ["fine", bad], issues: [{ number: 1, criteria: [{ index: 1, verdict: "unmet", text: "t", evidence: bad }] }] });
    expect(said).toContain("field blocking_concerns[1] of ");
    expect(said).toContain("field issues[0].criteria[0].evidence of ");
  });

  it("says so when no field is refused on its own", () => {
    // The name ends one field and its value opens the next.
    const said = saidFor({ findings: [finding("9-R1-1", { why: "password:", fix: undefined, instances: [{ file: LETTERS_ONLY, line: 1 }] })] });
    expect(said).toContain("no field of 9-R1-1 is refused on its own");
  });
});

// 527-S1-1: a login value that holds a number sign, in an address whose host is cut off, reads as a page anchor.
const LOGIN = "https://admin:" + LETTERS_ONLY;
const CUT_OFF: [string, (tail: string) => string][] = [
  ["the host cut off", (tail) => `${LOGIN}#${tail} is what it printed`],
  ["ended with three dots", (tail) => `${LOGIN}#${tail}... was logged`],
  ["closed with a backtick", (tail) => `\`${LOGIN}#${tail}\` was logged`],
  ["closed with a bracket", (tail) => `(${LOGIN}#${tail}) was logged`],
  ["closed with a square bracket", (tail) => `[${LOGIN}#${tail}] was logged`],
  ["a line break before the at sign", (tail) => `${LOGIN}#${tail}\n@db.example.com`],
  ["digits and a slash in the value", (tail) => `https://admin:12/${LETTERS_ONLY}#${tail} was logged`],
  ["behind another address", (tail) => `${PAGE},${LOGIN}#${tail} was logged`],
  ["behind another address and a slash", (tail) => `${PAGE},${LOGIN}/x#${tail} was logged`],
  ["a value holding a scheme separator", (tail) => `${LOGIN}://zz#${tail} was logged`],
];
const EVERY_ANCHOR = [...ALLOWED.map(([, anchor]) => anchor), ...SECTIONS];
const threadsApi: GhApi = { graphql: (document) => (document === "threads" ? { repository: { pullRequest: { reviewThreads: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [] } } } } : {}) };
const PATHS: [string, (body: string) => void][] = [
  ["a verdict", (body) => { postVerdict(memory().api, REPO, 7, verdict({ summary: body }), []); }],
  ["a review thread", (body) => { postFindingsGithub(threadsApi, REPO, 9, parseVerdict({ mr: 9, pass: "defect", findings: [{ id: "9-R1-1", class: "c", severity: "important", why: body }] }), true, []); }],
  ["a handoff", (body) => { postHandoff(memory().api, REPO, 7, `HANDOFF 2026-12-31 A\n${body}`, []); }],
];

describe("a login value holding a number sign, in an address with its host cut off (527-S1-1)", () => {
  it.each(CUT_OFF)("is refused for every allowed anchor: %s", (_name, shape) => {
    for (const anchor of EVERY_ANCHOR) expect(refused(shape(anchor)), anchor).toBe(true);
  });
  it.each(PATHS)("is refused when posting %s", (_name, post) => {
    for (const [, shape] of CUT_OFF) for (const tail of ["7", "12", "v2", "1-install", "history"]) expect(() => post(shape(tail)), shape(tail)).toThrow(/refusing to publish/);
  });
});

// Which hosts a section link may have. A port needs a slash and a dotted, local or bracketed host.
describe("the host of a section link (527-S1-1)", () => {
  it.each([
    "https://docs.example.com/guide", "https://docs.example.com", "https://docs.example.com/", "http://localhost", "http://localhost/guide",
    "http://localhost:3000/guide", "http://127.0.0.1/guide", "http://127.0.0.1:8080/guide", "http://10.0.0.5", "http://[::1]:3000/guide",
    "https://docs.example.com:8443/guide", "http://intranet/guide", "http://intranet",
  ])("posts a section of %s", (url) => {
    expect(refused(`see ${url}#adding-a-test for this`)).toBe(false);
  });
  it.each([
    ["a port with no slash behind it", "https://docs.example.com:8443"],
    ["a local port with no slash behind it", "http://localhost:3000"],
    ["a one-word host with a port", "http://devbox:3000/guide"],
    ["a port of six digits", "https://docs.example.com:844312/guide"],
    ["a user name before the host", "https://git@docs.example.com/guide"],
    ["an underscore in the host", "https://my_host.example.com/guide"],
  ])("refuses a section behind %s", (_name, url) => {
    expect(refused(`see ${url}#adding-a-test for this`)).toBe(true);
  });
});

// 527-S2-1: a login value joined on after an address is in the same unbroken run as the address.
const SITE = "https://docs.example.com/login";
const JOINED_ON: [string, (tail: string) => string][] = [
  ["a comma-separated export line", (tail) => `${SITE},admin,${LETTERS_ONLY}#${tail}`],
  ["a quoted export line", (tail) => `"${SITE}","admin","${LETTERS_ONLY}#${tail}"`],
  ["cells joined by semicolons", (tail) => `${SITE};admin;${LETTERS_ONLY}#${tail}`],
  ["cells joined by colons", (tail) => `${SITE}:admin:${LETTERS_ONLY}#${tail}`],
  ["one-line JSON", (tail) => `{"site":"${SITE}","note":"${LETTERS_ONLY}#${tail}"}`],
  ["cells joined by pipes", (tail) => `${SITE}|admin|${LETTERS_ONLY}#${tail}`],
  ["an equals sign", (tail) => `${SITE}=${LETTERS_ONLY}#${tail}`],
  ["an ampersand", (tail) => `${SITE}&${LETTERS_ONLY}#${tail}`],
  ["a bracket", (tail) => `${SITE}[${LETTERS_ONLY}#${tail}]`],
  ["text joined to a Markdown link", (tail) => `[site](${SITE}),admin,${LETTERS_ONLY}#${tail}`],
  ["a value straight after a Markdown link", (tail) => `[site](${SITE})${LETTERS_ONLY}#${tail}`],
  ["a value in front of the address", (tail) => `admin,${LETTERS_ONLY},${SITE}#${tail}`],
  ["the middle one of three addresses", (tail) => `${SITE},https://admin:${LETTERS_ONLY},${SITE}#${tail}`],
  ["a middle value holding a scheme separator", (tail) => `${SITE},https://admin:${LETTERS_ONLY}://zz.example.com/y#${tail}`],
];

describe("a login value joined on after an address (527-S2-1)", () => {
  it.each(JOINED_ON)("is refused for every allowed anchor: %s", (_name, shape) => {
    for (const anchor of EVERY_ANCHOR) expect(refused(shape(anchor)), anchor).toBe(true);
  });
  it.each(PATHS)("is refused when posting %s", (_name, post) => {
    for (const [, shape] of JOINED_ON) for (const anchor of EVERY_ANCHOR) expect(() => post(shape(anchor)), shape(anchor)).toThrow(/refusing to publish/);
  });
});

describe("an ordinary link still posts (527-S2-1)", () => {
  it.each([
    ["a scoped package page", "https://www.npmjs.com/package/@scope/name#readme"],
    ["a line range", "https://github.com/owner/repo/blob/main/src/a.ts#L3-L9"],
    ["a local port and a slash", "http://localhost:3000/guide#adding-a-test"],
    ["a percent-encoded path", "https://docs.example.com/a%20guide/x#history"],
    ["a tilde and a plus in the path", "https://docs.example.com/~team/c++_notes#history"],
    ["a Markdown link whose text has spaces", "[read the guide](https://docs.example.com/guide#history)."],
    ["a Markdown link with code as its text", "[`run`](https://docs.example.com/guide#history),"],
    ["a Markdown image", "![x](https://docs.example.com/guide#history)"],
    ["a link in brackets and bold", "**(https://docs.example.com/guide#history)**"],
  ])("posts %s", (_name, link) => {
    for (const [, post] of PATHS) expect(() => post(`see ${link} for this`)).not.toThrow();
  });
  it.each([
    ["a colon in the path", "https://docs.example.com/wiki/Special:Search#history"],
    ["brackets in the path", "https://docs.example.com/wiki/A_(letter)#history"],
    ["a label joined to the front", "url=https://docs.example.com/guide#history"],
  ])("refuses %s, which is not told from a joined value", (_name, link) => {
    expect(refused(`see ${link} for this`)).toBe(true);
  });
});

// 527-R3-1: the usual way of citing code is a link whose text is a path, a path and line, or a pull request number.
const BLOB = "https://github.com/owner/repo/blob/main/src/a.ts";
describe("a link behind a Markdown link text (527-R3-1)", () => {
  it.each([
    ["a path", `[src/scan/a.ts](${BLOB}#L12)`],
    ["a path and line", `[src/scan/a.ts:12](${BLOB}#L12-L20)`],
    ["a pull request number", "[#527](https://github.com/owner/repo/pull/527#issuecomment-4567890123)"],
    ["a quoted name and a call", `["run(a)"](${BLOB}#adding-a-test)`],
  ])("posts %s as the link text", (_name, link) => {
    for (const [, post] of PATHS) expect(() => post(`see ${link} for this`)).not.toThrow();
  });

  it.each([...JOINED_ON, ...CUT_OFF])("keeps refusing %s behind a link text", (_name, shape) => {
    for (const anchor of EVERY_ANCHOR) for (const text of [`[the-guide](${shape(anchor)}`, `[src/a.ts:12](${shape(anchor)}`]) expect(refused(text), text).toBe(true);
  });

  it.each(PATHS)("keeps refusing them behind a link text when posting %s", (_name, post) => {
    for (const [, shape] of [...JOINED_ON, ...CUT_OFF]) for (const tail of ["12", "history"]) expect(() => post(`[src/a.ts](${shape(tail)}`), shape(tail)).toThrow(/refusing to publish/);
  });

  // A value as the link text stays with the rules that read it, whatever the address's fragment.
  it.each<[string, string]>([
    ["a provider key", VENDOR],
    ["a named value", `token = ${MIXED}`],
    ["a cut-off login address", `${LOGIN}#12`],
    ["a login address and a second bracket pair", `a](b)[${LOGIN}#12`],
  ])("refuses %s as the link text in front of an allowed fragment", (_name, text) => {
    for (const anchor of EVERY_ANCHOR) expect(refused(`[${text}](${PAGE}#${anchor})`), anchor).toBe(true);
  });

  it("judges the whole run where two link openings stand in front of the address", () => {
    for (const anchor of EVERY_ANCHOR) expect(refused(`[a](b)[c](${PAGE}#${anchor})`), anchor).toBe(true);
    for (const anchor of EVERY_ANCHOR) expect(refused(`[${LETTERS_ONLY}](b),[c](${PAGE}#${anchor})`), anchor).toBe(true);
  });

  // The cap on those marks, seen where the whole run is judged: a link whose address stands in angle brackets.
  it("reads at most twenty opening marks in front of a link's text", () => {
    const link = (marks: number): string => `${"_".repeat(marks)}[x](<${PAGE}#history>)`;
    expect(refused(link(20))).toBe(false);
    expect(refused(link(21))).toBe(true);
  });
});
