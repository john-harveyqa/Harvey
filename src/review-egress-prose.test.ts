import { describe, expect, it } from "vitest";
import { isCapitalIdentifier } from "./review-egress-prose.js";
import { parseVerdict } from "./review-threads.js";
import { postFindingsGithub, publishable, resolveFindingGithub, type GhApi } from "./review-threads-github.js";
import { fetchVerdict, postHandoff, postVerdict, type CommentsApi, type PrComment } from "./review-verdicts.js";

// GitLab #3355. Six reviewer verdicts with no credential in them were refused and reworded by hand.
// Each excused shape below sits beside the neighbouring shape that does carry a value. Every value is
// made up and built from pieces, so this file holds no credential-shaped literal.

const REPO = { owner: "john-harveyqa", name: "Harvey" };
const HEAD = "e49634d667cfe3637a0d84a5b5a868f769b24efe";
const AUTH = "Author" + "ization";
const PASS = "pa" + "ss";
const TOKEN = "Zq8xY2wV" + "4uT6sR0p";
const verdict = (summary: string): Record<string, unknown> => ({ pass: "defect", mode: "review", reviewed_head_sha: HEAD, verdict: "clean", summary });

function memory(): { api: CommentsApi; comments: PrComment[] } {
  const comments: PrComment[] = [];
  return { comments, api: { list: () => comments, post: (_repo, _pr, body) => { comments.push({ body, authorAssociation: "OWNER", login: "john-harveyqa", edited: false }); } } };
}
const post = (summary: string, held: string[] = []): { readBack: unknown; rewritten: string[] } => {
  const { api } = memory();
  const { rewritten } = postVerdict(api, REPO, 7, verdict(summary), held);
  return { readBack: (JSON.parse(fetchVerdict(api, REPO, 7, { pass: "defect", head: HEAD }).json) as { summary: string }).summary, rewritten };
};

const ROW_A = "P-SECRET-ROUTE-CONFIG-NUXT-SERVER-NOCONFIG-LOW";
const ROW_B = "M7CODE-N-AWAIT-TOOLING-UNREACHABLE";

const HARMLESS: [string, string][] = [
  ["a request header with a scheme and a placeholder", `the probe sent \`${AUTH}: Bearer <token>\` to the route`],
  ["a bare header line with a placeholder", `${AUTH}: Basic <credentials>`],
  ["a header whose placeholder is several words", "the guard reads '" + AUTH + ": Token <your-api-key>'"],
  ["a query parameter name and an equals sign, then what it is", "the ?token= parameter is printed by position"],
  ["a query parameter name and an equals sign in brackets", "an empty value (?api_key=) is accepted"],
  ["a query parameter with the next parameter after it", "it recorded /reset?token=&next=home"],
  ["a list of kinds of secret after the word", "it reads secret prefixes, JWT, PEM and so on"],
  ["a list of kinds of secret after a colon", "it names each secret: prefixes, JWT, PEM and so on"],
  ["a quoted sentence after a review pass and a colon", `the first ${PASS}: "every criterion is met and the tests fail when reverted"`],
  ["the phrase secret redaction rule", "no secret redaction rule changed"],
  ["long answer-key row ids", `rows ${ROW_A} and ${ROW_B} are dark`],
  // Several shapes in one string, in both orders.
  ["all of them in one string", `\`${AUTH}: Bearer <token>\`, the ?token= parameter, secret redaction, ${ROW_A}`],
  ["all of them in one string, reversed", `${ROW_A}, secret redaction, the ?token= parameter, \`${AUTH}: Bearer <token>\``],
];

describe("harmless verdict prose posts unchanged", () => {
  it.each(HARMLESS)("%s", (_name, summary) => {
    expect(post(summary)).toEqual({ readBack: summary, rewritten: [] });
  });
});

const REFUSED: [string, string][] = [
  ["a header with a real-looking token", `the probe sent \`${AUTH}: Bearer ${TOKEN}\` to the route`],
  ["a header with a value in placeholder brackets", `\`${AUTH}: Bearer <${TOKEN}>\``],
  ["a header placeholder with a value after it", `${AUTH}: Bearer <token> ${TOKEN}`],
  ["a header placeholder with a word after it", `${AUTH}: Bearer <key> sunshine99`],
  ["a header placeholder with an indented line after it", `${AUTH}: Bearer <token>\n  ${TOKEN}`],
  ["a placeholder after a name with no scheme word", "`X-Api-Key: <your-api-key>`"],
  ["a placeholder beside a second header with a value", `\`${AUTH}: Bearer <token>\` then \`X-Api-Key: ${TOKEN}\``],
  ["a query parameter with a real-looking value", `GET /reset?token=${TOKEN} was logged`],
  ["a query parameter whose value follows a space", `GET /reset?token= ${TOKEN}`],
  ["a query parameter with a quoted value", `?token="${TOKEN}" was logged`],
  ["a value after a parameter and an ampersand", `/reset?token=&${TOKEN}`],
  ["a value after a listed word and a colon", `secret redaction: ${TOKEN}`],
  ["a value after the credential word itself", `the secret ${TOKEN} leaked`],
  ["a review pass followed by one value", `the first ${PASS}: "${TOKEN}"`],
  ["a configured pass holding a passphrase", `auth: { ${PASS}: "correct horse battery staple of mine" }`],
  ["a passphrase with no sentence after a review pass", `the first ${PASS}: "correct horse battery staple"`],
  ["a base64 run of 32", "printed " + "QUJDREVGR0hJSktMTU5PUFFS" + "U1RVVldYWVo0"],
  ["a base64url run with hyphens and mixed case", "printed " + "qTz9-Lm4X-vB7n-Kp2s" + "-Wd8r-Hf3j-Yc6g"],
  ["capitals and digits grouped as a key code", "printed " + "AB3DE-F7GH2-JK9LM-NP4QR-ST6UV-WX8YZ"],
  // The name in front of a placeholder is still read: it may itself be the key.
  ["a base64 run used as the name", "QUJDREVGR0hJSktMTU5PUFFS" + "U1RVVldYWVo0: <token>"],
  ["a provider key used as the name", "ghp_" + "abcdefghijklmnop: <token>"],
  ["a JWT used as the name", "eyJ" + "hbGciOiJub25lIn0.eyJhIjoiYmNkZWZnIn0.c2lnbmF0dXJlMTI: <token>"],
  ["a hex key used as the name", "0123456789abcdef".repeat(4) + "=<token>"],
  ["a provider key inside a quoted review sentence", `the first ${PASS}: "the key is ${"sk-" + "abcdefghijklmnop"} and no more"`],
  ["a PEM marker", "it prints -----BEGIN " + "PRIVATE KEY----- first"],
];

describe("the neighbouring shape that carries a value stays refused", () => {
  it.each(REFUSED)("%s", (_name, summary) => {
    const { api, comments } = memory();
    expect(() => postVerdict(api, REPO, 7, verdict(summary), [])).toThrow(/refusing to publish/);
    expect(comments).toHaveLength(0);
  });

  it("still refuses a held value written as an excused construct", () => {
    const held = "<your-api-key>";
    expect(() => post(`${AUTH}: Bearer ${held}`, [held])).toThrow(/refusing to publish/);
  });

  it("still refuses a construct split by an invisible character", () => {
    expect(() => post(`${AUTH}: Bearer <key>\u200b ${TOKEN}`)).toThrow(/refusing to publish/);
  });
});

describe("a capital identifier", () => {
  it.each([ROW_A, ROW_B, "M1TS-P-ROUTE-TREE-TOOLING-SEGMENT", "N-OWASP-NODE-HPP-ARRAY-NORMALIZED"])("is one: %s", (id) => {
    expect(isCapitalIdentifier(id)).toBe(true);
  });
  it.each(["AB3DE-F7GH2-JK9LM-NP4QR-ST6UV-WX8YZ", "QJZK-VXWP-MHTR-BNDG-LCFS", "P-Secret-Route-Config-Server", "P-SECRET_ROUTE-CONFIG", "A1B2C3D4E5F6-SECRET-ROUTE", "ROUTE-CONFIG"])("is not one: %s", (run) => {
    expect(isCapitalIdentifier(run)).toBe(false);
  });
});

describe("a recorded override for prose the check still refuses", () => {
  const prose = "token= is refused by name";
  const by = "A. Operator";
  const override = { by, phrases: [prose] };

  it("posts the reviewer's own bytes and records who released which words, outside the verdict block", () => {
    const { api, comments } = memory();
    expect(() => postVerdict(api, REPO, 7, verdict(prose), [])).toThrow(/refusing to publish/);
    postVerdict(api, REPO, 7, verdict(prose), [], override);
    expect(comments[0]!.body.split("\n")[2]).toBe(`EGRESS OVERRIDE by ${by}: the publish check was told this phrase is prose: ${JSON.stringify(prose)}`);
    expect(JSON.parse(fetchVerdict(api, REPO, 7, { pass: "defect", head: HEAD }).json)).toEqual(verdict(prose));
  });

  it("records nothing when no phrase was needed", () => {
    const { api, comments } = memory();
    postVerdict(api, REPO, 7, verdict("all clear"), [], override);
    expect(comments[0]!.body).not.toContain("EGRESS OVERRIDE");
  });

  it("releases only the named phrase: another refusal in the same verdict still stops the post", () => {
    expect(() => postVerdict(memory().api, REPO, 7, verdict(`${prose}\nX-Api-Key: ${TOKEN}`), [], override)).toThrow(/refusing to publish/);
  });

  it.each([
    ["names the key only, leaving the value", `the log held api_key = ${TOKEN}`, "api_key ="],
    ["names a word before a value the rule also hides", `password = fallback ?? "${TOKEN}"`, "password = fallback"],
    ["names part of another word", `secret = ${TOKEN}`, "secret ="],
  ])("does not release a value when the phrase %s", (_name, summary, phrase) => {
    expect(() => postVerdict(memory().api, REPO, 7, verdict(summary), [], { by, phrases: [phrase] })).toThrow(/refusing to publish/);
  });

  it.each([
    ["a mixed letter and digit value", `api_key = ${TOKEN}`],
    ["a provider key prefix", "token = " + "ghp_" + "abcdefghijklmnop"],
    ["a JWT", "token = " + "eyJ" + "hbGciOiJub25l.eyJhIjoiYiJ9.c2lnbmF0dXJl"],
    ["a PEM marker", "secret = -----BEGIN " + "PRIVATE KEY-----"],
  ])("cannot be given %s as a phrase, and does not print it", (_name, phrase) => {
    let message = "";
    try { postVerdict(memory().api, REPO, 7, verdict(phrase), [], { by, phrases: [phrase] }); } catch (e) { message = (e as Error).message; }
    expect(message).toMatch(/not prose/);
    expect(message).not.toContain(phrase);
  });

  it("is off for a whole text that holds a known key shape or a held value", () => {
    const vendor = "ghp_" + "abcdefghijklmnop";
    expect(() => postVerdict(memory().api, REPO, 7, verdict(`${prose}; saw ${vendor}`), [], override)).toThrow(/token|vendor/);
    const held = "held-value-of-mine";
    expect(() => postVerdict(memory().api, REPO, 7, verdict(`token= ${held}`), [held], { by, phrases: [`token= ${held}`] })).toThrow(/refusing to publish/);
  });

  it("does not post a local path or a key as the name of who invoked it", () => {
    for (const name of ["/Users/" + "someone/notes", "ghp_" + "abcdefghijklmnop"]) expect(() => postVerdict(memory().api, REPO, 7, verdict(prose), [], { by: name, phrases: [prose] }), name).toThrow(/local path|refusing to publish/);
  });

  it("needs a name for who invoked it", () => {
    expect(() => postVerdict(memory().api, REPO, 7, verdict(prose), [], { by: " ", phrases: [prose] })).toThrow(/names who invoked it/);
  });

  it("is recorded on a handoff too", () => {
    const { api, comments } = memory();
    postHandoff(api, REPO, 7, `HANDOFF 2026-12-23 A\n${prose}`, [], override);
    expect(comments[0]!.body).toBe(`HANDOFF 2026-12-23 A\n${prose}\n\nEGRESS OVERRIDE by ${by}: the publish check was told this phrase is prose: ${JSON.stringify(prose)}`);
  });

  it("reaches review threads and replies through the same check, recorded in each body it was used in", () => {
    const sent: string[] = [];
    const marker = "<!-- review-finding: 9-R1-1 -->";
    let threads: unknown[] = [];
    const api: GhApi = {
      graphql(document, variables) {
        if (document === "threads") return { repository: { pullRequest: { reviewThreads: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: threads } } } };
        if (document === "files") return { repository: { pullRequest: { id: "PR", reviews: { totalCount: 0 }, files: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [{ path: "a.ts" }] } } } };
        if (typeof variables.body === "string") sent.push(variables.body);
        return document === "openReview" ? { addPullRequestReview: { pullRequestReview: { id: "R" } } } : {};
      },
    };
    const findings = parseVerdict({ mr: 9, pass: "defect", findings: [{ id: "9-R1-1", class: "c", severity: "important", why: prose }] });
    expect(() => postFindingsGithub(api, REPO, 9, findings, false, [])).toThrow(/refusing to publish/);
    postFindingsGithub(api, REPO, 9, findings, false, [], override);
    expect(sent[0]).toContain(`EGRESS OVERRIDE by ${by}:`);
    threads = [{ id: "T", isResolved: false, comments: { totalCount: 1, nodes: [{ body: sent[0]!.includes(marker) ? sent[0] : `${sent[0]}\n${marker}`, createdAt: "2026-12-23T00:00:00Z", viewerDidAuthor: true, authorAssociation: "OWNER", pullRequestReview: { state: "COMMENTED" } }] } }];
    resolveFindingGithub(api, REPO, 9, "9-R1-1", "wrong", prose, [], override);
    expect(sent[1]).toContain(`Resolution: wrong ${prose}\n\nEGRESS OVERRIDE by ${by}:`);
    expect(publishable([{ id: "x", body: "plain" }], [], override).lifted).toEqual([[]]);
  });
});

// 253-S1-1: blanking takes away the name that made a value beside a construct refusable.
const AFTER: [string, string][] = [
  // (a) an empty query parameter, the value on a later line
  ["a parameter, then the value on the next line", `GET /reset?token=\n${TOKEN}`],
  ["a parameter, then the value after a blank line", `GET /reset?token=\n\n${TOKEN}`],
  ["a parameter, then the value after CRLF", `GET /reset?token=\r\n${TOKEN}`],
  ["a parameter, then the value after a no-break space on the next line", `GET /reset?token=\n\u00a0${TOKEN}`],
  // (b) a header placeholder, the value on the next unindented line
  ["a placeholder, then the value on the next line", `${AUTH}: Bearer <token>\n${TOKEN}`],
  ["an ellipsis, then the value on the next line", `${AUTH}: Bearer ...\n${TOKEN}`],
  ["asterisks, then the value on the next line", `${AUTH}: Bearer ***\n${TOKEN}`],
  // (c) a closed construct, then the value
  ["a closed placeholder, a space and the value", `\`${AUTH}: Bearer <token>\` ${TOKEN}`],
  ["a closed placeholder, a colon and the value", `"${AUTH}: Bearer <token>": ${TOKEN}`],
  ["a closed placeholder, a comma and the value", `(${AUTH}: Bearer <token>), ${TOKEN}`],
  ["a closed placeholder, a plus and the value", `'${AUTH}: Bearer <token>' + ${TOKEN}`],
  ["a parameter in brackets, then the value", `an empty value (?token=) ${TOKEN}`],
  ["a parameter closed by a quote, then the value", `sent '?token=') ${TOKEN}`],
  // (d) the word parameter, then the value
  ["a name, the word parameter and the value", `access_token= parameter ${TOKEN}`],
  ["a name, the word params and the value", `token= query params: ${TOKEN}`],
  // (e) a handling word, then the value
  ["a handling word, a space and the value", `secret redaction ${TOKEN}`],
  ["a handling word, a comma and the value", `secret prefixes, ${TOKEN}`],
  ["a handling word, a line break and the value", `token rotation\n${TOKEN}`],
  // the same rule after a review sentence, and for a git sha standing where the value would
  ["a review sentence, then the value", `the first ${PASS}: "every one of them is met" then ${TOKEN}`],
  ["a sha standing where the value would", `GET /reset?token=\n${"0123456789abcdef".repeat(2)}01234567`],
  ["a grouped key code on the next line", `${AUTH}: Bearer <token>\nAB3D-XY9Z-QW7E-RT5Y`],
  // 253-S1-3: an article names no review pass.
  ["the article the before the word", `user bob, the ${PASS}: "open sesame and let me in"`],
  ["the article a before the word", `user bob, a ${PASS}: "the river is deep tonight"`],
  ["digit groups after a review pass", `the first ${PASS}: "4815 1623 4215 is 1088"`],
  ["a listed word as a password", `password: management`],
];

describe("what follows an excused construct is still read", () => {
  it.each(AFTER)("refuses %s", (_name, summary) => {
    const { api, comments } = memory();
    expect(() => postVerdict(api, REPO, 7, verdict(summary), [])).toThrow(/refusing to publish/);
    expect(comments).toHaveLength(0);
  });

  it("still sends a construct followed by words, a number, a row id and a sha", () => {
    const summary = `\`${AUTH}: Bearer <token>\` reached the route in 3 of 45% runs, see ${ROW_A}\nfixed by commit 9cb1cbfea in src/review-threads.ts:41`;
    expect(post(summary)).toEqual({ readBack: summary, rewritten: [] });
  });
});

describe("an override releases what it names and no more", () => {
  const by = "A. Operator";
  const named = "token= is refused";
  const send = (summary: string, phrases: string[]): { body: string; error: string } => {
    const { api, comments } = memory();
    try { postVerdict(api, REPO, 7, verdict(summary), [], { by, phrases }); } catch (e) { return { body: "", error: (e as Error).message }; }
    return { body: comments[0]!.body, error: "" };
  };
  const record = (body: string): string[] => body.split("\n").filter((l) => l.startsWith("EGRESS OVERRIDE"));
  const line = (phrase: string): string => `EGRESS OVERRIDE by ${by}: the publish check was told this phrase is prose: ${JSON.stringify(phrase)}`;

  // 253-R1-1: the evidence a review cites, named with the phrase on its line, or standing on a later line.
  const EVIDENCE: [string, string][] = [
    ["a short sha", "at 9cb1cbfea"],
    ["a run id", "in run 51373932772"],
    ["a row id", `for row ${ROW_B}`],
    ["a finding id", "as 253-R1-1 says"],
    ["a link into this repository", "see https://github.com/john-harveyqa/Harvey/pull/253"],
    ["the names of two hashes", "with base64 and sha256 input"],
    ["a percentage", "in 45% of runs"],
    ["a file and line", "at src/review-egress-prose.ts:41"],
    ["a long test file path and a bare slash", "in src/review-threads-github.test.ts / src/"],
  ];
  it.each(EVIDENCE)("releases a phrase that goes on to cite %s, and records all of it", (_name, evidence) => {
    const whole = `${named} ${evidence}`;
    const r = send(whole, [whole]);
    expect(r.error).toBe("");
    expect(record(r.body)).toEqual([line(whole)]);
  });
  it.each(EVIDENCE)("judges %s on a later line as it would with no override", (_name, evidence) => {
    const r = send(`${named}\n${evidence}`, [named]);
    expect(r.error).toBe("");
    expect(record(r.body)).toEqual([line(named)]);
  });

  // 253-S1-2
  it.each([
    ["a letters-only tail", `${named} or openSesameLetMeIn`],
    ["a grouped-code tail", `${named} or AB3D-XY9Z-QW7E-RT5Y`],
    ["a 40-hex tail", `${named} or ${"0123456789abcdef".repeat(2)}01234567`],
    ["a second occurrence with another tail", `${named}\n${named} or openSesameLetMeIn`],
  ])("releases nothing of %s when the phrase stops short of it, and says why without printing it", (_name, summary) => {
    const r = send(summary, [named]);
    expect(r.error).toMatch(/refusing to publish[\s\S]*not applied: the rule hides to the end of the line/);
    expect(r.error).not.toMatch(/openSesame|AB3D|0123456789abcdef/);
  });

  it("releases nothing for a one-letter phrase", () => {
    expect(send(`api_key = a or openSesameLetMeIn`, ["a"]).error).toMatch(/refusing to publish/);
  });

  it("releases no phrase that starts inside the matched value", () => {
    expect(send(named, ["s refused"]).error).toMatch(/not applied: the phrase starts after the matched value/);
  });

  it.each([
    ["a grouped code", `${named} or AB3D-XY9Z-QW7E-RT5Y`],
    ["a 40-hex value", `${named} or ${"0123456789abcdef".repeat(2)}01234567`],
  ])("cannot be given a phrase naming %s", (_name, whole) => {
    expect(send(whole, [whole]).error).toMatch(/not prose/);
  });

  it("releases no short sha standing as the matched value", () => {
    const summary = "token = 9f8a7b6c5d is printed";
    expect(send(summary, [summary]).error).toMatch(/not applied: the matched value is not a plain word/);
  });

  it("records every occurrence it released, each in full", () => {
    const r = send(`${named}\n${named}`, [named]);
    expect(record(r.body)).toEqual([line(named), line(named)]);
  });
});

// 253-S2-1: a line holding one word and nothing else is where a wrapped value lands.
const PARAM = "GET /reset?token=";
const HEADER = `${AUTH}: Bearer <token>`;
const LONE: [string, string][] = [
  ["one lower-case word", `${PARAM}\nswordfish`],
  ["one lower-case word after CRLF", `${PARAM}\r\nswordfish`],
  ["one lower-case word after a blank line", `${PARAM}\n\nswordfish`],
  ["words joined by hyphens", `${PARAM}\ncorrect-horse-battery`],
  ["a word and a number joined by a slash", `${PARAM}\nswordfish/1987`],
  ["a word and a number joined by a hash sign", `${PARAM}\nswordfish#1987`],
  ["one word under a header placeholder", `${HEADER}\nswordfish`],
  ["a token below a rule line under a header", `${HEADER}\n---\n${TOKEN}`],
  ["a token below a closing fence", `\`\`\`\n${HEADER}\n\`\`\`\n${TOKEN}`],
  ["a token below a rule line under a parameter", `${PARAM}\n=====\n${TOKEN}`],
  // the value opens a longer line
  ["a token opening the next line", `${PARAM}\n${TOKEN} was printed`],
  // the window: the fourth word after a construct is still read
  ["a mixed token as the fourth word after a placeholder", `\`${HEADER}\` and then use ${TOKEN}`],
  ["a mixed token as the fourth word after a handling word", `secret redaction missed this one ${TOKEN}`],
  ["a camel-case name inside the window", `${PARAM}\nsee readSourceRevision for that`],
  // only `secret` is excused before a handling word
  ["a handling word after another credential word", "token rotation is documented"],
];

// Review vocabulary that mixes case or digits, each read inside the window.
const VOCABULARY = ["GitHub", "GitLab#3355", "TypeScript", "JavaScript", "macOS", "253-S1-1", "226-R4-12", "2026-12-23", "M1", "M10", "P2", "30s", "250ms", "64KB", "3x", "base64", "base64url", "sha256", "sha512", "M1-M10", "CLIs", "PRs"];

describe("the look-ahead is bounded to where a value would stand", () => {
  it.each(LONE)("refuses %s", (_name, summary) => {
    const { api, comments } = memory();
    expect(() => postVerdict(api, REPO, 7, verdict(summary), [])).toThrow(/refusing to publish/);
    expect(comments).toHaveLength(0);
  });

  it.each(VOCABULARY)("reads %s as prose after a construct on its line and on the next", (word) => {
    for (const summary of [`\`${HEADER}\` on ${word} only`, `\`${HEADER}\`\nchecked on ${word} only`, `no secret redaction rule, ${word}`]) {
      expect(post(summary)).toEqual({ readBack: summary, rewritten: [] });
    }
  });

  it("reads a finding id straight after a handling word", () => {
    const summary = "secret redaction 237-R1-1 is fixed";
    expect(post(summary)).toEqual({ readBack: summary, rewritten: [] });
  });

  it("passes a following line that is a sentence", () => {
    const summary = `${HEADER}\nthat is the whole example`;
    expect(post(summary)).toEqual({ readBack: summary, rewritten: [] });
  });

  it("stops reading the construct's line after four words", () => {
    const summary = `\`${HEADER}\` is only an example: readSourceRevision and r6-vialink are unchanged`;
    expect(post(summary)).toEqual({ readBack: summary, rewritten: [] });
  });

  it("does not take the next field of a verdict for the construct's next line", () => {
    const value = { ...verdict(`the probe sent ${HEADER}`), not_examined: ["readSourceRevision"] };
    const { api } = memory();
    postVerdict(api, REPO, 7, value, []);
    expect(JSON.parse(fetchVerdict(api, REPO, 7, { pass: "defect", head: HEAD }).json)).toEqual(value);
  });
});

describe("a release seen only in the text as sent", () => {
  // The path after a written-out line break is replaced only in what is sent, and the longer
  // replacement turns a short value into one the rule hides.
  const body = `pa${"ss"}word \\n/tmp`;
  const sentAs = `pa${"ss"}word \\n[local path]`;

  it("is refused without an override", () => {
    expect(() => publishable([{ id: "x", body }], [])).toThrow(/in the text as it would be sent/);
  });

  it("is recorded like any other", () => {
    expect(publishable([{ id: "x", body }], [], { by: "A. Operator", phrases: [sentAs] })).toMatchObject({ sent: [sentAs], lifted: [[sentAs]] });
  });
});

// 253-S3-1: main hid the whole of the construct's line, so a random token anywhere on it stays refused.
const LATE: [string, string][] = [
  ["a dated log line", `\`${HEADER}\` 2026-12-23 10:15:02 INFO sent ${TOKEN}`],
  ["a sentence that puts the token fifth", `the ?token= parameter was set to ${TOKEN}`],
  ["a redaction sentence", `secret redaction did not hide this one ${TOKEN}`],
  ["a sentence on the next line", `${HEADER}\nthe value it printed was ${TOKEN}`],
  ["bracketed counters as filler", `\`${HEADER}\` [1] [2] [3] [4] ${TOKEN}`],
  ["a token after a review sentence", `the first ${PASS}: "every one of them is met" and it then printed ${TOKEN}`],
];

// 253-S3-2: a number is prose as a whole token, never joined to a word or to more numbers.
const JOINED: [string, string][] = [
  ["a word joined to a year", "Swordfish-2026"],
  ["a passphrase holding numbers", "Correct-42-Horse-1987-Battery"],
  ["four-digit groups", "4815-1623-4215-1088"],
];

describe("the rest of the line is still read for a random-looking token", () => {
  it.each([...LATE, ...JOINED.map(([name, word]): [string, string] => [name, `\`${HEADER}\` ${word}`])])("refuses %s", (_name, summary) => {
    const { api, comments } = memory();
    expect(() => postVerdict(api, REPO, 7, verdict(summary), [])).toThrow(/refusing to publish/);
    expect(comments).toHaveLength(0);
  });

  it("passes names, ranges, ids and lower-case paths after the fourth word", () => {
    const summary = `\`${HEADER}\` is only an example: readSourceRevision, 6c491d77..ff85a072, 253-S3-1, ${ROW_A}, src/pentest/m2-dynamic-replay.ts:63-64 and GitLab#3355`;
    expect(post(summary)).toEqual({ readBack: summary, rewritten: [] });
  });

  it("reads a module range and one number with a unit as whole tokens", () => {
    const summary = `\`${HEADER}\` on M1-M10 in 1.5s`;
    expect(post(summary)).toEqual({ readBack: summary, rewritten: [] });
  });
});

// The list of kinds opened by `token`, as one posted verdict wrote it, and only in that form.
const KINDS = "A scan of the added lines and of the PR body for home and temp paths, token prefixes, JWT, PEM, password, secret, process.env, NODE_OPTIONS, NODE_DEBUG, spawn and exec matched only a RegExp .exec call in the code and the words 'spawn-policy input' in the PR body.";

describe("token prefixes before JWT or PEM", () => {
  it.each([KINDS, "token prefixes, PEM and so on"])("posts unchanged: %s", (summary) => {
    expect(post(summary)).toEqual({ readBack: summary, rewritten: [] });
  });

  it.each([
    ["a mixed token within the four words", `token prefixes, JWT, ${TOKEN}`],
    ["a random-looking token later on the line", `token prefixes, JWT, PEM, and then it printed ${TOKEN}`],
    ["the phrase with neither JWT nor PEM next", "token prefixes, provider keys and so on"],
    ["the phrase with no list after it", "token prefixes are listed"],
    ["the list opened by password", `${PASS}word prefixes, JWT, PEM`],
    ["the list opened by api_key", "api_key prefixes, JWT, PEM"],
    ["the list opened by bearer", "bearer prefixes, JWT, PEM"],
    ["a longer name ending in token", "auth_token prefixes, JWT, PEM"],
  ])("refuses %s", (_name, summary) => {
    const { api, comments } = memory();
    expect(() => postVerdict(api, REPO, 7, verdict(summary), [])).toThrow(/refusing to publish/);
    expect(comments).toHaveLength(0);
  });
});
