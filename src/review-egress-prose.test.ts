import { describe, expect, it } from "vitest";
import { dotenvValues, isCapitalIdentifier } from "./review-egress-prose.js";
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

// GitLab #3402: a repository file name before a colon names a file. Each row below is released only by
// the file-name rule, and its neighbour in the second table differs where a value would show.
const POLICY = "src/secret-spawn-policy.json";
const SECRETS = "config/secrets.yml";
const WORDS = "the value of it is";
const SENTENCE = "the rows of this file were not changed";
const ALONE = "Zq8x" + "Y2wVuT6s";
const LONG = "the rows and reasons ".repeat(200).trim();

const FILE_HARMLESS: [string, string][] = [
  ["a path, a colon and a sentence", `${POLICY}: read the re-stamped rows and visible reasons only; the fingerprints were not recomputed.`],
  ["a bare file name", `secrets.yml: read in the diff only`],
  ["a file in a dot directory", `.github/secrets-check.yml: read the diff and nothing else`],
  ["a sentence citing a command and a short sha", `${POLICY}: only the two rows of \`git diff\` at 6c491d77 changed`],
  ["a name in backticks before the colon's sentence", `(\`${POLICY}: not read line by line.\`)`],
  ["a name that opens a list item", `- ${POLICY}: not read line by line.`],
  ["a colon that ends its line before a sentence", `both rows are in ${POLICY}:\nthe reasons and the dispositions did not change`],
  ["two files in one string", `${POLICY}: read in the diff only. ${SECRETS}: not read at all.`],
  ["two files in one string, reversed", `${SECRETS}: not read at all. ${POLICY}: read in the diff only.`],
  ["a line number", `the row is at ${POLICY}:2865 and was read`],
  ["a line range", `the rows at ${POLICY}:2865-2870 were read`],
];

const YAML_BLOCK = "```yaml\nconfig:\n";
const FILE_REFUSED: [string, string][] = [
  ["a long unbroken token", `${SECRETS}: ${TOKEN}`],
  ["a base64 value of secret length", `${SECRETS}: ${"QUJDREVGR0hJSktMTU5PUFFS" + "U1RVVldYWVo0"}`],
  ["a hex value of secret length", `${SECRETS}: ${"0f9a3c5e7b1d".repeat(3)}`],
  ["a quoted string", `${SECRETS}: "correct horse battery staple of mine"`],
  ["an assignment after the colon", `${SECRETS}: ${PASS}word=${TOKEN}`],
  ["one lower-case word", `${SECRETS}: sunshine`],
  ["a sentence of three words", `${SECRETS}: the old one`],
  ["a passphrase with no function word", `${SECRETS}: correct horse battery staple`],
  ["a short sha where the value would stand", `${SECRETS}: ${"de4db33" + "f0"} is the value of it`],
  ["a number where the value would stand", `${SECRETS}: 48151623 is the value of it`],
  ["a short number where the value would stand", `${SECRETS}: 4815 is the value of it`],
  ["a camel-case word among the first four words", `${SECRETS}: the ${"correct" + "Horse"} of it`],
  ["words and numbers joined at random-token length", `${SECRETS}: ${WORDS} ${"Correct" + "Horse-Battery-42"}`],
  ["a mixed token among the first four words", `${SECRETS}: the ${TOKEN} of it`],
  ["a short mixed token later in the sentence", `${SECRETS}: ${WORDS} ${"hun" + "ter2xy"} today`],
  ["a word holding symbols later in the sentence", `${SECRETS}: ${WORDS} ${"p@ss" + "w!rd"} today`],
  ["a random-looking token at the end of the sentence", `${SECRETS}: ${WORDS} ${"Zq8x" + "Y2wVuT6s"}`],
  ["a URL with credentials in the sentence", `${SECRETS}: ${WORDS} postgres://admin:${"hun" + "ter2xy"}@db:5432/app`],
  ["a sentence with a one-word line after it", `${SECRETS}: ${WORDS}\nsunshine`],
  ["a sentence with a wrapped value on the next line", `${SECRETS}: ${WORDS}\nnow ${"hun" + "ter2xy"}`],
  ["a sentence with an indented line after it", `${SECRETS}: ${WORDS}\n  folded onto this line`],
  ["a colon ending its line before one word", `${SECRETS}:\nsunshine`],
  ["a colon ending its line before an indented sentence", `${SECRETS}:\n  ${WORDS} sunshine`],
  ["a sentence below the colon, then a value alone", `${SECRETS}:\n${SENTENCE}\n${ALONE}`],
  ["a sentence below the colon, then an indented line", `${SECRETS}:\n${SENTENCE}\n  ${WORDS} sunshine`],
  ["a sentence below the colon, then a value after a blank line", `${SECRETS}:\n${SENTENCE}\n\n${ALONE}`],
  ["a sentence below the colon, then a value, with CRLF", `${SECRETS}:\r\n${SENTENCE}\r\n${ALONE}`],
  ["a sentence below the colon, then one word", `${SECRETS}:\n${SENTENCE}\nsunshine`],
  ["a sentence below the colon, then a short mixed value", `${SECRETS}:\n${SENTENCE}\nnow ${"hun" + "ter2xy"}`],
  ["an over-long next line with a value at its end", `${SECRETS}: ${WORDS}\n${LONG} ${"hun" + "ter2xy"}`],
  ["an over-long line below the colon with a value at its end", `${SECRETS}:\n${LONG} ${"hun" + "ter2xy"}`],
  ["an over-long third line with a value at its end", `${SECRETS}:\n${SENTENCE}\n${LONG} ${"hun" + "ter2xy"}`],
  ["a following line that lies beyond the look-ahead", `${SECRETS}: ${WORDS}${"\n".repeat(4100)}sunshine`],
  ["words and numbers joined at random-token length on the next line", `${SECRETS}: ${WORDS}\nthen ${"Correct" + "Horse-Battery-42"}`],
  ["a YAML key in a quoted block", `${YAML_BLOCK}  secrets.yml: the quick brown fox of\n\`\`\``],
  ["a YAML block scalar in a code block", "```yaml\nsecrets.yml: |\n  sunshine and roses\n```"],
  ["a dotenv file", `config/secrets.env: ${WORDS} sunshine`],
  ["a dotenv name with a data extension", `config/secrets.env.json: ${WORDS} sunshine`],
  ["a dot-env directory", `.env/secrets.json: ${WORDS} sunshine`],
  ["an extension that is not on the list", `config/secrets.prod: ${WORDS} sunshine`],
  ["a Windows drive path", `C:\\cfg\\secrets.json: ${WORDS} sunshine`],
  ["a Windows drive path with forward slashes", `C:/cfg/secrets.json: ${WORDS} sunshine`],
  ["a URL ending in a file name", `https://host.example/secrets.json: ${WORDS} sunshine`],
  ["a space before the colon", `${SECRETS} : ${WORDS} sunshine`],
  ["an equals sign in place of the colon", `${SECRETS}= ${WORDS} sunshine`],
  ["a credential name after a released file name", `${POLICY}: read in the diff only. api_key: ${TOKEN}`],
  ["a credential name in front of the file name", `api_key: ${POLICY}: read in the diff only`],
  ["a sentence too long to read whole", `${SECRETS}: ${"the rows and reasons ".repeat(200)}`],
];

describe("a repository file name before a colon (GitLab #3402)", () => {
  it.each(FILE_HARMLESS)("posts %s unchanged", (_name, summary) => {
    expect(post(summary)).toEqual({ readBack: summary, rewritten: [] });
  });

  it.each(FILE_REFUSED)("refuses %s", (_name, summary) => {
    const { api, comments } = memory();
    expect(() => postVerdict(api, REPO, 7, verdict(summary), [])).toThrow(/refusing to publish/);
    expect(comments).toHaveLength(0);
  });

  it("releases the file name in a thread body as well", () => {
    const body = `not examined:\n\n${POLICY}: read in the diff only\n${SECRETS}: not read at all`;
    expect(publishable([{ id: "x", body }], []).sent).toEqual([body]);
  });

  it("still refuses a held value in the sentence", () => {
    const held = "sun" + "shine-and-roses";
    expect(() => publishable([{ id: "x", body: `${POLICY}: ${WORDS} ${held}` }], [held])).toThrow(/this environment's credential value/);
  });

  it("still refuses a file name used as a verdict key", () => {
    const { api, comments } = memory();
    expect(() => postVerdict(api, REPO, 7, { ...verdict("clean"), [SECRETS]: "read in the diff only" }, [])).toThrow(/credential-named key/);
    expect(comments).toHaveLength(0);
  });

  it("leaves a shape the rule does not release to the recorded override", () => {
    const phrase = "369 tests passed";
    const body = `${POLICY}: ${phrase}`;
    expect(() => publishable([{ id: "x", body }], [])).toThrow(/credential-named value/);
    expect(publishable([{ id: "x", body }], [], { by: "A. Operator", phrases: [phrase] })).toMatchObject({ sent: [body], lifted: [[phrase]] });
  });
});

// GitLab #3414. A dotenv file holds the values, so what follows its name and a colon is read as one.
const SHORT = "ab1" + "2x";
const DOTENV = ".env";
const SAID = "the rows and reasons are not committed here";

const DOTENV_REFUSED: [string, string][] = [
  ...["config/prod.env", DOTENV, "config/local.env", ".env.local", ".env.production", "x.env", "a folder/.env", ".env*", ".ENV", ".envrc"]
    .map((name): [string, string] => [`a value after ${name}`, `${name}: ${TOKEN}`]),
  ["a value after a backticked name", `\`${DOTENV}\`: ${SHORT}`],
  ["a value after a quoted name", `"${DOTENV}": "${SHORT}"`],
  ["a value after a single-quoted path", `'config/prod.env': ${SHORT}`],
  ["a value after a bold name", `**${DOTENV}**: ${SHORT}`],
  ["a value after a linked name", `[${DOTENV}](config/${DOTENV}): ${SHORT}`],
  ["a value after a code span holding the colon", `\`${DOTENV}:\` ${SHORT}`],
  ["a value after a spaced colon", `${DOTENV} : ${SHORT}`],
  ["a value touching the colon", `${DOTENV}:${SHORT}`],
  ["a value after an equals sign touching the name", `${DOTENV}=${SHORT}`],
  ["a KEY=value pair", `${DOTENV}: KEY=${SHORT}`],
  ["a KEY=word pair", `${DOTENV}: KEY=sunshine`],
  ["a KEY=value pair a sentence follows", `${DOTENV}: KEY=${SHORT} is set in the file`],
  ["one word", `${DOTENV}: sunshine`],
  ["two words", `${DOTENV}: not committed`],
  ["a value on the next line", `${DOTENV}:\n${SHORT}`],
  ["a folded value on the next line", `${DOTENV}:\n  sunshine`],
  ["a sentence, then a value on the next line", `${DOTENV}: ${SAID}\n${SHORT}`],
  ["a number after a space", `${DOTENV}: 12`],
  ["more digits than a line number has", `${DOTENV}:1234567`],
  ["digits run into letters", `${DOTENV}:12ab`],
  ["a value after a line number", `${DOTENV}:12 ${SHORT}`],
  ["a value after a line number and an arrow", `${DOTENV}:12 -> ${SHORT}`],
  ["a value after a line number and a colon", `${DOTENV}:12: ${SHORT}`],
  ["a value after a line, a column and a colon", `${DOTENV}:12:5: ${SHORT}`],
  ["a value after a line and a column, no space", `${DOTENV}:12:5:${SHORT}`],
  // Several names in one body, in both orders: a release must not carry to the next name.
  ["a released name, then a refused one on its line", `see ${DOTENV}:12 and x.env: ${SHORT}`],
  ["a released sentence, then a refused name below", `${DOTENV}: ${SAID}\n\nx.env: ${SHORT}`],
  ["a refused name, then a released one below", `x.env: ${SHORT}\n\n${DOTENV}: ${SAID}`],
  ["a dotenv name ending in env under a folder called process", `config/process.env: ${SHORT}`],
  ["a property access that reads like a file name", `options.env: undefined`],
];

const DOTENV_HARMLESS: [string, string][] = [
  ["a sentence", `${DOTENV}: ${SAID}`],
  ["a sentence after a path", `config/prod.env: ${SAID}`],
  ["a sentence on the next line", `${DOTENV}:\n${SAID}`],
  ["a line number", `${DOTENV}:12`],
  ["a line and a column", `${DOTENV}:12:5`],
  ["a line range ending a sentence", `see ${DOTENV}:12-20.`],
  ["a line number in brackets", `(${DOTENV}.example:3)`],
  ["two line references in one sentence", `\`${DOTENV}:12\` and \`${DOTENV}:14\` both set it`],
  ["a line number, a colon and a sentence", `${DOTENV}:12: ${SAID}`],
  ["a colon closing the string", `the names are listed in ${DOTENV}:`],
  ["the process environment read in code", `process.env: ${SHORT}`],
  ["a member of the process environment", `process.env.PORT: ${SHORT}`],
  ["the module environment", `import.meta.env: ${SHORT}`],
];

describe("a dotenv file name before a colon (GitLab #3414)", () => {
  it.each(DOTENV_REFUSED)("refuses %s", (_name, summary) => {
    const { api, comments } = memory();
    expect(() => postVerdict(api, REPO, 7, verdict(summary), [])).toThrow(/value after a dotenv file name/);
    expect(comments).toHaveLength(0);
  });

  it.each(DOTENV_HARMLESS)("posts %s unchanged", (_name, summary) => {
    expect(post(summary)).toEqual({ readBack: summary, rewritten: [] });
  });

  it("hides the value in the refusal", () => {
    let message = "";
    try { publishable([{ id: "x", body: `${DOTENV}:\n${SHORT}` }], []); } catch (e) { message = String(e); }
    expect(message).toMatch(/value after a dotenv file name/);
    expect(message).not.toContain(SHORT);
  });

  it("lets the recorded override release a plain word", () => {
    const phrase = "undefined";
    const body = `options.env: ${phrase}`;
    expect(publishable([{ id: "x", body }], [], { by: "A. Operator", phrases: [phrase] })).toMatchObject({ sent: [body], lifted: [[phrase]] });
  });
});

// GitLab #3466. A released sentence or line number is read further: its whole line and the next line with
// text are searched for a setting or a random-looking word.
const PAIR = "SETTING=" + "sunshine";

const LATER_REFUSED: [string, string][] = [
  ["a random-looking second word after a line citation", `${DOTENV}:12 sets ${TOKEN}`],
  ["a random-looking word far along a citation line", `${DOTENV}:12 sets the value of the thing to ${TOKEN}`],
  ["a random-looking word on the line below a citation", `${DOTENV}:12\n${TOKEN}`],
  ["a random-looking word within the line below a citation", `${DOTENV}:12 sets this\nthe value is ${TOKEN} there`],
  ["a random-looking word below a citation and a blank line", `${DOTENV}:12\n\n${TOKEN}`],
  ["a random-looking word in a fence below a citation", `${DOTENV}:12\n\`\`\`sh\n${TOKEN}\n\`\`\``],
  ["a random-looking word a citation runs into", `${DOTENV}:12,${TOKEN}`],
  ["a random-looking word after a citation of a path", `see config/prod${DOTENV}:3-9 and then ${TOKEN}`],
  ["a setting after a line citation", `${DOTENV}:12 sets ${PAIR}`],
  ["a setting on the line below a citation", `${DOTENV}:12\nit sets ${PAIR} there`],
  ["a setting later in a sentence", `${DOTENV}: ${SAID} ${PAIR}`],
  ["a spaced setting later in a sentence", `${DOTENV}: ${SAID} SETTING = sunshine`],
  ["a setting with a space before the equals sign", `${DOTENV}: ${SAID} SETTING =sunshine`],
  ["a quoted setting later in a sentence", `${DOTENV}: ${SAID} "SETTING"="sunshine"`],
  ["an appended setting later in a sentence", `${DOTENV}: ${SAID} SETTING+=sunshine`],
  ["a setting in a sentence below a colon", `${DOTENV}:\n${SAID} ${PAIR}`],
  ["a setting on the line below a sentence", `${DOTENV}: ${SAID}\nand ${PAIR} is set there`],
  ["a setting after a line number and a colon", `${DOTENV}:12: ${SAID} ${PAIR}`],
  ["a setting on the line below a sentence that sits below the colon", `${DOTENV}:\n${SAID}\nand ${PAIR} is set there`],
  ["a random-looking word past two opening fences", `${DOTENV}:12\n\`\`\`sh\n\`\`\`sh\n${TOKEN}`],
  // Several names in one body, in both orders.
  ["a released citation, then a citation with a setting", `${DOTENV}:12\n${SAID}\n\nx.env:4 sets ${PAIR}`],
  ["a citation with a setting, then a released citation", `x.env:4 sets ${PAIR}\n${SAID}\n\n${DOTENV}:12`],
  ["two citations on one line before a random-looking word", `${DOTENV}:1 and x.env:2 give ${TOKEN}`],
];

const LATER_SENT: [string, string][] = [
  ["a comparison", `${DOTENV}: ${SAID} when mode == strict or count != 2 or size <= 9`],
  ["an arrow", `${DOTENV}:12 maps (row) => row and size >= 9`],
  ["an empty query parameter", `${DOTENV}: ${SAID} by the ?token= parameter`],
  ["an empty setting", `${DOTENV}:12 leaves (SETTING=) and SETTING=""`],
  ["a camel-case name with no digit after a citation", `${DOTENV}:12 is read by isFileLineReference`],
  ["a setting before the name", `${PAIR} is described at ${DOTENV}:12`],
];

// The stated limit, row by row: none of these is refused.
const STILL_SENT: [string, string][] = [
  ["a long lower-case run later in a sentence", `${DOTENV}: ${SAID} ${"qzkvmw" + "tbxhrplncd"}`],
  ["a run of digits later in a sentence", `${DOTENV}: ${SAID} ${"4719" + "02583316"}`],
  ["a short hex run later in a sentence", `${DOTENV}: ${SAID} ${"9f3ac1" + "d07b"}`],
  ["a short mixed value later in a sentence", `${DOTENV}: ${SAID} ${SHORT}`],
  ["a name and a colon pair later in a sentence", `${DOTENV}: ${SAID} SETTING: sunshine`],
  ["a setting with no letter or digit", `${DOTENV}: ${SAID} SETTING=!!!`],
  ["a long run with no upper case on a citation line", `${DOTENV}:12 sets ${"qzk4vmw" + "tbx7rplncd"}`],
  ["a setting whose first letter is the tenth character", `${DOTENV}:12 SETTING=${"!".repeat(9)}sunshine`],
  ["a random-looking word below three opening fences", `${DOTENV}:12\n\`\`\`sh\n\`\`\`sh\n\`\`\`sh\n${TOKEN}`],
  ["a lower-case run below a citation", `${DOTENV}:12\n${"qzkvmw" + "tbxhrplncd"}`],
  ["a setting on the second line below a sentence", `${DOTENV}: ${SAID}\n${SAID}\n${PAIR}`],
  ["a random-looking word on the second line below a citation", `${DOTENV}:12\n${SAID}\n${TOKEN}`],
  ["a setting after a name with no colon or line number", `${DOTENV} holds ${PAIR}`],
  ["a setting whose name is in asterisk bold", `${DOTENV}: ${SAID} **SETTING**=sunshine`],
  ["a setting whose name is closed by a brace", `${DOTENV}: ${SAID} {SETTING}=sunshine`],
  ["a setting whose quoted value opens with a blank", `${DOTENV}: ${SAID} SETTING=" sunshine"`],
  ["a setting whose value starts on the next line", `${DOTENV}: ${SAID} SETTING=\nsunshine is set there`],
  ["a long lower-case run as the first word after a line citation", `${DOTENV}:12 ${"qzkvmw" + "tbxhrplncd"}`],
];

describe("what follows a released dotenv mention is still searched (GitLab #3466)", () => {
  it.each(LATER_REFUSED)("refuses %s", (_name, summary) => {
    const { api, comments } = memory();
    expect(() => postVerdict(api, REPO, 7, verdict(summary), [])).toThrow(/value after a dotenv file name/);
    expect(comments).toHaveLength(0);
  });

  it.each([...LATER_SENT, ...STILL_SENT])("posts %s unchanged", (_name, summary) => {
    expect(post(summary)).toEqual({ readBack: summary, rewritten: [] });
  });

  it("does not read the next field of a laid-out verdict as the line below", () => {
    const { api, comments } = memory();
    postVerdict(api, REPO, 7, { ...verdict(`see ${DOTENV}:12`), notes: [`read ${DOTENV}:12`, "rowsExamined2026 of them"] }, []);
    expect(comments).toHaveLength(1);
  });

  it("hides a random-looking word later on the line in the refusal", () => {
    let message = "";
    try { publishable([{ id: "x", body: `${DOTENV}:12 sets ${TOKEN}` }], []); } catch (e) { message = String(e); }
    expect(message).toMatch(/value after a dotenv file name/);
    expect(message).not.toContain(TOKEN);
  });

  it("lets the recorded override release a setting that is only prose", () => {
    const phrase = `sets ${PAIR}`;
    const body = `${DOTENV}:12 ${phrase}`;
    expect(publishable([{ id: "x", body }], [], { by: "A. Operator", phrases: [phrase] })).toMatchObject({ sent: [body], lifted: [[phrase]] });
  });

  // 285-S1-1. Work is counted, not timed: the characters matched or cut out of the whole body. The two
  // methods are swapped by hand, since a spy would keep every call and its result.
  const charactersRead = (body: string): number => {
    let read = 0;
    const { exec } = RegExp.prototype;
    const { slice } = String.prototype;
    RegExp.prototype.exec = function (this: RegExp, input: string) {
      const found = exec.call(this, input);
      if (input === body) read += found?.[0].length ?? 0;
      return found;
    };
    String.prototype.slice = function (this: string, from?: number, to?: number) {
      const out = slice.call(this, from, to);
      if (out.length > 4000 && this.valueOf() === body) read += out.length;
      return out;
    };
    try { dotenvValues(body); } finally { RegExp.prototype.exec = exec; String.prototype.slice = slice; }
    return read;
  };

  // The dashes put the tail past the 4,000 characters in which a citation's own first word is judged, so each
  // citation is searched to the end of the run.
  it.each([
    ["released", "", 0],
    ["each refused for a random-looking tail", `${"-".repeat(4200)}${TOKEN}`, 100],
  ])("reads one run of joined citations once, %s", (_name, tail, hits) => {
    const body = `\u2014 ${`${DOTENV}:1,`.repeat(100)}x${tail}`;
    expect(dotenvValues(body)).toHaveLength(hits);
    expect(charactersRead(body)).toBeLessThan(10 * body.length);
  });

  it("still judges a later value on a line refused only for a setting", () => {
    const phrase = `sets ${PAIR} and x${DOTENV}: ${"abc1" + "234def"}`;
    expect(() => publishable([{ id: "x", body: `${DOTENV}:12 ${phrase}` }], [], { by: "A. Operator", phrases: [phrase] })).toThrow(/the matched value is not a plain word/);
  });
});

// 283-R1-1. A local path is replaced whole, file name included. Every path is joined at run time.
const folder = (...parts: string[]): string => ["", ...parts].join("/");
const HOME_ENV = folder("Users", "someone", "app", DOTENV);
const TEMP_ENV = folder("tmp", "zzdir", DOTENV);
const TILDE_ENV = ["~", "app", DOTENV].join("/");
const HIDDEN = "\u200b";

const PATH_REFUSED: [string, string][] = [
  ["a home path", `${HOME_ENV}: ${SHORT}`],
  ["a temp path", `${TEMP_ENV}: ${SHORT}`],
  ["a tilde path", `${TILDE_ENV}: ${SHORT}`],
  ["a backticked path", `\`${HOME_ENV}\`: ${SHORT}`],
  ["a path with a line number, then a value", `${TEMP_ENV}:12 ${SHORT}`],
  ["a path with a line number, a colon and a value", `${HOME_ENV}:12: ${SHORT}`],
  ["a value on the next line", `${HOME_ENV}:\n${SHORT}`],
  ["a key and value pair", `${TILDE_ENV}: KEY=${SHORT}`],
  ["a spaced colon", `${TEMP_ENV} : ${SHORT}`],
  ["a file called process under a folder", `${folder("tmp", "zzdir", `process${DOTENV}`)}: ${SHORT}`],
  ["a name holding an invisible character", `${folder("tmp", "zzdir", `.e${HIDDEN}nv`)}: ${SHORT}`],
  ["a path after a released one", `${HOME_ENV}: ${SAID}\n\n${TEMP_ENV}: ${SHORT}`],
  ["a credential name under a temp path", `${folder("tmp", "zzdir", "api_key")}: ${SHORT}`],
];

const PATH_SENT: [string, string][] = [
  ["a sentence after a home path", `${HOME_ENV}: ${SAID}`],
  ["a sentence after a temp path", `${TEMP_ENV}: ${SAID}`],
  ["a line number on a tilde path", `see ${TILDE_ENV}:12`],
  ["a sentence after a credential-named file under a path", `${folder("tmp", "zzdir", "secrets.json")}: ${SAID}`],
];

describe("a dotenv file named by a local path (283-R1-1)", () => {
  it.each(PATH_REFUSED)("refuses %s, showing neither the value nor the path", (_name, body) => {
    let message = "";
    try { publishable([{ id: "x", body }], []); } catch (e) { message = String(e); }
    expect(message).toMatch(/after a name in a local path; no excerpt is shown/);
    expect(message).not.toContain(SHORT);
    expect(message).not.toContain("zzdir");
    expect(message).not.toContain("someone");
  });

  it.each(PATH_SENT)("sends %s with the path replaced", (_name, body) => {
    const { sent } = publishable([{ id: "x", body }], []);
    expect(sent[0]).toContain("[local path]");
    expect(sent[0]).not.toContain("someone");
    expect(sent[0]).not.toContain(folder("tmp"));
  });

  it("refuses it in a posted verdict", () => {
    const { api, comments } = memory();
    expect(() => postVerdict(api, REPO, 7, verdict(`${HOME_ENV}: ${SHORT}`), [])).toThrow(/after a name in a local path/);
    expect(comments).toHaveLength(0);
  });
});

// GitLab #3320. A path run goes on through a colon, so a credential name printed after a file's name goes into the
// placeholder with it. Each form is refused with no path before it, and must be refused behind one.
const VALUE = "Zx98Yw76" + "Vu54";
const VALUE_PART = /Zx98|Yw76|Vu54/;
const RUN_FORMS: [string, string][] = [
  ["a quoted value", `DB_PASSWORD="${VALUE}"`],
  ["a single-quoted value after a spaced sign", `DB_PASSWORD = '${VALUE}'`],
  ["a value after an equals sign and a tab", `API_KEY=\t${VALUE}`],
  ["a value after a colon", `api-key: \`${VALUE}\``],
  ["a value of two words", `DB_PASSWORD="my ${VALUE}"`],
  ["a value in a list", `token = ["${VALUE}"]`],
  ["a quoted value after a space", `DB_PASSWORD "${VALUE}"`],
  ["a bare value after a space", `API_KEY ${VALUE}`],
  ["a bare value after a tab", `API_KEY\t${VALUE}`],
  ["an appended quoted value", `DB_PASSWORD+="${VALUE}"`],
  ["an appended spaced value", `SERVICE_TOKEN += ${VALUE}`],
  ["an appended list", `DB_PASSWORD+=("${VALUE}")`],
  ["a defaulted value", `API_KEY ?= ${VALUE}`],
  ["a value defaulted in code", `password ||= "${VALUE}"`],
  ["a value after an arrow", `password => "${VALUE}"`],
  ["a flag and its value", `--password "${VALUE}"`],
  ["a default beside an environment read", `process.env.API_KEY ?? "${VALUE}"`],
  ["a fallback beside an environment read", `process.env.API_KEY || "${VALUE}"`],
];
const RUN_PATHS: [string, string][] = [
  ["a dotenv file", `${folder("home", "someone", "app", DOTENV)}:`],
  ["a settings file and a line number", `${folder("Users", "someone", "app", "config.yml")}:12:`],
  ["a user directory itself", `${folder("home", "someone")}:`],
  ["a tilde path and a space", `${["~", "app", "config.yml"].join("/")}: `],
  ["a folder holding an equals sign", `${folder("home", "someone", "a=b", "config.yml")}:`],
  ["a context line of search output", `${folder("home", "someone", "app", "config.yml")}-12-`],
  ["a user directory on Windows", `${["C:", "Users", "someone", "app", "config.yml"].join("\\")}:`],
  ["a user directory on Windows in forward slashes", `${["C:", "Users", "someone", "app", "config.yml"].join("/")}:`],
];
const refusalOf = (body: string): string => {
  try { return `sent: ${publishable([{ id: "x", body }], []).sent[0]}`; } catch (e) { return String(e); }
};

describe("a credential name a path run takes with it (GitLab #3320)", () => {
  it.each(RUN_FORMS)("refuses %s behind every path form, never showing the value", (_name, form) => {
    const harmless = `see ${folder("home", "someone", "app", "x.ts")}:12 first`;
    for (const [path, prefix] of [["no path", ""], ...RUN_PATHS]) {
      const hit = `${prefix}${form}`;
      // Alone, then beside a harmless path in both orders, then twice over, then beside a value another rule refuses.
      for (const body of [hit, `${harmless}\n${hit}`, `${hit}\n${harmless}`, `${hit} ${hit}`, `${hit}\nDB_AUTH="${VALUE}"`, `DB_AUTH="${VALUE}"\n${hit}`]) {
        const said = refusalOf(body);
        expect(said, `${path}: ${body}`).toMatch(/refusing to publish/);
        expect(said, `${path}: ${body}`).not.toMatch(VALUE_PART);
      }
    }
  });

  it("reads a value that itself opens with a path", () => {
    const said = refusalOf(`${HOME_ENV}:DB_PASSWORD "${folder("home", "someone", "x")} ${VALUE}"`);
    expect(said).toMatch(/after a name in a local path; no excerpt is shown/);
    expect(said).not.toMatch(VALUE_PART);
  });

  it.each([
    ["a citation and a sentence", `${folder("home", "someone", "app", "token.ts")}:12 is read by the check`],
    ["a word about a credential after a path", `${folder("home", "someone", "app", "x.ts")}:12: the password is checked here`],
    ["an environment read that ends the text", `(\`${folder("home", "someone", "x.ts")}:12:process.env.API_KEY\`)`],
    ["a path that is itself what a credential word names", `the token ${folder("tmp", "zzdir", "x1y2z3w4")} is a file`],
  ])("still sends %s", (_name, body) => {
    const { sent, rewritten } = publishable([{ id: "x", body }], []);
    expect(rewritten).toHaveLength(1);
    expect(sent[0]).toContain("[local path]");
  });

  it("leaves a value the replaced text still names to the override", () => {
    const phrase = "options.env: undefined";
    const body = `${folder("home", "someone", "x.ts")}:12\n${phrase}`;
    expect(publishable([{ id: "x", body }], [], { by: "A. Operator", phrases: [phrase] }).lifted).toEqual([[phrase]]);
  });
});

// 327-R1-1 and 327-S1-1. Once the widened reading takes an ordinary name's operator, its search goes on inside the quote
// that opens a credential name behind it, so main's narrower reading has to stay a source of its own.
const ORDINARY_LEADS: [string, string][] = [
  ...["+=", "?=", "||=", "??=", "&&="].map((op): [string, string] => [`an ordinary name and ${op}`, `opts ${op} `]),
  ["a scheme word assigned to in a value", "mode: Basic = "],
  ["a scheme word appended to in a value", "mode: Basic += "],
];
const QUOTED_NAMES = ["-DB_AUTH", "--db-auth", ".SIGNING_KEY", "1-db-auth", "2.signing_key"].flatMap((name) => [`"${name}"`, `'${name}'`]);
const SHORT_VALUE = "Zx98" + "Yw";
const CLOSED_VALUES = [`["${VALUE}"]`, `{"${VALUE}"}`, `("${VALUE}")`, `"${SHORT_VALUE}"`, `'${SHORT_VALUE}'`];

describe("a quoted credential name behind an ordinary assignment (327-R1-1, 327-S1-1)", () => {
  it.each(ORDINARY_LEADS)("refuses it behind %s, never showing the value", (_name, lead) => {
    for (const name of QUOTED_NAMES) for (const sign of [": ", "="]) for (const value of CLOSED_VALUES) {
      const hit = `${lead}${name}${sign}${value}`;
      // Alone, then beside a value another rule refuses in both orders, then twice over, then behind a harmless local path.
      for (const body of [hit, `DB_AUTH="${VALUE}"\n${hit}`, `${hit}\nDB_AUTH="${VALUE}"`, `${hit} ${hit}`, `${folder("home", "someone", "app", "x.ts")}:12 ${hit}`]) {
        const said = refusalOf(body);
        expect(said, body).toMatch(/refusing to publish/);
        expect(said, body).not.toMatch(VALUE_PART);
      }
    }
  });
});

// GitLab #4017 widened which link fragments are excused. Every body the lists above expect to be refused is
// still refused with a link to each of the added anchor spellings in front of it, behind it and on both sides.
const ADDED_ANCHORS = ["10.12", "section-10.12", "1-install", "oauth2-flow", "step3", "release-v1.4.0", "build--and---test", "L12C5-L20C9", "r1234567890", "commitcomment-4567890123", "discussion-diff-4567890123R45"];

describe("a refused body stays refused beside every added anchor spelling (GitLab #4017)", () => {
  const link = (anchor: string): string => `see https://docs.example.com/guide#${anchor} for this`;
  const refused = (body: string): boolean => { try { publishable([{ id: "x", body }], []); return false; } catch { return true; } };
  const BODIES: [string, string][] = [
    ...REFUSED, ...AFTER, ...LONE, ...LATE, ...JOINED.map(([name, word]): [string, string] => [name, `\`${HEADER}\` ${word}`]),
    ...FILE_REFUSED, ...DOTENV_REFUSED, ...LATER_REFUSED, ...PATH_REFUSED,
    ...RUN_FORMS.flatMap(([form, value]) => RUN_PATHS.map(([path, lead]): [string, string] => [`${form} behind ${path}`, `${lead}${value}`])),
  ];
  it.each(BODIES)("%s", (_name, body) => {
    if (!refused(body)) return;
    for (const anchor of ADDED_ANCHORS) {
      for (const text of [`${link(anchor)}\n${body}`, `${body}\n\n${link(anchor)}`, `${link(anchor)}\n\n${body}\n\n${link(anchor)}`]) expect(refused(text), anchor).toBe(true);
    }
  });
  it("is asked of bodies that are refused on their own", () => {
    expect(BODIES.filter(([, body]) => refused(body)).length).toBeGreaterThan(BODIES.length * 0.95);
  });
});
