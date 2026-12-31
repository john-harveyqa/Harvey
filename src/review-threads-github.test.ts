import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { publishable, collectRowsGithub, createGhApi, parseRepo, postFindingsGithub, prsUpdatedSince, resolveFindingGithub, type GhApi } from "./review-threads-github.js";
import { countAnswers, parseVerdict, threadBody } from "./review-threads.js";

const REPO = { owner: "john-harveyqa", name: "Harvey" };
const NO_SECRETS: string[] = [];
const load = (name: string): unknown => JSON.parse(readFileSync(new URL(`./__fixtures__/review-threads/${name}`, import.meta.url), "utf8"));

type Call = { document: string; variables: Record<string, unknown> };
// A comment is the caller's own OWNER comment unless it says otherwise.
type Comment = string | { body: string; viewer?: boolean; assoc?: string };
interface ThreadSpec { id: string; resolved?: boolean; bodies: Comment[]; pending?: boolean; createdAt?: string }

const threadsPage = (threads: ThreadSpec[]): unknown => ({
  repository: { pullRequest: { reviewThreads: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: threads.map((t) => ({
    id: t.id, isResolved: t.resolved ?? false,
    comments: { totalCount: t.bodies.length, nodes: t.bodies.map((c) => {
      const { body, viewer = true, assoc = "OWNER" } = typeof c === "string" ? { body: c } : c;
      return { body, createdAt: t.createdAt ?? "2026-12-09T06:00:00Z", viewerDidAuthor: viewer, authorAssociation: assoc, pullRequestReview: { state: t.pending ? "PENDING" : "COMMENTED" } };
    }) },
  })) } } },
});

// A fake GitHub: per-pull-request thread lists, a changed-file list and a pending-review count; every call is recorded.
function fakeGh(opts: { threads?: Record<number, unknown>; files?: string[]; pendingReviews?: number; failAddThreadAt?: number; failSubmit?: boolean; failDiscard?: boolean } = {}): { api: GhApi; calls: Call[] } {
  const calls: Call[] = [];
  let added = 0;
  return {
    calls,
    api: {
      graphql(document, variables) {
        calls.push({ document, variables });
        switch (document) {
          case "threads": return opts.threads?.[variables.pr as number] ?? threadsPage([]);
          case "files": return { repository: { pullRequest: { id: "PR_node", reviews: { totalCount: opts.pendingReviews ?? 0 }, files: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: (opts.files ?? ["a.ts"]).map((path) => ({ path })) } } } };
          case "openReview": return { addPullRequestReview: { pullRequestReview: { id: "PRR_new" } } };
          case "addThread": if (++added === opts.failAddThreadAt) throw new Error("GitHub GraphQL addThread: boom"); return { addPullRequestReviewThread: { thread: { id: `PRRT_${added}` } } };
          case "submitReview": if (opts.failSubmit) throw new Error("GitHub GraphQL submitReview: submit failed"); return {};
          case "discardReview": if (opts.failDiscard) throw new Error("GitHub GraphQL discardReview: discard failed"); return {};
          default: return {};
        }
      },
    },
  };
}

const verdict = {
  mr: 9, pass: "defect",
  findings: [
    { id: "9-R1-1", class: "names a changed file", severity: "important", why: "w", instances: [{ file: "src/other.ts", line: 3 }, { file: "src/b.ts", line: 4 }] },
    { id: "9-R1-2", class: "names no changed file", severity: "important", why: "w", instances: [{ file: "src/elsewhere.ts", line: 1 }] },
  ],
  blocking_concerns: ["a concern with no file"],
};
const writes = (calls: Call[]): string[] => calls.map((c) => c.document).filter((d) => !["threads", "files", "pullRequests"].includes(d));

describe("postFindingsGithub", () => {
  it("adds every new finding as a FILE-level thread in one review it opens and then submits, and a dry run writes nothing", () => {
    const findings = parseVerdict(verdict);
    const dry = fakeGh({ files: ["src/a.ts", "src/b.ts"] });
    expect(postFindingsGithub(dry.api, REPO, 9, findings, true, NO_SECRETS).posted).toEqual(["9-R1-1", "9-R1-2", findings[2]!.id]);
    expect(dry.calls.map((c) => c.document)).toEqual(["threads"]);

    const live = fakeGh({ files: ["src/a.ts", "src/b.ts"] });
    expect(postFindingsGithub(live.api, REPO, 9, findings, false, NO_SECRETS)).toEqual({ posted: ["9-R1-1", "9-R1-2", findings[2]!.id], skipped: [], foreign: [], rewritten: [] });
    expect(live.calls.map((c) => c.document)).toEqual(["threads", "files", "openReview", "addThread", "addThread", "addThread", "submitReview"]);
    const threads = live.calls.filter((c) => c.document === "addThread").map((c) => c.variables);
    expect(threads.map((t) => t.review)).toEqual(["PRR_new", "PRR_new", "PRR_new"]);
    // The finding's own changed file when it names one, else the pull request's first changed file, and the body says which.
    expect(threads.map((t) => t.path)).toEqual(["src/b.ts", "src/a.ts", "src/a.ts"]);
    expect(threads[0]!.body).toContain(threadBody(findings[0]!));
    expect(threads[0]!.body).toContain("a file this finding names");
    expect(threads[1]!.body).toContain("names no file the pull request changes");
    expect(live.calls.find((c) => c.document === "submitReview")!.variables).toEqual({ review: "PRR_new" });
  });

  it("skips a finding whose thread exists, keyed on the hidden marker only, and opens no review when nothing is new", () => {
    const findings = parseVerdict(verdict);
    const existing = threadsPage([{ id: "T1", bodies: [threadBody(findings[0]!)] }, { id: "T2", bodies: ["9-R1-2 named in prose"] }]);
    const f = fakeGh({ threads: { 9: existing }, files: ["src/b.ts"] });
    const r = postFindingsGithub(f.api, REPO, 9, findings, false, NO_SECRETS);
    expect(r.skipped).toEqual(["9-R1-1"]);
    expect(r.posted).toEqual(["9-R1-2", findings[2]!.id]);
    const all = fakeGh({ threads: { 9: threadsPage(findings.map((x, i) => ({ id: `T${i}`, bodies: [threadBody(x)] }))) } });
    expect(postFindingsGithub(all.api, REPO, 9, findings, false, NO_SECRETS).posted).toEqual([]);
    expect(all.calls.map((c) => c.document)).toEqual(["threads"]);
  });

  it("refuses to post while the caller already holds a pending review, so its drafts are not published", () => {
    const f = fakeGh({ pendingReviews: 1 });
    expect(() => postFindingsGithub(f.api, REPO, 9, parseVerdict(verdict), false, NO_SECRETS)).toThrow(/pending review/);
    expect(f.calls.map((c) => c.document)).toEqual(["threads", "files"]);
  });

  it("discards its own review when a thread cannot be added, and reports the failure", () => {
    const f = fakeGh({ failAddThreadAt: 2 });
    expect(() => postFindingsGithub(f.api, REPO, 9, parseVerdict(verdict), false, NO_SECRETS)).toThrow(/boom/);
    expect(f.calls.map((c) => c.document)).toEqual(["threads", "files", "openReview", "addThread", "addThread", "discardReview"]);
  });

  // 519-R1-1: a failed submit left the review PENDING, and a re-run read its threads as posted and exited 0.
  it("discards its own review when the submit fails, names it when the discard fails too, and a re-run over a stuck draft refuses instead of skipping (519-R1-1)", () => {
    const findings = parseVerdict(verdict);
    const once = fakeGh({ failSubmit: true });
    expect(() => postFindingsGithub(once.api, REPO, 9, findings, false, NO_SECRETS)).toThrow(/submit failed/);
    expect(writes(once.calls)).toEqual(["openReview", "addThread", "addThread", "addThread", "submitReview", "discardReview"]);
    const stuck = fakeGh({ failSubmit: true, failDiscard: true });
    expect(() => postFindingsGithub(stuck.api, REPO, 9, findings, false, NO_SECRETS)).toThrow(/pending review PRR_new .* not discarded/);
    // The re-run: every finding sits in the run's own still-pending review.
    const rerun = fakeGh({ threads: { 9: threadsPage(findings.map((x, i) => ({ id: `T${i}`, bodies: [threadBody(x)], pending: true }))) }, pendingReviews: 1 });
    expect(() => postFindingsGithub(rerun.api, REPO, 9, findings, false, NO_SECRETS)).toThrow(/already has a pending review/);
    expect(writes(rerun.calls)).toEqual([]);
  });

  it("refuses a pull request that changes no file rather than posting nowhere", () => {
    const f = fakeGh({ files: [] });
    expect(() => postFindingsGithub(f.api, REPO, 9, parseVerdict(verdict), false, NO_SECRETS)).toThrow(/changes no file/);
  });
});

// 519-S1-1, 519-S2-1, 519-R2-1: the repository is public. A local path is sent as a placeholder and
// counted; a credential shape refuses the whole run, naming the rule and a hidden excerpt. Every planted
// value is built from pieces so this file holds no whole credential-shaped literal.
describe("public bodies (519-S1-1, 519-S2-1, 519-R2-1, 519-S3-1, 519-S4-1, 519-S5-1)", () => {
  const one = (why: string, id = "9-R1-1"): ReturnType<typeof parseVerdict> => parseVerdict({ mr: 9, pass: "defect", findings: [{ id, class: "c", severity: "important", why }] });
  // Posts one finding for real against the fake and returns what reached addThread, or the refusal.
  const send = (why: string, secrets: string[] = NO_SECRETS): { sent?: string; rewritten?: string[]; error?: string; writes: string[] } => {
    const g = fakeGh({ files: ["a.ts"] });
    try {
      const r = postFindingsGithub(g.api, REPO, 9, one(why), false, secrets);
      return { sent: g.calls.find((c) => c.document === "addThread")!.variables.body as string, rewritten: r.rewritten, writes: writes(g.calls) };
    } catch (e) {
      return { error: (e as Error).message, writes: writes(g.calls) };
    }
  };

  // The rules named on a finding's refusal lines (several rules can hide one match).
  const rulesOf = (error: string | undefined, id: string): string[] => (error ?? "").split("\n").filter((l) => l.startsWith(`  ${id}: `)).flatMap((l) => l.slice(id.length + 4).split(": \"")[0]!.split(", "));

  // 519-S2-1: each shape the round-2 probe sent with no environment-held value.
  const shapes: [string, string, string][] = [
    ["SUPABASE_SERVICE_ROLE_KEY assignment", "SUPABASE_SERVICE_ROLE_KEY=" + "Zq8xY2wV4uT6sR0pN1mLqq", "credential-named value"],
    ["SERVICE_ROLE_KEY assignment", "SERVICE_ROLE_KEY: " + "Zq8xY2wV4uT6sR0pN1mLqq", "credential-named value"],
    ["a name ending in _KEY that redact-secrets does not name", "MAPBOX_KEY=" + "pk9Zq8xY2wV4uT6sR", "credential-named value"],
    ["a name ending in _SECRET", "STRIPE_WEBHOOK_SECRET=" + "whsec9Zq8xY2wV4uT6", "credential-named value"],
    ["bare sb_secret_", "sb_secret_" + "AbCdEfGhIjKlMnOpQrStUv", "vendor key prefix"],
    ["bare sk-ant-", "sk-ant-" + "api03-AbCdEfGhIjKlMn", "vendor key prefix"],
    ["bare sk-proj-", "sk-proj-" + "AbCdEfGhIjKlMn", "vendor key prefix"],
    ["bare sk-", "sk-" + "AbCdEf123456", "vendor key prefix"],
    ["bare npm_", "npm_" + "AbCdEfGhIjKl0123", "vendor key prefix"],
    ["bare AGE-SECRET-KEY-", "AGE-SECRET-KEY-" + "1QQQQQQQQQQQQ", "vendor key prefix"],
    ["bare gho_", "gho_" + "AbCdEfGh1234", "vendor key prefix"],
    ["bare ghp_", "ghp_" + "AbCdEfGh1234", "vendor key prefix"],
    ["bare ghs_", "ghs_" + "AbCdEfGh1234", "vendor key prefix"],
    ["bare ghu_", "ghu_" + "AbCdEfGh1234", "vendor key prefix"],
    ["bare glpat-", "glpat-" + "Zq8xY2wV4uT6", "vendor key prefix"],
    ["bare xoxa-", "xoxa-" + "1234567890-ab", "vendor key prefix"],
    ["bare xoxb-", "xoxb-" + "1234567890-ab", "vendor key prefix"],
    ["bare xoxp-", "xoxp-" + "1234567890-ab", "vendor key prefix"],
    ["a bare 40-character AWS secret", "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY", "base64 run of 32+"],
    ["a 32-character base64 run", "QUJDREVGR0hJSktMTU5PUFFS" + "U1RVVldYWVo0", "base64 run of 32+"],
    ["a bare 64-hex key", "9f86d081884c7d659a2feaa0c55ad015" + "a3bf4f1b2b0b822cd15d6c15b0f00a08", "hex run of key length"],
  ];
  it.each(shapes)("refuses %s, naming its rule, and sends and prints nothing of it", (_name, value, rule) => {
    const r = send(`the child printed ${value} at startup`);
    expect(r.writes).toEqual([]);
    expect(rulesOf(r.error, "9-R1-1")).toContain(rule);
    // A credential-named value or a redactSecrets pattern hides the rest of its line too (519-S5-1).
    expect(r.error).toMatch(/printed [^"]*\[hidden: [^\]]+\](?: at startup)?"/);
    expect(r.error).not.toContain(value);
  });

  // GitLab #2744: a credential after `=>`, behind a bracket key, under a camelCase name, after `?=` or `+=`, or as a call
  // argument. One rule in redactSecrets (the value side of any key or argument whose name is a credential name), so each
  // shape is refused by the "credential pattern" rule. Obvious placeholders only.
  const FAKE = "FAKEplaceholder123";
  const assignedShapes: [string, string][] = [
    ["a `=>` arrow with a quoted key", `'password' => '${FAKE}'`],
    ["a symbol key and `=>`", `:api_key => "${FAKE}"`],
    ["a bracket key", `config['password'] = '${FAKE}'`],
    ["a bracket key with a header name", `headers["X-Api-Key"] = "${FAKE}"`],
    ["a hash-style bracket key", `$cfg{'token'} => '${FAKE}'`],
    ["signingKey", `signingKey = '${FAKE}'`],
    ["accessKey", `accessKey: '${FAKE}'`],
    ["encryptionKey", `encryptionKey = ${FAKE}`],
    ["masterKey", `masterKey = "${FAKE}"`],
    ["passphrase", `passphrase = '${FAKE}'`],
    ["pass", `pass = '${FAKE}'`],
    ["`?=`", `PASSWORD ?= ${FAKE}`],
    ["`+=`", `password += '${FAKE}'`],
    ["`:=`", `client_secret := ${FAKE}`],
    ["a full-width equals sign", `password＝'${FAKE}'`],
    ["a setter call", `setPassword("${FAKE}")`],
    ["a builder call", `.withApiKey('${FAKE}')`],
    ["sshpass -p", `sshpass -p ${FAKE} ssh host`],
    ["mysql -p attached", `mysql -p${FAKE} db`],
    ["a long flag", `curl --password ${FAKE} https://example.test`],
    ["a compound `??=`", `passphrase ??= "${FAKE}"`],
    ["a compound `||=`", `apiToken ||= '${FAKE}'`],
    ["blank spaces around an arrow", `password\u00a0=>\u00a0'${FAKE}'`],
    ["a string-literal key argument", `config.set("passphrase", "${FAKE}")`],
    ["a prefixed literal", `authKey = b"${FAKE}"`],
    ["a fallback literal", `const encryptionKey = process.env.ENC ?? "${FAKE}"`],
  ];
  it.each(assignedShapes)("refuses %s, naming the credential pattern, and shows nothing of the value", (_name, shape) => {
    const r = send(`the log held ${shape} and went on`);
    expect(r.writes).toEqual([]);
    expect(rulesOf(r.error, "9-R1-1")).toContain("credential pattern");
    expect(r.error).not.toContain(FAKE);
  });
  // The same shapes in one finding, in both orders: a verdict kept across the shapes would clear a later one.
  it.each([false, true])("refuses every shape of one finding that holds them all, none shown (reversed: %s)", (reversed) => {
    const lines = assignedShapes.map(([, shape]) => `see ${shape} here`);
    const r = send((reversed ? [...lines].reverse() : lines).join("\n"));
    expect(r.writes).toEqual([]);
    expect(r.error).not.toContain(FAKE);
    expect((r.error ?? "").match(/\[hidden: [^\]]+\]/g)?.length).toBeGreaterThanOrEqual(assignedShapes.length);
  });
  it.each([
    "the password field is rotated",
    "pass the token to the function",
    "bypass = true",
    "cacheKey = lookupTable",
    "masterKey: CryptoKey",
    "sortKey = ascending",
    "pass: true",
    "mkdir -p build and mysql -p mydatabase",
    "secrets.forEach(secret => rotate(secret))",
    "The CLI accepts --password on the command line",
    "const pass = findFreshPass(ctx, runner.module)",
    "getPassword(name) returns the stored hash",
    "compass = 'northwestern'",
  ])("still sends the neighbour of a credential shape: %s", (why) => {
    const r = send(why);
    expect(r.error).toBeUndefined();
    expect(r.sent).toContain(why);
  });

  // No limit turns a refusal into a send (GitLab #2744, round 2): a credential name of any length, bare or behind a dotted path,
  // at the lengths a bound once sat at (126 to 129) and far beyond, is refused with no trace of the value; so are the spellings
  // of a name that main's rule reads in any case and the aligned and compound forms.
  it.each([126, 127, 128, 129, 5_000].flatMap((n) => [[`a ${n}-character name`, `${"Q".repeat(n)}_SIGNING_KEY=${FAKE}`], [`a dotted path and a ${n}-character name`, `cfg.${"q".repeat(n)}_SIGNING_KEY=${FAKE}`]]))(
    "refuses %s ending in _SIGNING_KEY",
    (_name, shape) => {
      const r = send(`the log held ${shape} and went on`);
      expect(r.writes).toEqual([]);
      expect(r.error).not.toContain(FAKE);
      expect(r.error).toBeDefined();
    },
  );
  it.each([
    ["passPhrase", `passPhrase = '${FAKE}'`],
    ["pass_phrase", `pass_phrase => '${FAKE}'`],
    ["keyPassPhrase", `keyPassPhrase => '${FAKE}'`],
    ["17 blanks before an arrow", `'password'${" ".repeat(17)}=> '${FAKE}'`],
    ["a nodemailer pass", `auth: { user: 'svc', pass: '${FAKE}' }`],
  ])("refuses %s", (_name, shape) => {
    const r = send(`the log held ${shape} and went on`);
    expect(r.writes).toEqual([]);
    expect(r.error).not.toContain(FAKE);
    expect(r.error).toBeDefined();
  });

  // A name behind a number and a dot or dash (`1.SIGNING_KEY=`, `10.0.0.5-SERVICE_ROLE_KEY:`) is still a credential name
  // (GitLab #2744, round 3). Every prefix shape in front of every name and separator is refused, so a name read on main
  // and not at head fails here.
  const NUMBERED = ["1.", "2-", "10.0.0.5-", "0x1.", "3.4.5.", "9-8-", "1a.", "a.1.", "-1.", ".7-"].flatMap((prefix) =>
    ["SIGNING_KEY=", "SERVICE_ROLE_KEY: ", "token = ", "MAPBOX_KEY="].map((name): [string, string] => [prefix + name, `${prefix}${name}${FAKE}`]),
  );
  it.each(NUMBERED)("refuses a credential name behind a numbered prefix: %s", (_name, shape) => {
    const r = send(`the log held ${shape} and went on`);
    expect(r.writes).toEqual([]);
    expect(r.error).not.toContain(FAKE);
    expect(r.error).toBeDefined();
  });
  it.each([["a version and a host", "version 1.5.2 on 10.0.0.5-web: started, build 3.4-rc"], ["a numbered list", "1. the key point is simple\n2- the rotation is described"]])(
    "still sends the neighbour of a numbered prefix: %s",
    (_name, body) => {
      const r = send(body);
      expect(r.error).toBeUndefined();
    },
  );

  // GitLab #4017: the added anchor spellings excuse the link alone, never a shape listed above beside it.
  it.each(["10.12", "1-install", "oauth2-flow", "release-v1.4.0", "build--test", "L12C5-L20C9", "r1234567890"])("refuses every listed shape beside a link to #%s", (anchor) => {
    const link = `https://docs.example.com/guide#${anchor}`;
    for (const [, value] of [...shapes, ...assignedShapes, ...NUMBERED]) {
      for (const body of [`see ${link} where the child printed ${value} at startup`, `the log held ${value} and see ${link}`]) {
        expect(() => publishable([{ id: "9-R1-1", body }], []), body).toThrow(/refusing to publish/);
      }
    }
  });

  // Main's own assignment expression, copied here as the oracle: whatever it reads under a credential name, the check refuses.
  // A seeded generator (names with quotes, dots, dashes, numbers, brackets and prefixes; operators and blanks; values) runs every
  // body through the oracle and the whole check and asserts oracle-refused is a subset of refused (GitLab #2744, round 4).
  const MAIN_ASSIGNMENT = /(?<![A-Za-z0-9_])(["']?)([A-Za-z_][\w.-]*)\1\s*(?::|=(?![=>]))\s*["'`]?(?:(?:Bearer|Basic|Token|Digest)\s+)?([^\s"'`,;]+)/dgi;
  const CREDENTIAL_ENDINGS = /(?:_KEY|_SECRET|_TOKEN|password|passwd|token|secret)$/i;
  it("refuses at head every body main's assignment rule refuses (seeded, 4,000 bodies)", () => {
    let seed = 20_261_210;
    const rand = (n: number): number => {
      seed = (Math.imul(seed, 1_664_525) + 1_013_904_223) >>> 0;
      return seed % n;
    };
    const pick = <T,>(items: readonly T[]): T => items[rand(items.length)]!;
    const prefixes = ["", "", "env.", "env.", "1.", "10.0.0.5-", "2-", "-", ".", "a.", "a-", "0x1.", "cfg.", "x1.", "..", "--", "$", "@", "env['", 'env["', "[", "{", "_"];
    const names = ["SIGNING_KEY", "MAPBOX_KEY", "SERVICE_ROLE_KEY", "STRIPE_WEBHOOK_SECRET", "api_token", "token", "password", "Q".repeat(130) + "_SECRET"];
    const quotes = ["", "", '"', "'"];
    const operators = ["=", ":", " = ", ": ", "  =  ", "\t=\t", " : "];
    const tails = ["", "", "]", "']", '"]', "}"];
    const cases: { body: string; oracle: boolean }[] = [];
    for (let i = 0; i < 4_000; i++) {
      const q = pick(quotes);
      const body = `log: ${pick(prefixes)}${q}${pick(names)}${q}${pick(tails)}${pick(operators)}${pick(['"', "'", "", "`"])}${FAKE}${pick(["", '"', " tail", "'"])} end`;
      const oracle = [...body.matchAll(MAIN_ASSIGNMENT)].some((m) => CREDENTIAL_ENDINGS.test(m[2]!.replaceAll("-", "_")));
      cases.push({ body, oracle });
    }
    expect(cases.filter((c) => c.oracle).length).toBeGreaterThan(500);
    const sentThoughRefusedOnMain = cases.filter((c) => c.oracle && send(c.body).error === undefined).map((c) => c.body);
    expect(sentThoughRefusedOnMain.slice(0, 5)).toEqual([]);
  });
  it.each([
    ["a quoted name after a dot (Jenkinsfile)", `env."MAPBOX_KEY" = "${FAKE}"`],
    ["a quoted name after a dash", `x-"SIGNING_KEY": '${FAKE}'`],
  ])("refuses %s", (_name, shape) => {
    const r = send(`pipeline had ${shape} in a stage`);
    expect(r.writes).toEqual([]);
    expect(r.error).not.toContain(FAKE);
    expect(r.error).toBeDefined();
  });
  it("still sends the neighbours of a quoted name after a dot", () => {
    expect(send('the stage env."BUILD_ID" = "ok" ran').error).toBeUndefined();
    expect(send("cfg.'region' = 'eu-west' applied").error).toBeUndefined();
  });

  // Pure hex is sent only at 7 to 31 characters or as exactly 40 lower-case (a git sha); every other length
  // of 32 or more, and an upper-case run of 32 or more, is a key length.
  const sha = "9cb1cbfea08c07fc0701790c" + "1c4ad298c03217e7";
  it.each([
    ["a 40-hex commit sha", `fixed in ${sha}`],
    ["a 40-hex sha after a non-credential name", `sha: ${sha}`],
    ["a 12-hex short sha", `fixed in ${sha.slice(0, 12)}`],
    ["a 16-hex callKey hash", "src/review-threads-github.ts#createGhApi.graphql:execFileSync:" + "769e515656e1029d" + ":1"],
    ["a 31-hex run", `digest ${sha.slice(0, 31)}`],
  ])("sends %s", (_name, why) => {
    expect(send(why).sent, why).toContain(why);
  });
  it.each([
    ["a bare 32-hex token", "0f1e2d3c4b5a6978" + "8796a5b4c3d2e1f0"],
    ["a 39-hex run", sha.slice(0, 39)],
    ["a 41-hex run", sha + "a"],
    ["a 63-hex run", sha + sha.slice(0, 23)],
    ["a 64-hex run", sha + sha.slice(0, 24)],
    ["a 40-hex upper-case run", sha.toUpperCase()],
    ["a 32-hex upper-case run", sha.slice(0, 32).toUpperCase()],
  ])("refuses %s as a key length", (_name, value) => {
    const r = send(`the value ${value} leaked`);
    expect(rulesOf(r.error, "9-R1-1")).toContain("hex run of key length");
    expect(r.error).not.toContain(value);
  });

  it("hides the whole token a vendor prefix sits in, so the excerpt shows none of its other pieces", () => {
    const head = "abc" + "123456789";
    const tail = "XyZsecret" + "Tail12345";
    const r = send(`key pre.fix+sk-ant-${head}.${tail}/=x~y done`);
    expect(r.error).toMatch(/key \[hidden: vendor key prefix\] done/);
    for (const piece of [head, tail, "pre.fix", "x~y"]) expect(r.error).not.toContain(piece);
  });

  // 519-S3-1 to 519-S5-1: four fix rounds each found a value an exemption let through, so a credential
  // name followed by `=` or `:` and a value is refused whatever the value, and so is a credential-named
  // environment read. The value and the rest of its line are hidden, and the excerpt never shows another line.
  const credentialRules = ["credential-named value", "credential pattern", "credential-named environment read"];
  const P = "hunter2" + "hunter2";
  const Q = "Sup3r" + "S3cretFallback";
  const refusedHiding = (why: string, literal?: string): void => {
    const r = send(why);
    expect(r.writes).toEqual([]);
    expect(rulesOf(r.error, "9-R1-1").some((rule) => credentialRules.includes(rule))).toBe(true);
    if (literal !== undefined) expect(r.error).not.toContain(literal);
  };

  it.each([
    ["an 8-letter word password", "password=" + "sunshine"],
    ["an 11-letter capitalised word", "DB_PASSWORD=" + "Footballers"],
    ["a database default", "password: " + "postgres"],
    ["a word after a credential word with no separator", "the fixture sets password " + "princess"],
    ["a constant name", "token=" + "PROD_KEY_2024"],
    ["a letters-only dotted name", "secret=" + "Alpha.Bravo.Charlie"],
    ["a short word under a credential name", "GH_TOKEN=" + "abc"],
    ["a bracketed phrase", "secret=" + "[my secret]"],
  ])("refuses %s", (_name, why) => refusedHiding(why));

  // The forms rounds 3 and 4 sent as exempt are refused now: no value next to a credential name is sent.
  it.each([
    ["process.env", "api_key = process.env.KEY"],
    ["import.meta.env", "VITE_API_KEY: import.meta.env.VITE_API_KEY"],
    ["os.environ", "token = os.environ"],
    ["a bracketed environment read", "token = os.environ[\"API_TOKEN\"]"],
    ["Deno.env", "token = Deno.env.get(\"API_TOKEN\")"],
    ["a braced shell variable", "GITLAB_TOKEN=${GITLAB_TOKEN}"],
    ["a shell variable", "GITLAB_TOKEN=$CI_JOB_TOKEN"],
    ["an angle-bracket placeholder", "API_KEY=<your key here>"],
    ["asterisks", "password: ****"],
    ["an ellipsis", "token: ..."],
    ["a vocabulary noun", "set token: value in the header"],
    ["a vocabulary noun after Bearer", "an Authorization: Bearer header reaches the log"],
    ["the redaction marker", "secret: [REDACTED]"],
    ["a vocabulary state", "token: undefined when unset"],
    ["a credential-named read followed by prose", "process.env.API_KEY is read once at startup."],
    ["an assignment inside a code span", "passes `api_key = process.env.KEY` to the child"],
  ])("refuses the formerly exempt %s", (_name, why) => refusedHiding(why));

  // 519-S4-1 and 519-S5-1: the fallback lines the round-4 and round-5 probes saw sent, each refused with the
  // literal absent from the error.
  it.each([
    ["an || fallback in double quotes", "api_key = process.env.KEY || \"", P, "\""],
    ["an || fallback in single quotes", "api_key = process.env.KEY || '", Q, "'"],
    ["a ?? fallback under a name that is not a credential name", "const key = process.env.API_KEY ?? \"", "Q1w2E3r4T5y6", "\""],
    ["a weak-word fallback after a credential-named read", "password: process.env.DB_PASSWORD || \"", "sunshine", "\""],
    ["an unquoted fallback", "token = process.env.T || ", "abc123XYZ789", ""],
    ["a Python default argument", "const key = os.environ.get(\"API_KEY\", \"", "sunshine", "\")"],
    ["a mixed-case shell variable", "password=$", "uperSecret123", ""],
    ["a mixed-case braced shell variable", "password=${", "Hunter2Hunter2", "}"],
    ["a placeholder with digits", "token: <", "Sup3rS3cr3tValue", ">"],
    ["an environment read with a lower-case, digit-bearing name", "password=process.env.", P, ""],
    ["S5-1: a fallback quoted in a second code span", "`api_key = process.env.KEY` falls back to `\"", P, "\"`"],
    ["S5-1: a fallback in parentheses after the span", "`api_key = process.env.KEY` (fallback: `", Q, "`)"],
    ["S5-1: a default after a credential-named read in a span", "`SECRET_KEY = os.environ.get(\"SECRET_KEY\")` default `", Q, "`"],
    ["S5-1: an else after an os.environ read in a span", "`api_key = os.environ[\"KEY\"]` else `\"", P, "\"`"],
    ["S5-1: a test value after a placeholder in a span", "`token: <your token>` is replaced by `", Q, "` in tests"],
  ])("refuses %s, and shows nothing of the literal", (_name, head, literal, tail) => refusedHiding(head + literal + tail, literal));

  // Environment reads in other languages, under a variable name that is not a credential name.
  it.each([
    ["os.getenv", "key = os.getenv(\"API_KEY\", \"", P, "\")"],
    ["getenv", "$key = getenv('API_KEY') ?: '", P, "'"],
    ["System.getenv", "String key = System.getenv(\"API_KEY\") != null ? x : \"", P, "\""],
    ["ENV[...]", "key = ENV['API_KEY'] || '", P, "'"],
    ["ENV.fetch", "k = ENV.fetch(\"API_KEY\", \"", P, "\")"],
  ])("refuses a credential-named read by %s", (_name, head, literal, tail) => {
    refusedHiding(head + literal + tail, literal);
    expect(rulesOf(send(head + literal + tail).error, "9-R1-1")).toContain("credential-named environment read");
  });

  // Every former exempt form, alone and with each fallback or trailing shape after it, is refused, and the
  // suffix's literal never reaches the error.
  const forms = [
    "api_key = process.env.KEY", "VITE_API_KEY: import.meta.env.VITE_API_KEY", "token = os.environ", "token = os.environ[\"API_TOKEN\"]",
    "token = Deno.env.get", "token = Deno.env.get(\"API_TOKEN\")", "GITLAB_TOKEN=${GITLAB_TOKEN}", "GITLAB_TOKEN=$CI_JOB_TOKEN",
    "API_KEY=<your key here>", "password: ****", "token: ...", "set token: value", "secret: [REDACTED]", "token: undefined",
    "const key = process.env.API_KEY", "`api_key = process.env.KEY`",
  ];
  const suffixes: [string, string][] = [
    ["", ""], [" || \"" + P + "\"", P], [" || '" + Q + "'", Q], [" || abc123XYZ789", "abc123XYZ789"], [" || sunshine", "sunshine"],
    [" ?? \"Q1w2E3r4T5y6\"", "Q1w2E3r4T5y6"], [" ?? sunshine", "sunshine"], [" ? \"a\" : \"sunshine\"", "sunshine"], [" : sunshine", "sunshine"],
    [" + \"sunshine\"", "sunshine"], [" + sunshine", "sunshine"], [" || `sunshine${x}`", "sunshine"], [" `sunshine`", "sunshine"],
    [" or \"sunshine\"", "sunshine"], [" or sunshine", "sunshine"], [" else sunshine", "sunshine"], [" \"sunshine\"", "sunshine"],
    [" 'sunshine'", "sunshine"], ["||sunshine", "sunshine"], [" = sunshine", "sunshine"], [", \"sunshine\"", "sunshine"],
    [" Sunshine", "Sunshine"], [" sunshine2", "sunshine2"], [" falls back to `\"" + P + "\"`", P], ["\n" + P, P], ["\n  || \"" + P + "\"", P],
  ];
  it.each(forms.flatMap((form) => suffixes.map(([suffix, literal]) => [form, JSON.stringify(suffix), suffix, literal] as const)))("refuses %s followed by %s", (form, _shown, suffix, literal) => {
    refusedHiding(form + suffix, literal || undefined);
  });

  // Several assignments in one body are judged one by one, in either order.
  const clean = "the api_key = process.env.KEY line";
  const fallback = "password: process.env.DB_PASSWORD || '" + "sunshine" + "'";
  it.each([
    ["one then the other", `${clean}\n${fallback}`],
    ["the other then one", `${fallback}\n${clean}`],
    ["both on one line", `${clean}; ${fallback}`],
    ["prose, then an assignment, then prose", `an Authorization header reaches the log\n${fallback}\nthe token is read from the environment`],
  ])("refuses a body with an assignment among other lines: %s", (_name, why) => refusedHiding(why, "sunshine"));
  it("hides the rest of the line after a run redactSecrets hides, where a fallback literal sits", () => {
    const r = send(`the fixture sets password princess or ${Q} in CI`);
    expect(rulesOf(r.error, "9-R1-1")).toEqual(["credential pattern"]);
    expect(r.error).not.toContain(Q);
  });
  it("keeps an excerpt to its hit's line, so a literal on the line before or after is not shown", () => {
    refusedHiding(`the old default was ${P}\napi_key = process.env.KEY\n${Q} is the new one`, P);
    expect(send(`the old default was ${P}\napi_key = process.env.KEY\n${Q} is the new one`).error).not.toContain(Q);
  });

  // Ordinary prose that names a credential without a `name = value` or `name: value` form is still sent.
  it.each([
    "an Authorization header reaches the log",
    "the token is read from the environment",
    "the api_key setting is read at startup",
    "process.env.npm_lifecycle_event in a build",
    "the secret stays in the operator's keychain",
    "an Authorization header reaches the log\nthe token is read from the environment\n\n- one more point",
  ])("sends ordinary prose: %s", (why) => {
    const r = send(why);
    expect(r.error).toBeUndefined();
    expect(r.sent).toContain(why);
  });

  // 519-R2-1: the six ordinary sentences the round-2 probe saw refused, and its other rows, each
  // asserted on its own: [sentence, what is sent, or the rule that refuses it].
  const sentences: [string, { sent: string; paths: number } | { refused: string }][] = [
    ["Probe /private/tmp/" + "claude-0/s/000000000000/scratchpad/r519/probe.ts printed run2 skipped", { sent: "Probe [local path] printed run2 skipped", paths: 1 }],
    ["Raw log at /Users/" + "jdoe/.cache/claude-raw-logs/Harvey/x.log", { sent: "Raw log at [local path]", paths: 1 }],
    ["mkdtemp under os.tmpdir() writes /tmp/x", { sent: "mkdtemp under os.tmpdir() writes [local path]", paths: 1 }],
    ["an Authorization: Bearer header reaches the log", { refused: "credential-named value" }],
    ["the api_key = process.env.KEY line", { refused: "credential-named value" }],
    ["the /home/runner/work path in CI", { sent: "the [local path] path in CI", paths: 1 }],
    ["Raw log at ~/.cache/claude-raw-logs/Harvey/2026-12-09-x.log.", { sent: "Raw log at [local path].", paths: 1 }],
    ["checked out under /Volumes/ClientDisk/atc and /root/.config/gh", { sent: "checked out under [local path] and [local path]", paths: 2 }],
    ["set token: value in the header", { refused: "credential-named value" }],
    ["see https://github.com/john-harveyqa/Harvey/actions/runs/48263882915/job/148164265994", { sent: "actions/runs/48263882915/job/148164265994", paths: 0 }],
    ["redactSecretsWithoutQuotedValues on feature/sweep-2723-review-threads-github-long", { sent: "redactSecretsWithoutQuotedValues on feature/sweep-2723-review-threads-github-long", paths: 0 }],
    ["process.env.npm_lifecycle_event in a build", { sent: "process.env.npm_lifecycle_event in a build", paths: 0 }],
    ["an Authorization: Bearer " + "abcdEFGH12345678wxyz" + " header reaches the log", { refused: "credential-named value" }],
    ["the api_key = " + "Zq8xY2wV4uT6sR0pN1mL" + " line", { refused: "credential-named value" }],
    ["the api_key = sess." + "Zq8xY2wV4uT6sR0pN1mL" + " line", { refused: "credential-named value" }],
    ["passes `password: " + "hunter2hunter2" + "` to the child", { refused: "credential-named value" }],
    ["password=" + "lettersonlypassword", { refused: "credential-named value" }],
    // No separator, so only redactSecrets sees it.
    ["the password \"" + "0123456789abcdef0123456789abcdef" + "\" in the seed", { refused: "credential pattern" }],
    ["JWT " + "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U in the fixture", { refused: "base64 run of 32+" }],
  ];
  it.each(sentences)("%s", (sentence, outcome) => {
    const r = send(sentence);
    if ("sent" in outcome) {
      expect(r.error).toBeUndefined();
      expect(r.sent).toContain(outcome.sent);
      expect(r.rewritten).toEqual(outcome.paths ? [`9-R1-1: ${outcome.paths} local path${outcome.paths === 1 ? "" : "s"} replaced with [local path]`] : []);
    } else {
      expect(r.writes).toEqual([]);
      expect(rulesOf(r.error, "9-R1-1")).toContain(outcome.refused);
    }
  });

  it("refuses the whole run when one finding carries a credential, listing only that finding, in a dry run too, and its excerpt shows the placeholder, never the path or the value", () => {
    const token = "glpat-" + "Zq8xY2wV4uT6sR0pN1mL";
    const v = parseVerdict({ mr: 9, findings: [
      { id: "9-R1-1", class: "c", severity: "important", why: "fine" },
      { id: "9-R1-2", class: "c", severity: "important", why: `wrote /Users/someone/x.log holding ${token} on line 3` },
    ] });
    for (const dryRun of [true, false]) {
      const g = fakeGh();
      let message = "";
      try { postFindingsGithub(g.api, REPO, 9, v, dryRun, NO_SECRETS); } catch (e) { message = (e as Error).message; }
      expect(writes(g.calls)).toEqual([]);
      expect(message).toMatch(/^refusing to publish to GitHub; nothing was sent/);
      expect(message.split("\n").slice(1)).toEqual([expect.stringMatching(/^ {2}9-R1-2: vendor key prefix(, [a-z0-9 +-]+)*: "[^"]*wrote \[local path\] holding \[hidden: [^\]]+\](?: on line 3)?"$/), "  field findings[1].why of 9-R1-2 holds the refused text"]);
      expect(message).not.toContain(token);
      expect(message).not.toContain("/Users/someone");
    }
  });

  it("names every rewritten finding in one run, in order, whatever the order of the findings", () => {
    const a = { id: "9-R1-1", class: "c", severity: "important", why: "at /tmp/a and /tmp/b" };
    const b = { id: "9-R1-2", class: "c", severity: "important", why: "no path" };
    const c = { id: "9-R1-3", class: "c", severity: "important", why: "at /Users/x/c" };
    for (const order of [[a, b, c], [c, b, a]]) {
      const r = postFindingsGithub(fakeGh().api, REPO, 9, parseVerdict({ mr: 9, findings: order }), true, NO_SECRETS);
      const expected = { "9-R1-1": "9-R1-1: 2 local paths replaced with [local path]", "9-R1-3": "9-R1-3: 1 local path replaced with [local path]" };
      expect(r.rewritten).toEqual(order.flatMap((f) => (f.id in expected ? [expected[f.id as keyof typeof expected]] : [])));
    }
  });

  it("refuses a body quoting one of this environment's credential values, naming that rule, though no pattern knows its shape", () => {
    const held = "zq-operator-held-value-77";
    const r = send(`value was ${held} here`, [held]);
    expect(r.writes).toEqual([]);
    expect(rulesOf(r.error, "9-R1-1")).toContain("this environment's credential value");
    expect(r.error).not.toContain(held);
    expect(send(`value was ${held} here`).sent).toContain(held);
  });

  const prose = { class: "guard bypass via symlink", why: "an attacker reaches the sandbox root", fix: "check realpath first", confirmation: "ran the exploit" };
  const securityVerdicts = (why = prose.why): unknown[] => [
    { mr: 9, pass: "security", findings: [{ id: "9-S1-1", severity: "important", instances: [{ file: "src/a.ts", line: 2 }], ...prose, why }] },
    { mr: 9, findings: [{ id: "9-S1-1", severity: "important", instances: [{ file: "src/a.ts", line: 2 }], ...prose, why }] },
  ];

  it("publishes a security-pass finding in full, as a defect finding is, whether it is known by `pass` or by its -S id (GitLab#2742)", () => {
    for (const v of securityVerdicts()) {
      const g = fakeGh({ files: ["src/a.ts"] });
      expect(postFindingsGithub(g.api, REPO, 9, parseVerdict(v), false, NO_SECRETS).posted).toEqual(["9-S1-1"]);
      const body = g.calls.find((c) => c.document === "addThread")!.variables.body as string;
      for (const text of Object.values(prose)) expect(body).toContain(text);
      expect(body).toContain("<!-- harvey-review-finding: 9-S1-1 -->");
      expect(body).not.toContain("held privately");
    }
  });

  it("refuses a security-pass finding the egress check refuses, naming it, before any write, on a dry run and a real post (GitLab#2742)", () => {
    const token = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
    for (const v of securityVerdicts(`the child printed ${token}`)) {
      for (const dry of [true, false]) {
        const g = fakeGh({ files: ["src/a.ts"] });
        let message = "";
        try { postFindingsGithub(g.api, REPO, 9, parseVerdict(v), dry, NO_SECRETS); } catch (e) { message = (e as Error).message; }
        expect(message).toMatch(/refusing to publish to GitHub; nothing was sent/);
        expect(message).toMatch(/9-S1-1: vendor key prefix/);
        expect(message).not.toContain(token);
        expect(writes(g.calls)).toEqual([]);
      }
    }
  });

  it("replaces a local path in a security-pass finding and counts it, as for a defect finding (GitLab#2742)", () => {
    const g = fakeGh({ files: ["src/a.ts"] });
    const r = postFindingsGithub(g.api, REPO, 9, parseVerdict(securityVerdicts("seen at /home/runner/work/x/y.ts")[0]), false, NO_SECRETS);
    expect(r.rewritten).toEqual(["9-S1-1: 1 local path replaced with [local path]"]);
    expect(g.calls.find((c) => c.document === "addThread")!.variables.body as string).toContain("seen at [local path]");
  });

  it("gives a resolve reply the same treatment: a credential refuses before any call, a path is replaced in the reply sent", () => {
    const token = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
    const g = fakeGh();
    let message = "";
    try { resolveFindingGithub(g.api, REPO, 9, "9-R1-1", "fixed", `token ${token} rotated`, NO_SECRETS); } catch (e) { message = (e as Error).message; }
    expect(message).toMatch(/9-R1-1: vendor key prefix[^"]*: "Resolution: fixed token \[hidden: [^\]]+\](?: rotated)?"/);
    expect(message).not.toContain(token);
    expect(g.calls).toEqual([]);
    const [f] = parseVerdict(verdict);
    const ok = fakeGh({ threads: { 9: threadsPage([{ id: "T_hit", bodies: [threadBody(f!)] }]) } });
    expect(resolveFindingGithub(ok.api, REPO, 9, "9-R1-1", "wrong", "see /home/runner/work/x and an Authorization header", NO_SECRETS)).toEqual({ rewritten: ["9-R1-1: 1 local path replaced with [local path]"] });
    expect(ok.calls.find((c) => c.document === "reply")!.variables.body).toBe("Resolution: wrong see [local path] and an Authorization header");
  });
});

describe("resolveFindingGithub", () => {
  it("replies with the Resolution line on that finding's thread, then resolves it", () => {
    const [f] = parseVerdict(verdict);
    const g = fakeGh({ threads: { 9: threadsPage([{ id: "T_other", bodies: ["plain comment"] }, { id: "T_hit", bodies: [threadBody(f!)] }]) } });
    resolveFindingGithub(g.api, REPO, 9, "9-R1-1", "wrong", "argv holds a path only", NO_SECRETS);
    expect(g.calls.slice(1)).toEqual([
      { document: "reply", variables: { thread: "T_hit", body: "Resolution: wrong argv holds a path only" } },
      { document: "resolve", variables: { thread: "T_hit" } },
    ]);
    expect(() => resolveFindingGithub(g.api, REPO, 9, "9-R9-9", "fixed", "", NO_SECRETS)).toThrow(/no thread of yours for finding 9-R9-9/);
  });

  // GitLab #3912: a run killed at the write deadline may have landed, and the way out is to run it again.
  it("sends neither a reply that is already the caller's newest answer nor a resolve of a resolved thread", () => {
    const [f] = parseVerdict(verdict);
    const answer = "Resolution: wrong argv holds a path only";
    const again = (spec: Omit<ThreadSpec, "id">): string[] => {
      const g = fakeGh({ threads: { 9: threadsPage([{ id: "T_hit", ...spec }]) } });
      resolveFindingGithub(g.api, REPO, 9, "9-R1-1", "wrong", "argv holds a path only", NO_SECRETS);
      return writes(g.calls);
    };
    expect(again({ bodies: [threadBody(f!), `${answer}\r\n`] })).toEqual(["resolve"]);
    expect(again({ bodies: [threadBody(f!), answer], resolved: true })).toEqual([]);
    expect(again({ bodies: [threadBody(f!), answer, "Resolution: fixed abc"] })).toEqual(["reply", "resolve"]);
    expect(again({ bodies: [threadBody(f!), { body: answer, viewer: false, assoc: "COLLABORATOR" }] })).toEqual(["reply", "resolve"]);
  });

  it("does not answer a thread still sitting in an unsubmitted review", () => {
    const [f] = parseVerdict(verdict);
    const g = fakeGh({ threads: { 9: threadsPage([{ id: "T_draft", bodies: [threadBody(f!)], pending: true }]) } });
    expect(() => resolveFindingGithub(g.api, REPO, 9, "9-R1-1", "fixed", "", NO_SECRETS)).toThrow(/no thread/);
    expect(g.calls.map((c) => c.document)).toEqual(["threads"]);
  });
});

// 519-S1-2: anyone may comment on a public pull request.
describe("foreign threads and replies (519-S1-2)", () => {
  const [f1, f2] = parseVerdict(verdict);
  const foreignHead = { body: threadBody(f1!), viewer: false, assoc: "NONE" };

  it("still posts a finding whose only marker thread someone else wrote, says so, and never resolves that thread", () => {
    const g = fakeGh({ threads: { 9: threadsPage([{ id: "T_planted", bodies: [foreignHead] }]) }, files: ["src/b.ts"] });
    const r = postFindingsGithub(g.api, REPO, 9, [f1!], false, NO_SECRETS);
    expect(r.posted).toEqual(["9-R1-1"]);
    expect(r.foreign).toEqual(["#9 9-R1-1: marker thread T_planted not written by you, not used"]);
    const plan = postFindingsGithub(fakeGh({ threads: { 9: threadsPage([{ id: "T_planted", bodies: [foreignHead] }]) } }).api, REPO, 9, [f1!], true, NO_SECRETS);
    expect(plan.foreign).toHaveLength(1);
    const res = fakeGh({ threads: { 9: threadsPage([{ id: "T_planted", bodies: [foreignHead] }]) } });
    expect(() => resolveFindingGithub(res.api, REPO, 9, "9-R1-1", "wrong", "", NO_SECRETS)).toThrow(/no thread of yours/);
    expect(writes(res.calls)).toEqual([]);
  });

  it("counts a Resolution reply only from you or an OWNER, MEMBER or COLLABORATOR, and reports the rest", () => {
    const page = threadsPage([
      { id: "A", resolved: false, bodies: [threadBody(f1!), { body: "Resolution: wrong it is fine", viewer: false, assoc: "NONE" }] },
      { id: "B", resolved: true, bodies: [threadBody(f2!), { body: "Resolution: fixed abc", viewer: false, assoc: "COLLABORATOR" }, { body: "Resolution: not-material", viewer: false, assoc: "CONTRIBUTOR" }] },
      { id: "C", bodies: [foreignHead] },
    ]);
    const { rows, foreign } = collectRowsGithub(fakeGh({ threads: { 9: page } }).api, REPO, [9]);
    expect(rows.map((r) => `${r.id}:${r.answer}`)).toEqual(["9-R1-1:open", "9-R1-2:fixed"]);
    expect(foreign).toEqual([
      "#9 9-R1-1: 1 Resolution reply from NONE, not counted",
      "#9 9-R1-2: 1 Resolution reply from CONTRIBUTOR, not counted",
      "#9 9-R1-1: marker thread C not written by you, not used",
    ]);
  });
});

describe("counting GitHub threads", () => {
  const head = (id: string): string => `<!-- harvey-review-finding: ${id} -->`;
  const pr1 = threadsPage([
    { id: "a", resolved: true, bodies: [head("1-R1-1"), "Resolution: fixed abc"] },
    { id: "b", resolved: true, bodies: [head("1-R1-2"), "looks fine"] },
    { id: "c", bodies: [head("1-R1-3")], pending: true },
    { id: "d", bodies: ["ordinary review comment"] },
  ]);
  const pr2 = threadsPage([
    { id: "e", bodies: [head("2-R1-1")], createdAt: "2026-12-08T00:00:00Z" },
    { id: "f", resolved: true, bodies: [head("2-S1-1"), "Resolution: wrong", "Resolution: not-material moot"] },
  ]);

  // Several pull requests in one run, in both orders: the rows are each pull request's own.
  it.each([[[1, 2]], [[2, 1]]])("reads each pull request's threads by the same rules as GitLab (order %j)", (prs) => {
    const g = fakeGh({ threads: { 1: pr1, 2: pr2 } });
    const { rows, foreign } = collectRowsGithub(g.api, REPO, prs);
    expect(foreign).toEqual([]);
    const byId = Object.fromEntries(rows.map((r) => [r.id, `${r.mrIid}:${r.answer}`]));
    expect(byId).toEqual({ "1-R1-1": "1:fixed", "1-R1-2": "1:resolved-without-reason", "2-R1-1": "2:open", "2-S1-1": "2:not-material" });
    const c = countAnswers(rows, new Date("2026-12-01T00:00:00Z"), new Date("2026-12-31T00:00:00Z"));
    expect(c.byAnswer).toEqual({ fixed: 1, wrong: 0, intentional: 0, "not-material": 1, open: 1, "resolved-without-reason": 1 });
  });

  it("fails rather than classify a thread whose later comments were not read", () => {
    const page = threadsPage([{ id: "big", bodies: [head("1-R1-1")] }]) as { repository: { pullRequest: { reviewThreads: { nodes: { comments: { totalCount: number } }[] } } } };
    page.repository.pullRequest.reviewThreads.nodes[0]!.comments.totalCount = 101;
    expect(() => collectRowsGithub(fakeGh({ threads: { 1: page } }).api, REPO, [1])).toThrow(/101 comments/);
  });

  it("reads pull requests newest-updated first and stops at the first one older than the range, across pages", () => {
    const pages = [
      { nodes: [{ number: 7, updatedAt: "2026-12-09T00:00:00Z" }, { number: 3, updatedAt: "2026-12-05T00:00:00Z" }], pageInfo: { hasNextPage: true, endCursor: "c1" } },
      { nodes: [{ number: 5, updatedAt: "2026-12-02T00:00:00Z" }, { number: 1, updatedAt: "2026-11-01T00:00:00Z" }, { number: 4, updatedAt: "2026-10-01T00:00:00Z" }], pageInfo: { hasNextPage: true, endCursor: "c2" } },
    ];
    const seen: unknown[] = [];
    const api: GhApi = { graphql: (_d, v) => { seen.push(v.after); return { repository: { pullRequests: pages[seen.length - 1] } }; } };
    expect(prsUpdatedSince(api, REPO, new Date("2026-12-01T00:00:00Z"))).toEqual([7, 3, 5]);
    expect(seen).toEqual([null, "c1"]);
  });
});

// Re-read (read only) 2026-12-09 with the author fields, after the round trip on the closed scratch pull request.
describe("recorded GitHub review threads (scratch pull request john-harveyqa/Harvey#1, 2026-12-09)", () => {
  const apiOf = (name: string): GhApi => ({ graphql: () => load(name) });
  it("reads the round trip as fixed, wrong, resolved-without-reason and open, every comment the caller's own", () => {
    const { rows, foreign } = collectRowsGithub(apiOf("github-threads-answered.json"), REPO, [1]);
    expect(rows.map((r) => `${r.id}:${r.answer}`)).toEqual(["1-R1-1:fixed", "1-R1-2:wrong", "1-R1-3:resolved-without-reason", "1-V-97f6752f:open", "1-S2-1:open"]);
    expect(foreign).toEqual([]);
  });
  it("does not re-post a finding whose recorded thread carries its marker", () => {
    const f = parseVerdict({ mr: 1, findings: [{ id: "1-R1-1", class: "c", severity: "important", why: "w" }] });
    expect(postFindingsGithub(apiOf("github-threads-answered.json"), REPO, 1, f, false, NO_SECRETS)).toEqual({ posted: [], skipped: ["1-R1-1"], foreign: [], rewritten: [] });
  });
});

describe("createGhApi", () => {
  const dir = mkdtempSync(join(tmpdir(), "fake-gh-"));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  const fake = (reply: string): { bin: string; log: string } => {
    const bin = join(dir, `gh-${Math.random().toString(36).slice(2)}`);
    const log = `${bin}.json`;
    // The fake records its argv and the --input file's contents at call time (the adapter deletes the file after).
    writeFileSync(bin, `#!/bin/sh\nf=""\nprev=""\nfor a in "$@"; do if [ "$prev" = "--input" ]; then f="$a"; fi; prev="$a"; done\nnode -e 'const fs=require("fs");fs.writeFileSync(process.argv[1],JSON.stringify({argv:process.argv.slice(3),input:process.argv[2]?fs.readFileSync(process.argv[2],"utf8"):null}))' "${log}" "$f" "$@"\necho '${reply}'\n`);
    chmodSync(bin, 0o755);
    return { bin, log };
  };

  it("sends one allowlisted document and its variables in a JSON --input file to github.com, never as -f/-F fields", () => {
    const { bin, log } = fake('{"data":{"ok":true}}');
    expect(createGhApi(bin).graphql("reply", { thread: "T", body: "the :id route and {owner}/{repo}" })).toEqual({ ok: true });
    const rec = JSON.parse(readFileSync(log, "utf8")) as { argv: string[]; input: string };
    expect(rec.argv.slice(0, -1)).toEqual(["api", "--hostname", "github.com", "--method", "POST", "graphql", "--input"]);
    const sent = JSON.parse(rec.input) as { query: string; variables: unknown };
    expect(sent.query).toMatch(/^mutation\(\$thread:ID!,\$body:String!\)\{addPullRequestReviewThreadReply/);
    expect(sent.variables).toEqual({ thread: "T", body: "the :id route and {owner}/{repo}" });
    expect(rec.argv.join(" ")).not.toContain(":id route");
  });

  it("refuses a document outside the allowlist before starting gh, and reads a GraphQL error as a failure", () => {
    const { bin, log } = fake('{"data":null,"errors":[{"message":"Could not resolve to a node"}]}');
    expect(() => createGhApi(bin).graphql("mergePullRequest" as "reply", {})).toThrow(/refusing unexpected GraphQL document/);
    expect(() => readFileSync(log)).toThrow();
    expect(() => createGhApi(bin).graphql("resolve", { thread: "T" })).toThrow(/GitHub GraphQL resolve: Could not resolve to a node/);
  });

  it("parseRepo takes owner/name only", () => {
    expect(parseRepo("john-harveyqa/Harvey")).toEqual(REPO);
    for (const bad of ["Harvey", "a/b/c", "a/../b c", "-x", ""]) expect(() => parseRepo(bad), bad).toThrow(/owner\/name/);
  });
});

// GitLab#3029: a source file named with its line is a place, not a credential-named key and value. Every file name here is
// synthetic; the values are built so this file holds no credential-shaped literal.
describe("a file reference whose name holds a credential word (GitLab#3029)", () => {
  const post = (v: unknown): { error?: string; sent?: string } => {
    const g = fakeGh({ files: ["a.ts"] });
    try {
      postFindingsGithub(g.api, REPO, 9, parseVerdict(v), false, NO_SECRETS);
      return { sent: g.calls.find((c) => c.document === "addThread")!.variables.body as string };
    } catch (e) {
      return { error: (e as Error).message };
    }
  };
  const finding = (why: string, instances?: { file: string; line: number }[]): unknown => ({ mr: 9, pass: "defect", findings: [{ id: "9-R1-1", class: "c", severity: "important", why, ...(instances ? { instances } : {}) }] });
  const refused = (error?: string): boolean => /credential-named value/.test(error ?? "");

  it.each([
    "the suite counts one probe too few (auth-attack.ts:400)",
    "the suite counts one probe too few, see auth-attack.ts:400 and auth-attack.ts:627.",
    "the identity probe reads it at src/pentest/token-identity-probe.ts:300-310",
    "the secret loader src/pentest/secret-loader.py:12:4 builds it",
    "the password helper at password-helper.tsx:7, then more text",
    "the fixture src/detectors/__fixtures__/positive/lib/auth.ts.txt:12 holds it",
    "the pinned copy src/__fixtures__/secret-redact-main-abc/secret-redact.ts.pinned:88 holds it",
    "the client file Services/TokenService.cs:41-52 builds it",
    "the client file ios/Auth/PasswordStore.swift:9 builds it",
    "the extensionless script src/tools/secret-rotate:30 runs it",
    "the first (auth-attack.ts:400) and the second (secrets/token-probe.ts.txt:12:3).",
  ])("sends a file and line in prose: %s", (why) => {
    const r = post(finding(why));
    expect(r.error).toBeUndefined();
    expect(r.sent).toContain(why.slice(0, 30));
  });

  it("sends a structured instance whose file name holds a credential word", () => {
    const r = post(finding("w", [{ file: "src/pentest/token-identity-probe.ts", line: 300 }, { file: "src/pentest/auth-attack.ts", line: 400 }]));
    expect(r.error).toBeUndefined();
    expect(r.sent).toContain("Instances: src/pentest/token-identity-probe.ts:300, src/pentest/auth-attack.ts:400");
  });

  it.each([
    ["a *.ts.txt fixture", "src/detectors/__fixtures__/positive/lib/auth.ts.txt"],
    ["a *.pinned copy", "src/__fixtures__/secret-redact-main-abc/secret-redact.ts.pinned"],
    ["a client extension", "Services/TokenService.cs"],
    ["an extensionless path under a directory", "src/tools/secret-rotate"],
  ])("sends %s as the second structured instance", (_name, file) => {
    const r = post(finding("w", [{ file: "src/a.ts", line: 1 }, { file, line: 12 }]));
    expect(r.error).toBeUndefined();
    expect(r.sent).toContain(`${file}:12`);
  });

  it.each([
    [{ file: "src/a.ts", line: "12" }],
    [{ file: "src/a.ts", line: 0 }],
    [{ file: "src/a.ts", line: 1.5 }],
    [{ file: "src/a.ts" }],
    [{ file: 7, line: 3 }],
  ])("rejects an instance that is not a file and a positive integer line: %j", (instance) => {
    expect(() => parseVerdict(finding("w", [instance as { file: string; line: number }]))).toThrow(/positive integer line/);
  });

  it.each([
    ["a name with no extension", "the auth-attack:400 line"],
    ["an equals sign", "token-probe.ts=400 is set"],
    ["a space after the colon", "api-key.ts: 400 is set"],
    ["a non-numeric value", "password.ts:" + "hunter" + "xx9 is set"],
    ["a number with a letter after it", "secret-probe.ts:400x"],
    ["a quoted key", '"secret-probe.ts":400'],
    ["a seven-digit value", "secret-probe.ts:1234567"],
    ["an equals sign after the line", "auth-attack.ts:400 = " + "hunter" + "xx9"],
    ["an equals sign after the line, with no space", "auth-attack.ts:400=" + "hunter" + "xx9"],
    ["a colon-equals after the line", "auth-attack.ts:400 := " + "hunter" + "xx9"],
    ["a colon after the line", "auth-attack.ts:400: " + "hunter" + "xx9"],
    ["a colon after the line, with a space before it", "auth-attack.ts:400 : " + "hunter" + "xx9"],
    ["a credential word as the extension", "db.password:5432 is set"],
    ["a bare credential word with no slash", "password:400 is set"],
    ["a bare credential name", "token: 400"],
    ["a credential name after a reference", "auth-attack.ts:400 and password=" + "hunter" + "xx9"],
    ["a credential name on the same line after a reference", "see auth-attack.ts:400 then api_key: " + "hunter" + "xx9"],
    ["a leading slash with no path before it", "see /auth:400 for it"],
    ["a double slash", "see //token:400 for it"],
    ["a closing bracket then an equals sign after the line", "auth-attack.ts:400] = " + "hunter" + "xx9"],
    ["a comma then an equals sign after the line", "auth-attack.ts:400, = " + "hunter" + "xx9"],
    ["a quote then a colon after the line", "auth-attack.ts:400\"\n: " + "hunter" + "xx9"],
    ["a backtick then an equals sign after the line", "auth-attack.ts:400`= " + "hunter" + "xx9"],
  ])("still refuses %s", (_name, why) => {
    const r = post(finding(why));
    expect(r.sent).toBeUndefined();
    expect(refused(r.error) || /credential/.test(r.error ?? "")).toBe(true);
  });
});

// GitLab#3038: an invisible character between a credential name and its operator hid the assignment. The class is every format,
// control, combining and default-ignorable character, not the three the review named. Values are built from pieces.
describe("an invisible character inside a credential assignment (GitLab#3038)", () => {
  const VALUE = "hunter" + "xx9";
  const post = (why: string): string | undefined => {
    const g = fakeGh({ files: ["a.ts"] });
    try {
      postFindingsGithub(g.api, REPO, 9, parseVerdict({ mr: 9, pass: "defect", findings: [{ id: "9-R1-1", class: "c", severity: "important", why }] }), false, NO_SECRETS);
      return undefined;
    } catch (e) {
      return (e as Error).message;
    }
  };
  const THREE = ["\u200B", "\u00AD", "\u2060"];
  const CLASS = [...THREE, "\u200C", "\u200D", "\uFEFF", "\u034F", "\u061C", "\u180E", "\u202E", "\u2066", "\u3164", "\uFE0F", "\u0301", "\u0000", "\u0008", "\u{E0041}", "\u{1D173}"];
  const SHAPES: [string, (c: string) => string][] = [
    ["between the name and an equals sign", (c) => `password${c}=${VALUE}`],
    ["between the name and a colon", (c) => `password${c}: ${VALUE}`],
    ["inside the name", (c) => `pass${c}word = ${VALUE}`],
    ["after the operator", (c) => `api_key =${c} ${VALUE}`],
    ["before the name", (c) => `${c}token: ${VALUE}`],
    ["in a suffixed name", (c) => `client${c}_secret=${VALUE}`],
  ];

  it.each(THREE.flatMap((c) => SHAPES.map(([name, make]) => [`U+${c.codePointAt(0)!.toString(16).toUpperCase()} ${name}`, make(c)] as const)))("refuses %s", (_name, why) => {
    expect(post(why)).toMatch(/credential-named value/);
  });

  it.each(CLASS.flatMap((c) => SHAPES.map(([name, make]) => [`U+${c.codePointAt(0)!.toString(16).toUpperCase()} ${name}`, make(c)] as const)))("refuses the rest of the class: %s", (_name, why) => {
    expect(post(why)).toMatch(/refusing to publish/);
  });

  it("hides the value in the excerpt, so the refusal itself does not publish it", () => {
    expect(post(`password\u200B=${VALUE}`)).not.toContain(VALUE);
  });

  // 154-S1-1: the refusal message quotes text around a hit; a held value that holds a variation selector, a joiner or a mark is
  // hidden in it, as written and with those characters taken out.
  it.each(["ab\u2764\uFE0F cd", "cafe\u0301ine9", "\u{1F468}\u200D\u{1F469}x"])("hides the held value %j in the refusal message", (held) => {
    const g = fakeGh({ files: ["a.ts"] });
    const why = `the log shows ${held} then password\u200B=${VALUE}`;
    let message = "";
    try {
      postFindingsGithub(g.api, REPO, 9, parseVerdict({ mr: 9, pass: "defect", findings: [{ id: "9-R1-1", class: "c", severity: "important", why }] }), false, [held]);
    } catch (e) {
      message = (e as Error).message;
    }
    expect(message).toMatch(/refusing to publish/);
    expect(message).not.toContain(held);
    expect(message).not.toContain(["\u200D", "\uFE0F", "\u0301"].reduce((text, mark) => text.replaceAll(mark, ""), held));
    expect(message).not.toContain(VALUE);
  });

  it("sends a body whose invisible characters hold nothing credential-shaped, as written", () => {
    const why = "the label\u200B reads caf\u00E9\u0301 and a soft\u00ADhyphen";
    const g = fakeGh({ files: ["a.ts"] });
    postFindingsGithub(g.api, REPO, 9, parseVerdict({ mr: 9, pass: "defect", findings: [{ id: "9-R1-1", class: "c", severity: "important", why }] }), false, NO_SECRETS);
    expect(g.calls.find((c) => c.document === "addThread")!.variables.body).toContain(why);
  });

  // The file-and-line exemption must not become the way round: the citation is exempt only when it holds no invisible character,
  // and a credential read through the invisible characters is refused whatever sits around the citation.
  it.each([
    ["a citation whose line holds one", "see auth-attack.ts:4\u200B00 for it"],
    ["a citation whose colon is hidden from the key", "see auth-attack.ts\u200B:400 for it"],
    ["a bare word that only looks like a citation", "see password\u200B:400 for it"],
    ["an operator after the line, past an invisible character", `auth-attack.ts:400\u200B = ${VALUE}`],
    ["an operator after the line, past a bracket and an invisible character", `auth-attack.ts:400]\u200B= ${VALUE}`],
  ])("does not exempt %s", (_name, why) => {
    expect(post(why)).toMatch(/refusing to publish/);
  });

  it("still sends a bare citation when an invisible character sits elsewhere in the body", () => {
    const why = "the loader at src/pentest/secret-loader.py:12 builds it\u200B";
    const g = fakeGh({ files: ["a.ts"] });
    postFindingsGithub(g.api, REPO, 9, parseVerdict({ mr: 9, pass: "defect", findings: [{ id: "9-R1-1", class: "c", severity: "important", why }] }), false, NO_SECRETS);
    expect(g.calls.some((c) => c.document === "addThread")).toBe(true);
  });
});

// GitLab #3271: quoted JSON and test assertions inside a finding carry a value's escaped form and written-out line breaks.
describe("text quoted in escaped form (GitLab #3271)", () => {
  it.each([["a quote", 'va"lue'], ["a backslash", "va\\lue"], ["a newline", "va\nlue"], ["a tab", "va\tlue"]])("refuses the JSON-escaped form of a held value containing %s, and hides it in the refusal", (_name, odd) => {
    const held = ["held", odd, "long", "enough"].join("-");
    const escaped = JSON.stringify(held).slice(1, -1);
    let message = "";
    try { publishable([{ id: "9-R1-1", body: `the assertion printed {"out":"${escaped}"} and stopped` }], [held]); } catch (e) { message = (e as Error).message; }
    expect(message).toMatch(/refusing to publish/);
    expect(message).toContain("this environment's credential value");
    expect(message).not.toContain(escaped);
  });

  it.each(["n", "r", "t", "b", "f", "u000a", "u001B"])("replaces a user-directory path that follows a written-out backslash-%s", (letter) => {
    const r = publishable([{ id: "9-R1-1", body: `expected "first line\\${letter}/Users/` + `someone/work/x.log" to equal` }], []);
    expect(r.sent[0]).toBe(`expected "first line\\${letter}[local path]" to equal`);
    expect(r.rewritten).toHaveLength(1);
  });

  // 226-S1-3: the path replacement cut the held value before it was looked for, and the rest of it was sent.
  it.each([["a path-shaped piece", "abcdef:/tmp/" + "zzzz9999"], ["a written-out line break before a path", "abcdef\\n/tmp/" + "zzzz9999"]])("refuses a held value containing %s, where the path rule would cut it", (_name, held) => {
    expect(() => publishable([{ id: "9-R1-1", body: `the probe printed ${held} once` }], [held])).toThrow(/this environment's credential value/);
  });

  // 226-S2-1: the refusal for such a value printed the text around it, where only some rules had been applied.
  it.each([["a 64-character hex value", "ab12".repeat(16)], ["a credential-named assignment", "DB_AUTH=" + "hunter2xyz"]])("does not print %s that sits next to a held value cut by the path rule", (_name, other) => {
    const held = "abcdef:/tmp/" + "zzzz9999";
    for (const body of [`${held} ${other}`, `${other} ${held}`, `x ${other} ${held} y`]) {
      let message = "";
      try { publishable([{ id: "9-R1-1", body }], [held]); } catch (e) { message = String(e); }
      expect(message).toContain("this environment's credential value");
      expect(message).not.toContain(other.slice(-10));
      expect(message).not.toContain("zzzz9999");
    }
  });

  // 226-S3-1: a path recognised after a written-out escape ran on through the credential name, and the value was sent.
  it.each([
    ["a name after a file and line", `"\\n/home/bob/app/config.yml:12:api_key: ${"Zx98Yw76" + "Vu54"}"`],
    ["a name straight after a file", `the test printed "\\n/home/bob/app/config.yml:${["pass", "word"].join("")}: ${"Zx98Yw76" + "Vu54"}"`],
    ["a name as the last path piece", `"\\t/tmp/app/${["pass", "word"].join("")}: ${"Zx98Yw76" + "Vu54"}"`],
  ])("refuses %s when the path follows a written-out escape", (_name, body) => {
    let message = "";
    try { publishable([{ id: "9-R1-1", body }], []); } catch (e) { message = String(e); }
    expect(message).toContain("refusing to publish");
    expect(message).not.toContain("Vu54");
  });

  // 226-S4-1: the reading with invisible characters taken out was built from text whose path had already taken the name.
  it.each(["\u200b", "\u00ad", "\u2060"])("refuses a name that ends a path after a written-out escape and is split from its colon by an invisible character: %#", (invisible) => {
    for (const name of ["DB_AUTH", "SMTP_AUTH", "SIGNING_KEY"]) {
      let message = "";
      try { publishable([{ id: "9-R1-1", body: `"\\n/home/bob/app/${name}${invisible}: ${"Zx98Yw76" + "Vu54"}"` }], []); } catch (e) { message = String(e); }
      expect(message, name).toContain("refusing to publish");
      expect(message, name).not.toContain("Vu54");
    }
  });

  // 226-S4-2: an excerpt cut from the text as sent showed the value whose name the path had taken.
  it("does not print a value behind a path-taken name when a second credential follows on the line", () => {
    const first = "Zx98Yw76" + "Vu54";
    let message = "";
    try { publishable([{ id: "9-R1-1", body: `"\\n/home/bob/app/config.yml:api_key: ${first} DB_AUTH=${"hunter2" + "xyz"}"` }], []); } catch (e) { message = String(e); }
    expect(message).toContain("refusing to publish");
    expect(message).not.toContain(first);
    expect(message).not.toContain("hunter2" + "xyz");
  });

  // 226-S3-2: a quoted key and colon used up the start of the assignment inside its value.
  it.each([`the probe printed {"line": "DB_AUTH=${"Zx98Yw76" + "Vu54"}"}`, `{"stdout":"stripe_key: ${"Zx98Yw76" + "Vu54"}"}`, `note: see: DB_AUTH=${"Zx98Yw76" + "Vu54"}`])("refuses a credential-named assignment inside the value of an ordinary key: %#", (body) => {
    expect(() => publishable([{ id: "9-R1-1", body }], [])).toThrow(/credential-named value/);
  });

  // 226-S2-2: a pattern covering exactly the held value's span relabelled the hit, and the cut value was sent.
  it("refuses a held value cut by the path rule when a credential pattern covers the same span", () => {
    const held = "abcdef:/tmp/" + "zzzz9999";
    expect(() => publishable([{ id: "9-R1-1", body: `passphrase: ${held}` }], [held])).toThrow(/refusing to publish/);
  });

  it("still leaves a word that merely ends in n, r or t before a slash alone", () => {
    for (const body of ["run/tmp/x is a relative path", "the amount/home figure", "a\\x/tmp/y"]) expect(publishable([{ id: "9-R1-1", body }], []).sent[0], body).toBe(body);
  });
});

// GitLab #3287: two quoted forms of a path were sent unchanged, and three refusal messages could show
// part of a value the other reading had recognised.
describe("paths in quoted log lines, and excerpts of a refused body (GitLab #3287)", () => {
  const user = "/home/" + "someone";
  it.each([["one backslash before each slash", "\\/"], ["two backslashes before each slash", "\\\\/"]])("replaces a user-directory path written with %s", (_name, sep) => {
    const path = `${user}/work/x.log`.replaceAll("/", sep);
    const r = publishable([{ id: "9-R1-1", body: `the report held {"file":"${path}"} and stopped` }], []);
    expect(r.sent[0]).toBe('the report held {"file":"[local path]"} and stopped');
    expect(r.rewritten).toHaveLength(1);
  });

  it.each([["a raw colour sequence", "\u001b[31m"], ["a raw sequence of two codes", "\u001b[1;31m"], ["backslash-u001b", "\\u001b[31m"], ["backslash-x1b", "\\x1b[0m"], ["backslash-033", "\\033[36m"], ["backslash-e", "\\e[2m"]])("replaces a user-directory path directly after %s", (_name, colour) => {
    const r = publishable([{ id: "9-R1-1", body: `FAIL ${colour}${user}/work/x.test.ts done` }], []);
    expect(r.sent[0]).toBe(`FAIL ${colour}[local path] done`);
  });

  it.each(["v", "0", "x0a"])("replaces a user-directory path that follows a written-out backslash-%s", (letter) => {
    expect(publishable([{ id: "9-R1-1", body: `first\\${letter}${user}/x.log end` }], []).sent[0]).toBe(`first\\${letter}[local path] end`);
  });

  // 238-S1-1: with a backslash shut out of the account name, a path that ended there was sent whole.
  it.each([["a written-out line break", "\\n"], ["a written-out colour reset", "\\u001b[0m"], ["a trailing backslash", "\\"], ["an escaped space", "\\ "]])("replaces a path that ends at the account name and is followed by %s", (_name, tail) => {
    for (const path of [user, user.replaceAll("/", "\\/"), "/Users/" + "someone"]) {
      const r = publishable([{ id: "9-R1-1", body: `{"cwd":"${path}${tail}"} done` }], []);
      expect(r.sent[0]).toBe(`{"cwd":"[local path]${tail.endsWith(" ") ? " " : tail.endsWith("[0m") ? "[0m" : ""}"} done`);
    }
  });

  it("replaces a bare user directory closed by an escaped quote, with plain and with backslashed slashes", () => {
    for (const path of [user, user.replaceAll("/", "\\/")]) expect(publishable([{ id: "9-R1-1", body: `"{\\"cwd\\":\\"${path}\\"}" done` }], []).sent[0]).toBe('"{\\"cwd\\":\\"[local path]"}" done');
  });

  // 238-R1-1: main refused this on the text as it would be sent; with the path not recognised it was sent.
  it("still refuses a short password before a written-out line break and a bare user directory", () => {
    expect(() => publishable([{ id: "9-R1-1", body: `psql -p` + `ab1\\n${user}\\" x` }], [])).toThrow(/in the text as it would be sent; no excerpt is shown/);
  });

  // 238-R2-1: a root with its trailing slash and a backslash where the account name would start.
  it("replaces a home root followed by a written-out line break and an account name, as before", () => {
    expect(publishable([{ id: "9-R1-1", body: `{"ls":"/home/\\n` + `someone\\nother"} done` }], []).sent[0]).toBe('{"ls":"[local path]"} done');
  });
  it("still refuses a short password before a written-out line break and a home root with nothing after it", () => {
    expect(() => publishable([{ id: "9-R1-1", body: `psql -p` + `ab1\\n/home/\\" x` }], [])).toThrow(/in the text as it would be sent; no excerpt is shown/);
  });

  // 238-S2-1: tools write an account name whose first letter is not ASCII with an escape in front.
  it.each([["a four-hex-digit escape", "\\u00e9"], ["a two-hex-digit escape", "\\xc3\\xa9"], ["an octal escape", "\\303\\251"]])("replaces a user directory whose name starts with %s, as before", (_name, first) => {
    expect(publishable([{ id: "9-R1-1", body: `{"cwd":"/Users/${first}` + `milie/work"} done` }], []).sent[0]).toBe('{"cwd":"[local path]"} done');
  });
  it("still refuses a short password before a written-out line break and a user directory whose name starts with an escape", () => {
    expect(() => publishable([{ id: "9-R1-1", body: `psql -p` + `ab1\\n/Users/\\u00e9` + `milie x` }], [])).toThrow(/in the text as it would be sent; no excerpt is shown/);
  });

  it("reads a long run of backslashes in time linear in its length", () => {
    const started = performance.now();
    publishable([{ id: "9-R1-1", body: "\\".repeat(60_000) }], []);
    expect(performance.now() - started).toBeLessThan(5_000);
  });

  it.each(["C:\\new\\tmp\\x stays", "the film/home cinema, the alarm/tmp switch and from/tmp", "and\\/or, [31m/home is not a colour code", "a term/home/thing and item[0m/tmp/x"])("leaves ordinary text alone: %s", (body) => {
    expect(publishable([{ id: "9-R1-1", body }], [])).toEqual({ sent: [body], rewritten: [] });
  });

  // 226-R3-1: the invisible character kept the held value from matching as written, and the path rule cut it.
  it.each(["\u200b", "\u00ad"])("refuses a held value with a path-shaped piece and an invisible character inside it: %#", (invisible) => {
    const held = "abcdef:/tmp/" + "zzzz9999";
    const body = `the probe printed "${held.slice(0, 3)}${invisible}${held.slice(3)}" once`;
    let message = "";
    try { publishable([{ id: "9-R1-1", body }], [held]); } catch (e) { message = String(e); }
    expect(message).toContain("this environment's credential value, in text a local-path replacement had cut; no excerpt is shown");
    expect(message).not.toContain("zzzz9999");
  });

  // 226-R3-2: an excerpt for another hit on the line showed the part of the cut held value outside the path.
  it("prints one line and no excerpt for a body whose held value the path rule cut", () => {
    const held = "abcdef99:/tmp/" + "zzzz9999";
    let message = "";
    try { publishable([{ id: "9-R1-1", body: `saw ${held} and DB_AUTH=` + "hunter2xyz here" }], [held]); } catch (e) { message = String(e); }
    expect(message.split("\n").slice(1)).toEqual(["  9-R1-1: this environment's credential value, in text a local-path replacement had cut; no excerpt is shown"]);
  });

  // 226-R5-1: the as-written excerpt hid only what the as-written reading recognised.
  it("names an as-written hit by rule alone when the reading without invisible characters finds a match too", () => {
    const split = "API\u200b_KEY=" + "wxyz1234wxyz";
    let message = "";
    try { publishable([{ id: "9-R1-1", body: `DB_AUTH=` + `hunter2xyz then ${split}` }], []); } catch (e) { message = String(e); }
    const lines = message.split("\n").slice(1);
    expect(lines[0]).toMatch(/^ {2}9-R1-1: credential-named value(?:, [a-z -]+)*, in the text as written; no excerpt is shown$/);
    expect(lines[1]).toMatch(/^ {2}9-R1-1: \(invisible characters taken out\) credential-named value[a-z, -]*: /);
    expect(message).not.toContain("wxyz1234wxyz");
    expect(message).not.toContain("hunter2xyz");
  });
});

// GitLab #3314: forms main missed too, found by the reviews of GitHub PR 238.
describe("the remaining quoted path forms (GitLab #3314)", () => {
  const user = "/home/" + "someone";
  const esc = user.replaceAll("/", "\\/");
  it.each([["a four-hex-digit escape", "\\u00e9"], ["a two-hex-digit escape", "\\xc3\\xa9"], ["an octal escape", "\\303\\251"]])("replaces an escaped-slash user directory whose name starts with %s", (_name, first) => {
    expect(publishable([{ id: "9-R1-1", body: `{"cwd":"\\/Users\\/${first}` + `milie\\/work"} done` }], []).sent[0]).toBe('{"cwd":"[local path]"} done');
  });

  it.each([["a colour with colon separators", "\u001b[38:2:255:0:0m"], ["a written-out colour with colon separators", "\\u001b[38:5:196m"], ["an erase-line sequence", "\u001b[2K"], ["a written-out erase-line sequence", "\\x1b[K"], ["a private-mode sequence", "\u001b[?25l"]])("replaces a user-directory path directly after %s", (_name, control) => {
    for (const path of [user, esc]) expect(publishable([{ id: "9-R1-1", body: `FAIL ${control}${path}/work/x.test.ts done` }], []).sent[0]).toBe(`FAIL ${control}[local path] done`);
  });

  it.each(["item[2K/tmp/x stays", "a list[0]/home is not a control sequence", "see [K/root for the key"])("leaves ordinary text alone: %s", (body) => {
    expect(publishable([{ id: "9-R1-1", body }], [])).toEqual({ sent: [body], rewritten: [] });
  });

  // From the security review of PR 238, round 3: a run that opened at an earlier root ended at the
  // space inside this machine's own home directory, and the rest of the account name was sent.
  it("takes this machine's home directory whole when its name holds a space and a run reaches it after a backslash", () => {
    const home = process.env.HOME;
    process.env.HOME = "/Users/" + "Some One";
    try {
      const own = process.env.HOME;
      expect(publishable([{ id: "9-R1-1", body: `saw /tmp\\${own}/work and ${own}/x done` }], []).sent[0]).toBe("saw [local path] and [local path] done");
    } finally {
      if (home === undefined) delete process.env.HOME;
      else process.env.HOME = home;
    }
  });

  // 240-R1-1, 240-S1-1: the same home directory written with a backslash before each slash, reached
  // by a run that opened at an earlier root, was cut at the space.
  it.each([
    ["a bare user-directory root and a written-out line break", "\\/home\\n"],
    ["a bare user-directory root", "\\/home"],
    ["an escaped-slash user directory that starts with an escape, in a path list", "\\/Users\\/\\u00e9" + "milie\\/bin:"],
    ["a temp file after an erase-line sequence, in a path list", "\u001b[2K/tmp/x.log:"],
    ["an escaped-slash temp root", "\\/tmp"],
  ])("takes this machine's home directory whole when its name holds a space, written with escaped slashes after %s", (_name, before) => {
    const home = process.env.HOME;
    process.env.HOME = "/Users/" + "Some One";
    try {
      const own = process.env.HOME.replaceAll("/", "\\/");
      const sent = publishable([{ id: "9-R1-1", body: `{"out":"${before}${own}\\/work"} done` }], []).sent[0];
      expect(sent).not.toContain("One");
      expect(sent).not.toContain("work");
      expect(sent?.endsWith('"} done')).toBe(true);
    } finally {
      if (home === undefined) delete process.env.HOME;
      else process.env.HOME = home;
    }
  });

  // 240-S2-1: taken whole, the home directory took the credential name behind it, and the value
  // after the quote was sent where main had refused the body. The name stands before the last slash of
  // its path, so the check of names inside a path (283-R1-1) does not read it: only the check of the
  // text to be sent does.
  it.each([["a bare user-directory root and a backslash", "/home\\"], ["a temp root and a backslash", "/tmp\\"], ["an escaped-slash path list", "\\/home\\/bob\\/bin:"]])("still refuses a credential assignment behind this machine's home directory when its name holds a space, after %s", (_name, before) => {
    const home = process.env.HOME;
    process.env.HOME = "/Users/" + "Some One";
    try {
      const body = `grep: ${before}${process.env.HOME}/process.env.API_` + `KEY/??"` + "kq7Lm2Zx9TfR4bVn" + `" found`;
      expect(() => publishable([{ id: "9-R1-1", body }], [])).toThrow(/in the text as it would be sent; no excerpt is shown/);
    } finally {
      if (home === undefined) delete process.env.HOME;
      else process.env.HOME = home;
    }
  });

  // 240-S3-1: a new opening starts a run main does not start. That run ends inside the first spelling
  // of this machine's own root, so the second one opens a run of its own and takes the credential name,
  // which main leaves standing and refuses on.
  it.each(["/Users/" + "Some One", "/Users/" + "Some(One)"].flatMap((root) => [
    ["a raw erase-line sequence", "\u001b[2K/home/bob"],
    ["a written-out erase-line sequence", "\\x1b[K/home/bob"],
    ["a raw colour with colon separators", "\u001b[38:5:196m/home/bob"],
    ["a written-out colour with colon separators", "\\u001b[38:5:196m/home/bob"],
    ["a directory name that is a written-out line break", "\\/Users\\/\\n"],
  ].map(([name, opening]) => [name!, root, opening!])))("still refuses a credential assignment when its own root stands twice in one run, after %s (home %s)", (_name, root, opening) => {
    const home = process.env.HOME;
    process.env.HOME = root;
    try {
      const body = `grep: ${opening}:${root.replaceAll("/", "\\/")}\\/bin:${root}/process.env.API_` + `KEY/??"` + "kq7Lm2Zx9TfR4bVn" + `" found`;
      expect(() => publishable([{ id: "9-R1-1", body }], [])).toThrow(/in the text as it would be sent; no excerpt is shown/);
    } finally {
      if (home === undefined) delete process.env.HOME;
      else process.env.HOME = home;
    }
  });
});

describe("this machine's own roots that hold a stop character, whatever follows them (GitLab #3319)", () => {
  const HOME = "/Users/" + "Some One";
  const withRoots = <T>(home: string, temp: string, run: () => T): T => {
    const was = { HOME: process.env.HOME, TMPDIR: process.env.TMPDIR };
    Object.assign(process.env, { HOME: home, TMPDIR: temp });
    try { return run(); } finally {
      for (const [name, value] of Object.entries(was)) if (value === undefined) delete process.env[name]; else process.env[name] = value;
    }
  };
  const sentOf = (body: string): string => publishable([{ id: "a", body }], NO_SECRETS).sent[0]!;

  it.each([
    ["a colon and a path list", `${HOME}:/usr/bin`, "[local path]"],
    ["a colon and a message", `${HOME}: No such file`, "[local path]: No such file"],
    ["a full stop", `look in ${HOME}.`, "look in [local path]."],
    ["a second entry of the list", `PATH=${HOME}:${HOME}`, "PATH=[local path]"],
    ["an exclamation mark", `gone, ${HOME}!`, "gone, [local path]!"],
  ])("replaces the home directory whole when its name holds a space and %s follows it", (_name, body, sent) => {
    expect(withRoots(HOME, "/var/folders/zz/T", () => sentOf(body))).toBe(sent);
  });

  it.each([
    ["alone", "", "[local path]"],
    ["before a file", "/f.txt", "[local path]"],
    ["before a colon", ": x", "[local path]: x"],
    ["before a full stop", ".", "[local path]."],
  ])("replaces a temp root inside the home directory, with its own space, whole: %s", (_name, tail, sent) => {
    expect(withRoots(HOME, `${HOME}/My Temp`, () => sentOf(`${HOME}/My Temp${tail}`))).toBe(sent);
  });

  it.each([
    ["plain slashes", "/private/var/folders/zz/My Temp/T/x"],
    ["escaped slashes", "/private\\/var\\/folders\\/zz\\/My Temp\\/T/x"],
    ["mixed slashes", "/private/var\\/folders/zz\\/My Temp/T/x"],
  ])("replaces a temp root with a space reached through the private prefix after a control sequence: %s", (_name, path) => {
    expect(withRoots(HOME, "/var/folders/zz/My Temp/T", () => sentOf(`\u001b[31m${path}`))).toBe("\u001b[31m[local path]");
  });

  it("counts one replacement where the two expressions meet, and sends the bodies of one run alike in either order", () => {
    const bodies = [{ id: "a", body: `PATH=${HOME}:/usr/bin` }, { id: "b", body: `${HOME}. and /tmp/x` }];
    for (const run of [bodies, [...bodies].reverse()]) {
      const { sent, rewritten } = withRoots(HOME, "/var/folders/zz/T", () => publishable(run, NO_SECRETS));
      expect(Object.fromEntries(run.map((b, i) => [b.id, sent[i]]))).toEqual({ a: "PATH=[local path]", b: "[local path]. and [local path]" });
      expect([...rewritten].sort()).toEqual(["a: 1 local path replaced with [local path]", "b: 2 local paths replaced with [local path]"]);
    }
  });

  // What is now replaced after the root can hold a credential name; the refusal does not move (criterion 3).
  it.each([
    ["a name in the run after a colon", `${HOME}:API_` + `KEY "kq7Lm2Zx9TfR4bVn"`],
    ["a value after the colon", `${HOME}: DB_AUTH=hunter2` + "xyz"],
    ["a dotenv file name", `${HOME}:x/.env: kq7Lm2Zx` + "9TfR4bVn"],
  ])("still refuses %s", (_name, body) => {
    expect(() => withRoots(HOME, "/var/folders/zz/T", () => sentOf(body))).toThrow(/nothing was sent/);
  });
});

describe("the assignment search on an unbroken chain of name-and-colon pairs (GitLab #3306)", () => {
  // Characters every expression match held, a count that wall time does not move. Reading each value whole made this
  // grow with the square of the chain: every search restarts inside the value before it.
  const matched = (body: string): number => {
    const original = RegExp.prototype.exec;
    let total = 0;
    RegExp.prototype.exec = function (this: RegExp, text: string) {
      const found = original.call(this, text);
      if (found) total += found[0].length;
      return found;
    };
    try { publishable([{ id: "a", body }], NO_SECRETS); } finally { RegExp.prototype.exec = original; }
    return total;
  };

  it.each(["a:", "line=", "a.b:", "a-b=c:"])("matches a number of characters linear in the length of a chain of %s", (unit) => {
    const chain = (n: number): string => unit.repeat(n / unit.length);
    const [short, long] = [matched(chain(3600)), matched(chain(7200))];
    expect(long).toBeLessThan(2.5 * short);
    expect(long).toBeLessThan(40 * 7200);
  });

  it.each([
    ["a credential name far down the chain", `${"a:".repeat(200)}DB_AUTH=hunter2` + "xyz"],
    ["a value that itself holds further pairs", "DB_AUTH=a:b:c=hunter2" + "xyz"],
  ])("still refuses %s", (_name, body) => {
    expect(() => publishable([{ id: "a", body }], NO_SECRETS)).toThrow(/credential-named value/);
  });
});
