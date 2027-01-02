// GitLab #3507 — a GitLab read that skips src/rate-limit-retry.ts fails on the first HTTP 429 of an account every
// session shares. Every line of production src and tools that starts a string with `glab` (bare or by path, so a shell
// command too), hands `glab` to exec, or names a GitLab REST or GraphQL root is found from the tree here; a new one
// fails until the read goes through that module, or is listed below with why it does not.
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { readRecursiveSafe } from "./fs-walk.js";

const ROOT = resolve(import.meta.dirname, "..");
// An escaped quote is not the start of a string: error messages quote `glab api` that way (GitLab #3582).
const SITE = /(?<!\\)["'`](?:[^"'`\s]*\/)?glab(?=["'`\s])|\bexec(?:Sync)?\(\s*["'`][^"'`]*\bglab\b|\/api\/(?:v4|graphql)|CI_API_V4_URL|HARVEY_GITLAB_API_URL/;

/** The number of matching lines of each file, and why those lines need no retry of their own. */
const LISTED: Readonly<Record<string, { lines: number; why: string }>> = {
  "src/rate-limit-retry.ts": { lines: 1, why: "the shared reader itself: `glab api` with the HTTP 429 waits" },
  "src/mac-owed-gitlab.ts": { lines: 1, why: "the shared-Mac queue's GraphQL query and writes, which a path-only reader cannot make: every call goes through retryOnRateLimit, a write only on HTTP 429" },
  "src/cli/validate-acceptance.ts": { lines: 1, why: "the REST root handed to gitLabHttp, whose reads retryingGitLabRead (src/acceptance-gitlab.ts) retries on HTTP 429, a transient 502, 503 or 504 and a transport failure" },
  "src/review-threads.ts": { lines: 1, why: "createGlabApi's program name: GET goes through glabJsonReader; its POST and PUT writes are not reads and are not retried" },
  "src/review-replay.ts": { lines: 2, why: "the brief's rule against reading GitLab, and recognising a `glab` command in a replayed reviewer's transcript; it runs nothing" },
  "src/cli/review-replay.ts": { lines: 1, why: "names the reviewer's empty glab config directory; its GitLab reads go through glabJsonReader" },
  "src/cli/test-deps.ts": { lines: 1, why: "NOT through the shared reader: main's test manifest from GitLab's package registry; a failed read, 429 included, is printed and the run is FULL" },
  "src/trackers/scoped-tokens.ts": { lines: 1, why: "setup instructions for a client's token; it reads nothing" },
  "src/trackers/from-env.ts": { lines: 1, why: "NOT through the shared reader: a client's GitLab tracker on the client's own token, not the shared account" },
  "src/scan/trufflehog-verification-policy.ts": { lines: 1, why: "a recorded reason that quotes a Jira GraphQL path TruffleHog calls; not GitLab, and it reads nothing" },
  "tools/issue-reference-census.mjs": { lines: 1, why: "the index's `source` text; its read goes through glabJsonReader" },
  "tools/local-yield.mjs": { lines: 7, why: "one spawn, whose HTTP 429 retryOnRateLimitAsync waits out, and six error messages that begin with the program's name" },
  "src/trackers/gitlab.ts": { lines: 2, why: "NOT through the shared reader: a client's GitLab tracker on the client's own token; src/trackers/rate-limit.ts paces and retries its filing" },
};

function sites(files: ReadonlyMap<string, string>): Record<string, number> {
  const found: Record<string, number> = {};
  for (const [path, text] of files) {
    const lines = text.split("\n").filter((line) => !/^\s*(\/\/|\/?\*)/.test(line) && SITE.test(line)).length;
    if (lines > 0) found[path] = lines;
  }
  return found;
}

const production = (): Map<string, string> => new Map(
  ["src", "tools"].flatMap((top) => readRecursiveSafe(join(ROOT, top)).map((p) => `${top}/${p}`))
    .filter((p) => /\.[cm]?[jt]s$/.test(p) && !/\.test\.[cm]?[jt]s$/.test(p) && !/(^|\/)(__fixtures__|testing|node_modules)\//.test(p))
    .map((p) => [p, readFileSync(join(ROOT, p), "utf8")]),
);

describe("GitLab reads go through the shared reader (GitLab #3507)", () => {
  it("finds no `glab` or GitLab API line in src or tools beyond the listed ones", () => {
    const expected = Object.fromEntries(Object.entries(LISTED).filter(([, v]) => v.lines > 0).map(([k, v]) => [k, v.lines]));
    expect(sites(production())).toEqual(expected);
  });

  // The four shapes of GitLab #3582 that the walk used to miss; glabReader has its own test below.
  it.each([
    ["one shell string", 'execSync("glab api projects/1/issues");'],
    ["a shell string that sets a variable first", "execSync(`GITLAB_TOKEN=x glab api projects/1`);"],
    ["an absolute path to glab", 'execFileSync("/opt/homebrew/bin/glab", ["api", path]);'],
    ["a GraphQL URL", "await fetch(`${host}/api/graphql`, { method: \"POST\" });"],
  ])("reports a read written as %s", (_shape, line) => {
    expect(sites(new Map([["tools/planted.mjs", `${line}\n`]]))).toEqual({ "tools/planted.mjs": 1 });
  });

  it("walks tools scripts and every script extension", () => {
    expect([...production().keys()]).toEqual(expect.arrayContaining(["tools/local-yield.mjs", "tools/issue-reference-census.mjs", "tools/pii-classify.d.mts", "src/rate-limit-retry.ts"]));
  });

  it("reports a planted reader, by glab or over HTTP, and skips a comment", () => {
    const planted = new Map([
      ["cli/new-census.ts", 'const api = (p: string) => execFileSync("glab", ["api", p]);\n// "glab" in a comment\n'],
      ["new-fetch.ts", "await fetch(`https://gitlab.com/api/v4/projects/1/issues`);\n"],
    ]);
    expect(sites(planted)).toEqual({ "cli/new-census.ts": 1, "new-fetch.ts": 1 });
  });
});

// Review finding 314-S1-1: the callers build the argv, so each is bound to the reader's spawn-policy row and an edit
// there stales the row. The spawn guard alone sees only the reader's own child process.
const READER = "src/rate-limit-retry.ts";
const users = (files: ReadonlyMap<string, string>, name = /\bglab(Json)?Reader\b/): string[] => [...files]
  .filter(([path, text]) => path !== READER && text.split("\n").some((line) => !/^\s*(\/\/|\/?\*)/.test(line) && name.test(line)))
  .map(([path]) => path);

// GitLab #3582: glabReader hands the 429 back to its caller, so each file that names it says where the retry is.
const UNRETRIED: Readonly<Record<string, string>> = {
  "src/cli/validate-acceptance.ts": "hands it to readFromGlab for src/acceptance-gitlab.ts, whose retryingGitLabRead retries on HTTP 429",
};

describe("glabReader, which does not retry, is used only where listed (GitLab #3582)", () => {
  it("names no other production file", () => {
    expect(users(production(), /\bglabReader\b/)).toEqual(Object.keys(UNRETRIED));
  });

  it("finds a planted bare reader, under an alias too, and not glabJsonReader", () => {
    const planted = new Map([
      ["src/a.ts", 'import { glabReader as read } from "./rate-limit-retry.js";\n'],
      ["src/b.ts", "const api = glabJsonReader(\"b\");\n"],
    ]);
    expect(users(planted, /\bglabReader\b/)).toEqual(["src/a.ts"]);
  });
});

// GitLab #3745: the --github-pr gate reads over HTTP, not glab. gitLabHttp does not retry, so it is used only where the
// reader it returns goes straight into retryingGitLabRead; a second bare use fails here.
describe("gitLabHttp, which does not retry, is used only inside retryingGitLabRead (GitLab #3745)", () => {
  it("names no other production file", () => {
    expect(users(production(), /\bgitLabHttp\b/)).toEqual(["src/acceptance-github-pr.ts", "src/cli/validate-acceptance.ts"]);
  });

  it("makes one reader in the CLI and hands it to retryingGitLabRead", () => {
    const cli = production().get("src/cli/validate-acceptance.ts")!;
    expect(cli.match(/\bgitLabHttp\(/g)).toHaveLength(1);
    expect(cli).toContain("const http = gitLabHttp(");
    expect(cli.match(/\bhttp\b(?![-:./])/g)).toHaveLength(2);
    expect(cli).toContain("retryingGitLabRead(http, ");
  });
});

describe("every caller of the shared reader is an input of its spawn-policy row (GitLab #3507)", () => {
  it("lists each production file that uses glabReader or glabJsonReader", () => {
    const policy = JSON.parse(readFileSync(join(ROOT, "src", "secret-spawn-policy.json"), "utf8")) as { entries: { path: string; provenance: { inputs: { path: string }[] } }[] };
    const rows = policy.entries.filter((e) => e.path === READER);
    expect(rows).toHaveLength(1);
    const inputs = rows[0]!.provenance.inputs.map((i) => i.path);
    const callers = users(production());
    expect(callers).toContain("src/cli/priority-census.ts");
    expect(callers.filter((path) => !inputs.includes(path)), "add each caller to the inputs of the shared reader's row in src/secret-spawn-policy.json").toEqual([]);
  });

  it("finds a planted caller under either name, and skips a comment", () => {
    const planted = new Map([
      ["cli/a.ts", 'import { glabReader as read } from "../rate-limit-retry.js";\n'],
      ["cli/b.ts", "const api = glabJsonReader(\"b\");\n"],
      ["cli/c.ts", "// glabReader in a comment\n"],
    ]);
    expect(users(planted)).toEqual(["cli/a.ts", "cli/b.ts"]);
  });
});
