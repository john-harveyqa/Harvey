// GitLab #3507 — a GitLab read that skips src/rate-limit-retry.ts fails on the first HTTP 429 of an account every
// session shares. Every line of production src that names the `glab` program or a GitLab REST root is found from the
// tree here; a new one fails until the read goes through that module, or is listed below with why it does not.
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { readRecursiveSafe } from "./fs-walk.js";

const SRC = resolve(import.meta.dirname);
const SITE = /["'`]glab["'`]|\/api\/v4|CI_API_V4_URL|HARVEY_GITLAB_API_URL/;

/** The number of matching lines of each file, and why those lines need no retry of their own. */
const LISTED: Readonly<Record<string, { lines: number; why: string }>> = {
  "rate-limit-retry.ts": { lines: 1, why: "the shared reader itself: `glab api` with the HTTP 429 waits" },
  "cli/validate-acceptance.ts": { lines: 1, why: "the REST root handed to gitLabHttp, whose reads retryingGitLabRead (src/acceptance-gitlab.ts) retries on HTTP 429" },
  "review-threads.ts": { lines: 1, why: "createGlabApi's program name: GET goes through glabJsonReader; its POST and PUT writes are not reads and are not retried" },
  "review-replay.ts": { lines: 2, why: "the brief's rule against reading GitLab, and recognising a `glab` command in a replayed reviewer's transcript; it runs nothing" },
  "cli/review-replay.ts": { lines: 1, why: "names the reviewer's empty glab config directory; its GitLab reads go through glabJsonReader" },
  "cli/test-deps.ts": { lines: 1, why: "NOT through the shared reader: main's test manifest from GitLab's package registry; a failed read, 429 included, is printed and the run is FULL" },
  "trackers/scoped-tokens.ts": { lines: 1, why: "setup instructions for a client's token; it reads nothing" },
  "trackers/from-env.ts": { lines: 1, why: "NOT through the shared reader: a client's GitLab tracker on the client's own token, not the shared account" },
  "trackers/gitlab.ts": { lines: 2, why: "NOT through the shared reader: a client's GitLab tracker on the client's own token; src/trackers/rate-limit.ts paces and retries its filing" },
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
  readRecursiveSafe(SRC)
    .filter((p) => /\.(ts|mjs)$/.test(p) && !/\.test\.ts$/.test(p) && !/(^|\/)(__fixtures__|testing)\//.test(p))
    .map((p) => [p, readFileSync(join(SRC, p), "utf8")]),
);

describe("GitLab reads go through the shared reader (GitLab #3507)", () => {
  it("finds no `glab` or GitLab REST line in src beyond the listed ones", () => {
    const expected = Object.fromEntries(Object.entries(LISTED).filter(([, v]) => v.lines > 0).map(([k, v]) => [k, v.lines]));
    expect(sites(production())).toEqual(expected);
  });

  it("reports a planted reader, by glab or over HTTP, and skips a comment", () => {
    const planted = new Map([
      ["cli/new-census.ts", 'const api = (p: string) => execFileSync("glab", ["api", p]);\n// "glab" in a comment\n'],
      ["new-fetch.ts", "await fetch(`https://gitlab.com/api/v4/projects/1/issues`);\n"],
    ]);
    expect(sites(planted)).toEqual({ "cli/new-census.ts": 1, "new-fetch.ts": 1 });
  });
});
