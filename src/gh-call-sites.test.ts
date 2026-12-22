// GitLab #1423 — every production line that names the `gh` executable, classified by what a GitLab
// port would MEASURE, discovered from the tree rather than listed by hand. The GitHub account behind
// `gh` is suspended, so each of these answers 403/404 today; the loud failure is correct, and a port
// must not trade it for a silent zero.
//
//   shape 1 — mechanically portable: the same question has a GitLab answer over the same population.
//   shape 2 — portable, but the population changes: re-pointing the call silently changes what it
//             counts, so a port must restate the population in code, or the call is retired by DECISION.
//   shape 3 — historical: reads a jharvieux/* GitHub repo that no longer resolves at all.
//   shape 4 — live GitHub (GitLab #2723): reads or writes john-harveyqa/Harvey, where code review and
//             merging moved under GitLab #2721. Nothing to port back; it must name what it touches.
//
// Populations MEASURED 2026-10-21: GitLab Harvey has 47 merged MRs and 203 open issues
// (`glab api --include 'projects/:id/merge_requests?state=merged&per_page=1'` X-Total, same for
// opened issues); the local GitHub archive (~/.codex/issue-backups/github.com/jharvieux/Harvey) is an
// issue-only recovery of 1377 issues with no pull-request records; `curl
// https://api.github.com/repos/jharvieux/Harvey` answers HTTP 404.
//
// A new `"gh"` line anywhere in production src fails this file until it is classified here, and a row
// whose line was ported or deleted fails as stale, so the table stays bound to the tree.

import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { readRecursiveSafe } from "./fs-walk.js";

interface Site {
  readonly shape: 1 | 2 | 3 | 4;
  /** What the call reads or writes today. */
  readonly reads: string;
  /** For shape 2: the population a port would measure instead, named so the change is visible. */
  readonly population?: string;
}

const SITES: Readonly<Record<string, readonly Site[]>> = {
  "src/cli/guard-mutation-census.ts": [{
    shape: 1,
    reads: "`gh issue view <url> --json url`: confirms a NEW guard-mutation review row's remediation issue resolves before the baseline is rewritten. Rows already in the baseline are not re-checked; their GitHub URLs are historical (shape 3 by content, not by call).",
  }],
  "src/cli/relay-census.ts": [{
    shape: 3,
    reads: "GraphQL over `--repo jharvieux/Harvey` (the default): every issue, its comments and its closing-PR bodies. The repository answers 404; a GitLab re-founding is the shape-2 decision on #1423.",
    population: "as written: the suspended GitHub tracker. Re-founded: GitLab issues (imported GitHub bodies are fenced recovery text) plus GitLab MR closing relations — 47 merged MRs, not the GitHub PR population, which the archive does not hold",
  }],
  "src/cli/superseded-acceptance-census.ts": [{
    shape: 3,
    reads: "GraphQL over `--repo jharvieux/Harvey` (the default): closed issues and their comments. The repository answers 404; a GitLab re-founding is the shape-2 decision on #1423.",
    population: "as written: the suspended GitHub tracker's closed issues. Re-founded: GitLab issues, whose closed/open state was set by the migration import (#1426), not by the original close events",
  }],
  "src/github-read.ts": [{
    shape: 4,
    reads: "githubApi: `gh api <path>` (GET) against john-harveyqa/Harvey unless `escape-rate.ts --github-repo` names another: the `ci` workflow's push runs of main (red hours) and the merged flag of a pull request a bug issue's `Introduced-by: PR #N` names, for `escape-rate.ts` and `review-replay.ts --escapes` (GitLab #2726). Read-only; nothing to port back.",
  }],
  "src/review-replay.ts": [{
    shape: 4,
    reads: "gitlabReads: names the `gh` program so a replayed reviewer's `gh` call (or one through a shell, wrapper or script) is listed as a forge read (GitLab #2726). It runs nothing and reads nothing itself.",
  }],
  "src/review-threads-github.ts": [{
    shape: 4,
    reads: "createGhApi: `gh api --hostname github.com --method POST graphql --input <file>` under `review-threads.ts --forge github`, against john-harveyqa/Harvey unless `--repo` names another, sending only the module's allowlisted GraphQL documents: a pull request's review threads, changed files and pending-review count, the repository's pull requests by update time, and the review, thread, reply and resolve mutations that post and answer reviewer findings. The GitLab path stays on `glab` in src/review-threads.ts.",
  }],
  "src/review-threads-cloud.ts": [{
    shape: 4,
    reads: "ghRest: `gh api --hostname github.com --method GET|POST|DELETE <endpoint>` under `review-threads.ts --forge github --api rest`, against john-harveyqa/Harvey unless `--repo` names another (GitLab #3269). It is the route for a cloud session, which is refused GraphQL: it reads a pull request's review comments, reviews, files and threads, posts one file-level review comment per finding, replies, resolves, and deletes the comments of a run that failed part-way. Bodies travel in an `--input` file after the public-egress check of src/review-threads-github.ts. Nothing to port back: pull requests live on GitHub.",
  }],
  "src/review-verdicts.ts": [{
    shape: 4,
    reads: "createCommentsApi: `gh api --hostname github.com --method GET|POST repos/<owner>/<name>/issues/<pr>/comments` under `review-verdicts.ts`, against john-harveyqa/Harvey unless `--repo` names another (GitLab #3267). It lists a pull request's comments, page by page, to read a review verdict or a handoff back from a trusted author, and posts a verdict, the gate's summary or a handoff as one comment whose body travels in an `--input` file after the public-egress check. Nothing to port back: pull requests live on GitHub.",
  }],
  "src/cli/validate-acceptance.ts": [
    {
      shape: 2,
      reads: "`gh` wrapper, reached only under `--forge github`: PR bodies, closing-issue references, issue bodies/comments, and the `--act` close mutation. Since GitLab #1385 `--forge gitlab` reads the same questions through `glab api` (src/acceptance-gitlab.ts, the `glab` spawn beside this one); `--act` stays here, GitHub-only.",
      population: "re-founded under --forge gitlab: merged and open GitLab MR descriptions, where an MR is the change for issue N when its description carries an `ACCEPTANCE #N` line or a closing keyword (closes_issues is [] and closed_by mostly [] with autoclose off, MEASURED 2026-12-06), and a #N in an MR description is a GitLab iid of the project. The GitHub PR population (none archived) is what this line still reads. GitLab starts no pipeline on a description edit, so `--mr` re-reads the description after scoring and is run at merge time (#1345's forward requirement)",
    },
    { shape: 1, reads: "`gh repo view --json nameWithOwner`: the current repository's identity, used only to normalise owner/repo#N, under `--forge github`. Under `--forge gitlab` the project comes from `glab api projects/:id`." },
  ],
  "src/cli/validate-alert-paths.ts": [{
    shape: 1,
    reads: "`gh label list` and `gh issue view <tracking> --json state` under --labels: whether every marker label exists and every disclosure-hatch tracking issue is open. The registry it checks (.github/alert-paths.json) names GitHub workflow alert steps, which no longer execute, and its tracking numbers are GitHub numbers needing github-issue-map.csv.",
  }],
  "src/cli/validate-reasons.ts": [{
    shape: 1,
    reads: "GraphQL via ghOutput under --issues: every OPEN issue's body and comments, folded in as recorded-reason surfaces. GitLab answers the same question (open issues and notes) over the same tracker, whose GitHub-era issues were imported (203 open today).",
  }],
  "src/cli/validate-supervised-declines.ts": [{
    shape: 2,
    reads: "merged PR bodies (`gh pr list --state merged`, `gh pr view`, GraphQL for --all-history) scanned for unrelayed supervised-path declines.",
    population: "merged GitHub PR bodies (none survive in the archive) become merged GitLab MR descriptions — 47 today, all written after the migration, so a re-pointed --all-history silently covers a different, shorter history",
  }],
  // Product code, not Harvey's tracker: it opens a draft PR on a CLIENT's GitHub repository with the
  // operator's gh identity. Three lines name "gh": the runner's type, its error branch, and the call.
  "src/fix/transport.ts": [
    { shape: 1, reads: "CommandRunner type: the transport's executable is git or gh." },
    { shape: 1, reads: "defaultRunner error branch: withholds gh output on failure." },
    { shape: 1, reads: "openDraftPr: `gh api POST repos/{owner}/{repo}/pulls` with draft=true on the client checkout. Portable to a GitLab-hosted client as a draft MR; which client forges fix delivery supports is a product decision, and GitHub-hosted clients need a live GitHub identity, since the operator's gh token is the suspended one." },
  ],
};

const ROOT = resolve(import.meta.dirname, "..");
const GH_LITERAL = /"gh"/;

/** Production `.ts` files under src that name the gh executable, with the number of lines doing so. */
function discover(root: string): Record<string, number> {
  const found: Record<string, number> = {};
  for (const rel of readRecursiveSafe(join(root, "src"))) {
    if (!rel.endsWith(".ts") || rel.endsWith(".test.ts") || rel.includes("__fixtures__/")) continue;
    const lines = readFileSync(join(root, "src", rel), "utf8").split("\n").filter((line) => GH_LITERAL.test(line));
    if (lines.length) found[`src/${rel}`] = lines.length;
  }
  return found;
}

function problems(discovered: Record<string, number>, table: Readonly<Record<string, readonly Site[]>>): string[] {
  const out: string[] = [];
  for (const [file, count] of Object.entries(discovered)) {
    const rows = table[file]?.length ?? 0;
    if (rows !== count) out.push(`${file}: ${count} line(s) name "gh" but ${rows} are classified — classify each one (#1423)`);
  }
  for (const file of Object.keys(table)) if (!(file in discovered)) out.push(`${file}: classified but no longer names "gh" — stale row; delete it (#1423)`);
  for (const [file, rows] of Object.entries(table)) {
    for (const row of rows) if (row.shape === 2 && !row.population) out.push(`${file}: a shape-2 row must name the population a port would measure instead`);
  }
  return out;
}

describe("#1423 — every production gh call site is classified by what a GitLab port would measure", () => {
  it("classifies every discovered site and carries no stale row", () => {
    const discovered = discover(ROOT);
    expect(problems(discovered, SITES), JSON.stringify(discovered)).toEqual([]);
    // The population is the issue's: 11 lines across 8 files on 2026-10-17. A port SHRINKS it; a live
    // GitHub call (shape 4) adds one: 12 with src/review-threads-github.ts (GitLab #2723), 14 with src/github-read.ts and the replay's detector (GitLab #2726),
    // 15 with src/review-verdicts.ts (GitLab #3267), 16 with src/review-threads-cloud.ts (GitLab #3269).
    expect(Object.values(discovered).reduce((a, b) => a + b, 0)).toBe(16);
    expect(Object.values(SITES).flat().filter((s) => s.shape !== 4)).toHaveLength(11);
  });

  it("CONTROL — a new unclassified gh line fails", () => {
    const discovered = { ...discover(ROOT), "src/cli/new-gate.ts": 1 };
    expect(problems(discovered, SITES).join("\n")).toContain("src/cli/new-gate.ts: 1 line(s) name \"gh\" but 0 are classified");
  });

  it("CONTROL — a ported site whose row was kept fails as stale", () => {
    const discovered = { ...discover(ROOT) };
    delete discovered["src/cli/validate-reasons.ts"];
    expect(problems(discovered, SITES).join("\n")).toContain("src/cli/validate-reasons.ts: classified but no longer names \"gh\" — stale row");
  });

  it("CONTROL — a shape-2 row without a named population fails", () => {
    const table = { ...SITES, "src/cli/validate-supervised-declines.ts": [{ shape: 2 as const, reads: "merged PR bodies" }] };
    expect(problems(discover(ROOT), table).join("\n")).toContain("must name the population");
  });
});
