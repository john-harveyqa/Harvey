// The acceptance-criteria conservation gate (#1315) and its remainder-liveness half (#1316).
//
//   tools/harvey-tsx src/cli/validate-acceptance.ts --forge gitlab --mr <iid> [--repo <group/project>] [--json]
//   tools/harvey-tsx src/cli/validate-acceptance.ts --forge gitlab --body-file <path> [--json]
//   tools/harvey-tsx src/cli/validate-acceptance.ts --forge gitlab --closed-issue <iid>
//   tools/harvey-tsx src/cli/validate-acceptance.ts --forge gitlab --repo <group/project> --github-repo <owner/name> --github-pr <number> [--json]
//   tools/harvey-tsx src/cli/validate-acceptance.ts --forge github --pr <number> [--repo <owner/repo>] [--json]
//   tools/harvey-tsx src/cli/validate-acceptance.ts --forge github --closed-issue <number> [--act]
//   tools/harvey-tsx src/cli/validate-acceptance.ts --selftest | --selftest-close
//
// --forge names the tracker and is never inferred (GitLab #1385): a hosted vitest child inherits
// GITLAB_CI, and this checkout carries a GitLab and a GitHub remote. On GitLab the gate reads through
// `glab api` (src/acceptance-gitlab.ts), and an MR is the change for issue N when its description
// carries an `ACCEPTANCE #N` line or a closing keyword; `--act` stays GitHub-only, so nothing here
// writes to GitLab. The GitHub account is suspended, so `--forge github` answers 403 outside its tests.
//
// --github-pr (GitLab #2724) is the change after the move to GitHub: a pull request on --github-repo whose
// issues are on GitLab. The body comes from GitHub's REST API, every issue, its notes and its merged MRs from
// GitLab's (src/acceptance-github-pr.ts, over HTTP: a GitHub runner has no glab), and the merged pull requests
// of --github-repo are read as linked venues beside the merged MRs. In the body each issue is written
// `GitLab#N`; a bare `#N` in a grammar line, and any closing keyword, fails the gate. Tokens come from the
// environment: GITLAB_TOKEN (read_api) for GitLab, GH_TOKEN or GITHUB_TOKEN for GitHub. In GitHub Actions the
// report leaves out GitLab issue text, because the log of a public repository is public.
//
// Reads the PR body, finds every closing keyword, and asserts that each acceptance bullet of each
// issue it would close is mapped to `met` (with evidence), `split` (to a live remainder),
// `relayed` (to a question recorded ON the issue), or `ruled-unmet` (an attributed terminal
// operator ruling that remains explicitly not delivered). See src/acceptance-conservation.ts.
//
// --pr and --closed-issue evaluate THE SAME THING (#1562/#1581): the same venues — the body, every
// linked PR body (however many, minus the PR under test) and every comment on the issue, read
// cumulatively, one disposition per criterion across all of them — and, on --pr, the same close set,
// since `closingIssuesReferences` sees a Development-sidebar link that no keyword regex can. So a
// green --pr predicts the close verdict for the inputs read. A live --pr run re-reads its source
// head, exact body and normalized GitHub close set after scoring, before accepting the verdict.
// On pull_request events its source head is also bound to GITHUB_EVENT_PATH (#2204).
//
// PRE-FLIGHT, before the PR exists: write the body to a file and run
//   pnpm validate-acceptance --body-file <path> --repo <owner/repo>
// It reads the issues and their comments over `gh` exactly as --pr does, and names in its output the
// one thing it leaves unchecked without a PR number.
//
// Exit codes are three-valued ON PURPOSE, because the negative controls have to tell a gate that
// FAILED from a gate that could not RUN:
//   0  passed, or a green no-op (no closing keyword, no `remainder:` and no `follow-up:` line)
//   1  the gate failed — a criterion is unaccounted for, or a remainder is dead
//   2  the gate could not run (no input, `gh` unavailable, a seed that could not be planted)
// A CI negative control that accepted "non-zero" would go green on exit 2, which is the shape
// #1246 found in five recorded falsifiers: an input-redirect error read as "the blocker holds".
//
// --closed-issue is #1341's half: a PR body is not the only way an issue closes. It reads every PR
// GitHub links to the issue (which covers the Development sidebar) PLUS the issue's own comments,
// and holds that union to the same rules. `--act` runs the failure action — comment, label, re-open
// once — and is what the acceptance-close workflow calls.
//
// --selftest runs the gate over the hermetic scenario in acceptance-conservation.ts: healthy and
// violating bodies that must score in their declared directions, against a STUB checkout so
// the evidence-truth rules are exercised without depending on the working tree. It needs no network and no
// live issue state, so CI can prove the gate can still fail on a PR that closes nothing.
// --selftest-close does the same for the close path, one case per close path in both directions.
//
// --seed-drop-disposition / --seed-bare-evidence / --seed-remainder <n> / --seed-follow-up <n> plant
// the same violations into a REAL body (--pr / --body-file), mirroring validate-conservation.ts's
// --seed-* flags. A `follow-up: #N` line (#1048) is held to the same liveness as `remainder: #N`.

import "./sync-stdio.js";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { readEntriesSafe, readNamesSafe } from "../fs-walk.js";
import { recordDeclaredNoOp, recordMeasured } from "../ci-liveness.js";
import { assertNoSecretInArgv } from "../secret-argv.js";
import { fileURLToPath } from "node:url";
import {
  checkAcceptance,
  checkClosedIssue,
  closeActions,
  closeFailureComment,
  closeSelftestCases,
  formatAcceptance,
  formatClosedIssue,
  issueDoesNotExist,
  SELFTEST_LOOKUP,
  SELFTEST_WORLD,
  seedBareEvidence,
  seedDropDisposition,
  seedFollowUp,
  seedRemainder,
  selftestCases,
  type ClosingRef,
  type EvidenceWorld,
  type IssueLookup,
  type IssueRecord,
} from "../acceptance-conservation.js";
import { dispositionedIssues, gateRetryBudget, GitLabReadError, gitLabTracker, resolveProject, retryingGitLabRead, retryingGlabApi, UNMERGED_ORDER, type GitLabTracker, type GlabResult } from "../acceptance-gitlab.js";
import { blockingSleep, glabReader } from "../rate-limit-retry.js";
import { cliDeadlineSeconds, deadlineOptions, killedByDeadline, noAnswer } from "../host-deadline.js";
import { checkNewText } from "../review-replay-withheld.js";
import { asyncGitLab, eventHead, formatPublicAcceptance, gitBlobId, GitHubReadError, gitHubPulls, gitLabHttp, gitLabReferencesOnGitHub, httpGet, testTitles, withGitHubVenues } from "../acceptance-github-pr.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLOSE_LABEL = "acceptance-unaccounted";

const args = process.argv.slice(2);
const flag = (name: string): string | undefined => {
  const i = args.indexOf(name);
  return i === -1 ? undefined : args[i + 1];
};

function die(message: string): never {
  console.error(`✗ ${message}`);
  process.exit(2);
}

if (args.includes("--selftest") || args.includes("--selftest-close")) {
  const closing = args.includes("--selftest-close");
  console.log(`Acceptance gate self-test (${closing ? "close path, #1341" : "PR body, #1315/#1316"}) — a hermetic scenario, so a green run proves the gate PASSES and CAN FAIL.\n`);
  const scored = closing
    ? closeSelftestCases().map((c) => ({ name: c.name, expect: c.expect, actual: checkClosedIssue(c.input, c.lookup, undefined, SELFTEST_WORLD).ok ? "pass" : "fail" }))
    : selftestCases().map((c) => ({ name: c.name, expect: c.expect, actual: checkAcceptance(c.body, SELFTEST_LOOKUP, undefined, SELFTEST_WORLD, c.extras).ok ? "pass" : "fail" }));
  let broken = 0;
  for (const c of scored) {
    const good = c.actual === c.expect;
    if (!good) broken++;
    console.log(`  ${good ? "✓" : "✗"} ${c.name} — expected ${c.expect}, got ${c.actual}`);
  }
  if (broken > 0) {
    console.error(`\n✗ ${broken} self-test case(s) wrong. A gate that cannot fail on a planted violation is not evidence of anything (#350/#1065).`);
    process.exit(1);
  }
  console.log("\n✓ every healthy case passes and every seeded violation fails.");
  // #1568: the self-test is this gate's negative control, and a workflow that skipped it would be
  // green having proved nothing. The count is what it actually scored, not what it intended to.
  // Two literal call sites rather than one with a computed id: the registry test greps for
  // `recordMeasured("<gate>"`, so an id assembled at runtime would read as produced by nothing.
  if (closing) recordMeasured("acceptance-close-selftest", scored.length, "hermetic close-path cases scored in both directions");
  else recordMeasured("acceptance-selftest", scored.length, "hermetic PR-body cases scored in both directions");
  process.exit(0);
}

/**
 * The checkout, so `met` evidence can be checked for TRUTH and not only for shape (#1320 bounds
 * audit). Built here rather than in the pure module, and only for a real run — the hermetic
 * self-test above must not depend on the working tree.
 *
 * This is UNCONDITIONAL, so THIS CLI never takes the shape-only branch: `src/` and `package.json`
 * are the files it is running out of, and their absence throws here rather than degrading to a
 * disclosure. The `NOT ASSESSED  no checkout supplied` row is a property of the LIBRARY API —
 * `checkAcceptance` called without an `EvidenceWorld` — and the design doc says so rather than
 * describing a CLI branch that cannot be reached.
 */
function evidenceWorld(): EvidenceWorld & { titlesByBlob: Map<string, string[]> } {
  const titlesByBlob = new Map<string, string[]>();
  const walk = (dir: string): void => {
    for (const e of readEntriesSafe(dir).entries) {
      const p = join(dir, e.name);
      if (e.isDirectory) walk(p);
      else if (e.name.endsWith(".test.ts")) {
        const bytes = readFileSync(p);
        titlesByBlob.set(gitBlobId(bytes), testTitles(bytes.toString("utf8")));
      }
    }
  };
  walk(join(REPO_ROOT, "src"));
  const pkg = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8")) as { scripts?: Record<string, string> };
  return {
    topLevelEntries: new Set(readNamesSafe(REPO_ROOT).filter((n) => !n.startsWith("."))),
    pathExists: (p) => existsSync(resolve(REPO_ROOT, p)),
    scripts: new Set(Object.keys(pkg.scripts ?? {})),
    testNames: new Set([...titlesByBlob.values()].flat()),
    titlesByBlob,
  };
}

const hostSeconds = cliDeadlineSeconds();
/** A gh killed at its deadline ends the run with no verdict; a write killed there may have landed. */
function silentGh(request: string, write: boolean): never {
  die(`${write ? "outcome UNKNOWN, the write may have landed and nothing was retried: " : "there is no acceptance verdict: "}${noAnswer(request, hostSeconds)}`);
}

const isWrite = (ghArgs: string[]): boolean => /^(label create|issue (edit|comment|reopen)) /.test(ghArgs.join(" "));

const gh = (ghArgs: string[], input?: string): { status: number; stdout: string; stderr: string } => {
  assertNoSecretInArgv("validate-acceptance gh", ghArgs, [input]);
  const r = spawnSync("gh", ghArgs, { encoding: "utf8", input, ...deadlineOptions(hostSeconds) });
  if (killedByDeadline(r.error)) silentGh(`gh ${ghArgs.slice(0, 3).join(" ")}`, isWrite(ghArgs));
  if (r.error) die(`\`gh ${ghArgs.slice(0, 2).join(" ")}\` could not be run (${(r.error as NodeJS.ErrnoException).code ?? "spawn error"}). This gate needs an authenticated gh; reporting a pass here would be the silent omission it exists to prevent.`);
  if (r.status !== null) return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
  const ended = `gh was ended by ${r.signal ?? "a signal"} with no answer, so ${isWrite(ghArgs) ? "a write may have landed" : "the read did not complete"}`;
  return { status: 1, stdout: r.stdout ?? "", stderr: [(r.stderr ?? "").trim(), ended].filter(Boolean).join("; ") };
};

const repoFlag = flag("--repo");
const repoArgs = repoFlag ? ["--repo", repoFlag] : [];

/**
 * The repo whose name normalises `owner/repo#N` back to `#N`. Without it a body citing both `#1345`
 * and `jharvieux/Harvey#1345` fetches the same issue twice and reports it twice, so it is resolved
 * from the checkout rather than left to whether the caller happened to pass `--repo`. Resolution
 * failing is not fatal: the run is then exactly as un-normalised as it was before, which is a
 * duplicate row, not a wrong verdict.
 */
function currentRepo(): string | undefined {
  if (repoFlag) return repoFlag;
  const r = spawnSync("gh", ["repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner"], { encoding: "utf8", ...deadlineOptions(hostSeconds) });
  if (killedByDeadline(r.error)) silentGh("gh repo view", false);
  return r.status === 0 ? (r.stdout ?? "").trim() || undefined : undefined;
}

const forge = flag("--forge");
if (forge !== "gitlab" && forge !== "github") die("name the tracker with --forge gitlab (this project's tracker) or --forge github (the suspended GitHub account). It is not inferred: a CI variable reaches child processes it was not meant for, and this checkout has a remote on each forge.");
const onGitLab = forge === "gitlab";
// Refused before anything is read: on GitLab this tool writes nothing, so it can never re-open, label or close an issue there.
if (onGitLab && args.includes("--act")) die("--act (comment, label, re-open) is GitHub-only; on GitLab this gate is read-only. Run --closed-issue without --act and act on its report by hand.");
if (onGitLab && args.includes("--pr")) die("on GitLab pass --mr <iid>; --pr is the GitHub flag");
if (!onGitLab && args.includes("--mr")) die("--mr is the GitLab flag; on GitHub pass --pr <number>");

const readGlab = glabReader({ cwd: REPO_ROOT });
const glab = (path: string): GlabResult => {
  try {
    return readGlab(path);
  } catch (e) {
    die(`\`glab api\` could not be run (${(e as NodeJS.ErrnoException).code ?? "spawn error"}). This gate needs an authenticated glab; reporting a pass here would be the silent omission it exists to prevent.`);
  }
};

const rateLimit = {
  budget: gateRetryBudget(),
  onRetry: (seconds: number, answer: string) => console.error(`validate-acceptance: GitLab answered ${answer}; retrying in ${seconds} s`),
};
const githubRetry = {
  budget: rateLimit.budget,
  onRetry: (seconds: number, answer: string) => console.error(`validate-acceptance: GitHub answered ${answer}; retrying in ${seconds} s`),
};
const retriedGlab = retryingGlabApi(glab, { ...rateLimit, sleep: blockingSleep });

/** A GitLab read that failed for any reason but a confirmed missing issue stops the run: exit 2, never a pass or a zero. */
function fromGitLab<T>(read: () => T, during = ""): T {
  try {
    return read();
  } catch (e) {
    if (e instanceof GitLabReadError) die(`${e.message}${during}`);
    throw e;
  }
}

const githubPrFlag = flag("--github-pr");
const githubRepo = flag("--github-repo");
if (args.includes("--github-pr")) {
  if (!onGitLab) die("--github-pr reads the pull request's issues from GitLab: pass --forge gitlab");
  if (["--mr", "--closed-issue", "--body-file"].some((f) => args.includes(f))) die("--github-pr reads the change from GitHub; it takes no --mr, --closed-issue or --body-file");
  if (!githubPrFlag || !/^[1-9]\d*$/.test(githubPrFlag)) die("--github-pr needs a positive pull request number");
  if (!githubRepo) die("--github-pr needs --github-repo <owner/name>, the repository the pull request is on");
  if (!repoFlag) die("--github-pr needs --repo <group/project>: the GitLab project is read over HTTP, with no glab to resolve it from this checkout");
  if (process.env.GITHUB_ACTIONS === "true" && args.includes("--json")) die("--json would print GitLab issue text into a public GitHub Actions log; run it locally");
  if (!process.env.GITLAB_TOKEN) die("--github-pr needs GITLAB_TOKEN, a GitLab token with read_api that can read the project. In GitHub Actions it is the environment secret HARVEY_GITLAB_READ_TOKEN of the GitHub Environment `acceptance-gate`, whose deployment branches are main only; not a repository secret, which any workflow of a same-repository branch can read (.github/workflows/acceptance.yml); without it nothing was checked, so this is not a pass");
} else if (args.includes("--github-repo")) {
  // 522-R1-2: the close path, and the --body-file pre-flight, read the same venues as the pull request gate, so
  // each takes the GitHub repository whose merged pull requests disposition GitLab issues.
  if (!(args.includes("--closed-issue") || args.includes("--body-file")) || !onGitLab) die("--github-repo needs --github-pr <n>, or --closed-issue <n> or --body-file <path> with --forge gitlab");
  if (!githubRepo) die("--github-repo needs <owner/name>");
}

/** The merged pull requests of the GitHub repository, every page; a read that fails stops the run (exit 2). */
async function mergedOnGitHub(repo: string) {
  try {
    return await gitHubPulls(httpGet, process.env.GITHUB_API_URL || "https://api.github.com", repo, process.env.GH_TOKEN || process.env.GITHUB_TOKEN || undefined, githubRetry).mergedPullRequests();
  } catch (e) {
    if (e instanceof GitHubReadError) die(e.message);
    throw e;
  }
}

/** GitLab #2724: the GitHub side, and the GitLab tracker served over HTTP. A read that fails stops the run (exit 2). */
async function openGitHubPullRequest(pr: number, repo: string, project: string) {
  const env = process.env;
  const http = gitLabHttp(httpGet, env.HARVEY_GITLAB_API_URL || "https://gitlab.com/api/v4", env.GITLAB_TOKEN || undefined);
  const gitlab = asyncGitLab(retryingGitLabRead(http, { ...rateLimit, sleep: (seconds) => new Promise<void>((done) => setTimeout(done, seconds * 1000)) }));
  try {
    // First, before any read: a pull request from another repository is refused here, not after a GitLab read.
    const event = eventHead(env, (p) => readFileSync(p, "utf8"), repo, pr);
    const pulls = gitHubPulls(httpGet, env.GITHUB_API_URL || "https://api.github.com", repo, env.GH_TOKEN || env.GITHUB_TOKEN || undefined, githubRetry);
    const base = gitLabTracker(gitlab.api, await gitlab.settle(() => resolveProject(gitlab.api, project)));
    const merged = await pulls.mergedPullRequests();
    return { repo, pr, pulls, settle: gitlab.settle, api: gitlab.api, projectId: base.project.id, merged: merged.length, event, tracker: { ...base, lookup: withGitHubVenues(base.lookup, merged, repo, pr) } };
  } catch (e) {
    if (e instanceof GitHubReadError || e instanceof GitLabReadError) die(e.message);
    throw e;
  }
}

const remote = githubPrFlag && githubRepo && repoFlag ? await openGitHubPullRequest(Number(githubPrFlag), githubRepo, repoFlag) : undefined;
const closeMerged = !remote && onGitLab && githubRepo ? await mergedOnGitHub(githubRepo) : undefined;
const glabTracker = !remote && onGitLab ? fromGitLab(() => gitLabTracker(retriedGlab, resolveProject(retriedGlab, repoFlag))) : undefined;
const tracker: GitLabTracker | undefined = remote
  ? remote.tracker
  : glabTracker && closeMerged && githubRepo ? { ...glabTracker, lookup: withGitHubVenues(glabTracker.lookup, closeMerged, githubRepo, 0) } : glabTracker;
if (tracker) console.log(`ℹ GitLab project ${tracker.project.path} (id ${tracker.project.id}), ${repoFlag ? "named by --repo" : "resolved by glab from this checkout's remote"}. A #N here is an issue of this project.\n`);
if (remote) console.log(`ℹ GitHub pull request ${remote.repo}#${remote.pr}: its body is read from GitHub, its issues from GitLab, and ${remote.merged} merged pull request(s) of ${remote.repo} as linked venues beside the merged MRs.\n`);
if (closeMerged) console.log(`ℹ ${closeMerged.length} merged pull request(s) of ${githubRepo} read from GitHub as linked venues beside the merged MRs, as the pull request gate reads them.\n`);

// Resolved once, before anything can look an issue up: the lookup itself needs it to tell a
// cross-repo linked PR from a local one.
const self = tracker ? tracker.project.path : currentRepo();

// `undefined` must mean "does not exist" and nothing else — a fetch that merely failed has to stop
// the run, never quietly become a nonexistent issue that fails the gate for the wrong reason.
const cache = new Map<string, IssueRecord | undefined>();
// `repo` is set when the closing reference named ANOTHER repository. `gh issue view N --repo
// owner/repo` resolves those (measured 2026-07-27 against OWASP/CheatSheetSeries#2196), so a
// cross-repo close is held to its own acceptance criteria instead of getting a NOT ASSESSED row.
/**
 * The bodies of the PRs GitHub links to an issue as closing it. Fetched here, into the lookup, so
 * the PR gate and the close gate read one venue list rather than two kept in step (#1581).
 * `closedByPullRequestsReferences` names the repository of each PR, so a cross-repo link resolves
 * instead of being fetched out of the wrong repo.
 */
function linkedPrBodies(refs: { number: number; repository?: { name: string; owner: { login: string } } }[]): { ref: string; body: string }[] {
  return refs.map((pr) => {
    const owner = pr.repository ? `${pr.repository.owner.login}/${pr.repository.name}` : undefined;
    const where = owner !== undefined && owner.toLowerCase() !== self?.toLowerCase() ? ["--repo", owner] : repoArgs;
    const p = gh(["pr", "view", String(pr.number), ...where, "--json", "body"]);
    if (p.status !== 0) die(`\`gh pr view ${pr.number}\` failed (exit ${p.status}): ${p.stderr.trim()}\n  A linked PR this gate cannot read is not a linked PR that carries no disposition.`);
    return { ref: `#${pr.number}`, body: (JSON.parse(p.stdout) as { body: string }).body ?? "" };
  });
}

function lookup(issue: number, repo?: string): IssueRecord | undefined {
  const key = `${repo ?? ""}#${issue}`;
  if (cache.has(key)) return cache.get(key);
  const where = repo ? ["--repo", repo] : repoArgs;
  const r = gh(["issue", "view", String(issue), ...where, "--json", "number,state,body,comments,labels,closedByPullRequestsReferences"]);
  if (r.status !== 0) {
    if (issueDoesNotExist(r.stderr)) {
      cache.set(key, undefined);
      return undefined;
    }
    die(`\`gh issue view ${issue}${repo ? ` --repo ${repo}` : ""}\` failed (exit ${r.status}): ${r.stderr.trim()}\n  A repository that does not RESOLVE is not a repository that does not EXIST — a private repo this token cannot read fails identically — so this stops the run rather than reporting the reference as nonexistent.`);
  }
  const raw = JSON.parse(r.stdout) as { number: number; state: string; body: string; comments: { body: string; url?: string }[]; closedByPullRequestsReferences?: { number: number; repository?: { name: string; owner: { login: string } } }[]; labels?: { name: string }[] };
  const record: IssueRecord = {
    number: raw.number,
    state: raw.state === "OPEN" ? "OPEN" : "CLOSED",
    body: raw.body ?? "",
    comments: (raw.comments ?? []).map((c) => ({ body: c.body ?? "", url: c.url })),
    linkedPrs: linkedPrBodies(raw.closedByPullRequestsReferences ?? []),
    labelNames: (raw.labels ?? []).map((l) => l.name),
  };
  cache.set(key, record);
  return record;
}

const readIssue: IssueLookup = tracker ? (issue, repo) => fromGitLab(() => tracker.lookup(issue, repo)) : lookup;

// #1341 — the close path. `closedByPullRequestsReferences` is the field that sees a Development-
// sidebar link: the sidebar records the same reference GitHub acts on at merge, and it is populated
// whether or not the PR body carries a keyword (measured 2026-07-28 against #1318 → PR #1343). A
// bare click leaves it empty, and the issue's own comments are then the whole surface.
const closedIssueFlag = flag("--closed-issue");
if (closedIssueFlag) {
  if (!/^\d+$/.test(closedIssueFlag)) die("--closed-issue needs an issue number");
  const issue = Number(closedIssueFlag);
  let authorIsBot = false;
  let newest: { body?: unknown; viewerDidAuthor?: unknown; includesCreatedEdit?: unknown } | undefined;
  if (tracker) {
    // GitLab: the lookup reads the issue's venues (its non-system notes and the merged MRs that
    // disposition it). Its author is not read, so a bot-opened issue is assessed like any other, the
    // strict direction. Issues close by hand there, so this is meant to run BEFORE `glab issue close`.
    if (readIssue(issue) === undefined) die(`#${issue} does not exist in ${tracker.project.path}`);
  } else {
    const r = gh(["issue", "view", String(issue), ...repoArgs, "--json", "number,state,body,comments,author,closedByPullRequestsReferences"]);
    if (r.status !== 0) die(`\`gh issue view ${issue}\` failed (exit ${r.status}): ${r.stderr.trim()}`);
    const raw = JSON.parse(r.stdout) as {
      number: number;
      state: string;
      body: string;
      comments: { body: string; url?: string }[];
      author: { login: string; is_bot: boolean };
      closedByPullRequestsReferences: { number: number; repository?: { name: string; owner: { login: string } } }[];
    };
    cache.set(`#${issue}`, {
      number: raw.number,
      state: raw.state === "OPEN" ? "OPEN" : "CLOSED",
      body: raw.body ?? "",
      comments: (raw.comments ?? []).map((c) => ({ body: c.body ?? "", url: c.url })),
      linkedPrs: linkedPrBodies(raw.closedByPullRequestsReferences ?? []),
    });
    authorIsBot = raw.author?.is_bot === true;
    newest = raw.comments?.at(-1);
  }

  const closeReport = checkClosedIssue({ issue, authorIsBot }, readIssue, self, evidenceWorld());
  console.log(args.includes("--json") ? JSON.stringify(closeReport, null, 2) : formatClosedIssue(closeReport));

  // The failure ACTION, run here rather than in YAML so it is the same code the tests and the drill
  // exercise. Re-open EVERY time (#1696): a failed close has ONE terminal state — commented,
  // labelled, OPEN — whatever failed and however many times. The once-rule this replaced left the
  // repeat failure closed-and-labelled, a state that reads as completed everywhere labels are not
  // shown, and which had accumulated on 10 of 10 labelled closed issues by 2026-07-31 with the
  // "standing record" reaching nobody. The way out of a re-open is one disposition line per
  // criterion, not a second click. The decision lives in closeActions() so the suite can fail it.
  if (args.includes("--act")) {
    const read = gh(["issue", "view", String(issue), ...repoArgs, "--json", "labels", "--jq", "[.labels[].name] | join(\",\")"]);
    if (read.status !== 0) console.log(`\n✗ could not read the labels of #${issue}, treated as unlabelled: ${read.stderr.trim()}`);
    const act = closeActions(closeReport.ok, read.status === 0 && read.stdout.trim().split(",").includes(CLOSE_LABEL));
    // GitLab #3980: a write gh refused is named, and no ACTED line claims it.
    const write = (ghArgs: string[], done: string, refused: string, input?: string): void => {
      const r = gh(ghArgs, input);
      console.log(r.status === 0 ? `ℹ ACTED: ${done}` : `✗ ${refused} (exit ${r.status}): ${r.stderr.trim()}`);
    };
    if (act.addLabel) {
      write(["label", "create", CLOSE_LABEL, ...repoArgs, "--color", "B60205", "--description", "Closed with an acceptance criterion nothing accounted for (#1341)", "--force"], `ensured the label \`${CLOSE_LABEL}\` exists.`, `label \`${CLOSE_LABEL}\` NOT created or updated`);
      write(["issue", "edit", String(issue), ...repoArgs, "--add-label", CLOSE_LABEL], `labelled #${issue} \`${CLOSE_LABEL}\`.`, `#${issue} NOT labelled \`${CLOSE_LABEL}\``);
    }
    // GitLab #3912: a comment killed at its deadline may have landed. It is not repeated only when the newest
    // comment is provably that notice: ours, never edited, and word for word what this run would send with that
    // comment not yet there (the notice counts the surfaces read, so this run's own report differs from it).
    const standing = (): boolean => {
      if (newest?.viewerDidAuthor !== true || newest.includesCreatedEdit !== false || typeof newest.body !== "string") return false;
      const without: IssueLookup = (n, repo) => {
        const record = readIssue(n, repo);
        return record && record === readIssue(issue) ? { ...record, comments: record.comments.slice(0, -1) } : record;
      };
      return newest.body.replaceAll("\r\n", "\n").trimEnd() === closeFailureComment(checkClosedIssue({ issue, authorIsBot }, without, self, evidenceWorld()));
    };
    if (act.comment && standing()) console.log("ℹ notice already present, not repeated.");
    else if (act.comment) write(["issue", "comment", String(issue), ...repoArgs, "--body-file", "-"], "commented.", "comment NOT posted", closeFailureComment(closeReport));
    if (act.reopen) write(["issue", "reopen", String(issue), ...repoArgs], "RE-OPENED — the one terminal state of a failed close (#1696). The gate holds the issue open until a disposition exists.", `could not re-open #${issue}`);
    if (act.removeLabel) write(["issue", "edit", String(issue), ...repoArgs, "--remove-label", CLOSE_LABEL], `removed \`${CLOSE_LABEL}\` — the dispositions are now on record, so the label would be a false statement about this issue.`, `\`${CLOSE_LABEL}\` NOT removed from #${issue}`);
  }
  // #1568: this job answers to no PR and raises no alarm — it runs on `issues: [closed]`, so a run
  // that died in setup posts no comment and looks exactly like a close nobody had to object to.
  // The receipt is the only thing that tells those apart.
  if (closeReport.notAssessed) recordDeclaredNoOp("acceptance-close", closeReport.notAssessed);
  else recordMeasured("acceptance-close", 1, `closed issue #${issue} assessed over ${closeReport.surfacesRead.length} surface(s)`);
  process.exit(closeReport.ok ? 0 : 1);
}

interface PrSnapshot {
  head: string;
  body: string;
  linkedCloses: ClosingRef[];
  /** GitLab only: the MR's merge time, ordered against the merged MRs that disposition the same issue. */
  order?: number;
}

/** Read each snapshot fresh: the issue lookup cache must never hide a concurrent PR edit. */
function readPrSnapshot(pr: string, phase: string): PrSnapshot {
  const r = gh(["pr", "view", pr, ...repoArgs, "--json", "headRefOid,body,closingIssuesReferences"]);
  if (r.status !== 0) die(`\`gh pr view ${pr}\` failed during ${phase} (exit ${r.status}): ${r.stderr.trim()}`);
  let raw: { headRefOid?: unknown; body?: unknown; closingIssuesReferences?: unknown } | null;
  try { raw = JSON.parse(r.stdout) as typeof raw; }
  catch { die(`PR #${pr} returned unreadable JSON during ${phase}; no current acceptance verdict is available.`); }
  if (!raw || typeof raw.headRefOid !== "string" || !/^[a-f0-9]{40}$/i.test(raw.headRefOid)
    || typeof raw.body !== "string" || !Array.isArray(raw.closingIssuesReferences)) {
    die(`PR #${pr} omitted a valid headRefOid, body or closingIssuesReferences during ${phase}; no current acceptance verdict is available.`);
  }
  const closes = new Map<string, ClosingRef>();
  for (const value of raw.closingIssuesReferences) {
    const ref = value as { number?: unknown; repository?: { name?: unknown; owner?: { login?: unknown } } } | null;
    if (!ref || typeof ref.number !== "number" || !Number.isSafeInteger(ref.number) || ref.number <= 0) {
      die(`PR #${pr} returned an unreadable closing reference during ${phase}.`);
    }
    let owner: string | undefined;
    if (ref.repository !== undefined) {
      const repository = ref.repository;
      if (!repository || typeof repository.name !== "string" || typeof repository.owner?.login !== "string"
        || !/^[\w.-]+$/.test(repository.name) || !/^[\w.-]+$/.test(repository.owner.login)) {
        die(`PR #${pr} returned an unreadable closing-reference repository during ${phase}.`);
      }
      owner = `${repository.owner.login}/${repository.name}`.toLowerCase();
    }
    const otherRepo = owner !== undefined && owner !== self?.toLowerCase() ? owner : undefined;
    const canonical = `${otherRepo ?? ""}#${ref.number}`;
    closes.set(canonical, { number: ref.number, ref: canonical, ...(otherRepo ? { repo: otherRepo } : {}) });
  }
  return { head: raw.headRefOid.toLowerCase(), body: raw.body, linkedCloses: [...closes].sort(([a], [b]) => a.localeCompare(b)).map(([, ref]) => ref) };
}

function prEvent(pr: string): { head: string; action: string } | undefined {
  if (process.env.GITHUB_EVENT_NAME !== "pull_request") return undefined;
  let event: { action?: unknown; number?: unknown; repository?: { full_name?: unknown }; pull_request?: { head?: { sha?: unknown } } } | null;
  try { event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH ?? "", "utf8")) as typeof event; }
  catch { die("The pull_request event cannot be read; refusing an acceptance verdict without its source head."); }
  const head = event?.pull_request?.head?.sha;
  if (typeof head !== "string" || !/^[a-f0-9]{40}$/i.test(head) || typeof event?.action !== "string"
    || event.number !== Number(pr) || typeof event.repository?.full_name !== "string"
    || event.repository.full_name.toLowerCase() !== self?.toLowerCase()) {
    die("The pull_request event does not identify this repository, PR and source head; refusing an unbound acceptance verdict.");
  }
  return { head: head.toLowerCase(), action: event.action };
}

function inputProvenance(pr: string, phase: string, snapshot: PrSnapshot, event: ReturnType<typeof prEvent>): void {
  console.log(`ACCEPTANCE_INPUT ${JSON.stringify({
    phase, event: process.env.GITHUB_EVENT_NAME ?? "local", action: event?.action ?? null,
    run: process.env.GITHUB_RUN_ID ?? null, attempt: process.env.GITHUB_RUN_ATTEMPT ?? null,
    ref: process.env.GITHUB_REF ?? null, sha: process.env.GITHUB_SHA ?? null,
    repo: self ?? null, pr: Number(pr), expectedHead: event?.head ?? null, head: snapshot.head,
    bodySha256: createHash("sha256").update(snapshot.body).digest("hex"), bodyBytes: Buffer.byteLength(snapshot.body),
    closingRefs: snapshot.linkedCloses.map((ref) => ref.ref),
  })}`);
}

function changedInput(message: string): never {
  console.error(`✗ ${message} No current acceptance verdict was recorded. Wait for the newest event run; if GitHub still selects this result after inputs settle, rerun the selected run once and inspect its provenance. Never bypass the required check.`);
  process.exit(1);
}

/** Refused lines of a GitHub pull request body (GitLab #2724), from the read before scoring. */
let hostProblems: string[] = [];

/**
 * The change under test as each forge reads it: GitHub's PR with its closing references, a GitLab MR whose close
 * set is its own ACCEPTANCE lines, or a GitHub pull request whose `GitLab#N` lines are its close set.
 */
async function readChange(pr: string, phase: string): Promise<PrSnapshot> {
  if (remote) {
    let got: Awaited<ReturnType<typeof remote.pulls.pullRequest>>;
    try {
      got = await remote.pulls.pullRequest(Number(pr));
    } catch (e) {
      if (e instanceof GitHubReadError) die(`${e.message} (during ${phase}; no current acceptance verdict is available)`);
      throw e;
    }
    const hosted = gitLabReferencesOnGitHub(got.body);
    hostProblems = hosted.problems;
    return { head: got.head, body: hosted.body, linkedCloses: dispositionedIssues(hosted.body, self), order: got.mergedAt ?? UNMERGED_ORDER };
  }
  return tracker ? fromGitLab(() => tracker.mergeRequest(Number(pr)), ` (during ${phase}; no current acceptance verdict is available)`) : readPrSnapshot(pr, phase);
}

const changeFlag = remote ? "--github-pr" : onGitLab ? "--mr" : "--pr";
const prFlag = flag(changeFlag);
const bodyFile = flag("--body-file");
if (prFlag && !/^[1-9]\d*$/.test(prFlag)) die(`${changeFlag} needs a positive ${onGitLab ? "MR" : "PR"} number`);
if (!prFlag && !bodyFile) die(`nothing to check — pass ${changeFlag} <number>, --body-file <path>, --closed-issue <number>, --selftest or --selftest-close`);
const changeLabel = remote ? `pull request ${remote.repo}#${prFlag}` : onGitLab ? `MR !${prFlag}` : `PR #${prFlag}`;

let body: string;
let source: string;
// `closingIssuesReferences` is the close set GITHUB will act on. It includes a Development-sidebar
// link, which carries no keyword the body regex could find — without it a PR that closes an issue
// on merge reads here as a PR that closes nothing, and the close gate then re-opens the issue.
let linkedCloses: ClosingRef[] = [];
let sidebarNote = "";
let initialPr: PrSnapshot | undefined;
const event = remote ? remote.event : prFlag && !bodyFile && !onGitLab ? prEvent(prFlag) : undefined;
if (args.includes("--github-body") && !(onGitLab && bodyFile)) die("--github-body reads a GitHub pull request body from --body-file: pass it with --forge gitlab --body-file <path>");
if (bodyFile) {
  body = readFileSync(bodyFile, "utf8");
  source = bodyFile;
  // GitLab #2724: the pre-flight for a pull request body not yet on GitHub, held to the same host rule.
  if (args.includes("--github-body")) {
    const hosted = gitLabReferencesOnGitHub(body);
    body = hosted.body;
    hostProblems = hosted.problems;
  }
  // Every clause here has to be true READ ALONE (#1573). The row used to open "reads the text
  // supplied and nothing else" and then correctly say two sentences later that issue comments WERE
  // read — and the opening clause is the part a skimmer keeps.
  if (onGitLab) {
    // On GitLab the close set IS the text's own ACCEPTANCE lines and closing keywords, so nothing is left out.
    linkedCloses = dispositionedIssues(body, self);
    sidebarNote = `ℹ --body-file on GitLab: the close set is every issue this text names in an ACCEPTANCE line or a closing keyword. Each issue's notes and every merged MR that dispositions it WERE read over \`glab api\`.${prFlag ? "" : " If this body already belongs to a merged MR, pass `--mr <iid>` alongside --body-file so that MR is not read as a linked venue AND as this body."}`;
  } else sidebarNote = `ℹ NOT ASSESSED  --body-file takes the CLOSE SET from the supplied text alone, so GitHub's own \`closingIssuesReferences\` (which a Development-sidebar link populates with no keyword in the body) was NOT consulted. Issue comments and every LINKED PR body WERE read, over \`gh\`, so the one-disposition-per-criterion rule is checked in full. Re-run with \`--pr <n>\` once the PR exists for the sidebar half.${prFlag ? "" : " If this body already belongs to an open PR, pass `--pr <n>` alongside --body-file so that PR is not read as a linked venue AND as this body."}`;
} else {
  initialPr = await readChange(prFlag!, "before scoring");
  inputProvenance(prFlag!, "before", initialPr, event);
  if (event && initialPr.head !== event.head) changedInput(`${changeLabel} source head differs from this event's source head.`);
  body = initialPr.body;
  source = changeLabel;
  linkedCloses = initialPr.linkedCloses;
}

const seeded: string[] = [];
try {
  if (args.includes("--seed-drop-disposition")) {
    const s = seedDropDisposition(body);
    body = s.body;
    seeded.push(`dropped the disposition line \`${s.dropped}\` — the bullet it mapped must now read UNMAPPED`);
  }
  if (args.includes("--seed-bare-evidence")) {
    const s = seedBareEvidence(body);
    body = s.body;
    seeded.push(`hollowed \`${s.replaced}\` out to a bare "done" — it must now fail the evidence check`);
  }
  const seedRemainderTarget = flag("--seed-remainder");
  if (args.includes("--seed-remainder")) {
    if (!seedRemainderTarget || !/^\d+$/.test(seedRemainderTarget)) die("--seed-remainder needs an issue number that is CLOSED or nonexistent");
    body = seedRemainder(body, Number(seedRemainderTarget));
    seeded.push(`appended \`remainder: #${seedRemainderTarget}\` — the liveness check must now fail naming which condition`);
  }
  const seedFollowUpTarget = flag("--seed-follow-up");
  if (args.includes("--seed-follow-up")) {
    if (!seedFollowUpTarget || !/^\d+$/.test(seedFollowUpTarget)) die("--seed-follow-up needs an issue number that is CLOSED or nonexistent");
    body = seedFollowUp(body, Number(seedFollowUpTarget));
    seeded.push(`appended \`follow-up: #${seedFollowUpTarget}\` — a reported follow-up that was never filed (#1048) must fail naming which condition`);
  }
} catch (e) {
  die(`${(e as Error).message}. The negative control planted nothing, so a pass below would prove nothing.`);
}

console.log(`Acceptance conservation (#1315/#1316) — ${source}\n`);
if (sidebarNote) console.log(`${sidebarNote}\n`);
for (const s of seeded) console.log(`⚠ SEEDED VIOLATION: ${s}`);
if (seeded.length > 0) console.log("  The gate MUST exit 1 below. Exit 0 means it cannot fail; exit 2 means it could not run.\n");

// `selfPr` keeps this PR from being read twice: it is one of its issues' linked PRs as well as the
// body under test (#1581).
// GitLab #2724: in --github-pr mode `met` evidence is checked against the pull request's head, read from GitHub
// as data; in Actions this checkout is the base branch, which lacks whatever the pull request adds.
const local = evidenceWorld();
const atHead = remote && initialPr ? await remote.pulls.evidenceAt(initialPr.head, local.titlesByBlob).catch((e: unknown) => {
  if (e instanceof GitHubReadError) die(e.message);
  throw e;
}) : undefined;
const world = atHead ?? local;
const score = () => checkAcceptance(body, readIssue, self, world, {
  linkedCloses,
  selfPr: prFlag ? (remote ? `${remote.repo}#${prFlag}` : onGitLab ? `!${prFlag}` : `#${prFlag}`) : undefined,
  // GitLab #1385: read only the pinned project (478-S1-1), and order this body among the merged MRs (478-R1-1).
  ...(onGitLab ? { localOnly: true, bodyOrder: initialPr?.order ?? UNMERGED_ORDER } : {}),
});
// GitLab #2724: over HTTP the GitLab reads are asynchronous, so scoring is re-run until every read it needs is served.
// A read that fails during scoring, or the read cap, means nothing was scored: exit 2, never a verdict (522-R1-1).
const report = remote && atHead ? await atHead.settle(() => remote.settle(score)).catch((e: unknown) => {
  if (e instanceof GitLabReadError || e instanceof GitHubReadError) die(`${e.message} (during scoring; no acceptance verdict is available)`);
  throw e;
}) : score();
if (hostProblems.length > 0) {
  report.parseErrors.unshift(...hostProblems);
  report.noop = false;
  report.ok = false;
}
/**
 * GitLab #4064: the replay-case text the pull request's head holds that neither the default branch nor the head's
 * fork point from it does, read from GitHub as data and held to the rule of `review-replay.ts --withheld` (GitLab #3526). True when an entry is refused or unread. A
 * public Actions log gets counts only: which issue is withheld is not for it.
 */
async function withheldCaseText(head: string): Promise<boolean> {
  if (!remote) return false;
  const path = "src/review-replay-cases.json";
  try {
    const [proposed, onMain] = await Promise.all([remote.pulls.fileAt(head, path), remote.pulls.fileAt("main", path)]);
    if (!proposed || proposed.sha === onMain?.sha) return false;
    // Main may have edited the file since the head forked from it; what the head forked from is public all the same.
    const forked = await remote.pulls.fileAt(await remote.pulls.mergeBase("main", head), path);
    if (proposed.sha === forked?.sha) return false;
    const parse = (text: string) => JSON.parse(text) as Parameters<typeof checkNewText>[0][number];
    const set = parse(await proposed.text());
    const published = await Promise.all([onMain, forked].flatMap((file) => (file ? [file.text().then(parse)] : [])));
    const api = (p: string): unknown => {
      const r = remote.api(p.replace(":id", String(remote.projectId)));
      if (r.status !== 0) throw new GitLabReadError(`GET ${p} on GitLab failed: ${r.stderr}`);
      return JSON.parse(r.stdout);
    };
    const found = await remote.settle(() => checkNewText([set], published, api));
    const bad = found.refused.length + found.unread.length > 0;
    console.log(`\n${bad ? "✗" : "✓"} replay-case text (GitLab#4064): ${found.refused.length} refused, ${found.unread.length} issue(s) not read, among the entries of ${path} that neither main nor the fork point holds.`);
    if (!bad) return false;
    if (process.env.GITHUB_ACTIONS === "true") console.log("  Run `tools/harvey-tsx src/cli/review-replay.ts --withheld all` locally for the entries. This text is already public: take it out of the branch before merging.");
    else for (const line of [...found.refused, ...found.unread.map((n) => `#${n}: GitLab did not return it`)]) console.log(`  ${line}`);
    return true;
  } catch (e) {
    // Exit 2, never a pass: nothing here has judged the text.
    if (process.env.GITHUB_ACTIONS === "true") die(`the replay-case text of ${path} could not be checked (GitLab#4064): a read of GitHub or GitLab, or the file itself, failed`);
    die(`the replay-case text of ${path} could not be checked (GitLab#4064): ${e instanceof Error ? e.message : String(e)}`);
  }
}
const textRefused = initialPr ? await withheldCaseText(initialPr.head) : false;
if (initialPr) {
  const finalPr = await readChange(prFlag!, "after scoring");
  inputProvenance(prFlag!, "after", finalPr, event);
  if (finalPr.head !== initialPr.head) changedInput(`${changeLabel} source head changed during acceptance scoring.`);
  if (finalPr.body !== initialPr.body) changedInput(`${changeLabel} exact body changed during acceptance scoring.`);
  if (JSON.stringify(finalPr.linkedCloses) !== JSON.stringify(initialPr.linkedCloses)) changedInput(`${changeLabel} closing references changed during acceptance scoring.`);
}
if (remote && process.env.GITHUB_ACTIONS === "true") {
  console.log(formatPublicAcceptance(report, `tools/harvey-tsx src/cli/validate-acceptance.ts --forge gitlab --repo ${repoFlag} --github-repo ${remote.repo} --github-pr ${prFlag}`));
} else console.log(args.includes("--json") ? JSON.stringify(report, null, 2) : formatAcceptance(report));
// #1568. A PR that closes nothing is a legitimate green no-op, so it is DECLARED rather than left
// as an empty receipt — which is what a run that died before reading the PR would also leave.
if (report.noop) recordDeclaredNoOp("acceptance-pr", "this PR body carries no closing keyword, GitHub records no closing reference and there is no `remainder:` or `follow-up:` line, so there were no criteria to conserve");
else if (report.issues.length + report.remainders.length === 0 && report.parseErrors.length > 0 && !report.ok) {
  // 522-R1-3: every grammar line was refused or malformed (a GitHub body written with bare #N, say), so nothing
  // was scored and the run fails on its parse errors. No liveness record: zero units is not a measurement, and
  // recordMeasured would end the log on a stack trace instead of on the reason.
  console.log(`\n✗ nothing was scored: the ${source} carries ${report.parseErrors.length} refused or malformed grammar line(s), listed above, and no line the gate could score. Fix them and run again.`);
} else recordMeasured("acceptance-pr", report.issues.length + report.remainders.length, `issue(s) and remainder(s) held to their stated criteria from ${source}`);
process.exit(report.ok && !textRefused ? 0 : 1);
