import "./sync-stdio.js";
// Priority census (GitLab #2592), read at sweep start: open issues with no priority label (0
// expected), open issues with more than one, and the open P1s with their titles.
//
//   tools/harvey-tsx src/cli/priority-census.ts [--json]
//   tools/harvey-tsx src/cli/priority-census.ts --mr <iid>
//   tools/harvey-tsx src/cli/priority-census.ts --github-repo <owner/name> --github-pr <number>
//
// --mr reads the merge request description, takes every `follow-up: #N` line and exits 1 naming
// each that is missing, closed, or carries no or two of P1/P2/P3. Run it before merging.
// --github-pr does the same for a GitHub pull request whose follow-ups are GitLab issues (GitLab
// #2724): the body is read from GitHub (GH_TOKEN or GITHUB_TOKEN when set), each follow-up is written
// `follow-up: GitLab#N`, and a grammar line with a bare `#N` fails, since on GitHub it names GitHub's N.
//
// A GitLab read whose glab gives no answer is killed, read once more and then named. --glab-deadline <seconds> shortens
// that wait from its default, HOST_ANSWER_TIMEOUT_SECONDS (GitLab #3906).
//
// Exit: 0 reported (census) or every follow-up rated (--mr, --github-pr); 1 a follow-up failed, or
// GitLab or GitHub unreachable (never a pass); 2 bad flags.
import { arg, assertKnownFlags } from "./args.js";
import { checkFollowUps, checkMrFollowUps, collectPriorityCensus, formatPriorityCensus } from "../priority-census.js";
import { gitHubPulls, gitLabReferencesOnGitHub, httpGet } from "../acceptance-github-pr.js";
import { glabJsonReader, HOST_ANSWER_TIMEOUT_SECONDS } from "../rate-limit-retry.js";

assertKnownFlags(["--json", "--mr", "--github-pr", "--github-repo", "--glab-deadline"] as const);

const deadline = Number(arg("--glab-deadline") ?? HOST_ANSWER_TIMEOUT_SECONDS);
if (!Number.isInteger(deadline) || deadline <= 0 || deadline > HOST_ANSWER_TIMEOUT_SECONDS) {
  console.error(`--glab-deadline: whole seconds from 1 to ${HOST_ANSWER_TIMEOUT_SECONDS}, not ${arg("--glab-deadline")}`);
  process.exit(2);
}

const api = glabJsonReader("priority-census", { timeoutSeconds: deadline });

const mr = arg("--mr");
const pr = arg("--github-pr");
const repo = arg("--github-repo");
if (mr !== undefined && !/^\d+$/.test(mr)) {
  console.error(`--mr: not a merge request number: ${mr}`);
  process.exit(2);
}
if (pr !== undefined && (!/^[1-9]\d*$/.test(pr) || repo === undefined || mr !== undefined)) {
  console.error("--github-pr needs a pull request number and --github-repo <owner/name>, and takes no --mr");
  process.exit(2);
}

try {
  if (pr !== undefined && repo !== undefined) {
    const pulls = gitHubPulls(httpGet, process.env.GITHUB_API_URL || "https://api.github.com", repo, process.env.GH_TOKEN || process.env.GITHUB_TOKEN || undefined);
    const hosted = gitLabReferencesOnGitHub((await pulls.pullRequest(Number(pr))).body);
    const r = checkFollowUps(api, `pull request ${repo}#${pr}`, hosted.body);
    for (const line of [...hosted.problems, ...r.lines]) console.log(line);
    process.exitCode = r.ok && hosted.problems.length === 0 ? 0 : 1;
  } else if (mr !== undefined) {
    const r = checkMrFollowUps(api, Number(mr));
    for (const line of r.lines) console.log(line);
    process.exitCode = r.ok ? 0 : 1;
  } else {
    const census = collectPriorityCensus(api);
    if (process.argv.includes("--json")) console.log(JSON.stringify(census, null, 2));
    else for (const line of formatPriorityCensus(census)) console.log(line);
  }
} catch (e) {
  console.error(`priority-census: could not read GitLab or GitHub, so nothing is reported: ${e instanceof Error ? e.message : String(e)}`);
  process.exitCode = 1;
}
